//! Fan-out inside a job (SPEC section 5.6). The step runs `blink-guest fanout`, which hands its request to the agent
//! on a local socket; the agent tells the host with a `fanout` event, keeps the request in memory (a forked child
//! inherits it), passes each shard's output and result from `fanout.shard` streams back to the waiting command, and
//! in a child runs the inherited command for `fanout.run`.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};

use serde_json::{Map, Value, json};

use crate::{Agent, FdRole, IN, Op, idle};

pub const SOCKET: &str = "/run/blink/fanout.sock";
/// The longest request line: the step's whole environment travels in it.
const MAX_REQUEST: usize = 1 << 20;

/// The fan-out a step asked for, from its request until every shard has ended.
pub struct Request {
    pub id: String,
    pub n: u32,
    pub cmd: Vec<String>,
    pub env: Map<String, Value>,
    pub cwd: String,
    /// The step's command waiting on the local socket; a child closes its inherited copy.
    pub client: Option<UnixStream>,
    pub closed: u32,
    /// The first failing shard's exit code, by shard number.
    pub failed: Option<(u32, i64)>,
}

#[derive(Default)]
pub struct State {
    pub listener: Option<UnixListener>,
    /// Connections whose request line has not fully arrived.
    pub pending: Vec<(UnixStream, Vec<u8>)>,
    pub request: Option<Request>,
    /// Set by `sys.clone` with `role: "shard"`: a shard never fans out again.
    pub is_shard: bool,
    /// In a child: the shard number its `sys.clone` gave it.
    pub shard: Option<u32>,
    pub seq: u64,
}

pub fn listen() -> Option<UnixListener> {
    let _ = std::fs::create_dir_all("/run/blink");
    let _ = std::fs::remove_file(SOCKET);
    let l = UnixListener::bind(SOCKET).ok()?;
    let _ = std::fs::set_permissions(SOCKET, std::os::unix::fs::PermissionsExt::from_mode(0o666));
    l.set_nonblocking(true).ok()?;
    Some(l)
}

fn line(c: &mut UnixStream, v: Value) {
    let mut s = v.to_string();
    s.push('\n');
    let _ = c.set_nonblocking(false);
    let _ = c.write_all(s.as_bytes());
    let _ = c.set_nonblocking(true);
}

pub fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= c.len() {
                T[(n >> shift & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

/// `{i}` and `{n}` in each argument, replaced.
pub fn substitute(cmd: &[String], shard: u32, n: u32) -> Vec<String> {
    cmd.iter()
        .map(|a| {
            a.replace("{i}", &shard.to_string())
                .replace("{n}", &n.to_string())
        })
        .collect()
}

impl Agent {
    pub(crate) fn fanout_accept(&mut self) {
        let mut accepted = Vec::new();
        if let Some(l) = self.fanout.listener.as_ref() {
            while let Ok((c, _)) = l.accept() {
                let _ = c.set_nonblocking(true);
                accepted.push(c);
            }
        }
        for c in accepted {
            let fd = c.as_raw_fd();
            self.fanout.pending.push((c, Vec::new()));
            self.watch(fd, IN, FdRole::FanoutClient);
        }
    }

    /// Input on a step's connection: its request line, or the end of a waiting step.
    pub(crate) fn fanout_client_event(&mut self, fd: RawFd) {
        if let Some(i) = self
            .fanout
            .pending
            .iter()
            .position(|(c, _)| c.as_raw_fd() == fd)
        {
            // 0: more to come; 1: the line is in; 2: the step went away; 3: too large.
            let state = {
                let mut buf = [0u8; 65536];
                let (c, got) = &mut self.fanout.pending[i];
                loop {
                    match c.read(&mut buf) {
                        Ok(0) => break 2,
                        Ok(n) => {
                            got.extend_from_slice(&buf[..n]);
                            if got.len() > MAX_REQUEST {
                                break 3;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            break if got.contains(&b'\n') { 1 } else { 0 };
                        }
                        Err(_) => break 2,
                    }
                }
            };
            if state == 0 {
                return;
            }
            let (mut c, got) = self.fanout.pending.swap_remove(i);
            match state {
                1 => {
                    let end = got.iter().position(|&b| b == b'\n').unwrap_or(got.len());
                    self.fanout_request(c, &got[..end]);
                }
                3 => {
                    self.unwatch(fd);
                    line(
                        &mut c,
                        json!({"error": {"code": "bad_request", "message": "request too large"}}),
                    );
                }
                _ => self.unwatch(fd),
            }
            return;
        }
        // The waiting step's connection: any input or its end means the step has gone away.
        let gone = match self.fanout.request.as_mut().and_then(|r| r.client.as_mut()) {
            Some(c) if c.as_raw_fd() == fd => {
                let mut b = [0u8; 256];
                !matches!(c.read(&mut b), Err(ref e) if e.kind() == io::ErrorKind::WouldBlock)
            }
            _ => false,
        };
        if gone {
            self.unwatch(fd);
            if let Some(r) = self.fanout.request.take() {
                self.push_event(json!({"type": "fanout.cancel", "id": r.id}));
            }
        }
    }

    fn fanout_request(&mut self, mut c: UnixStream, raw: &[u8]) {
        let fd = c.as_raw_fd();
        let refuse = |a: &mut Agent, c: &mut UnixStream, code: &str, msg: &str| {
            a.unwatch(fd);
            line(c, json!({"error": {"code": code, "message": msg}}));
        };
        let Ok(Value::Object(req)) = serde_json::from_slice::<Value>(raw) else {
            return refuse(
                self,
                &mut c,
                "bad_request",
                "the request is not a JSON object",
            );
        };
        let n = req.get("n").and_then(Value::as_u64).unwrap_or(0);
        let cmd: Vec<String> = req
            .get("cmd")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        if !(1..=1024).contains(&n) || cmd.is_empty() {
            return refuse(
                self,
                &mut c,
                "bad_request",
                "n is 1 to 1024 and cmd is a list of arguments",
            );
        }
        if self.fanout.is_shard {
            return refuse(
                self,
                &mut c,
                "fanout_refused",
                "this VM is a shard: fan-out is one level deep",
            );
        }
        // The step asking must run where a shard's stop reaches it: inside the runner's cgroup, not a job container.
        if let Err(why) = idle::requester_allowed(peer_pid(fd)) {
            return refuse(self, &mut c, "fanout_refused", &why);
        }
        if self.fanout.request.is_some() {
            return refuse(
                self,
                &mut c,
                "fanout_refused",
                "a fan-out is already running in this VM",
            );
        }
        if !self.has_events() {
            return refuse(
                self,
                &mut c,
                "fanout_refused",
                "this host does not fan out (no host is listening)",
            );
        }
        self.fanout.seq += 1;
        let id = format!("f-{}-{}", std::process::id(), self.fanout.seq);
        let event = json!({"type": "fanout", "id": id, "n": n,
            "timeoutMs": req.get("timeoutMs").cloned().unwrap_or(Value::Null),
            "collect": req.get("collect").cloned().unwrap_or(json!([])),
            "cwd": req.get("cwd").cloned().unwrap_or(json!("/"))});
        self.fanout.request = Some(Request {
            id,
            n: n as u32,
            cmd,
            env: req
                .get("env")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
            cwd: req
                .get("cwd")
                .and_then(Value::as_str)
                .unwrap_or("/")
                .to_string(),
            client: Some(c),
            closed: 0,
            failed: None,
        });
        self.push_event(event);
    }

    fn fanout_matches(&self, args: &Map<String, Value>) -> bool {
        let id = args.get("id").and_then(Value::as_str);
        self.fanout
            .request
            .as_ref()
            .is_some_and(|r| Some(r.id.as_str()) == id)
    }

    /// `fanout.reply`: the host accepted (with how many run at once) or refused.
    pub(crate) fn fanout_reply(&mut self, stream: u32, args: &Map<String, Value>) {
        if !self.fanout_matches(args) {
            return self.reset(stream, "bad_request", "no such fan-out");
        }
        if let Some(err) = args.get("error") {
            if let Some(mut r) = self.fanout.request.take()
                && let Some(mut c) = r.client.take()
            {
                self.unwatch(c.as_raw_fd());
                line(&mut c, json!({"error": err}));
            }
        } else if let Some(r) = self.fanout.request.as_mut() {
            let accepted =
                json!({"accepted": {"id": r.id, "n": r.n, "concurrent": args.get("concurrent")}});
            if let Some(c) = r.client.as_mut() {
                line(c, accepted);
            }
        }
        self.close(stream, json!({}))
    }

    /// `fanout.shard`: one shard's output arrives as data, its result as the host's close.
    pub(crate) fn fanout_shard(&mut self, stream: u32, args: &Map<String, Value>) {
        let shard = args.get("shard").and_then(Value::as_u64).unwrap_or(0) as u32;
        let n = self.fanout.request.as_ref().map_or(0, |r| r.n);
        if !self.fanout_matches(args) || shard == 0 || shard > n {
            return self.reset(stream, "bad_request", "no such fan-out or shard");
        }
        if let Some(l) = self.link.as_mut() {
            l.ops.insert(stream, Op::FanoutShard(shard));
        }
    }

    pub(crate) fn fanout_shard_data(&mut self, stream: u32, shard: u32, payload: &[u8]) {
        if let Some(c) = self.fanout.request.as_mut().and_then(|r| r.client.as_mut()) {
            line(c, json!({"shard": shard, "data": b64(payload)}));
        }
        if !payload.is_empty() {
            self.credit(stream, payload.len());
        }
    }

    /// The host closed a shard's stream with its result.
    pub(crate) fn fanout_shard_closed(&mut self, shard: u32, payload: &[u8]) {
        let result: Value = serde_json::from_slice(payload).unwrap_or(json!({}));
        let Some(r) = self.fanout.request.as_mut() else {
            return;
        };
        let code = result.get("exitCode").and_then(Value::as_i64);
        if code != Some(0) && r.failed.is_none_or(|(s, _)| shard < s) {
            r.failed = Some((shard, code.filter(|&c| c != 0).unwrap_or(1)));
        }
        r.closed += 1;
        if let Some(c) = r.client.as_mut() {
            line(c, json!({"shard": shard, "close": result}));
        }
        if r.closed >= r.n {
            let exit = r.failed.map_or(0, |(_, c)| c);
            if let Some(mut r) = self.fanout.request.take()
                && let Some(mut c) = r.client.take()
            {
                self.unwatch(c.as_raw_fd());
                line(&mut c, json!({"done": {"exitCode": exit}}));
            }
        }
    }

    /// In `sys.clone` with `role: "shard"`: checks the inherited request and drops the parent's copy of the step's
    /// connection, so the step's end in this child is not a cancel.
    pub(crate) fn fanout_become_shard(
        &mut self,
        fanout: Option<&Map<String, Value>>,
    ) -> Result<(), &'static str> {
        self.fanout.is_shard = true;
        for (c, _) in std::mem::take(&mut self.fanout.pending) {
            self.unwatch(c.as_raw_fd());
        }
        if let Some(c) = self.fanout.request.as_mut().and_then(|r| r.client.take()) {
            self.unwatch(c.as_raw_fd());
        }
        let Some(f) = fanout else {
            self.fanout.request = None;
            return Ok(());
        };
        let shard = f.get("shard").and_then(Value::as_u64).unwrap_or(0) as u32;
        let ok = self.fanout_matches(f)
            && shard >= 1
            && shard <= self.fanout.request.as_ref().map_or(0, |r| r.n);
        if !ok {
            return Err("fanout names no request this VM inherited, or a shard outside 1 to N");
        }
        self.fanout.shard = Some(shard);
        Ok(())
    }

    /// `fanout.run` in a child: the inherited command for this shard, as session `fanout-<id>`.
    pub(crate) fn fanout_run(&mut self, stream: u32, args: &Map<String, Value>) {
        let (Some(shard), true) = (self.fanout.shard, self.fanout_matches(args)) else {
            return self.reset(
                stream,
                "bad_request",
                "this VM is not a shard of that fan-out",
            );
        };
        let r = self.fanout.request.as_ref().unwrap();
        let mut env = r.env.clone();
        for (k, v) in [
            ("BLINK_SHARD", shard.to_string()),
            ("BLINK_SHARDS", r.n.to_string()),
            ("CI_NODE_INDEX", (shard - 1).to_string()),
            ("CI_NODE_TOTAL", r.n.to_string()),
        ] {
            env.insert(k.into(), v.into());
        }
        let mut exec = Map::new();
        exec.insert("cmd".into(), json!(substitute(&r.cmd, shard, r.n)));
        exec.insert("env".into(), Value::Object(env));
        exec.insert("clearEnv".into(), json!(true));
        exec.insert("cwd".into(), json!(r.cwd));
        exec.insert("session".into(), json!(format!("fanout-{}", r.id)));
        self.exec_reply_extra = Some(json!({"shard": shard, "shards": r.n}));
        self.exec(stream, &exec);
        self.exec_reply_extra = None;
    }
}

// ---- the step's command -----------------------------------------------------------------------------------------

fn usage() -> i32 {
    eprintln!(
        "usage: blink-guest fanout -n N [--timeout 30m] [--collect PATTERN]... -- COMMAND [ARGS]... ({{i}} and {{n}} are replaced)"
    );
    2
}

fn duration_ms(s: &str) -> Option<u64> {
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num.parse().ok()?;
    Some(match unit {
        "" | "s" => n * 1000,
        "ms" => n,
        "m" => n * 60_000,
        "h" => n * 3_600_000,
        _ => return None,
    })
}

/// `blink-guest fanout`: asks for the fan-out, prints each shard's output as one group, and exits with the first
/// failing shard's code.
pub fn client(args: &[String]) -> i32 {
    let mut n = 0u64;
    let mut timeout: Option<u64> = None;
    let mut collect: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() && args[i] != "--" {
        let v = args.get(i + 1);
        match (args[i].as_str(), v) {
            ("-n", Some(v)) => n = v.parse().unwrap_or(0),
            ("--timeout", Some(v)) => match duration_ms(v) {
                Some(t) => timeout = Some(t),
                None => return usage(),
            },
            ("--collect", Some(v)) => collect.push(v.clone()),
            _ => return usage(),
        }
        i += 2;
    }
    let cmd: Vec<String> = args
        .get(i + 1..)
        .map(<[String]>::to_vec)
        .unwrap_or_default();
    if n == 0 || cmd.is_empty() {
        return usage();
    }
    let env: Map<String, Value> = std::env::vars()
        .map(|(k, v)| (k, Value::String(v)))
        .collect();
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "/".into());
    let mut sock = match UnixStream::connect(SOCKET) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "blink-guest fanout: fan-out is off on this machine (no fan-out agent at {SOCKET}: {e}). \
                 It runs only in jobs on a pool host with the engine's VMM (FAST_VMM=odr) that is neither shared nor \
                 trusted; see docs/warm-pools.md, \"Fan-out inside a job\""
            );
            return 1;
        }
    };
    let req = json!({"n": n, "cmd": cmd, "env": env, "cwd": cwd, "timeoutMs": timeout, "collect": collect});
    if writeln!(sock, "{req}").is_err() {
        eprintln!("blink-guest fanout: the agent closed the connection");
        return 1;
    }
    let mut out: Vec<Vec<u8>> = vec![Vec::new(); n as usize + 1];
    let stdout = io::stdout();
    for l in BufReader::new(sock).lines() {
        let Ok(l) = l else { break };
        let Ok(v) = serde_json::from_str::<Value>(&l) else {
            continue;
        };
        if let Some(e) = v.get("error") {
            eprintln!(
                "blink-guest fanout: {}: {}",
                e["code"].as_str().unwrap_or("error"),
                e["message"].as_str().unwrap_or("")
            );
            return 1;
        }
        if let Some(a) = v.get("accepted") {
            let at_once = a["concurrent"].as_u64().unwrap_or(n);
            println!(
                "blink-guest fanout: {n} shards, {at_once} at once ({})",
                a["id"].as_str().unwrap_or("")
            );
            continue;
        }
        if let Some(done) = v.get("done") {
            return done["exitCode"].as_i64().unwrap_or(1) as i32;
        }
        let Some(shard) = v.get("shard").and_then(Value::as_u64).map(|s| s as usize) else {
            continue;
        };
        if shard == 0 || shard > n as usize {
            continue;
        }
        if let Some(d) = v.get("data").and_then(Value::as_str) {
            out[shard].extend(crate::sys::base64(d).unwrap_or_default());
        }
        if let Some(c) = v.get("close") {
            let how = match (c.get("exitCode").and_then(Value::as_i64), c.get("error")) {
                (_, Some(e)) => format!(
                    "error: {}",
                    e.as_str()
                        .map(String::from)
                        .unwrap_or_else(|| e.to_string())
                ),
                (Some(code), _) => format!("exit {code}"),
                _ => match c.get("signal") {
                    Some(s) => format!("signal {s}"),
                    None => "ended".into(),
                },
            };
            let secs = c
                .get("durationUs")
                .and_then(Value::as_u64)
                .map_or(String::new(), |u| format!(", {:.1} s", u as f64 / 1e6));
            let timed_out = if c.get("timedOut") == Some(&Value::Bool(true)) {
                ", timed out"
            } else {
                ""
            };
            let mut w = stdout.lock();
            let _ = writeln!(w, "::group::shard {shard}/{n} ({how}{secs}{timed_out})");
            let _ = w.write_all(&out[shard]);
            if !out[shard].ends_with(b"\n") && !out[shard].is_empty() {
                let _ = writeln!(w);
            }
            let _ = writeln!(w, "::endgroup::");
            let _ = w.flush();
            out[shard] = Vec::new();
        }
    }
    eprintln!("blink-guest fanout: the agent ended the fan-out before every shard finished");
    1
}

/// The process at the other end of a Unix socket (SO_PEERCRED), or 0.
fn peer_pid(fd: RawFd) -> i32 {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if r == 0 { cred.pid } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips() {
        for s in [
            &b""[..],
            b"a",
            b"ab",
            b"abc",
            b"abcd",
            b"Tests 412 passed\n",
        ] {
            assert_eq!(crate::sys::base64(&b64(s)).unwrap(), s);
        }
        assert_eq!(b64(b"ab"), "YWI=");
    }

    #[test]
    fn substitutes_shard_and_count() {
        let cmd = vec!["pnpm".into(), "test".into(), "--shard={i}/{n}".into()];
        assert_eq!(substitute(&cmd, 3, 8), ["pnpm", "test", "--shard=3/8"]);
    }

    #[test]
    fn parses_durations() {
        assert_eq!(duration_ms("30m"), Some(1_800_000));
        assert_eq!(duration_ms("90"), Some(90_000));
        assert_eq!(duration_ms("250ms"), Some(250));
        assert_eq!(duration_ms("2x"), None);
    }
}
