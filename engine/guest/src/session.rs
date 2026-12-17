//! Sessions (SPEC section 5.1): a process and the newest bytes of its output, numbered from 0 across both channels.
//! A session outlives the connection; any number of streams attach to it, each from its own offset.

use std::collections::VecDeque;
use std::fs::File;
use std::time::Instant;

/// Output kept for a session, as chunks in the order the process wrote them.
#[derive(Default, Clone)]
pub struct Ring {
    chunks: VecDeque<(u64, bool, Vec<u8>)>,
    /// Offset of the oldest kept byte.
    pub start: u64,
    /// Offset of the next byte the process writes.
    pub end: u64,
}

impl Ring {
    /// A ring that keeps nothing, its output counted to `end`.
    pub fn empty_at(end: u64) -> Ring {
        Ring {
            chunks: VecDeque::new(),
            start: end,
            end,
        }
    }

    pub fn kept(&self) -> usize {
        (self.end - self.start) as usize
    }

    pub fn push(&mut self, stderr: bool, data: Vec<u8>) {
        let n = data.len() as u64;
        if n == 0 {
            return;
        }
        // Merge small writes on the same channel, so a chatty process does not make one chunk per byte.
        if let Some((_, ch, last)) = self.chunks.back_mut()
            && *ch == stderr
            && last.len() + data.len() <= 64 << 10
        {
            last.extend_from_slice(&data);
        } else {
            self.chunks.push_back((self.end, stderr, data));
        }
        self.end += n;
    }

    /// Drops the oldest chunk; returns the bytes dropped.
    pub fn drop_oldest(&mut self) -> usize {
        let Some((_, _, d)) = self.chunks.pop_front() else {
            return 0;
        };
        self.start += d.len() as u64;
        d.len()
    }

    /// The bytes from `offset` within one chunk, at most `max`, and whether they are standard error.
    pub fn read_at(&self, offset: u64, max: usize) -> Option<(&[u8], bool)> {
        if offset >= self.end {
            return None;
        }
        let i = self
            .chunks
            .partition_point(|(o, _, d)| o + d.len() as u64 <= offset);
        let (o, stderr, d) = self.chunks.get(i)?;
        let from = (offset - o) as usize;
        let to = d.len().min(from + max);
        Some((&d[from..to], *stderr))
    }
}

pub struct Attach {
    pub stream: u32,
    /// The next offset this stream is sent.
    pub sent: u64,
    pub follow: bool,
    pub output: bool,
}

pub struct Session {
    pub id: String,
    pub pid: i32,
    pub cmd: Vec<String>,
    pub tag: Option<String>,
    pub labels: serde_json::Value,
    pub started: Instant,
    pub started_unix: i64,
    pub exited_unix: Option<i64>,
    /// Standard output, or a terminal's master side.
    pub out: Option<File>,
    pub err: Option<File>,
    pub stdin: Option<File>,
    pub stdin_pending: Vec<u8>,
    /// Input bytes accepted from each stream and not yet written, credited back in order as the pipe takes them.
    pub stdin_owed: VecDeque<(u32, usize)>,
    pub stdin_fin: bool,
    pub pty: bool,
    /// Output pipes taken out of epoll while the ring is full.
    pub paused: Vec<i32>,
    pub status: Option<i32>,
    pub ring: Ring,
    pub cap: usize,
    pub block_when_full: bool,
    pub dropped: u64,
    /// When `timeoutMs` ends the process; set to `None` once it has fired.
    pub deadline: Option<std::time::Instant>,
    /// When `leaderTimeoutMs` kills the session's own process alone, not its process group, as E2B's envd does at a
    /// Start's deadline (its children run on); set to `None` once it has fired.
    pub leader_deadline: Option<std::time::Instant>,
    pub timed_out: bool,
    pub attached: Vec<Attach>,
    /// The host acknowledged a close with this session's exit (it closed or reset the stream after it): the session
    /// can be forgotten once nothing is attached. Until then keep.rs keeps it for a host that reconnects.
    pub delivered: bool,
    /// When the host first acknowledged a close with the exit: a record of the session stays readable until
    /// `linger::WINDOW` after it.
    pub first_read: Option<Instant>,
    /// The API started it (`exec`, not a helper such as an archive): it leaves a record when it goes (linger.rs).
    pub record: bool,
}

impl Session {
    /// A session with no process behind it, for tests: `status` is its exit status, if it exited.
    #[cfg(test)]
    pub fn for_test(status: Option<i32>) -> Session {
        Session {
            id: "s".into(),
            pid: 1,
            cmd: vec![],
            tag: None,
            labels: serde_json::Value::Null,
            started: Instant::now(),
            started_unix: 0,
            exited_unix: status.map(|_| 0),
            out: None,
            err: None,
            stdin: None,
            stdin_pending: vec![],
            stdin_owed: VecDeque::new(),
            stdin_fin: false,
            pty: false,
            paused: vec![],
            status,
            ring: Ring::default(),
            cap: 1 << 20,
            block_when_full: false,
            dropped: 0,
            deadline: None,
            leader_deadline: None,
            timed_out: false,
            attached: vec![],
            delivered: false,
            first_read: None,
            record: false,
        }
    }

    pub fn finished(&self) -> bool {
        self.status.is_some() && self.out.is_none() && self.err.is_none()
    }

    pub fn result(&self) -> serde_json::Value {
        let mut r = serde_json::Map::new();
        if let Some(s) = self.status {
            if libc::WIFEXITED(s) {
                r.insert("exitCode".into(), libc::WEXITSTATUS(s).into());
            } else {
                r.insert("exitCode".into(), serde_json::Value::Null);
                r.insert("signal".into(), libc::WTERMSIG(s).into());
            }
        }
        r.insert(
            "durationUs".into(),
            (self.started.elapsed().as_micros() as u64).into(),
        );
        if self.dropped > 0 {
            r.insert("dropped".into(), self.dropped.into());
        }
        if self.timed_out {
            r.insert("timedOut".into(), true.into());
        }
        r.insert("end".into(), self.ring.end.into());
        serde_json::Value::Object(r)
    }

    pub fn line(&self) -> serde_json::Value {
        let mut v = serde_json::json!({
            "session": self.id, "pid": self.pid, "cmd": short_cmd(&self.cmd), "startedAt": self.started_unix,
            "end": self.ring.end, "attached": self.attached.len(), "pty": self.pty,
        });
        if let Some(t) = &self.tag {
            v["tag"] = t.clone().into();
        }
        if !self.labels.is_null() {
            v["labels"] = self.labels.clone();
        }
        if let Some(e) = self.exited_unix {
            v["exitedAt"] = e.into();
            if let serde_json::Value::Object(r) = self.result() {
                for (k, val) in r {
                    if k == "exitCode" || k == "signal" {
                        v[k] = val;
                    }
                }
            }
        }
        v
    }
}

/// Bytes a `session.list` line's `cmd` takes as JSON, brackets, quotes, commas and escapes included; a longer command
/// is cut on a character and ends with "…". The host keeps each command it ran as it sent it, so the list stays small
/// whatever the commands are.
pub const LINE_CMD_MAX: usize = 4 << 10;

/// The command as a `session.list` line carries it: arguments while their JSON fits in `LINE_CMD_MAX` bytes, then the
/// part of the next one that fits, marked "…".
pub fn short_cmd(cmd: &[String]) -> Vec<String> {
    const MARK: &str = "…";
    // `[` and `]`; each argument then takes its quotes, its escaped characters and a comma (one too many, never short).
    let mut room = LINE_CMD_MAX - 2;
    let mut out = Vec::new();
    for a in cmd {
        let cost = 3 + a.chars().map(json_len).sum::<usize>();
        if cost <= room {
            room -= cost;
            out.push(a.clone());
            continue;
        }
        let mut used = 3 + MARK.len();
        let mut end = 0;
        for (i, c) in a.char_indices() {
            if used + json_len(c) > room {
                break;
            }
            used += json_len(c);
            end = i + c.len_utf8();
        }
        if used <= room {
            out.push(format!("{}{MARK}", &a[..end]));
        }
        break;
    }
    out
}

/// Bytes one character takes in a JSON string, as serde_json writes it.
fn json_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

/// Session IDs are 1–64 bytes of letters, digits, '.', '_' and '-'.
pub fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::{LINE_CMD_MAX, Ring, short_cmd};

    #[test]
    fn a_line_cuts_a_long_command_on_a_character() {
        let short = vec!["ls".to_string(), "-l".to_string()];
        assert_eq!(short_cmd(&short), short);
        let long = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "é".repeat(LINE_CMD_MAX),
        ];
        let cut = short_cmd(&long);
        assert_eq!(cut.len(), 3);
        assert!(cut[2].ends_with("é…"));
        assert!(serde_json::to_string(&cut).unwrap().len() <= LINE_CMD_MAX);
    }

    /// Review of PR 916: the bound is the JSON the line carries, so empty arguments and escaped characters count too.
    #[test]
    fn a_line_bounds_the_commands_json() {
        let mut empties = vec!["/bin/true".to_string()];
        empties.extend(std::iter::repeat_n(String::new(), 8000));
        let escaped = vec!["printf".to_string(), "\"\\\n\u{1}".repeat(2000)];
        for cmd in [empties, escaped] {
            let cut = short_cmd(&cmd);
            let json = serde_json::to_string(&cut).unwrap();
            assert!(json.len() <= LINE_CMD_MAX, "{} bytes of JSON", json.len());
            assert!(cut.len() < cmd.len() || cut.last().unwrap().ends_with('…'));
            assert_eq!(cut[0], cmd[0]);
        }
    }

    #[test]
    fn ring_numbers_bytes_across_channels_and_drops_oldest() {
        let mut r = Ring::default();
        r.push(false, b"hello ".to_vec());
        r.push(true, b"oops".to_vec());
        r.push(false, b"world".to_vec());
        assert_eq!(r.end, 15);
        assert_eq!(r.read_at(0, 100), Some((&b"hello "[..], false)));
        assert_eq!(r.read_at(6, 2), Some((&b"oo"[..], true)));
        assert_eq!(r.read_at(10, 100), Some((&b"world"[..], false)));
        assert_eq!(r.read_at(15, 100), None);
        assert_eq!(r.drop_oldest(), 6);
        assert_eq!(r.start, 6);
        assert_eq!(r.kept(), 9);
    }
}
