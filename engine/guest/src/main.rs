//! blink-guest: the agent inside each microVM. It serves mux v1 (engine/mux/SPEC.md) on vsock port 10790 from one
//! thread and one epoll loop, so an idle agent sleeps in a single system call and a command touches few new pages.
//!
//! It serves sessions (`exec` with pipes or a terminal, `attach`, `signal`, `resize`, `session.list`,
//! `session.release`), `fs.read`, `fs.write`, `fs.stat` and the `sys.*` controls; other operations are refused with
//! `unknown_op` until they land. As the first process it reaps every child, orphans included.

mod fanout;
mod fsops;
mod idle;
mod keep;
mod linger;
mod port;
mod session;
mod sys;

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, IntoRawFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Instant;

use mux::conn::{Action, Conn, Role};
use mux::frame::{self, FIN, REPLY, STDERR, Type};
use serde_json::{Map, Value, json};

const PORT: u32 = 10790;
const IN: u32 = libc::EPOLLIN as u32;
const OUT: u32 = libc::EPOLLOUT as u32;
/// Largest data frame the agent sends; the output buffer stops growing past `OUT_HIGH`.
const CHUNK: usize = 1 << 20;
const OUT_HIGH: usize = 4 << 20;
const REPORT_ORDER: &str = "/sys/module/page_reporting/parameters/page_reporting_order";

enum FdRole {
    Listener,
    Signals,
    Conn,
    Pipe {
        session: u64,
        stderr: bool,
    },
    Stdin {
        session: u64,
    },
    IdleTimer,
    DeadlineTimer,
    KeepTimer,
    LingerTimer,
    AwakeDir,
    Watch {
        stream: u32,
    },
    /// Every 2 s while a recursive watch runs: each one's path must still name the folder it watches.
    WatchCheck,
    Port {
        stream: u32,
    },
    FanoutListener,
    FanoutClient,
}

/// A `sys.idle` subscription (SPEC section 5.5).
struct IdleWatch {
    stream: u32,
    quiet_ms: u64,
    cpu_percent: f64,
    floor_ns: i64,
    /// None until the first report; then whether the last report said idle.
    idle: Option<bool>,
    cpu_at: (u64, u64),
    armed: bool,
    reason: &'static str,
}

struct ReadOp {
    file: File,
    left: u64,
    sent: u64,
}

struct WriteOp {
    file: File,
    /// An atomic write's copy: put into place, or removed, by name within the folder opened for it.
    tmp: Option<Staged>,
    bytes: u64,
    /// The write's user: its atomic copy goes into place as that user, as it was made.
    user: Option<sys::User>,
}

/// An atomic write's copy and its destination, as names within one folder held open from the start: the check that the
/// copy is the stream's own, the rename into place and a removal all act in that folder, whatever its path names later.
struct Staged {
    dir: std::os::fd::OwnedFd,
    name: std::ffi::CString,
    dest: std::ffi::CString,
}

impl Staged {
    /// Whether the folder's entry `name` is still the file this stream wrote (not followed if a link).
    fn holds(&self, file: &File) -> bool {
        use std::os::fd::AsRawFd;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let Ok(m) = file.metadata() else { return false };
        let found = unsafe {
            libc::fstatat(
                self.dir.as_raw_fd(),
                self.name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        found == 0 && st.st_dev as u64 == m.dev() && st.st_ino as u64 == m.ino()
    }

    /// Gives the copy the owner of the regular file it replaces now (not followed if a link), just before it goes into
    /// place: an overwrite by the agent keeps a file its user's, the one there at publication. The copy's mode is put
    /// back after, since the kernel clears set-ID bits on any chown. Nothing when there is no such file.
    fn keep_owner(&self, file: &File) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let found = unsafe {
            libc::fstatat(
                self.dir.as_raw_fd(),
                self.dest.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if found != 0 || st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Ok(());
        }
        let mode = file.metadata()?.permissions().mode() & 0o7777;
        std::os::unix::fs::fchown(file, Some(st.st_uid), Some(st.st_gid))?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))
    }

    fn publish(&self) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let d = self.dir.as_raw_fd();
        if unsafe { libc::renameat(d, self.name.as_ptr(), d, self.dest.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn remove(&self) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        if unsafe { libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Opens `dir` and makes a new copy in it for an atomic write to `base`: a name of its own (never `base`), made only if
/// nothing has it and never through a link (O_EXCL, O_NOFOLLOW); a leftover under the first name gets a second.
fn stage(dir: &str, base: &str, stream: u32, mode: u32) -> io::Result<(File, Staged)> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let cdir =
        std::ffi::CString::new(dir).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let raw = unsafe {
        libc::open(
            cdir.as_ptr(),
            // Search permission is all a folder needs to hold a write: O_PATH asks for no more.
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let dirfd = unsafe { OwnedFd::from_raw_fd(raw) };
    let dest =
        std::ffi::CString::new(base).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let pid = std::process::id();
    for cand in [
        format!(".blink-write-{stream}-{pid}"),
        format!(".blink-write-{stream}-{pid}-{nanos}"),
    ] {
        let cand = if cand == base {
            format!("{cand}~")
        } else {
            cand
        };
        let name = std::ffi::CString::new(cand)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let fd = unsafe {
            libc::openat(
                dirfd.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if fd >= 0 {
            let file = unsafe { File::from_raw_fd(fd) };
            return Ok((
                file,
                Staged {
                    dir: dirfd,
                    name,
                    dest,
                },
            ));
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
    }
    Err(io::Error::from(io::ErrorKind::AlreadyExists))
}

/// The `user` of an exec, a file write or a mkdir: a name or a number from the guest's /etc/passwd. None when the
/// call names none; an error message when it names one that is not a user.
pub(crate) fn user_of(args: &Map<String, Value>) -> Result<Option<sys::User>, String> {
    let spec = match args.get("user") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(_) => return Err("user is a name or a number".into()),
    };
    // A name is a line of /etc/passwd's first field: a long one is no user, and is never echoed whole.
    if spec.len() > 256 {
        return Err("user is longer than 256 bytes".into());
    }
    sys::lookup_user(&spec)
        .map(Some)
        .ok_or_else(|| format!("unknown user {spec}"))
}

enum Op {
    Idle,
    /// An `exec` or `attach` stream: an attachment to this session.
    Attach(u64),
    Read(ReadOp),
    Write(WriteOp),
    /// A streaming answer already in hand (a listing): sent within the window, then FIN and `result`.
    Bytes {
        data: Vec<u8>,
        pos: usize,
        result: Value,
    },
    /// An `attach` to a record of an exited command (linger.rs): the record's output from `pos`, read from the record
    /// as the window allows (the read holds no output of its own), then the close with its result.
    Replay {
        serial: u64,
        pos: u64,
    },
    Watch(fsops::Watch),
    Port(port::Port),
    /// A `sys.events` stream: NDJSON lines waiting for window.
    Events(Vec<u8>),
    /// A `fanout.shard` stream from the host, for this shard (SPEC section 5.6).
    FanoutShard(u32),
}

struct Link {
    fd: RawFd,
    conn: Conn,
    rbuf: Vec<u8>,
    wbuf: Vec<u8>,
    wpos: usize,
    ops: HashMap<u32, Op>,
    reading: HashSet<u32>,
    /// Streams this side closed with a session's exit, by session: the host's close or reset of one acknowledges it.
    exit_closes: HashMap<u32, u64>,
    /// In-hand answers (`Op::Bytes`, `Op::Replay`) that found no room to send: any frame from the host can return
    /// credit, on their stream or, past the connection's 64 MiB outstanding, on another, so each frame wakes them.
    starved: HashSet<u32>,
}

struct Agent {
    ep: sys::Epoll,
    fds: HashMap<RawFd, FdRole>,
    link: Option<Link>,
    sessions: HashMap<u64, session::Session>,
    names: HashMap<String, u64>,
    next_session: u64,
    pid_session: HashMap<i32, u64>,
    /// Exited sessions, oldest first; past 256 the oldest is forgotten.
    exited: VecDeque<u64>,
    /// Bytes held in every session's ring: at most 64 MiB per VM.
    rings_total: usize,
    /// One read buffer for process output, allocated once so a command touches no new agent pages.
    scratch: Vec<u8>,
    env: Vec<(String, String)>,
    cwd: String,
    /// An explicit image WORKDIR or sys.clone cwd wins even when it names /.
    workdir_set: bool,
    generation: u64,
    boot: String,
    started: Instant,
    timer: RawFd,
    /// One timer for every session's `timeoutMs`, armed for the earliest deadline.
    deadline_timer: RawFd,
    /// The host is about to stop the VM. An overdue timer at wake waits briefly for
    /// the host's clock RPC, which knows how long the owner paused it.
    deadline_pause: Option<Instant>,
    deadline_grace: Option<Instant>,
    /// Exited sessions kept until the host acknowledges their exit, and their 5-second tick (keep.rs).
    kept: keep::Kept,
    keep_timer: RawFd,
    keep_armed: bool,
    /// Records of exited commands the host has read, for other readers, and the timer for the next one's end
    /// (linger.rs).
    lingering: linger::Lingering,
    linger_timer: RawFd,
    /// The recursive watches' root check (FdRole::WatchCheck), armed while one runs; never pushed back once armed.
    pub(crate) watch_check: RawFd,
    pub(crate) watch_check_armed: bool,

    /// Sessions forgotten before the host read their exit, oldest first (at most `FORGOTTEN_MAX`).
    forgotten: VecDeque<String>,
    forgotten_names: HashSet<String>,
    watch: Option<IdleWatch>,
    last_activity: Instant,
    /// The kernel's free-page reporting order while `sys.reclaim` has lowered it.
    report_order: Option<String>,
    /// The root filesystem while `sys.quiesce` holds it frozen.
    frozen: Option<File>,
    /// While `sys.quiesce` for a fan-out holds the cgroups /etc/odr/shard-stop lists (the job's runner) frozen.
    procs_frozen: bool,
    /// Set when a cgroup freeze attempt touched cgroups and failed, or a thaw failed, so `sys.thaw` retries thawing.
    procs_dirty: bool,
    /// Fan-out inside a job (SPEC section 5.6).
    fanout: fanout::State,
    /// Fields `exec` adds to its reply (a `fanout.run` names its shard).
    exec_reply_extra: Option<Value>,
    /// Ports whose server answered only on `::1` lately, so `port.connect` dials that family first (port.rs).
    port_families: port::Families,
}

/// Bytes all sessions' rings may hold together (SPEC section 5.1).
const RINGS_MAX: usize = 64 << 20;
/// Names of sessions forgotten before the host read their exit, remembered so an exec sent again is refused.
const FORGOTTEN_MAX: usize = 4096;

/// The init enters the image's WORKDIR but does not export it. Read its marker once, without
/// evaluating shell text. If an existing file cannot be read, keep the init's choice.
fn image_workdir_set(path: impl AsRef<std::path::Path>) -> bool {
    use std::io::Read;
    let file = match File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) => return e.kind() != io::ErrorKind::NotFound,
    };
    let mut text = String::new();
    file.take(1 << 20).read_to_string(&mut text).is_err()
        || text.len() == 1 << 20
        || text
            .lines()
            .any(|line| line.starts_with("ODR_IMAGE_WORKDIR="))
}

impl Agent {
    fn new() -> Agent {
        Agent {
            ep: sys::Epoll::new().expect("epoll"),
            fds: HashMap::new(),
            link: None,
            sessions: HashMap::new(),
            names: HashMap::new(),
            next_session: 0,
            pid_session: HashMap::new(),
            exited: VecDeque::new(),
            rings_total: 0,
            scratch: Vec::new(),
            env: Vec::new(),
            // The sandbox's default directory: the one odr-guest names when it starts the agent again (BLINK_GUEST_DIR,
            // issue 1299), else the one the init started it in: the image's WORKDIR for a team's own template, else /.
            cwd: std::env::var("BLINK_GUEST_DIR")
                .ok()
                .filter(|d| !d.is_empty())
                .or_else(|| {
                    std::env::current_dir()
                        .ok()
                        .and_then(|p| p.into_os_string().into_string().ok())
                })
                .unwrap_or_else(|| "/".into()),
            workdir_set: image_workdir_set("/etc/odr/image.env"),
            generation: 0,
            // This agent's run: the kernel's boot and the agent's pid, so a host reconnecting after the agent was
            // started again (issue 1299) ends its streams instead of resuming them on an agent that never had them.
            boot: format!("{}/{}", sys::boot_id(), std::process::id()),
            started: Instant::now(),
            timer: sys::timerfd().expect("timerfd"),
            deadline_timer: sys::timerfd().expect("timerfd"),
            deadline_pause: None,
            deadline_grace: None,
            kept: keep::Kept::default(),
            forgotten: VecDeque::new(),
            forgotten_names: HashSet::new(),
            keep_timer: sys::timerfd().expect("timerfd"),
            lingering: linger::Lingering::default(),
            linger_timer: sys::timerfd().expect("timerfd"),
            watch_check: sys::timerfd().expect("timerfd"),
            watch_check_armed: false,

            keep_armed: false,
            watch: None,
            last_activity: Instant::now(),
            report_order: None,
            frozen: None,
            procs_frozen: false,
            procs_dirty: false,
            fanout: fanout::State::default(),
            exec_reply_extra: None,
            port_families: port::Families::default(),
        }
    }
}

/// Gives this agent, and so every command it starts, the supplementary groups a team's image gives its user
/// (`/etc/odr/groups`, comma-separated gids, written by template-rootfs.sh), as a machine's container runtime does.
/// A team's own image (its init read `/etc/odr/image.env`) always has the list; one the agent cannot read or install
/// stops it, so the template is never ready rather than running with other groups.
fn apply_image_groups() {
    if std::fs::metadata("/etc/odr/image.env").is_err() {
        return;
    }
    let Some(gids) = std::fs::read_to_string("/etc/odr/groups")
        .ok()
        .and_then(|text| parse_image_groups(&text))
    else {
        std::process::exit(1);
    };
    // SAFETY: gids is a valid slice of gid_t for the length given.
    if unsafe { libc::setgroups(gids.len() as _, gids.as_ptr()) } != 0 {
        std::process::exit(1);
    }
}

/// The list as template-rootfs.sh writes it: one line of gids in canonical form (no sign, no leading zero, below
/// 2^32 - 1), comma-separated, sorted and unique, starting with 0 (the primary group). Anything else is no list.
fn parse_image_groups(text: &str) -> Option<Vec<libc::gid_t>> {
    let mut gids = Vec::new();
    for f in text.strip_suffix('\n').unwrap_or(text).split(',') {
        if f.is_empty()
            || (f.len() > 1 && f.starts_with('0'))
            || !f.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        match f.parse::<libc::gid_t>() {
            Ok(g) if g != libc::gid_t::MAX && gids.last().map_or(g == 0, |&p| g > p) => {
                gids.push(g)
            }
            _ => return None,
        }
    }
    Some(gids)
}

/// The PATH a command gets when this agent has none of its own: an init that exports none (the built-in template's)
/// starts the agent without one, and a script run through `#!/usr/bin/env node` (npm, npx) then finds no node. E2B's
/// envd and a login shell give their commands this one.
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Gives cmd DEFAULT_PATH when the agent's own environment (`inherited`) has no PATH. It is set first, so the sandbox's
/// and the request's env, applied after, may still set another; it also sets where cmd's program is looked up.
fn default_path(cmd: &mut Command, inherited: Option<std::ffi::OsString>) {
    if inherited.is_none() {
        cmd.env("PATH", DEFAULT_PATH);
    }
}

/// The shell `exec` with `login: true` runs a string command in, as a login terminal does (`/bin/bash -l -c`). An
/// image without it offers no `exec.login` and refuses `login` (login_unsupported), never running it in `/bin/sh`.
const LOGIN_SHELL: &str = "/bin/bash";

/// Put before a login command's string, inside the same `-c` argument (no bytes on the wire): the PATH the command was
/// given (BLINKVM_RUN_PATH, from the sandbox's and the request's env) comes back after the directories the login
/// profile added, as a Debian-style `/etc/profile` resets PATH. The same text as the SDK's own login-bash wrapper
/// (`LOGIN_BASH_KEEP_PATH` in sdk/typescript/src/sandbox.ts), so a command sees the same PATH either way; it forks
/// nothing and leaves no variable of its own set.
const LOGIN_KEEP_PATH: &str = r#"if [ -n "${BLINKVM_RUN_PATH-}" ] && [ "$PATH" != "$BLINKVM_RUN_PATH" ]; then _blinkvm_r="$PATH:"; _blinkvm_p=; while [ -n "$_blinkvm_r" ]; do _blinkvm_d="${_blinkvm_r%%:*}"; _blinkvm_r="${_blinkvm_r#*:}"; case ":$BLINKVM_RUN_PATH:" in *":$_blinkvm_d:"*) ;; *) _blinkvm_p="$_blinkvm_p${_blinkvm_p:+:}$_blinkvm_d" ;; esac; done; PATH="$_blinkvm_p${_blinkvm_p:+:}$BLINKVM_RUN_PATH"; unset _blinkvm_r _blinkvm_p _blinkvm_d; fi; unset BLINKVM_RUN_PATH; "#;

/// What a login command runs (`spawn`) and what the process list shows for it (`shown`, `/bin/bash -l -c <cmd>`). A guest
/// without bash neither offers `exec.login` nor runs one (login_unsupported).
fn login_argv(cmd: &str) -> (Vec<String>, Vec<String>) {
    (
        vec![
            LOGIN_SHELL.into(),
            "-l".into(),
            "-c".into(),
            format!("{LOGIN_KEEP_PATH}{cmd}"),
        ],
        vec![LOGIN_SHELL.into(), "-l".into(), "-c".into(), cmd.into()],
    )
}

/// Whether this guest runs `login: true` commands: only with bash in the image (`exec.login` in its hello).
fn runs_login() -> bool {
    std::path::Path::new(LOGIN_SHELL).exists()
}

/// The PATH a command starts with: the request's env, else the sandbox's, else the agent's own, else DEFAULT_PATH (none
/// with `clearEnv` and no PATH given).
fn run_path(
    request: Option<&Map<String, Value>>,
    sandbox: &[(String, String)],
    inherited: Option<std::ffi::OsString>,
    clear_env: bool,
) -> Option<String> {
    if let Some(p) = request.and_then(|e| e.get("PATH")).and_then(Value::as_str) {
        return Some(p.to_string());
    }
    // The sandbox's env is applied in order, so its last PATH is the one a command gets.
    if let Some((_, p)) = sandbox.iter().rev().find(|(k, _)| k == "PATH") {
        return Some(p.clone());
    }
    if clear_env {
        return None;
    }
    Some(inherited.map_or_else(
        || DEFAULT_PATH.to_string(),
        |p| p.to_string_lossy().into_owned(),
    ))
}

fn main() {
    let mut a = Agent::new();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("awake") {
        std::process::exit(idle::awake_command(&args[1..]));
    }
    if args.first().map(String::as_str) == Some("fanout") {
        std::process::exit(fanout::client(&args[1..]));
    }
    // The agent took the directory the init started it in as the sandbox's default (Agent::new); it then leaves it,
    // so a sweep that ends the processes in the user's directories (a `kill` of every process whose cwd is under
    // /home/user) never ends the agent with them (issue 1299). Its sessions still start in that default.
    let _ = std::env::set_current_dir("/");
    // Its sessions take the default from the agent, never this variable.
    unsafe { std::env::remove_var("BLINK_GUEST_DIR") };
    apply_image_groups();
    sys::mount_cgroup2();
    sys::resolve_hostname();
    sys::raise_fd_limit(1 << 16);
    idle::mark_self();
    a.watch(a.timer, IN, FdRole::IdleTimer);
    a.watch(a.deadline_timer, IN, FdRole::DeadlineTimer);
    a.watch(a.keep_timer, IN, FdRole::KeepTimer);
    a.watch(a.linger_timer, IN, FdRole::LingerTimer);
    a.watch(a.watch_check, IN, FdRole::WatchCheck);
    let _ = std::fs::create_dir_all(idle::AWAKE_DIR);
    let _ = std::fs::set_permissions(
        idle::AWAKE_DIR,
        std::os::unix::fs::PermissionsExt::from_mode(0o1777),
    );
    if let Ok(fd) = sys::inotify_dir(idle::AWAKE_DIR) {
        a.watch(fd, IN, FdRole::AwakeDir);
    }
    let sig = sys::sigchld_fd().expect("signalfd");
    a.watch(sig, IN, FdRole::Signals);
    let listener = sys::vsock_listen(PORT).expect("vsock listen");
    a.watch(listener, IN, FdRole::Listener);
    if let Some(l) = fanout::listen() {
        a.watch(l.as_raw_fd(), IN, FdRole::FanoutListener);
        a.fanout.listener = Some(l);
    }
    let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; 64];
    loop {
        let n = a.ep.wait(&mut events, -1);
        for ev in &events[..n] {
            let (fd, bits) = (ev.u64 as RawFd, ev.events);
            a.event(fd, bits);
        }
        a.pump();
        a.flush();
    }
}

impl Agent {
    fn watch(&mut self, fd: RawFd, events: u32, role: FdRole) {
        let _ = self.ep.add(fd, events);
        self.fds.insert(fd, role);
    }

    fn unwatch(&mut self, fd: RawFd) {
        self.ep.delete(fd);
        self.fds.remove(&fd);
    }

    fn event(&mut self, fd: RawFd, bits: u32) {
        match self.fds.get(&fd) {
            Some(FdRole::Listener) => {
                while let Ok(c) = sys::accept(fd) {
                    self.connect(c);
                }
            }
            Some(FdRole::Signals) => {
                sys::drain_signalfd(fd);
                while let Some((pid, status)) = sys::reap() {
                    if let Some(key) = self.pid_session.remove(&pid) {
                        if let Some(s) = self.sessions.get_mut(&key) {
                            s.status = Some(status);
                            s.exited_unix = Some(idle::unix_nano_now());
                            let mut ev = json!({"type": "session.exit", "session": s.id});
                            if libc::WIFEXITED(status) {
                                ev["exitCode"] = libc::WEXITSTATUS(status).into();
                            } else {
                                ev["signal"] = libc::WTERMSIG(status).into();
                            }
                            self.push_event(ev);
                        }
                        self.exited.push_back(key);
                        self.deliver(key);
                        self.forget_old_sessions();
                    }
                }
            }
            Some(FdRole::Conn) => {
                if bits & OUT != 0 {
                    self.flush();
                }
                if bits & (IN | libc::EPOLLHUP as u32 | libc::EPOLLERR as u32) != 0 {
                    self.read_conn();
                }
            }
            Some(&FdRole::Pipe { session, stderr }) => self.read_output(fd, session, stderr),
            Some(&FdRole::Stdin { session }) => self.write_stdin(session),
            Some(FdRole::IdleTimer) => {
                sys::drain(fd);
                self.check_idle();
            }
            Some(FdRole::DeadlineTimer) => {
                sys::drain(fd);
                self.check_deadlines();
            }
            Some(FdRole::KeepTimer) => {
                // Missed periods never fire as a burst: the wakeup reports how many passed, and keep.rs treats more
                // than two as a jump.
                let periods = sys::timer_read(fd);
                for key in self.kept.tick(periods) {
                    if self
                        .sessions
                        .get(&key)
                        .is_some_and(|s| s.attached.is_empty())
                    {
                        self.forget_unread(key);
                    }
                }
                self.arm_keep();
            }
            Some(FdRole::LingerTimer) => {
                sys::drain(fd);
                self.expire_lingering(Instant::now());
            }
            Some(FdRole::WatchCheck) => {
                sys::drain(fd);
                self.watch_check_armed = false;
                self.check_watch_roots();
            }
            Some(FdRole::AwakeDir) => {
                sys::drain(fd);
                self.awake_changed();
            }
            Some(&FdRole::Watch { stream }) => self.watch_event(fd, stream),
            Some(&FdRole::Port { stream }) => self.port_event(fd, stream, bits),
            Some(FdRole::FanoutListener) => self.fanout_accept(),
            Some(FdRole::FanoutClient) => self.fanout_client_event(fd),
            None => {}
        }
    }

    // ---- connection ---------------------------------------------------------------------------------------------

    fn connect(&mut self, fd: RawFd) {
        self.lose_link();
        self.watch(fd, IN, FdRole::Conn);
        self.link = Some(Link {
            fd,
            conn: Conn::new(Role::Guest),
            rbuf: Vec::with_capacity(64 << 10),
            wbuf: Vec::new(),
            wpos: 0,
            ops: HashMap::new(),
            reading: HashSet::new(),
            exit_closes: HashMap::new(),
            starved: HashSet::new(),
        });
        self.kept.connected();
        self.arm_keep();
        let hello = json!({
            "mux": 1, "role": "guest", "agent": concat!("blink-guest/", env!("CARGO_PKG_VERSION")),
            "boot": self.boot, "generation": self.generation, "sessions": self.sessions.len(),
            "features": if runs_login() { vec!["exec.login", "exec.pause"] } else { vec!["exec.pause"] },
            "ops": ["exec", "attach", "signal", "resize", "session.list", "session.release", "proc.list", "fs.read", "fs.write", "fs.stat", "fs.list", "fs.mkdir", "fs.remove", "fs.move", "fs.watch", "fs.symlink", "fs.archive.read", "fs.archive.write", "port.connect", "sys.clone", "sys.time", "sys.env", "sys.info", "sys.metrics", "sys.sync", "sys.quiesce", "sys.thaw", "sys.idle", "sys.reclaim", "sys.shutdown", "sys.events", "fanout.run", "fanout.shard", "fanout.reply"],
        });
        self.send(0, Type::Open, 0, hello.to_string().as_bytes());
    }

    /// The connection is gone: free its streams. Sessions and their processes keep running and keep their output for
    /// a re-attach; unfinished atomic writes are removed.
    fn lose_link(&mut self) {
        let Some(link) = self.link.take() else { return };
        self.kept.disconnected();
        self.arm_keep();
        self.unwatch(link.fd);
        unsafe { libc::close(link.fd) };
        for (stream, op) in link.ops {
            self.drop_op(stream, op, false);
        }
    }

    fn drop_op(&mut self, stream: u32, op: Op, kill: bool) {
        match op {
            Op::Attach(key) => {
                // The stream ends; the session and its process keep going unless the host reset the stream.
                if let Some(s) = self.sessions.get_mut(&key) {
                    s.attached.retain(|a| a.stream != stream);
                    if kill && s.status.is_none() {
                        unsafe { libc::kill(-s.pid, libc::SIGKILL) };
                    }
                }
                self.deliver(key);
            }
            Op::Write(w) => {
                if let Some(tmp) = &w.tmp
                    && tmp.holds(&w.file)
                {
                    let _ = sys::as_user(w.user.as_ref(), || tmp.remove());
                }
            }
            Op::Read(_)
            | Op::Bytes { .. }
            | Op::Replay { .. }
            | Op::Events(_)
            | Op::FanoutShard(_) => {}
            Op::Watch(w) => {
                self.unwatch(w.fd);
                unsafe { libc::close(w.fd) };
                if w.root_fd >= 0 {
                    unsafe { libc::close(w.root_fd) };
                }
            }
            Op::Port(p) => self.unwatch(p.sock.as_raw_fd()),
            Op::Idle => {
                self.watch = None;
                sys::timer_disarm(self.timer);
            }
        }
    }

    fn send(&mut self, stream: u32, ty: Type, flags: u8, payload: &[u8]) {
        let Some(l) = self.link.as_mut() else { return };
        let at = l.wbuf.len();
        frame::encode(&mut l.wbuf, stream, ty, flags, payload);
        let (f, _) = frame::parse(&l.wbuf[at..]).unwrap().unwrap();
        l.conn.sent(&f);
    }

    fn reset(&mut self, stream: u32, code: &str, message: &str) {
        let body = json!({"code": code, "message": message}).to_string();
        self.send(stream, Type::Reset, 0, body.as_bytes());
        if let Some(op) = self.link.as_mut().and_then(|l| l.ops.remove(&stream)) {
            self.drop_op(stream, op, true);
        }
        // The stream gone frees the connection credit it held.
        self.retry_owed_watches(stream);
    }

    fn reset_io(&mut self, stream: u32, e: &io::Error) {
        self.reset(stream, io_code(e), &e.to_string());
    }

    /// An error opening a path the caller named: one that cannot resolve (a loop of links) is the caller's mistake.
    fn reset_caller_path(&mut self, stream: u32, e: &io::Error) {
        self.reset(stream, caller_path_code(e), &e.to_string());
    }

    fn close(&mut self, stream: u32, result: Value) {
        self.send(stream, Type::Close, 0, result.to_string().as_bytes());
    }

    fn flush(&mut self) {
        let Some(l) = self.link.as_mut() else { return };
        while l.wpos < l.wbuf.len() {
            let n = unsafe {
                libc::write(
                    l.fd,
                    l.wbuf[l.wpos..].as_ptr().cast(),
                    l.wbuf.len() - l.wpos,
                )
            };
            if n <= 0 {
                break;
            }
            l.wpos += n as usize;
        }
        if l.wpos == l.wbuf.len() {
            l.wbuf.clear();
            l.wpos = 0;
            self.ep.modify(l.fd, IN);
        } else {
            if l.wpos > OUT_HIGH {
                l.wbuf.drain(..l.wpos);
                l.wpos = 0;
            }
            self.ep.modify(l.fd, IN | OUT);
        }
    }

    fn read_conn(&mut self) {
        loop {
            let Some(l) = self.link.as_mut() else { return };
            // Read straight into the buffer's spare room; it grows only while large frames are in flight.
            let want = if l.rbuf.len() < frame::HEADER {
                64 << 10
            } else {
                (1 << 20) + frame::HEADER
            };
            l.rbuf.reserve(want);
            let spare = l.rbuf.capacity() - l.rbuf.len();
            let at = l.rbuf.len();
            let n = unsafe { libc::read(l.fd, l.rbuf.as_mut_ptr().add(at).cast(), spare) };
            if n == 0 || (n < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EAGAIN))
            {
                self.lose_link();
                return;
            }
            if n < 0 {
                return;
            }
            unsafe { l.rbuf.set_len(at + n as usize) };
            if !self.parse_frames() {
                return;
            }
        }
    }

    /// Handles every whole frame in the read buffer. Returns false when the connection ended.
    fn parse_frames(&mut self) -> bool {
        // The buffer is taken out of the link while its frames are handled, so payloads are used in place.
        let Some(l) = self.link.as_mut() else {
            return false;
        };
        let buf = std::mem::take(&mut l.rbuf);
        let mut at = 0;
        let mut alive = true;
        loop {
            let Some(l) = self.link.as_mut() else {
                alive = false;
                break;
            };
            match frame::parse(&buf[at..]) {
                Ok(None) => break,
                Err(e) => {
                    self.fail(e.code());
                    alive = false;
                    break;
                }
                Ok(Some((f, used))) => {
                    at += used;
                    match l.conn.recv(&f) {
                        Err(e) => {
                            self.fail(e.code());
                            alive = false;
                            break;
                        }
                        Ok(a) => self.frame(f.stream, f.ty, f.flags, f.payload, a),
                    }
                }
            }
        }
        if let Some(l) = self.link.as_mut() {
            let mut buf = buf;
            buf.drain(..at);
            l.rbuf = buf;
        }
        alive
    }

    fn fail(&mut self, code: &str) {
        let body = json!({"code": code, "message": ""}).to_string();
        self.send(0, Type::Reset, 0, body.as_bytes());
        self.flush();
        self.lose_link();
    }

    fn frame(&mut self, stream: u32, ty: Type, flags: u8, payload: &[u8], action: Option<Action>) {
        self.frame_inner(stream, ty, flags, payload, action);
        // Any frame can free connection credit (a window, a reset, a close handshake that removed a stream): a watch
        // that owes its reader an overflow line tries again, and an in-hand answer that had no room is pumped again.
        self.retry_owed_watches(0);
        if let Some(l) = self.link.as_mut()
            && !l.starved.is_empty()
        {
            let starved: Vec<u32> = l.starved.drain().collect();
            l.reading.extend(starved);
        }
    }

    fn frame_inner(
        &mut self,
        stream: u32,
        ty: Type,
        flags: u8,
        payload: &[u8],
        action: Option<Action>,
    ) {
        match action {
            Some(Action::Reset { stream, code }) => return self.reset(stream, code, "refused"),
            Some(Action::Pong(p)) => return self.send(0, Type::Ping, frame::ACK, &p),
            Some(Action::Closed(_)) => return self.lose_link(),
            Some(Action::Close(id)) => {
                // The host closed first: an exec or attach stream detaches (its process keeps running), anything
                // else ends.
                let mut result = json!({});
                if let Some(Op::FanoutShard(shard)) =
                    self.link.as_ref().and_then(|l| l.ops.get(&id))
                {
                    let shard = *shard;
                    if let Some(l) = self.link.as_mut() {
                        l.ops.remove(&id);
                    }
                    self.fanout_shard_closed(shard, payload);
                    return self.close(id, result);
                }
                if let Some(op) = self.link.as_mut().and_then(|l| l.ops.remove(&id)) {
                    if let Op::Attach(key) = op
                        && let Some(s) = self.sessions.get(&key)
                    {
                        let sent = s
                            .attached
                            .iter()
                            .find(|a| a.stream == id)
                            .map_or(0, |a| a.sent);
                        result = json!({"session": s.id, "offset": sent});
                    }
                    self.drop_op(id, op, false);
                }
                return self.close(id, result);
            }
            None => {}
        }
        if stream == 0 {
            return;
        }
        match ty {
            Type::Open if flags & REPLY == 0 => self.open(stream, payload),
            Type::Data => self.data(stream, flags, payload),
            Type::Window => {
                // Credit back on any stream frees the connection's shared window too: a watch that owes its reader an
                // overflow line (and has sent nothing to be credited for) tries again.
                self.retry_owed_watches(stream);
                match self.link.as_ref().and_then(|l| l.ops.get(&stream)) {
                    Some(Op::Attach(key)) => {
                        let key = *key;
                        self.deliver(key)
                    }
                    Some(Op::Port(_)) => self.port_resume(stream),
                    // A watch that owes its reader an overflow line sends it once there is room.
                    Some(Op::Watch(_)) => self.pump_watch(stream),
                    _ => {
                        if let Some(l) = self.link.as_mut() {
                            l.reading.insert(stream);
                        }
                    }
                }
            }
            Type::Reset => {
                if let Some(op) = self.link.as_mut().and_then(|l| l.ops.remove(&stream)) {
                    self.drop_op(stream, op, true);
                }
                self.exit_acked(stream);
                // A stream gone frees the connection credit its unread bytes held: owed overflow lines try again.
                self.retry_owed_watches(stream);
            }
            // The host's close of a stream this side closed first: a detach close crossed our exit close in flight,
            // so keep the session instead of treating it as an exit acknowledgement.
            Type::Close => {
                if mux::json_object(payload).and_then(|o| o.get("detach").and_then(Value::as_bool))
                    == Some(true)
                {
                    self.exit_detached(stream);
                } else {
                    self.exit_acked(stream);
                }
            }
            _ => {}
        }
    }

    // ---- operations ---------------------------------------------------------------------------------------------

    fn open(&mut self, stream: u32, payload: &[u8]) {
        let req = mux::json_object(payload).unwrap_or_default();
        let op = req
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let args = req
            .get("args")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        match op.as_str() {
            "exec" => {
                self.exec(stream, &args);
                // A command the API runs leaves a record for later readers when it goes; a helper does not.
                if let Some(&Op::Attach(key)) = self.link.as_ref().and_then(|l| l.ops.get(&stream))
                    && let Some(s) = self.sessions.get_mut(&key)
                {
                    s.record = true;
                }
            }
            "attach" => self.attach(stream, &args),
            "signal" => self.signal(stream, &args),
            "resize" => self.resize(stream, &args),
            "session.list" => self.session_list(stream),
            "session.release" => self.session_release(stream, &args),
            "fs.read" => self.fs_read(stream, &args),
            "fs.write" => self.fs_write(stream, &args),
            "fs.stat" => self.fs_stat(stream, &args),
            "fs.list" => self.fs_list(stream, &args),
            "fs.mkdir" => self.fs_mkdir(stream, &args),
            "fs.remove" => self.fs_remove(stream, &args),
            "fs.move" => self.fs_move(stream, &args),
            "fs.symlink" => self.fs_symlink(stream, &args),
            "fs.watch" => self.fs_watch(stream, &args),
            "fs.archive.read" => self.fs_archive(stream, &args, false),
            "fs.archive.write" => self.fs_archive(stream, &args, true),
            "port.connect" => self.port_connect(stream, &args),
            "proc.list" => self.proc_list(stream),
            "sys.env" => self.sys_env(stream, &args),
            "sys.metrics" => self.sys_metrics(stream),
            "sys.quiesce" => self.sys_quiesce(stream, &args),
            "sys.thaw" => {
                let proc_res = self.thaw_procs();
                self.thaw_fs();
                match proc_res {
                    Ok(()) => self.close(stream, json!({})),
                    Err(e) => self.reset_io(stream, &e),
                }
            }
            "sys.shutdown" => self.sys_shutdown(stream, &args),
            "sys.clone" => self.sys_clone(stream, &args),
            "sys.time" => {
                self.update_deadlines(&args);
                match args.get("unixNano").and_then(Value::as_i64) {
                    Some(t) => match sys::set_clock(t) {
                        Ok(()) => self.close(stream, json!({})),
                        Err(e) => self.reset_io(stream, &e),
                    },
                    None => self.reset(stream, "bad_request", "unixNano is required"),
                }
            }
            "sys.info" => {
                self.update_deadlines(&args);
                let info = json!({
                    "agent": concat!("blink-guest/", env!("CARGO_PKG_VERSION")), "boot": self.boot,
                    "generation": self.generation, "uptimeNs": self.started.elapsed().as_nanos() as u64,
                    "sessions": self.sessions.len(),
                    "unixNano": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos() as u64).unwrap_or(0),
                });
                self.close(stream, info)
            }
            "sys.idle" => self.sys_idle(stream, &args),
            "sys.events" => {
                self.send(stream, Type::Open, REPLY, b"{}");
                if let Some(l) = self.link.as_mut() {
                    l.ops.insert(stream, Op::Events(Vec::new()));
                }
            }
            "fanout.run" => self.fanout_run(stream, &args),
            "fanout.shard" => self.fanout_shard(stream, &args),
            "fanout.reply" => self.fanout_reply(stream, &args),
            "sys.reclaim" => self.sys_reclaim(stream, &args),
            "sys.sync" => {
                unsafe { libc::sync() };
                self.close(stream, json!({}))
            }
            _ => self.reset(stream, "unknown_op", "not served by this agent version"),
        }
    }

    // ---- sessions (SPEC section 5.1) ----------------------------------------------------------------------------

    fn exec(&mut self, stream: u32, args: &Map<String, Value>) {
        self.activity();
        // `login: true` runs a string command in a login bash (login_argv), built here so it adds nothing on the wire.
        let login = args.get("login").and_then(Value::as_bool) == Some(true);
        let (argv, shown): (Vec<String>, Vec<String>) = match args.get("cmd") {
            Some(Value::String(_)) if login && !runs_login() => {
                return self.reset(
                    stream,
                    "login_unsupported",
                    "this sandbox has no /bin/bash to run a login command in",
                );
            }
            Some(Value::String(s)) if login => login_argv(s),
            Some(Value::String(s)) => {
                let v = vec!["/bin/sh".to_string(), "-c".into(), s.clone()];
                (v.clone(), v)
            }
            Some(Value::Array(_)) if login => {
                return self.reset(
                    stream,
                    "bad_request",
                    "login runs a string command, not a list of arguments",
                );
            }
            Some(Value::Array(v)) if !v.is_empty() && v.iter().all(Value::is_string) => {
                let v: Vec<String> = v
                    .iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect();
                (v.clone(), v)
            }
            _ => {
                return self.reset(
                    stream,
                    "bad_request",
                    "cmd must be a string or a list of arguments",
                );
            }
        };
        let id = match args.get("session").and_then(Value::as_str) {
            Some(id) if !session::valid_id(id) => {
                return self.reset(
                    stream,
                    "bad_request",
                    "session must be 1-64 of A-Z a-z 0-9 . _ -",
                );
            }
            Some(id) if self.session_taken(id) => {
                return self.reset(stream, "session_exists", id);
            }
            Some(id) => id.to_string(),
            None => format!("s-{}", self.next_session + 1),
        };
        if self.pid_session.len() >= 4096 {
            return self.reset(stream, "too_many_streams", "4,096 sessions are running");
        }
        let cap = args
            .get("buffer")
            .and_then(Value::as_u64)
            .unwrap_or(1 << 20);
        if cap == 0 || cap > 16 << 20 {
            return self.reset(stream, "bad_request", "buffer is 1 byte to 16 MiB");
        }
        let block_when_full = match args.get("onFull").and_then(Value::as_str) {
            None | Some("drop") => false,
            Some("block") => true,
            Some(_) => return self.reset(stream, "bad_request", "onFull is drop or block"),
        };
        // The user it runs as: a name or a number, from the guest's /etc/passwd (its uid, its group and the groups
        // /etc/group makes it a member of, and HOME, USER and LOGNAME, which the request's own env may still set).
        let user = match user_of(args) {
            Ok(u) => u,
            Err(m) => return self.reset(stream, "bad_request", &m),
        };
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..]);
        if args.get("clearEnv").and_then(Value::as_bool) == Some(true) {
            cmd.env_clear();
        } else {
            default_path(&mut cmd, std::env::var_os("PATH"));
        }
        cmd.envs(self.env.iter().map(|(k, v)| (k, v)));
        // A relative directory is taken from the sandbox's default one, as the agent's own was before it left it.
        let requested_cwd = args.get("cwd").and_then(Value::as_str);
        let cwd_owned = match requested_cwd {
            Some(c) if !c.starts_with('/') => format!("{}/{}", self.cwd.trim_end_matches('/'), c),
            Some(c) => c.to_string(),
            None => self.cwd.clone(),
        };
        let cwd = cwd_owned.as_str();
        if let Some(u) = &user {
            let (uid, gid, groups) = (u.uid, u.gid, sys::groups_of(u));
            let Ok(dir) = std::ffi::CString::new(cwd) else {
                return self.reset(stream, "bad_request", "cwd holds a NUL byte");
            };
            // A named user (including the SDK's default user) starts in its account home when
            // neither the image, the create nor the call supplied a working directory.
            let home = if requested_cwd.is_none()
                && !self.workdir_set
                && cwd == "/"
                && u.home.starts_with('/')
            {
                std::ffi::CString::new(u.home.as_str()).ok()
            } else {
                None
            };
            // Before every other step in the child, as std's uid and gid are, but with the user's groups, which std
            // drops (a user in sudo keeps sudo); then the directory, entered as the user, so one the user may not
            // enter fails the call as std's own order does. std's current_dir is not used: it changes directory before
            // the child's pre_exec steps, still as root.
            unsafe {
                cmd.pre_exec(move || {
                    sys::become_user(uid, gid, &groups, &dir)?;
                    if let Some(home) = &home {
                        // Try only after dropping privileges. Accounts with a missing or
                        // inaccessible home keep the original directory on chdir failure.
                        libc::chdir(home.as_ptr());
                    }
                    Ok(())
                });
            }
            cmd.env("HOME", &u.home)
                .env("USER", &u.name)
                .env("LOGNAME", &u.name);
        } else {
            cmd.current_dir(cwd);
        }
        if let Some(env) = args.get("env").and_then(Value::as_object) {
            cmd.envs(env.iter().filter_map(|(k, v)| v.as_str().map(|v| (k, v))));
        }
        if login {
            let clear = args.get("clearEnv").and_then(Value::as_bool) == Some(true);
            let env = args.get("env").and_then(Value::as_object);
            match run_path(env, &self.env, std::env::var_os("PATH"), clear) {
                Some(p) => cmd.env("BLINKVM_RUN_PATH", p),
                None => cmd.env_remove("BLINKVM_RUN_PATH"),
            };
        }
        let pty = args.get("pty").and_then(Value::as_object);
        let want_stdin = pty.is_some() || args.get("stdin").and_then(Value::as_bool) == Some(true);
        let mut master: Option<File> = None;
        if let Some(p) = pty {
            let cols = p.get("cols").and_then(Value::as_u64).unwrap_or(120) as u16;
            let rows = p.get("rows").and_then(Value::as_u64).unwrap_or(32) as u16;
            let term = p
                .get("term")
                .and_then(Value::as_str)
                .unwrap_or("xterm-256color");
            let (m, slave) = match sys::openpty(cols, rows) {
                Ok(x) => x,
                Err(e) => return self.reset_io(stream, &e),
            };
            let (Ok(a), Ok(b)) = (slave.try_clone(), slave.try_clone()) else {
                return self.reset(stream, "exec_failed", "cannot share the terminal");
            };
            cmd.env("TERM", term)
                .stdin(Stdio::from(slave))
                .stdout(Stdio::from(a))
                .stderr(Stdio::from(b));
            // A terminal's process leads its own session with the terminal as its controlling one.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            master = Some(m);
        } else {
            cmd.stdin(if want_stdin {
                Stdio::piped()
            } else {
                Stdio::null()
            });
            cmd.stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0);
        }
        let started = Instant::now();
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT) | Some(libc::EACCES)) => {
                return self.reset_io(stream, &e);
            }
            Err(e) => return self.reset(stream, "exec_failed", &e.to_string()),
        };
        drop(cmd); // closes the parent's copies of a terminal's slave side
        let pid = child.id() as i32;
        let own = |fd: RawFd| {
            sys::set_nonblocking(fd);
            unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(fd) }
        };
        let (out, err, stdin) = match master {
            Some(m) => {
                sys::set_nonblocking(m.as_raw_fd());
                let input = m.try_clone().ok();
                (Some(m), None, input)
            }
            None => (
                child.stdout.take().map(|p| own(p.into_raw_fd())),
                child.stderr.take().map(|p| own(p.into_raw_fd())),
                child.stdin.take().map(|p| own(p.into_raw_fd())),
            ),
        };
        self.next_session += 1;
        let key = self.next_session;
        for (f, stderr) in [(&out, false), (&err, true)] {
            if let Some(f) = f {
                self.watch(
                    f.as_raw_fd(),
                    IN,
                    FdRole::Pipe {
                        session: key,
                        stderr,
                    },
                );
            }
        }
        self.pid_session.insert(pid, key);
        self.names.insert(id.clone(), key);
        self.sessions.insert(
            key,
            session::Session {
                id: id.clone(),
                pid,
                cmd: shown,
                tag: args.get("tag").and_then(Value::as_str).map(String::from),
                labels: args.get("labels").cloned().unwrap_or(Value::Null),
                started,
                started_unix: idle::unix_nano_now(),
                exited_unix: None,
                out,
                err,
                stdin,
                stdin_pending: Vec::new(),
                stdin_owed: VecDeque::new(),
                stdin_fin: false,
                pty: pty.is_some(),
                paused: Vec::new(),
                status: None,
                ring: session::Ring::default(),
                cap: cap as usize,
                block_when_full,
                dropped: 0,
                deadline: args
                    .get("timeoutMs")
                    .and_then(Value::as_u64)
                    .filter(|&t| t > 0)
                    .map(|t| started + std::time::Duration::from_millis(t)),
                leader_deadline: args
                    .get("leaderTimeoutMs")
                    .and_then(Value::as_u64)
                    .filter(|&t| t > 0)
                    .map(|t| started + std::time::Duration::from_millis(t)),
                timed_out: false,
                attached: vec![session::Attach {
                    stream,
                    sent: 0,
                    follow: true,
                    output: true,
                }],
                delivered: false,
                first_read: None,
                record: false,
            },
        );
        self.arm_deadlines();
        let mut reply = json!({"session": id, "pid": pid, "offset": 0});
        if let Some(Value::Object(extra)) = self.exec_reply_extra.clone() {
            reply.as_object_mut().unwrap().extend(extra);
        }
        let reply = reply.to_string();
        self.send(stream, Type::Open, REPLY, reply.as_bytes());
        if let Some(l) = self.link.as_mut() {
            l.ops.insert(stream, Op::Attach(key));
        }
    }

    fn attach(&mut self, stream: u32, args: &Map<String, Value>) {
        let id = args.get("session").and_then(Value::as_str).unwrap_or("");
        let Some(&key) = self.names.get(id) else {
            if self.lingering.contains(id)
                && args.get("output").and_then(Value::as_bool) != Some(false)
            {
                return self.attach_record(stream, id, args);
            }
            return self.reset(stream, "session_not_found", "no such session");
        };
        let s = self.sessions.get_mut(&key).unwrap();
        let want = args.get("offset").and_then(Value::as_u64).unwrap_or(0);
        let from = want.clamp(s.ring.start, s.ring.end);
        let follow = args.get("follow").and_then(Value::as_bool) != Some(false);
        let output = args.get("output").and_then(Value::as_bool) != Some(false);
        // A command whose exit the host read takes new readers until the window after that first read, as its record
        // would, even while a slow reader still holds the session; that reader finishes.
        if output
            && s.record
            && s.first_read
                .is_some_and(|t| t + linger::WINDOW <= Instant::now())
        {
            return self.reset(stream, "session_not_found", "no such session");
        }
        s.attached.push(session::Attach {
            stream,
            sent: from,
            follow,
            output,
        });
        // `stdin`: whether input sent now is taken (issue 1643), by the same test data on a stream meets: false for a
        // process started without it or whose pipe is closed. A FIN still draining keeps the pipe, so it stays true.
        let reply = json!({"session": s.id, "pid": s.pid, "offset": from,
            "dropped": from.saturating_sub(want).max(s.ring.start.saturating_sub(want)), "exited": s.status.is_some(),
            "stdin": s.stdin.is_some()});
        self.send(stream, Type::Open, REPLY, reply.to_string().as_bytes());
        if let Some(l) = self.link.as_mut() {
            l.ops.insert(stream, Op::Attach(key));
        }
        self.deliver(key);
    }

    /// Reads a process's output into its session's ring, then sends what every attached stream has room for. A full
    /// ring drops its oldest bytes only when no attached stream still needs them and the session drops when full;
    /// otherwise the pipe pauses and the process blocks.
    fn read_output(&mut self, fd: RawFd, key: u64, stderr: bool) {
        self.activity();
        let mut buf = std::mem::take(&mut self.scratch);
        buf.resize(64 << 10, 0);
        self.read_output_into(fd, key, stderr, &mut buf);
        self.scratch = buf;
    }

    fn read_output_into(&mut self, fd: RawFd, key: u64, stderr: bool, buf: &mut [u8]) {
        loop {
            // Exits kept for an acknowledgement give way first: a running command never pauses or drops its output
            // for the VM's ring budget while a kept session can be freed.
            while self.rings_total >= RINGS_MAX && self.free_kept() {}
            let Some(s) = self.sessions.get_mut(&key) else {
                return;
            };
            while s.ring.kept() >= s.cap || self.rings_total >= RINGS_MAX {
                let needed = s.attached.iter().filter(|a| a.output).map(|a| a.sent).min();
                let oldest_end = s.ring.start
                    + s.ring
                        .read_at(s.ring.start, usize::MAX)
                        .map_or(0, |(d, _)| d.len()) as u64;
                let can_drop = match needed {
                    Some(n) => n >= oldest_end,
                    None => !s.block_when_full,
                };
                if !can_drop || s.ring.kept() == 0 {
                    self.ep.delete(fd);
                    if !s.paused.contains(&fd) {
                        s.paused.push(fd);
                    }
                    return self.deliver(key);
                }
                let n = s.ring.drop_oldest();
                if needed.is_none() {
                    s.dropped += n as u64;
                }
                self.rings_total -= n;
            }
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                let n = n as usize;
                let ch = stderr && !s.pty;
                s.ring.push(ch, buf[..n].to_vec());
                self.rings_total += n;
                self.deliver(key);
                continue;
            }
            let errno = io::Error::last_os_error().raw_os_error();
            if n < 0 && errno == Some(libc::EAGAIN) {
                return;
            }
            // End of output (a terminal reports EIO once its last writer is gone).
            self.unwatch(fd);
            if let Some(s) = self.sessions.get_mut(&key) {
                if stderr {
                    s.err = None
                } else {
                    s.out = None
                }
                if s.pty {
                    s.stdin = None;
                }
            }
            return self.deliver(key);
        }
    }

    /// Sends each attached stream what it has room for; closes streams that have everything; resumes paused pipes
    /// once the ring has room; forgets a session whose close was delivered and that nothing holds.
    fn deliver(&mut self, key: u64) {
        let Some(s) = self.sessions.get_mut(&key) else {
            return;
        };
        let finished = s.finished();
        let result = s.result();
        let mut done: Vec<(u32, Value)> = Vec::new();
        if let Some(l) = self.link.as_mut() {
            for a in s.attached.iter_mut().filter(|a| a.output) {
                while a.sent < s.ring.end && l.wbuf.len() - l.wpos < OUT_HIGH {
                    let room = l.conn.may_send(a.stream).min(CHUNK as u64) as usize;
                    if room == 0 {
                        break;
                    }
                    let Some((bytes, err)) = s.ring.read_at(a.sent, room) else {
                        break;
                    };
                    let flags = if err { STDERR } else { 0 };
                    let at = l.wbuf.len();
                    frame::encode(&mut l.wbuf, a.stream, Type::Data, flags, bytes);
                    let (f, _) = frame::parse(&l.wbuf[at..]).unwrap().unwrap();
                    l.conn.sent(&f);
                    a.sent += bytes.len() as u64;
                }
                if a.sent == s.ring.end && (finished || !a.follow) {
                    let mut r = result.clone();
                    r["exited"] = finished.into();
                    done.push((a.stream, r));
                }
            }
        }
        if !done.is_empty() {
            s.attached
                .retain(|a| !done.iter().any(|(st, _)| *st == a.stream));
            // The exit is delivered only once the host acknowledges a close with it (exit_acked): a reset can come
            // first, and the host's re-attach then needs the session.
        }
        // Resume paused pipes once every attached stream has what the oldest chunk holds, or nothing needs it.
        if !s.paused.is_empty()
            && (s.ring.kept() < s.cap
                || s.attached
                    .iter()
                    .filter(|a| a.output)
                    .all(|a| a.sent > s.ring.start))
        {
            for fd in std::mem::take(&mut s.paused) {
                let _ = self.ep.add(fd, IN);
            }
        }
        // Every close with the exit is kept for its own acknowledgement (exit_acked), so a second reader still gets
        // the exit after a reset even when the first reader already acknowledged it.
        let exit_closes = if finished { done.len() } else { 0 };
        for (stream, r) in done {
            if let Some(l) = self.link.as_mut() {
                l.ops.remove(&stream);
                if finished {
                    l.exit_closes.insert(stream, key);
                }
            }
            self.close(stream, r);
        }
        for _ in 0..exit_closes {
            for old in self.kept.closed(key) {
                if self
                    .sessions
                    .get(&old)
                    .is_some_and(|s| s.attached.is_empty())
                {
                    self.forget_unread(old);
                }
            }
        }
        if self
            .sessions
            .get(&key)
            .is_some_and(|s| s.delivered && s.attached.is_empty() && !self.kept.contains(key))
        {
            self.retire(key);
        }
        if exit_closes > 0 {
            self.arm_keep();
        }
    }

    /// Frees the ring bytes of the oldest kept session (an exit the host has not acknowledged) that holds some, so
    /// running commands get the VM's ring budget first. The session and its exit stay for the host's re-attach, which
    /// learns of the lost bytes from `dropped`. False when none can give way.
    fn free_kept(&mut self) -> bool {
        let key = self.kept.oldest_first().find(|k| {
            self.sessions
                .get(k)
                .is_some_and(|s| s.attached.is_empty() && s.ring.kept() > 0)
        });
        let Some(s) = key.and_then(|k| self.sessions.get_mut(&k)) else {
            return false;
        };
        while s.ring.kept() > 0 && self.rings_total >= RINGS_MAX {
            let n = s.ring.drop_oldest();
            s.dropped += n as u64;
            self.rings_total -= n;
        }
        true
    }

    /// The host closed or reset a stream after this side's close with a session's exit: it has the exit, and the
    /// session can go once nothing is attached.
    fn exit_acked(&mut self, stream: u32) {
        let Some(key) = self
            .link
            .as_mut()
            .and_then(|l| l.exit_closes.remove(&stream))
        else {
            return;
        };
        // The session goes once every stream it closed with its exit has acknowledged, and nothing is attached.
        let none_left = self.kept.acked(key);
        if let Some(s) = self.sessions.get_mut(&key) {
            s.delivered = true;
            s.first_read.get_or_insert_with(Instant::now);
            if none_left && s.attached.is_empty() {
                self.retire(key);
            }
        }
        self.arm_keep();
    }

    /// The host detached (`{"detach": true}`) after this side already closed the stream with the session's exit:
    /// clear this stream's unacknowledged close without marking the exit delivered, so the session stays until a
    /// reader reads or releases it (or, if another stream already acknowledged it, forget it now).
    fn exit_detached(&mut self, stream: u32) {
        let Some(key) = self
            .link
            .as_mut()
            .and_then(|l| l.exit_closes.remove(&stream))
        else {
            return;
        };
        let none_left = self.kept.acked(key);
        if let Some(s) = self.sessions.get(&key)
            && s.delivered
            && none_left
            && s.attached.is_empty()
        {
            self.retire(key);
        }
        self.arm_keep();
    }

    /// A session whose exit the host read and that nothing holds goes. A command the API started leaves a read-only
    /// record of its line, result and output for other readers until `linger::WINDOW` after the host first read its
    /// exit (linger.rs); its ring leaves the VM's ring budget as the session goes.
    fn retire(&mut self, key: u64) {
        if let Some(s) = self.sessions.get_mut(&key)
            && s.record
            && let Some(end) = s.first_read.map(|t| t + linger::WINDOW)
            && end > Instant::now()
        {
            // The line and result read the ring's length (`end`): build them before the ring moves into the record.
            let mut result = s.result();
            result["exited"] = true.into();
            let mut line = s.line();
            line["record"] = true.into();
            let ring = std::mem::take(&mut s.ring);
            self.rings_total -= ring.kept();
            let record = linger::Record {
                id: s.id.clone(),
                serial: 0,
                line,
                result,
                ring,
                dropped: s.dropped,
                end,
            };
            self.lingering.add(record);
            self.arm_linger();
        }
        self.forget(key);
    }

    /// Drops the records whose window ended by `now`; a read already under way finishes with what it has.
    fn expire_lingering(&mut self, now: Instant) {
        self.lingering.expire(now);
        self.arm_linger();
    }

    /// Arms the linger timer for the next record's end. It never counts as activity: an idle VM stays idle.
    fn arm_linger(&mut self) {
        match self.lingering.next_end() {
            Some(end) => sys::timer_arm(
                self.linger_timer,
                end.saturating_duration_since(Instant::now()).as_millis() as u64 + 1,
            ),
            None => sys::timer_disarm(self.linger_timer),
        }
    }

    /// An `attach` to a record: the reply, then its output from `offset` (bytes the record no longer keeps are counted
    /// in `dropped`), then the close with its result. The record is read-only: such a stream sends nothing to a process
    /// and is no exit waiting for an acknowledgement.
    fn attach_record(&mut self, stream: u32, id: &str, args: &Map<String, Value>) {
        let Some(r) = self.lingering.get(id) else {
            return self.reset(stream, "session_not_found", "no such session");
        };
        let want = args.get("offset").and_then(Value::as_u64).unwrap_or(0);
        let from = want.clamp(r.ring.start, r.ring.end);
        let pid = r.line.get("pid").cloned().unwrap_or(Value::Null);
        let reply = json!({"session": id, "pid": pid, "offset": from,
            "dropped": from.saturating_sub(want).max(r.ring.start.saturating_sub(want)), "exited": true});
        let serial = r.serial;
        self.send(stream, Type::Open, REPLY, reply.to_string().as_bytes());
        if let Some(l) = self.link.as_mut() {
            l.ops.insert(stream, Op::Replay { serial, pos: from });
            l.reading.insert(stream);
        }
    }

    /// Sends a record's output within the stream's window, each chunk on its channel; the close follows the last byte.
    /// A record that ended (its window, the cap, a release) or gave up bytes this read has not sent resets the stream:
    /// the reader re-attaches and learns what was dropped.
    fn pump_replay(&mut self, stream: u32) {
        loop {
            let Some(l) = self.link.as_mut() else { return };
            let Some(&Op::Replay { serial, pos }) = l.ops.get(&stream) else {
                return;
            };
            let room = l.conn.may_send(stream).min(CHUNK as u64) as usize;
            let Some(r) = self.lingering.by_serial(serial) else {
                return self.reset(stream, "session_not_found", "the record ended");
            };
            if pos < r.ring.start {
                return self.reset(
                    stream,
                    "output_dropped",
                    "the record gave up output this read had not received",
                );
            }
            if pos >= r.ring.end {
                let result = r.result.clone();
                l.ops.remove(&stream);
                return self.close(stream, result);
            }
            if room == 0 {
                l.starved.insert(stream); // the next frame from the host may return credit
                return;
            }
            if l.wbuf.len() - l.wpos >= CHUNK {
                l.reading.insert(stream); // the socket is full: EPOLLOUT resumes it
                return;
            }
            let Some((bytes, err)) = r.ring.read_at(pos, room) else {
                return;
            };
            let chunk = bytes.to_vec();
            if let Some(Op::Replay { pos, .. }) = l.ops.get_mut(&stream) {
                *pos += chunk.len() as u64;
            }
            self.send(stream, Type::Data, if err { STDERR } else { 0 }, &chunk);
        }
    }

    /// Runs the keep timer while something is kept and a host is connected, every `keep::TICK`; it is never
    /// re-armed while it runs, so frequent closes cannot hold its ticks back.
    fn arm_keep(&mut self) {
        let want = self.kept.ticking();
        if want && !self.keep_armed {
            sys::timer_every(self.keep_timer, keep::TICK.as_millis() as u64);
        } else if !want && self.keep_armed {
            sys::timer_disarm(self.keep_timer);
        }
        self.keep_armed = want;
    }

    /// The host prepares both explicit and idle pauses, since a user can pause a VM
    /// that is already idle. Only the user-paused part is credited, once. Bound it
    /// by the guest time that actually passed, even if the hosts' clocks disagree.
    fn update_deadlines(&mut self, args: &Map<String, Value>) {
        if args.get("pauseDeadlines") == Some(&Value::Bool(true)) {
            if self.deadline_pause.is_none()
                && self.sessions.values().any(|s| {
                    s.status.is_none() && (s.deadline.is_some() || s.leader_deadline.is_some())
                })
            {
                self.deadline_pause = Some(Instant::now());
            }
        } else if let Some(ns) = args.get("pausedNs").and_then(Value::as_u64)
            && let Some(start) = self.deadline_pause.take()
        {
            self.deadline_grace = None;
            let now = Instant::now();
            let paused = std::time::Duration::from_nanos(ns);
            for s in self.sessions.values_mut().filter(|s| s.status.is_none()) {
                let credit = paused.min(now.duration_since(start.max(s.started)));
                for d in [&mut s.deadline, &mut s.leader_deadline]
                    .into_iter()
                    .flatten()
                {
                    *d += credit;
                }
            }
            self.arm_deadlines();
        }
    }

    /// Kills the process group of every session past its `timeoutMs`, and the own process alone of one past its
    /// `leaderTimeoutMs`; its close then reports `timedOut`.
    fn check_deadlines(&mut self) {
        let now = Instant::now();
        if self.deadline_pause.is_some() {
            // The timer can fire before the wake clock RPC, even before the new
            // host connects. A failed pause or a missing RPC must still time out.
            let until = *self
                .deadline_grace
                .get_or_insert_with(|| now + std::time::Duration::from_secs(2));
            if now < until {
                self.arm_deadlines();
                return;
            }
            self.deadline_pause = None;
            self.deadline_grace = None;
        }
        for s in self.sessions.values_mut() {
            if s.status.is_none() && s.leader_deadline.is_some_and(|d| d <= now) {
                s.leader_deadline = None;
                s.timed_out = true;
                unsafe { libc::kill(s.pid, libc::SIGKILL) };
            }
            if s.status.is_none() && s.deadline.is_some_and(|d| d <= now) {
                s.deadline = None;
                s.timed_out = true;
                unsafe { libc::kill(-s.pid, libc::SIGKILL) };
            }
        }
        self.arm_deadlines();
    }

    fn arm_deadlines(&mut self) {
        let now = Instant::now();
        let next = self
            .sessions
            .values()
            .filter(|s| s.status.is_none())
            .flat_map(|s| [s.deadline, s.leader_deadline])
            .flatten()
            .min();
        match next {
            Some(d) => sys::timer_arm(
                self.deadline_timer,
                self.deadline_grace
                    .unwrap_or(d)
                    .saturating_duration_since(now)
                    .as_millis() as u64,
            ),
            None => sys::timer_disarm(self.deadline_timer),
        }
    }

    /// Forgets a session whose exit the host may not have read (the keep cap, the keep ticks, the 256 exited
    /// sessions): its name is remembered, so an exec sent again for it (its reply was lost) is refused with
    /// session_exists instead of running the command a second time; the host's attach then gets session_not_found.
    fn forget_unread(&mut self, key: u64) {
        if let Some(s) = self.sessions.get(&key)
            && !s.delivered
        {
            let id = s.id.clone();
            if self.forgotten_names.insert(id.clone()) {
                self.forgotten.push_back(id);
                while self.forgotten.len() > FORGOTTEN_MAX {
                    if let Some(old) = self.forgotten.pop_front() {
                        self.forgotten_names.remove(&old);
                    }
                }
            }
        }
        self.forget(key);
    }

    /// Whether an exec for session `id` must be refused with session_exists: the session lives, was forgotten before
    /// the host could read its exit, or left a record.
    fn session_taken(&self, id: &str) -> bool {
        self.names.contains_key(id)
            || self.forgotten_names.contains(id)
            || self.lingering.contains(id)
    }

    fn forget(&mut self, key: u64) {
        self.kept.remove(key);
        if let Some(s) = self.sessions.remove(&key) {
            self.names.remove(&s.id);
            self.rings_total -= s.ring.kept();
            for f in [s.out.as_ref(), s.err.as_ref(), s.stdin.as_ref()]
                .into_iter()
                .flatten()
            {
                self.unwatch(f.as_raw_fd());
            }
        }
    }

    /// Keeps at most 256 exited sessions; the oldest ones that nothing holds are forgotten first.
    fn forget_old_sessions(&mut self) {
        self.exited.retain(|k| self.sessions.contains_key(k));
        while self.exited.len() > 256 {
            let Some(k) = self.exited.pop_front() else {
                break;
            };
            if self.sessions.get(&k).is_some_and(|s| s.attached.is_empty()) {
                self.forget_unread(k);
            }
        }
    }

    fn write_stdin(&mut self, key: u64) {
        let Some(s) = self.sessions.get_mut(&key) else {
            return;
        };
        let Some(stdin) = s.stdin.as_mut() else {
            s.stdin_pending.clear();
            s.stdin_owed.clear();
            return;
        };
        let mut wrote = 0;
        while wrote < s.stdin_pending.len() {
            match stdin.write(&s.stdin_pending[wrote..]) {
                Ok(n) if n > 0 => wrote += n,
                _ => break,
            }
        }
        s.stdin_pending.drain(..wrote);
        let fd = stdin.as_raw_fd();
        let (pending, fin) = (!s.stdin_pending.is_empty(), s.stdin_fin);
        // Credit each stream for the bytes of its own that the pipe took.
        let mut credits = Vec::new();
        let mut left = wrote;
        while left > 0 {
            let Some((st, n)) = s.stdin_owed.front_mut() else {
                break;
            };
            let take = (*n).min(left);
            *n -= take;
            left -= take;
            credits.push((*st, take));
            if *n == 0 {
                s.stdin_owed.pop_front();
            }
        }
        let watching = self.fds.contains_key(&fd);
        if !pending && fin && !s.pty {
            s.stdin = None; // closes the pipe: the process sees end of input
            if watching {
                self.unwatch(fd);
            }
        } else if pending && !watching {
            self.watch(fd, OUT, FdRole::Stdin { session: key });
        } else if !pending && watching {
            self.unwatch(fd);
        }
        for (st, n) in credits {
            if n > 0 {
                self.credit(st, n);
            }
        }
    }

    fn session_key(&self, args: &Map<String, Value>) -> Option<u64> {
        if let Some(id) = args.get("session").and_then(Value::as_str) {
            return self.names.get(id).copied();
        }
        let pid = args.get("pid").and_then(Value::as_i64)? as i32;
        self.pid_session.get(&pid).copied()
    }

    fn signal(&mut self, stream: u32, args: &Map<String, Value>) {
        let sig = match args.get("signal") {
            None => libc::SIGTERM,
            Some(Value::Number(n)) => n.as_i64().unwrap_or(0) as i32,
            Some(Value::String(name)) => match sys::signal_number(name) {
                Some(n) => n,
                None => return self.reset(stream, "bad_request", "unknown signal"),
            },
            _ => return self.reset(stream, "bad_request", "signal is a name or a number"),
        };
        let group = args.get("group").and_then(Value::as_bool) != Some(false);
        // A record's process exited and was reaped: its ID may name another process by now, so nothing is sent.
        if let Some(id) = args.get("session").and_then(Value::as_str)
            && !self.names.contains_key(id)
            && self.lingering.contains(id)
        {
            return self.reset(stream, "not_found", "the process exited");
        }
        let pid = match self.session_key(args).and_then(|k| self.sessions.get(&k)) {
            Some(s) => s.pid,
            None => match args.get("pid").and_then(Value::as_i64) {
                Some(p) => p as i32,
                None => return self.reset(stream, "session_not_found", "no such session"),
            },
        };
        let mut r = if group {
            unsafe { libc::kill(-pid, sig) }
        } else {
            -1
        };
        if r != 0 {
            r = unsafe { libc::kill(pid, sig) };
        }
        if r != 0 {
            return self.reset_io(stream, &io::Error::last_os_error());
        }
        self.close(stream, json!({}));
    }

    fn resize(&mut self, stream: u32, args: &Map<String, Value>) {
        let Some(s) = self.session_key(args).and_then(|k| self.sessions.get(&k)) else {
            return self.reset(stream, "session_not_found", "no such session");
        };
        let (Some(m), true) = (s.out.as_ref(), s.pty) else {
            return self.reset(stream, "bad_request", "the session has no terminal");
        };
        let cols = args.get("cols").and_then(Value::as_u64).unwrap_or(80) as u16;
        let rows = args.get("rows").and_then(Value::as_u64).unwrap_or(24) as u16;
        match sys::set_winsize(m.as_raw_fd(), cols, rows) {
            Ok(()) => self.close(stream, json!({})),
            Err(e) => self.reset_io(stream, &e),
        }
    }

    fn session_list(&mut self, stream: u32) {
        self.send(stream, Type::Open, REPLY, b"{}");
        let mut lines = String::new();
        let mut keys: Vec<&u64> = self.sessions.keys().collect();
        keys.sort();
        for k in keys {
            lines.push_str(&self.sessions[k].line().to_string());
            lines.push('\n');
        }
        // Records of exited commands the host read (linger.rs) follow, as their sessions' lines were.
        for line in self.lingering.lines() {
            lines.push_str(&line.to_string());
            lines.push('\n');
        }
        let count = self.sessions.len() + self.lingering.len();
        // Sent within the stream's window: each line's command is cut to session::LINE_CMD_MAX, but 4,096 sessions
        // and the records can still pass the initial window.
        self.send_bytes(stream, lines.into_bytes(), json!({"count": count}));
    }

    fn session_release(&mut self, stream: u32, args: &Map<String, Value>) {
        let Some(key) = self.session_key(args) else {
            // Releasing a record drops it at once.
            if let Some(id) = args.get("session").and_then(Value::as_str)
                && self.lingering.remove(id)
            {
                self.arm_linger();
                return self.close(stream, json!({}));
            }
            return self.reset(stream, "session_not_found", "no such session");
        };
        let s = &self.sessions[&key];
        if s.status.is_none() {
            if args.get("kill").and_then(Value::as_bool) != Some(true) {
                return self.reset(
                    stream,
                    "session_busy",
                    "the session's process is running; pass kill",
                );
            }
            unsafe { libc::kill(-s.pid, libc::SIGKILL) };
            self.pid_session.remove(&s.pid);
        }
        let attached: Vec<u32> = s.attached.iter().map(|a| a.stream).collect();
        for st in attached {
            if let Some(l) = self.link.as_mut() {
                l.ops.remove(&st);
            }
            self.send(
                st,
                Type::Reset,
                0,
                br#"{"code":"session_not_found","message":"released"}"#,
            );
        }
        self.forget(key);
        self.close(stream, json!({}));
    }

    fn data(&mut self, stream: u32, flags: u8, payload: &[u8]) {
        let Some(l) = self.link.as_mut() else { return };
        if matches!(l.ops.get(&stream), Some(Op::Port(_))) {
            return self.port_data(stream, flags, payload);
        }
        if let Some(&Op::FanoutShard(shard)) = l.ops.get(&stream) {
            return self.fanout_shard_data(stream, shard, payload);
        }
        if matches!(l.ops.get(&stream), Some(Op::Attach(_))) {
            self.activity();
        }
        let Some(l) = self.link.as_mut() else { return };
        match l.ops.get_mut(&stream) {
            Some(Op::Attach(key)) => {
                let key = *key;
                let Some(s) = self.sessions.get_mut(&key) else {
                    return;
                };
                if s.stdin.is_none() {
                    return self.reset(stream, "stdin_closed", "standard input is closed");
                }
                s.stdin_pending.extend_from_slice(payload);
                s.stdin_owed.push_back((stream, payload.len()));
                s.stdin_fin |= flags & FIN != 0;
                self.write_stdin(key);
            }
            Some(Op::Write(w)) => {
                let n = payload.len();
                let file = &mut w.file;
                if let Err(err) = sys::as_user(w.user.as_ref(), || file.write_all(payload)) {
                    return self.reset_io(stream, &err);
                }
                w.bytes += n as u64;
                if n > 0 {
                    self.credit(stream, n);
                }
                if flags & FIN != 0 {
                    self.finish_write(stream);
                }
            }
            _ => {}
        }
    }

    fn credit(&mut self, stream: u32, n: usize) {
        self.send(stream, Type::Window, 0, &(n as u32).to_le_bytes());
    }

    fn path(&self, args: &Map<String, Value>, key: &str) -> Option<String> {
        let p = args.get(key)?.as_str()?;
        Some(if p.starts_with('/') {
            p.to_string()
        } else {
            format!("{}/{}", self.cwd.trim_end_matches('/'), p)
        })
    }

    fn fs_read(&mut self, stream: u32, args: &Map<String, Value>) {
        let Some(path) = self.path(args, "path") else {
            return self.reset(stream, "bad_request", "path");
        };
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(e) => return self.reset_caller_path(stream, &e),
        };
        let meta = match file.metadata() {
            Ok(m) if m.is_dir() => return self.reset(stream, "is_a_directory", &path),
            Ok(m) => m,
            Err(e) => return self.reset_io(stream, &e),
        };
        let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0);
        if offset > 0 {
            use std::io::Seek;
            let _ = file.seek(io::SeekFrom::Start(offset));
        }
        let left = args
            .get("length")
            .and_then(Value::as_u64)
            .unwrap_or(u64::MAX);
        let reply = json!({"size": meta.len(), "mode": format!("0{:o}", meta.mode() & 0o7777),
            "modifiedAt": meta.mtime() * 1_000_000_000 + meta.mtime_nsec()});
        self.send(stream, Type::Open, REPLY, reply.to_string().as_bytes());
        let l = self.link.as_mut().unwrap();
        l.ops.insert(
            stream,
            Op::Read(ReadOp {
                file,
                left,
                sent: 0,
            }),
        );
        l.reading.insert(stream);
    }

    /// Moves file bytes for every `fs.read` stream that has window, until the output buffer is full.
    fn pump(&mut self) {
        let Some(l) = self.link.as_mut() else { return };
        let streams: Vec<u32> = l.reading.drain().collect();
        for stream in streams {
            if matches!(
                self.link.as_ref().and_then(|l| l.ops.get(&stream)),
                Some(Op::Bytes { .. })
            ) {
                self.pump_bytes(stream);
                continue;
            }
            if matches!(
                self.link.as_ref().and_then(|l| l.ops.get(&stream)),
                Some(Op::Events(_))
            ) {
                self.pump_events(stream);
                continue;
            }
            if matches!(
                self.link.as_ref().and_then(|l| l.ops.get(&stream)),
                Some(Op::Replay { .. })
            ) {
                self.pump_replay(stream);
                continue;
            }
            loop {
                let l = self.link.as_mut().unwrap();
                let Some(Op::Read(r)) = l.ops.get_mut(&stream) else {
                    break;
                };
                let room = l.conn.may_send(stream).min(CHUNK as u64).min(r.left) as usize;
                if l.wbuf.len() - l.wpos >= CHUNK {
                    l.reading.insert(stream); // the socket is full: EPOLLOUT resumes it
                    break;
                }
                if room == 0 && r.left > 0 {
                    break; // a window frame puts it back
                }
                let at = l.wbuf.len();
                l.wbuf.reserve(frame::HEADER + room);
                let got = unsafe {
                    libc::read(
                        r.file.as_raw_fd(),
                        l.wbuf.as_mut_ptr().add(at + frame::HEADER).cast(),
                        room,
                    )
                };
                let n = got.max(0) as usize;
                unsafe { l.wbuf.set_len(at + frame::HEADER + n) };
                r.left -= n as u64;
                r.sent += n as u64;
                let done = n == 0 || r.left == 0;
                let flags = if done { FIN } else { 0 };
                l.wbuf[at..at + frame::HEADER].copy_from_slice(&frame::header(
                    stream,
                    Type::Data,
                    flags,
                    n,
                ));
                let (f, _) = frame::parse(&l.wbuf[at..]).unwrap().unwrap();
                l.conn.sent(&f);
                if done {
                    let sent = r.sent;
                    l.ops.remove(&stream);
                    self.close(stream, json!({"bytes": sent}));
                    break;
                }
                self.flush();
            }
        }
    }

    /// Whether a host holds a `sys.events` stream open.
    fn has_events(&self) -> bool {
        self.link
            .as_ref()
            .is_some_and(|l| l.ops.values().any(|o| matches!(o, Op::Events(_))))
    }

    /// Queues one event line on every `sys.events` stream (SPEC section 5.4).
    fn push_event(&mut self, ev: Value) {
        let Some(l) = self.link.as_mut() else { return };
        let mut line = ev.to_string().into_bytes();
        line.push(b'\n');
        let mut streams = Vec::new();
        for (id, op) in l.ops.iter_mut() {
            if let Op::Events(q) = op {
                q.extend_from_slice(&line);
                streams.push(*id);
            }
        }
        for id in streams {
            self.pump_events(id);
        }
    }

    /// Sends queued event lines within the stream's window.
    fn pump_events(&mut self, stream: u32) {
        let Some(l) = self.link.as_mut() else { return };
        let room = l.conn.may_send(stream).min(CHUNK as u64) as usize;
        let Some(Op::Events(q)) = l.ops.get_mut(&stream) else {
            return;
        };
        let n = room.min(q.len());
        if n == 0 {
            return;
        }
        let chunk: Vec<u8> = q.drain(..n).collect();
        let more = !q.is_empty();
        self.send(stream, Type::Data, 0, &chunk);
        if more && let Some(l) = self.link.as_mut() {
            l.reading.insert(stream);
        }
    }

    /// Sends an in-hand answer within the stream's window; the close follows the last byte.
    fn pump_bytes(&mut self, stream: u32) {
        loop {
            let Some(l) = self.link.as_mut() else { return };
            let room = l.conn.may_send(stream).min(CHUNK as u64) as usize;
            let Some(Op::Bytes { data, pos, .. }) = l.ops.get_mut(&stream) else {
                return;
            };
            let left = data.len() - *pos;
            if left == 0 {
                if let Some(Op::Bytes { result, .. }) = l.ops.remove(&stream) {
                    self.send(stream, Type::Data, FIN, b"");
                    self.close(stream, result);
                }
                return;
            }
            if room == 0 {
                l.starved.insert(stream); // the next frame from the host may return credit
                return;
            }
            if l.wbuf.len() - l.wpos >= CHUNK {
                l.reading.insert(stream); // the socket is full: EPOLLOUT resumes it
                return;
            }
            let n = room.min(left);
            let chunk = data[*pos..*pos + n].to_vec();
            *pos += n;
            self.send(stream, Type::Data, 0, &chunk);
        }
    }

    fn fs_write(&mut self, stream: u32, args: &Map<String, Value>) {
        let Some(path) = self.path(args, "path") else {
            return self.reset(stream, "bad_request", "path");
        };
        let mode = args
            .get("mode")
            .and_then(Value::as_str)
            .and_then(|m| u32::from_str_radix(m, 8).ok())
            .unwrap_or(0o644);
        // A write that names a user is done as that user (sys::as_user): the folders and the file it makes are the
        // user's, and only what the user may write is written.
        let user = match user_of(args) {
            Ok(u) => u,
            Err(m) => return self.reset(stream, "bad_request", &m),
        };
        let parents = args.get("parents").and_then(Value::as_bool) == Some(true);
        let atomic = args.get("atomic").and_then(Value::as_bool) != Some(false);
        let append = args.get("append").and_then(Value::as_bool) == Some(true);
        let (dir, base) = match path.rsplit_once('/') {
            Some(("", b)) => ("/", b),
            Some((d, b)) => (d, b),
            None => (".", path.as_str()),
        };
        if base.is_empty() {
            return self.reset(stream, "bad_request", "path names a folder, not a file");
        }
        // The offset is checked before anything is made: a bad one leaves no folder or file behind.
        let off = match args.get("offset") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_u64().and_then(|n| i64::try_from(n).ok()) {
                Some(n) => Some(n as u64),
                None => return self.reset(stream, "bad_request", "offset is a byte count"),
            },
        };
        let opened = sys::as_user(user.as_ref(), || {
            if parents && let Some(dir) = std::path::Path::new(&path).parent() {
                std::fs::create_dir_all(dir)?;
            }
            if atomic {
                return stage(dir, base, stream, mode).map(|(f, s)| (f, Some(s)));
            }
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).mode(mode);
            if append {
                opts.append(true);
            }
            opts.open(&path).map(|f| (f, None))
        });
        let (mut file, tmp) = match opened {
            Ok(v) => v,
            Err(e) => return self.reset_io(stream, &e),
        };
        // The bytes, the truncation and the seek are the user's too (each runs as the user): the kernel then takes off
        // set-ID bits exactly as for the user's own write. One that fails fails the write before any byte goes.
        if !atomic
            && !append
            && let Err(e) = sys::as_user(user.as_ref(), || match off {
                Some(off) => {
                    use std::io::Seek;
                    file.seek(io::SeekFrom::Start(off)).map(|_| ())
                }
                // Only a regular file is truncated: a device (/dev/null) or a pipe takes the bytes as they come.
                None => {
                    if file.metadata()?.file_type().is_file() {
                        file.set_len(0)
                    } else {
                        Ok(())
                    }
                }
            })
        {
            return self.reset_io(stream, &e);
        }
        self.send(stream, Type::Open, REPLY, b"{}");
        // Writes go straight to the file, so the host may send 4 MiB ahead of what is written.
        self.credit(stream, 4 << 20);
        let l = self.link.as_mut().unwrap();
        l.ops.insert(
            stream,
            Op::Write(WriteOp {
                file,
                tmp,
                bytes: 0,
                user,
            }),
        );
    }

    fn finish_write(&mut self, stream: u32) {
        let Some(Op::Write(w)) = self.link.as_mut().and_then(|l| l.ops.remove(&stream)) else {
            return;
        };
        if let Some(tmp) = &w.tmp {
            // Only the copy this stream wrote goes into place, in the folder it was made in: a file swapped in under its
            // name is not published.
            let ours = tmp.holds(&w.file);
            let done = if ours {
                // An overwrite by the agent itself (no user) keeps the owner of the file it replaces, as writing it in
                // place would; until now the copy was the agent's.
                (if w.user.is_none() {
                    tmp.keep_owner(&w.file)
                } else {
                    Ok(())
                })
                .and_then(|()| sys::as_user(w.user.as_ref(), || tmp.publish()))
            } else {
                Err(io::Error::other(
                    "the write's temporary copy was replaced before it went into place",
                ))
            };
            if let Err(e) = done {
                if ours {
                    let _ = sys::as_user(w.user.as_ref(), || tmp.remove());
                }
                return self.reset_io(stream, &e);
            }
        }
        // The size of the file this stream wrote, not of whatever is at its path now.
        let size = w.file.metadata().map(|m| m.len()).unwrap_or(w.bytes);
        self.close(stream, json!({"bytes": w.bytes, "size": size}));
    }

    fn fs_stat(&mut self, stream: u32, args: &Map<String, Value>) {
        let Some(path) = self.path(args, "path") else {
            return self.reset(stream, "bad_request", "path");
        };
        let follow = args.get("follow").and_then(Value::as_bool) == Some(true);
        let meta = if follow {
            std::fs::metadata(&path)
        } else {
            std::fs::symlink_metadata(&path)
        };
        match meta {
            Ok(m) => {
                let ty = if m.is_file() {
                    "file"
                } else if m.is_dir() {
                    "dir"
                } else if m.file_type().is_symlink() {
                    "symlink"
                } else {
                    "other"
                };
                let name = path.rsplit('/').next().unwrap_or("").to_string();
                let mut e = json!({"name": name, "path": path, "type": ty, "size": m.len(),
                    "mode": format!("0{:o}", m.mode() & 0o7777),
                    "modifiedAt": m.mtime() * 1_000_000_000 + m.mtime_nsec()});
                if ty == "symlink"
                    && let Ok(t) = std::fs::read_link(&path)
                {
                    e["target"] = json!(t.to_string_lossy());
                }
                self.close(stream, e)
            }
            Err(e) => self.reset_io(stream, &e),
        }
    }

    // ---- always-on: idle, next timer, stay awake, reclaim (SPEC section 5.5) ---------------------------------------

    /// A command or terminal stream carried data: the guest is active, and the idle check runs `quietMs` later.
    fn activity(&mut self) {
        self.last_activity = Instant::now();
        if let Some(order) = self.report_order.take() {
            let _ = sys::write_proc(REPORT_ORDER, &order);
        }
        let Some(w) = self.watch.as_mut() else { return };
        let stream = w.stream;
        let was_idle = w.idle == Some(true);
        if was_idle {
            w.idle = Some(false);
            w.reason = "stream";
        }
        if !w.armed {
            w.armed = true;
            w.cpu_at = idle::cpu_sample();
            sys::timer_arm(self.timer, w.quiet_ms);
        }
        if was_idle {
            self.emit_idle(stream, json!({"type": "active", "reason": "stream"}));
        }
    }

    fn sys_idle(&mut self, stream: u32, args: &Map<String, Value>) {
        if let Some(old) = self.watch.take() {
            if let Some(op) = self.link.as_mut().and_then(|l| l.ops.remove(&old.stream)) {
                self.drop_op(old.stream, op, false);
            }
            self.close(old.stream, json!({}));
        }
        let quiet_ms = args
            .get("quietMs")
            .and_then(Value::as_u64)
            .unwrap_or(1000)
            .max(10);
        let cpu_percent = args
            .get("cpuPercent")
            .and_then(Value::as_f64)
            .unwrap_or(2.0);
        // Workload timers due sooner than the floor neither keep the guest awake nor wake it (default: 30 s).
        let floor_ns = args
            .get("floorMs")
            .and_then(Value::as_i64)
            .unwrap_or(30_000)
            .max(0)
            * 1_000_000;
        self.send(stream, Type::Open, REPLY, b"{}");
        if let Some(l) = self.link.as_mut() {
            l.ops.insert(stream, Op::Idle);
        }
        self.watch = Some(IdleWatch {
            stream,
            quiet_ms,
            cpu_percent,
            floor_ns,
            idle: None,
            cpu_at: idle::cpu_sample(),
            armed: true,
            reason: "",
        });
        sys::timer_arm(self.timer, quiet_ms);
    }

    /// The idle timer fired: report idle, or why not, and re-arm only while the guest is busy.
    fn check_idle(&mut self) {
        let Some(w) = self.watch.as_mut() else { return };
        w.armed = false;
        let quiet = w.quiet_ms as u128;
        let since = self.last_activity.elapsed().as_millis();
        if since < quiet {
            w.armed = true;
            sys::timer_arm(self.timer, (quiet - since) as u64);
            return;
        }
        let now_cpu = idle::cpu_sample();
        let busy = idle::busy_percent(w.cpu_at, now_cpu);
        w.cpu_at = now_cpu;
        let reason = if busy >= w.cpu_percent {
            Some("cpu")
        } else if idle::inbound_tcp() {
            Some("connection")
        } else if idle::awake_held() {
            Some("awake")
        } else {
            None
        };
        let stream = w.stream;
        match reason {
            Some(r) => {
                let changed = w.idle != Some(false) || w.reason != r;
                w.idle = Some(false);
                w.reason = r;
                if r != "awake" {
                    w.armed = true;
                    sys::timer_arm(self.timer, w.quiet_ms);
                }
                if changed {
                    let busy = (busy * 10.0).round() / 10.0;
                    self.emit_idle(
                        stream,
                        json!({"type": "active", "reason": r, "busyPercent": busy}),
                    );
                }
            }
            None => {
                if w.idle == Some(true) {
                    return;
                }
                w.idle = Some(true);
                let now = idle::unix_nano_now();
                let since = now - self.last_activity.elapsed().as_nanos() as i64;
                let (next, short) = idle::workload_next_timer(w.floor_ns);
                let event = json!({"type": "idle", "since": since, "nextTimerIn": next,
                    "nextTimerUnixNano": next.map(|n| now + n), "shortTimers": short, "awake": false});
                self.emit_idle(stream, event);
            }
        }
    }

    /// The stay-awake directory changed: a new hold makes the guest active; a released one re-runs the check.
    fn awake_changed(&mut self) {
        let Some(w) = self.watch.as_mut() else { return };
        let stream = w.stream;
        if idle::awake_held() {
            if w.idle != Some(false) || w.reason != "awake" {
                w.idle = Some(false);
                w.reason = "awake";
                self.emit_idle(stream, json!({"type": "active", "reason": "awake"}));
            }
        } else if !w.armed {
            w.armed = true;
            w.cpu_at = idle::cpu_sample();
            sys::timer_arm(self.timer, w.quiet_ms);
        }
    }

    fn emit_idle(&mut self, stream: u32, event: Value) {
        let line = format!("{event}\n");
        let fits = self
            .link
            .as_ref()
            .is_some_and(|l| l.conn.may_send(stream) >= line.len() as u64);
        if fits {
            self.send(stream, Type::Data, 0, line.as_bytes());
        }
    }

    /// Syncs, drops the file and slab caches and compacts memory before a warm pause; the VMM's balloon device gives
    /// the freed pages back to the host.
    fn sys_reclaim(&mut self, stream: u32, args: &Map<String, Value>) {
        let t0 = Instant::now();
        let before = idle::meminfo();
        unsafe { libc::sync() };
        let level = match args
            .get("dropCaches")
            .and_then(Value::as_str)
            .unwrap_or("all")
        {
            "all" => Some("3"),
            "page" => Some("1"),
            "none" => None,
            _ => return self.reset(stream, "bad_request", "dropCaches is all, page or none"),
        };
        if let Some(v) = level
            && let Err(e) = sys::write_proc("/proc/sys/vm/drop_caches", v)
        {
            return self.reset_io(stream, &e);
        }
        // Free-page reporting hands back free blocks of 2^order pages (the kernel's default is 9, 2 MiB). Order 0, the
        // default here, also hands back the smaller free blocks compaction could not merge: 381 MiB more on a worked
        // CI image. The kernel's order comes back at the next activity, so a running guest never reports small
        // blocks.
        let order = args
            .get("reportOrder")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(10);
        if let Ok(prev) = std::fs::read_to_string(REPORT_ORDER)
            && prev.trim() != order.to_string()
            && sys::write_proc(REPORT_ORDER, &order.to_string()).is_ok()
            && self.report_order.is_none()
        {
            self.report_order = Some(prev.trim().to_string());
        }
        if args.get("compact").and_then(Value::as_bool) != Some(false) {
            let _ = sys::write_proc("/proc/sys/vm/compact_memory", "1");
        }
        let after = idle::meminfo();
        let mem = |m: (u64, u64, u64)| json!({"memFree": m.0, "cached": m.1, "memAvailable": m.2});
        let result = json!({"before": mem(before), "after": mem(after),
            "freedBytes": after.0 as i64 - before.0 as i64,
            "durationUs": t0.elapsed().as_micros() as u64});
        self.update_deadlines(args);
        self.close(stream, result);
    }

    /// Per-clone fix-ups as system calls (SPEC section 5.3): clock, host name, machine ID, entropy, environment,
    /// working directory, then the image's hooks.
    fn sys_clone(&mut self, stream: u32, args: &Map<String, Value>) {
        let t0 = Instant::now();
        // The clock first: the host stamped it when it sent the call, so every step before it would put the clone
        // behind by that step's time.
        if let Some(t) = args.get("unixNano").and_then(Value::as_i64)
            && let Err(e) = sys::set_clock(t)
        {
            return self.reset_io(stream, &e);
        }
        let thawed = self.thaw_fs();
        // A child made for fan-out stops everything outside the step before anything else runs (SPEC section 5.3).
        let stopped = match args.get("role").and_then(Value::as_str) {
            None | Some("clone") => {
                let _ = self.thaw_procs();
                Vec::new()
            }
            Some("shard") => {
                // A fan-out child checks the request it inherited before it stops anything (SPEC section 5.6).
                if let Err(why) =
                    self.fanout_become_shard(args.get("fanout").and_then(Value::as_object))
                {
                    return self.reset(stream, "bad_request", why);
                }
                // The job's runner resumed here still frozen, as the job VM froze it for the snapshot: it is killed
                // frozen, before it runs an instruction. Its network stays closed until this answer, and a shard
                // whose image does not say what to stop (no /etc/odr/shard-stop) is refused.
                if let Err(e) = idle::read_shard_stop() {
                    return self.reset(stream, "internal", &e.to_string());
                }
                if let Err(why) = idle::kill_cgroups() {
                    return self.reset(stream, "internal", &why);
                }
                self.procs_frozen = false;
                self.procs_dirty = false;
                let keep = args.get("keep").and_then(Value::as_i64).map(|v| v as i32);
                let stopped = idle::stop_outside(keep);
                let left = idle::leftovers(keep);
                if !left.is_empty() {
                    return self.reset(
                        stream,
                        "internal",
                        &format!("processes outside the step are still running: {left:?}"),
                    );
                }
                // What those processes held on mounts of their own (a pool runner's registration) goes with them.
                if let Err(why) = idle::unmount_listed() {
                    return self.reset(stream, "internal", &why);
                }
                stopped
            }
            Some(_) => return self.reset(stream, "bad_request", "role is clone or shard"),
        };
        // The sessions of the processes it stopped are released: nothing in the child can attach to them.
        for pid in &stopped {
            if let Some(key) = self.pid_session.remove(pid) {
                self.forget(key);
            }
        }
        if let Some(h) = args.get("hostname").and_then(Value::as_str) {
            if let Err(e) = sys::set_hostname(h) {
                return self.reset_io(stream, &e);
            }
            sys::resolve_hostname();
        }
        if let Some(id) = args.get("machineId").and_then(Value::as_str) {
            if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return self.reset(stream, "bad_request", "machineId must be 32 hex digits");
            }
            if let Err(e) = std::fs::write("/etc/machine-id", format!("{id}\n")) {
                return self.reset_io(stream, &e);
            }
        }
        if let Some(b64) = args.get("entropy").and_then(Value::as_str) {
            match sys::base64(b64) {
                Some(b) if (32..=256).contains(&b.len()) => {
                    if let Err(e) = sys::add_entropy(&b) {
                        return self.reset_io(stream, &e);
                    }
                }
                _ => {
                    return self.reset(
                        stream,
                        "bad_request",
                        "entropy must be 32 to 256 bytes of base64",
                    );
                }
            }
        }
        if let Some(env) = args.get("env").and_then(Value::as_object) {
            self.env = env
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                .collect();
        }
        if let Some(cwd) = args.get("cwd").and_then(Value::as_str) {
            self.cwd = cwd.to_string();
            self.workdir_set = true;
        }
        self.generation += 1;
        let mut hooks = Vec::new();
        if args.get("hooks").and_then(Value::as_bool) != Some(false)
            && let Ok(dir) = std::fs::read_dir("/etc/odr/after-clone.d")
        {
            let mut names: Vec<_> = dir.filter_map(|e| e.ok().map(|e| e.path())).collect();
            names.sort();
            for p in names {
                let h0 = Instant::now();
                let mut hook = Command::new(&p);
                default_path(&mut hook, std::env::var_os("PATH"));
                let code = hook
                    .env("ODR_GENERATION", self.generation.to_string())
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .ok()
                    .and_then(|s| s.code());
                hooks.push(
                    json!({"name": p.file_name().map(|n| n.to_string_lossy().to_string()),
                        "exitCode": code, "durationUs": h0.elapsed().as_micros() as u64}),
                );
            }
        }
        let result = json!({"generation": self.generation, "hooks": hooks, "stopped": stopped.len(), "thawed": thawed,
            "durationUs": t0.elapsed().as_micros() as u64});
        self.close(stream, result);
    }
}

/// The reset code for an operating-system error (engine/mux/SPEC.md, section 7).
fn io_code(e: &io::Error) -> &'static str {
    match e.raw_os_error() {
        Some(libc::ENOENT) | Some(libc::ESRCH) => "not_found",
        Some(libc::EACCES) | Some(libc::EPERM) => "permission_denied",
        Some(libc::EEXIST) => "already_exists",
        Some(libc::EISDIR) => "is_a_directory",
        Some(libc::ENOTDIR) => "not_directory",
        Some(libc::ENOTEMPTY) => "not_empty",
        Some(libc::ENOSPC) | Some(libc::EDQUOT) => "no_space",
        Some(libc::EROFS) => "read_only",
        _ => "io_error",
    }
}

/// The reset code for an error opening a path the caller named, as it named it: a loop of symbolic links (or a chain
/// past the kernel's limit, ELOOP) is the caller's `bad_request`. Only for that open: a path the guest makes itself
/// (an atomic write's copy, a watch's descendants, its own files) keeps `io_code`.
fn caller_path_code(e: &io::Error) -> &'static str {
    match e.raw_os_error() {
        Some(libc::ELOOP) => "bad_request",
        _ => io_code(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_loop_in_the_callers_path_is_a_bad_request() {
        let code = |n| caller_path_code(&io::Error::from_raw_os_error(n));
        assert_eq!(code(libc::ELOOP), "bad_request");
        assert_eq!(code(libc::ENOENT), "not_found");
        assert_eq!(code(libc::EISDIR), "is_a_directory");
        assert_eq!(code(libc::ENAMETOOLONG), "io_error");
        // Every other path keeps its code: a loop the guest meets on its own paths is not the caller's.
        assert_eq!(
            io_code(&io::Error::from_raw_os_error(libc::ELOOP)),
            "io_error"
        );
        // Reading through a real loop of links gives the caller's code.
        let dir = tempdir("eloop");
        std::os::unix::fs::symlink(dir.0.join("b"), dir.0.join("a")).unwrap();
        std::os::unix::fs::symlink(dir.0.join("a"), dir.0.join("b")).unwrap();
        let err = std::fs::File::open(dir.0.join("a")).unwrap_err();
        assert_eq!(caller_path_code(&err), "bad_request");
    }

    /// A folder of the test's own, made new (never one another run made) and removed when dropped.
    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tempdir(tag: &str) -> TempDir {
        let base = std::env::temp_dir();
        for n in 0u32.. {
            let p = base.join(format!("blink-guest-{tag}-{}-{n}", std::process::id()));
            match std::fs::create_dir(&p) {
                Ok(()) => return TempDir(p),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{e}"),
            }
        }
        unreachable!()
    }

    /// The groups list is taken only as template-rootfs.sh writes it, holding the primary group 0.
    #[test]
    fn image_groups_are_taken_only_as_written() {
        assert_eq!(parse_image_groups("0\n"), Some(vec![0]));
        assert_eq!(parse_image_groups("0,10,27\n"), Some(vec![0, 10, 27]));
        assert_eq!(
            parse_image_groups("0,4294967294"),
            Some(vec![0, 4294967294])
        );
        for bad in [
            "",
            "\n",
            "27\n",
            "0,,27\n",
            "0,27,\n",
            "00\n",
            "0,027\n",
            "+0\n",
            "0, 27\n",
            "0\r\n",
            "0,4294967295\n",
            "0,4294967296\n",
            "0\n\n",
            "-1,0\n",
            "0,10,10\n",
            "10,0\n",
            "0,27,10\n",
        ] {
            assert_eq!(parse_image_groups(bad), None, "{bad:?}");
        }
    }

    // Pause the processes and the guest event loop past both command timeouts. After a
    // checkpoint restore the timer can be readable before the new host even connects.
    fn background_pause(new_host: bool) {
        use std::time::Duration;
        let mut a = Agent::new();
        a.link = Some(link_with(HashMap::new()));
        let mut pids = Vec::new();
        for (stream, name, group, leader) in
            [(1, "h1", 500, 0), (3, "c.server", 0, 500), (5, "h2", 0, 0)]
        {
            open(
                &mut a,
                stream,
                "exec",
                json!({"cmd": ["sleep", "10"], "session": name, "stdin": true,
                       "timeoutMs": group, "leaderTimeoutMs": leader}),
            );
            let pid = a.sessions[&a.names[name]].pid;
            from_host(&mut a, stream, Type::Close, br#"{"detach":true}"#);
            assert!(a.sessions[&a.names[name]].attached.is_empty());
            pids.push(pid);
        }
        open(&mut a, 7, "sys.info", json!({"pauseDeadlines": true}));
        for &pid in &pids {
            assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
        }
        std::thread::sleep(Duration::from_millis(650));
        if new_host {
            a.lose_link();
        }
        a.check_deadlines();
        if new_host {
            a.link = Some(link_with(HashMap::new()));
        }
        if new_host {
            // A zero stamp leaves the wall clock alone.
            open(
                &mut a,
                9,
                "sys.time",
                json!({"pausedNs": 650_000_000, "unixNano": 0}),
            );
        } else {
            open(&mut a, 9, "sys.info", json!({"pausedNs": 650_000_000}));
        }
        // A replay or a second clock check cannot extend the deadline again.
        open(&mut a, 11, "sys.info", json!({"pausedNs": 650_000_000}));
        a.check_deadlines();
        let timed_out = ["h1", "c.server", "h2"].map(|name| a.sessions[&a.names[name]].timed_out);
        let mut alive = Vec::new();
        for pid in pids {
            unsafe {
                libc::kill(pid, libc::SIGCONT);
                let mut status = 0;
                if libc::waitpid(pid, &mut status, libc::WNOHANG) == 0 {
                    alive.push(pid);
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, &mut status, 0);
                }
            }
        }
        assert_eq!(timed_out, [false; 3], "group, leader, unlimited");
        assert_eq!(alive.len(), 3);
        for name in ["h1", "c.server"] {
            let s = &a.sessions[&a.names[name]];
            let deadline = s.deadline.or(s.leader_deadline).unwrap();
            assert_eq!(deadline - s.started, Duration::from_millis(1150));
        }
    }

    #[test]
    fn background_commands_survive_a_warm_pause() {
        background_pause(false);
    }

    #[test]
    fn background_commands_survive_a_pause_and_restore_on_another_host() {
        background_pause(true);
    }

    #[test]
    fn missing_wake_clock_does_not_disable_a_timeout() {
        let mut a = Agent::new();
        a.link = Some(link_with(HashMap::new()));
        open(
            &mut a,
            1,
            "exec",
            json!({"cmd": ["sleep", "10"], "session": "h3", "timeoutMs": 1000}),
        );
        open(&mut a, 3, "sys.info", json!({"pauseDeadlines": true}));
        let key = a.names["h3"];
        let pid = a.sessions[&key].pid;
        a.sessions.get_mut(&key).unwrap().deadline = Some(Instant::now());
        a.check_deadlines();
        assert!(!a.sessions[&key].timed_out);
        a.deadline_grace = Some(Instant::now());
        a.check_deadlines();
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(a.sessions[&key].timed_out);
        assert_eq!(libc::WTERMSIG(status), libc::SIGKILL);
    }

    /// `timeoutMs` kills the session's process group; `leaderTimeoutMs` its own process alone, as E2B's envd does at a
    /// Start's deadline, so a child it started (a dev server) runs on.
    #[test]
    fn a_deadline_kills_the_group_or_with_leader_only_the_leader() {
        use std::io::BufRead;
        use std::os::unix::process::CommandExt;
        let alive = |pid: i32| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .map(|st| {
                    st.rsplit(") ")
                        .next()
                        .is_some_and(|rest| !rest.starts_with('Z'))
                })
                .unwrap_or(false)
        };
        for leader in [true, false] {
            let mut a = Agent::new();
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", "sleep 30 >/dev/null 2>&1 & echo $!; wait"])
                .stdout(std::process::Stdio::piped())
                .process_group(0)
                .spawn()
                .expect("spawn");
            let mut line = String::new();
            std::io::BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            let sleeper: i32 = line.trim().parse().unwrap();
            let mut s = session::Session::for_test(None);
            s.pid = child.id() as i32;
            if leader {
                s.leader_deadline = Some(Instant::now());
            } else {
                s.deadline = Some(Instant::now());
            }
            a.sessions.insert(9, s);
            a.check_deadlines();
            let st = child.wait().unwrap();
            assert_eq!(
                std::os::unix::process::ExitStatusExt::signal(&st),
                Some(libc::SIGKILL)
            );
            assert!(a.sessions[&9].timed_out);
            let mut live = alive(sleeper);
            for _ in 0..40 {
                if live == leader {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
                live = alive(sleeper);
            }
            unsafe { libc::kill(sleeper, libc::SIGKILL) };
            assert_eq!(live, leader, "leader-only {leader}: the child's life");
        }
    }

    /// Kept sessions fill the VM's ring budget; a running command writes. The oldest kept session gives up its ring
    /// bytes, counted in `dropped`, but keeps its exit for the host's re-attach; the command neither pauses nor drops
    /// its output.
    fn running_command_gets_the_budget(attached: bool) {
        let mut a = Agent::new();
        a.kept.connected();
        for key in [1, 2] {
            let mut s = session::Session::for_test(Some(0));
            s.cap = RINGS_MAX;
            s.ring.push(false, vec![b'k'; RINGS_MAX / 2]);
            a.rings_total += s.ring.kept();
            a.sessions.insert(key, s);
            assert!(a.kept.closed(key).is_empty());
        }
        assert_eq!(a.rings_total, RINGS_MAX);

        let mut fds = [0; 2];
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK) },
            0
        );
        let mut s = session::Session::for_test(None);
        if attached {
            // A slow reader that has received nothing: the ring cannot drop for it, so a full budget pauses the pipe.
            s.attached.push(session::Attach {
                stream: 3,
                sent: 0,
                follow: true,
                output: true,
            });
        }
        a.sessions.insert(7, s);
        let out = vec![b'o'; 1000];
        assert_eq!(
            unsafe { libc::write(fds[1], out.as_ptr().cast(), out.len()) },
            1000
        );
        let mut buf = vec![0u8; 64 << 10];
        a.read_output_into(fds[0], 7, false, &mut buf);

        let s = &a.sessions[&7];
        assert_eq!(s.ring.end, 1000, "the command's output was not read");
        assert_eq!(s.dropped, 0);
        assert!(s.paused.is_empty(), "the command's pipe paused");
        let k = a
            .sessions
            .get(&1)
            .expect("the kept session was forgotten, and its exit with it");
        assert_eq!(k.status, Some(0), "the kept session lost its exit");
        assert_eq!(k.ring.kept(), 0, "the oldest kept session kept its bytes");
        assert_eq!(k.dropped, (RINGS_MAX / 2) as u64);
        assert!(a.kept.contains(1));
        assert_eq!(
            a.sessions[&2].ring.kept(),
            RINGS_MAX / 2,
            "more kept sessions gave way than needed"
        );
        assert_eq!(a.rings_total, RINGS_MAX / 2 + 1000);
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn kept_sessions_give_way_to_a_command_without_a_reader() {
        running_command_gets_the_budget(false);
    }

    #[test]
    fn kept_sessions_give_way_to_a_command_with_a_slow_reader() {
        running_command_gets_the_budget(true);
    }

    /// An exec whose reply was lost is sent again; if its session was forgotten before the host read the exit, the
    /// name is still taken, so the command does not run a second time. A session the host released is not.
    #[test]
    fn an_exec_for_a_session_forgotten_unread_is_refused_but_a_released_one_is_not() {
        let mut a = Agent::new();
        for (key, id) in [(1, "s-unread"), (2, "s-released"), (3, "s-read")] {
            let mut s = session::Session::for_test(Some(0));
            s.id = id.into();
            s.delivered = key == 3;
            a.names.insert(id.into(), key);
            a.sessions.insert(key, s);
        }
        assert!(a.session_taken("s-unread"));
        a.forget_unread(1); // the keep cap, the keep ticks or the 256 exited sessions
        a.forget(2); // session.release
        a.forget_unread(3); // the host had read its exit
        assert!(!a.sessions.contains_key(&1));
        assert!(
            a.session_taken("s-unread"),
            "a session forgotten unread can be started again"
        );
        assert!(!a.session_taken("s-released"));
        assert!(!a.session_taken("s-read"));
        // The memory is bounded: the oldest names go first.
        for i in 0..FORGOTTEN_MAX {
            let mut s = session::Session::for_test(Some(0));
            s.id = format!("f-{i}");
            a.sessions.insert(100 + i as u64, s);
            a.forget_unread(100 + i as u64);
        }
        assert!(!a.session_taken("s-unread"));
        assert!(a.session_taken("f-0") && a.session_taken(&format!("f-{}", FORGOTTEN_MAX - 1)));
        assert_eq!(a.forgotten.len(), FORGOTTEN_MAX);
    }

    /// A host detach (`{"detach": true}`) that crosses the guest's exit close in flight leaves an undelivered
    /// session kept (and removes it from `kept` so the keep timer does not drop it), while a second stream's
    /// detach still cleans up a session another stream already acknowledged.
    #[test]
    fn a_detach_close_after_exit_keeps_an_undelivered_session() {
        let mut a = Agent::new();
        a.kept.connected();
        a.link = Some(Link {
            fd: -1,
            conn: Conn::new(Role::Guest),
            rbuf: Vec::new(),
            wbuf: Vec::new(),
            wpos: 0,
            ops: HashMap::new(),
            reading: HashSet::new(),
            exit_closes: HashMap::from([(1, 10), (3, 20), (5, 20)]),
            starved: HashSet::new(),
        });

        let mut s1 = session::Session::for_test(Some(7 << 8));
        s1.id = "c.fast-bg".into();
        s1.ring.push(false, b"hello".to_vec());
        a.rings_total += s1.ring.kept();
        a.names.insert(s1.id.clone(), 10);
        a.sessions.insert(10, s1);
        assert!(a.kept.closed(10).is_empty());

        a.frame(1, Type::Close, 0, br#"{"detach":true}"#, None);
        let kept_s1 = a
            .sessions
            .get(&10)
            .expect("detach close forgot an undelivered exited session");
        assert!(!kept_s1.delivered);
        assert_eq!(kept_s1.ring.kept(), 5);
        assert!(!a.kept.contains(10), "detached session stayed in kept");

        let mut s2 = session::Session::for_test(Some(0));
        s2.id = "c.two-readers".into();
        a.names.insert(s2.id.clone(), 20);
        a.sessions.insert(20, s2);
        assert!(a.kept.closed(20).is_empty());
        assert!(a.kept.closed(20).is_empty());

        a.frame(3, Type::Close, 0, b"", None);
        assert!(
            a.sessions.contains_key(&20) && a.sessions[&20].delivered,
            "session went before its second reader finished"
        );
        a.frame(5, Type::Close, 0, br#"{"detach":true}"#, None);
        assert!(
            !a.sessions.contains_key(&20),
            "already-delivered session leaked after second reader detached"
        );
    }

    /// A link past the host's hello, with the given streams closed by this side with a session's exit.
    fn link_with(exit_closes: HashMap<u32, u64>) -> Link {
        let mut conn = Conn::new(Role::Guest);
        let mut hello = Vec::new();
        frame::encode(&mut hello, 0, Type::Open, 0, br#"{"mux":1}"#);
        conn.recv(&frame::parse(&hello).unwrap().unwrap().0)
            .unwrap();
        Link {
            fd: -1,
            conn,
            rbuf: Vec::new(),
            wbuf: Vec::new(),
            wpos: 0,
            ops: HashMap::new(),
            reading: HashSet::new(),
            exit_closes,
            starved: HashSet::new(),
        }
    }

    /// A frame from the host, through the connection's state as the agent reads it, then a pump as the loop does.
    fn from_host(a: &mut Agent, stream: u32, ty: Type, payload: &[u8]) {
        let mut b = Vec::new();
        frame::encode(&mut b, stream, ty, 0, payload);
        let (f, _) = frame::parse(&b).unwrap().unwrap();
        let action = a.link.as_mut().unwrap().conn.recv(&f).unwrap();
        a.frame(stream, ty, 0, payload, action);
        a.pump();
    }

    fn open(a: &mut Agent, stream: u32, op: &str, args: Value) {
        let body = json!({"op": op, "args": args}).to_string();
        from_host(a, stream, Type::Open, body.as_bytes());
    }

    /// What this side sent on `stream`: the reply, the data (with how much of it was standard error), the close and
    /// a reset.
    struct Sent {
        reply: Option<Value>,
        data: Vec<u8>,
        stderr: usize,
        close: Option<Value>,
        reset: Option<String>,
    }

    fn sent_on(a: &Agent, stream: u32) -> Sent {
        let wbuf = &a.link.as_ref().unwrap().wbuf;
        let mut out = Sent {
            reply: None,
            data: Vec::new(),
            stderr: 0,
            close: None,
            reset: None,
        };
        let mut at = 0;
        while let Some((f, n)) = frame::parse(&wbuf[at..]).unwrap() {
            at += n;
            if f.stream != stream {
                continue;
            }
            match f.ty {
                Type::Open => out.reply = serde_json::from_slice(f.payload).ok(),
                Type::Data => {
                    if f.flags & STDERR != 0 {
                        out.stderr += f.payload.len();
                    }
                    out.data.extend_from_slice(f.payload);
                }
                Type::Close => out.close = serde_json::from_slice(f.payload).ok(),
                Type::Reset => out.reset = Some(String::from_utf8_lossy(f.payload).into_owned()),
                _ => {}
            }
        }
        out
    }

    #[test]
    fn image_workdir_including_root_is_explicit() {
        let dir = tempdir("image-workdir");
        let path = dir.0.join("image.env");
        assert!(!image_workdir_set(&path));
        std::fs::write(&path, "export HOME='/root'\n").unwrap();
        assert!(!image_workdir_set(&path));
        std::fs::write(&path, "ODR_IMAGE_WORKDIR='/'\nexport HOME='/root'\n").unwrap();
        assert!(image_workdir_set(&path));
    }

    #[test]
    fn named_exec_uses_home_unless_a_directory_was_given() {
        let uid = unsafe { libc::getuid() };
        let user = sys::lookup_user(&uid.to_string()).unwrap();
        let dir = tempdir("exec-home");
        let out = dir.0.join("result");
        let actual = |base: &str, workdir_set: bool, cwd: Option<&str>, named: bool| {
            let mut a = Agent::new();
            a.link = Some(link_with(HashMap::new()));
            a.cwd = base.into();
            a.workdir_set = workdir_set;
            let mut args = json!({"cmd": ["/bin/sh", "-c", "pwd > \"$1\"", "sh", out]});
            if named {
                args["user"] = json!(uid);
            }
            if let Some(cwd) = cwd {
                args["cwd"] = json!(cwd);
            }
            open(&mut a, 1, "exec", args);
            assert_eq!(sent_on(&a, 1).reset, None);
            let pid = a.sessions.values().next().unwrap().pid;
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
            assert_eq!(status, 0);
            std::fs::read_to_string(&out).unwrap().trim_end().to_owned()
        };
        assert_eq!(actual("/", false, None, true), user.home);
        assert_eq!(actual("/", true, None, true), "/");
        assert_eq!(actual("/", false, Some("/"), true), "/");
        assert_eq!(actual("/", false, Some("."), true), "/");
        assert_eq!(actual("/tmp", false, None, true), "/tmp");
        assert_eq!(actual("/", false, None, false), "/");
    }

    /// issue 1926: `login: true` runs a string in a login bash built inside the guest; the process list shows it as
    /// `/bin/bash -l -c <cmd>`; a list of arguments with `login` is refused; an image without bash runs `/bin/sh -c`.
    #[test]
    fn login_exec_shapes() {
        let (spawn, shown) = login_argv("echo hi");
        assert_eq!(shown, vec!["/bin/bash", "-l", "-c", "echo hi"]);
        assert_eq!(&spawn[..3], &["/bin/bash", "-l", "-c"]);
        assert_eq!(spawn[3], format!("{LOGIN_KEEP_PATH}echo hi"));

        let mut a = Agent::new();
        a.link = Some(link_with(HashMap::new()));
        open(
            &mut a,
            3,
            "exec",
            json!({"cmd": ["true"], "login": true, "session": "s-list"}),
        );
        assert!(sent_on(&a, 3).reset.unwrap().contains("bad_request"));
        if std::path::Path::new(LOGIN_SHELL).exists() {
            open(
                &mut a,
                5,
                "exec",
                json!({"cmd": "sleep 5", "login": true, "session": "s-login"}),
            );
            let s = a.sessions.values().find(|s| s.id == "s-login").unwrap();
            assert_eq!(s.cmd, vec!["/bin/bash", "-l", "-c", "sleep 5"]);
            unsafe { libc::kill(-s.pid, libc::SIGKILL) };
        }
        // Without `login`, a string runs in /bin/sh -c as before.
        open(
            &mut a,
            7,
            "exec",
            json!({"cmd": "sleep 5", "session": "s-plain"}),
        );
        let s = a.sessions.values().find(|s| s.id == "s-plain").unwrap();
        assert_eq!(s.cmd, vec!["/bin/sh", "-c", "sleep 5"]);
        unsafe { libc::kill(-s.pid, libc::SIGKILL) };
        // A caller's own bash argv without `login` keeps its BLINKVM_RUN_PATH (review of PR 1950): only `login` sets it.
        if runs_login() {
            let out = std::env::temp_dir().join(format!("login-own-argv-{}", std::process::id()));
            let script = format!("printf %s \"$BLINKVM_RUN_PATH\" > {}", out.display());
            open(
                &mut a,
                9,
                "exec",
                json!({"cmd": ["/bin/bash", "-l", "-c", script], "env": {"BLINKVM_RUN_PATH": "mine"}, "session": "s-own"}),
            );
            let pid = a.sessions.values().find(|s| s.id == "s-own").unwrap().pid;
            let mut st = 0;
            unsafe { libc::waitpid(pid, &mut st, 0) };
            assert_eq!(std::fs::read_to_string(&out).unwrap(), "mine");
            let _ = std::fs::remove_file(&out);
        }
    }

    /// The PATH a login command keeps: the request's, else the sandbox's last, else the agent's, else DEFAULT_PATH.
    #[test]
    fn login_run_path_order() {
        let req = json!({"PATH": "/req"});
        let sandbox = vec![
            ("PATH".to_string(), "/a".to_string()),
            ("PATH".to_string(), "/b".to_string()),
        ];
        assert_eq!(
            run_path(req.as_object(), &sandbox, Some("/own".into()), false).as_deref(),
            Some("/req")
        );
        assert_eq!(
            run_path(None, &sandbox, Some("/own".into()), false).as_deref(),
            Some("/b")
        );
        assert_eq!(
            run_path(None, &[], Some("/own".into()), false).as_deref(),
            Some("/own")
        );
        assert_eq!(
            run_path(None, &[], None, false).as_deref(),
            Some(DEFAULT_PATH)
        );
        assert_eq!(run_path(None, &[], Some("/own".into()), true), None);
    }

    /// The login command, run by real bash: the profile is read, its directories come first and the given PATH after
    /// them, `$0` is /bin/bash, the wrapper leaves no variable set, exit codes pass through, bash's read-only `UID` is
    /// read-only (login-bash semantics), and a 63 KB command runs whole.
    #[test]
    fn login_exec_runs_in_a_login_bash() {
        if !std::path::Path::new(LOGIN_SHELL).exists() {
            return;
        }
        let home = std::env::temp_dir().join(format!("login-exec-{}", std::process::id()));
        std::fs::create_dir_all(home.join("prof")).unwrap();
        std::fs::write(
            home.join(".bash_profile"),
            format!(
                "export PATH=\"{}/prof:$PATH\"; export FROM_PROFILE=1\n",
                home.display()
            ),
        )
        .unwrap();
        let given = format!("{}/given:/usr/bin:/bin", home.display());
        let run = |cmd: &str| {
            let (argv, _) = login_argv(cmd);
            Command::new(&argv[0])
                .args(&argv[1..])
                .env_clear()
                .env("HOME", &home)
                .env("PATH", &given)
                .env("BLINKVM_RUN_PATH", &given)
                .output()
                .unwrap()
        };
        let out = run(
            r#"shopt -q login_shell && echo "login $FROM_PROFILE $0 ${BLINKVM_RUN_PATH-unset} ${_blinkvm_p-unset} $PATH""#,
        );
        let line = String::from_utf8(out.stdout).unwrap();
        let f: Vec<&str> = line.trim().split(' ').collect();
        assert_eq!(
            &f[..5],
            &["login", "1", "/bin/bash", "unset", "unset"],
            "{line}"
        );
        assert!(
            f[5].starts_with(&format!("{}/prof:", home.display())),
            "{line}"
        );
        assert!(f[5].ends_with(&format!(":{given}")), "{line}");
        assert_eq!(run("exit 7").status.code(), Some(7));
        assert_ne!(
            run("UID=5").status.code(),
            Some(0),
            "UID is read-only in bash"
        );
        let big = format!("echo {}", "x".repeat(63_000));
        let out = run(&big);
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(out.stdout.len(), 63_001);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// An exited session the API started, with output on stdout then stderr, that no stream has read yet.
    fn exited_session(a: &mut Agent, key: u64, id: &str, out: &[u8], err: &[u8]) {
        let mut s = session::Session::for_test(Some(3 << 8));
        s.id = id.into();
        s.tag = Some("job".into());
        s.record = true;
        s.ring.push(false, out.to_vec());
        s.ring.push(true, err.to_vec());
        a.rings_total += s.ring.kept();
        a.names.insert(id.into(), key);
        a.sessions.insert(key, s);
        a.exited.push_back(key);
    }

    /// Issue 772: one reader reads a command's output to the end and acknowledges its exit. The session goes as
    /// before, its ring leaving the VM's budget, and leaves a record: another reader gets the whole output with its
    /// channels, from any offset, the exit and the tag, until the window after that first read ends.
    #[test]
    fn a_second_reader_gets_a_record_within_its_window_and_not_after() {
        let mut a = Agent::new();
        a.kept.connected();
        a.link = Some(link_with(HashMap::from([(1, 10)])));
        exited_session(&mut a, 10, "s-twice", b"all of ", b"it");
        assert!(a.kept.closed(10).is_empty()); // the first reader's close with the exit
        a.frame(1, Type::Close, 0, b"", None);
        assert!(!a.sessions.contains_key(&10) && !a.names.contains_key("s-twice"));
        assert_eq!(
            a.rings_total, 0,
            "the record's output still counts toward the ring budget"
        );
        assert_eq!(a.lingering.bytes(), 9);

        open(&mut a, 3, "session.list", json!({}));
        let list = String::from_utf8(sent_on(&a, 3).data).unwrap();
        let line: Value = serde_json::from_str(list.lines().next().unwrap()).unwrap();
        assert_eq!(
            (line["session"].as_str(), line["tag"].as_str()),
            (Some("s-twice"), Some("job"))
        );
        assert_eq!(line["exitCode"], 3);

        open(
            &mut a,
            5,
            "attach",
            json!({"session": "s-twice", "offset": 0}),
        );
        let got = sent_on(&a, 5);
        assert_eq!(got.reset, None);
        let reply = got.reply.unwrap();
        assert_eq!(
            (reply["offset"].as_u64(), reply["dropped"].as_u64()),
            (Some(0), Some(0))
        );
        assert_eq!(reply["exited"], true);
        assert_eq!((got.data.as_slice(), got.stderr), (&b"all of it"[..], 2));
        assert_eq!(got.close.unwrap()["exitCode"], 3);
        from_host(&mut a, 5, Type::Close, b"");

        open(
            &mut a,
            7,
            "attach",
            json!({"session": "s-twice", "offset": 4}),
        );
        assert_eq!(sent_on(&a, 7).data, b"of it");

        a.expire_lingering(Instant::now() + linger::WINDOW);
        open(
            &mut a,
            9,
            "attach",
            json!({"session": "s-twice", "offset": 0}),
        );
        let late = sent_on(&a, 9);
        assert!(late.data.is_empty());
        assert!(late.reset.is_some_and(|r| r.contains("session_not_found")));
        assert_eq!(a.lingering.bytes(), 0);
    }

    /// Review of PR 888: a repeat read of a record never enters the keep queue, so a queue full of exits nobody has
    /// read yet loses none of them to repeat reads.
    #[test]
    fn repeat_reads_never_displace_an_unread_exit() {
        let mut a = Agent::new();
        a.kept.connected();
        a.link = Some(link_with(HashMap::from([(1, 10)])));
        exited_session(&mut a, 10, "s-read", b"out", b"");
        assert!(a.kept.closed(10).is_empty());
        a.frame(1, Type::Close, 0, b"", None);
        for key in 100..100 + keep::CAP as u64 {
            exited_session(&mut a, key, &format!("u-{key}"), b"x", b"");
            assert!(a.kept.closed(key).is_empty());
        }
        for i in 0..3 {
            let stream = 3 + 2 * i;
            open(
                &mut a,
                stream,
                "attach",
                json!({"session": "s-read", "offset": 0}),
            );
            assert_eq!(sent_on(&a, stream).data, b"out");
            from_host(&mut a, stream, Type::Close, b"");
        }
        for key in 100..100 + keep::CAP as u64 {
            assert!(
                a.kept.contains(key) && a.sessions.contains_key(&key),
                "unread exit {key} was displaced"
            );
        }
    }

    /// Review of PR 888: a record's output has its own budget and never takes ring space a running command needs; a
    /// slow repeat reader holds no ring bytes either.
    #[test]
    fn records_hold_no_ring_budget() {
        let mut a = Agent::new();
        a.kept.connected();
        a.link = Some(link_with(HashMap::new()));
        for key in 1..=3u64 {
            exited_session(
                &mut a,
                key,
                &format!("s-{key}"),
                &vec![b'o'; linger::BYTES / 2],
                b"",
            );
            let s = a.sessions.get_mut(&key).unwrap();
            s.delivered = true;
            s.first_read = Some(Instant::now());
            a.retire(key);
        }
        assert_eq!(a.rings_total, 0);
        assert!(a.lingering.bytes() <= linger::BYTES);
        // The oldest record gave up its output but kept its exit.
        open(&mut a, 3, "attach", json!({"session": "s-1", "offset": 0}));
        let got = sent_on(&a, 3);
        assert_eq!(
            got.reply.unwrap()["dropped"].as_u64(),
            Some((linger::BYTES / 2) as u64)
        );
        assert!(got.data.is_empty());
        assert_eq!(got.close.unwrap()["exitCode"], 3);
        // A repeat reader with no window left holds nothing in the ring budget.
        open(&mut a, 5, "attach", json!({"session": "s-3", "offset": 0}));
        assert_eq!(a.rings_total, 0);
    }

    /// An attach reply says whether input sent now is taken (issue 1643): not for a session started without stdin,
    /// yes while its pipe is open (a FIN still draining included), and no more once the pipe is closed.
    #[test]
    fn an_attach_reply_says_whether_stdin_is_open() {
        let mut a = Agent::new();
        a.kept.connected();
        a.link = Some(link_with(HashMap::new()));
        exited_session(&mut a, 1, "s-in", b"", b"");
        let stdin_of = |a: &mut Agent, stream: u32| {
            open(
                a,
                stream,
                "attach",
                json!({"session": "s-in", "offset": 0, "output": false}),
            );
            sent_on(a, stream).reply.unwrap()["stdin"].as_bool()
        };
        assert_eq!(stdin_of(&mut a, 3), Some(false), "started without stdin");
        let s = a.sessions.get_mut(&1).unwrap();
        s.stdin = Some(
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/null")
                .unwrap(),
        );
        assert_eq!(stdin_of(&mut a, 5), Some(true), "stdin open");
        // A FIN the guest is still draining keeps the pipe open: input sent now is still taken.
        a.sessions.get_mut(&1).unwrap().stdin_fin = true;
        assert_eq!(stdin_of(&mut a, 7), Some(true), "a FIN still draining");
        a.sessions.get_mut(&1).unwrap().stdin = None;
        assert_eq!(stdin_of(&mut a, 9), Some(false), "the pipe closed");
    }

    /// Review of PR 888: a signal for a record reaches no process, since its process ID may name another one by now;
    /// input-only attaches and terminal resizes are refused as for a session that is gone.
    #[test]
    fn a_record_takes_no_signal_or_input() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let mut a = Agent::new();
        a.link = Some(link_with(HashMap::new()));
        exited_session(&mut a, 1, "s-gone", b"out", b"");
        let s = a.sessions.get_mut(&1).unwrap();
        s.pid = child.id() as i32; // the reaped process's ID, reused by a process the record never started
        s.delivered = true;
        s.first_read = Some(Instant::now());
        a.retire(1);
        open(
            &mut a,
            3,
            "signal",
            json!({"session": "s-gone", "signal": "SIGKILL"}),
        );
        assert!(
            sent_on(&a, 3)
                .reset
                .is_some_and(|r| r.contains("not_found") && r.contains("exited"))
        );
        open(
            &mut a,
            5,
            "attach",
            json!({"session": "s-gone", "output": false}),
        );
        assert!(
            sent_on(&a, 5)
                .reset
                .is_some_and(|r| r.contains("session_not_found"))
        );
        open(
            &mut a,
            7,
            "resize",
            json!({"session": "s-gone", "cols": 80, "rows": 24}),
        );
        assert!(
            sent_on(&a, 7)
                .reset
                .is_some_and(|r| r.contains("session_not_found"))
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "a signal for a record reached another process"
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Review of PR 888: a record's window ends at the window after the host first read the exit, however long a
    /// slow reader then held the session, and a helper's session (an archive) leaves no record.
    #[test]
    fn a_record_ends_a_window_after_the_first_read_and_helpers_leave_none() {
        let mut a = Agent::new();
        a.link = Some(link_with(HashMap::new()));
        let long_ago = Instant::now() - linger::WINDOW - std::time::Duration::from_secs(1);
        let recently = Instant::now() - linger::WINDOW + std::time::Duration::from_secs(60);
        for (key, id, first, record) in [
            (1, "s-held", long_ago, true),
            (2, "s-recent", recently, true),
            (3, "s-archive", recently, false),
        ] {
            exited_session(&mut a, key, id, b"out", b"");
            let s = a.sessions.get_mut(&key).unwrap();
            (s.delivered, s.first_read, s.record) = (true, Some(first), record);
            a.retire(key);
            assert!(!a.sessions.contains_key(&key));
        }
        assert!(
            !a.lingering.contains("s-held"),
            "a record outlived the window after the first read"
        );
        assert!(!a.lingering.contains("s-archive"), "a helper left a record");
        assert_eq!(
            a.lingering.get("s-recent").map(|r| r.end),
            Some(recently + linger::WINDOW)
        );

        // Only the `exec` operation marks its session for a record.
        let dir = std::env::temp_dir().join(format!("linger-archive-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        open(
            &mut a,
            3,
            "exec",
            json!({"cmd": ["sleep", "5"], "session": "s-api"}),
        );
        open(
            &mut a,
            5,
            "fs.archive.read",
            json!({"path": dir.to_str().unwrap()}),
        );
        let by_stream = |a: &Agent, stream: u32| match a.link.as_ref().unwrap().ops.get(&stream) {
            Some(&Op::Attach(key)) => a.sessions[&key].record,
            _ => panic!("no session on stream {stream}"),
        };
        assert!(by_stream(&a, 3) && !by_stream(&a, 5));
        for s in a.sessions.values() {
            unsafe { libc::kill(-s.pid, libc::SIGKILL) };
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review of PR 888: `session.list` sends within the stream's window, whatever the records and commands add up
    /// to, and each line's command is cut to LINE_CMD_MAX.
    #[test]
    fn session_list_stays_within_the_window() {
        let mut a = Agent::new();
        a.link = Some(link_with(HashMap::new()));
        for key in 1..=linger::CAP as u64 {
            exited_session(&mut a, key, &format!("s-{key}"), b"o", b"");
            let s = a.sessions.get_mut(&key).unwrap();
            s.cmd = vec!["/bin/sh".into(), "-c".into(), "x".repeat(60 << 10)];
            (s.delivered, s.first_read) = (true, Some(Instant::now()));
            a.retire(key);
        }
        open(&mut a, 3, "session.list", json!({}));
        let first = sent_on(&a, 3);
        assert!(
            first.data.len() as u64 <= 262_144,
            "sent {} bytes past the window",
            first.data.len()
        );
        assert!(first.close.is_none());
        while sent_on(&a, 3).close.is_none() {
            from_host(&mut a, 3, Type::Window, &262_144u32.to_le_bytes());
        }
        let all = sent_on(&a, 3);
        assert_eq!(all.close.unwrap()["count"], linger::CAP);
        let lines: Vec<Value> = String::from_utf8(all.data)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), linger::CAP);
        for l in &lines {
            let n: usize = l["cmd"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap().len())
                .sum();
            assert!(
                n <= session::LINE_CMD_MAX + "…".len(),
                "a line's command kept {n} bytes"
            );
        }
    }

    /// A record's name stays taken, so an exec sent again for it (its reply lost) starts nothing; releasing the record
    /// drops it and frees the name.
    #[test]
    fn a_record_keeps_its_name_until_released() {
        let mut a = Agent::new();
        a.link = Some(link_with(HashMap::new()));
        exited_session(&mut a, 1, "c.call", b"out", b"");
        let s = a.sessions.get_mut(&1).unwrap();
        (s.delivered, s.first_read) = (true, Some(Instant::now()));
        a.retire(1);
        assert!(a.session_taken("c.call"));
        open(
            &mut a,
            3,
            "exec",
            json!({"cmd": ["true"], "session": "c.call"}),
        );
        assert!(
            sent_on(&a, 3)
                .reset
                .is_some_and(|r| r.contains("session_exists"))
        );
        open(&mut a, 5, "session.release", json!({"session": "c.call"}));
        assert!(sent_on(&a, 5).close.is_some());
        assert!(!a.lingering.contains("c.call") && !a.session_taken("c.call"));
    }

    /// A delivered session the API started whose exit the host first read at `first_read`, gone into a record.
    fn record_of(a: &mut Agent, key: u64, id: &str, out: &[u8], err: &[u8], first_read: Instant) {
        exited_session(a, key, id, out, err);
        let s = a.sessions.get_mut(&key).unwrap();
        (s.delivered, s.first_read) = (true, Some(first_read));
        a.retire(key);
    }

    /// Review of PR 916: a record keeps its output's length in its line and result (the host takes `end` as the
    /// output's length when it adopts a call), also after it gives up its output.
    #[test]
    fn a_record_keeps_its_output_length() {
        let mut a = Agent::new();
        a.link = Some(link_with(HashMap::new()));
        record_of(&mut a, 1, "s-seven", b"1234", b"567", Instant::now());
        let r = a.lingering.get("s-seven").unwrap();
        assert_eq!(
            (r.line["end"].as_u64(), r.result["end"].as_u64()),
            (Some(7), Some(7))
        );
        assert_eq!(r.line["record"], true);
        open(&mut a, 3, "session.list", json!({}));
        let line: Value = serde_json::from_slice(&sent_on(&a, 3).data).unwrap();
        assert_eq!(line["end"].as_u64(), Some(7));
        // Pushed past the budget, it gives up its output and keeps its length.
        record_of(
            &mut a,
            2,
            "s-big",
            &vec![b'o'; linger::BYTES],
            b"",
            Instant::now(),
        );
        let r = a.lingering.get("s-seven").unwrap();
        assert_eq!((r.ring.kept(), r.ring.end, r.dropped), (0, 7, 7));
        open(
            &mut a,
            5,
            "attach",
            json!({"session": "s-seven", "offset": 0}),
        );
        let got = sent_on(&a, 5);
        let reply = got.reply.unwrap();
        assert_eq!(
            (reply["offset"].as_u64(), reply["dropped"].as_u64()),
            (Some(7), Some(7))
        );
        assert_eq!(got.close.unwrap()["end"].as_u64(), Some(7));
    }

    /// The socket takes what this side wrote.
    fn drain_socket(a: &mut Agent) {
        let l = a.link.as_mut().unwrap();
        l.wbuf.clear();
        l.wpos = 0;
    }

    /// Review of PR 916: readers waiting for window hold no output of their own, so the records' output stays within
    /// its budget however many wait; a reader whose record gives up bytes it has not sent, or ends, is reset and
    /// re-attaches.
    #[test]
    fn waiting_readers_hold_no_output() {
        let mut a = Agent::new();
        a.link = Some(link_with(HashMap::new()));
        let mib = 1 << 20;
        for key in 1..=7u64 {
            record_of(
                &mut a,
                key,
                &format!("s-{key}"),
                &vec![b'o'; mib],
                b"",
                Instant::now(),
            );
        }
        // Seven readers each take the initial window's worth, then wait for more.
        for key in 1..=7u32 {
            let stream = 1 + 2 * key;
            open(
                &mut a,
                stream,
                "attach",
                json!({"session": format!("s-{key}"), "offset": 0}),
            );
            assert_eq!(
                sent_on(&a, stream).data.len() as u64,
                mux::conn::INITIAL_WINDOW
            );
            drain_socket(&mut a);
        }
        let replays = a.link.as_ref().unwrap().ops.values();
        assert_eq!(
            replays.filter(|o| matches!(o, Op::Replay { .. })).count(),
            7
        );
        assert_eq!(a.lingering.bytes(), 7 * mib);
        // A new record pushes the oldest past the budget: their waiting readers are reset when they next move.
        record_of(
            &mut a,
            20,
            "s-new",
            &vec![b'n'; linger::BYTES / 2],
            b"",
            Instant::now(),
        );
        assert!(a.lingering.bytes() <= linger::BYTES);
        assert_eq!(a.lingering.get("s-1").unwrap().ring.kept(), 0);
        from_host(&mut a, 3, Type::Window, &(mib as u32).to_le_bytes());
        assert!(
            sent_on(&a, 3)
                .reset
                .is_some_and(|r| r.contains("output_dropped"))
        );
        // A record that ends resets its waiting reader too.
        a.expire_lingering(Instant::now() + linger::WINDOW);
        assert_eq!(a.lingering.bytes(), 0);
        drain_socket(&mut a);
        from_host(&mut a, 15, Type::Window, &(mib as u32).to_le_bytes());
        assert!(
            sent_on(&a, 15)
                .reset
                .is_some_and(|r| r.contains("session_not_found"))
        );
    }

    /// Review of PR 916: an in-hand answer (`session.list`) that found no room because the connection's outstanding
    /// data was at its cap sends once credit comes back on another stream.
    #[test]
    fn an_answer_waiting_for_connection_credit_resumes() {
        let mut a = Agent::new();
        a.link = Some(link_with(HashMap::new()));
        let window = mux::conn::INITIAL_WINDOW as usize;
        record_of(
            &mut a,
            1,
            "s-big",
            &vec![b'o'; window + 1000],
            b"",
            Instant::now(),
        );
        // Readers that each hold a window of unread output fill the connection's 64 MiB outstanding.
        let readers = (mux::conn::MAX_BUFFERED as usize).div_ceil(window) as u32;
        for i in 0..readers {
            open(
                &mut a,
                3 + 2 * i,
                "attach",
                json!({"session": "s-big", "offset": 0}),
            );
            drain_socket(&mut a);
        }
        assert!(a.link.as_ref().unwrap().conn.outstanding_out() >= mux::conn::MAX_BUFFERED);
        // The list finds no room on the connection.
        let list = 3 + 2 * readers;
        open(&mut a, list, "session.list", json!({}));
        assert!(sent_on(&a, list).data.is_empty());
        // The host reads the first readers' output and returns credit on their streams; the list then sends.
        for i in 0..8 {
            if sent_on(&a, list).close.is_some() {
                break;
            }
            from_host(
                &mut a,
                3 + 2 * i,
                Type::Window,
                &(window as u32).to_le_bytes(),
            );
        }
        let got = sent_on(&a, list);
        assert!(
            String::from_utf8(got.data).unwrap().contains("s-big"),
            "the list never resumed"
        );
        assert!(got.close.is_some());
    }

    /// Review of PR 916: a command whose exit the host read takes no new reader after the window from that first read,
    /// even while a slow reader still holds the session; that reader stays attached.
    #[test]
    fn a_held_session_takes_no_new_reader_after_its_window() {
        let mut a = Agent::new();
        a.link = Some(link_with(HashMap::new()));
        exited_session(&mut a, 1, "s-held", b"out", b"");
        let s = a.sessions.get_mut(&1).unwrap();
        s.delivered = true;
        s.first_read = Some(Instant::now() - linger::WINDOW - std::time::Duration::from_secs(1));
        s.attached.push(session::Attach {
            stream: 99,
            sent: 0,
            follow: true,
            output: true,
        });
        open(
            &mut a,
            3,
            "attach",
            json!({"session": "s-held", "offset": 0}),
        );
        assert!(
            sent_on(&a, 3)
                .reset
                .is_some_and(|r| r.contains("session_not_found"))
        );
        assert_eq!(
            a.sessions[&1].attached.len(),
            1,
            "the slow reader was detached"
        );
        // Within the window, a new reader still attaches.
        a.sessions.get_mut(&1).unwrap().first_read = Some(Instant::now());
        open(
            &mut a,
            5,
            "attach",
            json!({"session": "s-held", "offset": 0}),
        );
        assert!(sent_on(&a, 5).reset.is_none());
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    fn path_of(cmd: &Command) -> Option<String> {
        cmd.get_envs()
            .find(|(k, _)| *k == "PATH")
            .and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
    }

    #[test]
    fn a_command_gets_the_standard_path_when_the_agent_has_none() {
        let mut cmd = Command::new("/bin/sh");
        cmd.env_clear();
        default_path(&mut cmd, None);
        let out = cmd.args(["-c", "echo \"$PATH\""]).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), DEFAULT_PATH);
    }

    #[test]
    fn the_agents_own_path_is_kept() {
        let mut cmd = Command::new("/bin/sh");
        default_path(&mut cmd, Some("/opt/bin:/usr/bin".into()));
        assert_eq!(path_of(&cmd), None, "the inherited PATH is left as it is");
    }

    #[test]
    fn the_sandbox_or_request_env_may_set_another() {
        let mut cmd = Command::new("/bin/sh");
        default_path(&mut cmd, None);
        cmd.env("PATH", "/custom/bin");
        assert_eq!(path_of(&cmd).as_deref(), Some("/custom/bin"));
    }

    #[test]
    fn a_program_is_found_on_the_default_path() {
        // `env` is in /usr/bin: found by name only through the PATH default_path gives.
        let mut cmd = Command::new("env");
        cmd.env_clear();
        default_path(&mut cmd, None);
        let out = cmd.output().unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains(&format!("PATH={DEFAULT_PATH}")));
    }
}
