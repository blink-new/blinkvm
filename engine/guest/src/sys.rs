//! Thin wrappers over the system calls the agent uses: vsock, epoll, signalfd, clock, host name and entropy.

use std::io;
use std::os::fd::RawFd;

pub fn check(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

pub fn vsock_listen(port: u32) -> io::Result<RawFd> {
    unsafe {
        let fd = check(libc::socket(
            libc::AF_VSOCK,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        ))?;
        let mut addr: libc::sockaddr_vm = std::mem::zeroed();
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_cid = libc::VMADDR_CID_ANY;
        addr.svm_port = port;
        check(libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        ))?;
        check(libc::listen(fd, 128))?;
        Ok(fd)
    }
}

pub fn accept(fd: RawFd) -> io::Result<RawFd> {
    unsafe {
        check(libc::accept4(
            fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        ))
    }
}

pub fn set_nonblocking(fd: RawFd) {
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
    }
}

pub struct Epoll(pub RawFd);

impl Epoll {
    pub fn new() -> io::Result<Epoll> {
        Ok(Epoll(unsafe {
            check(libc::epoll_create1(libc::EPOLL_CLOEXEC))?
        }))
    }
    pub fn add(&self, fd: RawFd, events: u32) -> io::Result<()> {
        let mut ev = libc::epoll_event {
            events,
            u64: fd as u64,
        };
        unsafe { check(libc::epoll_ctl(self.0, libc::EPOLL_CTL_ADD, fd, &mut ev)) }.map(|_| ())
    }
    pub fn modify(&self, fd: RawFd, events: u32) {
        let mut ev = libc::epoll_event {
            events,
            u64: fd as u64,
        };
        unsafe { libc::epoll_ctl(self.0, libc::EPOLL_CTL_MOD, fd, &mut ev) };
    }
    pub fn delete(&self, fd: RawFd) {
        unsafe { libc::epoll_ctl(self.0, libc::EPOLL_CTL_DEL, fd, std::ptr::null_mut()) };
    }
    pub fn wait(&self, events: &mut [libc::epoll_event], timeout_ms: i32) -> usize {
        let n = unsafe {
            libc::epoll_wait(self.0, events.as_mut_ptr(), events.len() as i32, timeout_ms)
        };
        n.max(0) as usize
    }
}

/// Blocks SIGCHLD and returns a signalfd that reports it, so the agent reaps every child, orphans included.
pub fn sigchld_fd() -> io::Result<RawFd> {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGCHLD);
        check(libc::sigprocmask(
            libc::SIG_BLOCK,
            &set,
            std::ptr::null_mut(),
        ))?;
        check(libc::signalfd(
            -1,
            &set,
            libc::SFD_NONBLOCK | libc::SFD_CLOEXEC,
        ))
    }
}

pub fn drain_signalfd(fd: RawFd) {
    let mut buf = [0u8; 128 * 8];
    while unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) } > 0 {}
}

/// Reaps one exited child: its pid and its wait status.
pub fn reap() -> Option<(i32, i32)> {
    let mut status = 0;
    let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
    if pid > 0 { Some((pid, status)) } else { None }
}

/// How far a guest clock may run ahead of the host's stamp and keep its time (ns): about 7 times the largest lateness
/// measured (issue 576).
const CLOCK_LEAD_KEPT: i64 = 1_000_000_000;

/// Whether the host's time `t` moves a guest clock that reads `now`: forward always, back only when the guest leads by
/// more than `CLOCK_LEAD_KEPT`. The host stamps the time when it sends the call, so it arrives behind by the call's own
/// time: a late stamp after a pause in memory leaves the clock as it is, and a real lead does not last.
pub fn clock_moves(t: i64, now: i64) -> bool {
    t > 0 && (t > now || now - t > CLOCK_LEAD_KEPT)
}

/// Sets the wall clock to `unix_nano`, unless the guest's clock leads it by at most `CLOCK_LEAD_KEPT` (`clock_moves`).
pub fn set_clock(unix_nano: i64) -> io::Result<()> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { check(libc::clock_gettime(libc::CLOCK_REALTIME, &mut now)) }?;
    if !clock_moves(unix_nano, now.tv_sec * 1_000_000_000 + now.tv_nsec) {
        return Ok(());
    }
    let ts = libc::timespec {
        tv_sec: unix_nano / 1_000_000_000,
        tv_nsec: unix_nano % 1_000_000_000,
    };
    unsafe { check(libc::clock_settime(libc::CLOCK_REALTIME, &ts)) }.map(|_| ())
}

pub fn set_hostname(name: &str) -> io::Result<()> {
    unsafe { check(libc::sethostname(name.as_ptr().cast(), name.len())) }.map(|_| ())
}

/// Mounts cgroup v2 at /sys/fs/cgroup (delegated, `nsdelegate`), as the template's init does since Docker and k3s
/// need it, when no cgroup file system is mounted yet: a template built before its init did, or an image whose init
/// does not. A machine whose init mounts one (systemd in a CI job VM, or a cgroup v1 layout) is left as it is.
/// Best effort: a failure changes nothing.
pub fn mount_cgroup2() {
    if cgroup_mounted(&std::fs::read_to_string("/proc/self/mounts").unwrap_or_default()) {
        return;
    }
    let _ = std::fs::create_dir_all("/sys/fs/cgroup");
    unsafe {
        libc::mount(
            c"cgroup2".as_ptr(),
            c"/sys/fs/cgroup".as_ptr(),
            c"cgroup2".as_ptr(),
            0,
            c"nsdelegate".as_ptr().cast(),
        );
    }
}

/// Whether a `/proc/mounts` listing has a cgroup file system mounted anywhere (cgroup v2 or any cgroup v1 hierarchy).
pub fn cgroup_mounted(mounts: &str) -> bool {
    mounts
        .lines()
        .any(|l| matches!(l.split_whitespace().nth(2), Some("cgroup2" | "cgroup")))
}

/// Makes the machine's hostname resolve, as a container's runtime does (sudo, among others, warns "unable to resolve
/// host" on every call otherwise). Best effort: a failure changes nothing.
pub fn resolve_hostname() {
    let mut buf = [0u8; 256];
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
        return;
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let _ = resolve_hostname_in(std::path::Path::new("/etc/hosts"), &buf[..len]);
}

/// Makes `localhost` and `host` resolve through the hosts file at `path`, as a container's runtime does: it appends
/// `127.0.0.1 localhost` when no IPv4 line names localhost, `::1 localhost ip6-localhost ip6-loopback` when no IPv6
/// line does, and `127.0.1.1 <host>` (as Debian's installer writes it) when no line names `host` (hosts_missing). A
/// template whose hosts file is empty would otherwise resolve localhost through DNS, to `::1` only. The file is read as
/// bytes (it may hold any encoding) and only ever appended to, never rewritten; a link, a FIFO or anything else but a
/// regular file, or a file that cannot be read, is left alone (every open is non-blocking and checked with fstat
/// before it is read or written, so nothing at the path can hold the agent's start); a missing file is made, with all
/// three lines, only if it is still missing.
pub fn resolve_hostname_in(path: &std::path::Path, host: &[u8]) -> io::Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    let nofollow = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nofollow)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .custom_flags(nofollow)
                .open(path)?;
            return f.write_all(&hosts_missing(b"", host));
        }
        Err(e) => return Err(e), // a link (ELOOP) or anything unreadable stays as it is
    };
    if !f.metadata()?.file_type().is_file() {
        return Ok(());
    }
    let mut current = Vec::new();
    f.read_to_end(&mut current)?;
    let mut add = hosts_missing(&current, host);
    if add.is_empty() {
        return Ok(());
    }
    // A FIFO put there since opens no writer (ENXIO) and anything else but a regular file is left: never blocks.
    let mut out = std::fs::OpenOptions::new()
        .append(true)
        .custom_flags(nofollow)
        .open(path)?;
    if !out.metadata()?.file_type().is_file() {
        return Ok(());
    }
    // A newline first, always: whatever another writer appended last, even unterminated, ends there, so the lines
    // added are never read as its aliases. At worst it leaves a blank line, which a hosts file allows.
    add.insert(0, b'\n');
    out.write_all(&add)
}

/// The lines to append to a hosts file holding `current` so that localhost resolves on IPv4 and on IPv6, and `host`
/// resolves: each only when no line covers it already. A `host` that is not one word (empty, with white space, `#` or
/// NUL) gets no line.
pub fn hosts_missing(current: &[u8], host: &[u8]) -> Vec<u8> {
    let mut add = Vec::new();
    if !hosts_names_at(current, b"localhost", Some(false)) {
        add.extend_from_slice(b"127.0.0.1\tlocalhost\n");
    }
    if !hosts_names_at(current, b"localhost", Some(true)) {
        add.extend_from_slice(b"::1\tlocalhost ip6-localhost ip6-loopback\n");
    }
    let word = !host.is_empty()
        && !host
            .iter()
            .any(|&b| b.is_ascii_whitespace() || b == b'#' || b == 0);
    if word && !hosts_names(current, host) && !hosts_names(&add, host) {
        add.extend_from_slice(b"127.0.1.1\t");
        add.extend_from_slice(host);
        add.push(b'\n');
    }
    add
}

/// Whether a line of a hosts file names `host` (an alias after the address, any case, before a comment).
pub fn hosts_names(hosts: &[u8], host: &[u8]) -> bool {
    hosts_names_at(hosts, host, None)
}

/// hosts_names for loopback lines of one address family: `Some(true)` an address that parses as the IPv6 loopback,
/// `Some(false)` one that parses as an IPv4 loopback (127.0.0.0/8); a malformed address counts for neither.
fn hosts_names_at(hosts: &[u8], host: &[u8], v6: Option<bool>) -> bool {
    hosts.split(|&b| b == b'\n').any(|l| {
        let l = l.split(|&b| b == b'#').next().unwrap_or(&[]);
        let mut fields = l
            .split(|b| b.is_ascii_whitespace())
            .filter(|f| !f.is_empty());
        let Some(addr) = fields.next() else {
            return false;
        };
        if let Some(v6) = v6 {
            let addr = std::str::from_utf8(addr).unwrap_or("");
            let loopback = if v6 {
                addr.parse::<std::net::Ipv6Addr>()
                    .is_ok_and(|a| a.is_loopback())
            } else {
                addr.parse::<std::net::Ipv4Addr>()
                    .is_ok_and(|a| a.is_loopback())
            };
            if !loopback {
                return false;
            }
        }
        fields.any(|n| n.eq_ignore_ascii_case(host))
    })
}

/// Adds bytes to the kernel's entropy pool and credits them (RNDADDENTROPY).
pub fn add_entropy(bytes: &[u8]) -> io::Result<()> {
    const RNDADDENTROPY: libc::c_ulong = 0x4008_5203;
    let mut buf = Vec::with_capacity(8 + bytes.len());
    buf.extend_from_slice(&((bytes.len() * 8) as i32).to_ne_bytes());
    buf.extend_from_slice(&(bytes.len() as i32).to_ne_bytes());
    buf.extend_from_slice(bytes);
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/urandom")?;
    use std::os::fd::AsRawFd;
    unsafe { check(libc::ioctl(f.as_raw_fd(), RNDADDENTROPY as _, buf.as_ptr())) }.map(|_| ())
}

pub fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Decodes standard base64 (with or without padding).
pub fn base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Raises the open-file limit: as the first process the agent starts with 1,024, and every command holds pipes.
pub fn raise_fd_limit(n: u64) {
    let lim = libc::rlimit {
        rlim_cur: n,
        rlim_max: n,
    };
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) };
}

/// A one-shot monotonic timer for the idle check; disarmed it costs nothing.
pub fn timerfd() -> io::Result<RawFd> {
    unsafe {
        check(libc::timerfd_create(
            libc::CLOCK_MONOTONIC,
            libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
        ))
    }
}

pub fn timer_arm(fd: RawFd, ms: u64) {
    let ms = ms.max(1);
    let spec = libc::itimerspec {
        it_interval: libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        it_value: libc::timespec {
            tv_sec: (ms / 1000) as i64,
            tv_nsec: ((ms % 1000) * 1_000_000) as i64,
        },
    };
    unsafe { libc::timerfd_settime(fd, 0, &spec, std::ptr::null_mut()) };
}

/// Arms a periodic timer: it fires every `ms`.
pub fn timer_every(fd: RawFd, ms: u64) {
    let ms = ms.max(1);
    let t = libc::timespec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    let spec = libc::itimerspec {
        it_interval: t,
        it_value: t,
    };
    unsafe { libc::timerfd_settime(fd, 0, &spec, std::ptr::null_mut()) };
}

pub fn timer_disarm(fd: RawFd) {
    let spec: libc::itimerspec = unsafe { std::mem::zeroed() };
    unsafe { libc::timerfd_settime(fd, 0, &spec, std::ptr::null_mut()) };
}

/// Reads a timerfd: the periods that passed since the last read (0 when none).
pub fn timer_read(fd: RawFd) -> u64 {
    let mut total = 0u64;
    let mut buf = [0u8; 8];
    while unsafe { libc::read(fd, buf.as_mut_ptr().cast(), 8) } == 8 {
        total = total.saturating_add(u64::from_ne_bytes(buf));
    }
    total
}

pub fn drain(fd: RawFd) {
    let mut buf = [0u8; 4096];
    while unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) } > 0 {}
}

/// Watches a directory for files appearing, being renamed in, changing, being deleted or closed after writing. Closes
/// of files opened only for reading are left out: the agent's own lock checks open files that way, and watching them
/// would wake it for its own reads.
pub fn inotify_dir(path: &str) -> io::Result<RawFd> {
    unsafe {
        let fd = check(libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC))?;
        let c = std::ffi::CString::new(path).unwrap();
        let mask = libc::IN_CREATE
            | libc::IN_MOVED_TO
            | libc::IN_ATTRIB
            | libc::IN_CLOSE_WRITE
            | libc::IN_DELETE;
        check(libc::inotify_add_watch(fd, c.as_ptr(), mask))?;
        Ok(fd)
    }
}

pub fn write_proc(path: &str, value: &str) -> io::Result<()> {
    std::fs::write(path, value)
}

/// A new terminal of `cols` by `rows`: its master and slave sides.
pub fn openpty(cols: u16, rows: u16) -> io::Result<(std::fs::File, std::fs::File)> {
    use std::os::fd::FromRawFd;
    let (mut m, mut s) = (0, 0);
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        check(libc::openpty(
            &mut m,
            &mut s,
            std::ptr::null_mut(),
            std::ptr::null(),
            &ws,
        ))?;
        libc::fcntl(m, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(s, libc::F_SETFD, libc::FD_CLOEXEC);
        Ok((std::fs::File::from_raw_fd(m), std::fs::File::from_raw_fd(s)))
    }
}

pub fn set_winsize(fd: RawFd, cols: u16, rows: u16) -> io::Result<()> {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe { check(libc::ioctl(fd, libc::TIOCSWINSZ as _, &ws)) }.map(|_| ())
}

/// A signal's number from its name, with or without the SIG prefix.
pub fn signal_number(name: &str) -> Option<i32> {
    let n = name.trim_start_matches("SIG");
    Some(match n {
        "HUP" => libc::SIGHUP,
        "INT" => libc::SIGINT,
        "QUIT" => libc::SIGQUIT,
        "KILL" => libc::SIGKILL,
        "USR1" => libc::SIGUSR1,
        "USR2" => libc::SIGUSR2,
        "TERM" => libc::SIGTERM,
        "CONT" => libc::SIGCONT,
        "STOP" => libc::SIGSTOP,
        "TSTP" => libc::SIGTSTP,
        "WINCH" => libc::SIGWINCH,
        _ => return None,
    })
}

/// Renames `from` to `to` only if `to` does not exist (renameat2 with RENAME_NOREPLACE).
pub fn rename_noreplace(from: &str, to: &str) -> io::Result<()> {
    let (f, t) = (std::ffi::CString::new(from)?, std::ffi::CString::new(to)?);
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            f.as_ptr(),
            libc::AT_FDCWD,
            t.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Total and free bytes of the filesystem holding `path`.
pub fn statvfs(path: &str) -> io::Result<(u64, u64)> {
    let c = std::ffi::CString::new(path)?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    unsafe { check(libc::statvfs(c.as_ptr(), &mut s))? };
    let f = s.f_frsize as u64;
    Ok((s.f_blocks as u64 * f, s.f_bavail as u64 * f))
}

/// Freezes (FIFREEZE) or thaws (FITHAW) the filesystem `fd` is open on.
pub fn freeze(fd: RawFd, on: bool) -> io::Result<()> {
    const FIFREEZE: libc::c_ulong = 0xC004_5877;
    const FITHAW: libc::c_ulong = 0xC004_5878;
    let req = if on { FIFREEZE } else { FITHAW };
    unsafe { check(libc::ioctl(fd, req as _, 0)) }.map(|_| ())
}

#[cfg(test)]
mod clock_tests {
    use super::clock_moves;

    #[test]
    fn a_late_stamp_never_steps_the_clock_back_and_a_real_lead_does_not_last() {
        const S: i64 = 1_000_000_000;
        let now = 1_800_000_000 * S;
        let cases = [
            (0, now, false),
            (now + 1, now, true),
            (now, now, false),
            (now - S / 2, now, false),
            (now - S, now, false),
            (now - 3 * S / 2, now, true),
            (now - 30 * 86_400 * S, now, true),
        ];
        for (t, n, want) in cases {
            assert_eq!(clock_moves(t, n), want, "clock_moves({t}, {n})");
        }
    }
}

/// A user of the guest, from /etc/passwd: the `user` of an exec, a file write or a mkdir (engine/mux/SPEC.md 4.1, 4.2).
#[derive(Debug, Clone, PartialEq)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

/// Looks up a user by name, or by number (a uid with no entry is that uid, its own group, home `/`). The id 4294967295
/// is never a user: to the kernel's ownership calls it means "leave this unchanged".
pub fn lookup_user(spec: &str) -> Option<User> {
    lookup_user_in(
        &std::fs::read_to_string("/etc/passwd").unwrap_or_default(),
        spec,
    )
}

pub fn lookup_user_in(passwd: &str, spec: &str) -> Option<User> {
    if spec.is_empty() {
        return None;
    }
    let by_id = spec.parse::<u32>().ok();
    if by_id == Some(u32::MAX) {
        return None;
    }
    for line in passwd.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        let (Ok(uid), Ok(gid)) = (f[2].parse::<u32>(), f[3].parse::<u32>()) else {
            continue;
        };
        if uid == u32::MAX || gid == u32::MAX {
            continue;
        }
        if f[0] == spec || by_id == Some(uid) {
            let home = if f[5].is_empty() { "/" } else { f[5] };
            return Some(User {
                name: f[0].to_string(),
                uid,
                gid,
                home: home.to_string(),
            });
        }
    }
    by_id.map(|uid| User {
        name: uid.to_string(),
        uid,
        gid: uid,
        home: "/".into(),
    })
}

/// The groups a command run as `user` takes, as login(1) and a container's runtime give them: the user's own group
/// first, then every group /etc/group lists the user's name in (as `id` shows them), each once.
pub fn groups_of(user: &User) -> Vec<libc::gid_t> {
    groups_in(
        &std::fs::read_to_string("/etc/group").unwrap_or_default(),
        user,
    )
}

pub fn groups_in(group: &str, user: &User) -> Vec<libc::gid_t> {
    let mut gids = vec![user.gid as libc::gid_t];
    for line in group.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 4 {
            continue;
        }
        let Ok(gid) = f[2].parse::<libc::gid_t>() else {
            continue;
        };
        if gid == libc::gid_t::MAX || gids.contains(&gid) {
            continue;
        }
        if f[3].split(',').any(|m| m == user.name) {
            gids.push(gid);
        }
    }
    gids
}

/// Becomes `uid` with group `gid` and supplementary `groups`, then enters `dir` as that user, in a child between fork
/// and exec (Command::pre_exec): what std's `uid`, `gid` and `current_dir` do, in std's order, except that std gives the
/// child no supplementary group at all. A directory the user may not enter fails as it does with std. Only system
/// calls, so it is safe there. An agent that is not root cannot set groups and keeps its own, as std does.
pub fn become_user(
    uid: u32,
    gid: u32,
    groups: &[libc::gid_t],
    dir: &std::ffi::CStr,
) -> io::Result<()> {
    unsafe {
        if libc::getuid() == 0 && libc::setgroups(groups.len() as _, groups.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        check(libc::setgid(gid))?;
        check(libc::setuid(uid))?;
        check(libc::chdir(dir.as_ptr()))?;
    }
    Ok(())
}

/// Runs `f` with this thread's filesystem identity set to `user` (its uid, its group and no other group), then back:
/// every file and folder `f` makes is the user's, and the kernel checks the user's own permissions on every path it
/// touches, so no link or folder the sandbox's code swaps in makes the agent (root) change what the user could not.
/// Only the calling thread changes (setfsuid, setfsgid and the raw setgroups system call are per thread), and its
/// identity comes back, capabilities included, before this returns, also when `f` panics; an identity that cannot be
/// put back aborts the agent rather than let it go on with the user's. With no user, `f` runs as the agent.
pub fn as_user<T>(user: Option<&User>, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let Some(u) = user else { return f() };
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut saved = vec![0 as libc::gid_t; count as usize];
    let n = unsafe { libc::getgroups(count, saved.as_mut_ptr()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    saved.truncate(n as usize);
    let own = [u.gid as libc::gid_t];
    if unsafe { libc::syscall(libc::SYS_setgroups, 1 as libc::c_long, own.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = Identity {
        uid: unsafe { libc::setfsuid(u32::MAX) } as u32,
        gid: unsafe { libc::setfsgid(u32::MAX) } as u32,
        groups: saved,
    };
    unsafe {
        libc::setfsgid(u.gid);
        libc::setfsuid(u.uid);
    }
    // setfsuid answers the previous id whether or not it took the new one: asking again (with an id it refuses)
    // answers the one in force.
    let now_uid = unsafe { libc::setfsuid(u32::MAX) } as u32;
    let now_gid = unsafe { libc::setfsgid(u32::MAX) } as u32;
    let r = if now_uid == u.uid && now_gid == u.gid {
        f()
    } else {
        Err(io::Error::from_raw_os_error(libc::EPERM))
    };
    drop(guard);
    r
}

/// The thread's filesystem identity before as_user changed it: put back when dropped, or the agent aborts.
struct Identity {
    uid: u32,
    gid: u32,
    groups: Vec<libc::gid_t>,
}

impl Drop for Identity {
    fn drop(&mut self) {
        let ok = unsafe {
            libc::setfsuid(self.uid);
            libc::setfsgid(self.gid);
            libc::syscall(
                libc::SYS_setgroups,
                self.groups.len() as libc::c_long,
                self.groups.as_ptr(),
            ) == 0
                && libc::setfsuid(u32::MAX) as u32 == self.uid
                && libc::setfsgid(u32::MAX) as u32 == self.gid
        };
        if !ok {
            eprintln!("guest: could not put the agent's own identity back after a call as a user");
            std::process::abort();
        }
    }
}

#[cfg(test)]
mod user_tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\nbad line\nuser:x:1000:1001::/home/user:/bin/bash\nnohome:x:1002:1002:::/bin/sh\n";

    #[test]
    fn users_by_name_and_number() {
        assert_eq!(
            lookup_user_in(PASSWD, "user"),
            Some(User {
                name: "user".into(),
                uid: 1000,
                gid: 1001,
                home: "/home/user".into()
            })
        );
        assert_eq!(
            lookup_user_in(PASSWD, "1000").map(|u| u.name),
            Some("user".into())
        );
        assert_eq!(
            lookup_user_in(PASSWD, "0").map(|u| u.home),
            Some("/root".into())
        );
        assert_eq!(
            lookup_user_in(PASSWD, "nohome").map(|u| u.home),
            Some("/".into())
        );
        // A uid with no entry is that uid, its own group, home /; an unknown name is no user.
        assert_eq!(
            lookup_user_in(PASSWD, "4242"),
            Some(User {
                name: "4242".into(),
                uid: 4242,
                gid: 4242,
                home: "/".into()
            })
        );
        assert_eq!(lookup_user_in(PASSWD, "ghost"), None);
        assert_eq!(lookup_user_in(PASSWD, ""), None);
    }

    /// A command run as a user cannot start in a directory the user may not enter: it fails as std's own order
    /// (credentials first, then the directory) makes it fail, never starting there as root would. Run as root (the
    /// agent's identity); skipped otherwise.
    #[test]
    fn a_user_cannot_start_in_a_directory_it_may_not_enter() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let root = std::env::temp_dir().join(format!("guest-cwd-{}", std::process::id()));
        let inner = root.join("x");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = std::ffi::CString::new(inner.to_str().unwrap()).unwrap();
        let ours = unsafe {
            std::process::Command::new("/bin/true")
                .pre_exec(move || become_user(65534, 65534, &[65534], &dir))
                .status()
        };
        let stds = std::process::Command::new("/bin/true")
            .uid(65534)
            .gid(65534)
            .current_dir(&inner)
            .status();
        // As root, the same directory is entered.
        let dir = std::ffi::CString::new(inner.to_str().unwrap()).unwrap();
        let as_root = unsafe {
            std::process::Command::new("/bin/true")
                .pre_exec(move || become_user(0, 0, &[0], &dir))
                .status()
        };
        std::fs::remove_dir_all(&root).unwrap();
        let ours = ours.expect_err("a user started in a directory it may not enter");
        let stds = stds.expect_err("std started a user in a directory it may not enter");
        assert_eq!(ours.raw_os_error(), Some(libc::EACCES));
        assert_eq!(ours.raw_os_error(), stds.raw_os_error());
        assert!(as_root.unwrap().success());
    }

    #[test]
    fn localhost_and_the_hostname_resolve_once_and_only_when_nothing_names_them() {
        let dir = std::env::temp_dir().join(format!("guest-hosts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let hosts = dir.join("hosts");
        // A file in Latin-1 (not UTF-8) that names localhost, without a last newline: every byte stays, and only the
        // hostname's line is added.
        let latin1 =
            b"127.0.0.1\tlocalhost\n::1 localhost ip6-localhost\n10.0.0.9 db # caf\xe9 r\xe9seau"
                .to_vec();
        std::fs::write(&hosts, &latin1).unwrap();
        resolve_hostname_in(&hosts, b"sandbox").unwrap();
        let mut want = latin1.clone();
        want.extend_from_slice(b"\n127.0.1.1\tsandbox\n");
        assert_eq!(std::fs::read(&hosts).unwrap(), want);
        // An empty file (the default template's before boot) ends with localhost on both families and the hostname.
        let empty = dir.join("empty");
        std::fs::write(&empty, b"").unwrap();
        resolve_hostname_in(&empty, b"sandbox").unwrap();
        assert_eq!(
            std::fs::read(&empty).unwrap(),
            b"\n127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n127.0.1.1\tsandbox\n"
        );
        // localhost on IPv4 only, the file ending in a newline: a blank line, then the IPv6 line and the hostname's; the
        // existing line stays first.
        let v4 = dir.join("v4");
        std::fs::write(&v4, b"127.0.0.1 localhost\n").unwrap();
        resolve_hostname_in(&v4, b"sandbox").unwrap();
        assert_eq!(
            std::fs::read(&v4).unwrap(),
            b"127.0.0.1 localhost\n\n::1\tlocalhost ip6-localhost ip6-loopback\n127.0.1.1\tsandbox\n"
        );
        // Named already (now, or by an alias in any case): nothing changes.
        resolve_hostname_in(&hosts, b"sandbox").unwrap();
        resolve_hostname_in(&hosts, b"SANDBOX").unwrap();
        assert_eq!(std::fs::read(&hosts).unwrap(), want);
        // A name only in a comment does not count.
        assert!(!hosts_names(b"127.0.0.1 localhost # sandbox\n", b"sandbox"));
        assert!(hosts_names(b"10.0.0.5  web Sandbox\n", b"sandbox"));
        // A link is left alone, and so is what it points to.
        let target = dir.join("target");
        std::fs::write(&target, b"127.0.0.1 localhost\n").unwrap();
        let link = dir.join("hosts-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(resolve_hostname_in(&link, b"sandbox").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"127.0.0.1 localhost\n");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // A missing file is made, with localhost.
        let missing = dir.join("missing");
        resolve_hostname_in(&missing, b"sandbox").unwrap();
        assert_eq!(
            std::fs::read(&missing).unwrap(),
            b"127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n127.0.1.1\tsandbox\n"
        );
        // A FIFO at the path, with no writer: the call returns at once and leaves it as it is.
        let fifo = dir.join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let at = fifo.clone();
        std::thread::spawn(move || tx.send(resolve_hostname_in(&at, b"sandbox")).unwrap());
        let res = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("a FIFO at the hosts file's path held the call");
        assert!(res.is_ok());
        assert!(std::os::unix::fs::FileTypeExt::is_fifo(
            &std::fs::symlink_metadata(&fifo).unwrap().file_type()
        ));
        // No name, or one that is not a single word, adds nothing to a file that resolves localhost.
        resolve_hostname_in(&hosts, b"").unwrap();
        resolve_hostname_in(&hosts, b"a b").unwrap();
        assert_eq!(std::fs::read(&hosts).unwrap(), want);
        // A last line without its newline gets one before the lines added, so they never become its aliases.
        let partial = dir.join("partial");
        std::fs::write(&partial, b"10.0.0.9 db").unwrap();
        resolve_hostname_in(&partial, b"sandbox").unwrap();
        assert_eq!(
            std::fs::read(&partial).unwrap(),
            b"10.0.0.9 db\n127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n127.0.1.1\tsandbox\n"
        );
        // Malformed addresses that name localhost do not count: the real lines are added.
        let malformed = dir.join("malformed");
        std::fs::write(&malformed, b"invalid localhost\n::invalid localhost\n").unwrap();
        resolve_hostname_in(&malformed, b"sandbox").unwrap();
        assert_eq!(
            std::fs::read(&malformed).unwrap(),
            b"invalid localhost\n::invalid localhost\n\n127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n127.0.1.1\tsandbox\n"
        );
        // A hostname of localhost adds no third line.
        assert_eq!(
            hosts_missing(b"", b"localhost"),
            b"127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n".to_vec()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_mounted_cgroup_is_found_in_proc_mounts() {
        const BASE: &str = "proc /proc proc rw,relatime 0 0\nsysfs /sys sysfs rw,relatime 0 0\n/dev/vda / ext4 rw 0 0\n";
        // cgroup v2 (systemd's, or the init's): mounted.
        let v2 = format!(
            "{BASE}cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate 0 0\n"
        );
        assert!(cgroup_mounted(&v2));
        // A cgroup v1 hierarchy: mounted, left as it is.
        let v1 = format!(
            "{BASE}tmpfs /sys/fs/cgroup tmpfs ro 0 0\ncgroup /sys/fs/cgroup/memory cgroup rw,memory 0 0\n"
        );
        assert!(cgroup_mounted(&v1));
        // None (a template whose init mounts only proc and sysfs): not mounted, so blink-guest mounts it.
        assert!(!cgroup_mounted(BASE));
        assert!(!cgroup_mounted(""));
        // A path or a device named cgroup is no cgroup file system.
        assert!(!cgroup_mounted("cgroup /mnt/cgroup tmpfs rw 0 0\n"));
    }

    #[test]
    fn groups_are_the_users_own_then_each_it_is_a_member_of() {
        const GROUP: &str = "root:x:0:\nsudo:x:27:user\nbad\nusers:x:100:other,user\nuser:x:1000:\ndocker:x:999:other\nsudo2:x:27:user\n";
        let user = User {
            name: "user".into(),
            uid: 1000,
            gid: 1000,
            home: "/home/user".into(),
        };
        // E2B's user: its own group, then sudo (27), as `id` shows them; a gid listed twice counts once.
        assert_eq!(groups_in(GROUP, &user), vec![1000, 27, 100]);
        let other = User {
            name: "nobody".into(),
            uid: 65534,
            gid: 65534,
            home: "/".into(),
        };
        assert_eq!(groups_in(GROUP, &other), vec![65534]);
    }

    #[test]
    fn the_unchanged_id_is_never_a_user() {
        assert_eq!(lookup_user_in(PASSWD, "4294967295"), None);
        let odd = "odd:x:4294967295:1:::/bin/sh\nodd2:x:5:4294967295:::/bin/sh\n";
        assert_eq!(lookup_user_in(odd, "odd"), None);
        assert_eq!(lookup_user_in(odd, "odd2"), None);
    }

    #[test]
    fn without_a_user_the_agent_does_the_work_itself() {
        let r = as_user(None, || Ok(unsafe { libc::setfsuid(u32::MAX) } as u32)).unwrap();
        assert_eq!(r, unsafe { libc::geteuid() });
    }

    /// As root (the guest agent, or `sudo cargo test`): a folder and a file made as a user are the user's, a path only
    /// root may write is refused, and the thread is root again afterwards. Skipped when the tests do not run as root.
    #[test]
    fn as_a_user_files_are_theirs_and_their_permissions_hold() {
        use std::os::unix::fs::MetadataExt;
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let u = User {
            name: "nobody".into(),
            uid: 65534,
            gid: 65534,
            home: "/".into(),
        };
        let base = std::env::temp_dir().join(format!("guest-as-user-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::os::unix::fs::PermissionsExt::from_mode(0o777))
            .unwrap();
        let deep = base.join("a/b");
        as_user(Some(&u), || std::fs::create_dir_all(&deep)).unwrap();
        as_user(Some(&u), || std::fs::write(deep.join("f"), b"x")).unwrap();
        for p in [base.join("a"), deep.clone(), deep.join("f")] {
            let m = std::fs::metadata(&p).unwrap();
            assert_eq!((m.uid(), m.gid()), (65534, 65534), "{p:?}");
        }
        let locked = base.join("root-only");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let denied = as_user(Some(&u), || std::fs::write(locked.join("f"), b"x"));
        assert_eq!(denied.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(unsafe { libc::setfsuid(u32::MAX) }, 0);
        std::fs::write(locked.join("f"), b"root again").unwrap();
        // Bytes written as the user take off set-user-ID, as the kernel does for the user's own write.
        let setuid = deep.join("s");
        std::fs::write(&setuid, b"x").unwrap();
        std::os::unix::fs::chown(&setuid, Some(65534), Some(65534)).unwrap();
        std::fs::set_permissions(
            &setuid,
            std::os::unix::fs::PermissionsExt::from_mode(0o4755),
        )
        .unwrap();
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&setuid)
            .unwrap();
        as_user(Some(&u), || std::io::Write::write_all(&mut f, b"y")).unwrap();
        assert_eq!(std::fs::metadata(&setuid).unwrap().mode() & 0o7777, 0o755);
        let _ = std::fs::remove_dir_all(&base);
    }
}
