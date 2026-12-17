//! What the guest knows about being idle (SPEC section 5.5): CPU time, inbound connections, stay-awake holds, the next
//! timer user space set, and memory before and after a reclaim. Every function reads `/proc` once and keeps no state,
//! so nothing here runs unless the agent is already awake.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;

pub const AWAKE_DIR: &str = "/run/blink/awake";

/// Busy and total jiffies from the first line of /proc/stat. Busy is user, nice, system, irq and softirq; steal
/// (time the hypervisor ran something else) is left out of both, because the guest was not working then.
pub fn cpu_sample() -> (u64, u64) {
    let Ok(s) = fs::read_to_string("/proc/stat") else {
        return (0, 0);
    };
    let Some(line) = s.lines().next() else {
        return (0, 0);
    };
    let v: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    let at = |i: usize| v.get(i).copied().unwrap_or(0);
    let busy = at(0) + at(1) + at(2) + at(5) + at(6);
    (busy, busy + at(3) + at(4))
}

/// Percent of all vCPUs busy between two samples.
pub fn busy_percent(a: (u64, u64), b: (u64, u64)) -> f64 {
    let total = b.1.saturating_sub(a.1);
    if total == 0 {
        return 0.0;
    }
    b.0.saturating_sub(a.0) as f64 * 100.0 / total as f64
}

/// Whether an established TCP connection exists to a port something listens on in the guest.
pub fn inbound_tcp() -> bool {
    let mut listening = Vec::new();
    let mut established = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(s) = fs::read_to_string(path) else {
            continue;
        };
        for line in s.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 {
                continue;
            }
            let port = f[1]
                .rsplit(':')
                .next()
                .and_then(|p| u16::from_str_radix(p, 16).ok());
            match (f[3], port) {
                ("0A", Some(p)) => listening.push(p),
                ("01", Some(p)) => established.push(p),
                _ => {}
            }
        }
    }
    established.iter().any(|p| listening.contains(p))
}

/// Whether any process holds an exclusive lock on a file in the stay-awake directory.
pub fn awake_held() -> bool {
    let Ok(dir) = fs::read_dir(AWAKE_DIR) else {
        return false;
    };
    for e in dir.flatten() {
        let Ok(f) = fs::File::open(e.path()) else {
            continue;
        };
        let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if r != 0 {
            return true;
        }
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_UN) };
    }
    false
}

/// The timer slack the agent gives itself at start. Every process it starts inherits it, and so do their
/// descendants, orphans included: a task whose `timerslack_ns` is this value belongs to the workload. Nanosleep and
/// short poll timeouts carry it as their slack, so their entries in /proc/timer_list can be told apart. It is the
/// kernel's default slack (50 µs) plus 21 ns.
pub const MARK_SLACK: i64 = 50_021;
const MAX_POLL_SLACK: i64 = 100_000_000;

pub fn mark_self() {
    unsafe {
        libc::prctl(
            libc::PR_SET_TIMERSLACK,
            MARK_SLACK as libc::c_ulong,
            0,
            0,
            0,
        )
    };
}

/// The next timer of the workload (SPEC section 5.5), in nanoseconds from now, leaving out timers due sooner than
/// `floor_ns`. The second value says whether such shorter workload timers exist. Timers of anything the agent did not
/// start (the image's own services) are never counted.
pub fn workload_next_timer(floor_ns: i64) -> (Option<i64>, bool) {
    let me = std::process::id().to_string();
    let mut found: Vec<i64> = Vec::new();
    // Long poll, epoll and select waits of the workload: the slack the kernel gives each, its timeout, and when it
    // should end on the monotonic clock (the time the task last ran plus its timeout), when the kernel shows that.
    let mut poll_waits: Vec<(i64, i64, Option<i64>)> = Vec::new();
    let mut posix = false;
    let Ok(procs) = fs::read_dir("/proc") else {
        return (None, false);
    };
    for p in procs.flatten() {
        let pid = p.file_name().to_string_lossy().to_string();
        if !pid.bytes().all(|b| b.is_ascii_digit()) || pid == me {
            continue;
        }
        // Timer slack is shown per process (its threads were created with the process's own slack).
        let slack = fs::read_to_string(format!("/proc/{pid}/timerslack_ns")).ok();
        if slack.as_deref().map(str::trim) != Some(MARK_SLACK.to_string().as_str()) {
            continue;
        }
        let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) else {
            continue;
        };
        for t in tasks.flatten() {
            if let Some(timeout) = poll_timeout_ns(&pid, &t.path()) {
                let slack = (timeout / 1000).clamp(MARK_SLACK, MAX_POLL_SLACK);
                let ends = last_ran_ns(&t.path()).map(|r| r + timeout);
                poll_waits.push((slack, timeout, ends));
            }
        }
        // timerfd: /proc/<pid>/fdinfo shows how long each armed one has left.
        if let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fdinfo")) {
            for fd in fds.flatten() {
                let Ok(info) = fs::read_to_string(fd.path()) else {
                    continue;
                };
                if let Some(left) = timerfd_left(&info) {
                    found.push(left);
                }
            }
        }
        if fs::read_to_string(format!("/proc/{pid}/timers")).is_ok_and(|t| !t.trim().is_empty()) {
            posix = true;
        }
    }
    // Entries of /proc/timer_list: callback, soft expiry (monotonic ns), slack, time left.
    let mut entries: Vec<(String, i64, i64, i64)> = Vec::new();
    if let Ok(list) = fs::read_to_string("/proc/timer_list") {
        let mut func = String::new();
        for line in list.lines() {
            let t = line.trim_start();
            if t.starts_with('#') && t.contains(": <") {
                func = t
                    .split(',')
                    .nth(1)
                    .map(|f| f.trim().to_string())
                    .unwrap_or_default();
                continue;
            }
            let Some(rest) = t.strip_prefix("# expires at ") else {
                continue;
            };
            // "1000-1050 nsecs [in 123 to 173 nsecs]"
            let Some((range, after)) = rest.split_once(" nsecs [in ") else {
                continue;
            };
            let Some((soft, hard)) = range.split_once('-') else {
                continue;
            };
            let (Ok(soft), Ok(hard)) = (soft.parse::<i64>(), hard.parse::<i64>()) else {
                continue;
            };
            let Some(left) = after
                .split_whitespace()
                .next()
                .and_then(|x| x.parse::<i64>().ok())
            else {
                continue;
            };
            entries.push((func.clone(), soft, hard - soft, left.max(0)));
        }
    }
    for (func, _, slack, left) in &entries {
        let ours = match func.as_str() {
            "hrtimer_wakeup" => *slack == MARK_SLACK,
            "posix_timer_fn" | "alarmtimer_fired" => posix,
            _ => false,
        };
        if ours {
            found.push(*left);
        }
    }
    // A long wait's slack is shared with any other task waiting as long, so each wait takes the entry whose expiry is
    // nearest its own expected end; without an expected end it takes the earliest candidate, which can only wake the
    // sandbox early, never late.
    for (slack, timeout, ends) in poll_waits {
        let cands = entries
            .iter()
            .filter(|e| e.0 == "hrtimer_wakeup" && e.2 == slack && e.3 <= timeout);
        let pick = match ends {
            Some(end) => cands
                .min_by_key(|e| (e.1 - end).abs())
                .filter(|e| (e.1 - end).abs() < 2_000_000_000),
            None => cands.min_by_key(|e| e.3),
        };
        if let Some(e) = pick {
            found.push(e.3);
        }
    }
    let short = found.iter().any(|&t| t < floor_ns);
    (found.into_iter().filter(|&t| t >= floor_ns).min(), short)
}

/// When a task last ran, on the scheduler's clock (nanoseconds since boot), from /proc/<pid>/task/<tid>/sched.
fn last_ran_ns(tdir: &std::path::Path) -> Option<i64> {
    let s = fs::read_to_string(tdir.join("sched")).ok()?;
    let line = s
        .lines()
        .find(|l| l.trim_start().starts_with("se.exec_start"))?;
    let ms: f64 = line.split(':').nth(1)?.trim().parse().ok()?;
    Some((ms * 1_000_000.0) as i64)
}

/// Nanoseconds left on an armed timerfd, from its fdinfo.
fn timerfd_left(info: &str) -> Option<i64> {
    let line = info.lines().find(|l| l.starts_with("it_value:"))?;
    let inner = line.split_once('(')?.1.split_once(')')?.0;
    let (s, ns) = inner.split_once(',')?;
    let v = s.trim().parse::<i64>().ok()? * 1_000_000_000 + ns.trim().parse::<i64>().ok()?;
    (v > 0).then_some(v)
}

/// The timeout of a task waiting in poll, epoll or select, from its syscall arguments (and its memory for the
/// variants that pass a pointer); None when it waits forever or is not in one of them.
fn poll_timeout_ns(pid: &str, tdir: &std::path::Path) -> Option<i64> {
    let sc = fs::read_to_string(tdir.join("syscall")).ok()?;
    let f: Vec<&str> = sc.split_whitespace().collect();
    let nr: i64 = f.first()?.parse().ok()?;
    let arg = |i: usize| {
        f.get(i)
            .and_then(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).ok())
    };
    let ms = |v: u64| {
        let v = v as i32 as i64;
        (v > 0).then_some(v * 1_000_000)
    };
    let mem = |ptr: u64, timeval: bool| -> Option<i64> {
        if ptr == 0 {
            return None;
        }
        let f = fs::File::open(format!("/proc/{pid}/mem")).ok()?;
        let mut b = [0u8; 16];
        use std::os::unix::fs::FileExt;
        f.read_exact_at(&mut b, ptr).ok()?;
        let sec = i64::from_ne_bytes(b[..8].try_into().ok()?);
        let sub = i64::from_ne_bytes(b[8..].try_into().ok()?);
        let v = sec * 1_000_000_000 + if timeval { sub * 1000 } else { sub };
        (v > 0).then_some(v)
    };
    match nr {
        232 | 281 => ms(arg(4)?),   // epoll_wait, epoll_pwait: timeout in ms
        7 => ms(arg(3)?),           // poll
        23 => mem(arg(5)?, true),   // select: struct timeval *
        270 => mem(arg(5)?, false), // pselect6: struct timespec *
        271 => mem(arg(3)?, false), // ppoll: struct timespec *
        441 => mem(arg(4)?, false), // epoll_pwait2: struct timespec *
        _ => None,
    }
}

/// MemFree, Cached and MemAvailable from /proc/meminfo, in bytes.
pub fn meminfo() -> (u64, u64, u64) {
    let Ok(s) = fs::read_to_string("/proc/meminfo") else {
        return (0, 0, 0);
    };
    let get = |k: &str| {
        s.lines()
            .find(|l| l.starts_with(k))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    (get("MemFree:"), get("Cached:"), get("MemAvailable:"))
}

pub fn unix_nano_now() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
    ts.tv_sec * 1_000_000_000 + ts.tv_nsec
}

/// `blink-guest awake --for 10m` or `blink-guest awake -- <command>`: holds a stay-awake lock for a time or for the
/// life of a command. The lock is taken before the file is renamed into place, so the agent never sees it unlocked.
pub fn awake_command(args: &[String]) -> i32 {
    let _ = fs::create_dir_all(AWAKE_DIR);
    let pid = std::process::id();
    let tmp = format!("{AWAKE_DIR}/.{pid}");
    let path = format!("{AWAKE_DIR}/{pid}");
    let Ok(f) = fs::File::create(&tmp) else {
        eprintln!("blink-guest awake: cannot create {tmp}");
        return 1;
    };
    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
    let _ = fs::rename(&tmp, &path);
    let code = match args {
        [flag, dur] if flag == "--for" => {
            let Some(secs) = parse_duration(dur) else {
                eprintln!("blink-guest awake: --for takes a duration like 90s, 10m or 2h");
                let _ = fs::remove_file(&path);
                return 2;
            };
            std::thread::sleep(std::time::Duration::from_secs(secs));
            0
        }
        [dash, cmd, rest @ ..] if dash == "--" => std::process::Command::new(cmd)
            .args(rest)
            .status()
            .ok()
            .and_then(|s| s.code())
            .unwrap_or(127),
        _ => {
            eprintln!(
                "usage: blink-guest awake --for <duration> | blink-guest awake -- <command> [args...]"
            );
            2
        }
    };
    let _ = fs::remove_file(&path);
    drop(f);
    code
}

fn parse_duration(s: &str) -> Option<u64> {
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = n.parse().ok()?;
    Some(match unit {
        "" | "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        _ => return None,
    })
}

/// A process as a fan-out child's stop sees it.
#[derive(Clone, Debug)]
pub struct ProcInfo {
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    /// The process name, or its first argument's file name, matches a name in /etc/odr/shard-stop.
    pub named: bool,
    /// The agent started it, or it descends from one the agent started (the timer-slack mark, section 5.5).
    pub workload: bool,
    /// Already dead, waiting to be reaped: it runs nothing.
    pub zombie: bool,
}

/// Which processes a fan-out child stops: every workload process outside the process group `keep`, every named
/// process, and every descendant of a named one (a CI runner's job steps and whatever they started), never the agent
/// itself or init.
pub fn select_stop(procs: &[ProcInfo], keep: Option<i32>, me: i32) -> Vec<i32> {
    let parent: HashMap<i32, i32> = procs.iter().map(|p| (p.pid, p.ppid)).collect();
    let named: HashSet<i32> = procs.iter().filter(|p| p.named).map(|p| p.pid).collect();
    let under_named = |pid: i32| {
        let mut cur = pid;
        for _ in 0..procs.len() {
            if named.contains(&cur) {
                return true;
            }
            match parent.get(&cur) {
                Some(&pp) if pp > 1 && pp != cur => cur = pp,
                _ => return false,
            }
        }
        false
    };
    procs
        .iter()
        .filter(|p| p.pid != me && p.pid != 1)
        .filter(|p| under_named(p.pid) || (p.workload && Some(p.pgid) != keep))
        .map(|p| p.pid)
        .collect()
}

/// For a fan-out child: kills every workload process (one the agent started, or a descendant) outside the process
/// group `keep`, and every process the image names in /etc/odr/shard-stop (one name per line, matched against the
/// process name or its first argument's file name) with all of its descendants. The image's own services stay up.
/// Returns the processes stopped.
pub fn stop_outside(keep: Option<i32>) -> Vec<i32> {
    let (names, _) = shard_stop();
    let me = std::process::id() as i32;
    // A named process may start a child between the scan and the kill: scan again until a pass finds nothing new.
    let mut stopped: Vec<i32> = Vec::new();
    for _ in 0..4 {
        let fresh: Vec<i32> = select_stop(&scan_procs(&names), keep, me)
            .into_iter()
            .filter(|pid| !stopped.contains(pid))
            .collect();
        if fresh.is_empty() {
            break;
        }
        for pid in fresh {
            if unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
                stopped.push(pid);
            }
        }
    }
    stopped
}

/// What a fan-out child stops that is still alive (zombies run nothing): empty once `stop_outside` and `kill_cgroups`
/// have done their work. The child's network opens only after this is empty.
pub fn leftovers(keep: Option<i32>) -> Vec<i32> {
    let (names, _) = shard_stop();
    let procs: Vec<ProcInfo> = scan_procs(&names)
        .into_iter()
        .filter(|p| !p.zombie)
        .collect();
    select_stop(&procs, keep, std::process::id() as i32)
}

/// /etc/odr/shard-stop: process names, cgroup paths (lines starting with `/`, under /sys/fs/cgroup) whose every
/// process a fan-out child stops, and mounts (`umount <path>`) a child removes. The job VM's agent freezes those
/// cgroups before the snapshot, so a child resumes with them frozen and kills them before they run a single
/// instruction; the mounts (the runner's registration, on a pool host) go after their processes.
pub fn shard_stop() -> (Vec<String>, Vec<String>) {
    let (names, cgroups, _) = read_shard_stop().unwrap_or_default();
    (names, cgroups)
}

/// Reads /etc/odr/shard-stop. A missing or unreadable file is an error, never "stop nothing": only a file that exists
/// and lists nothing means that.
pub fn read_shard_stop() -> io::Result<(Vec<String>, Vec<String>, Vec<String>)> {
    let text = fs::read_to_string("/etc/odr/shard-stop").map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("/etc/odr/shard-stop: {e}: this image does not say what a fan-out shard stops"),
        )
    })?;
    let (mut names, mut cgroups, mut mounts) = (Vec::new(), Vec::new(), Vec::new());
    for l in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if let Some(m) = l.strip_prefix("umount ") {
            mounts.push(m.trim().to_string());
        } else if l.starts_with('/') {
            cgroups.push(l.to_string());
        } else {
            names.push(l.to_string());
        }
    }
    Ok((names, cgroups, mounts))
}

/// Whether the process `pid` may ask for a fan-out: when the image lists cgroups to stop (the runner's), the step
/// asking must run inside one of them. A step in a job container runs in the container's cgroup, where the stop
/// would miss it, so its fan-out is refused before any snapshot.
pub fn requester_allowed(pid: i32) -> Result<(), String> {
    let (_, cgroups, _) = read_shard_stop().map_err(|e| e.to_string())?;
    if cgroups.is_empty() {
        return Ok(());
    }
    let own = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .ok()
        .and_then(|c| {
            c.lines()
                .find_map(|l| l.strip_prefix("0::").map(str::to_string))
        })
        .ok_or_else(|| format!("the cgroup of the process asking ({pid}) cannot be read"))?;
    if cgroups
        .iter()
        .any(|c| own == *c || own.starts_with(&format!("{c}/")))
    {
        Ok(())
    } else {
        Err(format!(
            "fan-out from a container job is not supported yet (the step runs in {own}, outside the runner's cgroup)"
        ))
    }
}

fn mounted(path: &str) -> bool {
    fs::read_to_string("/proc/self/mountinfo")
        .unwrap_or_default()
        .lines()
        .any(|l| l.split_whitespace().nth(4) == Some(path))
}

/// For a fan-out child, after its processes are stopped: unmounts every mount /etc/odr/shard-stop lists (every layer,
/// detached), so nothing they held is left in the child. Returns the one still mounted, if any.
pub fn unmount_listed() -> Result<usize, String> {
    let (_, _, mounts) = read_shard_stop().map_err(|e| e.to_string())?;
    let mut n = 0;
    for m in mounts {
        let Ok(c) = std::ffi::CString::new(m.clone()) else {
            continue;
        };
        let mut tries = 0;
        while mounted(&m) && tries < 16 {
            unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) };
            tries += 1;
        }
        if mounted(&m) {
            return Err(format!("{m} is still mounted"));
        }
        n += 1;
    }
    Ok(n)
}

fn cgroup_dir(path: &str) -> Option<std::path::PathBuf> {
    cgroup_dir_under(std::path::Path::new("/sys/fs/cgroup"), path)
}

fn cgroup_dir_under(root: &std::path::Path, path: &str) -> Option<std::path::PathBuf> {
    // Only plain paths below the cgroup root: no ".", "..", NUL, empty target, or symlink traversal.
    if path.contains('\0') {
        return None;
    }
    let mut cur = root.to_path_buf();
    let mut depth = 0usize;
    for comp in path.split('/') {
        if comp.is_empty() {
            continue;
        }
        if comp == "." || comp == ".." {
            return None;
        }
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return None;
        }
        depth += 1;
    }
    if depth == 0 {
        return None;
    }
    let procs_meta = fs::symlink_metadata(cur.join("cgroup.procs")).ok()?;
    procs_meta.file_type().is_file().then_some(cur)
}

fn write_cgroup_file(path: &std::path::Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    f.write_all(data)
}

fn thaw_dirs(dirs: &[std::path::PathBuf]) -> bool {
    let mut all_ok = true;
    for d in dirs {
        if write_cgroup_file(&d.join("cgroup.freeze"), b"0").is_err() {
            all_ok = false;
        }
    }
    all_ok
}

fn with_rollback_note(err: io::Error, rolled_back: bool) -> io::Error {
    if rolled_back {
        err
    } else {
        io::Error::new(err.kind(), format!("{err}; rollback thaw failed"))
    }
}

fn freeze_cgroups_under_tracked(
    root: &std::path::Path,
    cgroups: &[String],
    on: bool,
    timeout: std::time::Duration,
) -> Result<Vec<String>, (io::Error, bool)> {
    let mut done = Vec::new();
    let mut frozen_dirs = Vec::new();
    let mut attempted = false;
    let mut first_err: Option<io::Error> = None;
    for c in cgroups {
        let Some(dir) = cgroup_dir_under(root, c) else {
            if on {
                let rolled_back = thaw_dirs(&frozen_dirs);
                let err = with_rollback_note(
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("the listed cgroup {c} does not exist"),
                    ),
                    rolled_back,
                );
                return Err((err, attempted || !rolled_back));
            }
            continue;
        };
        let freeze_file = dir.join("cgroup.freeze");
        if on {
            attempted = true;
        }
        if let Err(e) = write_cgroup_file(&freeze_file, if on { b"1" } else { b"0" }) {
            if on {
                let cur_ok = write_cgroup_file(&freeze_file, b"0").is_ok();
                let prev_ok = thaw_dirs(&frozen_dirs);
                return Err((with_rollback_note(e, cur_ok && prev_ok), true));
            }
            if first_err.is_none() {
                first_err = Some(e);
            }
            continue;
        }
        if on {
            let t0 = std::time::Instant::now();
            while cgroup_event(&dir, "frozen ") != Some(true) {
                if t0.elapsed() > timeout {
                    let cur_ok = write_cgroup_file(&freeze_file, b"0").is_ok();
                    let prev_ok = thaw_dirs(&frozen_dirs);
                    let err = with_rollback_note(
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("cgroup {c} did not freeze"),
                        ),
                        cur_ok && prev_ok,
                    );
                    return Err((err, true));
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            frozen_dirs.push(dir);
        }
        done.push(c.clone());
    }
    if let Some(e) = first_err {
        return Err((e, true));
    }
    Ok(done)
}

#[cfg(test)]
fn freeze_cgroups_under(
    root: &std::path::Path,
    cgroups: &[String],
    on: bool,
    timeout: std::time::Duration,
) -> io::Result<Vec<String>> {
    freeze_cgroups_under_tracked(root, cgroups, on, timeout).map_err(|(e, _)| e)
}

fn cgroup_event(dir: &std::path::Path, key: &str) -> Option<bool> {
    let ev = fs::read_to_string(dir.join("cgroup.events")).ok()?;
    ev.lines()
        .find_map(|l| l.strip_prefix(key)?.trim().parse::<u8>().ok())
        .map(|v| v == 1)
}

/// Freezes the cgroups /etc/odr/shard-stop lists and, on error, also reports whether any cgroup freeze write was
/// attempted or inline rollback failed so the caller keeps thawing enabled on a follow-up `sys.thaw`.
pub fn try_freeze_cgroups() -> Result<Vec<String>, (io::Error, bool)> {
    let (_, cgroups, _) = read_shard_stop().map_err(|e| (e, false))?;
    freeze_cgroups_under_tracked(
        std::path::Path::new("/sys/fs/cgroup"),
        &cgroups,
        true,
        std::time::Duration::from_secs(2),
    )
}

/// Freezes (or thaws) the cgroups /etc/odr/shard-stop lists, waiting until each reports frozen. Returns the cgroups
/// it froze. To freeze, the file must exist and every cgroup it lists must exist (the step asking for the fan-out
/// runs inside it): otherwise the fan-out is refused before any snapshot. Any freeze error (missing cgroup, write
/// error, or timeout) thaws every cgroup frozen so far so earlier cgroups never stay stuck frozen. A thaw skips what
/// is gone and keeps thawing later cgroups if one fails.
pub fn freeze_cgroups(on: bool) -> io::Result<Vec<String>> {
    if on {
        return try_freeze_cgroups().map_err(|(e, _)| e);
    }
    let cgroups = match read_shard_stop() {
        Ok((_, c, _)) => c,
        Err(_) => Vec::new(),
    };
    freeze_cgroups_under_tracked(
        std::path::Path::new("/sys/fs/cgroup"),
        &cgroups,
        false,
        std::time::Duration::from_secs(2),
    )
    .map_err(|(e, _)| e)
}

/// For a fan-out child: kills every process of the listed cgroups (frozen ones included) and waits until each is
/// empty. Returns how many cgroups it emptied, or the one that would not empty.
pub fn kill_cgroups() -> Result<usize, String> {
    let (_, cgroups, _) = read_shard_stop().map_err(|e| e.to_string())?;
    let mut n = 0;
    for c in cgroups {
        // The parent froze it for the snapshot, so it exists here; if it does not, the shard is refused.
        let Some(dir) = cgroup_dir(&c) else {
            return Err(format!("the listed cgroup {c} does not exist"));
        };
        fs::write(dir.join("cgroup.kill"), "1").map_err(|e| format!("cgroup {c}: {e}"))?;
        let t0 = std::time::Instant::now();
        // Empty, or gone: systemd removes a service's cgroup once its last process has died.
        while dir.join("cgroup.events").exists() && cgroup_event(&dir, "populated ") != Some(false)
        {
            if t0.elapsed() > std::time::Duration::from_secs(5) {
                let left: Vec<String> = fs::read_to_string(dir.join("cgroup.procs"))
                    .unwrap_or_default()
                    .lines()
                    .map(|pid| {
                        let stat =
                            fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
                        let comm = stat.split(['(', ')']).nth(1).unwrap_or("?").to_string();
                        let state = stat
                            .rsplit(')')
                            .next()
                            .unwrap_or("")
                            .split_whitespace()
                            .next()
                            .unwrap_or("?")
                            .to_string();
                        format!("{pid} {comm} {state}")
                    })
                    .collect();
                let frozen = cgroup_event(&dir, "frozen ");
                return Err(format!(
                    "cgroup {c} still has processes {left:?} (frozen {frozen:?})"
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let _ = fs::write(dir.join("cgroup.freeze"), "0");
        n += 1;
    }
    Ok(n)
}

/// Every user process, with whether /etc/odr/shard-stop names it and whether it carries the workload mark.
fn scan_procs(names: &[String]) -> Vec<ProcInfo> {
    let mut procs = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return procs;
    };
    for p in entries.flatten() {
        let Some(pid) = p.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some(close) = stat.rfind(')') else {
            continue;
        };
        let comm = stat[stat.find('(').map_or(0, |i| i + 1)..close].to_string();
        let f: Vec<&str> = stat[close + 2..].split_whitespace().collect();
        let ppid: i32 = f.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
        let pgid: i32 = f.get(2).and_then(|v| v.parse().ok()).unwrap_or(0);
        let zombie = f.first() == Some(&"Z");
        if pid == 2 || ppid == 2 {
            continue; // kernel threads
        }
        let argv0 = fs::read(format!("/proc/{pid}/cmdline"))
            .ok()
            .and_then(|c| {
                c.split(|&b| b == 0)
                    .next()
                    .map(|a| String::from_utf8_lossy(a).to_string())
            })
            .unwrap_or_default();
        let base = argv0.rsplit('/').next().unwrap_or("").to_string();
        procs.push(ProcInfo {
            pid,
            ppid,
            pgid,
            named: names.iter().any(|n| *n == comm || *n == base),
            workload: fs::read_to_string(format!("/proc/{pid}/timerslack_ns"))
                .is_ok_and(|s| s.trim() == MARK_SLACK.to_string()),
            zombie,
        });
    }
    procs
}

#[cfg(test)]
mod stop_tests {
    use super::*;

    fn p(pid: i32, ppid: i32, pgid: i32, named: bool, workload: bool) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            pgid,
            named,
            workload,
            zombie: false,
        }
    }

    #[test]
    fn a_named_runner_and_its_whole_job_tree_stop_and_services_stay() {
        let procs = vec![
            p(1, 0, 1, false, false),       // init
            p(300, 1, 300, false, false),   // dockerd, an image service
            p(400, 1, 400, false, false),   // blink-guest, the agent itself
            p(500, 1, 500, true, false),    // odr-guest
            p(510, 500, 510, true, false),  // Runner.Listener
            p(520, 510, 520, true, false),  // Runner.Worker
            p(530, 520, 530, false, false), // the step's shell
            p(540, 530, 530, false, false), // blink-guest fanout, the step's copy
            p(550, 530, 550, false, false), // something the step started in its own group
            p(600, 1, 600, false, true),    // a workload process outside keep
            p(700, 1, 700, false, true),    // the kept process group
        ];
        let mut got = select_stop(&procs, Some(700), 400);
        got.sort();
        assert_eq!(got, vec![500, 510, 520, 530, 540, 550, 600]);
    }

    #[test]
    fn nothing_named_stops_only_workload_outside_keep() {
        let procs = vec![
            p(10, 1, 10, false, true),
            p(11, 10, 10, false, true),
            p(20, 1, 20, false, false),
        ];
        let mut got = select_stop(&procs, None, 99);
        got.sort();
        assert_eq!(got, vec![10, 11]);
    }

    fn fake_cgroup_root(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "blink-guest-cg-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn make_cgroup(root: &std::path::Path, rel: &str, frozen: bool) -> std::path::PathBuf {
        let dir = root.join(rel.trim_start_matches('/'));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cgroup.procs"), "").unwrap();
        fs::write(dir.join("cgroup.freeze"), "0").unwrap();
        fs::write(
            dir.join("cgroup.events"),
            format!("populated 1\nfrozen {}\n", u8::from(frozen)),
        )
        .unwrap();
        dir
    }

    #[test]
    fn failed_freeze_timeout_thaws_all_earlier_cgroups() {
        let root = fake_cgroup_root("timeout");
        let a = make_cgroup(&root, "/a", true);
        let b = make_cgroup(&root, "/b", false);
        let list = vec!["/a".to_string(), "/b".to_string()];
        let err = freeze_cgroups_under(&root, &list, true, std::time::Duration::from_millis(10))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(fs::read_to_string(a.join("cgroup.freeze")).unwrap(), "0");
        assert_eq!(fs::read_to_string(b.join("cgroup.freeze")).unwrap(), "0");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn failed_freeze_write_error_thaws_all_earlier_cgroups() {
        let root = fake_cgroup_root("write");
        let a = make_cgroup(&root, "/a", true);
        let b = root.join("b");
        fs::create_dir_all(b.join("cgroup.freeze")).unwrap();
        fs::write(b.join("cgroup.procs"), "").unwrap();
        let list = vec!["/a".to_string(), "/b".to_string()];
        assert!(
            freeze_cgroups_under(&root, &list, true, std::time::Duration::from_millis(10)).is_err()
        );
        assert_eq!(fs::read_to_string(a.join("cgroup.freeze")).unwrap(), "0");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn failed_freeze_missing_cgroup_thaws_all_earlier_cgroups() {
        let root = fake_cgroup_root("missing");
        let a = make_cgroup(&root, "/a", true);
        let list = vec!["/a".to_string(), "/missing".to_string()];
        let err = freeze_cgroups_under(&root, &list, true, std::time::Duration::from_millis(10))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read_to_string(a.join("cgroup.freeze")).unwrap(), "0");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn thaw_continues_past_write_error() {
        let root = fake_cgroup_root("thaw");
        let a = root.join("a");
        fs::create_dir_all(a.join("cgroup.freeze")).unwrap();
        fs::write(a.join("cgroup.procs"), "").unwrap();
        let b = make_cgroup(&root, "/b", true);
        fs::write(b.join("cgroup.freeze"), "1").unwrap();
        let list = vec!["/a".to_string(), "/b".to_string()];
        assert!(
            freeze_cgroups_under(&root, &list, false, std::time::Duration::from_millis(10))
                .is_err()
        );
        assert_eq!(fs::read_to_string(b.join("cgroup.freeze")).unwrap(), "0");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cgroup_dir_under_rejects_symlinks_and_root() {
        use std::os::unix::fs::symlink;
        let root = fake_cgroup_root("symlink");
        let outside = fake_cgroup_root("outside");
        let real = make_cgroup(&outside, "/target", true);
        symlink(&real, root.join("link")).unwrap();
        let leaf = root.join("leaf");
        fs::create_dir_all(&leaf).unwrap();
        symlink(real.join("cgroup.procs"), leaf.join("cgroup.procs")).unwrap();

        assert!(cgroup_dir_under(&root, "/link").is_none());
        assert!(cgroup_dir_under(&root, "/leaf").is_none());
        assert!(cgroup_dir_under(&root, "/").is_none());
        assert!(cgroup_dir_under(&root, "").is_none());

        let sym_freeze = make_cgroup(&root, "/symfreeze", true);
        let sentinel = outside.join("sentinel");
        fs::write(&sentinel, "keep").unwrap();
        fs::remove_file(sym_freeze.join("cgroup.freeze")).unwrap();
        symlink(&sentinel, sym_freeze.join("cgroup.freeze")).unwrap();
        assert!(write_cgroup_file(&sym_freeze.join("cgroup.freeze"), b"1").is_err());
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "keep");

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn tracked_freeze_flags_needs_thaw_only_after_touching_cgroups() {
        let root = fake_cgroup_root("tracked");
        let (err, needs_thaw) = freeze_cgroups_under_tracked(
            &root,
            &["/missing".to_string()],
            true,
            std::time::Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(!needs_thaw);

        let a = make_cgroup(&root, "/a", true);
        let (err, needs_thaw) = freeze_cgroups_under_tracked(
            &root,
            &["/a".to_string(), "/missing".to_string()],
            true,
            std::time::Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(needs_thaw);
        assert_eq!(fs::read_to_string(a.join("cgroup.freeze")).unwrap(), "0");
        let _ = fs::remove_dir_all(&root);
    }
}
