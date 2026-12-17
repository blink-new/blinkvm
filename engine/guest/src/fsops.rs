//! The file operations beyond read, write and stat (SPEC section 4.2), and the process and system controls that
//! answer from /proc (section 4.1 `proc.list`, section 4.4 `sys.env`, `sys.metrics`, `sys.quiesce`, `sys.thaw`,
//! `sys.shutdown`).

use std::collections::{HashMap, HashSet};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::MetadataExt;

use serde_json::{Map, Value, json};

use crate::{Agent, FdRole, IN, Op, REPLY, Type, idle, sys};

/// The entry SPEC section 4.2 describes for a path, without following a final symlink.
pub fn entry(path: &str) -> std::io::Result<Value> {
    let m = std::fs::symlink_metadata(path)?;
    let ty = if m.file_type().is_symlink() {
        "symlink"
    } else if m.is_file() {
        "file"
    } else if m.is_dir() {
        "dir"
    } else {
        "other"
    };
    let name = path.rsplit('/').next().unwrap_or("").to_string();
    let mut e = json!({"name": name, "path": path, "type": ty, "size": m.len(),
        "mode": format!("0{:o}", m.mode() & 0o7777),
        "modifiedAt": m.mtime() * 1_000_000_000 + m.mtime_nsec()});
    if ty == "symlink"
        && let Ok(t) = std::fs::read_link(path)
    {
        e["target"] = json!(t.to_string_lossy());
    }
    Ok(e)
}

/// A watch on a directory tree: inotify watch descriptors and the directory each one watches.
pub struct Watch {
    pub fd: RawFd,
    pub dirs: HashMap<i32, String>,
    /// Each watched folder's own bytes under the root (a name need not be UTF-8): later scans of folders made in it
    /// open it by these, never by its shown path.
    pub raws: HashMap<i32, Vec<u8>>,
    pub recursive: bool,
    /// The watched path as asked, and the folder it named when the watch began (-1: none): a recursive watch's scans
    /// of new folders resolve beneath it, never through a link (scan_new_dirs).
    pub root: String,
    pub root_fd: RawFd,
    /// What the last scan reported as created: an inotify create for one of these, queued before the scan ran, is not
    /// reported twice; a remove or a move away drops it, so a delete and a new create still show.
    pub scanned: HashSet<Vec<u8>>,
    /// An overflow line the stream had no room for: sent once the host gives the stream room again (pump_watch), so
    /// a reader that fell behind still learns to list the tree again.
    pub pending_overflow: bool,
    /// The root's resolved path and the mounts at or under it when the watch began (mounts_under): a mount that comes,
    /// goes or is stacked there later ends the watch (inotify reports none of it).
    pub real_root: Vec<u8>,
    pub mounts: Option<Vec<Vec<u8>>>,
}

const WATCH_MASK: u32 = libc::IN_CREATE
    | libc::IN_MODIFY
    | libc::IN_CLOSE_WRITE
    | libc::IN_DELETE
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_ATTRIB
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF;

/// The most entries a recursive watch reports from folders made before their own watch was in place, per batch of
/// events; past it the scan stops and an overflow line says the watch's coverage is incomplete.
const MAX_WATCH_SCAN: usize = 4096;

impl Watch {
    /// Takes a scan's folders as watched.
    fn keep(&mut self, watched: Vec<(i32, String, Vec<u8>)>) {
        for (wd, path, raw) in watched {
            self.dirs.insert(wd, path);
            self.raws.insert(wd, raw);
        }
    }

    /// The watches of a folder and of the folders under it, by their descriptors: by the folder's own bytes under the
    /// root when known (two names can show alike), else by its shown path; either at a component boundary.
    fn under(&self, path: &str, raw: Option<&[u8]>) -> Vec<i32> {
        if let Some(raw) = raw {
            return self
                .raws
                .iter()
                .filter(|(_, r)| raw_under(r, raw))
                .map(|(k, _)| *k)
                .collect();
        }
        let under = format!("{}/", path.trim_end_matches('/'));
        self.dirs
            .iter()
            .filter(|(_, d)| *d == path || d.starts_with(&under))
            .map(|(k, _)| *k)
            .collect()
    }

    /// Drops the watches of a folder that left the tree, and of the folders in it.
    fn forget(&mut self, path: &str, raw: Option<&[u8]>) {
        for k in self.under(path, raw) {
            unsafe { libc::inotify_rm_watch(self.fd, k) };
            self.dirs.remove(&k);
            self.raws.remove(&k);
        }
    }

    /// Moves the given watches (a renamed folder's and its folders', taken when it moved) to its new path and bytes.
    fn rebase(
        &mut self,
        ks: &[i32],
        from: &str,
        from_raw: Option<&[u8]>,
        to: &str,
        to_raw: Option<&[u8]>,
    ) {
        for &k in ks {
            if let Some(d) = self.dirs.get_mut(&k) {
                *d = match d.strip_prefix(from) {
                    Some(rest) => format!("{to}{rest}"),
                    None => to.to_string(),
                };
            }
            match (from_raw, to_raw, self.raws.get_mut(&k)) {
                (Some(f), Some(t), Some(r)) if r.starts_with(f) => {
                    let mut n = t.to_vec();
                    n.extend_from_slice(&r[f.len()..]);
                    *r = n;
                }
                _ => {
                    self.raws.remove(&k);
                }
            }
        }
    }
}

/// A folder renamed within the tree, while its moved-to is awaited: its path and bytes before, and its watches then.
type Renamed = (String, Option<Vec<u8>>, Vec<i32>);

/// The mounts that decide what `root` (its bytes, resolved) covers, from /proc/self/mountinfo: those at or under it,
/// and those at its ancestors (a remount above it can change what lies below). Each is its whole record, read as bytes
/// (mount ID, parent, device, root in its filesystem, mount point, options, peer group): a mount stacked, removed,
/// replaced or given a reused ID with anything else different shows as a change. None when it cannot be read.
fn mounts_under(root: &[u8]) -> Option<Vec<Vec<u8>>> {
    let text = std::fs::read("/proc/self/mountinfo").ok()?;
    let mut out: Vec<Vec<u8>> = text
        .split(|&c| c == b'\n')
        .filter(|l| {
            let mp = l.split(|&c| c == b' ').nth(4).map(unescape_mount);
            mp.is_some_and(|mp| bytes_within(&mp, root) || bytes_within(root, &mp))
        })
        .map(<[u8]>::to_vec)
        .collect();
    out.sort();
    Some(out)
}

/// A mountinfo field with its octal escapes (`\040` for a space and so on) undone, as bytes.
fn unescape_mount(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// Whether path bytes `p` are `root` or under it (at a component boundary).
fn bytes_within(p: &[u8], root: &[u8]) -> bool {
    let mut r = root;
    while r.len() > 1 && r.ends_with(b"/") {
        r = &r[..r.len() - 1];
    }
    r == b"/" || p == r || (p.starts_with(r) && p.get(r.len()) == Some(&b'/'))
}

/// The resolved path of an open folder (its /proc/self/fd link), as bytes.
fn resolved(fd: RawFd) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    std::fs::read_link(format!("/proc/self/fd/{fd}"))
        .ok()
        .map(|p| p.as_os_str().as_bytes().to_vec())
}

/// Whether a recursive watch's path still names the folder it holds open (the same device and inode).
fn root_still_named(w: &Watch) -> bool {
    if w.root_fd < 0 {
        return true;
    }
    let Ok(c) = std::ffi::CString::new(w.root.as_str()) else {
        return false;
    };
    let mut held: libc::stat = unsafe { std::mem::zeroed() };
    let mut named: libc::stat = unsafe { std::mem::zeroed() };
    let same_inode = unsafe {
        libc::fstat(w.root_fd, &mut held) == 0
            && libc::stat(c.as_ptr(), &mut named) == 0
            && held.st_dev == named.st_dev
            && held.st_ino == named.st_ino
    };
    // The path must still resolve to where the watch began too: a link pointed at another mount of the same folder has
    // the same inode, but the mounts below it, and so what the watch covers, can differ.
    same_inode
        && (w.real_root.is_empty() || resolved_path(&w.root).is_some_and(|r| r == w.real_root))
}

/// A path resolved (links followed, `.` and `..` gone), as bytes.
fn resolved_path(p: &str) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    std::fs::canonicalize(p)
        .ok()
        .map(|p| p.as_os_str().as_bytes().to_vec())
}

/// Whether bytes `r` name folder `dir` or one under it (at a component boundary; "" is the root, over everything).
fn raw_under(r: &[u8], dir: &[u8]) -> bool {
    dir.is_empty() || r == dir || (r.starts_with(dir) && r.get(dir.len()) == Some(&b'/'))
}

fn add_watch(fd: RawFd, dir: &str) -> Option<i32> {
    let c = std::ffi::CString::new(dir).ok()?;
    let wd = unsafe { libc::inotify_add_watch(fd, c.as_ptr(), WATCH_MASK) };
    (wd >= 0).then_some(wd)
}

/// openat2's `how` (linux/openat2.h): RESOLVE_BENEATH keeps a path under its directory, RESOLVE_NO_SYMLINKS refuses any
/// link on the way, so a folder swapped for a link is never opened.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;
const SYS_OPENAT2: libc::c_long = 437;

/// Opens folder `rel` beneath `root_fd` with no link on the way; -1 when it cannot (a link, gone, or not a folder).
/// openat2 does it in one call; on a kernel without it, the folder is opened one name at a time from the root, each
/// without following a link, which keeps the same guarantee.
fn open_beneath(root_fd: RawFd, rel: &[u8]) -> RawFd {
    if rel.is_empty() {
        return unsafe { libc::fcntl(root_fd, libc::F_DUPFD_CLOEXEC, 0) };
    }
    let Ok(c) = std::ffi::CString::new(rel.to_vec()) else {
        return -1;
    };
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH,
    };
    let fd = unsafe {
        libc::syscall(
            SYS_OPENAT2,
            root_fd,
            c.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    } as RawFd;
    if fd >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
        return fd;
    }
    let mut dir = unsafe { libc::fcntl(root_fd, libc::F_DUPFD_CLOEXEC, 0) };
    for name in rel.split(|&b| b == b'/') {
        if dir < 0 {
            return -1;
        }
        let next = match name {
            b"" | b"." | b".." => -1,
            _ => std::ffi::CString::new(name.to_vec()).map_or(-1, |c| unsafe {
                libc::openat(
                    dir,
                    c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            }),
        };
        unsafe { libc::close(dir) };
        dir = next;
    }
    dir
}

/// A watched folder's bytes under the watch's root ("" for the root), or None when its path is not under it.
fn dir_raw(root: &str, dir: &str) -> Option<Vec<u8>> {
    let prefix = root.trim_end_matches('/');
    if dir == root || dir == prefix {
        return Some(Vec::new());
    }
    dir.strip_prefix(prefix)
        .and_then(|r| r.strip_prefix('/'))
        .map(|r| r.as_bytes().to_vec())
}

/// A folder for scan_new_dirs: its path as shown, and its bytes under the watch's root when known (an event's name).
pub(crate) struct NewDir {
    pub path: String,
    pub raw: Option<Vec<u8>>,
}

impl From<String> for NewDir {
    fn from(path: String) -> Self {
        NewDir { path, raw: None }
    }
}

/// What a scan of new folders found: NDJSON lines, the paths it reported created, and the folders it watched.
#[derive(Default)]
pub(crate) struct Scan {
    pub lines: Vec<u8>,
    pub reported: Vec<String>,
    /// The same entries by their own bytes under the root (two names can show alike): what later events match.
    pub reported_raw: Vec<Vec<u8>>,
    /// Each folder watched: its descriptor, its path as shown and its bytes under the root.
    pub watched: Vec<(i32, String, Vec<u8>)>,
    /// Folders that could not be watched (the watch limit, or gone), with why: changes in them are not seen.
    pub lost: Vec<(String, std::io::Error)>,
}

/// Watches each folder in `new_dirs` (made under a recursive watch rooted at `root`, held open as `root_fd`) and the
/// folders inside it, and with `report` reports what they already held as created: what was made
/// in a folder before its own watch was in place is not missed. Each folder is opened beneath the root with no link on
/// the way and watched and read through that open folder, so a folder swapped for a link never leads the scan
/// elsewhere; a folder is scanned once per call; and past `budget` entries the scan stops with an overflow line (the
/// client lists the tree again). A folder it reports goes into `reported` (which keeps a later inotify create of it
/// from being reported again) only once it is watched, so that create still gets an unwatched folder its watch.
pub(crate) fn scan_new_dirs(
    fd: RawFd,
    root: &str,
    root_fd: RawFd,
    new_dirs: Vec<NewDir>,
    mut report: bool,
    budget: usize,
) -> Scan {
    let mut out = Scan::default();
    if root_fd < 0 {
        return out;
    }
    let prefix = root.trim_end_matches('/');
    // Each folder by its inode, with the path it was first reached by: the same folder reached again by another path is
    // a bind mount's alias, which one inotify watch cannot tell apart, so the scan says it is lost.
    let mut seen: HashMap<(u64, u64), Vec<u8>> = HashMap::new();
    // Each folder by the path shown and by its own bytes under the root (a name need not be UTF-8).
    let mut stack: Vec<(String, Vec<u8>, bool)> = Vec::new();
    for n in new_dirs {
        let raw = match n.raw {
            Some(r) => r,
            None if n.path == root || n.path == prefix => Vec::new(),
            None => match n
                .path
                .strip_prefix(prefix)
                .and_then(|r| r.strip_prefix('/'))
            {
                Some(r) => r.as_bytes().to_vec(),
                None => continue,
            },
        };
        stack.push((n.path, raw, false));
    }
    let mut entries = 0usize;
    while let Some((d, raw, from_scan)) = stack.pop() {
        let dfd = open_beneath(root_fd, &raw);
        if dfd < 0 {
            // Gone, or swapped for a link or a file: nothing to watch. Anything else loses its changes, which is said.
            let e = std::io::Error::last_os_error();
            if !matches!(
                e.raw_os_error(),
                Some(libc::ENOENT) | Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ) {
                out.lost.push((d, e));
            }
            continue;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dfd, &mut st) } != 0 {
            unsafe { libc::close(dfd) };
            continue;
        }
        match seen.get(&(st.st_dev as u64, st.st_ino as u64)) {
            Some(first) => {
                if *first != raw {
                    out.lost.push((
                        d.clone(),
                        std::io::Error::other(
                            "the same folder is mounted at two paths in the tree",
                        ),
                    ));
                }
                unsafe { libc::close(dfd) };
                continue;
            }
            None => {
                seen.insert((st.st_dev as u64, st.st_ino as u64), raw.clone());
            }
        }
        // The open folder itself, through /proc: the watch and the listing are of what was opened, not of a path.
        let pinned = format!("/proc/self/fd/{dfd}");
        match add_watch(fd, &pinned) {
            Some(wd) => {
                out.watched.push((wd, d.clone(), raw.clone()));
                if from_scan {
                    out.reported.push(d.clone());
                    out.reported_raw.push(raw.clone());
                }
            }
            None => out.lost.push((d.clone(), std::io::Error::last_os_error())),
        }
        // A folder watched but not read (out of file descriptors, say) does not have what it holds watched: said, as a
        // folder that could not be watched is.
        let rd = match std::fs::read_dir(&pinned) {
            Ok(rd) => Some(rd),
            Err(e) => {
                if e.raw_os_error() != Some(libc::ENOENT) {
                    out.lost.push((d.clone(), e));
                }
                None
            }
        };
        if let Some(rd) = rd {
            for e in rd {
                let e = match e {
                    Ok(e) => e,
                    Err(err) => {
                        out.lost.push((d.clone(), err));
                        break;
                    }
                };
                entries += 1;
                // Past the budget nothing more is reported (an overflow line says so once, and the client lists the
                // tree again), but every folder is still watched, so no later change in one is missed.
                if report && entries > budget {
                    report = false;
                    out.lines.extend_from_slice(
                        json!({"type": "overflow", "missed": 1, "path": d})
                            .to_string()
                            .as_bytes(),
                    );
                    out.lines.push(b'\n');
                }
                let path = format!(
                    "{}/{}",
                    d.trim_end_matches('/'),
                    e.file_name().to_string_lossy()
                );
                // The entry's own type, never a link's target.
                let is_dir = e.file_type().is_ok_and(|t| t.is_dir());
                let child = {
                    use std::os::unix::ffi::OsStrExt;
                    let mut child = raw.clone();
                    if !child.is_empty() {
                        child.push(b'/');
                    }
                    child.extend_from_slice(e.file_name().as_bytes());
                    child
                };
                if report {
                    out.lines.extend_from_slice(
                        json!({"type": "create", "path": path})
                            .to_string()
                            .as_bytes(),
                    );
                    out.lines.push(b'\n');
                    if !is_dir {
                        out.reported.push(path.clone());
                        out.reported_raw.push(child.clone());
                    }
                }
                if is_dir {
                    stack.push((path, child, report));
                }
            }
        }
        unsafe { libc::close(dfd) };
    }
    out
}

/// NDJSON `lines` cut into pieces of at most `max` bytes, each ending at a line's end (a line longer than `max`, which
/// a watch never writes, is cut where it must be).
pub(crate) fn line_chunks(lines: &[u8], max: usize) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut rest = lines;
    while !rest.is_empty() {
        if rest.len() <= max {
            out.push(rest);
            break;
        }
        let cut = rest[..max]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(max, |i| i + 1);
        out.push(&rest[..cut]);
        rest = &rest[cut..];
    }
    out
}

impl Agent {
    pub(crate) fn fs_list(&mut self, stream: u32, args: &Map<String, Value>) {
        let Some(path) = self.path(args, "path") else {
            return self.reset(stream, "bad_request", "path");
        };
        let recursive = args.get("recursive").and_then(Value::as_bool) == Some(true);
        let depth = args
            .get("depth")
            .and_then(Value::as_u64)
            .unwrap_or(if recursive { u64::MAX } else { 1 });
        if let Err(e) = std::fs::read_dir(&path) {
            return self.reset_io(stream, &e);
        }
        let mut out = Vec::new();
        let mut count = 0u64;
        let mut stack = vec![(path, 1u64)];
        while let Some((dir, level)) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut names: Vec<_> = rd.flatten().map(|e| e.path()).collect();
            names.sort();
            for p in names {
                let p = p.to_string_lossy().to_string();
                let Ok(e) = entry(&p) else { continue };
                if e["type"] == "dir" && level < depth {
                    stack.push((p.clone(), level + 1));
                }
                out.extend_from_slice(e.to_string().as_bytes());
                out.push(b'\n');
                count += 1;
            }
        }
        self.send(stream, Type::Open, REPLY, b"{}");
        self.send_bytes(stream, out, json!({"count": count}));
    }

    /// Answers a streaming operation with bytes already in hand: data frames within the stream's window, then FIN
    /// and the close.
    pub(crate) fn send_bytes(&mut self, stream: u32, data: Vec<u8>, result: Value) {
        if let Some(l) = self.link.as_mut() {
            l.ops.insert(
                stream,
                Op::Bytes {
                    data,
                    pos: 0,
                    result,
                },
            );
            l.reading.insert(stream);
        }
    }

    pub(crate) fn fs_mkdir(&mut self, stream: u32, args: &Map<String, Value>) {
        let Some(path) = self.path(args, "path") else {
            return self.reset(stream, "bad_request", "path");
        };
        let mode = args
            .get("mode")
            .and_then(Value::as_str)
            .and_then(|m| u32::from_str_radix(m, 8).ok())
            .unwrap_or(0o755);
        let parents = args.get("parents").and_then(Value::as_bool) != Some(false);
        // A mkdir that names a user is done as that user (sys::as_user): each folder it makes is the user's, and only
        // where the user may make one.
        let user = match crate::user_of(args) {
            Ok(u) => u,
            Err(m) => return self.reset(stream, "bad_request", &m),
        };
        let mut b = std::fs::DirBuilder::new();
        b.recursive(parents);
        std::os::unix::fs::DirBuilderExt::mode(&mut b, mode);
        match sys::as_user(user.as_ref(), || b.create(&path)) {
            Ok(()) => self.close(stream, json!({})),
            Err(e) => self.reset_io(stream, &e),
        }
    }

    pub(crate) fn fs_remove(&mut self, stream: u32, args: &Map<String, Value>) {
        let Some(path) = self.path(args, "path") else {
            return self.reset(stream, "bad_request", "path");
        };
        let recursive = args.get("recursive").and_then(Value::as_bool) == Some(true);
        let r = match std::fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() && recursive => std::fs::remove_dir_all(&path),
            Ok(m) if m.is_dir() => std::fs::remove_dir(&path),
            Ok(_) => std::fs::remove_file(&path),
            Err(e) => Err(e),
        };
        match r {
            Ok(()) => self.close(stream, json!({})),
            Err(e) => self.reset_io(stream, &e),
        }
    }

    pub(crate) fn fs_move(&mut self, stream: u32, args: &Map<String, Value>) {
        let (Some(from), Some(to)) = (self.path(args, "from"), self.path(args, "to")) else {
            return self.reset(stream, "bad_request", "from and to");
        };
        let overwrite = args.get("overwrite").and_then(Value::as_bool) != Some(false);
        let r = if overwrite {
            std::fs::rename(&from, &to)
        } else {
            sys::rename_noreplace(&from, &to)
        };
        match r {
            Ok(()) => self.close(stream, json!({})),
            Err(e) => self.reset_io(stream, &e),
        }
    }

    pub(crate) fn fs_symlink(&mut self, stream: u32, args: &Map<String, Value>) {
        let (Some(target), Some(link)) = (
            args.get("target").and_then(Value::as_str),
            self.path(args, "link"),
        ) else {
            return self.reset(stream, "bad_request", "target and link");
        };
        match std::os::unix::fs::symlink(target, &link) {
            Ok(()) => self.close(stream, json!({})),
            Err(e) => self.reset_io(stream, &e),
        }
    }

    pub(crate) fn fs_watch(&mut self, stream: u32, args: &Map<String, Value>) {
        let Some(path) = self.path(args, "path") else {
            return self.reset(stream, "bad_request", "path");
        };
        if let Err(e) = std::fs::metadata(&path) {
            return self.reset_io(stream, &e);
        }
        let recursive = args.get("recursive").and_then(Value::as_bool) == Some(true);
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return self.reset_io(stream, &std::io::Error::last_os_error());
        }
        let root_fd = if recursive {
            std::ffi::CString::new(path.as_str()).map_or(-1, |c| unsafe {
                libc::open(
                    c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            })
        } else {
            -1
        };
        // A recursive watch of a file (no folder to open) is a watch of that file, as a plain watch is. A folder that
        // cannot be opened (out of file descriptors, say) fails the watch: it would cover none of the tree.
        if recursive && root_fd < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ENOTDIR) {
                unsafe { libc::close(fd) };
                return self.reset_io(stream, &e);
            }
        }
        let recursive = recursive && root_fd >= 0;
        let mut w = Watch {
            fd,
            dirs: HashMap::new(),
            raws: HashMap::new(),
            recursive,
            root: path.clone(),
            root_fd,
            scanned: HashSet::new(),
            pending_overflow: false,
            real_root: Vec::new(),
            mounts: None,
        };
        // A watch says it is ready only once every folder it covers is watched: one that cannot be (the watch limit)
        // fails it instead.
        if recursive {
            // The mounts in the tree before it is walked: one that comes or goes from here on ends the watch.
            w.real_root = resolved(root_fd).unwrap_or_else(|| w.root.as_bytes().to_vec());
            w.mounts = mounts_under(&w.real_root);
        }
        let failed = if recursive {
            // The tree under the folder opened as the root, each folder opened beneath it with no link on the way: the
            // same folders later scans resolve against.
            let scan = scan_new_dirs(fd, &w.root, root_fd, vec![path.into()], false, usize::MAX);
            w.keep(scan.watched);
            scan.lost.into_iter().next().map(|(_, e)| e)
        } else {
            match add_watch(fd, &path) {
                Some(wd) => {
                    w.dirs.insert(wd, path);
                    None
                }
                None => Some(std::io::Error::last_os_error()),
            }
        };
        if let Some(e) = failed {
            unsafe { libc::close(fd) };
            if root_fd >= 0 {
                unsafe { libc::close(root_fd) };
            }
            return self.reset_io(stream, &e);
        }
        // The path may have stopped naming the folder between its open and now: such a watch would watch the wrong one.
        if recursive && !root_still_named(&w) {
            unsafe { libc::close(fd) };
            unsafe { libc::close(root_fd) };
            return self.reset(
                stream,
                "watch_root_gone",
                "the watched path changed while the watch started; open it again",
            );
        }
        // A mount that came or went while the tree was walked: the walk may have covered the wrong folders.
        if recursive && w.mounts.is_some() && mounts_under(&w.real_root) != w.mounts {
            unsafe { libc::close(fd) };
            unsafe { libc::close(root_fd) };
            return self.reset(
                stream,
                "watch_mounts_changed",
                "a filesystem was mounted or unmounted in the tree while the watch started; open it again",
            );
        }
        if recursive {
            self.arm_watch_check();
        }
        self.send(stream, Type::Open, REPLY, b"{}");
        self.watch(fd, IN, FdRole::Watch { stream });
        if let Some(l) = self.link.as_mut() {
            l.ops.insert(stream, Op::Watch(w));
        }
    }

    /// Turns inotify events into NDJSON lines on the watch's stream. Events that do not fit the stream's window are
    /// dropped and an `overflow` line says so.
    pub(crate) fn watch_event(&mut self, fd: RawFd, stream: u32) {
        let mut buf = [0u8; 16 << 10];
        let mut lines = Vec::new();
        let mut new_dirs: Vec<NewDir> = Vec::new();
        // A folder in a recursive watch's tree that could not be watched: the stream ends after its lines, so the
        // client opens the watch again instead of keeping one that misses changes there.
        let mut incomplete: Option<String> = None;
        let mut root_gone = false;
        // Every queued event is read first: a folder's rename is two events (moved from, moved to, sharing a cookie)
        // that need not come in one read.
        let mut events: Vec<(i32, u32, u32, Vec<u8>)> = Vec::new();
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            let mut at = 0usize;
            while at + 16 <= n as usize {
                let wd = i32::from_ne_bytes(buf[at..at + 4].try_into().unwrap());
                let mask = u32::from_ne_bytes(buf[at + 4..at + 8].try_into().unwrap());
                let cookie = u32::from_ne_bytes(buf[at + 8..at + 12].try_into().unwrap());
                let len = u32::from_ne_bytes(buf[at + 12..at + 16].try_into().unwrap()) as usize;
                let name = buf[at + 16..at + 16 + len]
                    .split(|&b| b == 0)
                    .next()
                    .unwrap_or(&[])
                    .to_vec();
                at += 16 + len;
                events.push((wd, mask, cookie, name));
            }
        }
        // The cookies of folders moved to a place in the tree: a folder moved from with one of these stayed in the tree.
        let moved_to: HashSet<u32> = events
            .iter()
            .filter(|e| e.1 & libc::IN_MOVED_TO != 0 && e.1 & libc::IN_ISDIR != 0)
            .map(|e| e.2)
            .collect();
        // A folder renamed within the tree, by cookie: its path and bytes before the rename, and its watches then.
        let mut renamed: HashMap<u32, Renamed> = HashMap::new();
        // The last rename carried out: (from, to, the watches it moved). The second half of an exchange of two folders
        // (RENAME_EXCHANGE) leaves out the watches the first half just moved in.
        let mut last_move: Option<(String, String, Vec<i32>)> = None;
        // A folder moved in, out of or within the tree in this batch: the watches' paths are rebuilt from the tree.
        let mut dir_moved = false;
        {
            let Some(Op::Watch(w)) = self.link.as_mut().and_then(|l| l.ops.get_mut(&stream)) else {
                return;
            };
            for (wd, mask, cookie, name) in events {
                let name = name.as_slice();
                // An event of a folder no longer watched here (moved out of the tree, so elsewhere now) is not this
                // watch's: its path would be wrong.
                if mask & libc::IN_Q_OVERFLOW == 0 && !w.dirs.contains_key(&wd) {
                    continue;
                }
                // A watch the kernel dropped by itself. Its folder's filesystem unmounted (IN_UNMOUNT): the folder under
                // the mount is watched again by a rebuild and the client told to list the tree again. Its folder gone
                // (IN_IGNORED after a delete): the watch is forgotten, its remove already reported. If it was the
                // root's, the stream ends.
                if mask & (libc::IN_IGNORED | libc::IN_UNMOUNT) != 0 && w.dirs.contains_key(&wd) {
                    if w.dirs.get(&wd) == Some(&w.root) {
                        root_gone = true;
                    } else if w.recursive && mask & libc::IN_UNMOUNT != 0 {
                        dir_moved = true;
                    }
                    if mask & libc::IN_IGNORED != 0 || mask & libc::IN_UNMOUNT != 0 {
                        w.dirs.remove(&wd);
                        w.raws.remove(&wd);
                    }
                    continue;
                }
                // The watched path itself moved or went away: what is watched is no longer what was asked for, so the
                // stream ends (after what was seen) and the client opens the path again.
                if mask & (libc::IN_MOVE_SELF | libc::IN_DELETE_SELF) != 0
                    && w.dirs.get(&wd) == Some(&w.root)
                {
                    root_gone = true;
                }
                // Events the kernel dropped may have been a folder's move: the watches are rebuilt as after one.
                if w.recursive && mask & libc::IN_Q_OVERFLOW != 0 {
                    dir_moved = true;
                }
                let kind = if mask & libc::IN_Q_OVERFLOW != 0 {
                    "overflow"
                } else if mask & libc::IN_CREATE != 0 {
                    "create"
                } else if mask & (libc::IN_MODIFY | libc::IN_CLOSE_WRITE) != 0 {
                    "write"
                } else if mask & (libc::IN_DELETE | libc::IN_DELETE_SELF) != 0 {
                    "remove"
                } else if mask & (libc::IN_MOVED_FROM | libc::IN_MOVED_TO) != 0 {
                    "rename"
                } else if mask & libc::IN_ATTRIB != 0 {
                    "chmod"
                } else {
                    continue;
                };
                let dir = w.dirs.get(&wd).cloned().unwrap_or_default();
                let path = if name.is_empty() {
                    dir
                } else {
                    format!(
                        "{}/{}",
                        dir.trim_end_matches('/'),
                        String::from_utf8_lossy(name)
                    )
                };
                // Its own bytes under the root: its folder's and its name as the event gave it.
                let raw = w
                    .raws
                    .get(&wd)
                    .cloned()
                    .or_else(|| dir_raw(&w.root, w.dirs.get(&wd).map_or("", String::as_str)))
                    .map(|mut p| {
                        if !p.is_empty() {
                            p.push(b'/');
                        }
                        p.extend_from_slice(name);
                        p
                    });
                if let Some(r) = &raw
                    && mask & (libc::IN_DELETE | libc::IN_MOVED_FROM) != 0
                {
                    w.scanned.remove(r);
                }
                // A create the last scan already reported (made after its folder's watch, before the scan read it), by
                // its own bytes: two names that show alike are two entries.
                if kind == "create" && raw.as_ref().is_some_and(|r| w.scanned.remove(r)) {
                    continue;
                }
                if w.recursive
                    && mask & (libc::IN_MOVED_FROM | libc::IN_MOVED_TO) != 0
                    && mask & libc::IN_ISDIR != 0
                {
                    dir_moved = true;
                }
                let is_dir = w.recursive && mask & libc::IN_ISDIR != 0;
                if is_dir
                    && mask & libc::IN_MOVED_TO != 0
                    && let Some((from, from_raw, mut ks)) = renamed.remove(&cookie)
                {
                    if let Some((lf, lt, moved)) = &last_move
                        && *lt == from
                        && *lf == path
                    {
                        ks.retain(|k| !moved.contains(k));
                    }
                    // Renamed within the tree: its watches stay, under the new path (and later events in it say so).
                    w.rebase(&ks, &from, from_raw.as_deref(), &path, raw.as_deref());
                    // A folder made in it that is still to be scanned is scanned where it is now.
                    for n in new_dirs.iter_mut() {
                        let moved_raw = match (&n.raw, &from_raw) {
                            (Some(r), Some(f)) => raw_under(r, f),
                            _ => {
                                n.path == from
                                    || n.path
                                        .starts_with(&format!("{}/", from.trim_end_matches('/')))
                            }
                        };
                        if !moved_raw {
                            continue;
                        }
                        if let Some(rest) = n.path.strip_prefix(&from) {
                            n.path = format!("{path}{rest}");
                        }
                        n.raw = match (&n.raw, &from_raw, &raw) {
                            (Some(r), Some(f), Some(t)) => {
                                let mut x = t.clone();
                                x.extend_from_slice(&r[f.len()..]);
                                Some(x)
                            }
                            _ => None,
                        };
                    }
                    last_move = Some((from, path.clone(), ks));
                } else if is_dir && mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0 {
                    // A folder made in the tree, or moved into it, is watched (and what it holds reported) from now on.
                    new_dirs.push(NewDir {
                        path: path.clone(),
                        raw,
                    });
                } else if is_dir && mask & libc::IN_MOVED_FROM != 0 {
                    if moved_to.contains(&cookie) {
                        let ks = w.under(&path, raw.as_deref());
                        renamed.insert(cookie, (path.clone(), raw, ks));
                    } else {
                        // Moved out of the tree: its watches go with it, what happens in it later is elsewhere, and a
                        // folder made in it is not scanned.
                        w.forget(&path, raw.as_deref());
                        let under = format!("{}/", path.trim_end_matches('/'));
                        new_dirs.retain(|n| match (&n.raw, &raw) {
                            (Some(r), Some(f)) => !raw_under(r, f),
                            _ => n.path != path && !n.path.starts_with(&under),
                        });
                    }
                }
                lines.extend_from_slice(json!({"type": kind, "path": path}).to_string().as_bytes());
                lines.push(b'\n');
            }
            // A moved-from whose moved-to never matched: the folder left the tree after all.
            for (path, raw, _) in renamed.into_values() {
                w.forget(&path, raw.as_deref());
            }
        }
        if let Some(Op::Watch(w)) = self.link.as_mut().and_then(|l| l.ops.get_mut(&stream)) {
            // Every event queued before the last scan has been read now: what it reported needs no more matching.
            w.scanned.clear();
            // A folder made under a recursive watch is watched from now on, and what was made in it before its watch
            // was in place (a file written right after its folder) is reported as created, so nothing in it is missed.
            if !new_dirs.is_empty() {
                let scan = scan_new_dirs(w.fd, &w.root, w.root_fd, new_dirs, true, MAX_WATCH_SCAN);
                w.keep(scan.watched);
                w.scanned.extend(scan.reported_raw);
                lines.extend_from_slice(&scan.lines);
                // A folder that could not be watched: its changes will not show, which the client is told.
                if w.recursive
                    && let Some((d, e)) = scan.lost.first()
                {
                    incomplete.get_or_insert_with(|| format!("{d}: {e}"));
                }
                for (d, e) in scan.lost {
                    lines.extend_from_slice(
                        json!({"type": "overflow", "missed": 1, "path": d, "reason": e.to_string()})
                            .to_string()
                            .as_bytes(),
                    );
                    lines.push(b'\n');
                }
            }
        }
        // After a folder moved, every watch's path is taken again from the tree as it is now (a watch follows its folder,
        // so the same descriptors come back under their present paths), watches of folders no longer in it are dropped,
        // and the client is told to list the tree again: paths in events around the move may be the old ones.
        if dir_moved
            && let Some(Op::Watch(w)) = self.link.as_mut().and_then(|l| l.ops.get_mut(&stream))
        {
            let full = scan_new_dirs(
                w.fd,
                &w.root,
                w.root_fd,
                vec![w.root.clone().into()],
                false,
                usize::MAX,
            );
            // Only a rebuild that reached every folder says which watches left the tree: an incomplete one (out of file
            // descriptors, say) keeps every watch it did not reach, and says what it missed.
            if full.lost.is_empty() {
                let live: HashSet<i32> = full.watched.iter().map(|(k, _, _)| *k).collect();
                for k in w.dirs.keys().copied().collect::<Vec<_>>() {
                    if !live.contains(&k) {
                        unsafe { libc::inotify_rm_watch(w.fd, k) };
                    }
                }
                w.dirs.clear();
                w.raws.clear();
            }
            w.keep(full.watched);
            if let Some((d, e)) = full.lost.first() {
                incomplete.get_or_insert_with(|| format!("{d}: {e}"));
            }
            lines.extend_from_slice(
                json!({"type": "overflow", "missed": 1, "path": w.root, "reason": "a folder moved"})
                    .to_string()
                    .as_bytes(),
            );
            lines.push(b'\n');
            for (d, e) in full.lost {
                lines.extend_from_slice(
                    json!({"type": "overflow", "missed": 1, "path": d, "reason": e.to_string()})
                        .to_string()
                        .as_bytes(),
                );
                lines.push(b'\n');
            }
        }
        if lines.is_empty() && !root_gone && incomplete.is_none() {
            return;
        }
        // After a rebuild (a move, dropped events) the path is checked too: a move of the root itself may have been dropped.
        if dir_moved
            && !root_gone
            && let Some(Op::Watch(w)) = self.link.as_ref().and_then(|l| l.ops.get(&stream))
            && !root_still_named(w)
        {
            root_gone = true;
        }
        if root_gone {
            let room = self.link.as_ref().map_or(0, |l| l.conn.may_send(stream)) as usize;
            if !lines.is_empty() && lines.len() <= room {
                for chunk in line_chunks(&lines, mux::frame::MAX_PAYLOAD) {
                    self.send(stream, Type::Data, 0, chunk);
                }
            }
            return self.reset(
                stream,
                "watch_root_gone",
                "the watched path was moved or removed; open the watch again",
            );
        }
        if let Some(why) = incomplete {
            // What was seen goes out first (room allowing), then the stream ends.
            let room = self.link.as_ref().map_or(0, |l| l.conn.may_send(stream)) as usize;
            if !lines.is_empty() && lines.len() <= room {
                for chunk in line_chunks(&lines, mux::frame::MAX_PAYLOAD) {
                    self.send(stream, Type::Data, 0, chunk);
                }
            }
            return self.reset(
                stream,
                "watch_incomplete",
                &format!("a folder in the watched tree could not be watched ({why}); open the watch again"),
            );
        }
        // An overflow still owed goes first: what follows it is newer.
        self.pump_watch(stream);
        let owed = matches!(
            self.link.as_ref().and_then(|l| l.ops.get(&stream)),
            Some(Op::Watch(w)) if w.pending_overflow
        );
        let room = self.link.as_ref().map_or(0, |l| l.conn.may_send(stream)) as usize;
        if !owed && lines.len() <= room {
            // Whole lines, in frames the mux takes (at most mux::frame::MAX_PAYLOAD each).
            for chunk in line_chunks(&lines, mux::frame::MAX_PAYLOAD) {
                self.send(stream, Type::Data, 0, chunk);
            }
        } else if let Some(Op::Watch(w)) = self.link.as_mut().and_then(|l| l.ops.get_mut(&stream)) {
            // Lines the stream has no room for are dropped, and the reader is told to list the tree again: now if
            // there is room for that, or once the host gives the stream room.
            w.pending_overflow = true;
            self.pump_watch(stream);
        }
    }

    /// Ends every recursive watch whose path no longer names the folder it watches (deleted, replaced, or an ancestor
    /// renamed, which inotify may not report), and checks again in 2 s while one runs.
    pub(crate) fn check_watch_roots(&mut self) {
        let Some(l) = self.link.as_ref() else { return };
        let mut gone = Vec::new();
        let mut remounted = Vec::new();
        let mut any = false;
        for (id, op) in l.ops.iter() {
            if let Op::Watch(w) = op
                && w.root_fd >= 0
            {
                any = true;
                if !root_still_named(w) {
                    gone.push(*id);
                } else if w.mounts.is_some() && mounts_under(&w.real_root) != w.mounts {
                    // A mount came, went or was stacked in the tree since the watch began (none of it reaches inotify).
                    remounted.push(*id);
                }
            }
        }
        for id in gone {
            self.reset(
                id,
                "watch_root_gone",
                "the watched path no longer names the folder watched; open the watch again",
            );
        }
        for id in remounted {
            self.reset(
                id,
                "watch_mounts_changed",
                "a filesystem was mounted or unmounted in the watched tree; open the watch again",
            );
        }
        if any {
            self.arm_watch_check();
        }
    }

    /// Arms the root check 2 s out unless it is armed already: a new watch never pushes back a check the others wait on.
    fn arm_watch_check(&mut self) {
        if !self.watch_check_armed {
            self.watch_check_armed = true;
            sys::timer_arm(self.watch_check, 2000);
        }
    }

    /// Retries every watch (but `except`) that owes its reader an overflow line: connection credit came back.
    pub(crate) fn retry_owed_watches(&mut self, except: u32) {
        let owing: Vec<u32> = self.link.as_ref().map_or_else(Vec::new, |l| {
            l.ops
                .iter()
                .filter(|(id, op)| {
                    **id != except && matches!(op, Op::Watch(w) if w.pending_overflow)
                })
                .map(|(id, _)| *id)
                .collect()
        });
        for id in owing {
            self.pump_watch(id);
        }
    }

    /// Sends a watch's owed overflow line when its stream has room for it.
    pub(crate) fn pump_watch(&mut self, stream: u32) {
        const LINE: &[u8] = b"{\"type\":\"overflow\",\"missed\":1}\n";
        let Some(l) = self.link.as_mut() else { return };
        let room = l.conn.may_send(stream) as usize;
        let Some(Op::Watch(w)) = l.ops.get_mut(&stream) else {
            return;
        };
        if !w.pending_overflow || room < LINE.len() {
            return;
        }
        w.pending_overflow = false;
        self.send(stream, Type::Data, 0, LINE);
    }

    /// `fs.archive.read` and `fs.archive.write` run the image's `tar` as a session on this stream: the data is the
    /// gzipped tar (standard error frames carry tar's messages), and the close is the session's result.
    pub(crate) fn fs_archive(&mut self, stream: u32, args: &Map<String, Value>, write: bool) {
        let Some(path) = self.path(args, "path") else {
            return self.reset(stream, "bad_request", "path");
        };
        if write {
            if let Err(e) = std::fs::create_dir_all(&path) {
                return self.reset_io(stream, &e);
            }
        } else {
            match std::fs::metadata(&path) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => return self.reset(stream, "not_directory", &path),
                Err(e) => return self.reset_io(stream, &e),
            }
        }
        let cmd: Vec<Value> = if write {
            vec![
                "tar".into(),
                "-xzf".into(),
                "-".into(),
                "-C".into(),
                path.into(),
            ]
        } else {
            vec![
                "tar".into(),
                "-czf".into(),
                "-".into(),
                "-C".into(),
                path.into(),
                ".".into(),
            ]
        };
        let mut a = Map::new();
        a.insert("cmd".into(), Value::Array(cmd));
        a.insert("stdin".into(), write.into());
        a.insert("buffer".into(), (16u64 << 20).into());
        self.exec(stream, &a);
    }

    pub(crate) fn proc_list(&mut self, stream: u32) {
        let tick = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as u64;
        let mut out = Vec::new();
        let mut count = 0;
        let Ok(rd) = std::fs::read_dir("/proc") else {
            return self.reset(stream, "io_error", "/proc");
        };
        let mut pids: Vec<i32> = rd
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse().ok())
            .collect();
        pids.sort();
        for pid in pids {
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                continue;
            };
            let Some(close) = stat.rfind(')') else {
                continue;
            };
            let f: Vec<&str> = stat[close + 2..].split_whitespace().collect();
            let num = |i: usize| f.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let ppid = num(1);
            let cpu_ns = (num(11) + num(12)) * 1_000_000_000 / tick;
            let rss = num(21) * page;
            let cmd: Vec<String> = std::fs::read(format!("/proc/{pid}/cmdline"))
                .unwrap_or_default()
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).to_string())
                .collect();
            let uid = std::fs::metadata(format!("/proc/{pid}"))
                .map(|m| m.uid())
                .unwrap_or(0);
            let mut line = json!({"pid": pid, "ppid": ppid, "user": uid, "cmd": cmd, "rssBytes": rss, "cpuNs": cpu_ns});
            if let Some(&k) = self.pid_session.get(&pid)
                && let Some(s) = self.sessions.get(&k)
            {
                line["session"] = s.id.clone().into();
            }
            out.extend_from_slice(line.to_string().as_bytes());
            out.push(b'\n');
            count += 1;
        }
        self.send(stream, Type::Open, REPLY, b"{}");
        self.send_bytes(stream, out, json!({"count": count}));
    }

    pub(crate) fn sys_env(&mut self, stream: u32, args: &Map<String, Value>) {
        let Some(env) = args.get("env").and_then(Value::as_object) else {
            return self.reset(stream, "bad_request", "env");
        };
        if args.get("replace").and_then(Value::as_bool) != Some(false) {
            self.env.clear();
        }
        for (k, v) in env {
            if let Some(v) = v.as_str() {
                self.env.retain(|(ek, _)| ek != k);
                self.env.push((k.clone(), v.to_string()));
            }
        }
        self.close(stream, json!({}));
    }

    pub(crate) fn sys_metrics(&mut self, stream: u32) {
        let tick = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let (busy, _) = crate::idle::cpu_sample();
        let mem = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let kb = |k: &str| {
            mem.lines()
                .find(|l| l.starts_with(k))
                .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
                .unwrap_or(0)
                * 1024
        };
        let (total, avail) = (kb("MemTotal:"), kb("MemAvailable:"));
        let (disk_total, disk_free) = sys::statvfs("/").unwrap_or((0, 0));
        let load1: f64 = std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse().ok())
            .unwrap_or(0.0);
        self.close(
            stream,
            json!({"cpuNs": busy * 1_000_000_000 / tick, "memUsed": total - avail, "memTotal": total,
                "diskUsed": disk_total - disk_free, "diskTotal": disk_total, "load1": load1}),
        );
    }

    /// Syncs every filesystem and, with `freeze`, freezes the root filesystem (`FIFREEZE`) until `sys.thaw` or the
    /// next `sys.clone`.
    pub(crate) fn sys_quiesce(&mut self, stream: u32, args: &Map<String, Value>) {
        let t0 = std::time::Instant::now();
        unsafe { libc::sync() };
        let freeze = args.get("freeze").and_then(Value::as_bool) != Some(false);
        // For a fan-out, the job's runner (the cgroups /etc/odr/shard-stop lists) is frozen first: the snapshot then
        // holds it frozen, so a shard resumes it frozen and kills it before it can run. Only the job VM thaws it.
        if freeze && self.fanout.request.is_some() && (!self.procs_frozen || self.procs_dirty) {
            match idle::try_freeze_cgroups() {
                Ok(_) => {
                    self.procs_frozen = true;
                    self.procs_dirty = false;
                }
                Err((e, needs_thaw)) => {
                    self.procs_frozen = false;
                    if needs_thaw {
                        self.procs_dirty = true;
                    }
                    return self.reset_io(stream, &e);
                }
            }
        }
        if freeze && self.frozen.is_none() {
            match std::fs::File::open("/") {
                Ok(f) => match sys::freeze(f.as_raw_fd(), true) {
                    Ok(()) => self.frozen = Some(f),
                    Err(e) => {
                        let _ = self.thaw_procs();
                        return self.reset_io(stream, &e);
                    }
                },
                Err(e) => {
                    let _ = self.thaw_procs();
                    return self.reset_io(stream, &e);
                }
            }
        }
        self.close(
            stream,
            json!({"durationUs": t0.elapsed().as_micros() as u64}),
        );
    }

    /// Thaws what `sys.quiesce` froze (the root filesystem and, for a fan-out, the job's runner); returns whether the
    /// filesystem was frozen.
    pub(crate) fn thaw(&mut self) -> bool {
        let _ = self.thaw_procs();
        self.thaw_fs()
    }

    pub(crate) fn thaw_fs(&mut self) -> bool {
        match self.frozen.take() {
            Some(f) => {
                let _ = sys::freeze(f.as_raw_fd(), false);
                true
            }
            None => false,
        }
    }

    pub(crate) fn thaw_procs(&mut self) -> std::io::Result<()> {
        thaw_procs_state(&mut self.procs_frozen, &mut self.procs_dirty, || {
            idle::freeze_cgroups(false)
        })
    }

    pub(crate) fn sys_shutdown(&mut self, stream: u32, args: &Map<String, Value>) {
        self.close(stream, json!({}));
        self.flush();
        self.thaw();
        unsafe { libc::sync() };
        // Firecracker ends the VM on a reset (reboot=k on the kernel command line), so both answers end it.
        let _ = args;
        unsafe { libc::reboot(libc::LINUX_REBOOT_CMD_RESTART) };
    }
}

fn thaw_procs_state(
    procs_frozen: &mut bool,
    procs_dirty: &mut bool,
    thaw_fn: impl FnOnce() -> std::io::Result<Vec<String>>,
) -> std::io::Result<()> {
    if !*procs_frozen && !*procs_dirty {
        return Ok(());
    }
    match thaw_fn() {
        Ok(_) => {
            *procs_frozen = false;
            *procs_dirty = false;
            Ok(())
        }
        Err(e) => {
            *procs_dirty = true;
            Err(e)
        }
    }
}

#[cfg(test)]
mod freeze_state_tests {
    use super::thaw_procs_state;
    use std::io;

    #[test]
    fn failed_thaw_keeps_procs_frozen_and_retries() {
        let mut frozen = true;
        let mut dirty = false;
        let mut calls = 0;
        assert!(
            thaw_procs_state(&mut frozen, &mut dirty, || {
                calls += 1;
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "busy"))
            })
            .is_err()
        );
        assert!(frozen);
        assert!(dirty);
        assert!(
            thaw_procs_state(&mut frozen, &mut dirty, || {
                calls += 1;
                Ok(vec![])
            })
            .is_ok()
        );
        assert!(!frozen);
        assert!(!dirty);
        assert_eq!(calls, 2);
    }

    #[test]
    fn dirty_partial_freeze_is_retried_by_thaw() {
        let mut frozen = false;
        let mut dirty = true;
        let mut calls = 0;
        assert!(
            thaw_procs_state(&mut frozen, &mut dirty, || {
                calls += 1;
                Ok(vec![])
            })
            .is_ok()
        );
        assert!(!frozen);
        assert!(!dirty);
        assert_eq!(calls, 1);
    }
}

#[cfg(test)]
mod watch_scan_tests {
    use super::*;

    fn tree() -> (String, RawFd, RawFd) {
        let base = std::env::temp_dir().join(format!(
            "guest-scan-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let root = base.join("root");
        std::fs::create_dir_all(root.join("new/sub")).unwrap();
        std::fs::write(root.join("new/a"), b"a").unwrap();
        std::fs::write(root.join("new/sub/b"), b"b").unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        std::fs::write(base.join("outside/secret"), b"s").unwrap();
        std::os::unix::fs::symlink(base.join("outside"), root.join("new/link")).unwrap();
        std::os::unix::fs::symlink(base.join("outside"), root.join("swapped")).unwrap();
        let root = root.to_string_lossy().into_owned();
        let c = std::ffi::CString::new(root.as_str()).unwrap();
        let root_fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) };
        assert!(root_fd >= 0 && fd >= 0);
        (root, root_fd, fd)
    }

    fn reported(s: &Scan) -> Vec<String> {
        let mut r = s.reported.clone();
        r.sort();
        r
    }

    /// A new folder's entries are reported, its folders scanned too, and a link is reported as itself, never followed.
    #[test]
    fn a_scan_reports_what_a_new_folder_held_and_follows_no_link() {
        let (root, root_fd, fd) = tree();
        let s = scan_new_dirs(
            fd,
            &root,
            root_fd,
            vec![format!("{root}/new").into()],
            true,
            100,
        );
        assert_eq!(
            reported(&s),
            vec![
                format!("{root}/new/a"),
                format!("{root}/new/link"),
                format!("{root}/new/sub"),
                format!("{root}/new/sub/b"),
            ]
        );
        assert_eq!(s.watched.len(), 2);
        assert!(!String::from_utf8_lossy(&s.lines).contains("secret"));
    }

    /// A folder swapped for a link to somewhere else, or a path outside the watch, is not scanned at all.
    #[test]
    fn a_folder_swapped_for_a_link_is_never_scanned() {
        let (root, root_fd, fd) = tree();
        let s = scan_new_dirs(
            fd,
            &root,
            root_fd,
            vec![
                format!("{root}/swapped").into(),
                String::from("/etc").into(),
            ],
            true,
            100,
        );
        assert!(s.reported.is_empty() && s.watched.is_empty() && s.lines.is_empty());
    }

    /// Past its budget a scan stops and says the watch missed entries (overflow).
    #[test]
    fn a_scan_past_its_budget_ends_with_an_overflow() {
        let (root, root_fd, fd) = tree();
        let s = scan_new_dirs(
            fd,
            &root,
            root_fd,
            vec![format!("{root}/new").into()],
            true,
            2,
        );
        let text = String::from_utf8_lossy(&s.lines);
        assert_eq!(text.matches("\"create\"").count(), 2, "{text}");
        assert!(
            text.lines().last().unwrap().contains("\"overflow\""),
            "{text}"
        );
        // A folder the scan reported but did not reach is never kept from its own create event, which watches it.
        assert!(!s.reported.contains(&format!("{root}/new/sub")) || s.watched.len() > 1);
    }

    /// A folder whose name is not UTF-8 is watched and scanned like any other.
    #[test]
    fn a_folder_named_in_bytes_that_are_not_utf8_is_scanned() {
        use std::os::unix::ffi::OsStrExt;
        let (root, root_fd, fd) = tree();
        let odd = std::path::Path::new(&root)
            .join("new")
            .join(std::ffi::OsStr::from_bytes(b"d\xff"));
        std::fs::create_dir(&odd).unwrap();
        std::fs::write(odd.join("in"), b"x").unwrap();
        let s = scan_new_dirs(
            fd,
            &root,
            root_fd,
            vec![format!("{root}/new").into()],
            true,
            100,
        );
        assert!(s.lost.is_empty());
        assert!(
            s.reported.iter().any(|p| p.ends_with("/in")),
            "{:?}",
            s.reported
        );
    }

    /// A folder made later under a folder whose name is not UTF-8 is opened by its parent's own bytes, so it is watched.
    #[test]
    fn a_folder_made_later_under_a_non_utf8_folder_is_watched() {
        use std::os::unix::ffi::OsStrExt;
        let (root, root_fd, fd) = tree();
        let odd = std::path::Path::new(&root).join(std::ffi::OsStr::from_bytes(b"d\xff"));
        std::fs::create_dir(&odd).unwrap();
        let mut w = Watch {
            fd,
            dirs: HashMap::new(),
            raws: HashMap::new(),
            recursive: true,
            root: root.clone(),
            root_fd,
            scanned: HashSet::new(),
            pending_overflow: false,
            real_root: Vec::new(),
            mounts: None,
        };
        w.keep(
            scan_new_dirs(
                fd,
                &root,
                root_fd,
                vec![root.clone().into()],
                false,
                usize::MAX,
            )
            .watched,
        );
        let parent = w
            .raws
            .values()
            .find(|r| r.as_slice() == b"d\xff")
            .cloned()
            .expect("the odd folder's bytes are kept");
        std::fs::create_dir(odd.join("child")).unwrap();
        let mut raw = parent;
        raw.extend_from_slice(b"/child");
        let path = format!("{root}/d\u{fffd}/child");
        let s = scan_new_dirs(
            fd,
            &root,
            root_fd,
            vec![NewDir {
                path: path.clone(),
                raw: Some(raw),
            }],
            true,
            100,
        );
        assert!(s.lost.is_empty(), "{:?}", s.lost);
        assert!(
            s.watched.iter().any(|(_, d, _)| *d == path),
            "{:?}",
            s.watched.len()
        );
    }

    /// A folder renamed within the tree keeps its watches, and those of the folders in it, under its new path and bytes.
    #[test]
    fn a_rename_within_the_tree_moves_its_watches() {
        let mut w = Watch {
            fd: -1,
            dirs: HashMap::from([
                (1, "/r".to_string()),
                (2, "/r/old".to_string()),
                (3, "/r/old/sub".to_string()),
                (4, "/r/older".to_string()),
            ]),
            raws: HashMap::from([
                (1, Vec::new()),
                (2, b"old".to_vec()),
                (3, b"old/sub".to_vec()),
                (4, b"older".to_vec()),
            ]),
            recursive: true,
            root: "/r".to_string(),
            root_fd: -1,
            scanned: HashSet::new(),
            pending_overflow: false,
            real_root: Vec::new(),
            mounts: None,
        };
        let ks = w.under("/r/old", Some(b"old"));
        w.rebase(&ks, "/r/old", Some(b"old"), "/r/new", Some(b"new"));
        assert_eq!(w.dirs[&2], "/r/new");
        assert_eq!(w.dirs[&3], "/r/new/sub");
        assert_eq!(w.dirs[&4], "/r/older");
        assert_eq!(w.raws[&3], b"new/sub".to_vec());
        assert_eq!(w.raws[&4], b"older".to_vec());
        w.forget("/r/new", Some(b"new"));
        assert!(!w.dirs.contains_key(&2) && !w.dirs.contains_key(&3) && w.dirs.contains_key(&4));
    }

    /// Folders are told apart by their own bytes, not by how they show: two names that show alike are two folders, and
    /// a prefix of a name is not a folder above it.
    #[test]
    fn watches_are_selected_by_their_own_bytes() {
        let w = Watch {
            fd: -1,
            dirs: HashMap::from([
                (1, "/r/a\u{fffd}".to_string()),
                (2, "/r/a\u{fffd}".to_string()),
                (3, "/r/a\u{fffd}/in".to_string()),
                (4, "/r/ab".to_string()),
            ]),
            raws: HashMap::from([
                (1, b"a\xff".to_vec()),
                (2, b"a\xfe".to_vec()),
                (3, b"a\xff/in".to_vec()),
                (4, b"ab".to_vec()),
            ]),
            recursive: true,
            root: "/r".to_string(),
            root_fd: -1,
            scanned: HashSet::new(),
            pending_overflow: false,
            real_root: Vec::new(),
            mounts: None,
        };
        let mut ks = w.under("/r/a\u{fffd}", Some(b"a\xff"));
        ks.sort();
        assert_eq!(ks, vec![1, 3]);
        assert!(raw_under(b"a/b", b"a") && !raw_under(b"ab", b"a") && raw_under(b"x", b""));
    }

    /// Two entries whose names show alike are two entries to the scan's record of what it reported, so a later create
    /// of one is not taken for the other.
    #[test]
    fn entries_that_show_alike_are_reported_by_their_own_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let (root, root_fd, fd) = tree();
        let dir = std::path::Path::new(&root).join("new");
        std::fs::write(dir.join(std::ffi::OsStr::from_bytes(b"f\xff")), b"1").unwrap();
        std::fs::write(dir.join(std::ffi::OsStr::from_bytes(b"f\xfe")), b"2").unwrap();
        let s = scan_new_dirs(
            fd,
            &root,
            root_fd,
            vec![format!("{root}/new").into()],
            true,
            100,
        );
        assert!(
            s.reported_raw.contains(&b"new/f\xff".to_vec())
                && s.reported_raw.contains(&b"new/f\xfe".to_vec())
        );
    }

    /// Mount points are read with their escapes undone, and a path is within a root only at a component boundary.
    #[test]
    fn mount_points_and_paths_within_a_root() {
        assert_eq!(
            unescape_mount(b"/work/a\\040b\xff"),
            b"/work/a b\xff".to_vec()
        );
        assert!(bytes_within(b"/work/child", b"/work") && bytes_within(b"/work", b"/work/"));
        assert!(!bytes_within(b"/workshop", b"/work") && bytes_within(b"/anything", b"/"));
        assert!(mounts_under(b"/").is_some_and(|m| !m.is_empty()));
    }

    /// A watch's lines go in frames the mux takes, each ending a line.
    #[test]
    fn lines_go_in_frames_the_mux_takes_each_ending_a_line() {
        let lines = b"aaaa\nbb\ncccccc\n".to_vec();
        let chunks = line_chunks(&lines, 8);
        assert_eq!(chunks, vec![&b"aaaa\nbb\n"[..], &b"cccccc\n"[..]]);
        assert_eq!(line_chunks(&lines, 100).len(), 1);
        assert!(line_chunks(&[], 8).is_empty());
    }

    /// The first walk of a recursive watch watches every folder under the root and reports nothing.
    #[test]
    fn the_first_walk_watches_the_tree_and_reports_nothing() {
        let (root, root_fd, fd) = tree();
        let s = scan_new_dirs(
            fd,
            &root,
            root_fd,
            vec![root.clone().into()],
            false,
            usize::MAX,
        );
        let mut watched: Vec<String> = s.watched.into_iter().map(|(_, d, _)| d).collect();
        watched.sort();
        assert_eq!(
            watched,
            vec![
                root.clone(),
                format!("{root}/new"),
                format!("{root}/new/sub")
            ]
        );
        assert!(s.lines.is_empty() && s.reported.is_empty());
    }
}
