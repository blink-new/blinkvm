//! The crash test: is a block device served from user space safe when its daemon dies?
//!
//! Writer threads write stamped 4 KiB blocks to the device with O_DIRECT, flush every few writes, and read blocks back
//! to check them while the daemon is killed and restarted in the kernel's recovery mode. At the end every block must
//! hold exactly the last write that was acknowledged for it: nothing lost, nothing torn, nothing older.
//!
//! - `kill`: SIGKILL at random moments under load, then a new daemon takes the device over.
//! - `points`: the daemon aborts itself at a named point of the I/O path (see `device::crash_point`), at several
//!   occurrences of each, and a new daemon takes over.
//! - `deadline`: the daemon is killed and never comes back; a supervisor deletes the device after a deadline, and
//!   every writer must get an error soon after instead of hanging.

use crate::bench::{emit, stats};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::json;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAGIC: u64 = 0x626c_696e_6b73_746f; // "blinksto"
const BS: usize = 4096;

pub struct CrashArgs {
    pub layer: PathBuf,
    pub overlay: PathBuf,
    pub scenario: String,
    pub kills: usize,
    pub writers: usize,
    pub blocks: u64,
    pub flush_every: u64,
    pub deadline_ms: u64,
    pub points: Vec<String>,
    pub occurrences: Vec<u64>,
}

struct Daemon {
    child: Child,
    id: i32,
    ready_ms: f64,
}

fn spawn_daemon(a: &CrashArgs, recover: Option<i32>, crash_at: Option<String>) -> Result<Daemon> {
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("serve")
        .arg(&a.layer)
        .arg(&a.overlay)
        .arg("--recovery")
        .stdout(Stdio::piped());
    if let Some(id) = recover {
        cmd.arg("--recover").arg(id.to_string());
    }
    match crash_at {
        Some(v) => cmd.env("BLINK_STORE_CRASH_AT", v),
        None => cmd.env_remove("BLINK_STORE_CRASH_AT"),
    };
    let t0 = Instant::now();
    let mut child = cmd.spawn().context("spawn daemon")?;
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line)?;
    let v: serde_json::Value =
        serde_json::from_str(line.trim()).map_err(|e| anyhow!("daemon said {line:?}: {e}"))?;
    let id = v["id"].as_i64().ok_or_else(|| anyhow!("no id in {line}"))? as i32;
    Ok(Daemon {
        child,
        id,
        ready_ms: t0.elapsed().as_secs_f64() * 1e3,
    })
}

struct Shared {
    acked: Vec<AtomicU64>,
    stop: AtomicBool,
    errors: AtomicU64,
    bad_reads: AtomicU64,
    writes: AtomicU64,
    reads: AtomicU64,
    flushes: AtomicU64,
    /// Nanoseconds since the start of the run at which the latest request completed.
    last_done_ns: AtomicU64,
    first_error_ns: Mutex<Vec<u64>>,
    start: Instant,
}

fn stamp(buf: &mut [u8], block: u64, gen: u64, writer: u64) {
    for w in buf.as_chunks_mut::<32>().0 {
        w[0..8].copy_from_slice(&MAGIC.to_le_bytes());
        w[8..16].copy_from_slice(&block.to_le_bytes());
        w[16..24].copy_from_slice(&gen.to_le_bytes());
        w[24..32].copy_from_slice(&writer.to_le_bytes());
    }
}

/// The generation a block holds: Some(0) for a block never stamped, None for a torn or foreign block.
fn read_stamp(buf: &[u8], block: u64) -> Option<u64> {
    let first = &buf[0..32];
    if u64::from_le_bytes(first[0..8].try_into().unwrap()) != MAGIC {
        return if buf
            .as_chunks::<32>()
            .0
            .iter()
            .any(|w| u64::from_le_bytes(w[0..8].try_into().unwrap()) == MAGIC)
        {
            None
        } else {
            Some(0)
        };
    }
    if buf.as_chunks::<32>().0.iter().any(|w| w != first)
        || u64::from_le_bytes(first[8..16].try_into().unwrap()) != block
    {
        return None;
    }
    Some(u64::from_le_bytes(first[16..24].try_into().unwrap()))
}

fn writer(
    path: String,
    w: u64,
    a_blocks: u64,
    flush_every: u64,
    s: Arc<Shared>,
    exit_on_error: bool,
) {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_DIRECT)
        .open(&path)
        .expect("open device");
    let mut buf = crate::layer::AlignedBuf::new(BS);
    let mut rng = 0x9E37_79B9_7F4A_7C15u64 ^ (w + 1).wrapping_mul(0xD1B5_4A32_D192_ED03);
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let first = w * a_blocks;
    let mut gen = 0u64;
    let mut n = 0u64;
    let done = |s: &Shared| {
        s.last_done_ns
            .fetch_max(s.start.elapsed().as_nanos() as u64, Ordering::Relaxed)
    };
    let fail = |s: &Shared| {
        s.errors.fetch_add(1, Ordering::Relaxed);
        s.first_error_ns
            .lock()
            .unwrap()
            .push(s.start.elapsed().as_nanos() as u64);
    };
    while !s.stop.load(Ordering::Relaxed) {
        let block = first + next() % a_blocks;
        n += 1;
        if n.is_multiple_of(4) {
            // Read back a block this thread owns and check it holds its last acknowledged write.
            match f.read_exact_at(buf.as_mut(), block * BS as u64) {
                Ok(()) => {
                    done(&s);
                    s.reads.fetch_add(1, Ordering::Relaxed);
                    let want = s.acked[block as usize].load(Ordering::Relaxed);
                    if want > 0 && read_stamp(buf.as_ref(), block) != Some(want) {
                        s.bad_reads.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(_) => {
                    fail(&s);
                    if exit_on_error {
                        return;
                    }
                }
            }
            continue;
        }
        gen += 1;
        let g = (w << 48) | gen;
        stamp(buf.as_mut(), block, g, w);
        match f.write_all_at(buf.as_ref(), block * BS as u64) {
            Ok(()) => {
                done(&s);
                s.writes.fetch_add(1, Ordering::Relaxed);
                s.acked[block as usize].store(g, Ordering::Relaxed);
            }
            Err(_) => {
                fail(&s);
                if exit_on_error {
                    return;
                }
            }
        }
        if flush_every > 0 && gen.is_multiple_of(flush_every) {
            if unsafe { libc::fdatasync(f.as_raw_fd()) } == 0 {
                done(&s);
                s.flushes.fetch_add(1, Ordering::Relaxed);
            } else {
                fail(&s);
                if exit_on_error {
                    return;
                }
            }
        }
    }
}

fn wait_exit(child: &mut Child, timeout: Duration) -> bool {
    let t0 = Instant::now();
    while t0.elapsed() < timeout {
        if let Ok(Some(_)) = child.try_wait() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

/// Waits until a request completes after `after_ns`; returns the time it completed, in ns since the start.
fn wait_progress(s: &Shared, after_ns: u64, timeout: Duration) -> Option<u64> {
    let t0 = Instant::now();
    while t0.elapsed() < timeout {
        let d = s.last_done_ns.load(Ordering::Relaxed);
        if d > after_ns {
            return Some(d);
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    None
}

pub fn run(a: CrashArgs) -> Result<()> {
    for ext in ["", "map"] {
        let p = if ext.is_empty() {
            a.overlay.clone()
        } else {
            a.overlay.with_extension(ext)
        };
        let _ = std::fs::remove_file(p);
    }
    let total_blocks = a.writers as u64 * a.blocks;
    let mut daemon = spawn_daemon(&a, None, None)?;
    let id = daemon.id;
    let path = format!("/dev/ublkb{id}");
    let s = Arc::new(Shared {
        acked: (0..total_blocks).map(|_| AtomicU64::new(0)).collect(),
        stop: AtomicBool::new(false),
        errors: AtomicU64::new(0),
        bad_reads: AtomicU64::new(0),
        writes: AtomicU64::new(0),
        reads: AtomicU64::new(0),
        flushes: AtomicU64::new(0),
        last_done_ns: AtomicU64::new(0),
        first_error_ns: Mutex::new(Vec::new()),
        start: Instant::now(),
    });
    let deadline = a.scenario == "deadline";
    let threads: Vec<_> = (0..a.writers as u64)
        .map(|w| {
            let (p, s) = (path.clone(), s.clone());
            let (blocks, fe) = (a.blocks, a.flush_every);
            std::thread::spawn(move || writer(p, w, blocks, fe, s, deadline))
        })
        .collect();
    std::thread::sleep(Duration::from_millis(500));

    let mut stall_ms = Vec::new();
    let mut restart_ms = Vec::new();
    let mut crashes = 0usize;
    let mut not_reached = Vec::new();
    let mut rng = 0x2545_F491_4F6C_DD1Du64;
    match a.scenario.as_str() {
        "kill" => {
            for _ in 0..a.kills {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                std::thread::sleep(Duration::from_millis(50 + rng % 250));
                daemon.child.kill()?;
                daemon.child.wait()?;
                // From the moment the daemon is gone: nothing can complete until a new one takes over.
                let t_kill = s.start.elapsed().as_nanos() as u64;
                crashes += 1;
                let next = spawn_daemon(&a, Some(id), None)?;
                restart_ms.push(next.ready_ms);
                daemon = next;
                let t = wait_progress(&s, t_kill, Duration::from_secs(30))
                    .ok_or_else(|| anyhow!("no progress"))?;
                stall_ms.push((t - t_kill) as f64 / 1e6);
            }
        }
        "points" => {
            for point in &a.points {
                for &n in &a.occurrences {
                    // Hand the device to a daemon armed to abort at the n-th occurrence of the point.
                    daemon.child.kill()?;
                    daemon.child.wait()?;
                    daemon = spawn_daemon(&a, Some(id), Some(format!("{point}:{n}")))?;
                    if !wait_exit(&mut daemon.child, Duration::from_secs(20)) {
                        not_reached.push(format!("{point}:{n}"));
                        continue;
                    }
                    let t_crash = s.start.elapsed().as_nanos() as u64;
                    crashes += 1;
                    let next = spawn_daemon(&a, Some(id), None)?;
                    restart_ms.push(next.ready_ms);
                    daemon = next;
                    let t = wait_progress(&s, t_crash, Duration::from_secs(30))
                        .ok_or_else(|| anyhow!("no progress"))?;
                    stall_ms.push((t - t_crash) as f64 / 1e6);
                }
            }
        }
        "deadline" => {
            let t_kill = Instant::now();
            daemon.child.kill()?;
            daemon.child.wait()?;
            let kill_ns = s.start.elapsed().as_nanos() as u64;
            std::thread::sleep(Duration::from_millis(a.deadline_ms));
            let t_del = Instant::now();
            let del = libublk::ctrl::UblkCtrl::new_simple(id).and_then(|c| c.del_dev());
            let del_ms = t_del.elapsed().as_secs_f64() * 1e3;
            let t_join = Instant::now();
            let mut hung = 0;
            for t in threads {
                while !t.is_finished() && t_join.elapsed() < Duration::from_secs(10) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                if t.is_finished() {
                    let _ = t.join();
                } else {
                    hung += 1;
                }
            }
            let errs: Vec<f64> = s
                .first_error_ns
                .lock()
                .unwrap()
                .iter()
                .map(|&e| (e.saturating_sub(kill_ns)) as f64 / 1e6)
                .collect();
            let st = stats(errs);
            emit(
                json!({"bench": "crash", "scenario": "deadline", "deadline_ms": a.deadline_ms,
                "delete_ok": del.is_ok(), "delete_ms": del_ms, "writers": a.writers, "writers_hung": hung,
                "writers_failed": st.n, "error_after_kill_ms_p50": st.p50, "error_after_kill_ms_max": st.max,
                "elapsed_ms": t_kill.elapsed().as_secs_f64() * 1e3}),
            );
            return Ok(());
        }
        other => bail!("unknown scenario {other}"),
    }
    s.stop.store(true, Ordering::Relaxed);
    for t in threads {
        let _ = t.join();
    }
    // Every block must hold exactly its last acknowledged write.
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECT)
        .open(&path)?;
    let mut buf = crate::layer::AlignedBuf::new(BS);
    let (mut lost, mut torn, mut ok) = (0u64, 0u64, 0u64);
    for b in 0..total_blocks {
        let want = s.acked[b as usize].load(Ordering::Relaxed);
        if want == 0 {
            continue;
        }
        f.read_exact_at(buf.as_mut(), b * BS as u64)?;
        match read_stamp(buf.as_ref(), b) {
            Some(g) if g == want => ok += 1,
            Some(_) => lost += 1,
            None => torn += 1,
        }
    }
    drop(f);
    let _ = daemon.child.kill();
    let _ = daemon.child.wait();
    let _ = libublk::ctrl::UblkCtrl::new_simple(id).and_then(|c| c.del_dev());
    let st = stats(stall_ms);
    let rs = stats(restart_ms);
    emit(
        json!({"bench": "crash", "scenario": a.scenario, "crashes": crashes, "not_reached": not_reached,
        "writers": a.writers, "writes": s.writes.load(Ordering::Relaxed), "reads": s.reads.load(Ordering::Relaxed),
        "flushes": s.flushes.load(Ordering::Relaxed), "io_errors": s.errors.load(Ordering::Relaxed),
        "bad_reads": s.bad_reads.load(Ordering::Relaxed), "blocks_checked": ok + lost + torn,
        "blocks_ok": ok, "blocks_lost_or_older": lost, "blocks_torn": torn,
        "stall_ms_p50": st.p50, "stall_ms_p99": st.p99, "stall_ms_max": st.max,
        "restart_ready_ms_p50": rs.p50, "restart_ready_ms_max": rs.max}),
    );
    Ok(())
}
