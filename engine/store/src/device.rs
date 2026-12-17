//! The disk a VM sees: a user-space block device (`ublk`) that serves a read-only layer plus the VM's own overlay.
//!
//! Each device has its own queue threads; every request is served with io_uring reads and writes on the layer's
//! cache file (O_DIRECT) and the overlay file. A device is made ahead of need, used by one VM and destroyed.

use crate::layer::{decompress, AlignedBuf, Codec, Layer, ALIGN};
use crate::overlay::{Overlay, BLOCK};
use anyhow::{anyhow, Result};
use io_uring::{opcode, types};
use libublk::ctrl::{UblkCtrl, UblkCtrlBuilder};
use libublk::helpers::IoBuf;
use libublk::io::{UblkDev, UblkQueue};
use libublk::uring_async::ublk_submit_sqe_async;
use libublk::{sys, BufDesc, UblkError, UblkFlags, UblkUringData};
use std::os::fd::AsRawFd;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::Instant;

/// A layer and one VM's overlay over it.
pub struct Disk {
    pub layer: Arc<Layer>,
    pub overlay: Overlay,
}

#[derive(Clone, Debug)]
pub struct DevOpts {
    pub id: i32,
    pub queues: u16,
    pub depth: u16,
    pub buf_bytes: u32,
    /// Create the device with the kernel's recovery mode, so a daemon restart does not fail in-flight requests.
    pub recovery: bool,
    /// Take over an existing device (by `id`) whose daemon died, instead of adding a new one.
    pub recover: bool,
}

impl Default for DevOpts {
    fn default() -> Self {
        DevOpts {
            id: -1,
            queues: 1,
            depth: 64,
            buf_bytes: 512 << 10,
            recovery: false,
            recover: false,
        }
    }
}

pub struct Device {
    pub ctrl: Arc<UblkCtrl>,
    pub id: u32,
    threads: Vec<JoinHandle<()>>,
    /// Milliseconds spent adding the device, setting up its queues, and starting it.
    pub add_ms: f64,
    pub queues_ms: f64,
    pub start_ms: f64,
}

/// Milliseconds spent stopping the device, waiting for its queue threads, and deleting it.
pub struct Teardown {
    pub stop_ms: f64,
    pub join_ms: f64,
    pub delete_ms: f64,
}

fn since(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

impl Device {
    pub fn path(&self) -> String {
        format!("/dev/ublkb{}", self.id)
    }

    /// Stops and deletes the device and waits for its threads. May run on any thread.
    pub fn destroy(self) -> Result<Teardown> {
        // Control commands go through a ring that belongs to the calling thread.
        libublk::ublk_init_ctrl_task_ring(|ring| {
            if ring.is_none() {
                *ring = Some(
                    io_uring::IoUring::builder()
                        .build(32)
                        .map_err(UblkError::IOError)?,
                );
            }
            Ok(())
        })
        .map_err(|e| anyhow!("control ring: {e:?}"))?;
        let t = Instant::now();
        let _ = self.ctrl.kill_dev();
        let stop_ms = since(t);
        let t = Instant::now();
        for th in self.threads {
            let _ = th.join();
        }
        let join_ms = since(t);
        let t = Instant::now();
        self.ctrl.del_dev().map_err(|e| anyhow!("del_dev: {e:?}"))?;
        Ok(Teardown {
            stop_ms,
            join_ms,
            delete_ms: since(t),
        })
    }

    /// Waits until the device is deleted from elsewhere.
    pub fn wait(self) {
        for t in self.threads {
            let _ = t.join();
        }
    }
}

/// Adds (or recovers) a device for `disk` and starts it. Returns once the block device exists.
pub fn create(disk: Arc<Disk>, opts: &DevOpts) -> Result<Device> {
    let mut ctrl_flags = 0u64;
    if opts.recovery || opts.recover {
        ctrl_flags |= (sys::UBLK_F_USER_RECOVERY | sys::UBLK_F_USER_RECOVERY_REISSUE) as u64;
    }
    let dev_flags = if opts.recover {
        UblkFlags::UBLK_DEV_F_RECOVER_DEV
    } else {
        UblkFlags::UBLK_DEV_F_ADD_DEV
    };
    let t = Instant::now();
    let ctrl = Arc::new(
        UblkCtrlBuilder::default()
            .name("blink-store")
            .id(opts.id)
            .nr_queues(opts.queues)
            .depth(opts.depth)
            .io_buf_bytes(opts.buf_bytes)
            .ctrl_flags(ctrl_flags)
            .dev_flags(dev_flags)
            .build()
            .map_err(|e| anyhow!("build device: {e:?}"))?,
    );
    let add_ms = since(t);
    let t = Instant::now();
    let size = disk.layer.size;
    let dev = Arc::new(
        UblkDev::new(
            "blink-store".to_string(),
            |d: &mut UblkDev| init_target(d, size),
            &ctrl,
        )
        .map_err(|e| anyhow!("init device: {e:?}"))?,
    );
    let id = dev.dev_info.dev_id;
    let (tx, rx) = std::sync::mpsc::channel();
    let mut threads = Vec::new();
    for q in 0..dev.dev_info.nr_hw_queues {
        let (dev, disk, tx) = (dev.clone(), disk.clone(), tx.clone());
        threads.push(std::thread::spawn(move || {
            let tid = UblkCtrl::init_queue_thread();
            libublk::io::set_io_thread_idx(0);
            let _ = tx.send((q, tid));
            queue_main(q, &dev, disk);
        }));
    }
    for _ in 0..dev.dev_info.nr_hw_queues {
        let (q, tid) = rx.recv()?;
        ctrl.set_thread_affinity(q, tid);
        ctrl.configure_queue(&dev, q, tid)
            .map_err(|e| anyhow!("configure queue: {e:?}"))?;
    }
    let queues_ms = since(t);
    let t = Instant::now();
    ctrl.start_dev(&dev)
        .map_err(|e| anyhow!("start device: {e:?}"))?;
    Ok(Device {
        ctrl,
        id,
        threads,
        add_ms,
        queues_ms,
        start_ms: since(t),
    })
}

/// Fault injection for the crash test: `BLINK_STORE_CRASH_AT=<point>:<n>` makes the daemon abort (as if killed) at
/// the n-th time it reaches `point`. Points: write-data (overlay data written, map bits not yet set), write-commit
/// (bits set, completion not yet sent), flush (a flush received, completion not yet sent), read (data read,
/// completion not yet sent).
fn crash_point(point: &str) {
    static AT: OnceLock<Option<(String, u64)>> = OnceLock::new();
    static HITS: AtomicU64 = AtomicU64::new(0);
    let at = AT.get_or_init(|| {
        let v = std::env::var("BLINK_STORE_CRASH_AT").ok()?;
        let (p, n) = v.split_once(':')?;
        Some((p.to_string(), n.parse().ok()?))
    });
    if let Some((p, n)) = at {
        if p == point && HITS.fetch_add(1, Ordering::Relaxed) + 1 == *n {
            std::process::abort();
        }
    }
}

fn init_target(dev: &mut UblkDev, size: u64) -> Result<(), UblkError> {
    let max_sectors = dev.dev_info.max_io_buf_bytes >> 9;
    let tgt = &mut dev.tgt;
    tgt.dev_size = size;
    tgt.params = sys::ublk_params {
        types: sys::UBLK_PARAM_TYPE_BASIC,
        basic: sys::ublk_param_basic {
            logical_bs_shift: 12,
            physical_bs_shift: 12,
            io_opt_shift: 12,
            io_min_shift: 12,
            max_sectors,
            dev_sectors: size >> 9,
            ..Default::default()
        },
        ..Default::default()
    };
    Ok(())
}

fn queue_main(qid: u16, dev: &UblkDev, disk: Arc<Disk>) {
    let q_rc = Rc::new(UblkQueue::new(qid, dev).expect("queue"));
    let exe_rc = Rc::new(smol::LocalExecutor::new());
    let exe = exe_rc.clone();
    let mut tasks = Vec::new();
    for tag in q_rc.tags() {
        let (q, disk) = (q_rc.clone(), disk.clone());
        tasks.push(exe.spawn(async move {
            match io_task(&q, tag, &disk).await {
                Err(UblkError::QueueIsDown) | Ok(_) => {}
                Err(e) => eprintln!("blink-store: io task {tag} failed: {e:?}"),
            }
        }));
    }
    smol::block_on(exe_rc.run(async move {
        let run_ops = || while exe.try_tick() {};
        let done = || tasks.iter().all(|t| t.is_finished());
        if let Err(e) = libublk::wait_and_handle_io_events(&q_rc, Some(20), run_ops, done).await {
            eprintln!("blink-store: queue {qid}: {e:?}");
        }
    }));
}

/// Per-tag scratch space for compressed layers: a chunk as stored, and the same chunk decompressed.
struct Scratch {
    stored: Option<AlignedBuf>,
    chunk: Option<AlignedBuf>,
    chunk_index: Option<usize>,
}

async fn io_task(q: &UblkQueue<'_>, tag: u16, disk: &Disk) -> Result<(), UblkError> {
    let mut buf = IoBuf::<u8>::new(q.dev.dev_info.max_io_buf_bytes as usize);
    let mut s = Scratch {
        stored: None,
        chunk: None,
        chunk_index: None,
    };
    q.submit_io_prep_cmd(tag, BufDesc::Slice(buf.as_slice()), 0, Some(&buf))
        .await?;
    loop {
        let iod = q.get_iod(tag);
        let off = iod.start_sector << 9;
        let bytes = (iod.nr_sectors << 9) as u64;
        let res = match iod.op_flags & 0xff {
            sys::UBLK_IO_OP_READ => {
                let r = read(disk, &mut s, off, &mut buf.as_mut_slice()[..bytes as usize]).await;
                crash_point("read");
                r
            }
            sys::UBLK_IO_OP_WRITE => {
                let r = write(disk, off, &buf.as_slice()[..bytes as usize]).await;
                crash_point("write-commit");
                r
            }
            // Acknowledged writes are already in the overlay file (O_DIRECT) and its map (a shared mapping), both of
            // which outlive the daemon; a flush has nothing left to make durable against a daemon crash.
            sys::UBLK_IO_OP_FLUSH => {
                crash_point("flush");
                0
            }
            _ => -libc::EINVAL,
        };
        q.submit_io_commit_cmd(tag, BufDesc::Slice(buf.as_slice()), res)
            .await?;
    }
}

async fn uring_read(fd: i32, dst: &mut [u8], off: u64) -> i32 {
    let sqe = opcode::Read::new(types::Fd(fd), dst.as_mut_ptr(), dst.len() as u32)
        .offset(off)
        .build();
    match ublk_submit_sqe_async(sqe, UblkUringData::Target as u64).await {
        Ok(n) if n == dst.len() as i32 => n,
        Ok(n) if n < 0 => n,
        _ => -libc::EIO,
    }
}

async fn uring_write(fd: i32, src: &[u8], off: u64) -> i32 {
    let sqe = opcode::Write::new(types::Fd(fd), src.as_ptr(), src.len() as u32)
        .offset(off)
        .build();
    match ublk_submit_sqe_async(sqe, UblkUringData::Target as u64).await {
        Ok(n) if n == src.len() as i32 => n,
        Ok(n) if n < 0 => n,
        _ => -libc::EIO,
    }
}

/// Reads `dst.len()` bytes at `off` from the layer only, within one chunk.
async fn read_layer(layer: &Layer, s: &mut Scratch, off: u64, dst: &mut [u8]) -> i32 {
    let cs = layer.chunk_size;
    let ci = (off / cs) as usize;
    let within = off - ci as u64 * cs;
    let Some(e) = layer.entries.get(ci) else {
        return -libc::EIO;
    };
    if e.kind == 0 {
        dst.fill(0);
        return 0;
    }
    if layer.codec == Codec::None {
        let r = uring_read(layer.data.as_raw_fd(), dst, e.off + within).await;
        return if r < 0 { r } else { 0 };
    }
    if s.chunk_index != Some(ci) {
        let stored = s
            .stored
            .get_or_insert_with(|| AlignedBuf::new((cs * 2 + ALIGN) as usize));
        let span = (e.clen as u64).div_ceil(ALIGN) * ALIGN;
        let r = uring_read(
            layer.data.as_raw_fd(),
            &mut stored.as_mut()[..span as usize],
            e.off,
        )
        .await;
        if r < 0 {
            return r;
        }
        let chunk = s.chunk.get_or_insert_with(|| AlignedBuf::new(cs as usize));
        if decompress(
            layer.codec,
            &stored.as_ref()[..e.clen as usize],
            chunk.as_mut(),
        )
        .is_err()
        {
            return -libc::EIO;
        }
        s.chunk_index = Some(ci);
    }
    let chunk = s.chunk.as_ref().unwrap();
    dst.copy_from_slice(&chunk.as_ref()[within as usize..within as usize + dst.len()]);
    0
}

async fn read(disk: &Disk, s: &mut Scratch, off: u64, dst: &mut [u8]) -> i32 {
    let cs = disk.layer.chunk_size;
    let total = dst.len() as u64;
    let mut pos = 0u64;
    while pos < total {
        let cur = off + pos;
        let in_overlay = disk.overlay.has(cur / BLOCK);
        // Extend the run while the source stays the same (and, for the layer, within one chunk).
        let limit = if in_overlay {
            total
        } else {
            ((cur / cs + 1) * cs - off).min(total)
        };
        let mut end = ((cur / BLOCK + 1) * BLOCK - off).min(limit);
        while end < limit && disk.overlay.has((off + end) / BLOCK) == in_overlay {
            end = (end + BLOCK).min(limit);
        }
        let part = &mut dst[pos as usize..end as usize];
        let r = if in_overlay {
            uring_read(disk.overlay.data.as_raw_fd(), part, cur).await
        } else {
            read_layer(&disk.layer, s, cur, part).await
        };
        if r < 0 {
            return r;
        }
        pos = end;
    }
    total as i32
}

/// Writes whole blocks to the overlay, then marks them as the overlay's. The device's logical block is 4 KiB, so
/// every write covers whole blocks and no read-modify-write (and no race between two partial writes of one block)
/// exists. A write repeated after a daemon restart writes the same bytes and sets the same bits again.
async fn write(disk: &Disk, off: u64, src: &[u8]) -> i32 {
    let total = src.len() as u64;
    if !off.is_multiple_of(BLOCK) || !total.is_multiple_of(BLOCK) {
        return -libc::EINVAL;
    }
    let r = uring_write(disk.overlay.data.as_raw_fd(), src, off).await;
    if r < 0 {
        return r;
    }
    crash_point("write-data");
    disk.overlay.set_range(off / BLOCK, total / BLOCK);
    total as i32
}
