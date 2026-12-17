//! The first experiments of the store (architecture section 4.3), each printing one JSON object per result line.

use crate::device::{self, DevOpts, Disk};
use crate::layer::{self, compress, decompress, is_zero, AlignedBuf, Codec, Layer, ALIGN};
use crate::overlay::Overlay;
use crate::s3;
use anyhow::{bail, Result};
use rayon::prelude::*;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub fn emit(v: serde_json::Value) {
    println!("{v}");
}

pub struct Stats {
    pub n: usize,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
    pub mean: f64,
}

pub fn stats(mut v: Vec<f64>) -> Stats {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    let at = |p: f64| {
        if n == 0 {
            f64::NAN
        } else {
            v[((n as f64 * p).ceil() as usize).clamp(1, n) - 1]
        }
    };
    Stats {
        n,
        p50: at(0.50),
        p95: at(0.95),
        p99: at(0.99),
        max: v.last().copied().unwrap_or(f64::NAN),
        mean: v.iter().sum::<f64>() / n.max(1) as f64,
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

fn round(x: f64, digits: i32) -> f64 {
    let m = 10f64.powi(digits);
    (x * m).round() / m
}

fn stats_json(s: &Stats) -> serde_json::Value {
    json!({"n": s.n, "p50": round(s.p50, 4), "p95": round(s.p95, 4), "p99": round(s.p99, 4),
           "max": round(s.max, 4), "mean": round(s.mean, 4)})
}

fn proc_status(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with(field))
                .map(|l| l.to_string())
        })
        .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        .unwrap_or(0)
}

fn mem_available_kib() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemAvailable:"))
                .map(|l| l.to_string())
        })
        .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        .unwrap_or(0)
}

pub fn cpu_seconds() -> f64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let t = |tv: libc::timeval| tv.tv_sec as f64 + tv.tv_usec as f64 / 1e6;
    t(ru.ru_utime) + t(ru.ru_stime)
}

pub fn pin_to_cpu(cpu: usize) {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Experiment 2: single-use block devices from a pool.

pub struct PoolArgs {
    pub layer: PathBuf,
    pub overlay_dir: PathBuf,
    pub count: usize,
    pub parallel: usize,
    pub opts: DevOpts,
    pub label: String,
    /// After making `count` devices, keep the pool full for this long: destroy the oldest, make a new one.
    pub refill_seconds: f64,
}

#[derive(Default)]
struct Phases {
    total: Vec<f64>,
    add: Vec<f64>,
    queues: Vec<f64>,
    start: Vec<f64>,
    stop: Vec<f64>,
    join: Vec<f64>,
    delete: Vec<f64>,
    destroy: Vec<f64>,
}

impl Phases {
    fn made(&mut self, d: &device::Device, total: f64) {
        self.total.push(total);
        self.add.push(d.add_ms);
        self.queues.push(d.queues_ms);
        self.start.push(d.start_ms);
    }
    fn destroyed(&mut self, t: &device::Teardown, total: f64) {
        self.destroy.push(total);
        self.stop.push(t.stop_ms);
        self.join.push(t.join_ms);
        self.delete.push(t.delete_ms);
    }
    fn json(self) -> serde_json::Value {
        let s = |v: Vec<f64>| stats_json(&stats(v));
        json!({"create": s(self.total), "add": s(self.add), "queues": s(self.queues), "start": s(self.start),
               "destroy": s(self.destroy), "stop": s(self.stop), "join": s(self.join), "delete": s(self.delete)})
    }
}

fn make_device(layer: &Arc<Layer>, dir: &Path, i: usize, opts: &DevOpts) -> Result<device::Device> {
    let overlay = Overlay::open(&dir.join(format!("ovl-{i}")), layer.size, true)?;
    device::create(
        Arc::new(Disk {
            layer: layer.clone(),
            overlay,
        }),
        opts,
    )
}

fn remove_overlay(dir: &Path, i: usize) {
    let p = dir.join(format!("ovl-{i}"));
    let _ = std::fs::remove_file(&p);
    let _ = std::fs::remove_file(p.with_extension("map"));
}

pub fn pool(a: PoolArgs) -> Result<()> {
    let layer = Arc::new(Layer::open(&a.layer)?);
    std::fs::create_dir_all(&a.overlay_dir)?;
    let mem0 = mem_available_kib();
    let rss0 = proc_status("VmRSS:");
    let devices = Mutex::new(std::collections::VecDeque::with_capacity(a.count));
    let fill = Mutex::new(Phases::default());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failures = std::sync::atomic::AtomicUsize::new(0);
    let wall = Instant::now();
    std::thread::scope(|sc| {
        for _ in 0..a.parallel {
            sc.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= a.count || failures.load(std::sync::atomic::Ordering::Relaxed) > 0 {
                    break;
                }
                let t0 = Instant::now();
                match make_device(&layer, &a.overlay_dir, i, &a.opts) {
                    Ok(d) => {
                        fill.lock().unwrap().made(&d, ms(t0.elapsed()));
                        devices.lock().unwrap().push_back((i, d));
                    }
                    Err(e) => {
                        if failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
                            eprintln!("create failed at device {i}: {e:#}");
                        }
                    }
                }
            });
        }
    });
    let create_wall = wall.elapsed().as_secs_f64();
    let made = devices.lock().unwrap().len();
    let rss1 = proc_status("VmRSS:");
    let mem1 = mem_available_kib();
    let threads = proc_status("Threads:");

    // Hand-over: what a clone still pays at request time when the device was made ahead: open it the way the VMM
    // does (read-write) and read its first block, without and with the host page cache.
    let mut handover_direct = Vec::new();
    let mut handover_buffered = Vec::new();
    let mut buf = AlignedBuf::new(4096);
    for (k, (_, d)) in devices.lock().unwrap().iter().take(200).enumerate() {
        let t0 = Instant::now();
        let mut o = OpenOptions::new();
        o.read(true).write(true);
        if k % 2 == 0 {
            o.custom_flags(libc::O_DIRECT);
        }
        let f = o.open(d.path())?;
        f.read_exact_at(buf.as_mut(), 0)?;
        if k % 2 == 0 {
            &mut handover_direct
        } else {
            &mut handover_buffered
        }
        .push(ms(t0.elapsed()));
    }

    // Steady refill: the pool stays full while devices are used and replaced.
    let refill = Mutex::new(Phases::default());
    let cycles = std::sync::atomic::AtomicUsize::new(0);
    let wall = Instant::now();
    if a.refill_seconds > 0.0 && made > a.parallel {
        std::thread::scope(|sc| {
            for _ in 0..a.parallel {
                sc.spawn(|| {
                    while wall.elapsed().as_secs_f64() < a.refill_seconds {
                        let Some((i, d)) = devices.lock().unwrap().pop_front() else {
                            break;
                        };
                        let t0 = Instant::now();
                        match d.destroy() {
                            Ok(t) => refill.lock().unwrap().destroyed(&t, ms(t0.elapsed())),
                            Err(e) => eprintln!("destroy: {e:#}"),
                        }
                        remove_overlay(&a.overlay_dir, i);
                        let t0 = Instant::now();
                        match make_device(&layer, &a.overlay_dir, i, &a.opts) {
                            Ok(d) => {
                                refill.lock().unwrap().made(&d, ms(t0.elapsed()));
                                devices.lock().unwrap().push_back((i, d));
                                cycles.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            Err(e) => {
                                eprintln!("refill create: {e:#}");
                                break;
                            }
                        }
                    }
                });
            }
        });
    }
    let refill_wall = wall.elapsed().as_secs_f64();

    let drain = Mutex::new(Phases::default());
    let wall = Instant::now();
    std::thread::scope(|sc| {
        for _ in 0..a.parallel {
            sc.spawn(|| loop {
                let Some((i, d)) = devices.lock().unwrap().pop_back() else {
                    break;
                };
                let t0 = Instant::now();
                match d.destroy() {
                    Ok(t) => drain.lock().unwrap().destroyed(&t, ms(t0.elapsed())),
                    Err(e) => eprintln!("destroy: {e:#}"),
                }
                remove_overlay(&a.overlay_dir, i);
            });
        }
    });
    let destroy_wall = wall.elapsed().as_secs_f64();
    let mut fill = fill.into_inner().unwrap();
    let drain = drain.into_inner().unwrap();
    fill.destroy = drain.destroy;
    fill.stop = drain.stop;
    fill.join = drain.join;
    fill.delete = drain.delete;
    let cycles = cycles.into_inner();
    emit(json!({
        "bench": "pool", "label": a.label, "requested": a.count, "made": made,
        "failed": failures.into_inner(), "parallel": a.parallel, "queues": a.opts.queues, "depth": a.opts.depth,
        "buf_bytes": a.opts.buf_bytes, "recovery": a.opts.recovery,
        "fill_ms": fill.json(), "create_per_s": round(made as f64 / create_wall, 1),
        "destroy_per_s": round(made as f64 / destroy_wall, 1),
        "refill_seconds": round(refill_wall, 2), "refill_cycles": cycles,
        "refill_cycles_per_s": round(cycles as f64 / refill_wall.max(1e-9), 1),
        "refill_ms": refill.into_inner().unwrap().json(),
        "handover_direct_ms": stats_json(&stats(handover_direct)),
        "handover_buffered_ms": stats_json(&stats(handover_buffered)),
        "daemon_rss_kib_per_device": (rss1.saturating_sub(rss0)) / made.max(1) as u64,
        "host_memory_kib_per_device": (mem0.saturating_sub(mem1)) / made.max(1) as u64,
        "threads": threads,
    }));
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Today's clone disk: a reflink copy of the golden image on XFS.

const FICLONE: libc::c_ulong = 0x40049409;

pub fn reflink(src: &Path, dir: &Path, count: usize) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let s = File::open(src)?;
    let mut create = Vec::new();
    let mut remove = Vec::new();
    for i in 0..count {
        let p = dir.join(format!("clone-{i}"));
        let t0 = Instant::now();
        let d = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&p)?;
        let r = unsafe { libc::ioctl(d.as_raw_fd(), FICLONE, s.as_raw_fd()) };
        if r != 0 {
            bail!("FICLONE: {}", std::io::Error::last_os_error());
        }
        create.push(ms(t0.elapsed()));
        drop(d);
        let t0 = Instant::now();
        std::fs::remove_file(&p)?;
        remove.push(ms(t0.elapsed()));
    }
    emit(
        json!({"bench": "reflink", "bytes": s.metadata()?.len(), "clone_ms": stats_json(&stats(create)),
                "remove_ms": stats_json(&stats(remove))}),
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Experiment 3: layer write and read throughput on one core.

fn load_nonzero(image: &Path, chunk: u64, limit: u64) -> Result<Vec<Vec<u8>>> {
    let f = File::open(image)?;
    let size = f.metadata()?.len();
    let mut out = Vec::new();
    let mut total = 0;
    let mut off = 0;
    while off + chunk <= size && total < limit {
        let mut b = vec![0u8; chunk as usize];
        f.read_exact_at(&mut b, off)?;
        off += chunk;
        if !is_zero(&b) {
            total += chunk;
            out.push(b);
        }
    }
    Ok(out)
}

pub fn layer_throughput(
    image: &Path,
    dir: &Path,
    sizes: &[u64],
    limit: u64,
    cpu: usize,
) -> Result<()> {
    pin_to_cpu(cpu);
    std::fs::create_dir_all(dir)?;
    for &cs in sizes {
        let chunks = load_nonzero(image, cs, limit)?;
        let bytes = (chunks.len() as u64 * cs) as f64;
        let gib = bytes / (1u64 << 30) as f64;
        let rate = |secs: f64| round(gib / secs, 3);
        let timed = |f: &mut dyn FnMut()| {
            let t0 = Instant::now();
            f();
            t0.elapsed().as_secs_f64()
        };
        let t_hash = timed(&mut || {
            for c in &chunks {
                std::hint::black_box(blake3::hash(c));
            }
        });
        let mut result = json!({"bench": "layer", "chunk": cs, "input_gib": round(gib, 3), "cpu": cpu,
                                 "blake3_gib_s": rate(t_hash)});
        for (name, codec, level) in [
            ("zstd1", Codec::Zstd, 1),
            ("zstd3", Codec::Zstd, 3),
            ("zstd_fast1", Codec::Zstd, -1),
            ("zstd_fast3", Codec::Zstd, -3),
            ("lz4", Codec::Lz4, 0),
        ] {
            let mut packed = Vec::with_capacity(chunks.len());
            let t_c = timed(&mut || {
                packed = chunks.iter().map(|c| compress(codec, level, c)).collect();
            });
            let stored: u64 = packed.iter().map(|p| p.len() as u64).sum();
            let mut out = vec![0u8; cs as usize];
            let t_d = timed(&mut || {
                for p in &packed {
                    decompress(codec, p, &mut out).unwrap();
                }
            });
            result[format!("{name}_compress_gib_s")] = json!(rate(t_c));
            result[format!("{name}_decompress_gib_s")] = json!(rate(t_d));
            result[format!("{name}_ratio")] = json!(round(bytes / stored as f64, 3));
        }
        // The whole write and read paths on one core, per codec: hash, compress, append to a local file with
        // O_DIRECT; then read with O_DIRECT, decompress and check the hash. Wall-clock rates include waiting for the
        // drive; per-CPU-second rates count only the core's work (what a pipelined writer would sustain).
        for (name, codec, level) in [
            ("zstd1", Codec::Zstd, 1),
            ("zstd_fast1", Codec::Zstd, -1),
            ("lz4", Codec::Lz4, 0),
        ] {
            let path = dir.join(format!("layer-{cs}.dat"));
            let f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .custom_flags(libc::O_DIRECT)
                .open(&path)?;
            let mut wbuf = AlignedBuf::new((cs * 2 + ALIGN) as usize);
            let mut index = Vec::with_capacity(chunks.len());
            let c0 = cpu_seconds();
            let t_w = timed(&mut || {
                let mut pos = 0u64;
                for c in &chunks {
                    let h = blake3::hash(c);
                    let p = compress(codec, level, c);
                    let span = (p.len() as u64).div_ceil(ALIGN) * ALIGN;
                    wbuf.as_mut()[..p.len()].copy_from_slice(&p);
                    wbuf.as_mut()[p.len()..span as usize].fill(0);
                    f.write_all_at(&wbuf.as_ref()[..span as usize], pos)
                        .unwrap();
                    index.push((pos, p.len(), *h.as_bytes()));
                    pos += span;
                }
                f.sync_all().unwrap();
            });
            let cpu_w = cpu_seconds() - c0;
            drop(f);
            let f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECT)
                .open(&path)?;
            let mut out = vec![0u8; cs as usize];
            let c0 = cpu_seconds();
            let t_r = timed(&mut || {
                for (pos, len, hash) in &index {
                    let span = (*len as u64).div_ceil(ALIGN) * ALIGN;
                    f.read_exact_at(&mut wbuf.as_mut()[..span as usize], *pos)
                        .unwrap();
                    decompress(codec, &wbuf.as_ref()[..*len], &mut out).unwrap();
                    assert_eq!(blake3::hash(&out).as_bytes(), hash);
                }
            });
            let cpu_r = cpu_seconds() - c0;
            let _ = std::fs::remove_file(&path);
            result[format!("{name}_write_path_gib_s")] = json!(rate(t_w));
            result[format!("{name}_write_path_gib_per_cpu_s")] = json!(rate(cpu_w));
            result[format!("{name}_read_path_gib_s")] = json!(rate(t_r));
            result[format!("{name}_read_path_gib_per_cpu_s")] = json!(rate(cpu_r));
        }
        emit(result);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Experiment 1: chunk size against storage, deduplication between versions and a real job's reads.

/// A trace line is "<offset> <length> <R|W>" in bytes, in the order the requests were issued.
fn load_trace(path: &Path) -> Result<Vec<(u64, u64, bool)>> {
    let mut out = Vec::new();
    for line in BufReader::new(File::open(path)?).lines() {
        let line = line?;
        let mut it = line.split_whitespace();
        let (Some(o), Some(l), Some(k)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        out.push((o.parse()?, l.parse()?, k.starts_with('R')));
    }
    Ok(out)
}

struct ChunkInfo {
    zero: bool,
    hash: [u8; 32],
    zstd1: u32,
}

fn chunk_infos(image: &Path, cs: u64) -> Result<Vec<ChunkInfo>> {
    let f = File::open(image)?;
    let size = f.metadata()?.len();
    let n = size.div_ceil(cs);
    Ok((0..n)
        .into_par_iter()
        .map(|i| {
            let mut b = vec![0u8; cs as usize];
            let len = cs.min(size - i * cs) as usize;
            f.read_exact_at(&mut b[..len], i * cs).unwrap();
            if is_zero(&b) {
                return ChunkInfo {
                    zero: true,
                    hash: [0; 32],
                    zstd1: 0,
                };
            }
            ChunkInfo {
                zero: false,
                hash: *blake3::hash(&b).as_bytes(),
                zstd1: compress(Codec::Zstd, 1, &b).len() as u32,
            }
        })
        .collect())
}

pub fn chunkstat(
    image: &Path,
    base: Option<&Path>,
    trace: Option<&Path>,
    sizes: &[u64],
    keys_dir: Option<&Path>,
) -> Result<()> {
    let trace = trace.map(load_trace).transpose()?;
    // Blocks the job read before it wrote them: those must come from the layer; the rest come from the overlay.
    let mut first_reads: Vec<u64> = Vec::new();
    if let Some(t) = &trace {
        let mut written = HashSet::new();
        let mut read = HashSet::new();
        for &(off, len, is_read) in t {
            for b in off / 4096..(off + len).div_ceil(4096) {
                if is_read {
                    if !written.contains(&b) && read.insert(b) {
                        first_reads.push(b);
                    }
                } else {
                    written.insert(b);
                }
            }
        }
    }
    for &cs in sizes {
        let infos = chunk_infos(image, cs)?;
        let mut unique: HashMap<[u8; 32], u32> = HashMap::new();
        let mut zero = 0u64;
        for c in &infos {
            if c.zero {
                zero += 1;
            } else {
                unique.entry(c.hash).or_insert(c.zstd1);
            }
        }
        let unique_raw = unique.len() as u64 * cs;
        let unique_zstd: u64 = unique.values().map(|&v| v as u64).sum();
        let mut r = json!({"bench": "chunkstat", "chunk": cs, "image": image.file_name().unwrap().to_string_lossy(),
            "chunks": infos.len(), "zero_chunks": zero, "unique_chunks": unique.len(),
            "unique_raw_bytes": unique_raw, "unique_zstd1_bytes": unique_zstd,
            "index_bytes": infos.len() * 48});
        if let Some(base) = base {
            let binfos = chunk_infos(base, cs)?;
            let have: HashSet<[u8; 32]> =
                binfos.iter().filter(|c| !c.zero).map(|c| c.hash).collect();
            let (mut new_n, mut new_zstd) = (0u64, 0u64);
            for (h, z) in &unique {
                if !have.contains(h) {
                    new_n += 1;
                    new_zstd += *z as u64;
                }
            }
            r["base"] = json!(base.file_name().unwrap().to_string_lossy());
            r["new_chunks_vs_base"] = json!(new_n);
            r["new_zstd1_bytes_vs_base"] = json!(new_zstd);
            r["new_share_of_unique"] = json!(round(new_n as f64 / unique.len().max(1) as f64, 4));
        }
        if trace.is_some() {
            let mut touched: Vec<u64> = Vec::new();
            let mut seen = HashSet::new();
            for &b in &first_reads {
                let ci = b * 4096 / cs;
                if seen.insert(ci) && !infos[ci as usize].zero {
                    touched.push(ci);
                }
            }
            let distinct: HashSet<[u8; 32]> =
                touched.iter().map(|&ci| infos[ci as usize].hash).collect();
            let fetch_zstd: u64 = distinct.iter().map(|h| unique[h] as u64).sum();
            let read_bytes = first_reads.len() as u64 * 4096;
            r["trace_first_read_bytes"] = json!(read_bytes);
            r["trace_chunks"] = json!(distinct.len());
            r["trace_fetch_raw_bytes"] = json!(distinct.len() as u64 * cs);
            r["trace_fetch_zstd1_bytes"] = json!(fetch_zstd);
            r["trace_amplification"] = json!(round(
                distinct.len() as f64 * cs as f64 / read_bytes.max(1) as f64,
                3
            ));
            if let Some(dir) = keys_dir {
                // The chunks the job needs, in the order it first needed them, for the bucket replay.
                std::fs::create_dir_all(dir)?;
                let mut order = Vec::new();
                let mut s = HashSet::new();
                for &ci in &touched {
                    let h = infos[ci as usize].hash;
                    if s.insert(h) {
                        order.push(format!("{ci} {}", hex(&h)));
                    }
                }
                std::fs::write(dir.join(format!("trace-{cs}.txt")), order.join("\n") + "\n")?;
            }
        }
        emit(r);
    }
    Ok(())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------------------------------------------
// The bucket tier: request latency and throughput per object size, and the cold fetch of a job's chunks.

pub struct S3Args {
    pub bucket: String,
    pub region: String,
    pub prefix: String,
}

pub fn s3_objects(
    a: &S3Args,
    sizes: &[u64],
    count: usize,
    concurrency: usize,
    image: &Path,
) -> Result<()> {
    let client = Arc::new(s3::Client::from_env(&a.bucket, &a.region)?);
    for &size in sizes {
        // Realistic, compressible-as-a-disk data: compressed chunks of the image.
        let raw = load_nonzero(image, size * 3, size * 3 * count as u64)?;
        let bodies: Vec<Vec<u8>> = raw
            .iter()
            .map(|c| {
                let mut p = compress(Codec::Zstd, 1, c);
                p.resize(size as usize, 0);
                p
            })
            .take(count)
            .collect();
        if bodies.len() < count {
            bail!("image too small for {count} objects of {size} bytes");
        }
        let keys: Vec<String> = (0..count)
            .map(|i| format!("{}/objects/{size}/{i}", a.prefix))
            .collect();
        for (mode, conc) in [("serial", 1usize), ("parallel", concurrency)] {
            let put_lat = Mutex::new(Vec::new());
            let get_lat = Mutex::new(Vec::new());
            let get_ttfb = Mutex::new(Vec::new());
            let next = std::sync::atomic::AtomicUsize::new(0);
            let (c0, w0) = (cpu_seconds(), Instant::now());
            std::thread::scope(|sc| {
                for _ in 0..conc {
                    sc.spawn(|| loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= count {
                            break;
                        }
                        let t0 = Instant::now();
                        client.put(&keys[i], &bodies[i]).unwrap();
                        put_lat.lock().unwrap().push(ms(t0.elapsed()));
                    });
                }
            });
            let (put_cpu, put_wall) = (cpu_seconds() - c0, w0.elapsed().as_secs_f64());
            let next = std::sync::atomic::AtomicUsize::new(0);
            let (c0, w0) = (cpu_seconds(), Instant::now());
            std::thread::scope(|sc| {
                for _ in 0..conc {
                    sc.spawn(|| {
                        let mut buf = Vec::with_capacity(size as usize);
                        loop {
                            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if i >= count {
                                break;
                            }
                            let t0 = Instant::now();
                            let first = client.get(&keys[i], &mut buf).unwrap();
                            assert_eq!(buf.len(), size as usize);
                            get_lat.lock().unwrap().push(ms(t0.elapsed()));
                            get_ttfb.lock().unwrap().push(ms(first));
                        }
                    });
                }
            });
            let (get_cpu, get_wall) = (cpu_seconds() - c0, w0.elapsed().as_secs_f64());
            let gib = (size * count as u64) as f64 / (1u64 << 30) as f64;
            emit(
                json!({"bench": "s3_objects", "size": size, "count": count, "mode": mode, "concurrency": conc,
                "put_ms": stats_json(&stats(put_lat.into_inner().unwrap())),
                "get_ms": stats_json(&stats(get_lat.into_inner().unwrap())),
                "get_first_byte_ms": stats_json(&stats(get_ttfb.into_inner().unwrap())),
                "put_gib_s": round(gib / put_wall, 3), "get_gib_s": round(gib / get_wall, 3),
                "put_gib_per_cpu_s": round(gib / put_cpu.max(1e-9), 3),
                "get_gib_per_cpu_s": round(gib / get_cpu.max(1e-9), 3)}),
            );
        }
    }
    Ok(())
}

/// Uploads the chunks a job needs (from a layer stored with zstd) and fetches them back cold, in the order the job
/// first needed them, at each concurrency.
pub fn s3_replay(
    a: &S3Args,
    layer_dir: &Path,
    list: &Path,
    concurrencies: &[usize],
    upload: bool,
) -> Result<()> {
    let layer = Layer::open(layer_dir)?;
    let client = Arc::new(s3::Client::from_env(&a.bucket, &a.region)?);
    let cs = layer.chunk_size;
    let wanted: Vec<(usize, String)> = std::fs::read_to_string(list)?
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((it.next()?.parse().ok()?, it.next()?.to_string()))
        })
        .collect();
    let key = |h: &str| format!("{}/chunks/{cs}/{h}", a.prefix);
    if upload {
        let rd = File::open(layer_dir.join("chunks.dat"))?;
        let next = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|sc| {
            for _ in 0..32 {
                sc.spawn(|| loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= wanted.len() {
                        break;
                    }
                    let (ci, h) = &wanted[i];
                    let e = layer.entries[*ci];
                    let mut b = vec![0u8; e.clen as usize];
                    rd.read_exact_at(&mut b, e.off).unwrap();
                    client.put(&key(h), &b).unwrap();
                });
            }
        });
    }
    let total: u64 = wanted
        .iter()
        .map(|(ci, _)| layer.entries[*ci].clen as u64)
        .sum();
    for &conc in concurrencies {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let lat = Mutex::new(Vec::new());
        let w0 = Instant::now();
        std::thread::scope(|sc| {
            for _ in 0..conc {
                sc.spawn(|| {
                    let mut buf = Vec::new();
                    let mut out = vec![0u8; cs as usize];
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= wanted.len() {
                            break;
                        }
                        let (_, h) = &wanted[i];
                        let t0 = Instant::now();
                        client.get(&key(h), &mut buf).unwrap();
                        decompress(layer.codec, &buf, &mut out).unwrap();
                        assert_eq!(
                            &hex(blake3::hash(&out).as_bytes()),
                            h,
                            "chunk does not match its name"
                        );
                        lat.lock().unwrap().push(ms(t0.elapsed()));
                    }
                });
            }
        });
        let wall = w0.elapsed().as_secs_f64();
        emit(
            json!({"bench": "s3_replay", "chunk": cs, "chunks": wanted.len(), "bytes": total,
            "concurrency": conc, "seconds": round(wall, 3),
            "get_ms": stats_json(&stats(lat.into_inner().unwrap()))}),
        );
    }
    Ok(())
}

/// Import helper used by the experiment scripts: a layer at each chunk size and codec.
pub fn import(image: &Path, dir: &Path, cs: u64, codec: &str) -> Result<()> {
    let (c, level) = Codec::parse(codec)?;
    let s = layer::import(image, dir, cs, c, level)?;
    let l = Layer::open(dir)?;
    let checked = l.verify()?;
    emit(
        json!({"bench": "import", "chunk": cs, "codec": codec, "chunks": s.chunks, "zero_chunks": s.zero_chunks,
        "unique_chunks": s.unique_chunks, "stored_bytes": s.stored_bytes, "seconds": round(s.seconds, 3),
        "verified_chunks": checked}),
    );
    Ok(())
}

/// A dense test image for the read-path comparison: the image's non-zero 64 KiB pieces, repeated until `size`, with a
/// counter written into the first 8 bytes of every 4 KiB block so no two blocks are equal. It keeps the image's
/// compressibility but has no zero chunks (which a store answers without reading the drive) and nothing to deduplicate.
pub fn dense(image: &Path, out: &Path, size: u64) -> Result<()> {
    use std::io::Write;
    let pieces = load_nonzero(image, 64 << 10, u64::MAX)?;
    if pieces.is_empty() {
        bail!("image has no data");
    }
    let mut w = std::io::BufWriter::with_capacity(8 << 20, File::create(out)?);
    let mut written = 0u64;
    let mut counter = 0u64;
    'outer: loop {
        for p in &pieces {
            let mut b = p.clone();
            for blk in b.as_chunks_mut::<4096>().0 {
                counter += 1;
                let v = u64::from_le_bytes(blk[0..8].try_into().unwrap())
                    ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15);
                blk[0..8].copy_from_slice(&v.to_le_bytes());
            }
            w.write_all(&b)?;
            written += b.len() as u64;
            if written >= size {
                break 'outer;
            }
        }
    }
    w.flush()?;
    emit(json!({"bench": "dense", "bytes": written, "pieces": pieces.len()}));
    Ok(())
}
