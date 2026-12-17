//! Stored state (architecture section 4.13): what a sandbox changed since its parent (the base image or its previous
//! delta), kept in the object store so it survives its host.
//!
//! A delta is `delta.json` plus one blob. Memory changes are the data extents of a diff snapshot written to a fresh
//! sparse file (the pages the guest wrote since the last snapshot); disk changes are the extents of the disk whose
//! physical mapping differs from the previous frozen reflink of it (FIEMAP), so only blocks written since then count.
//! Both are runs of 4 KiB pages. The blob is the VMM state file, then the memory runs' bytes, then the disk runs'
//! bytes, cut into 1 MiB frames, each compressed on its own so a range read can start at any frame. A wake merges a
//! chain of deltas into reflinks of the base image's memory file and disk, the way the engine's checkpoint merges a
//! diff snapshot, and restores that.
//!
//! In the object store a host either writes one object per sandbox (`each`), or packs every sandbox's blob of a round
//! into one object with one index (`pack`), so a round costs a few requests whatever the number of sandboxes.

use crate::s3;
use crate::seal;
use anyhow::{anyhow, bail, Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const PAGE: u64 = 4096;

/// Defaults for uploading stored state (architecture section 4.13), chosen from `bench/store/stored-state.sh`, with the
/// default cadence of 2 minutes (the uploader's setting; `enginebench stored --interval`). Larger parts are the cheapest
/// lever on request cost. Multipart upload part size:
pub const DEFAULT_PART_BYTES: usize = 64 << 20;
/// Sandboxes whose deltas share one packed object.
pub const DEFAULT_PACK_SANDBOXES: usize = 32;
pub const FRAME: usize = 1 << 20;

/// [file offset, length], page-aligned, sorted, not overlapping.
pub type Runs = Vec<[u64; 2]>;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Part {
    pub size: u64,
    pub runs: Runs,
    pub bytes: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Blob {
    /// BLAKE3 of the blob as stored, hex.
    pub blake3: String,
    pub bytes: u64,
    pub raw_bytes: u64,
    /// "none" or "zstd:<level>".
    pub codec: String,
    /// Stored size of each frame (every frame but the last holds FRAME raw bytes).
    pub frames: Vec<u32>,
    /// The first 16 bytes of each stored frame's BLAKE3, hex, so a wake can check and apply frames as they arrive.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frame_hashes: Vec<String>,
}

fn frame_hash(b: &[u8]) -> String {
    blake3::hash(b).to_hex()[..32].to_string()
}

/// The stored size of frame `i`: its sealed size when the delta is sealed.
fn stored_frame_len(d: &Delta, i: usize) -> u64 {
    d.blob.frames[i] as u64 + if d.enc.is_some() { seal::TAG as u64 } else { 0 }
}

/// Seals a local delta for upload as upload `seq` of sandbox `name` under `prefix` (issue 602): every stored frame,
/// then the small files' names as one more frame, each bound to the sandbox, the upload number, its position and the
/// delta's digest. Returns the stored `delta.json` (names left empty, `enc` set) and the stored blob.
pub fn seal_delta(
    key: &seal::Key,
    prefix: &str,
    name: &str,
    seq: u64,
    d: &Delta,
    blob: &[u8],
) -> Result<(Delta, Vec<u8>)> {
    if d.enc.is_some() {
        bail!("this delta is sealed already");
    }
    let digest = d.digest();
    let b = seal::Binding {
        prefix,
        name,
        seq,
        digest: &digest,
    };
    let total: u64 = d.blob.frames.iter().map(|&n| n as u64).sum();
    if total != blob.len() as u64 {
        bail!("the blob holds {} bytes, its frames {total}", blob.len());
    }
    let mut out = Vec::with_capacity(blob.len() + seal::TAG * (d.blob.frames.len() + 1) + 256);
    let mut at = 0usize;
    for (i, &n) in d.blob.frames.iter().enumerate() {
        out.extend_from_slice(&seal::seal(key, &b, i as u32, &blob[at..at + n as usize]));
        at += n as usize;
    }
    let table = seal::seal(
        key,
        &b,
        d.blob.frames.len() as u32,
        &serde_json::to_vec(&SealedTable::of(d))?,
    );
    out.extend_from_slice(&table);
    let mut up = d.clone();
    for f in &mut up.files {
        f.name.clear();
    }
    // Hashes of the plain frames would let a reader confirm a guessed frame or match frames across sandboxes: they
    // travel in the sealed table too.
    up.blob.blake3.clear();
    up.blob.frame_hashes.clear();
    up.enc = Some(Enc {
        alg: seal::ALG.to_string(),
        kid: key.kid.clone(),
        names_bytes: table.len() as u64,
    });
    Ok((up, out))
}

/// The key and binding that open a stored delta's frames, when it is sealed.
fn sealing<'a>(
    keys: Option<&'a [seal::Key]>,
    d: &Delta,
    prefix: &'a str,
    name: &'a str,
    r: &'a Round,
) -> Result<Option<(&'a seal::Key, seal::Binding<'a>)>> {
    let Some(e) = &d.enc else { return Ok(None) };
    if e.alg != seal::ALG {
        bail!("round {} is sealed with {}, not {}", r.n, e.alg, seal::ALG);
    }
    let keys = keys.ok_or_else(|| anyhow!("round {} is sealed, and no keys were given", r.n))?;
    let digest = r.digest.as_deref().ok_or_else(|| {
        anyhow!(
            "round {} is sealed: its recorded digest is needed to open it",
            r.n
        )
    })?;
    Ok(Some((
        seal::find(keys, &e.kid)?,
        seal::Binding {
            prefix,
            name,
            seq: r.n,
            digest,
        },
    )))
}

/// Opens a sealed delta's name table (the frame after the blob's frames) and puts the names back.
fn restore_names(
    c: &s3::Client,
    key: &seal::Key,
    b: &seal::Binding<'_>,
    d: &mut Delta,
    blob_key: &str,
    blob_off: u64,
) -> Result<()> {
    let e = d.enc.clone().expect("a sealed delta");
    let n = d.blob.frames.len();
    let at: u64 = (0..n).map(|i| stored_frame_len(d, i)).sum();
    let mut buf = vec![0u8; e.names_bytes as usize];
    c.get_range(blob_key, blob_off + at, &mut buf)?;
    let t: SealedTable = serde_json::from_slice(&seal::open(key, b, n as u32, &buf)?)?;
    if t.names.len() != d.files.len() || t.frame_hashes.len() != n {
        bail!(
            "the sealed table names {} files and {} frames, the delta {} and {}",
            t.names.len(),
            t.frame_hashes.len(),
            d.files.len(),
            n
        );
    }
    for (f, name) in d.files.iter_mut().zip(t.names) {
        f.name = name;
    }
    d.blob.frame_hashes = t.frame_hashes;
    d.blob.blake3 = t.blake3;
    Ok(())
}

/// What a sealed delta's last frame holds: everything of the stored `delta.json` that comes from the guest's data (the
/// small files' names, and the hashes of the plain blob and its frames), so a reader without the key learns sizes and
/// run offsets only.
#[derive(Serialize, Deserialize)]
struct SealedTable {
    names: Vec<String>,
    frame_hashes: Vec<String>,
    blake3: String,
}

impl SealedTable {
    fn of(d: &Delta) -> SealedTable {
        SealedTable {
            names: d.files.iter().map(|f| f.name.clone()).collect(),
            frame_hashes: d.blob.frame_hashes.clone(),
            blake3: d.blob.blake3.clone(),
        }
    }
}

/// Opens every sealed frame of a fetched blob, giving the blob as the host stored it.
fn open_blob(d: &Delta, sealed: &[u8], key: &seal::Key, b: &seal::Binding<'_>) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(d.blob.bytes as usize);
    let mut at = 0usize;
    for i in 0..d.blob.frames.len() {
        let n = stored_frame_len(d, i) as usize;
        out.extend_from_slice(&seal::open(key, b, i as u32, &sealed[at..at + n])?);
        at += n;
    }
    Ok(out)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PackRef {
    pub key: String,
    pub offset: u64,
    pub length: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Delta {
    pub version: u32,
    /// "sandbox-state" or "warm-image".
    pub kind: String,
    /// BLAKE3 of the parent's delta.json, or of the base image's manifest for the first delta.
    pub parent: String,
    /// The base image this chain starts from (its manifest's BLAKE3).
    pub base: String,
    pub state_bytes: u64,
    pub mem: Part,
    pub disk: Part,
    pub blob: Blob,
    /// Small files of the checkpoint stored after the state, in this order (working set, zero runs, the sandbox's
    /// record): what a wake on another host needs beside the memory and the disk.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<NamedFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<PackRef>,
    /// The controller's signature (`img1` token) over this delta's digest, for one trust domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
    /// How the stored copy is sealed (issue 602); absent on a host's local delta.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enc: Option<Enc>,
}

/// A stored delta sealed under its sandbox's key: each stored frame grows by `seal::TAG`, and one more sealed frame
/// after them holds the small files' names, which the stored `delta.json` leaves empty. A host without the key learns
/// sizes and run offsets, never a name or a byte of content.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Enc {
    pub alg: String,
    pub kid: String,
    /// Stored bytes of the sealed name table.
    pub names_bytes: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct NamedFile {
    pub name: String,
    pub bytes: u64,
}

impl Delta {
    /// What a signature covers: BLAKE3 of the delta without where it was packed and without its signature, so a delta
    /// keeps its signature whichever object it is uploaded in.
    pub fn digest(&self) -> String {
        let mut d = self.clone();
        d.pack = None;
        d.sig = None;
        d.enc = None;
        blake3::hash(&serde_json::to_vec(&d).expect("a delta serializes"))
            .to_hex()
            .to_string()
    }

    /// Checks the signature with the image keys a host holds: it must name this delta, the trust domain the sandbox is
    /// woken for and the sandbox itself.
    pub fn verify(
        &self,
        keys: &[ed25519_dalek::VerifyingKey],
        domain: &str,
        name: &str,
    ) -> Result<()> {
        let token = self
            .sig
            .as_deref()
            .ok_or_else(|| anyhow!("delta is not signed"))?;
        let c = crate::sign::verify_token(token, keys)?;
        if c.domain != domain {
            bail!(
                "delta is signed for trust domain {:?}, not {domain:?}",
                c.domain
            );
        }
        if c.image != name {
            bail!("delta is signed for {:?}, not {name:?}", c.image);
        }
        if c.manifest != self.digest() {
            bail!("the signature covers a different delta");
        }
        Ok(())
    }
}

fn push_run(runs: &mut Runs, off: u64, len: u64) {
    if len == 0 {
        return;
    }
    if let Some(last) = runs.last_mut() {
        // Only a run that starts at or after the last one extends it; any other is kept and sorted by page_align.
        if off >= last[0] && last[0] + last[1] >= off {
            let end = (last[0] + last[1]).max(off + len);
            last[1] = end - last[0];
            return;
        }
    }
    runs.push([off, len]);
}

fn page_align(runs: &mut Runs, size: u64) {
    let mut out = Runs::new();
    runs.sort();
    for [o, l] in runs.drain(..) {
        let s = o / PAGE * PAGE;
        let e = ((o + l).div_ceil(PAGE) * PAGE).min(size);
        if e > s {
            push_run(&mut out, s, e - s);
        }
    }
    *runs = out;
}

pub fn run_bytes(runs: &[[u64; 2]]) -> u64 {
    runs.iter().map(|r| r[1]).sum()
}

/// The data extents of a file (SEEK_DATA / SEEK_HOLE), as page runs.
pub fn data_runs(path: &Path) -> Result<Runs> {
    let f = File::open(path).with_context(|| format!("{}", path.display()))?;
    let size = f.metadata()?.len();
    let fd = f.as_raw_fd();
    let mut runs = Runs::new();
    let mut off: i64 = 0;
    while (off as u64) < size {
        let d = unsafe { libc::lseek(fd, off, libc::SEEK_DATA) };
        if d < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            return Err(e.into());
        }
        let h = unsafe { libc::lseek(fd, d, libc::SEEK_HOLE) };
        if h < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        push_run(&mut runs, d as u64, (h as u64).min(size) - d as u64);
        off = h;
    }
    page_align(&mut runs, size);
    Ok(runs)
}

#[derive(Clone, Copy, Debug)]
struct Extent {
    logical: u64,
    physical: u64,
    len: u64,
    flags: u32,
}

const FS_IOC_FIEMAP: libc::c_ulong = 0xC020_660B;
const FIEMAP_FLAG_SYNC: u32 = 0x1;
const FIEMAP_EXTENT_LAST: u32 = 0x1;
/// Extents whose physical place is not known (delayed allocation, encoded, inline): always counted as changed.
const FIEMAP_UNSTABLE: u32 = 0x2 | 0x4 | 0x8 | 0x200;
const FIEMAP_EXTENT_UNWRITTEN: u32 = 0x800;

fn extents(path: &Path) -> Result<Vec<Extent>> {
    const N: usize = 512;
    #[repr(C)]
    struct Header {
        start: u64,
        length: u64,
        flags: u32,
        mapped: u32,
        count: u32,
        reserved: u32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Raw {
        logical: u64,
        physical: u64,
        length: u64,
        reserved64: [u64; 2],
        flags: u32,
        reserved: [u32; 3],
    }
    #[repr(C)]
    struct Req {
        h: Header,
        e: [Raw; N],
    }
    let f = File::open(path).with_context(|| format!("{}", path.display()))?;
    let mut out = Vec::new();
    let mut start = 0u64;
    loop {
        let mut req: Box<Req> = Box::new(unsafe { std::mem::zeroed() });
        req.h.start = start;
        req.h.length = u64::MAX - start;
        req.h.flags = FIEMAP_FLAG_SYNC;
        req.h.count = N as u32;
        if unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_FIEMAP as _, &mut *req as *mut Req) } < 0 {
            return Err(std::io::Error::last_os_error()).context("FIEMAP");
        }
        let n = req.h.mapped as usize;
        if n == 0 {
            break;
        }
        let mut last = false;
        for r in &req.e[..n] {
            out.push(Extent {
                logical: r.logical,
                physical: r.physical,
                len: r.length,
                flags: r.flags,
            });
            last |= r.flags & FIEMAP_EXTENT_LAST != 0;
        }
        let e = req.e[n - 1];
        start = e.logical + e.length;
        if last {
            break;
        }
    }
    Ok(out)
}

/// Parts of [s, e) not covered by `cover` (sorted extents).
fn uncovered(cover: &[Extent], s: u64, e: u64, out: &mut Runs) {
    let mut pos = s;
    let i = cover.partition_point(|x| x.logical + x.len <= s);
    for x in &cover[i..] {
        if x.logical >= e {
            break;
        }
        if x.logical > pos {
            push_run(out, pos, x.logical - pos);
        }
        pos = pos.max(x.logical + x.len);
    }
    if pos < e {
        push_run(out, pos, e - pos);
    }
}

/// The runs of `cur` whose content may differ from `prev`, a file `cur` was reflinked from: wherever the two map to
/// different physical blocks, or one has data and the other a hole. Without `prev`, every data extent of `cur`.
pub fn changed_runs(cur: &Path, prev: Option<&Path>) -> Result<Runs> {
    let size = std::fs::metadata(cur)?.len();
    let Some(prev) = prev else {
        return data_runs(cur);
    };
    let (a, b) = match (extents(cur), extents(prev)) {
        (Ok(a), Ok(b)) => (a, b),
        // A file system without FIEMAP (tmpfs, overlay): compare the pages themselves.
        (Err(e), _) | (_, Err(e)) if unsupported(&e) => {
            return content_changed_runs(cur, prev, size)
        }
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    let mut runs = Runs::new();
    for x in &a {
        let (s, e) = (x.logical, x.logical + x.len);
        // Data in cur where prev has a hole.
        uncovered(&b, s, e, &mut runs);
        let j0 = b.partition_point(|y| y.logical + y.len <= s);
        for y in &b[j0..] {
            if y.logical >= e {
                break;
            }
            let (os, oe) = (s.max(y.logical), e.min(y.logical + y.len));
            let same = x.flags & FIEMAP_UNSTABLE == 0
                && y.flags & FIEMAP_UNSTABLE == 0
                && (x.flags & FIEMAP_EXTENT_UNWRITTEN) == (y.flags & FIEMAP_EXTENT_UNWRITTEN)
                && x.physical.wrapping_sub(x.logical) == y.physical.wrapping_sub(y.logical);
            if !same {
                push_run(&mut runs, os, oe - os);
            }
        }
    }
    // Data in prev where cur has a hole: it now reads as zeros.
    for y in &b {
        let mut gone = Runs::new();
        uncovered(&a, y.logical, y.logical + y.len, &mut gone);
        for [o, l] in gone {
            push_run(&mut runs, o, l);
        }
    }
    page_align(&mut runs, size);
    Ok(runs)
}

fn unsupported(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .and_then(|io| io.raw_os_error())
            .is_some_and(|n| n == libc::EOPNOTSUPP || n == libc::ENOTTY)
    })
}

/// The pages where two files differ, read over the union of their data extents (a hole reads as zeros).
fn content_changed_runs(cur: &Path, prev: &Path, size: u64) -> Result<Runs> {
    let (fa, fb) = (File::open(cur)?, File::open(prev)?);
    let pb = fb.metadata()?.len();
    let mut over = data_runs(cur)?;
    over.extend(data_runs(prev)?.into_iter().filter(|r| r[0] < size));
    page_align(&mut over, size);
    let mut runs = Runs::new();
    let (mut x, mut y) = (vec![0u8; FRAME], vec![0u8; FRAME]);
    for [o, l] in over {
        let mut pos = o;
        while pos < o + l {
            let n = ((o + l - pos) as usize).min(FRAME);
            fa.read_exact_at(&mut x[..n], pos)?;
            let m = (pb.saturating_sub(pos) as usize).min(n);
            fb.read_exact_at(&mut y[..m], pos)?;
            y[m..n].fill(0);
            for p in (0..n).step_by(PAGE as usize) {
                let e = (p + PAGE as usize).min(n);
                if x[p..e] != y[p..e] {
                    push_run(&mut runs, pos + p as u64, (e - p) as u64);
                }
            }
            pos += n as u64;
        }
    }
    page_align(&mut runs, size);
    Ok(runs)
}

/// CPU seconds this process has used, all threads.
pub fn cpu_seconds() -> f64 {
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) };
    let t = |v: libc::timeval| v.tv_sec as f64 + v.tv_usec as f64 / 1e6;
    t(u.ru_utime) + t(u.ru_stime)
}

fn read_runs(f: &File, runs: &[[u64; 2]], out: &mut Vec<u8>) -> Result<()> {
    for [o, l] in runs {
        let at = out.len();
        out.resize(at + *l as usize, 0);
        f.read_exact_at(&mut out[at..], *o)?;
    }
    Ok(())
}

fn parse_codec(codec: &str) -> Result<Option<i32>> {
    match codec {
        "none" => Ok(None),
        c => match c.strip_prefix("zstd:") {
            Some(l) => Ok(Some(l.parse()?)),
            None => bail!("unknown codec {c}"),
        },
    }
}

pub struct MakeArgs<'a> {
    pub mem_diff: &'a Path,
    pub mem_size: u64,
    pub disk: &'a Path,
    pub disk_prev: Option<&'a Path>,
    pub state: &'a Path,
    pub parent: &'a str,
    pub base: &'a str,
    pub kind: &'a str,
    pub codec: &'a str,
    pub out: &'a Path,
}

/// Builds a delta from a diff snapshot's memory file, a frozen disk and the VMM state file. Writes `delta.json` and
/// `blob` into `out` and returns the delta with the time and CPU it took.
pub fn make(a: &MakeArgs) -> Result<(Delta, serde_json::Value)> {
    let t0 = Instant::now();
    let c0 = cpu_seconds();
    let mem_runs = data_runs(a.mem_diff)?;
    let disk_size = std::fs::metadata(a.disk)?.len();
    let disk_runs = changed_runs(a.disk, a.disk_prev)?;
    let t_scan = t0.elapsed().as_secs_f64();
    let enc = Encode {
        state: std::fs::read(a.state)?,
        files: Vec::new(),
        mem: (a.mem_diff, a.mem_size, mem_runs),
        disk: (a.disk, disk_size, disk_runs),
        parent: a.parent,
        base: a.base,
        kind: a.kind,
        codec: a.codec,
        out: a.out,
    };
    let (delta, mut stats) = encode(enc)?;
    stats["scan_s"] = t_scan.into();
    stats["seconds"] = t0.elapsed().as_secs_f64().into();
    stats["cpu_s"] = (cpu_seconds() - c0).into();
    Ok((delta, stats))
}

struct Encode<'a> {
    state: Vec<u8>,
    /// Small files stored after the state.
    files: Vec<(String, Vec<u8>)>,
    /// (file the runs are read from, part size, runs)
    mem: (&'a Path, u64, Runs),
    disk: (&'a Path, u64, Runs),
    parent: &'a str,
    base: &'a str,
    kind: &'a str,
    codec: &'a str,
    out: &'a Path,
}

/// Reads the runs, compresses them in frames and writes `delta.json` and `blob` into `out`.
fn encode(e: Encode) -> Result<(Delta, serde_json::Value)> {
    let t0 = Instant::now();
    let mut raw = e.state;
    let state_bytes = raw.len() as u64;
    let mut files = Vec::new();
    for (name, bytes) in &e.files {
        raw.extend_from_slice(bytes);
        files.push(NamedFile {
            name: name.clone(),
            bytes: bytes.len() as u64,
        });
    }
    read_runs(&File::open(e.mem.0)?, &e.mem.2, &mut raw)?;
    read_runs(&File::open(e.disk.0)?, &e.disk.2, &mut raw)?;
    let t_read = t0.elapsed().as_secs_f64();
    let level = parse_codec(e.codec)?;
    let frames: Vec<Vec<u8>> = raw
        .par_chunks(FRAME)
        .map(|c| match level {
            Some(l) => zstd::bulk::compress(c, l).map_err(|e| anyhow!("zstd: {e}")),
            None => Ok(c.to_vec()),
        })
        .collect::<Result<_>>()?;
    let frame_hashes: Vec<String> = frames.par_iter().map(|f| frame_hash(f)).collect();
    let mut blob = Vec::with_capacity(frames.iter().map(|f| f.len()).sum());
    for f in &frames {
        blob.extend_from_slice(f);
    }
    let delta = Delta {
        version: 1,
        kind: e.kind.to_string(),
        parent: e.parent.to_string(),
        base: e.base.to_string(),
        state_bytes,
        mem: Part {
            size: e.mem.1,
            bytes: run_bytes(&e.mem.2),
            runs: e.mem.2,
        },
        disk: Part {
            size: e.disk.1,
            bytes: run_bytes(&e.disk.2),
            runs: e.disk.2,
        },
        blob: Blob {
            blake3: blake3::hash(&blob).to_hex().to_string(),
            bytes: blob.len() as u64,
            raw_bytes: raw.len() as u64,
            codec: e.codec.to_string(),
            frames: frames.iter().map(|f| f.len() as u32).collect(),
            frame_hashes,
        },
        files,
        pack: None,
        sig: None,
        enc: None,
    };
    std::fs::create_dir_all(e.out)?;
    std::fs::write(e.out.join("blob"), &blob)?;
    std::fs::write(e.out.join("delta.json"), serde_json::to_vec(&delta)?)?;
    let stats = serde_json::json!({
        "mem_runs": delta.mem.runs.len(), "mem_bytes": delta.mem.bytes,
        "mem_regions_2mib_bytes": regions_bytes(&delta.mem.runs, 2 << 20),
        "disk_runs": delta.disk.runs.len(), "disk_bytes": delta.disk.bytes,
        "state_bytes": state_bytes, "raw_bytes": delta.blob.raw_bytes, "blob_bytes": delta.blob.bytes,
        "read_s": t_read, "seconds": t0.elapsed().as_secs_f64(),
    });
    Ok((delta, stats))
}

/// Merges a chain of deltas (oldest first, each on the one before) into one delta on the chain's parent: every page
/// any of them wrote, with the newest content, and the newest VMM state. Pages overwritten along the chain are stored
/// once, so a wake reads and writes less.
pub fn compact(dirs: &[PathBuf], codec: &str, out: &Path) -> Result<(Delta, serde_json::Value)> {
    let t0 = Instant::now();
    let c0 = cpu_seconds();
    let chain: Vec<(Delta, Vec<u8>)> = dirs
        .iter()
        .map(|d| -> Result<_> {
            Ok((
                serde_json::from_slice(&std::fs::read(d.join("delta.json"))?)?,
                std::fs::read(d.join("blob"))?,
            ))
        })
        .collect::<Result<_>>()?;
    let first = &chain
        .first()
        .ok_or_else(|| anyhow!("no deltas to compact"))?
        .0;
    std::fs::create_dir_all(out)?;
    let (mem, disk, state) = (
        out.join("mem.scratch"),
        out.join("disk.scratch"),
        out.join("state.scratch"),
    );
    for (path, size) in [(&mem, first.mem.size), (&disk, first.disk.size)] {
        let f = File::create(path)?;
        f.set_len(size)?;
    }
    let (mut mem_runs, mut disk_runs) = (Runs::new(), Runs::new());
    let mut raw_in = 0u64;
    for (d, blob) in &chain {
        if d.mem.size != first.mem.size || d.disk.size != first.disk.size {
            bail!("a chain's deltas must have the same memory and disk sizes");
        }
        apply(d, blob, &state, &mem, &disk)?;
        mem_runs.extend(d.mem.runs.iter().copied());
        disk_runs.extend(d.disk.runs.iter().copied());
        raw_in += d.blob.raw_bytes;
    }
    page_align(&mut mem_runs, first.mem.size);
    page_align(&mut disk_runs, first.disk.size);
    // The newest delta's small files, which apply wrote next to the state.
    let last = &chain.last().expect("a chain").0;
    let mut files = Vec::new();
    for f in &last.files {
        let p = out.join(&f.name);
        files.push((f.name.clone(), std::fs::read(&p)?));
        let _ = std::fs::remove_file(p);
    }
    let (delta, mut stats) = encode(Encode {
        state: std::fs::read(&state)?,
        files,
        mem: (&mem, first.mem.size, mem_runs),
        disk: (&disk, first.disk.size, disk_runs),
        parent: &first.parent,
        base: &first.base,
        kind: &first.kind,
        codec,
        out,
    })?;
    for p in [&mem, &disk, &state] {
        let _ = std::fs::remove_file(p);
    }
    stats["deltas"] = chain.len().into();
    stats["chain_raw_bytes"] = raw_in.into();
    stats["chain_blob_bytes"] = chain.iter().map(|(d, _)| d.blob.bytes).sum::<u64>().into();
    stats["seconds"] = t0.elapsed().as_secs_f64().into();
    stats["cpu_s"] = (cpu_seconds() - c0).into();
    Ok((delta, stats))
}

/// The files of a checkpoint directory in the layout of a golden (host/internal/vm): the VMM state, the memory file
/// and the disk; every other regular file beside them up to 64 MiB (working set, zero runs, the sandbox's record) is
/// carried as a small file.
pub const CK_STATE: &str = "vmstate";
pub const CK_MEM: &str = "mem";
pub const CK_DISK: &str = "rootfs.ext4";
const CK_SMALL_MAX: u64 = 64 << 20;

/// Builds a delta from two checkpoint directories: what `cur` holds that `prev` (the last uploaded checkpoint, or the
/// base golden for the first upload) does not. Each checkpoint's memory file and disk are reflinked from the previous
/// one's (vm.Checkpoint), so the pages and blocks written in between are exactly where the two map to different
/// physical blocks (FIEMAP). No diff snapshot is needed.
pub fn make_from_checkpoints(
    cur: &Path,
    prev: &Path,
    parent: &str,
    base: &str,
    codec: &str,
    out: &Path,
) -> Result<(Delta, serde_json::Value)> {
    let t0 = Instant::now();
    let c0 = cpu_seconds();
    let (mem, disk) = (cur.join(CK_MEM), cur.join(CK_DISK));
    let mem_size = std::fs::metadata(&mem)?.len();
    let disk_size = std::fs::metadata(&disk)?.len();
    if std::fs::metadata(prev.join(CK_MEM))?.len() != mem_size {
        bail!(
            "{} and {} hold memories of different sizes",
            cur.display(),
            prev.display()
        );
    }
    let mem_runs = changed_runs(&mem, Some(&prev.join(CK_MEM)))?;
    let disk_runs = changed_runs(&disk, Some(&prev.join(CK_DISK)))?;
    let t_scan = t0.elapsed().as_secs_f64();
    let mut names: Vec<String> = std::fs::read_dir(cur)?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .filter(|e| {
            e.metadata()
                .map(|m| m.len() <= CK_SMALL_MAX)
                .unwrap_or(false)
        })
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n != CK_STATE && n != CK_MEM && n != CK_DISK)
        .collect();
    names.sort();
    let files = names
        .into_iter()
        .map(|n| -> Result<_> {
            let b = std::fs::read(cur.join(&n))?;
            Ok((n, b))
        })
        .collect::<Result<Vec<_>>>()?;
    let (delta, mut stats) = encode(Encode {
        state: std::fs::read(cur.join(CK_STATE))?,
        files,
        mem: (&mem, mem_size, mem_runs),
        disk: (&disk, disk_size, disk_runs),
        parent,
        base,
        kind: "sandbox-state",
        codec,
        out,
    })?;
    stats["scan_s"] = t_scan.into();
    stats["seconds"] = t0.elapsed().as_secs_f64().into();
    stats["cpu_s"] = (cpu_seconds() - c0).into();
    Ok((delta, stats))
}

/// Writes a signature into a delta after checking it covers this delta (and, given keys, that it verifies).
pub fn attach_signature(
    dir: &Path,
    token: &str,
    keys: &[ed25519_dalek::VerifyingKey],
) -> Result<Delta> {
    let mut d: Delta = serde_json::from_slice(&std::fs::read(dir.join("delta.json"))?)?;
    let claims = if keys.is_empty() {
        let body = token
            .trim()
            .split('.')
            .nth(1)
            .ok_or_else(|| anyhow!("not a token"))?;
        let b = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, body)?;
        serde_json::from_slice::<crate::sign::Claims>(&b)?
    } else {
        crate::sign::verify_token(token, keys)?
    };
    if claims.manifest != d.digest() {
        bail!("the signature covers a different delta");
    }
    d.sig = Some(token.trim().to_string());
    std::fs::write(dir.join("delta.json"), serde_json::to_vec(&d)?)?;
    Ok(d)
}

/// The bytes a sandbox's stored state takes: the blobs of its chain (each delta holds only what differs from its
/// parent, so the template's base is never counted). The one definition the meter uses (stored_gib).
pub fn chain_bytes(deltas: &[Delta]) -> u64 {
    deltas.iter().map(|d| d.blob.bytes).sum()
}

/// Bytes the runs would cost if whole regions of `region` bytes were kept instead of pages.
pub fn regions_bytes(runs: &[[u64; 2]], region: u64) -> u64 {
    let mut n = 0u64;
    let mut last = u64::MAX;
    for [o, l] in runs {
        for r in o / region..(o + l).div_ceil(region) {
            if r != last {
                n += 1;
                last = r;
            }
        }
    }
    n * region
}

/// Decodes a blob and writes it: the state file, then the memory and disk runs into existing files (reflinks of the
/// parent's).
pub fn apply(
    d: &Delta,
    blob: &[u8],
    state_out: &Path,
    mem_out: &Path,
    disk_out: &Path,
) -> Result<()> {
    if blake3::hash(blob).to_hex().as_str() != d.blob.blake3 {
        bail!("blob does not match its hash");
    }
    let level = parse_codec(&d.blob.codec)?;
    let mut offs = Vec::with_capacity(d.blob.frames.len());
    let mut at = 0usize;
    for &n in &d.blob.frames {
        offs.push((at, n as usize));
        at += n as usize;
    }
    let parts: Vec<Vec<u8>> = offs
        .par_iter()
        .map(|&(o, n)| match level {
            Some(_) => {
                zstd::bulk::decompress(&blob[o..o + n], FRAME).map_err(|e| anyhow!("zstd: {e}"))
            }
            None => Ok(blob[o..o + n].to_vec()),
        })
        .collect::<Result<_>>()?;
    let raw: Vec<u8> = parts.concat();
    if raw.len() as u64 != d.blob.raw_bytes {
        bail!(
            "blob decodes to {} bytes, not {}",
            raw.len(),
            d.blob.raw_bytes
        );
    }
    let s = d.state_bytes as usize;
    std::fs::write(state_out, &raw[..s])?;
    let mut pos = s;
    let dir = state_out.parent().unwrap_or(Path::new("."));
    for f in &d.files {
        check_file_name(&f.name)?;
        std::fs::write(dir.join(&f.name), &raw[pos..pos + f.bytes as usize])?;
        pos += f.bytes as usize;
    }
    // The runs go to the page cache in parallel; a wake restores from these files at once and needs no fsync.
    for (part, path) in [(&d.mem, mem_out), (&d.disk, disk_out)] {
        let f = OpenOptions::new().write(true).open(path)?;
        if f.metadata()?.len() != part.size {
            bail!("{} is not {} bytes", path.display(), part.size);
        }
        let mut writes = Vec::with_capacity(part.runs.len());
        for [o, l] in &part.runs {
            writes.push((*o, pos, *l as usize));
            pos += *l as usize;
        }
        writes
            .par_iter()
            .try_for_each(|&(o, at, l)| f.write_all_at(&raw[at..at + l], o))?;
    }
    Ok(())
}

/// A file name a delta may carry: a plain name in the checkpoint's directory, never a path.
fn check_file_name(name: &str) -> Result<()> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." || name.contains('\0') {
        bail!("a delta names a file {name:?} outside its directory");
    }
    Ok(())
}

/// Fetches a delta's blob in groups of frames, `workers` at a time, and writes each frame as it arrives: checked
/// against its hash, decoded, and its bytes written to the state file, the memory file or the disk. Needs the
/// delta's frame hashes. Returns the number of range requests.
fn fetch_apply_streaming(
    c: &s3::Client,
    key: &str,
    offset: u64,
    d: &Delta,
    files: [&Path; 3],
    workers: usize,
    opener: Option<(&seal::Key, seal::Binding<'_>)>,
) -> Result<u64> {
    if d.blob.frame_hashes.len() != d.blob.frames.len() {
        bail!("this delta has no frame hashes; it cannot be applied while it streams");
    }
    let level = parse_codec(&d.blob.codec)?;
    // Where each raw byte goes: (raw start, length, file, file offset), in raw order.
    let mut segs: Vec<(u64, u64, usize, u64)> = vec![(0, d.state_bytes, 0, 0)];
    let mut pos = d.state_bytes;
    let dir = files[0].parent().unwrap_or(Path::new("."));
    let mut named = Vec::new();
    for (i, f) in d.files.iter().enumerate() {
        check_file_name(&f.name)?;
        segs.push((pos, f.bytes, 3 + i, 0));
        pos += f.bytes;
        let h = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(dir.join(&f.name))?;
        h.set_len(f.bytes)?;
        named.push(h);
    }
    for (fi, part) in [(1usize, &d.mem), (2, &d.disk)] {
        for [o, l] in &part.runs {
            segs.push((pos, *l, fi, *o));
            pos += l;
        }
    }
    if pos != d.blob.raw_bytes {
        bail!("runs hold {pos} bytes, the blob {}", d.blob.raw_bytes);
    }
    let state = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(files[0])?;
    state.set_len(d.state_bytes)?;
    let mem = OpenOptions::new().write(true).open(files[1])?;
    let disk = OpenOptions::new().write(true).open(files[2])?;
    for (f, part) in [(&mem, &d.mem), (&disk, &d.disk)] {
        if f.metadata()?.len() != part.size {
            bail!("a woken file is not {} bytes", part.size);
        }
    }
    let mut out = vec![&state, &mem, &disk];
    out.extend(named.iter());
    // Groups of whole frames of about one part each: (first frame, frames, stored offset, stored bytes).
    let mut groups = Vec::new();
    let (mut start, mut at, mut n, mut bytes) = (0usize, 0u64, 0usize, 0u64);
    for i in 0..d.blob.frames.len() {
        let len = stored_frame_len(d, i);
        if n > 0 && bytes + len > s3::PART as u64 {
            groups.push((start, n, at, bytes));
            at += bytes;
            (start, n, bytes) = (i, 0, 0);
        }
        n += 1;
        bytes += len;
    }
    if n > 0 {
        groups.push((start, n, at, bytes));
    }
    let requests = groups.len() as u64;
    let queue = std::sync::Mutex::new(groups);
    let failed = std::sync::Mutex::new(None::<String>);
    std::thread::scope(|sc| {
        for _ in 0..workers.max(1) {
            sc.spawn(|| loop {
                if failed.lock().unwrap().is_some() {
                    return;
                }
                let Some((first, count, at, len)) = queue.lock().unwrap().pop() else {
                    return;
                };
                let r = (|| -> Result<()> {
                    let mut buf = vec![0u8; len as usize];
                    c.get_range(key, offset + at, &mut buf)?;
                    let mut fo = 0usize;
                    for i in first..first + count {
                        let flen = stored_frame_len(d, i) as usize;
                        let sealed = &buf[fo..fo + flen];
                        fo += flen;
                        let opened;
                        let stored: &[u8] = match &opener {
                            Some((key, b)) => {
                                opened = seal::open(key, b, i as u32, sealed)?;
                                &opened
                            }
                            None => sealed,
                        };
                        if frame_hash(stored) != d.blob.frame_hashes[i] {
                            bail!("frame {i} does not match its hash");
                        }
                        let raw = match level {
                            Some(_) => zstd::bulk::decompress(stored, FRAME)
                                .map_err(|e| anyhow!("zstd: {e}"))?,
                            None => stored.to_vec(),
                        };
                        let (r0, r1) = ((i * FRAME) as u64, (i * FRAME + raw.len()) as u64);
                        let k = segs.partition_point(|s| s.0 + s.1 <= r0);
                        for &(s0, sl, fi, fo2) in &segs[k..] {
                            if s0 >= r1 {
                                break;
                            }
                            let (a, b) = (s0.max(r0), (s0 + sl).min(r1));
                            out[fi].write_all_at(
                                &raw[(a - r0) as usize..(b - r0) as usize],
                                fo2 + (a - s0),
                            )?;
                        }
                    }
                    Ok(())
                })();
                if let Err(e) = r {
                    *failed.lock().unwrap() = Some(e.to_string());
                }
            });
        }
    });
    match failed.into_inner().unwrap() {
        Some(e) => Err(anyhow!(e)),
        None => Ok(requests),
    }
}

fn reflink(src: &Path, dst: &Path) -> Result<()> {
    let _ = std::fs::remove_file(dst);
    let st = std::process::Command::new("cp")
        .arg("--reflink=always")
        .arg(src)
        .arg(dst)
        .status()?;
    if !st.success() {
        bail!("reflink {} to {}", src.display(), dst.display());
    }
    Ok(())
}

/// How a round is uploaded.
#[derive(Clone, Copy)]
pub struct PushSettings<'a> {
    pub workers: usize,
    pub part_bytes: usize,
    pub pack_sandboxes: usize,
    /// Name each sandbox's objects after its delta's digest as well as its round (`r<round>-<digest>`), so two hosts
    /// writing the same round of one sandbox (a host whose lease ended, and the host that woke it) never overwrite
    /// each other's objects: equal names mean equal deltas.
    pub tag_digest: bool,
    /// Seal every delta under this key (issue 602; mode each only).
    pub key: Option<&'a seal::Key>,
}

/// One round of a sandbox's chain to fetch. With a digest, the round's objects are the ones named after it
/// (`PushSettings::tag_digest`), and the delta must be exactly the one the digest names.
#[derive(Clone, Debug)]
pub struct Round {
    pub n: u64,
    pub digest: Option<String>,
}

/// How many hex digits of a delta's digest its object names carry.
const TAG_HEX: usize = 32;

fn tag(digest: &str) -> &str {
    &digest[..digest.len().min(TAG_HEX)]
}

/// One sandbox's delta of one round, ready to upload.
pub struct Entry {
    pub name: String,
    pub round: u64,
    pub dir: PathBuf,
}

fn key(prefix: &str, name: &str, round: u64, file: &str) -> String {
    format!("{prefix}/{name}/r{round}/{file}")
}

fn tagged_key(prefix: &str, name: &str, round: u64, digest: Option<&str>, file: &str) -> String {
    match digest {
        Some(d) => format!("{prefix}/{name}/r{round}-{}/{file}", tag(d)),
        None => key(prefix, name, round, file),
    }
}

fn pack_key(prefix: &str, round: u64) -> String {
    format!("{prefix}/pack/r{round}")
}

/// Uploads one round of deltas, one object per sandbox (`each`: blob and delta.json) or packed (`pack`: one object
/// holding every blob, and one index naming each sandbox's slice). Returns requests, bytes, time and CPU.
pub fn push(
    c: &s3::Client,
    prefix: &str,
    mode: &str,
    entries: &[Entry],
    p: PushSettings<'_>,
) -> Result<serde_json::Value> {
    let workers = p.workers;
    let t0 = Instant::now();
    let c0 = cpu_seconds();
    let round = entries.first().map(|e| e.round).unwrap_or(0);
    if p.key.is_some() && mode != "each" {
        bail!("sealed deltas are uploaded one object per sandbox (mode each)");
    }
    let mut loaded = Vec::new();
    for e in entries {
        let d: Delta = serde_json::from_slice(&std::fs::read(e.dir.join("delta.json"))?)?;
        let blob = std::fs::read(e.dir.join("blob"))?;
        // The object's name carries the digest of the delta as the host built it, sealed or not.
        let digest = p.tag_digest.then(|| d.digest());
        let (d, blob) = match p.key {
            Some(k) => seal_delta(k, prefix, &e.name, e.round, &d, &blob)?,
            None => (d, blob),
        };
        loaded.push((e, d, blob, digest));
    }
    let bytes: u64 = loaded.iter().map(|(_, d, _, _)| d.blob.bytes).sum();
    let t_read = t0.elapsed().as_secs_f64();
    let requests = match mode {
        "each" => {
            let next = std::sync::atomic::AtomicUsize::new(0);
            let reqs = std::sync::atomic::AtomicU64::new(0);
            let failed = std::sync::Mutex::new(None::<String>);
            let per = (workers / loaded.len().max(1)).max(2);
            std::thread::scope(|s| {
                for _ in 0..loaded.len().min(workers).max(1) {
                    s.spawn(|| loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some((e, d, blob, digest)) = loaded.get(i) else {
                            return;
                        };
                        let r = c
                            .put_large(
                                &tagged_key(prefix, &e.name, e.round, digest.as_deref(), "blob"),
                                blob,
                                p.part_bytes,
                                per,
                            )
                            .and_then(|n| {
                                c.put(
                                    &tagged_key(
                                        prefix,
                                        &e.name,
                                        e.round,
                                        digest.as_deref(),
                                        "delta.json",
                                    ),
                                    &serde_json::to_vec(d)?,
                                )?;
                                Ok(n + 1)
                            });
                        match r {
                            Ok(n) => {
                                reqs.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                            }
                            Err(err) => *failed.lock().unwrap() = Some(err.to_string()),
                        }
                    });
                }
            });
            if let Some(e) = failed.into_inner().unwrap() {
                bail!(e);
            }
            reqs.into_inner()
        }
        "pack" => {
            // Packs of at most `pack_sandboxes` blobs each, and one index for the round naming every sandbox's slice.
            let mut index = BTreeMap::new();
            let mut n = 0u64;
            for (j, pack) in loaded.chunks(p.pack_sandboxes.max(1)).enumerate() {
                let pk = format!("{}-{j}", pack_key(prefix, round));
                let mut body = Vec::new();
                for (e, d, blob, _) in pack {
                    let mut d = d.clone();
                    d.pack = Some(PackRef {
                        key: pk.clone(),
                        offset: body.len() as u64,
                        length: blob.len() as u64,
                    });
                    body.extend_from_slice(blob);
                    index.insert(e.name.clone(), d);
                }
                n += c.put_large(&pk, &body, p.part_bytes, workers)?;
            }
            c.put(
                &format!("{}.json", pack_key(prefix, round)),
                &serde_json::to_vec(&index)?,
            )?;
            n + 1
        }
        m => bail!("unknown mode {m}"),
    };
    Ok(serde_json::json!({
        "mode": mode, "round": round, "sandboxes": entries.len(), "requests": requests, "bytes": bytes,
        "read_s": t_read, "seconds": t0.elapsed().as_secs_f64(), "cpu_s": cpu_seconds() - c0,
    }))
}

/// The key of a sandbox's head: the only object of a sandbox that changes. It holds the epoch (raised each time the
/// sandbox is woken on another host), the committed chain and the deleted mark, and every change to it is one
/// conditional write (`blink-store head-put`), so a host whose epoch is lower can never replace it.
pub fn head_key(prefix: &str, name: &str) -> String {
    format!("{prefix}/{name}/head")
}

/// Seconds since the epoch of an RFC 3339 time in UTC as a bucket writes it (`2026-12-08T22:50:01.000Z`): exactly
/// `YYYY-MM-DDTHH:MM:SS`, an optional fraction of 1 to 9 digits, and `Z`, with a day that exists in its month.
/// Anything else is `None`, which the collection counts as young.
pub fn parse_utc(t: &str) -> Option<i64> {
    let b = t.as_bytes();
    if b.len() < 20 || !t.is_ascii() {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| -> Option<i64> {
        let s = t.get(r)?;
        if !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse::<i64>().ok()
    };
    match &t[19..] {
        "Z" => {}
        rest => {
            let frac = rest.strip_prefix('.')?.strip_suffix('Z')?;
            if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
        }
    }
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (hh, mm, ss) = (n(11..13)?, n(14..16)?, n(17..19)?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in_month = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if d < 1 || d > days_in_month || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3_600 + mm * 60 + ss)
}

/// The collection's minimum age in seconds: at least a day (an upload whose head write has not landed yet looks
/// unnamed), at most ten years, and never a product that wraps around.
pub fn min_age_seconds(hours: i64) -> Result<i64> {
    if !(24..=24 * 365 * 10).contains(&hours) {
        bail!("--min-age-hours is from 24 to 87600, not {hours}");
    }
    hours
        .checked_mul(3600)
        .ok_or_else(|| anyhow!("--min-age-hours {hours} is too large"))
}

/// Seconds since the epoch of an HTTP date (`Tue, 08 Dec 2026 22:50:01 GMT`).
pub fn parse_http_date(t: &str) -> Option<i64> {
    let f: Vec<&str> = t.split_whitespace().collect();
    let [_, d, mon, y, hms, "GMT"] = f.as_slice() else {
        return None;
    };
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let m = MONTHS.iter().position(|x| x == mon)? + 1;
    let d: u32 = d.parse().ok()?;
    let y: u32 = y.parse().ok()?;
    parse_utc(&format!("{y:04}-{m:02}-{d:02}T{hms}Z"))
}

/// What the collection decided about one listed object.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    /// A live head names it (any sandbox's: a fork may name its parent's objects), or it is a head.
    Named,
    /// Its sandbox was deleted by its owner and no live head names it: it can go (with issue 602, its key is
    /// erased too).
    Deleted,
    /// No head names it, and it is younger than the minimum age: an upload whose head write may still land.
    Young,
    /// No head names it and it is older than the minimum age.
    Unnamed,
    /// Not a key the store writes: never touched.
    Unknown,
}

/// The upload a key belongs to (`<prefix>/<team>/<id>/r<seq>-<digest>`), and its sandbox (`<prefix>/<team>/<id>`), or
/// whether it is a head.
fn classify_key(prefix: &str, key: &str) -> Option<(String, Option<String>)> {
    let rest = key.strip_prefix(prefix)?.strip_prefix('/')?;
    let parts: Vec<&str> = rest.split('/').collect();
    // Exactly the name `tagged_key` writes: `r<decimal upload number>-<TAG_HEX lowercase hex digits>`.
    let upload_name = |u: &str| -> bool {
        let Some((n, tag)) = u.strip_prefix('r').and_then(|r| r.split_once('-')) else {
            return false;
        };
        !n.is_empty()
            && n.bytes().all(|c| c.is_ascii_digit())
            && n.parse::<u64>().is_ok()
            && tag.len() == TAG_HEX
            && tag.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    };
    match parts.as_slice() {
        [team, id, "head"] => Some((format!("{prefix}/{team}/{id}"), None)),
        [team, id, upload, file]
            if upload_name(upload) && (*file == "blob" || *file == "delta.json") =>
        {
            Some((
                format!("{prefix}/{team}/{id}"),
                Some(format!("{prefix}/{team}/{id}/{upload}")),
            ))
        }
        _ => None,
    }
}

/// Decides each listed object against the heads read after the listing: `live` is every upload key a head that is not
/// deleted names, whatever its sandbox; `deleted` is every sandbox (`<prefix>/<team>/<id>`) whose head carries the
/// owner's deleted mark. Ages come from the bucket's own clock (`now` is its time when the listing began), never a
/// host's.
pub fn judge(
    prefix: &str,
    listed: &[s3::Listed],
    live: &std::collections::BTreeSet<String>,
    deleted: &std::collections::BTreeSet<String>,
    now: i64,
    min_age_s: i64,
) -> Vec<Verdict> {
    listed
        .iter()
        .map(|o| match classify_key(prefix, &o.key) {
            None => Verdict::Unknown,
            Some((_, None)) => Verdict::Named,
            Some((_, Some(upload))) if live.contains(&upload) => Verdict::Named,
            Some((sandbox, Some(_))) if deleted.contains(&sandbox) => Verdict::Deleted,
            Some(_) => match parse_utc(&o.last_modified) {
                Some(t) if now - t >= min_age_s => Verdict::Unnamed,
                // A time that does not parse counts as young: never deleted.
                _ => Verdict::Young,
            },
        })
        .collect()
}

/// The upload keys a head names, and whether it carries the owner's deleted mark. A chain over an empty base is
/// under `baseChain` (a host keeps it from daemons that read `chain` alone); both are read.
fn read_head(body: &[u8]) -> Result<(std::collections::BTreeSet<String>, bool)> {
    let v: serde_json::Value = serde_json::from_slice(body).context("the head")?;
    let mut out = std::collections::BTreeSet::new();
    for d in ["chain", "baseChain"]
        .into_iter()
        .filter_map(|field| v.get(field).and_then(|c| c.as_array()))
        .flatten()
    {
        if let Some(k) = d.get("key").and_then(|k| k.as_str()) {
            out.insert(k.to_string());
        }
    }
    let deleted = v.get("deleted").and_then(|d| d.as_bool()).unwrap_or(false);
    Ok((out, deleted))
}

/// The collection of upload objects no live head names. It lists every object under `prefix` first and reads every
/// head after, so an object a live head names by the time of its read is kept. It reports two kinds:
/// - `unnamed`: objects no head names, older than `min_age_s` by the bucket's clock (an upload whose head write never
///   landed: the host puts a late delta again under a new number, so a head never names an object written in an
///   earlier call);
/// - `deleted`: objects of sandboxes their owner deleted (the head's mark) that no live head names. Once issue 602
///   lands their key is erased with the sandbox, which makes them unreadable; until then, deleting them ends them.
///
/// It never touches a head, a young unnamed object, or a key it does not recognise. With `delete` it deletes what it
/// reports, reading the object's own head again before each delete: an unnamed object it names now, or a deleted
/// sandbox's head that is no longer deleted, stays. Deleting stays off until the report has run a day in the lab with
/// no named object in it.
pub fn collect(
    c: &s3::Client,
    prefix: &str,
    min_age_s: i64,
    delete: bool,
) -> Result<serde_json::Value> {
    use std::collections::BTreeSet;
    let (listed, date) = c.list(&format!("{prefix}/"))?;
    // The bucket's clock, so a collecting machine whose clock runs fast cannot age an object early.
    let now = parse_http_date(&date)
        .ok_or_else(|| anyhow!("the listing carried no usable Date header ({date:?})"))?;
    let mut sandboxes = BTreeSet::new();
    for o in &listed {
        if let Some((sb, _)) = classify_key(prefix, &o.key) {
            sandboxes.insert(sb);
        }
    }
    // A head's names, its deleted mark, and when it was last written (the bucket's clock).
    let head_of = |sb: &str| -> Result<(BTreeSet<String>, bool, Option<i64>)> {
        match c.get_dated(&format!("{sb}/head"))? {
            Some((body, _, modified)) => {
                let (names, deleted) = read_head(&body)?;
                Ok((names, deleted, parse_http_date(&modified)))
            }
            None => Ok(Default::default()),
        }
    };
    let (mut live, mut deleted_sbx) = (BTreeSet::new(), BTreeSet::new());
    for sb in &sandboxes {
        let (names, deleted, modified) = head_of(sb)?;
        if !deleted {
            live.extend(names);
        } else if modified.is_some_and(|t| now - t >= min_age_s) {
            // Its objects go only once the deleted mark itself is older than the minimum age. A fork names its
            // parent's objects only while the parent is live (issue 602), and writes its head within that age of
            // reading the parent's: so no live head can start naming them after this read.
            deleted_sbx.insert(sb.clone());
        } else {
            live.extend(names); // deleted too recently: kept as if named
        }
    }
    let verdicts = judge(prefix, &listed, &live, &deleted_sbx, now, min_age_s);
    let (mut n_named, mut n_young, mut n_unknown) = (0u64, 0u64, 0u64);
    let mut unnamed: BTreeMap<String, Vec<&s3::Listed>> = BTreeMap::new();
    let mut of_deleted: BTreeMap<String, Vec<&s3::Listed>> = BTreeMap::new();
    for (o, v) in listed.iter().zip(&verdicts) {
        let sb = || classify_key(prefix, &o.key).expect("a store key").0;
        match v {
            Verdict::Named => n_named += 1,
            Verdict::Young => n_young += 1,
            Verdict::Unknown => n_unknown += 1,
            Verdict::Unnamed => unnamed.entry(sb()).or_default().push(o),
            Verdict::Deleted => of_deleted.entry(sb()).or_default().push(o),
        }
    }
    let size = |m: &BTreeMap<String, Vec<&s3::Listed>>| -> (usize, u64) {
        (
            m.values().map(|v| v.len()).sum(),
            m.values().flatten().map(|o| o.size).sum(),
        )
    };
    let ((n_unnamed, unnamed_bytes), (n_deleted, deleted_bytes)) =
        (size(&unnamed), size(&of_deleted));
    let mut removed = 0u64;
    if delete {
        for (sb, objs) in unnamed.iter().chain(of_deleted.iter()) {
            for o in objs {
                // The object's own head once more, just before each delete (a read is strongly consistent).
                let (names, deleted, _) = head_of(sb)?;
                let (_, upload) = classify_key(prefix, &o.key).expect("a store key");
                let still = match upload {
                    Some(u) if deleted_sbx.contains(sb) => deleted && !live.contains(&u),
                    Some(u) => !names.contains(&u),
                    None => false,
                };
                if still {
                    c.delete(&o.key)?;
                    removed += 1;
                }
            }
        }
    }
    let sample = |m: &BTreeMap<String, Vec<&s3::Listed>>| -> Vec<String> {
        m.values()
            .flatten()
            .take(100)
            .map(|o| o.key.clone())
            .collect()
    };
    Ok(serde_json::json!({
        "objects": listed.len(), "sandboxes": sandboxes.len(), "named": n_named, "young": n_young,
        "unknown": n_unknown, "unnamed": n_unnamed, "unnamed_bytes": unnamed_bytes, "unnamed_sample": sample(&unnamed),
        "deleted_sandboxes": of_deleted.len(), "deleted": n_deleted, "deleted_bytes": deleted_bytes,
        "deleted_sample": sample(&of_deleted), "min_age_s": min_age_s, "delete": delete, "removed": removed,
    }))
}

/// Whether a sandbox's head says its owner deleted it.
pub fn is_deleted(c: &s3::Client, prefix: &str, name: &str) -> Result<bool> {
    Ok(match c.get_tagged(&head_key(prefix, name))? {
        Some((body, _)) => {
            let v: serde_json::Value = serde_json::from_slice(&body).context("the head")?;
            v.get("deleted").and_then(|d| d.as_bool()).unwrap_or(false)
        }
        None => false,
    })
}

/// What a wake checks each delta's signature against: the image keys this host holds and the trust domain it serves.
pub struct Trust<'a> {
    pub keys: &'a [ed25519_dalek::VerifyingKey],
    pub domain: &'a str,
}

/// One round as fetched: its delta, its blob, the requests it took and the time to its index.
type Fetched = (Delta, Vec<u8>, u64, f64);

/// Wakes a sandbox's files from the object store: reflinks of the base memory file and disk, then rounds 0..=last
/// applied in order. Streaming, each round's frames are written as they arrive; otherwise every round is fetched
/// first and applied after. Writes `state`, `mem` and `rootfs.ext4` into `out`.
#[allow(clippy::too_many_arguments)]
pub fn pull(
    c: &s3::Client,
    prefix: &str,
    mode: &str,
    name: &str,
    rounds: &[Round],
    base_mem: &Path,
    base_disk: &Path,
    out: &Path,
    workers: usize,
    stream: bool,
    trust: Option<Trust<'_>>,
    keys: Option<&[seal::Key]>,
) -> Result<serde_json::Value> {
    let t0 = Instant::now();
    let c0 = cpu_seconds();
    std::fs::create_dir_all(out)?;
    let (mem, disk, state) = (out.join(CK_MEM), out.join(CK_DISK), out.join(CK_STATE));
    reflink(base_mem, &mem)?;
    reflink(base_disk, &disk)?;
    let t_reflink = t0.elapsed().as_secs_f64();
    let blob_at = |d: &Delta, r: &Round| -> (String, u64) {
        match &d.pack {
            Some(p) => (p.key.clone(), p.offset),
            None => (
                tagged_key(prefix, name, r.n, r.digest.as_deref(), "blob"),
                0,
            ),
        }
    };
    let index = |r: &Round| -> Result<Delta> {
        let round = r.n;
        let mut buf = Vec::new();
        let mut d: Delta = match mode {
            "each" => {
                c.get(
                    &tagged_key(prefix, name, round, r.digest.as_deref(), "delta.json"),
                    &mut buf,
                )?;
                serde_json::from_slice(&buf)?
            }
            "pack" => {
                c.get(&format!("{}.json", pack_key(prefix, round)), &mut buf)?;
                let mut index: BTreeMap<String, Delta> = serde_json::from_slice(&buf)?;
                index
                    .remove(name)
                    .ok_or_else(|| anyhow!("{name} is not in round {round}'s pack"))?
            }
            m => bail!("unknown mode {m}"),
        };
        // A sealed delta's names come back from its sealed name table before anything is checked.
        if let Some((key, b)) = sealing(keys, &d, prefix, name, r)? {
            let (k, off) = blob_at(&d, r);
            restore_names(c, key, &b, &mut d, &k, off).with_context(|| format!("round {round}"))?;
        }
        // A host wakes only state signed for a trust domain it serves, for this sandbox.
        if let Some(t) = &trust {
            d.verify(t.keys, t.domain, name)
                .with_context(|| format!("round {round}"))?;
        }
        // The chain the directory recorded names each delta; anything else in its place is refused.
        if let Some(want) = &r.digest {
            let got = d.digest();
            if &got != want {
                bail!("round {round} holds delta {got}, not the recorded {want}");
            }
        }
        Ok(d)
    };
    let (mut requests, mut bytes, mut first_index_s, mut apply_s) = (0u64, 0u64, 0f64, 0f64);
    let fetch_s: f64;
    if stream {
        let t = Instant::now();
        for (i, round) in rounds.iter().enumerate() {
            let ti = Instant::now();
            let d = index(round)?;
            if i == 0 {
                first_index_s = ti.elapsed().as_secs_f64();
            }
            let (k, off) = blob_at(&d, round);
            let opener = sealing(keys, &d, prefix, name, round)?;
            requests +=
                1 + fetch_apply_streaming(c, &k, off, &d, [&state, &mem, &disk], workers, opener)?;
            bytes += d.blob.bytes;
        }
        fetch_s = t.elapsed().as_secs_f64();
    } else {
        // Every round's delta and blob at once; they are applied in order once all have arrived.
        let t = Instant::now();
        let fetched: Vec<Result<Fetched>> = std::thread::scope(|sc| {
            let handles: Vec<_> = rounds
                .iter()
                .map(|round| {
                    let (index, blob_at) = (&index, &blob_at);
                    sc.spawn(move || -> Result<Fetched> {
                        let t = Instant::now();
                        let d = index(round)?;
                        let index_s = t.elapsed().as_secs_f64();
                        let frames: u64 = (0..d.blob.frames.len())
                            .map(|i| stored_frame_len(&d, i))
                            .sum();
                        let mut blob = vec![0u8; frames as usize];
                        let (k, off) = blob_at(&d, round);
                        let n = c.get_range_parallel(&k, off, &mut blob, workers)?;
                        let blob = match sealing(keys, &d, prefix, name, round)? {
                            Some((key, b)) => open_blob(&d, &blob, key, &b)?,
                            None => blob,
                        };
                        Ok((d, blob, n + 1, index_s))
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        fetch_s = t.elapsed().as_secs_f64();
        let t = Instant::now();
        for (round, r) in fetched.into_iter().enumerate() {
            let (d, blob, n, index_s) = r?;
            if round == 0 {
                first_index_s = index_s;
            }
            requests += n;
            bytes += d.blob.bytes;
            apply(&d, &blob, &state, &mem, &disk)?;
        }
        apply_s = t.elapsed().as_secs_f64();
    }
    Ok(serde_json::json!({
        "mode": mode, "name": name, "rounds": rounds.len(), "stream": stream, "requests": requests, "bytes": bytes,
        "reflink_s": t_reflink, "first_index_s": first_index_s, "fetch_s": fetch_s, "apply_s": apply_s,
        "seconds": t0.elapsed().as_secs_f64(), "cpu_s": cpu_seconds() - c0,
    }))
}

/// Builds a woken image from local deltas: reflinks of the base memory file and disk, then each delta applied in
/// order. Writes `state`, `mem` and `rootfs.ext4` into `out`.
pub fn apply_local(
    dirs: &[PathBuf],
    base_mem: &Path,
    base_disk: &Path,
    out: &Path,
) -> Result<serde_json::Value> {
    let t0 = Instant::now();
    std::fs::create_dir_all(out)?;
    let (mem, disk, state) = (out.join(CK_MEM), out.join(CK_DISK), out.join(CK_STATE));
    reflink(base_mem, &mem)?;
    reflink(base_disk, &disk)?;
    let mut bytes = 0u64;
    for d in dirs {
        let delta: Delta = serde_json::from_slice(&std::fs::read(d.join("delta.json"))?)?;
        apply(&delta, &std::fs::read(d.join("blob"))?, &state, &mem, &disk)?;
        bytes += delta.blob.raw_bytes;
    }
    Ok(
        serde_json::json!({ "deltas": dirs.len(), "raw_bytes": bytes, "seconds": t0.elapsed().as_secs_f64() }),
    )
}

/// Pages that differ between two files of the same size, over the union of their data extents.
#[cfg(test)]
pub fn compare(a: &Path, b: &Path) -> Result<u64> {
    compare_list(a, b, &mut Vec::new())
}

/// As compare, and the file offsets of the first differing pages (up to 32) into `first`.
pub fn compare_list(a: &Path, b: &Path, first: &mut Vec<u64>) -> Result<u64> {
    let (fa, fb) = (File::open(a)?, File::open(b)?);
    let size = fa.metadata()?.len();
    if fb.metadata()?.len() != size {
        bail!("{} and {} differ in size", a.display(), b.display());
    }
    let mut runs = data_runs(a)?;
    runs.extend(data_runs(b)?);
    page_align(&mut runs, size);
    let mut bad = 0u64;
    let (mut x, mut y) = (vec![0u8; FRAME], vec![0u8; FRAME]);
    for [o, l] in runs {
        let mut pos = o;
        while pos < o + l {
            let n = ((o + l - pos) as usize).min(FRAME);
            fa.read_exact_at(&mut x[..n], pos)?;
            fb.read_exact_at(&mut y[..n], pos)?;
            for p in (0..n).step_by(PAGE as usize) {
                let e = (p + PAGE as usize).min(n);
                if x[p..e] != y[p..e] {
                    bad += 1;
                    if first.len() < 32 {
                        first.push(pos + p as u64);
                    }
                }
            }
            pos += n as u64;
        }
    }
    Ok(bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bucket_time_parses_to_seconds_since_the_epoch() {
        assert_eq!(parse_utc("1970-01-01T00:00:00.000Z"), Some(0));
        assert_eq!(parse_utc("2026-12-08T22:50:01.000Z"), Some(1_796_770_201));
        assert_eq!(parse_utc("2024-02-29T12:00:00Z"), Some(1_709_208_000));
        assert_eq!(parse_utc("2026-12-08 22:50:01"), None);
        assert_eq!(parse_utc("2026-13-08T22:50:01.000Z"), None);
        assert_eq!(
            parse_http_date("Tue, 08 Dec 2026 22:50:01 GMT"),
            Some(1_796_770_201)
        );
        assert_eq!(parse_http_date("Tue, 08 Dec 2026 22:50:01 PST"), None);
        // Malformed times count as young: never parsed into an old one.
        assert_eq!(parse_utc("2026-12-08T22:50:01garbageZ"), None);
        assert_eq!(parse_utc("2026-02-31T00:00:00.000Z"), None);
        assert_eq!(parse_utc("2026-02-29T00:00:00Z"), None);
        assert_eq!(parse_utc("2026-12-08T22:50:01.Z"), None);
        assert_eq!(parse_utc("2026-12-08T22:50:01.0000000000Z"), None);
        assert_eq!(
            parse_utc("2026-12-08T22:50:01.123456789Z"),
            Some(1_796_770_201)
        );
        assert_eq!(parse_utc("+026-12-08T22:50:01.000Z"), None);
    }

    #[test]
    fn the_minimum_age_is_from_a_day_to_ten_years_and_never_wraps() {
        assert_eq!(min_age_seconds(24).unwrap(), 86_400);
        assert!(min_age_seconds(23).is_err());
        assert!(min_age_seconds(1_152_921_504_606_846_976).is_err());
        assert!(min_age_seconds(i64::MAX).is_err());
        assert!(min_age_seconds(-1).is_err());
    }

    #[test]
    fn the_collection_takes_old_unnamed_uploads_and_deleted_sandboxes_objects_only() {
        let o = |key: &str, t: &str| s3::Listed {
            key: key.into(),
            size: 10,
            last_modified: t.into(),
        };
        // An upload's name as tagged_key writes it: r<n>-<32 hex digits>.
        let up =
            |sb: &str, n: u64, c: char| format!("state/t1/{sb}/r{n}-{}", c.to_string().repeat(32));
        let old = "2026-12-01T00:00:00.000Z";
        let young = "2026-12-08T12:00:00.000Z";
        let listed = vec![
            o("state/t1/s1/head", old),
            o(&format!("{}/blob", up("s1", 1, 'a')), old), // named
            o(&format!("{}/delta.json", up("s1", 1, 'a')), old), // named
            o(&format!("{}/blob", up("s1", 2, 'b')), old), // a partitioned host's late upload
            o(&format!("{}/blob", up("s1", 3, 'c')), young), // an upload whose head write may still land
            o(&format!("{}/blob", up("s2", 1, 'd')), old),   // a sandbox with no head
            o(&format!("{}/blob", up("s1", 4, 'e')), "garbage"), // a time that does not parse
            o("state/t1/s1/notes.txt", old),                 // not the store's
            o("state/t1/s3/head", old),                      // deleted by its owner
            o(&format!("{}/blob", up("s3", 1, 'f')), young), // a deleted sandbox's object, however young
            o(&format!("{}/blob", up("s3", 2, '0')), old),   // named by a live fork's head: stays
            o("state/t1/s1/rubbish-not-an-upload/blob", old), // malformed: not the store's
            o("state/t1/s1/rx-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/blob", old), // a round that is not a number
            o("state/t1/s1/r5-abc/blob", old), // a digest that is too short
            o("state/t1/s1/r6-gggggggggggggggggggggggggggggggg/blob", old), // a digest that is not hex
            o("state/t1/s1/r7/blob", old), // an untagged name: not this collector's
        ];
        let live: std::collections::BTreeSet<String> =
            [up("s1", 1, 'a'), up("s3", 2, '0')].into_iter().collect();
        let deleted: std::collections::BTreeSet<String> =
            ["state/t1/s3".to_string()].into_iter().collect();
        let now = parse_utc("2026-12-08T13:00:00.000Z").unwrap();
        use Verdict::*;
        assert_eq!(
            judge("state", &listed, &live, &deleted, now, 86_400),
            vec![
                Named, Named, Named, Unnamed, Young, Unnamed, Young, Unknown, Named, Deleted,
                Named, Unknown, Unknown, Unknown, Unknown, Unknown
            ]
        );
    }

    #[test]
    fn a_head_names_the_uploads_of_its_chain_under_either_field() {
        let (names, deleted) = read_head(
            br#"{"epoch":2,"chain":[],"baseChain":[{"seq":1,"key":"state/t/s/r1-a"}],"base":"z1.x.1.2"}"#,
        )
        .unwrap();
        assert!(names.contains("state/t/s/r1-a") && names.len() == 1 && !deleted);
        let (names, _) =
            read_head(br#"{"epoch":1,"chain":[{"seq":3,"key":"state/t/s/r3-b"}]}"#).unwrap();
        assert!(names.contains("state/t/s/r3-b") && names.len() == 1);
    }

    #[test]
    fn objects_named_after_a_digest_carry_its_first_32_hex_digits() {
        let d = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            tagged_key("state/t1", "s1", 7, Some(d), "blob"),
            "state/t1/s1/r7-0123456789abcdef0123456789abcdef/blob"
        );
        assert_eq!(
            tagged_key("state/t1", "s1", 7, None, "blob"),
            "state/t1/s1/r7/blob"
        );
    }

    #[test]
    fn runs_merge_and_align_to_pages() {
        let mut r = vec![[5000, 10], [0, 100], [8192, 4096]];
        page_align(&mut r, 1 << 20);
        assert_eq!(r, vec![[0, 12288]]);
        // A run pushed after a later one is kept, not swallowed.
        let mut r = Runs::new();
        push_run(&mut r, 8192, 4096);
        push_run(&mut r, 0, 4096);
        page_align(&mut r, 1 << 20);
        assert_eq!(r, vec![[0, 4096], [8192, 4096]]);
        assert_eq!(
            regions_bytes(&[[0, 4096], [(2 << 20) + 4096, 4096]], 2 << 20),
            4 << 20
        );
    }

    #[test]
    fn a_delta_round_trips_through_make_and_apply() {
        let dir = std::env::temp_dir().join(format!("delta-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let size = 8u64 << 20;
        // Base files, and a sparse diff holding two written pages.
        let base = dir.join("base.mem");
        File::create(&base).unwrap().set_len(size).unwrap();
        let diff = dir.join("diff.mem");
        let f = File::create(&diff).unwrap();
        f.set_len(size).unwrap();
        f.write_all_at(&[7u8; 4096], 1 << 20).unwrap();
        f.write_all_at(&[9u8; 4096], 5 << 20).unwrap();
        let disk = dir.join("disk");
        let g = File::create(&disk).unwrap();
        g.set_len(size).unwrap();
        g.write_all_at(&[3u8; 8192], 0).unwrap();
        let state = dir.join("state");
        std::fs::write(&state, b"vmstate").unwrap();
        for codec in ["none", "zstd:1"] {
            let out = dir.join(codec.replace(':', "-"));
            let (d, _) = make(&MakeArgs {
                mem_diff: &diff,
                mem_size: size,
                disk: &disk,
                disk_prev: None,
                state: &state,
                parent: "p",
                base: "b",
                kind: "sandbox-state",
                codec,
                out: &out,
            })
            .unwrap();
            // tmpfs and most file systems report the two written pages as data, at least.
            assert!(d
                .mem
                .runs
                .iter()
                .any(|r| r[0] <= 1 << 20 && r[0] + r[1] > 1 << 20));
            let (m2, d2, s2) = (out.join("mem"), out.join("disk"), out.join("state"));
            File::create(&m2).unwrap().set_len(size).unwrap();
            File::create(&d2).unwrap().set_len(size).unwrap();
            apply(&d, &std::fs::read(out.join("blob")).unwrap(), &s2, &m2, &d2).unwrap();
            assert_eq!(compare(&m2, &diff).unwrap(), 0);
            assert_eq!(compare(&d2, &disk).unwrap(), 0);
            assert_eq!(std::fs::read(&s2).unwrap(), b"vmstate");
            // A corrupted blob is refused.
            let mut bad = std::fs::read(out.join("blob")).unwrap();
            bad[0] ^= 1;
            assert!(apply(&d, &bad, &s2, &m2, &d2).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = base;
    }

    #[test]
    fn a_compacted_chain_applies_like_the_chain() {
        let dir = std::env::temp_dir().join(format!("delta-compact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let size = 8u64 << 20;
        let disk = dir.join("disk");
        File::create(&disk).unwrap().set_len(size).unwrap();
        // Two rounds: the second overwrites one page of the first and adds another.
        let mut dirs = Vec::new();
        for (k, pages) in [
            (0u8, vec![(1u64 << 20, 1u8), (3 << 20, 2)]),
            (1, vec![(1 << 20, 3), (6 << 20, 4)]),
        ] {
            let diff = dir.join(format!("d{k}"));
            let f = File::create(&diff).unwrap();
            f.set_len(size).unwrap();
            for (off, v) in pages {
                f.write_all_at(&[v; 4096], off).unwrap();
            }
            let state = dir.join(format!("s{k}"));
            std::fs::write(&state, format!("state{k}")).unwrap();
            let out = dir.join(format!("r{k}"));
            make(&MakeArgs {
                mem_diff: &diff,
                mem_size: size,
                disk: &disk,
                disk_prev: None,
                state: &state,
                parent: "p",
                base: "b",
                kind: "sandbox-state",
                codec: "zstd:1",
                out: &out,
            })
            .unwrap();
            dirs.push(out);
        }
        let (c, _) = compact(&dirs, "zstd:1", &dir.join("c")).unwrap();
        assert_eq!(c.parent, "p");
        assert_eq!(c.blob.frame_hashes.len(), c.blob.frames.len());
        // Applying the chain and applying the compacted delta give the same files.
        let files = |tag: &str| {
            let (m, d, s) = (
                dir.join(format!("{tag}.mem")),
                dir.join(format!("{tag}.disk")),
                dir.join(format!("{tag}.state")),
            );
            File::create(&m).unwrap().set_len(size).unwrap();
            File::create(&d).unwrap().set_len(size).unwrap();
            (m, d, s)
        };
        let (m1, d1, s1) = files("chain");
        for r in &dirs {
            let d: Delta =
                serde_json::from_slice(&std::fs::read(r.join("delta.json")).unwrap()).unwrap();
            apply(&d, &std::fs::read(r.join("blob")).unwrap(), &s1, &m1, &d1).unwrap();
        }
        let (m2, d2, s2) = files("compact");
        apply(
            &c,
            &std::fs::read(dir.join("c/blob")).unwrap(),
            &s2,
            &m2,
            &d2,
        )
        .unwrap();
        assert_eq!(std::fs::read(&m1).unwrap(), std::fs::read(&m2).unwrap());
        assert_eq!(std::fs::read(&s2).unwrap(), b"state1");
        let mut page = [0u8; 4096];
        File::open(&m2)
            .unwrap()
            .read_exact_at(&mut page, 1 << 20)
            .unwrap();
        assert_eq!(page[0], 3, "the newest content wins");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ck_dir(
        dir: &Path,
        mem: &[(u64, u8)],
        disk: &[(u64, u8)],
        state: &[u8],
        extra: &[(&str, &[u8])],
    ) {
        std::fs::create_dir_all(dir).unwrap();
        let size = 8u64 << 20;
        for (name, pages) in [(CK_MEM, mem), (CK_DISK, disk)] {
            let f = File::create(dir.join(name)).unwrap();
            f.set_len(size).unwrap();
            for (off, v) in pages {
                f.write_all_at(&[*v; 4096], *off).unwrap();
            }
        }
        std::fs::write(dir.join(CK_STATE), state).unwrap();
        for (n, b) in extra {
            std::fs::write(dir.join(n), b).unwrap();
        }
    }

    #[test]
    fn a_checkpoint_delta_rebuilds_the_checkpoint_on_its_parent() {
        let dir = std::env::temp_dir().join(format!("delta-ck-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (prev, cur) = (dir.join("prev"), dir.join("cur"));
        ck_dir(&prev, &[(0, 1), (1 << 20, 2)], &[(4096, 5)], b"old", &[]);
        ck_dir(
            &cur,
            &[(0, 1), (1 << 20, 3), (5 << 20, 4)],
            &[(4096, 5), (8192, 6)],
            b"new-state",
            &[
                ("working-set.list", b"R 1000\n"),
                ("sandbox.json", b"{\"id\":\"s1\"}"),
            ],
        );
        let (d, _) =
            make_from_checkpoints(&cur, &prev, "p", "b", "zstd:1", &dir.join("d")).unwrap();
        assert_eq!(
            d.files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
            ["sandbox.json", "working-set.list"]
        );
        // Applied on a copy of the parent, it gives the child.
        let woke = dir.join("woke");
        std::fs::create_dir_all(&woke).unwrap();
        for n in [CK_MEM, CK_DISK] {
            std::fs::copy(prev.join(n), woke.join(n)).unwrap();
        }
        let blob = std::fs::read(dir.join("d/blob")).unwrap();
        apply(
            &d,
            &blob,
            &woke.join(CK_STATE),
            &woke.join(CK_MEM),
            &woke.join(CK_DISK),
        )
        .unwrap();
        for n in [
            CK_MEM,
            CK_DISK,
            CK_STATE,
            "working-set.list",
            "sandbox.json",
        ] {
            assert_eq!(
                std::fs::read(woke.join(n)).unwrap(),
                std::fs::read(cur.join(n)).unwrap(),
                "{n}"
            );
        }
        assert_eq!(chain_bytes(&[d.clone(), d.clone()]), 2 * d.blob.bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_sealed_delta_opens_to_the_same_blob_and_names_and_shows_neither_without_its_key() {
        let dir = std::env::temp_dir().join(format!("delta-seal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (prev, cur) = (dir.join("prev"), dir.join("cur"));
        ck_dir(&prev, &[], &[], b"a", &[]);
        ck_dir(
            &cur,
            &[(0, 1), (1 << 20, 3), (5 << 20, 4)],
            &[(4096, 5)],
            b"new-state",
            &[("guest-chosen-name.list", b"R 1000\n")],
        );
        let out = dir.join("d");
        let (d, _) = make_from_checkpoints(&cur, &prev, "p", "b", "zstd:1", &out).unwrap();
        let blob = std::fs::read(out.join("blob")).unwrap();
        let key = seal::Key::new([3u8; 32]);
        let (up, sealed) = seal_delta(&key, "state/t1", "s1", 5, &d, &blob).unwrap();
        // The stored copy shows no name and no content.
        assert!(up.files.iter().all(|f| f.name.is_empty()));
        assert!(
            up.blob.frame_hashes.is_empty() && up.blob.blake3.is_empty(),
            "no hash of the plain data shows"
        );
        let shown = serde_json::to_string(&up).unwrap();
        assert!(!shown.contains("guest-chosen-name"));
        assert!(!sealed.windows(17).any(|w| w == b"guest-chosen-name"));
        assert!(!sealed.windows(9).any(|w| w == b"new-state"));
        assert_eq!(up.enc.as_ref().unwrap().kid, key.kid);
        // With the key and its binding, every frame opens to the blob as built, and the name table to the names.
        let digest = d.digest();
        let b = seal::Binding {
            prefix: "state/t1",
            name: "s1",
            seq: 5,
            digest: &digest,
        };
        assert_eq!(open_blob(&up, &sealed, &key, &b).unwrap(), blob);
        let at: u64 = (0..up.blob.frames.len())
            .map(|i| stored_frame_len(&up, i))
            .sum();
        let t: SealedTable = serde_json::from_slice(
            &seal::open(
                &key,
                &b,
                up.blob.frames.len() as u32,
                &sealed[at as usize..],
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(t.names, ["guest-chosen-name.list"]);
        // The table put back, the stored copy has the digest the controller signed.
        let mut back = up.clone();
        back.files[0].name = t.names[0].clone();
        back.blob.frame_hashes = t.frame_hashes;
        back.blob.blake3 = t.blake3;
        assert_eq!(back.digest(), digest);
        // Another key, sandbox or upload number opens nothing.
        let other = seal::Key::new([4u8; 32]);
        assert!(open_blob(&up, &sealed, &other, &b).is_err());
        let b2 = seal::Binding { name: "s2", ..b };
        assert!(open_blob(&up, &sealed, &key, &b2).is_err());
        let b6 = seal::Binding { seq: 6, ..b };
        assert!(open_blob(&up, &sealed, &key, &b6).is_err());
        assert!(
            seal_delta(&key, "state/t1", "s1", 5, &up, &sealed).is_err(),
            "sealed twice"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_delta_wakes_only_for_the_domain_and_sandbox_it_was_signed_for() {
        let dir = std::env::temp_dir().join(format!("delta-sig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (prev, cur) = (dir.join("prev"), dir.join("cur"));
        ck_dir(&prev, &[], &[], b"a", &[]);
        ck_dir(&cur, &[(0, 9)], &[], b"b", &[]);
        let out = dir.join("d");
        let (d, _) = make_from_checkpoints(&cur, &prev, "p", "b", "none", &out).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let pk = key.verifying_key();
        let claims = crate::sign::Claims {
            kid: crate::sign::key_id(&pk),
            domain: "t:a".into(),
            image: "s1".into(),
            manifest: d.digest(),
            iat: 1,
        };
        let signed =
            attach_signature(&out, &crate::sign::sign(&claims, &key).unwrap(), &[pk]).unwrap();
        signed.verify(&[pk], "t:a", "s1").unwrap();
        assert!(
            signed.verify(&[pk], "t:b", "s1").is_err(),
            "another trust domain is refused"
        );
        assert!(
            signed.verify(&[pk], "t:a", "s2").is_err(),
            "another sandbox's state is refused"
        );
        // Where it was packed does not change what was signed; what it holds does.
        let mut packed = signed.clone();
        packed.pack = Some(PackRef {
            key: "k".into(),
            offset: 1,
            length: 2,
        });
        packed.verify(&[pk], "t:a", "s1").unwrap();
        let mut changed = signed.clone();
        changed.mem.bytes += 1;
        assert!(changed.verify(&[pk], "t:a", "s1").is_err());
        let mut unsigned = signed;
        unsigned.sig = None;
        assert!(unsigned.verify(&[pk], "t:a", "s1").is_err());
        assert!(
            check_file_name("../x").is_err()
                && check_file_name("a/b").is_err()
                && check_file_name("ok.list").is_ok()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
