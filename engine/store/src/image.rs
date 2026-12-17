//! Memory images in shared memory (architecture section 7, "Memory image"): `load_memory` turns a golden snapshot on
//! disk into an image directory in a shared-memory mount, dense and charged to the trust domain's image worker.
//!
//! ```text
//! <dir>/manifest.json      what the image is: sizes, hashes, the 2 MiB region table, the working-set list
//! <dir>/state              the VMM's saved state
//! <dir>/base.mem           the whole guest memory, every page instantiated
//! <dir>/working-set.list   optional: the pages a clone touches through its first commands, one "R|W <hex offset>"
//!                          line per 4 KiB page (the format engine/vmm's pre-population reads)
//! ```
//!
//! Dense means every page of `base.mem` exists before any VM maps it. A shared-memory page is charged to whoever
//! creates it, so a hole would be filled, and charged, by the first VM that touches it, and would stay in the shared
//! file after that VM exits. The loader therefore joins the image worker's cgroup first and allocates the whole file
//! there. On disk the golden memory file keeps its large zero regions as holes (host/internal/vm Rewrite); in memory
//! they become zero pages, and the region table marks them so a later VMM can map them from one shared zero file.

use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const REGION: u64 = 2 << 20;
pub const MANIFEST_VERSION: u32 = 1;
/// The line format of `working-set.list`: engine/vmm patch 0001 reads it as `ODR_PREPOPULATE`.
pub const WORKING_SET_FORMAT: &str = "prepopulate-v1";
/// `zero-runs.list` in an image whose zero regions are absent: one "<hex file offset> <hex length>" line per run of
/// all-zero 2 MiB regions, what engine/vmm patch 0004 maps as anonymous memory.
pub const ZERO_RUNS_FILE: &str = "zero-runs.list";

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct FileRef {
    pub name: String,
    pub bytes: u64,
    /// BLAKE3 of the file's bytes, hex.
    pub blake3: String,
}

/// A run of consecutive 2 MiB regions held by one file, or all zero (`file` absent).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Run {
    pub first: u64,
    pub count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct WorkingSet {
    pub file: FileRef,
    pub format: String,
    pub pages: u64,
    pub written_pages: u64,
}

/// How an image holds its all-zero regions. `Instantiated` (the default) is dense: every page exists in `base.mem`,
/// safe for any VMM that maps the file whole. `Absent` leaves zero regions out of `base.mem`, so the image costs only
/// its data; it is safe only for a VMM that maps every zero run as anonymous memory and never maps those file ranges.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ZeroRegions {
    #[default]
    Instantiated,
    Absent,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Manifest {
    pub version: u32,
    pub mem_bytes: u64,
    pub region_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vcpus: Option<u32>,
    /// The VMM release that saved `state`, and a hash of the processor features it ran with; a host refuses an image
    /// whose values it cannot run. Filled by the daemon when it knows them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vmm_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_features: Option<String>,
    pub state: FileRef,
    pub base: FileRef,
    /// BLAKE3 over the concatenated BLAKE3 of every 2 MiB region of base.mem, in order: a delta layer can be checked
    /// region by region against it.
    pub regions_root: String,
    #[serde(default)]
    pub zero_regions: ZeroRegions,
    /// Which file holds each region; the newest layer wins once deltas exist. Runs cover every region exactly once.
    pub regions: Vec<Run>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub working_set: Option<WorkingSet>,
    /// With `zero_regions: absent`, the list of zero runs the VMM maps as anonymous memory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_runs: Option<FileRef>,
}

pub struct LoadOptions<'a> {
    /// A golden snapshot directory on disk, as host/internal/vm makes it: `mem` and `vmstate`.
    pub src: &'a Path,
    /// The image directory to publish, in a shared-memory mount. Must not exist.
    pub dst: &'a Path,
    /// The image worker's cgroup directory (cgroup v2); the loader moves itself there before allocating.
    pub cgroup: Option<&'a Path>,
    /// The golden's recorded working set; when absent, `<src>/working-set.list` is used if it exists.
    pub working_set: Option<&'a Path>,
    pub vcpus: Option<u32>,
    pub vmm_version: Option<String>,
    pub cpu_features: Option<String>,
    pub zero_regions: ZeroRegions,
}

pub struct LoadStats {
    pub seconds: f64,
    pub data_regions: u64,
    pub zero_regions: u64,
    pub bytes_read: u64,
    pub allocated: u64,
    pub cgroup_charged: Option<u64>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn cgroup_current(dir: &Path) -> Option<u64> {
    std::fs::read_to_string(dir.join("memory.current"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn hash_file(path: &Path) -> Result<(u64, String)> {
    let mut h = blake3::Hasher::new();
    let f = File::open(path)?;
    let n = f.metadata()?.len();
    h.update_reader(&f)?;
    Ok((n, hex(h.finalize().as_bytes())))
}

/// Parses a working-set list; returns (pages, written pages). Every offset must fall inside the memory.
pub fn check_working_set(text: &str, mem_bytes: u64) -> Result<(u64, u64)> {
    let (mut pages, mut written) = (0u64, 0u64);
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut it = line.split_whitespace();
        let (Some(kind), Some(off), None) = (it.next(), it.next(), it.next()) else {
            bail!("working set line {}: want \"R|W <hex offset>\"", i + 1);
        };
        let off = u64::from_str_radix(off.trim_start_matches("0x"), 16)
            .with_context(|| format!("working set line {}: bad offset", i + 1))?;
        if !off.is_multiple_of(4096) || off >= mem_bytes {
            bail!(
                "working set line {}: offset {off:#x} is not a page inside the memory",
                i + 1
            );
        }
        match kind {
            "R" => {}
            "W" => written += 1,
            _ => bail!("working set line {}: kind must be R or W", i + 1),
        }
        pages += 1;
    }
    Ok((pages, written))
}

/// Builds the image. Nothing is visible at `dst` until the whole image is in place (a rename publishes it).
pub fn load_memory(o: &LoadOptions) -> Result<(Manifest, LoadStats)> {
    let t0 = Instant::now();
    if o.dst.exists() {
        bail!(
            "{} already exists; images never change once published",
            o.dst.display()
        );
    }
    let before = match o.cgroup {
        Some(cg) => {
            // Join first: every page this process creates from here on is charged to the image worker.
            std::fs::write(cg.join("cgroup.procs"), std::process::id().to_string())
                .with_context(|| format!("join cgroup {}", cg.display()))?;
            cgroup_current(cg)
        }
        None => None,
    };
    let src_mem = File::open(o.src.join("mem")).context("golden memory file")?;
    let mem_bytes = src_mem.metadata()?.len();
    if mem_bytes == 0 || !mem_bytes.is_multiple_of(REGION) {
        bail!("memory file is {mem_bytes} bytes, not a whole number of 2 MiB regions");
    }
    let staging: PathBuf = o.dst.with_extension("loading");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging)?;
    let base_path = staging.join("base.mem");
    let base = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&base_path)?;
    // Dense: instantiate every page now, zeros included; on a shared-memory mount fallocate allocates them, charged
    // here. Absent: only the data regions written below get pages.
    if o.zero_regions == ZeroRegions::Instantiated {
        if unsafe { libc::fallocate(base.as_raw_fd(), 0, 0, mem_bytes as libc::off_t) } != 0 {
            bail!(
                "allocate {mem_bytes} bytes for base.mem: {}",
                std::io::Error::last_os_error()
            );
        }
    } else {
        base.set_len(mem_bytes)?;
    }

    // Copy and hash region by region, in parallel. A region with no data in the source stays the zero pages
    // fallocate made.
    let nregions = mem_bytes / REGION;
    let zero_hash = *blake3::hash(&vec![0u8; REGION as usize]).as_bytes();
    let results: Vec<Result<([u8; 32], bool, u64)>> = (0..nregions)
        .into_par_iter()
        .map(|r| {
            let off = r * REGION;
            let mut buf = vec![0u8; REGION as usize];
            // Skip reading regions that are wholly a hole in the source.
            let data_at =
                unsafe { libc::lseek(src_mem.as_raw_fd(), off as libc::off_t, libc::SEEK_DATA) };
            if data_at < 0 || data_at as u64 >= off + REGION {
                return Ok((zero_hash, true, 0));
            }
            src_mem.read_exact_at(&mut buf, off)?;
            if crate::layer::is_zero(&buf) {
                return Ok((zero_hash, true, REGION));
            }
            base.write_all_at(&buf, off)?;
            Ok((*blake3::hash(&buf).as_bytes(), false, REGION))
        })
        .collect();
    let mut root = blake3::Hasher::new();
    let mut regions: Vec<Run> = Vec::new();
    let (mut zero, mut read) = (0u64, 0u64);
    for (r, res) in results.into_iter().enumerate() {
        let (h, is_zero, n) = res?;
        root.update(&h);
        read += n;
        let file = if is_zero {
            zero += 1;
            None
        } else {
            Some("base.mem".to_string())
        };
        match regions.last_mut() {
            Some(last) if last.file == file => last.count += 1,
            _ => regions.push(Run {
                first: r as u64,
                count: 1,
                file,
            }),
        }
    }
    base.sync_all().ok();
    drop(base);
    // The whole file's hash, from the copy just written (it is in memory, so this is one pass at memory speed).
    let (_, base_blake3) = hash_file(&base_path)?;
    let allocated = std::fs::metadata(&base_path)?.blocks() * 512;
    let needed = required_bytes(o.zero_regions, mem_bytes, nregions - zero);
    if allocated < needed {
        bail!("base.mem holds {allocated} of the {needed} bytes it must hold");
    }

    std::fs::copy(o.src.join("vmstate"), staging.join("state")).context("copy state")?;
    let (state_bytes, state_blake3) = hash_file(&staging.join("state"))?;
    let recorded = o.src.join("working-set.list");
    let ws_path = o
        .working_set
        .map(Path::to_path_buf)
        .or_else(|| recorded.exists().then_some(recorded));
    let working_set = match ws_path.as_deref() {
        Some(p) => {
            let text =
                std::fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?;
            let (pages, written_pages) = check_working_set(&text, mem_bytes)?;
            std::fs::write(staging.join("working-set.list"), &text)?;
            let (bytes, blake3) = hash_file(&staging.join("working-set.list"))?;
            Some(WorkingSet {
                file: FileRef {
                    name: "working-set.list".into(),
                    bytes,
                    blake3,
                },
                format: WORKING_SET_FORMAT.into(),
                pages,
                written_pages,
            })
        }
        None => None,
    };
    let manifest = Manifest {
        version: MANIFEST_VERSION,
        mem_bytes,
        region_bytes: REGION,
        vcpus: o.vcpus,
        vmm_version: o.vmm_version.clone(),
        cpu_features: o.cpu_features.clone(),
        state: FileRef {
            name: "state".into(),
            bytes: state_bytes,
            blake3: state_blake3,
        },
        base: FileRef {
            name: "base.mem".into(),
            bytes: mem_bytes,
            blake3: base_blake3,
        },
        regions_root: hex(root.finalize().as_bytes()),
        zero_regions: o.zero_regions,
        zero_runs: match o.zero_regions {
            ZeroRegions::Absent => {
                let path = staging.join(ZERO_RUNS_FILE);
                std::fs::write(&path, zero_runs_text(&regions))?;
                let (bytes, blake3) = hash_file(&path)?;
                Some(FileRef {
                    name: ZERO_RUNS_FILE.into(),
                    bytes,
                    blake3,
                })
            }
            ZeroRegions::Instantiated => None,
        },
        regions,
        working_set,
    };
    let mut f = File::create(staging.join("manifest.json"))?;
    f.write_all(serde_json::to_string_pretty(&manifest)?.as_bytes())?;
    f.write_all(b"\n")?;
    drop(f);
    std::fs::rename(&staging, o.dst).context("publish image")?;
    let charged = match (o.cgroup, before) {
        (Some(cg), Some(b)) => cgroup_current(cg).map(|a| a.saturating_sub(b)),
        _ => None,
    };
    Ok((
        manifest,
        LoadStats {
            seconds: t0.elapsed().as_secs_f64(),
            data_regions: nregions - zero,
            zero_regions: zero,
            bytes_read: read,
            allocated,
            cgroup_charged: charged,
        },
    ))
}

/// Checks a published image against its manifest: every file's hash and size, and that base.mem is dense.
pub fn verify_image(dir: &Path) -> Result<Manifest> {
    let m: Manifest = serde_json::from_slice(&std::fs::read(dir.join("manifest.json"))?)?;
    if m.version != MANIFEST_VERSION {
        bail!("manifest version {} is not {MANIFEST_VERSION}", m.version);
    }
    let covered: u64 = m.regions.iter().map(|r| r.count).sum();
    if covered * m.region_bytes != m.mem_bytes {
        bail!(
            "region table covers {covered} regions, memory has {}",
            m.mem_bytes / m.region_bytes
        );
    }
    let mut files = vec![&m.state, &m.base];
    if let Some(ws) = &m.working_set {
        files.push(&ws.file);
    }
    match (m.zero_regions, &m.zero_runs) {
        (ZeroRegions::Absent, Some(z)) => {
            files.push(z);
            if std::fs::read_to_string(dir.join(&z.name))? != zero_runs_text(&m.regions) {
                bail!("{} does not list the region table's zero runs", z.name);
            }
        }
        (ZeroRegions::Absent, None) => {
            bail!("an image with absent zero regions must list its zero runs")
        }
        (ZeroRegions::Instantiated, _) => {}
    }
    for f in files {
        let (bytes, h) = hash_file(&dir.join(&f.name))?;
        if bytes != f.bytes || h != f.blake3 {
            bail!("{} does not match the manifest", f.name);
        }
    }
    let data_regions: u64 = m
        .regions
        .iter()
        .filter(|r| r.file.is_some())
        .map(|r| r.count)
        .sum();
    let allocated = std::fs::metadata(dir.join("base.mem"))?.blocks() * 512;
    let needed = required_bytes(m.zero_regions, m.mem_bytes, data_regions);
    if allocated < needed {
        bail!("base.mem holds {allocated} of the {needed} bytes it must hold");
    }
    Ok(m)
}

/// The zero runs of a region table as `zero-runs.list` lines: "<hex file offset> <hex length>".
pub fn zero_runs_text(regions: &[Run]) -> String {
    regions
        .iter()
        .filter(|r| r.file.is_none())
        .map(|r| format!("{:x} {:x}\n", r.first * REGION, r.count * REGION))
        .collect()
}

/// The bytes base.mem must have allocated: all of it when dense, the data regions when zero regions are absent.
fn required_bytes(z: ZeroRegions, mem_bytes: u64, data_regions: u64) -> u64 {
    match z {
        ZeroRegions::Instantiated => mem_bytes,
        ZeroRegions::Absent => data_regions * REGION,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn golden(dir: &Path, regions: u64, data: &[u64]) {
        std::fs::create_dir_all(dir).unwrap();
        let f = File::create(dir.join("mem")).unwrap();
        f.set_len(regions * REGION).unwrap();
        for &r in data {
            f.write_all_at(&vec![(r % 250 + 1) as u8; 4096], r * REGION + 8192)
                .unwrap();
        }
        std::fs::write(dir.join("vmstate"), b"state bytes").unwrap();
    }

    #[test]
    fn loads_dense_with_a_region_table_and_verifies() {
        let t = std::env::temp_dir().join(format!("blink-store-image-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        golden(&t.join("golden"), 8, &[0, 1, 5]);
        std::fs::write(t.join("ws"), "R 2000\nW 0x202000\n").unwrap();
        let dst = t.join("img");
        let (m, s) = load_memory(&LoadOptions {
            src: &t.join("golden"),
            dst: &dst,
            cgroup: None,
            working_set: Some(&t.join("ws")),
            vcpus: Some(2),
            vmm_version: Some("v1.18.0".into()),
            cpu_features: None,
            zero_regions: ZeroRegions::Instantiated,
        })
        .unwrap();
        assert_eq!((s.data_regions, s.zero_regions), (3, 5));
        assert_eq!(
            m.regions,
            vec![
                Run {
                    first: 0,
                    count: 2,
                    file: Some("base.mem".into())
                },
                Run {
                    first: 2,
                    count: 3,
                    file: None
                },
                Run {
                    first: 5,
                    count: 1,
                    file: Some("base.mem".into())
                },
                Run {
                    first: 6,
                    count: 2,
                    file: None
                },
            ]
        );
        assert_eq!(
            m.working_set.as_ref().map(|w| (w.pages, w.written_pages)),
            Some((2, 1))
        );
        assert_eq!(verify_image(&dst).unwrap(), m);
        // The copy holds exactly the golden's bytes.
        let a = std::fs::read(t.join("golden/mem")).unwrap();
        let b = std::fs::read(dst.join("base.mem")).unwrap();
        assert!(a == b);
        // A published image is never overwritten.
        assert!(load_memory(&LoadOptions {
            src: &t.join("golden"),
            dst: &dst,
            cgroup: None,
            working_set: None,
            vcpus: None,
            vmm_version: None,
            cpu_features: None,
            zero_regions: ZeroRegions::Instantiated,
        })
        .is_err());
        std::fs::remove_dir_all(&t).unwrap();
    }

    #[test]
    fn absent_zero_regions_hold_only_the_data() {
        let t =
            std::env::temp_dir().join(format!("blink-store-image-absent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        golden(&t.join("golden"), 8, &[0, 5]);
        let dst = t.join("img");
        let (m, s) = load_memory(&LoadOptions {
            src: &t.join("golden"),
            dst: &dst,
            cgroup: None,
            working_set: None,
            vcpus: None,
            vmm_version: None,
            cpu_features: None,
            zero_regions: ZeroRegions::Absent,
        })
        .unwrap();
        assert_eq!(m.zero_regions, ZeroRegions::Absent);
        // Regions 1-4 and 6-7 are zero.
        assert_eq!(
            std::fs::read_to_string(dst.join(ZERO_RUNS_FILE)).unwrap(),
            "200000 800000\nc00000 400000\n"
        );
        assert!(
            s.allocated >= 2 * REGION && s.allocated < 8 * REGION,
            "allocated {}",
            s.allocated
        );
        assert_eq!(verify_image(&dst).unwrap(), m);
        // Reading the file still gives the golden's bytes (holes read as zeros).
        assert!(
            std::fs::read(t.join("golden/mem")).unwrap()
                == std::fs::read(dst.join("base.mem")).unwrap()
        );
        std::fs::remove_dir_all(&t).unwrap();
    }

    #[test]
    fn rejects_a_working_set_outside_the_memory() {
        assert!(check_working_set("R 1000\n", 1 << 20).is_ok());
        assert!(check_working_set("R 100000000\n", 1 << 20).is_err());
        assert!(check_working_set("X 1000\n", 1 << 20).is_err());
        assert!(check_working_set("R 1001\n", 1 << 20).is_err());
    }
}
