//! blink-store: the store daemon and its experiments (architecture section 4.3).

mod bench;
mod crash;
mod delta;
mod device;
mod image;
mod layer;
mod overlay;
mod s3;
mod seal;
mod sign;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "blink-store",
    about = "Content-addressed layers served to microVMs as block devices"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

fn parse_size(s: &str) -> Result<u64, String> {
    let (num, mult) = match s.chars().last() {
        Some('K' | 'k') => (&s[..s.len() - 1], 1u64 << 10),
        Some('M' | 'm') => (&s[..s.len() - 1], 1 << 20),
        Some('G' | 'g') => (&s[..s.len() - 1], 1 << 30),
        _ => (s, 1),
    };
    num.parse::<u64>()
        .map(|n| n * mult)
        .map_err(|e| e.to_string())
}

#[derive(clap::Args, Clone)]
struct DevArgs {
    #[arg(long, default_value_t = 1)]
    queues: u16,
    #[arg(long, default_value_t = 64)]
    depth: u16,
    #[arg(long, value_parser = parse_size, default_value = "512K")]
    buf: u64,
    /// Create devices in the kernel's recovery mode.
    #[arg(long)]
    recovery: bool,
}

impl DevArgs {
    fn opts(&self) -> device::DevOpts {
        device::DevOpts {
            queues: self.queues,
            depth: self.depth,
            buf_bytes: self.buf as u32,
            recovery: self.recovery,
            ..Default::default()
        }
    }
}

#[derive(clap::Args)]
struct BucketArgs {
    #[arg(long)]
    bucket: String,
    #[arg(long, default_value = "us-east-1")]
    region: String,
    #[arg(long, default_value = "bench")]
    prefix: String,
}

#[derive(Subcommand)]
enum Cmd {
    /// Cut a raw image into a layer directory.
    /// Load a golden snapshot (mem, vmstate) into a memory image in shared memory, dense, from the image worker's
    /// cgroup (architecture section 7).
    LoadMemory {
        /// The golden snapshot directory on disk.
        src: PathBuf,
        /// The image directory to publish in a shared-memory mount; must not exist.
        dst: PathBuf,
        /// The image worker's cgroup v2 directory; the loader joins it before allocating.
        #[arg(long)]
        cgroup: Option<PathBuf>,
        /// The golden's recorded working set ("R|W <hex offset>" per page).
        #[arg(long)]
        working_set: Option<PathBuf>,
        #[arg(long)]
        vcpus: Option<u32>,
        #[arg(long)]
        vmm_version: Option<String>,
        #[arg(long)]
        cpu_features: Option<String>,
        /// "absent" leaves all-zero regions out of base.mem (only for a VMM that maps zero runs anonymously).
        #[arg(long, default_value = "instantiated")]
        zero_regions: String,
    },
    /// Check a memory image against its manifest: hashes, region table, density; with --public-key and --domain,
    /// also its signature.
    VerifyImage {
        dir: PathBuf,
        /// The image public keys hosts hold (32 bytes each, base64url, comma-separated); the token names its key.
        #[arg(long, requires = "domain", value_delimiter = ',')]
        public_key: Vec<String>,
        /// The trust domain the image is being booted for.
        #[arg(long)]
        domain: Option<String>,
    },
    /// Print the BLAKE3 of an image's manifest.json: what the controller signs.
    ManifestDigest { dir: PathBuf },
    /// Write a signature token (from the controller) next to the manifest, after checking it covers it.
    AttachSignature {
        dir: PathBuf,
        /// The token, or - to read it from standard input.
        token: String,
        #[arg(long)]
        public_key: Option<String>,
    },
    /// Sign an image with a local key (tests and offline signing; production signatures come from the controller).
    SignManifest {
        dir: PathBuf,
        /// A file holding a 32-byte Ed25519 seed, raw or base64url.
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        domain: String,
        #[arg(long)]
        image: String,
    },
    Import {
        image: PathBuf,
        dir: PathBuf,
        #[arg(long, value_parser = parse_size, default_value = "256K")]
        chunk: u64,
        #[arg(long, default_value = "none")]
        codec: String,
    },
    /// Make a dense test image (no zero or duplicate blocks) from a real one.
    Dense {
        image: PathBuf,
        out: PathBuf,
        #[arg(long, value_parser = parse_size, default_value = "8G")]
        size: u64,
    },
    /// Check every stored chunk against its hash.
    Verify { dir: PathBuf },
    /// Serve one layer plus an overlay as a block device, in the foreground, until the device is deleted.
    Serve {
        layer: PathBuf,
        overlay: PathBuf,
        #[command(flatten)]
        dev: DevArgs,
        /// Take over device <id> whose daemon died (it must have been created with --recovery).
        #[arg(long)]
        recover: Option<i32>,
    },
    /// Delete a device.
    Del { id: i32 },
    /// Experiment 2: make, hand over and destroy single-use devices.
    Pool {
        layer: PathBuf,
        overlay_dir: PathBuf,
        #[arg(long, default_value_t = 100)]
        count: usize,
        #[arg(long, default_value_t = 1)]
        parallel: usize,
        #[command(flatten)]
        dev: DevArgs,
        #[arg(long, default_value = "")]
        label: String,
        /// Then keep the pool full for this many seconds, replacing the oldest device each time.
        #[arg(long, default_value_t = 0.0)]
        refill_seconds: f64,
    },
    /// Experiment 2: kill the daemon under load (kill, points) or for good (deadline) and check every block.
    Crash {
        layer: PathBuf,
        overlay: PathBuf,
        #[arg(long, default_value = "kill")]
        scenario: String,
        #[arg(long, default_value_t = 30)]
        kills: usize,
        #[arg(long, default_value_t = 8)]
        writers: usize,
        /// Blocks of 4 KiB each writer owns.
        #[arg(long, default_value_t = 4096)]
        blocks: u64,
        #[arg(long, default_value_t = 16)]
        flush_every: u64,
        #[arg(long, default_value_t = 2000)]
        deadline_ms: u64,
        #[arg(
            long,
            value_delimiter = ',',
            default_value = "write-data,write-commit,flush,read"
        )]
        points: Vec<String>,
        #[arg(long, value_delimiter = ',', default_value = "1,5,40")]
        occurrences: Vec<u64>,
    },
    /// Today's clone disk: reflink copies of an image on XFS.
    Reflink {
        image: PathBuf,
        dir: PathBuf,
        #[arg(long, default_value_t = 50)]
        count: usize,
    },
    /// Experiment 3: hash, compress, write and read a layer on one core.
    Layer {
        image: PathBuf,
        dir: PathBuf,
        #[arg(long, value_delimiter = ',', value_parser = parse_size, default_value = "64K,128K,256K,512K,1M")]
        chunks: Vec<u64>,
        #[arg(long, value_parser = parse_size, default_value = "1G")]
        limit: u64,
        #[arg(long, default_value_t = 1)]
        cpu: usize,
    },
    /// Experiment 1: chunk size against storage, deduplication and a job's reads.
    Chunkstat {
        image: PathBuf,
        #[arg(long)]
        base: Option<PathBuf>,
        #[arg(long)]
        trace: Option<PathBuf>,
        #[arg(long, value_delimiter = ',', value_parser = parse_size, default_value = "64K,128K,256K,512K,1M")]
        chunks: Vec<u64>,
        /// Write the chunks the trace needs, per chunk size, for the bucket replay.
        #[arg(long)]
        keys: Option<PathBuf>,
    },
    /// The bucket: request latency and throughput per object size.
    S3Objects {
        #[command(flatten)]
        b: BucketArgs,
        image: PathBuf,
        #[arg(long, value_delimiter = ',', value_parser = parse_size, default_value = "64K,256K,1M")]
        sizes: Vec<u64>,
        #[arg(long, default_value_t = 200)]
        count: usize,
        #[arg(long, default_value_t = 64)]
        concurrency: usize,
    },
    /// The bucket: a cold fetch of the chunks a job needs.
    S3Replay {
        #[command(flatten)]
        b: BucketArgs,
        layer: PathBuf,
        list: PathBuf,
        #[arg(long, value_delimiter = ',', default_value = "1,16,64")]
        concurrency: Vec<usize>,
        #[arg(long)]
        upload: bool,
    },
    /// Stored state: build a delta from a diff snapshot's memory file, a frozen disk and the VMM state file.
    DeltaMake {
        #[arg(long)]
        mem_diff: PathBuf,
        /// The guest memory's size (the base memory file's).
        #[arg(long, value_parser = parse_size)]
        mem_size: u64,
        #[arg(long)]
        disk: PathBuf,
        /// The frozen disk of the previous delta (or the base image's disk); changes are counted against it.
        #[arg(long)]
        disk_prev: Option<PathBuf>,
        #[arg(long)]
        state: PathBuf,
        #[arg(long, default_value = "base")]
        parent: String,
        #[arg(long, default_value = "")]
        base: String,
        #[arg(long, default_value = "sandbox-state")]
        kind: String,
        #[arg(long, default_value = "zstd:1")]
        codec: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Stored state: upload one round of deltas, one object per sandbox or packed. Entries are name:round:dir.
    DeltaPush {
        #[command(flatten)]
        b: BucketArgs,
        #[arg(long, default_value = "pack")]
        mode: String,
        #[arg(long, default_value_t = 32)]
        workers: usize,
        /// Multipart part size.
        #[arg(long, value_parser = parse_size, default_value_t = delta::DEFAULT_PART_BYTES as u64)]
        part_size: u64,
        /// Sandboxes per packed object.
        #[arg(long, default_value_t = delta::DEFAULT_PACK_SANDBOXES)]
        pack_sandboxes: usize,
        /// Name each sandbox's objects after its delta's digest too (`r<round>-<digest>`; mode each).
        #[arg(long)]
        tag_digest: bool,
        /// Seal every delta under the one key read from this file descriptor (`<kid> <hex key>`; issue 602).
        #[arg(long)]
        key_fd: Option<i32>,
        entries: Vec<String>,
    },
    /// Stored state: rebuild a sandbox's files from the bucket on top of the base image's.
    DeltaPull {
        #[command(flatten)]
        b: BucketArgs,
        #[arg(long, default_value = "pack")]
        mode: String,
        #[arg(long)]
        name: String,
        /// The last round to apply (rounds 0..=last), or --rounds.
        #[arg(long, required_unless_present = "rounds")]
        last: Option<u64>,
        /// The rounds to apply, in order (comma-separated): a sandbox's chain.
        #[arg(long, value_delimiter = ',')]
        rounds: Vec<u64>,
        /// Each round's delta digest, in the order of --rounds: fetch the objects named after it and refuse any
        /// other delta.
        #[arg(long, value_delimiter = ',', requires = "rounds")]
        digests: Vec<String>,
        /// Refuse a sandbox marked deleted in the bucket.
        #[arg(long)]
        refuse_deleted: bool,
        #[arg(long)]
        base_mem: PathBuf,
        #[arg(long)]
        base_disk: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 32)]
        workers: usize,
        /// Fetch every round first and apply after, instead of writing frames as they arrive.
        #[arg(long)]
        no_stream: bool,
        /// Image public keys (base64url, comma-separated): every delta must be signed for --domain and this sandbox.
        #[arg(long, value_delimiter = ',', requires = "domain")]
        public_key: Vec<String>,
        #[arg(long)]
        domain: Option<String>,
        /// The keys that open a sealed chain, read from this file descriptor (`<kid> <hex key>` per line; issue 602).
        #[arg(long)]
        keys_fd: Option<i32>,
    },
    /// Stored state: merge a chain of deltas (oldest first) into one delta on the chain's parent.
    DeltaCompact {
        #[arg(long, default_value = "zstd:1")]
        codec: String,
        #[arg(long)]
        out: PathBuf,
        dirs: Vec<PathBuf>,
    },
    /// Stored state: build a woken image from local deltas on top of the base image's files.
    DeltaApply {
        #[arg(long)]
        base_mem: PathBuf,
        #[arg(long)]
        base_disk: PathBuf,
        #[arg(long)]
        out: PathBuf,
        dirs: Vec<PathBuf>,
    },
    /// Stored state: a delta from two checkpoint directories (what `cur` holds beyond `prev`, by FIEMAP).
    DeltaCheckpoint {
        #[arg(long)]
        cur: PathBuf,
        /// The last uploaded checkpoint, or the base golden for the first upload.
        #[arg(long)]
        prev: PathBuf,
        #[arg(long, default_value = "base")]
        parent: String,
        #[arg(long, default_value = "")]
        base: String,
        #[arg(long, default_value = "zstd:1")]
        codec: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Stored state: the bytes a sandbox's chain takes (the meter's stored size), from its delta directories.
    DeltaChainBytes { dirs: Vec<PathBuf> },
    /// Stored state: what the controller signs for a delta (BLAKE3 of the delta without its pack and signature).
    DeltaDigest { dir: PathBuf },
    /// Stored state: write the controller's signature into a delta after checking it covers it.
    DeltaAttachSignature {
        dir: PathBuf,
        token: String,
        /// Image public keys (base64url, comma-separated) to verify with.
        #[arg(long, value_delimiter = ',')]
        public_key: Vec<String>,
    },
    /// Stored state: sign a delta offline with a seed file (tests and benchmarks; the controller signs in production).
    DeltaSign {
        dir: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        domain: String,
        /// The sandbox's id.
        #[arg(long)]
        name: String,
    },
    /// Stored state: the upload objects no sandbox's head names and older than --min-age. Reports them; deletes them
    /// only with --delete (off until its report has run a day in the lab with no named object in it).
    StateCollect {
        #[command(flatten)]
        b: BucketArgs,
        /// The youngest object it may take, in hours (never under 24: an upload whose head write has not landed yet
        /// looks unnamed).
        #[arg(long, default_value_t = 24)]
        min_age_hours: i64,
        /// Delete what the report lists, re-reading each sandbox's head before each delete. Off by default, and stays
        /// off in every deployment until this command's report (without --delete) has run for a day in the lab and
        /// listed no object a head names (issue 70).
        #[arg(long)]
        delete: bool,
    },
    /// Stored state: a sandbox's head and its ETag (`{"etag": null}` when it has none).
    HeadGet {
        #[command(flatten)]
        b: BucketArgs,
        #[arg(long)]
        name: String,
    },
    /// Stored state: write a sandbox's head (JSON from a file) only if it still holds --if-match, or, with
    /// --if-absent, only if it has none. Prints `{"ok": true, "etag": ...}`, or `{"ok": false}` when refused.
    HeadPut {
        #[command(flatten)]
        b: BucketArgs,
        #[arg(long)]
        name: String,
        #[arg(
            long,
            conflicts_with = "if_absent",
            required_unless_present = "if_absent"
        )]
        if_match: Option<String>,
        #[arg(long)]
        if_absent: bool,
        file: PathBuf,
    },
    /// Pages that differ between two files of the same size (over their data extents).
    DeltaCompare { a: PathBuf, b: PathBuf },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Import {
            image,
            dir,
            chunk,
            codec,
        } => bench::import(&image, &dir, chunk, &codec),
        Cmd::LoadMemory {
            src,
            dst,
            cgroup,
            working_set,
            vcpus,
            vmm_version,
            cpu_features,
            zero_regions,
        } => {
            let zero_regions = match zero_regions.as_str() {
                "instantiated" => image::ZeroRegions::Instantiated,
                "absent" => image::ZeroRegions::Absent,
                other => anyhow::bail!("--zero-regions is instantiated or absent, not {other}"),
            };
            let (m, st) = image::load_memory(&image::LoadOptions {
                src: &src,
                dst: &dst,
                cgroup: cgroup.as_deref(),
                working_set: working_set.as_deref(),
                vcpus,
                vmm_version,
                cpu_features,
                zero_regions,
            })?;
            bench::emit(
                serde_json::json!({"bench": "load_memory", "image": dst, "mem_bytes": m.mem_bytes,
                "seconds": st.seconds, "data_regions": st.data_regions, "zero_regions": st.zero_regions,
                "bytes_read": st.bytes_read, "allocated": st.allocated, "cgroup_charged": st.cgroup_charged,
                "runs": m.regions.len(), "working_set_pages": m.working_set.as_ref().map(|w| w.pages)}),
            );
            Ok(())
        }
        Cmd::VerifyImage {
            dir,
            public_key,
            domain,
        } => {
            let m = image::verify_image(&dir)?;
            let keys = public_key
                .iter()
                .map(|k| sign::parse_public_key(k))
                .collect::<Result<Vec<_>>>()?;
            let signed = match (keys.is_empty(), domain) {
                (false, Some(d)) => {
                    let c = sign::verify_image_signature(&dir, &keys, &d)?;
                    format!(", signed for {} as {}", c.domain, c.image)
                }
                _ => String::new(),
            };
            println!(
                "{}: {} bytes, {} runs, dense, hashes match{signed}",
                dir.display(),
                m.mem_bytes,
                m.regions.len()
            );
            Ok(())
        }
        Cmd::ManifestDigest { dir } => {
            println!("{}", sign::manifest_digest(&dir)?);
            Ok(())
        }
        Cmd::AttachSignature {
            dir,
            token,
            public_key,
        } => {
            let token = if token == "-" {
                std::io::read_to_string(std::io::stdin())?
            } else {
                token
            };
            let keys = public_key
                .as_deref()
                .map(sign::parse_public_key)
                .transpose()?
                .into_iter()
                .collect::<Vec<_>>();
            let c = sign::attach(&dir, &token, &keys)?;
            println!(
                "{}: signature for {} ({}) attached",
                dir.display(),
                c.domain,
                c.image
            );
            Ok(())
        }
        Cmd::SignManifest {
            dir,
            key,
            domain,
            image,
        } => {
            let iat = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let key = sign::read_signing_key(&key)?;
            let claims = sign::Claims {
                kid: sign::key_id(&key.verifying_key()),
                domain,
                image,
                manifest: sign::manifest_digest(&dir)?,
                iat,
            };
            let token = sign::sign(&claims, &key)?;
            sign::attach(&dir, &token, &[])?;
            println!("{token}");
            Ok(())
        }
        Cmd::Dense { image, out, size } => bench::dense(&image, &out, size),
        Cmd::Verify { dir } => {
            let n = layer::Layer::open(&dir)?.verify()?;
            println!("{n} chunks match their hashes");
            Ok(())
        }
        Cmd::Serve {
            layer,
            overlay,
            dev,
            recover,
        } => {
            let l = Arc::new(layer::Layer::open(&layer)?);
            let overlay = overlay::Overlay::open(&overlay, l.size, true)?;
            let mut opts = dev.opts();
            if let Some(id) = recover {
                opts.id = id;
                opts.recover = true;
            }
            let t0 = std::time::Instant::now();
            let d = device::create(Arc::new(device::Disk { layer: l, overlay }), &opts)?;
            bench::emit(
                serde_json::json!({"serving": d.path(), "id": d.id, "pid": std::process::id(),
                "ready_ms": t0.elapsed().as_secs_f64() * 1e3}),
            );
            d.wait();
            Ok(())
        }
        Cmd::Del { id } => {
            libublk::ctrl::UblkCtrl::new_simple(id)
                .and_then(|c| c.del_dev())
                .map_err(|e| anyhow!("delete {id}: {e:?}"))?;
            Ok(())
        }
        Cmd::Pool {
            layer,
            overlay_dir,
            count,
            parallel,
            dev,
            label,
            refill_seconds,
        } => bench::pool(bench::PoolArgs {
            layer,
            overlay_dir,
            count,
            parallel,
            opts: dev.opts(),
            label,
            refill_seconds,
        }),
        Cmd::Crash {
            layer,
            overlay,
            scenario,
            kills,
            writers,
            blocks,
            flush_every,
            deadline_ms,
            points,
            occurrences,
        } => crash::run(crash::CrashArgs {
            layer,
            overlay,
            scenario,
            kills,
            writers,
            blocks,
            flush_every,
            deadline_ms,
            points,
            occurrences,
        }),
        Cmd::Reflink { image, dir, count } => bench::reflink(&image, &dir, count),
        Cmd::DeltaMake {
            mem_diff,
            mem_size,
            disk,
            disk_prev,
            state,
            parent,
            base,
            kind,
            codec,
            out,
        } => {
            let (_, stats) = delta::make(&delta::MakeArgs {
                mem_diff: &mem_diff,
                mem_size,
                disk: &disk,
                disk_prev: disk_prev.as_deref(),
                state: &state,
                parent: &parent,
                base: &base,
                kind: &kind,
                codec: &codec,
                out: &out,
            })?;
            println!("{stats}");
            Ok(())
        }
        Cmd::DeltaPush {
            b,
            mode,
            workers,
            part_size,
            pack_sandboxes,
            tag_digest,
            key_fd,
            entries,
        } => {
            let keys = match key_fd {
                Some(fd) => seal::read_keys_fd(fd)?,
                None => Vec::new(),
            };
            if key_fd.is_some() && keys.len() != 1 {
                anyhow::bail!(
                    "--key-fd gives {} keys; an upload is sealed under exactly one",
                    keys.len()
                );
            }
            let entries = entries
                .iter()
                .map(|e| {
                    let mut it = e.splitn(3, ':');
                    match (it.next(), it.next().and_then(|r| r.parse().ok()), it.next()) {
                        (Some(n), Some(r), Some(d)) => Ok(delta::Entry {
                            name: n.to_string(),
                            round: r,
                            dir: PathBuf::from(d),
                        }),
                        _ => Err(anyhow!("entry {e}: want name:round:dir")),
                    }
                })
                .collect::<Result<Vec<_>>>()?;
            let c = s3::Client::from_env(&b.bucket, &b.region)?;
            println!(
                "{}",
                delta::push(
                    &c,
                    &b.prefix,
                    &mode,
                    &entries,
                    delta::PushSettings {
                        workers,
                        part_bytes: part_size as usize,
                        pack_sandboxes,
                        tag_digest,
                        key: keys.first(),
                    },
                )?
            );
            Ok(())
        }
        Cmd::DeltaPull {
            b,
            mode,
            name,
            last,
            rounds,
            digests,
            refuse_deleted,
            base_mem,
            base_disk,
            out,
            workers,
            no_stream,
            public_key,
            domain,
            keys_fd,
        } => {
            let keys = public_key
                .iter()
                .map(|k| sign::parse_public_key(k))
                .collect::<Result<Vec<_>>>()?;
            let seal_keys = match keys_fd {
                Some(fd) => Some(seal::read_keys_fd(fd)?),
                None => None,
            };
            let rounds: Vec<u64> = if rounds.is_empty() {
                (0..=last.unwrap_or(0)).collect()
            } else {
                rounds
            };
            if !digests.is_empty() && digests.len() != rounds.len() {
                anyhow::bail!(
                    "--digests names {} deltas for {} rounds",
                    digests.len(),
                    rounds.len()
                );
            }
            let rounds: Vec<delta::Round> = rounds
                .iter()
                .enumerate()
                .map(|(i, &n)| delta::Round {
                    n,
                    digest: digests.get(i).cloned(),
                })
                .collect();
            let trust = domain.as_deref().map(|d| delta::Trust {
                keys: &keys,
                domain: d,
            });
            let c = s3::Client::from_env(&b.bucket, &b.region)?;
            if refuse_deleted && delta::is_deleted(&c, &b.prefix, &name)? {
                return Err(anyhow!("{name} was deleted by its owner"));
            }
            let r = delta::pull(
                &c,
                &b.prefix,
                &mode,
                &name,
                &rounds,
                &base_mem,
                &base_disk,
                &out,
                workers,
                !no_stream,
                trust,
                seal_keys.as_deref(),
            )?;
            println!("{r}");
            Ok(())
        }
        Cmd::DeltaApply {
            base_mem,
            base_disk,
            out,
            dirs,
        } => {
            println!(
                "{}",
                delta::apply_local(&dirs, &base_mem, &base_disk, &out)?
            );
            Ok(())
        }
        Cmd::DeltaCheckpoint {
            cur,
            prev,
            parent,
            base,
            codec,
            out,
        } => {
            let (_, stats) =
                delta::make_from_checkpoints(&cur, &prev, &parent, &base, &codec, &out)?;
            println!("{stats}");
            Ok(())
        }
        Cmd::DeltaChainBytes { dirs } => {
            let deltas = dirs
                .iter()
                .map(|d| -> Result<delta::Delta> {
                    Ok(serde_json::from_slice(&std::fs::read(
                        d.join("delta.json"),
                    )?)?)
                })
                .collect::<Result<Vec<_>>>()?;
            let bytes = delta::chain_bytes(&deltas);
            println!(
                "{}",
                serde_json::json!({ "deltas": deltas.len(), "bytes": bytes, "gib": bytes as f64 / (1u64 << 30) as f64 })
            );
            Ok(())
        }
        Cmd::DeltaDigest { dir } => {
            let d: delta::Delta = serde_json::from_slice(&std::fs::read(dir.join("delta.json"))?)?;
            println!("{}", d.digest());
            Ok(())
        }
        Cmd::DeltaAttachSignature {
            dir,
            token,
            public_key,
        } => {
            let keys = public_key
                .iter()
                .map(|k| sign::parse_public_key(k))
                .collect::<Result<Vec<_>>>()?;
            let token = if token == "-" {
                std::io::read_to_string(std::io::stdin())?
            } else {
                token
            };
            delta::attach_signature(&dir, &token, &keys)?;
            println!("{}: signature attached", dir.display());
            Ok(())
        }
        Cmd::DeltaSign {
            dir,
            key,
            domain,
            name,
        } => {
            let key = sign::read_signing_key(&key)?;
            let d: delta::Delta = serde_json::from_slice(&std::fs::read(dir.join("delta.json"))?)?;
            let claims = sign::Claims {
                kid: sign::key_id(&key.verifying_key()),
                domain,
                image: name,
                manifest: d.digest(),
                iat: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs(),
            };
            delta::attach_signature(&dir, &sign::sign(&claims, &key)?, &[key.verifying_key()])?;
            println!("{}: signed for {}", dir.display(), claims.domain);
            Ok(())
        }
        Cmd::StateCollect {
            b,
            min_age_hours,
            delete,
        } => {
            let min_age_s = delta::min_age_seconds(min_age_hours)?;
            let c = s3::Client::from_env(&b.bucket, &b.region)?;
            println!("{}", delta::collect(&c, &b.prefix, min_age_s, delete)?);
            Ok(())
        }
        Cmd::HeadGet { b, name } => {
            let c = s3::Client::from_env(&b.bucket, &b.region)?;
            let out = match c.get_tagged(&delta::head_key(&b.prefix, &name))? {
                Some((body, etag)) => {
                    let head: serde_json::Value =
                        serde_json::from_slice(&body).context("the head")?;
                    serde_json::json!({ "etag": etag, "head": head })
                }
                None => serde_json::json!({ "etag": null }),
            };
            println!("{out}");
            Ok(())
        }
        Cmd::HeadPut {
            b,
            name,
            if_match,
            if_absent: _,
            file,
        } => {
            let body = std::fs::read(&file)?;
            let _: serde_json::Value = serde_json::from_slice(&body).context("the head")?;
            let c = s3::Client::from_env(&b.bucket, &b.region)?;
            let cond = match &if_match {
                Some(e) => s3::Cond::IfMatch(e),
                None => s3::Cond::IfAbsent,
            };
            let out = match c.put_if(&delta::head_key(&b.prefix, &name), &body, cond)? {
                Some(etag) => serde_json::json!({ "ok": true, "etag": etag }),
                None => serde_json::json!({ "ok": false }),
            };
            println!("{out}");
            Ok(())
        }
        Cmd::DeltaCompact { codec, out, dirs } => {
            let (_, stats) = delta::compact(&dirs, &codec, &out)?;
            println!("{stats}");
            Ok(())
        }
        Cmd::DeltaCompare { a, b } => {
            let mut first = Vec::new();
            let n = delta::compare_list(&a, &b, &mut first)?;
            println!(
                "{}",
                serde_json::json!({ "differing_pages": n, "first_offsets": first })
            );
            Ok(())
        }
        Cmd::Layer {
            image,
            dir,
            chunks,
            limit,
            cpu,
        } => bench::layer_throughput(&image, &dir, &chunks, limit, cpu),
        Cmd::Chunkstat {
            image,
            base,
            trace,
            chunks,
            keys,
        } => bench::chunkstat(
            &image,
            base.as_deref(),
            trace.as_deref(),
            &chunks,
            keys.as_deref(),
        ),
        Cmd::S3Objects {
            b,
            image,
            sizes,
            count,
            concurrency,
        } => bench::s3_objects(
            &bench::S3Args {
                bucket: b.bucket,
                region: b.region,
                prefix: b.prefix,
            },
            &sizes,
            count,
            concurrency,
            &image,
        ),
        Cmd::S3Replay {
            b,
            layer,
            list,
            concurrency,
            upload,
        } => bench::s3_replay(
            &bench::S3Args {
                bucket: b.bucket,
                region: b.region,
                prefix: b.prefix,
            },
            &layer,
            &list,
            &concurrency,
            upload,
        ),
    }
}
