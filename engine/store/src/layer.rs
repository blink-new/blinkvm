//! A layer on the host: an image cut into fixed-size chunks named by their BLAKE3 hash, stored once each in a local
//! cache file. Version 1 of the on-disk format, used by the first experiments:
//!
//! ```text
//! <dir>/index       header (32 bytes), then one 48-byte entry per chunk of the image
//! <dir>/chunks.dat  every distinct non-zero chunk, each at a 4 KiB-aligned offset so it can be read with O_DIRECT
//! ```
//!
//! Zero chunks take no space. A chunk is stored raw or compressed (zstd or lz4) as a whole; a read of 4 KiB from a
//! compressed chunk decompresses the whole chunk, which is what the chunk-size experiment measures.

use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

/// A stored chunk: its hash and its bytes as written.
type Stored = ([u8; 32], Vec<u8>);

pub const MAGIC: &[u8; 8] = b"ODRL1\0\0\0";
pub const ALIGN: u64 = 4096;
const HEADER: usize = 32;
const ENTRY: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    None = 0,
    Zstd = 1,
    Lz4 = 2,
}

impl Codec {
    pub fn parse(s: &str) -> Result<(Codec, i32)> {
        Ok(match s {
            "none" => (Codec::None, 0),
            "lz4" => (Codec::Lz4, 0),
            s if s.starts_with("zstd") => {
                let level = s
                    .strip_prefix("zstd:")
                    .map(|l| l.parse())
                    .transpose()?
                    .unwrap_or(1);
                (Codec::Zstd, level)
            }
            _ => bail!("codec must be none, lz4 or zstd[:level]"),
        })
    }
    fn from_u8(v: u8) -> Result<Codec> {
        Ok(match v {
            0 => Codec::None,
            1 => Codec::Zstd,
            2 => Codec::Lz4,
            _ => bail!("unknown codec {v}"),
        })
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Entry {
    /// 0: the chunk is all zeros and is not stored; 1: stored.
    pub kind: u8,
    /// Stored length (compressed length, or the chunk size when raw).
    pub clen: u32,
    /// Offset in chunks.dat, a multiple of 4 KiB.
    pub off: u64,
    pub hash: [u8; 32],
}

pub struct Layer {
    pub chunk_size: u64,
    pub codec: Codec,
    pub size: u64,
    pub entries: Vec<Entry>,
    /// chunks.dat, opened with O_DIRECT.
    pub data: File,
}

pub fn is_zero(buf: &[u8]) -> bool {
    let (head, words, tail) = unsafe { buf.align_to::<u64>() };
    head.iter().all(|&b| b == 0) && words.iter().all(|&w| w == 0) && tail.iter().all(|&b| b == 0)
}

pub fn compress(codec: Codec, level: i32, src: &[u8]) -> Vec<u8> {
    match codec {
        Codec::None => src.to_vec(),
        Codec::Zstd => zstd::bulk::compress(src, level).expect("zstd compress"),
        Codec::Lz4 => lz4_flex::block::compress(src),
    }
}

/// Decompresses a whole chunk into `dst` (which is the chunk size long). Returns the bytes written.
pub fn decompress(codec: Codec, src: &[u8], dst: &mut [u8]) -> Result<usize> {
    Ok(match codec {
        Codec::None => {
            dst[..src.len()].copy_from_slice(src);
            src.len()
        }
        Codec::Zstd => zstd::bulk::decompress_to_buffer(src, dst)?,
        Codec::Lz4 => lz4_flex::block::decompress_into(src, dst)?,
    })
}

pub struct ImportStats {
    pub chunks: u64,
    pub zero_chunks: u64,
    pub unique_chunks: u64,
    pub stored_bytes: u64,
    pub seconds: f64,
}

/// Cuts a raw image into chunks and writes a layer directory. Identical chunks are stored once.
pub fn import(
    image: &Path,
    dir: &Path,
    chunk_size: u64,
    codec: Codec,
    level: i32,
) -> Result<ImportStats> {
    if !chunk_size.is_multiple_of(ALIGN) || chunk_size == 0 {
        bail!("chunk size must be a multiple of 4 KiB");
    }
    let t0 = std::time::Instant::now();
    std::fs::create_dir_all(dir)?;
    let src = File::open(image).with_context(|| format!("open {}", image.display()))?;
    let size = src.metadata()?.len();
    let n = size.div_ceil(chunk_size);
    let mut out = File::create(dir.join("chunks.dat"))?;
    let mut entries = vec![Entry::default(); n as usize];
    let mut seen: HashMap<[u8; 32], (u64, u32)> = HashMap::new();
    let mut pos = 0u64;
    let (mut zero, mut unique) = (0u64, 0u64);
    let batch = ((256u64 << 20) / chunk_size).max(1);
    let mut first = 0u64;
    while first < n {
        let last = (first + batch).min(n);
        let done: Vec<(u64, Option<Stored>)> = (first..last)
            .into_par_iter()
            .map(|i| {
                let off = i * chunk_size;
                let len = chunk_size.min(size - off) as usize;
                let mut buf = vec![0u8; chunk_size as usize];
                src.read_exact_at(&mut buf[..len], off).expect("read image");
                if is_zero(&buf) {
                    return (i, None);
                }
                let hash = *blake3::hash(&buf).as_bytes();
                (i, Some((hash, compress(codec, level, &buf))))
            })
            .collect();
        for (i, chunk) in done {
            let e = &mut entries[i as usize];
            match chunk {
                None => zero += 1,
                Some((hash, bytes)) => {
                    e.kind = 1;
                    e.hash = hash;
                    if let Some(&(off, clen)) = seen.get(&hash) {
                        e.off = off;
                        e.clen = clen;
                        continue;
                    }
                    unique += 1;
                    out.write_all(&bytes)?;
                    let padded = (bytes.len() as u64).div_ceil(ALIGN) * ALIGN;
                    out.write_all(&vec![0u8; (padded - bytes.len() as u64) as usize])?;
                    e.off = pos;
                    e.clen = bytes.len() as u32;
                    seen.insert(hash, (pos, e.clen));
                    pos += padded;
                }
            }
        }
        first = last;
    }
    out.sync_all()?;
    write_index(&dir.join("index"), chunk_size, codec, size, &entries)?;
    Ok(ImportStats {
        chunks: n,
        zero_chunks: zero,
        unique_chunks: unique,
        stored_bytes: pos,
        seconds: t0.elapsed().as_secs_f64(),
    })
}

fn write_index(
    path: &Path,
    chunk_size: u64,
    codec: Codec,
    size: u64,
    entries: &[Entry],
) -> Result<()> {
    let mut b = Vec::with_capacity(HEADER + entries.len() * ENTRY);
    b.extend_from_slice(MAGIC);
    b.extend_from_slice(&(chunk_size as u32).to_le_bytes());
    b.push(codec as u8);
    b.extend_from_slice(&[0u8; 3]);
    b.extend_from_slice(&size.to_le_bytes());
    b.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for e in entries {
        b.push(e.kind);
        b.extend_from_slice(&[0u8; 3]);
        b.extend_from_slice(&e.clen.to_le_bytes());
        b.extend_from_slice(&e.off.to_le_bytes());
        b.extend_from_slice(&e.hash);
    }
    let mut f = File::create(path)?;
    f.write_all(&b)?;
    f.sync_all()?;
    Ok(())
}

impl Layer {
    pub fn open(dir: &Path) -> Result<Layer> {
        let mut b = Vec::new();
        File::open(dir.join("index"))?.read_to_end(&mut b)?;
        if b.len() < HEADER || &b[..8] != MAGIC {
            bail!("{}: not a layer index", dir.display());
        }
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let chunk_size = u32_at(8) as u64;
        let codec = Codec::from_u8(b[12])?;
        let size = u64_at(16);
        let n = u64_at(24) as usize;
        if b.len() != HEADER + n * ENTRY {
            bail!("index length does not match its chunk count");
        }
        let entries = (0..n)
            .map(|i| {
                let o = HEADER + i * ENTRY;
                Entry {
                    kind: b[o],
                    clen: u32_at(o + 4),
                    off: u64_at(o + 8),
                    hash: b[o + 16..o + 48].try_into().unwrap(),
                }
            })
            .collect();
        let data = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECT)
            .open(dir.join("chunks.dat"))?;
        Ok(Layer {
            chunk_size,
            codec,
            size,
            entries,
            data,
        })
    }

    /// Checks every stored chunk against its name. A chunk that does not hash to its name is refused.
    pub fn verify(&self) -> Result<u64> {
        let mut raw = vec![0u8; self.chunk_size as usize];
        let mut stored = AlignedBuf::new(self.chunk_size as usize * 2 + ALIGN as usize);
        let mut checked = 0;
        for (i, e) in self.entries.iter().enumerate() {
            if e.kind == 0 {
                continue;
            }
            let span = (e.clen as u64).div_ceil(ALIGN) * ALIGN;
            self.data
                .read_exact_at(&mut stored.as_mut()[..span as usize], e.off)?;
            raw.fill(0);
            decompress(self.codec, &stored.as_ref()[..e.clen as usize], &mut raw)?;
            if blake3::hash(&raw).as_bytes() != &e.hash {
                bail!("chunk {i} does not match its hash");
            }
            checked += 1;
        }
        Ok(checked)
    }
}

/// A heap buffer aligned to 4 KiB, for O_DIRECT.
pub struct AlignedBuf {
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for AlignedBuf {}

impl AlignedBuf {
    pub fn new(len: usize) -> AlignedBuf {
        let layout = std::alloc::Layout::from_size_align(len.max(1), ALIGN as usize).unwrap();
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!ptr.is_null());
        AlignedBuf { ptr, len }
    }
    pub fn as_ref(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
    pub fn as_mut(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        let layout = std::alloc::Layout::from_size_align(self.len.max(1), ALIGN as usize).unwrap();
        unsafe { std::alloc::dealloc(self.ptr, layout) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("blink-store-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn import_dedups_skips_zeros_and_verifies() {
        let dir = temp_dir("import");
        let cs = 64 << 10;
        // Chunks: data A, zeros, data A again, data B.
        let mut img = Vec::new();
        let a: Vec<u8> = (0..cs).map(|i| (i * 7 % 251) as u8).collect();
        let b: Vec<u8> = (0..cs).map(|i| (i * 13 % 241) as u8).collect();
        img.extend_from_slice(&a);
        img.extend(std::iter::repeat_n(0u8, cs));
        img.extend_from_slice(&a);
        img.extend_from_slice(&b);
        let path = dir.join("img");
        std::fs::write(&path, &img).unwrap();
        for codec in [Codec::None, Codec::Zstd, Codec::Lz4] {
            let out = dir.join(format!("layer-{codec:?}"));
            let s = import(&path, &out, cs as u64, codec, 1).unwrap();
            assert_eq!((s.chunks, s.zero_chunks, s.unique_chunks), (4, 1, 2));
            let l = Layer::open(&out).unwrap();
            assert_eq!(l.verify().unwrap(), 3);
            assert_eq!(l.entries[0].off, l.entries[2].off);
            assert_eq!(l.entries[1].kind, 0);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_chunk_that_does_not_match_its_name_is_refused() {
        let dir = temp_dir("tamper");
        let path = dir.join("img");
        std::fs::write(&path, vec![7u8; 128 << 10]).unwrap();
        let out = dir.join("layer");
        import(&path, &out, 64 << 10, Codec::None, 0).unwrap();
        let data = out.join("chunks.dat");
        let mut bytes = std::fs::read(&data).unwrap();
        bytes[100] ^= 1;
        std::fs::write(&data, bytes).unwrap();
        assert!(Layer::open(&out).unwrap().verify().is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
