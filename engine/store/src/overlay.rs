//! A per-VM writable overlay over a read-only layer. Written 4 KiB blocks live in a sparse file at the same offset as
//! on the device; a bitmap with one bit per block says which blocks the overlay owns.
//!
//! The bitmap is a shared mapping of its own file, and a bit is set only after the block's data write has completed.
//! A daemon that dies therefore leaves a consistent overlay behind (the page cache keeps both files), and a new daemon
//! that recovers the device continues from it. Overlays do not need to survive a host crash: the VM dies with it.

use anyhow::Result;
use memmap2::MmapMut;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

pub const BLOCK: u64 = 4096;

pub struct Overlay {
    pub data: File,
    map: MmapMut,
    blocks: u64,
}

impl Overlay {
    /// Opens the overlay at `path` (data) and `path.map` (bitmap), creating empty ones when they do not exist.
    pub fn open(path: &Path, size: u64, direct: bool) -> Result<Overlay> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        if direct {
            opts.custom_flags(libc::O_DIRECT);
        }
        let data = opts.open(path)?;
        if data.metadata()?.len() < size {
            data.set_len(size)?;
        }
        let blocks = size.div_ceil(BLOCK);
        let words = blocks.div_ceil(64);
        let map_path = path.with_extension("map");
        let mf = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&map_path)?;
        if mf.metadata()?.len() < words * 8 {
            mf.set_len(words * 8)?;
        }
        let map = unsafe { MmapMut::map_mut(&mf)? };
        Ok(Overlay { data, map, blocks })
    }

    fn words(&self) -> &[AtomicU64] {
        unsafe {
            std::slice::from_raw_parts(self.map.as_ptr() as *const AtomicU64, self.map.len() / 8)
        }
    }

    #[inline]
    pub fn has(&self, block: u64) -> bool {
        block < self.blocks
            && self.words()[(block / 64) as usize].load(Ordering::Acquire) & (1 << (block % 64))
                != 0
    }

    pub fn set_range(&self, first: u64, count: u64) {
        let w = self.words();
        for b in first..first + count {
            w[(b / 64) as usize].fetch_or(1 << (b % 64), Ordering::Release);
        }
    }

    #[cfg(test)]
    pub fn owned_blocks(&self) -> u64 {
        self.words()
            .iter()
            .map(|w| w.load(Ordering::Relaxed).count_ones() as u64)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_survive_reopening() {
        let d = std::env::temp_dir().join(format!("blink-store-overlay-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("ovl");
        {
            let o = Overlay::open(&p, 1 << 20, false).unwrap();
            assert!(!o.has(3));
            o.set_range(3, 70);
            assert!(o.has(3) && o.has(72) && !o.has(73) && !o.has(2));
        }
        // A new daemon opening the same overlay sees what the old one committed.
        let o = Overlay::open(&p, 1 << 20, false).unwrap();
        assert_eq!(o.owned_blocks(), 70);
        assert!(!o.has(1 << 20));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
