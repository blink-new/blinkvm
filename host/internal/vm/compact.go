package vm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A reflink shares every extent of its source and costs about 20 µs per extent on XFS. A sparse file has an extent
// per run of data between holes, so today's golden disk (622 extents) costs 15 ms to clone and its memory file, after
// its zero pages became holes (1,833 extents), 65 ms (bench/store, December 7, 2026).

// MinHole is the smallest hole Rewrite keeps. Smaller holes are written as zeros: on the CI image that adds 0.12 GiB
// to the disk and 0.08 GiB to the memory file and leaves 57 and 5 holes.
const MinHole = 16 << 20

// AllZero reports whether every byte in b is zero, scanning 8 bytes at a time.
func AllZero(b []byte) bool {
	i := 0
	for ; i+8 <= len(b); i += 8 {
		if binary.LittleEndian.Uint64(b[i:i+8]) != 0 {
			return false
		}
	}
	for ; i < len(b); i++ {
		if b[i] != 0 {
			return false
		}
	}
	return true
}

// WriteCompactSparseFile copies regular file in into a new root-owned file dst (mode 0600), leaving zero runs of at
// least minHole bytes as sparse holes and preallocating each non-zero span with Fallocate so the destination lands in
// few contiguous extents without needing fallocate --dig-holes or a second Rewrite pass.
func WriteCompactSparseFile(in *os.File, dst string, minHole int64) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(in.Fd()), &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%s is not a regular file", in.Name())
	}
	size := st.Size
	const (
		scanChunk = 1 << 20  // 1 MiB read buffer
		subBlock  = 64 << 10 // 64 KiB hole granularity
	)
	var spans [][2]int64
	if size > 0 {
		buf := make([]byte, scanChunk)
		for off := int64(0); off < size; {
			n := int64(len(buf))
			if size-off < n {
				n = size - off
			}
			k, err := in.ReadAt(buf[:n], off)
			if err != nil {
				return fmt.Errorf("scan %s at %d: %w", in.Name(), off, err)
			}
			for sub := 0; sub < k; sub += subBlock {
				end := sub + subBlock
				if end > k {
					end = k
				}
				if AllZero(buf[sub:end]) {
					continue
				}
				sStart := off + int64(sub)
				sEnd := off + int64(end)
				if m := len(spans); m > 0 && (sStart <= spans[m-1][1] || sStart-spans[m-1][1] < minHole) {
					spans[m-1][1] = sEnd
				} else {
					spans = append(spans, [2]int64{sStart, sEnd})
				}
			}
			off += int64(k)
		}
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		out.Close()
		os.Remove(dst)
		return fmt.Errorf("compact %s: %w", dst, err)
	}
	if err := out.Truncate(size); err != nil {
		return fail(err)
	}
	if len(spans) > 0 {
		buf := make([]byte, 8<<20)
		for _, s := range spans {
			if err := unix.Fallocate(int(out.Fd()), 0, s[0], s[1]-s[0]); err != nil && !errors.Is(err, unix.EOPNOTSUPP) {
				return fail(err)
			}
			for off := s[0]; off < s[1]; {
				n := int64(len(buf))
				if s[1]-off < n {
					n = s[1] - off
				}
				if _, err := in.ReadAt(buf[:n], off); err != nil {
					return fail(err)
				}
				if _, err := out.WriteAt(buf[:n], off); err != nil {
					return fail(err)
				}
				off += n
			}
		}
	}
	if err := out.Sync(); err != nil {
		return fail(err)
	}
	if err := out.Close(); err != nil {
		os.Remove(dst)
		return err
	}
	return nil
}

// Rewrite copies path into a new file next to it and renames it over path. Holes of at least minHole stay holes;
// every run of data between them, smaller holes included, is preallocated and written in one piece, so the file
// system lays it out as one extent where it can. It uses plain reads and writes, never copy_file_range, which would
// share the old extents again.
func Rewrite(path string, minHole int64) error {
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return err
	}
	spans, err := dataSpans(int(src.Fd()), st.Size(), minHole)
	if err != nil {
		return fmt.Errorf("rewrite %s: %w", path, err)
	}
	tmp := path + ".rewrite"
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, st.Mode().Perm())
	if err != nil {
		return err
	}
	fail := func(err error) error {
		dst.Close()
		os.Remove(tmp)
		return fmt.Errorf("rewrite %s: %w", path, err)
	}
	if err := dst.Truncate(st.Size()); err != nil {
		return fail(err)
	}
	buf := make([]byte, 8<<20)
	for _, s := range spans {
		if err := unix.Fallocate(int(dst.Fd()), 0, s[0], s[1]-s[0]); err != nil {
			return fail(err)
		}
		for off := s[0]; off < s[1]; {
			n := int64(len(buf))
			if s[1]-off < n {
				n = s[1] - off
			}
			// Holes inside a span read back as zeros and are written as zeros.
			if _, err := src.ReadAt(buf[:n], off); err != nil {
				return fail(err)
			}
			if _, err := dst.WriteAt(buf[:n], off); err != nil {
				return fail(err)
			}
			off += n
		}
	}
	if err := dst.Sync(); err != nil {
		return fail(err)
	}
	if err := dst.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// dataSpans lists the file's data as [start, end) byte ranges, merging ranges separated by holes smaller than minHole.
func dataSpans(fd int, size, minHole int64) ([][2]int64, error) {
	var spans [][2]int64
	for off := int64(0); off < size; {
		start, err := unix.Seek(fd, off, unix.SEEK_DATA)
		if errors.Is(err, unix.ENXIO) {
			break
		}
		if err != nil {
			return nil, err
		}
		end, err := unix.Seek(fd, start, unix.SEEK_HOLE)
		if err != nil {
			return nil, err
		}
		if n := len(spans); n > 0 && start-spans[n-1][1] < minHole {
			spans[n-1][1] = end
		} else {
			spans = append(spans, [2]int64{start, end})
		}
		off = end
	}
	return spans, nil
}

// fiemap is struct fiemap from linux/fiemap.h with no extent records: the kernel only counts them.
type fiemap struct {
	start, length                     uint64
	flags, mappedExtents, extentCount uint32
	reserved                          uint32
}

const (
	fsIocFiemap    = 0xC020660B // _IOWR('f', 11, struct fiemap)
	fiemapFlagSync = 0x1
)

// Extents returns how many extents hold a file's data (holes are not extents).
func Extents(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	fm := fiemap{length: ^uint64(0), flags: fiemapFlagSync}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), fsIocFiemap, uintptr(unsafe.Pointer(&fm))); errno != 0 {
		return 0, fmt.Errorf("fiemap %s: %w", path, errno)
	}
	return int(fm.mappedExtents), nil
}

// WriteZeroRunsFromHoles scans the sparse holes of memPath (via SEEK_DATA/SEEK_HOLE) and atomically writes
// zero-runs.list at dst in engine/vmm patch 0004 format ("<hex offset> <hex length>\n", page-aligned). Each hole is
// conservatively rounded inward to 4 KiB page boundaries so no non-zero byte is ever covered by a zero run. Filesystems
// without SEEK_DATA/SEEK_HOLE support write an empty file (zero runs = 0) so the image stays safe.
func WriteZeroRunsFromHoles(memPath, dst string) (int, error) {
	f, err := os.Open(memPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := st.Size()
	var runs [][2]int64
	if size > 0 {
		spans, serr := dataSpans(int(f.Fd()), size, 0)
		if serr != nil {
			if !errors.Is(serr, unix.EINVAL) && !errors.Is(serr, unix.ENOTSUP) && !errors.Is(serr, unix.EOPNOTSUPP) {
				return 0, fmt.Errorf("zero runs %s: %w", memPath, serr)
			}
			// Filesystem lacks SEEK_DATA/SEEK_HOLE: treat whole file as data (0 zero runs).
		} else {
			const page int64 = 4096
			addHole := func(lo, hi int64) {
				// Round strictly inward to whole 4 KiB pages.
				start := (lo + page - 1) &^ (page - 1)
				end := hi &^ (page - 1)
				if end > start {
					runs = append(runs, [2]int64{start, end - start})
				}
			}
			cur := int64(0)
			for _, sp := range spans {
				if sp[0] > cur {
					addHole(cur, sp[0])
				}
				if sp[1] > cur {
					cur = sp[1]
				}
			}
			if size > cur {
				addHole(cur, size)
			}
		}
	}
	var sb strings.Builder
	for _, r := range runs {
		fmt.Fprintf(&sb, "%x %x\n", r[0], r[1])
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	if _, err := out.WriteString(sb.String()); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return 0, err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return 0, err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	return len(runs), nil
}
