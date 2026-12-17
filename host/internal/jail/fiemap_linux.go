//go:build linux

package jail

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A kept checkpoint's bytes for admission and its owner's limit are the blocks no other file shares (issue 519): a
// checkpoint is a reflink of its image's memory file and disk plus what the guest wrote, and XFS charges every shared
// block again to the checkpoint's own project. The kernel's extent map says which extents are shared.

const (
	fsIocFiemap        = 0xC020660B // _IOWR('f', 11, struct fiemap)
	fiemapFlagSync     = 0x1
	fiemapExtentLast   = 0x1
	fiemapExtentShared = 0x2000
	fiemapHeader       = 32
	fiemapExtentSize   = 56
	fiemapBatch        = 256
)

// unsharedBytes is the bytes of fd's extents that no other file shares. ok is false when the file system has no extent
// map (the caller falls back to the allocated size).
func unsharedBytes(fd int) (n int64, ok bool) {
	buf := make([]byte, fiemapHeader+fiemapBatch*fiemapExtentSize)
	var start uint64
	for {
		clear(buf)
		binary.LittleEndian.PutUint64(buf[0:], start)           // fm_start
		binary.LittleEndian.PutUint64(buf[8:], ^uint64(0))      // fm_length: to the end
		binary.LittleEndian.PutUint32(buf[16:], fiemapFlagSync) // fm_flags
		binary.LittleEndian.PutUint32(buf[24:], fiemapBatch)    // fm_extent_count
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocFiemap, uintptr(unsafe.Pointer(&buf[0]))); e != 0 {
			return 0, false
		}
		mapped := binary.LittleEndian.Uint32(buf[20:]) // fm_mapped_extents
		if mapped == 0 {
			return n, true
		}
		var last bool
		for i := uint32(0); i < mapped; i++ {
			e := buf[fiemapHeader+int(i)*fiemapExtentSize:]
			logical := binary.LittleEndian.Uint64(e[0:])
			length := binary.LittleEndian.Uint64(e[16:])
			flags := binary.LittleEndian.Uint32(e[40:])
			if flags&fiemapExtentShared == 0 {
				n += int64(length)
			}
			start = logical + length
			last = flags&fiemapExtentLast != 0
		}
		if last {
			return n, true
		}
	}
}

// fileBytes is what a file in a kept checkpoint counts against its owner: its unshared extents, or its allocated
// size where the file system has no extent map.
func fileBytes(dirfd int, name string, st *unix.Stat_t) int64 {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == nil {
		defer unix.Close(fd)
		if n, ok := unsharedBytes(fd); ok {
			return n
		}
	}
	return st.Blocks * 512
}
