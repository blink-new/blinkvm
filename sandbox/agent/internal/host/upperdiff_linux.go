package host

import (
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// diskFS reads a kept disk's upper directory, mounted read-only: it never follows a symlink, so nothing the sandbox
// wrote can point the walk outside the upper directory.
type diskFS struct{}

func (diskFS) Lstat(p string) (upperEntry, error) {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		return upperEntry{}, err
	}
	mode := os.FileMode(st.Mode & 0o777)
	if st.Mode&unix.S_ISUID != 0 {
		mode |= os.ModeSetuid
	}
	if st.Mode&unix.S_ISGID != 0 {
		mode |= os.ModeSetgid
	}
	if st.Mode&unix.S_ISVTX != 0 {
		mode |= os.ModeSticky
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= os.ModeDir
	case unix.S_IFLNK:
		mode |= os.ModeSymlink
	case unix.S_IFCHR:
		mode |= os.ModeDevice | os.ModeCharDevice
	case unix.S_IFBLK:
		mode |= os.ModeDevice
	case unix.S_IFIFO:
		mode |= os.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= os.ModeSocket
	}
	return upperEntry{
		Mode:    mode,
		Rdev:    uint64(st.Rdev),
		UID:     int(st.Uid),
		GID:     int(st.Gid),
		Size:    st.Size,
		ModTime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec),
	}, nil
}

func (diskFS) ReadDir(p string) ([]string, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

func (diskFS) Getxattr(p, name string) (string, bool) {
	buf := make([]byte, 256)
	n, err := unix.Lgetxattr(p, name, buf)
	// A value too long for the buffer is still there: present, so a long redirect is refused, never missed.
	if err == unix.ERANGE {
		return "", true
	}
	if err != nil || n < 0 {
		return "", false
	}
	return string(buf[:n]), true
}

func (diskFS) Segments(p string, size int64) ([][2]int64, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	return fileSegments(fd, size), nil
}

func (diskFS) ReadAt(p string, offset, length int64) (io.ReadCloser, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	return struct {
		io.Reader
		io.Closer
	}{io.NewSectionReader(f, offset, length), f}, nil
}

// fileSegments lists an open file's data as [offset, length] pairs with SEEK_DATA and SEEK_HOLE; one segment for the
// whole file when the filesystem cannot tell.
func fileSegments(fd int, size int64) [][2]int64 {
	var out [][2]int64
	for off := int64(0); off < size; {
		d, err := unix.Seek(fd, off, unix.SEEK_DATA)
		if err == unix.ENXIO {
			break
		}
		if err != nil {
			return [][2]int64{{0, size}}
		}
		h, err := unix.Seek(fd, d, unix.SEEK_HOLE)
		if err != nil || h > size {
			h = size
		}
		if h <= d {
			break
		}
		out = append(out, [2]int64{d, h - d})
		off = h
	}
	return out
}

func (diskFS) Readlink(p string) (string, error) { return os.Readlink(p) }

func (diskFS) Open(p string) (io.ReadCloser, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), p), nil
}
