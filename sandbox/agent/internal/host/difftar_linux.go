package host

import (
	"archive/tar"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// writeDiffTar writes the changed paths of the container whose init has `pid` into a tar, reading them through
// openat2 with RESOLVE_IN_ROOT: a symlink the sandbox planted resolves inside the sandbox, never on the host.
// Deleted paths become whiteout entries (".wh.<name>").
func writeDiffTar(w io.Writer, pid string, changed, deleted []string) (int, error) {
	root, err := unix.Open("/proc/"+pid+"/root", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(root)
	how := func(flags uint64) *unix.OpenHow {
		return &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS}
	}
	tw := tar.NewWriter(w)
	n := 0
	for _, p := range changed {
		dir, base := path.Split(p)
		if base == "" {
			continue
		}
		dfd, err := unix.Openat2(root, dir, how(unix.O_PATH|unix.O_DIRECTORY))
		if err != nil {
			continue // removed while we listed it
		}
		var st unix.Stat_t
		if err := unix.Fstatat(dfd, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			unix.Close(dfd)
			continue
		}
		hdr := &tar.Header{
			Name:    strings.TrimPrefix(p, "/"),
			Mode:    int64(st.Mode & 0o7777),
			Uid:     int(st.Uid),
			Gid:     int(st.Gid),
			ModTime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec),
			Format:  tar.FormatPAX,
		}
		var file *os.File
		var segs [][2]int64
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			hdr.Typeflag = tar.TypeDir
			hdr.Name += "/"
		case unix.S_IFLNK:
			buf := make([]byte, 4096)
			l, err := unix.Readlinkat(dfd, base, buf)
			if err != nil {
				unix.Close(dfd)
				continue
			}
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = string(buf[:l])
		case unix.S_IFREG:
			fd, err := unix.Openat2(dfd, base, how(unix.O_RDONLY|unix.O_NOFOLLOW))
			if err != nil {
				unix.Close(dfd)
				continue
			}
			file = os.NewFile(uintptr(fd), p)
			hdr.Typeflag = tar.TypeReg
			hdr.Size = st.Size
			// A sparse file carries only its data segments, so its holes stay holes (issue 543).
			if segs = fileSegments(fd, st.Size); sparse(segs, st.Size) {
				hdr.Size = sparseHeader(hdr, segs, st.Size)
			} else {
				segs = nil
			}
		default:
			unix.Close(dfd)
			continue // devices, sockets and pipes are not carried
		}
		unix.Close(dfd)
		if err := tw.WriteHeader(hdr); err != nil {
			if file != nil {
				file.Close()
			}
			return n, err
		}
		if file != nil && segs != nil {
			for _, sg := range segs {
				if _, err := io.CopyN(tw, io.NewSectionReader(file, sg[0], sg[1]), sg[1]); err != nil {
					file.Close()
					return n, fmt.Errorf("archive %s at offset %d: %w", p, sg[0], err)
				}
			}
			file.Close()
		} else if file != nil {
			// SEEK_DATA and SEEK_HOLE move the file offset, so start at byte zero.
			_, err := io.CopyN(tw, io.NewSectionReader(file, 0, hdr.Size), hdr.Size)
			file.Close()
			if err != nil {
				return n, fmt.Errorf("archive %s: %w", p, err)
			}
		}
		n++
	}
	for _, p := range deleted {
		dir, base := path.Split(p)
		if base == "" {
			continue
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     strings.TrimPrefix(dir, "/") + ".wh." + base,
			Typeflag: tar.TypeReg,
			Mode:     0o600,
			ModTime:  time.Unix(0, 0),
		}); err != nil {
			return n, err
		}
	}
	return n, tw.Close()
}
