package host

import (
	"archive/tar"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/sandbox/agent/internal/guest"
)

// A disk kept by the hard end (issue 543) holds the old container's overlay upper directory: exactly what the sandbox
// changed against its image. upperDiffTar turns it into the archive a snapshot makes (the format writeDiffTar writes
// from `docker diff`), so a kept disk restores through the same path as an archive, into a fresh container on the
// current agent and the same image digest. The overlay's own markers are read as what they mean:
//   - a whiteout (a 0/0 character device, or an empty file marked trusted.overlay.whiteout) is a delete:
//     ".wh.<name>";
//   - an opaque directory (trusted.overlay.opaque "y") replaces the image's directory: ".wh.<name>" first, which
//     removes the image's copy, then the directory and its own entries.
//
// Only the trusted.overlay.* attributes are the overlay's: the sandbox's overlay is mounted without userxattr, so
// user.overlay.* attributes are the sandbox's own data (a container store inside the sandbox writes them) and are
// carried as files. A path the overlay marked as a redirect or a metadata-only copy (redirect_dir, metacopy) cannot be
// rebuilt file by file, so the walk refuses it by name rather than restore it wrong. A sparse file is carried as its
// data segments (guest.SparseMapKey), so its holes stay holes.

// upperEntry is what the walk needs to know about one path in the upper directory.
type upperEntry struct {
	Mode    os.FileMode // type bits and permissions, as os.FileMode
	Rdev    uint64      // device number, for character devices
	UID     int
	GID     int
	Size    int64
	ModTime time.Time
}

// upperFS reads the upper directory. The real one (upperdiff_linux.go) never follows a symlink; tests use a fake.
type upperFS interface {
	Lstat(p string) (upperEntry, error)
	ReadDir(p string) ([]string, error)
	// Getxattr returns an extended attribute's value and whether the path has it at all.
	Getxattr(p, name string) (string, bool)
	Readlink(p string) (string, error)
	Open(p string) (io.ReadCloser, error)
	// Segments lists a regular file's data as [offset, length] pairs; one segment covering the file when it has no
	// holes (or the filesystem cannot tell).
	Segments(p string, size int64) ([][2]int64, error)
	// ReadAt opens length bytes of a file from offset.
	ReadAt(p string, offset, length int64) (io.ReadCloser, error)
}

func isWhiteout(fs upperFS, p string, e upperEntry) bool {
	if e.Mode&os.ModeCharDevice != 0 && e.Mode&os.ModeDevice != 0 && e.Rdev == 0 {
		return true
	}
	if e.Mode.IsRegular() && e.Size == 0 {
		_, ok := fs.Getxattr(p, "trusted.overlay.whiteout")
		return ok
	}
	return false
}

func isOpaque(fs upperFS, p string) bool {
	v, _ := fs.Getxattr(p, "trusted.overlay.opaque")
	return v == "y"
}

// unrestorable names a path the overlay wrote with redirect_dir or metacopy, or "".
func unrestorable(fs upperFS, p string) string {
	for _, k := range []string{"trusted.overlay.redirect", "trusted.overlay.metacopy"} {
		if _, ok := fs.Getxattr(p, k); ok {
			return k
		}
	}
	return ""
}

// upperChange is one path of the walk: a change, a delete (whiteout), or an opaque directory (a delete, then a change).
type upperChange struct {
	Path    string // in the sandbox, from "/"
	Deleted bool
	Opaque  bool
}

// upperChanges walks the upper directory at root in a fixed order (sorted, parents before children) and lists what
// the sandbox changed, leaving out what a snapshot never carries (snapshotExcluded) and the container's mounts.
func upperChanges(fs upperFS, root string, mounts []string) ([]upperChange, error) {
	var out []upperChange
	var walk func(rel string) error
	walk = func(rel string) error {
		names, err := fs.ReadDir(path.Join(root, rel))
		if err != nil {
			return err
		}
		sort.Strings(names)
		for _, name := range names {
			p := path.Join(rel, name)
			if snapshotExcluded(p) || under(p, mounts) {
				continue
			}
			full := path.Join(root, p)
			e, err := fs.Lstat(full)
			if err != nil {
				return err
			}
			if k := unrestorable(fs, full); k != "" {
				return fmt.Errorf("%s carries %s: the overlay used redirect_dir or metacopy, which a restore cannot rebuild", p, k)
			}
			if isWhiteout(fs, full, e) {
				out = append(out, upperChange{Path: p, Deleted: true})
				continue
			}
			if e.Mode.IsDir() {
				out = append(out, upperChange{Path: p, Opaque: isOpaque(fs, full)})
				if err := walk(p); err != nil {
					return err
				}
				continue
			}
			out = append(out, upperChange{Path: p})
		}
		return nil
	}
	if err := walk("/"); err != nil {
		return nil, err
	}
	return out, nil
}

// upperDiffTar writes the upper directory at root as a snapshot archive (uncompressed tar) and returns how many entries
// it wrote and how many paths it deletes.
func upperDiffTar(w io.Writer, fs upperFS, root string, mounts []string) (files, deleted int, err error) {
	changes, err := upperChanges(fs, root, mounts)
	if err != nil {
		return 0, 0, err
	}
	tw := tar.NewWriter(w)
	whiteout := func(p string) error {
		dir, base := path.Split(p)
		return tw.WriteHeader(&tar.Header{
			Name:     strings.TrimPrefix(dir, "/") + ".wh." + base,
			Typeflag: tar.TypeReg,
			Mode:     0o600,
			ModTime:  time.Unix(0, 0),
		})
	}
	for _, c := range changes {
		if c.Deleted || c.Opaque {
			if err := whiteout(c.Path); err != nil {
				return files, deleted, err
			}
			deleted++
			if c.Deleted {
				continue
			}
		}
		full := path.Join(root, c.Path)
		e, err := fs.Lstat(full)
		if err != nil {
			return files, deleted, err
		}
		hdr := &tar.Header{
			Name:    strings.TrimPrefix(c.Path, "/"),
			Mode:    tarMode(e.Mode),
			Uid:     e.UID,
			Gid:     e.GID,
			ModTime: e.ModTime,
			Format:  tar.FormatPAX,
		}
		var body io.ReadCloser
		var segs [][2]int64
		switch {
		case e.Mode.IsDir():
			hdr.Typeflag = tar.TypeDir
			hdr.Name += "/"
		case e.Mode&os.ModeSymlink != 0:
			target, err := fs.Readlink(full)
			if err != nil {
				return files, deleted, err
			}
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = target
		case e.Mode.IsRegular():
			hdr.Typeflag = tar.TypeReg
			hdr.Size = e.Size
			if segs, err = fs.Segments(full, e.Size); err != nil {
				return files, deleted, err
			}
			if sparse(segs, e.Size) {
				hdr.Size = sparseHeader(hdr, segs, e.Size)
			} else if body, err = fs.Open(full); err != nil {
				return files, deleted, err
			}
		default:
			continue // devices, sockets and pipes are not carried, as in an archive
		}
		if err := tw.WriteHeader(hdr); err != nil {
			if body != nil {
				body.Close()
			}
			return files, deleted, err
		}
		if body != nil {
			n, err := io.CopyN(tw, body, hdr.Size)
			body.Close()
			if err != nil {
				return files, deleted, fmt.Errorf("%s: %d of %d bytes: %w", c.Path, n, hdr.Size, err)
			}
		} else if hdr.PAXRecords[guest.SparseMapKey] != "" {
			for _, sg := range segs {
				r, err := fs.ReadAt(full, sg[0], sg[1])
				if err != nil {
					return files, deleted, err
				}
				_, err = io.CopyN(tw, r, sg[1])
				r.Close()
				if err != nil {
					return files, deleted, fmt.Errorf("%s: segment at %d: %w", c.Path, sg[0], err)
				}
			}
		}
		files++
	}
	return files, deleted, tw.Close()
}

// sparse says whether a file's data segments leave holes worth skipping.
func sparse(segs [][2]int64, size int64) bool {
	var data int64
	for _, s := range segs {
		data += s[1]
	}
	return size > 0 && data < size
}

// sparseHeader marks a header as a sparse file of apparent size `size` whose entry carries only `segs`, and returns
// the entry's size (the data's).
func sparseHeader(hdr *tar.Header, segs [][2]int64, size int64) int64 {
	parts := make([]string, 0, len(segs))
	var data int64
	for _, s := range segs {
		parts = append(parts, strconv.FormatInt(s[0], 10)+":"+strconv.FormatInt(s[1], 10))
		data += s[1]
	}
	hdr.PAXRecords = map[string]string{
		guest.SparseMapKey:  strings.Join(parts, ","),
		guest.SparseSizeKey: strconv.FormatInt(size, 10),
	}
	return data
}

// tarMode is a file's permission bits with setuid, setgid and sticky, as tar headers carry them.
func tarMode(m os.FileMode) int64 {
	mode := int64(m.Perm())
	if m&os.ModeSetuid != 0 {
		mode |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		mode |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		mode |= 0o1000
	}
	return mode
}
