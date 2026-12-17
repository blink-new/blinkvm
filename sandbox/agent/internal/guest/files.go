package guest

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
)

// defaultDir is the sandbox's working directory (SetDefaultDir): the directory the container started the guest in, which
// the guest then leaves (issue 1299). Empty: the guest's own.
var defaultDir string

// SetDefaultDir sets the sandbox's working directory, before the guest serves.
func SetDefaultDir(dir string) { defaultDir = dir }

// workDir is the sandbox's working directory: commands and relative paths without their own start there.
func workDir() string {
	if defaultDir != "" {
		return defaultDir
	}
	wd, _ := os.Getwd()
	return wd
}

// resolve turns a request path into an absolute one; relative paths are taken from the sandbox's working directory.
func resolve(p string) (string, error) {
	if p == "" {
		return "", errors.New("path is required")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(workDir(), p)
	}
	return filepath.Clean(p), nil
}

type entry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	Type    string    `json:"type"` // file, dir, symlink, other
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	ModTime time.Time `json:"modifiedAt"`
	Target  string    `json:"target,omitempty"`
}

func entryOf(path string, info fs.FileInfo) entry {
	t := "other"
	switch {
	case info.Mode().IsRegular():
		t = "file"
	case info.IsDir():
		t = "dir"
	case info.Mode()&fs.ModeSymlink != 0:
		t = "symlink"
	}
	e := entry{
		Name:    info.Name(),
		Path:    path,
		Type:    t,
		Size:    info.Size(),
		Mode:    "0" + strconv.FormatUint(uint64(info.Mode().Perm()), 8),
		ModTime: info.ModTime().UTC(),
	}
	if t == "symlink" {
		e.Target, _ = os.Readlink(path)
	}
	return e
}

func (s *Server) readFile(w http.ResponseWriter, r *http.Request) {
	p, err := resolve(r.URL.Query().Get("path"))
	if err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	f, err := os.Open(p)
	if err != nil {
		failErr(w, err)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		failErr(w, err)
		return
	}
	if info.IsDir() {
		fail(w, 400, "is_a_directory", p+" is a directory; use /files/list or /files/archive")
		return
	}
	w.Header().Set("content-type", "application/octet-stream")
	w.Header().Set("x-file-mode", "0"+strconv.FormatUint(uint64(info.Mode().Perm()), 8))
	// ServeContent handles Range and HEAD; files in /proc report size 0, so those are copied instead.
	if info.Size() == 0 && info.Mode().IsRegular() {
		if r.Method == http.MethodHead {
			return
		}
		_, _ = io.Copy(w, f)
		return
	}
	http.ServeContent(w, r, "", info.ModTime(), f)
}

func (s *Server) writeFile(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, err := resolve(q.Get("path"))
	if err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	mode := os.FileMode(0o644)
	if m := q.Get("mode"); m != "" {
		v, err := strconv.ParseUint(m, 8, 32)
		if err != nil {
			fail(w, 400, "bad_request", "mode must be octal, like 0755")
			return
		}
		mode = os.FileMode(v)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		failErr(w, err)
		return
	}
	// Write to a temporary file and rename, so readers never see a half-written file.
	tmp, err := os.CreateTemp(filepath.Dir(p), ".odr-upload-*")
	if err != nil {
		failErr(w, err)
		return
	}
	n, err := io.Copy(tmp, r.Body)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), mode)
	}
	if err == nil {
		if uid, gid, ok := ownerOf(q.Get("user")); ok {
			_ = os.Chown(tmp.Name(), uid, gid)
		}
		err = os.Rename(tmp.Name(), p)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		failErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"path": p, "size": n})
}

func ownerOf(name string) (int, int, bool) {
	cred, _, err := credential(name)
	if err != nil || cred == nil {
		return 0, 0, false
	}
	return int(cred.Uid), int(cred.Gid), true
}

func (s *Server) removeFile(w http.ResponseWriter, r *http.Request) {
	p, err := resolve(r.URL.Query().Get("path"))
	if err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	if p == "/" {
		fail(w, 400, "bad_request", "refusing to remove /")
		return
	}
	if _, err := os.Lstat(p); err != nil {
		failErr(w, err)
		return
	}
	if r.URL.Query().Get("recursive") == "1" || r.URL.Query().Get("recursive") == "true" {
		err = os.RemoveAll(p)
	} else {
		err = os.Remove(p)
	}
	if err != nil {
		failErr(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) listDir(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, err := resolve(q.Get("path"))
	if err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	depth := 1
	if d, err := strconv.Atoi(q.Get("depth")); err == nil && d > 0 {
		depth = d
	}
	if q.Get("recursive") == "1" || q.Get("recursive") == "true" {
		depth = 64
	}
	limit := 10000
	var out []entry
	base := strings.Count(p, string(filepath.Separator))
	err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == p {
				return err
			}
			return nil
		}
		if path == p {
			if !d.IsDir() {
				return errors.New(p + " is not a directory")
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		out = append(out, entryOf(path, info))
		if len(out) >= limit {
			return fs.SkipAll
		}
		if d.IsDir() && strings.Count(path, string(filepath.Separator))-base >= depth {
			return fs.SkipDir
		}
		return nil
	})
	if err != nil {
		failErr(w, err)
		return
	}
	if out == nil {
		out = []entry{}
	}
	writeJSON(w, 200, map[string]any{"path": p, "entries": out, "truncated": len(out) >= limit})
}

func (s *Server) stat(w http.ResponseWriter, r *http.Request) {
	p, err := resolve(r.URL.Query().Get("path"))
	if err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	info, err := os.Lstat(p)
	if err != nil {
		failErr(w, err)
		return
	}
	writeJSON(w, 200, entryOf(p, info))
}

func (s *Server) mkdir(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path    string `json:"path"`
		Parents *bool  `json:"parents"`
		Mode    string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	p, err := resolve(body.Path)
	if err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	mode := os.FileMode(0o755)
	if body.Mode != "" {
		if v, err := strconv.ParseUint(body.Mode, 8, 32); err == nil {
			mode = os.FileMode(v)
		}
	}
	if body.Parents == nil || *body.Parents {
		err = os.MkdirAll(p, mode)
	} else {
		err = os.Mkdir(p, mode)
	}
	if err != nil {
		failErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"path": p})
}

func (s *Server) move(w http.ResponseWriter, r *http.Request) {
	var body struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	from, err := resolve(body.From)
	if err == nil {
		var to string
		to, err = resolve(body.To)
		if err == nil {
			_ = os.MkdirAll(filepath.Dir(to), 0o755)
			err = os.Rename(from, to)
			if err == nil {
				writeJSON(w, 200, map[string]any{"path": to})
				return
			}
		}
	}
	failErr(w, err)
}

// watch streams file changes under a path as NDJSON, until the client disconnects.
func (s *Server) watch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, err := resolve(q.Get("path"))
	if err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	recursive := q.Get("recursive") == "1" || q.Get("recursive") == "true"
	wt, err := fsnotify.NewWatcher()
	if err != nil {
		fail(w, 500, "watch_failed", err.Error())
		return
	}
	defer wt.Close()
	const maxDirs = 8192
	dirs := 0
	add := func(root string) {
		if !recursive {
			if err := wt.Add(root); err == nil {
				dirs++
			}
			return
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			if dirs >= maxDirs {
				return fs.SkipAll
			}
			name := d.Name()
			if path != root && (name == "node_modules" || name == ".git") {
				return fs.SkipDir
			}
			if wt.Add(path) == nil {
				dirs++
			}
			return nil
		})
	}
	if _, err := os.Stat(p); err != nil {
		failErr(w, err)
		return
	}
	add(p)
	w.Header().Set("content-type", "application/x-ndjson")
	w.Header().Set("cache-control", "no-store")
	w.WriteHeader(200)
	fl, _ := w.(http.Flusher)
	ready, _ := json.Marshal(map[string]any{"type": "ready", "path": p, "watching": dirs})
	_, _ = w.Write(append(ready, '\n'))
	if fl != nil {
		fl.Flush()
	}
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			if _, err := w.Write([]byte("{\"type\":\"ping\"}\n")); err != nil {
				return
			}
		case err := <-wt.Errors:
			b, _ := json.Marshal(map[string]any{"type": "error", "message": err.Error()})
			_, _ = w.Write(append(b, '\n'))
		case ev := <-wt.Events:
			kind := "write"
			switch {
			case ev.Has(fsnotify.Create):
				kind = "create"
				if recursive {
					if info, err := os.Stat(ev.Name); err == nil && info.IsDir() {
						add(ev.Name)
					}
				}
			case ev.Has(fsnotify.Remove):
				kind = "remove"
			case ev.Has(fsnotify.Rename):
				kind = "rename"
			case ev.Has(fsnotify.Chmod):
				kind = "chmod"
			}
			b, _ := json.Marshal(map[string]any{"type": kind, "path": ev.Name})
			if _, err := w.Write(append(b, '\n')); err != nil {
				return
			}
		}
		if fl != nil {
			fl.Flush()
		}
	}
}

// archiveDown streams a directory as a gzipped tar.
func (s *Server) archiveDown(w http.ResponseWriter, r *http.Request) {
	p, err := resolve(r.URL.Query().Get("path"))
	if err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	if _, err := os.Stat(p); err != nil {
		failErr(w, err)
		return
	}
	w.Header().Set("content-type", "application/gzip")
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	_ = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		link := ""
		if info.Mode()&fs.ModeSymlink != 0 {
			link, _ = os.Readlink(path)
		}
		hdr, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(p, path)
		if rel == "." {
			return nil
		}
		hdr.Name = filepath.ToSlash(rel)
		if info.IsDir() {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			f, err := os.Open(path)
			if err != nil {
				return nil
			}
			_, err = io.Copy(tw, f)
			f.Close()
			return err
		}
		return nil
	})
	_ = tw.Close()
	_ = gz.Close()
}

// archiveUp extracts a gzipped tar (or a plain tar with ?gzip=0) into a directory.
func (s *Server) archiveUp(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, err := resolve(q.Get("path"))
	if err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	if err := os.MkdirAll(p, 0o755); err != nil {
		failErr(w, err)
		return
	}
	var src io.Reader = r.Body
	if q.Get("gzip") != "0" {
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			fail(w, 400, "bad_request", "body is not gzip: "+err.Error())
			return
		}
		src = gz
	}
	n, err := ExtractTar(src, p, nil)
	if err != nil {
		fail(w, 400, "extract_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"path": p, "files": n})
}

// ExtractTar writes a tar stream under root, refusing entries that would land outside it. `deleted`, if set, is called
// for whiteout entries (".wh.<name>"), which remove a path instead of writing one.
func ExtractTar(src io.Reader, root string, deleted func(string)) (int, error) {
	return extractTar(src, root, deleted, nil)
}

// SparseMapKey and SparseSizeKey are the PAX records of a sparse file in a snapshot archive: its data segments as
// "offset:length,..." and its apparent size. The entry carries only the data; holes stay holes (issue 543).
const (
	SparseMapKey  = "ODR.sparse.map"
	SparseSizeKey = "ODR.sparse.size"
)

// ExtractRestore extracts a snapshot archive at root as a restore does: an entry that cannot be written is reported
// to skip and the rest go on, a file or link that replaced a directory of the image replaces it, and sparse files are
// written sparse.
func ExtractRestore(src io.Reader, root string, deleted func(string), skip func(string, error)) (int, error) {
	if skip == nil {
		skip = func(string, error) {}
	}
	return extractTar(src, root, deleted, skip)
}

// extractTar is ExtractTar; with skip set (a restore), an entry that cannot be written is reported to skip and the
// rest go on, and a file or link replaces a directory in its way.
func extractTar(src io.Reader, root string, deleted func(string), skip func(string, error)) (int, error) {
	tr := tar.NewReader(src)
	n := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		name := filepath.Clean("/" + hdr.Name)
		target := filepath.Join(root, name)
		if target != root && !strings.HasPrefix(target, strings.TrimSuffix(root, "/")+"/") {
			return n, errors.New("entry escapes the target: " + hdr.Name)
		}
		if base := filepath.Base(name); strings.HasPrefix(base, ".wh.") {
			victim := filepath.Join(filepath.Dir(target), strings.TrimPrefix(base, ".wh."))
			_ = os.RemoveAll(victim)
			if deleted != nil {
				deleted(victim)
			}
			continue
		}
		mode := os.FileMode(hdr.Mode).Perm()
		// A restore: a file or a link that replaced a directory of the image replaces it (the overlay writes no
		// whiteout for a directory hidden behind a file).
		if skip != nil && hdr.Typeflag != tar.TypeDir {
			if fi, err := os.Lstat(target); err == nil && fi.IsDir() {
				_ = os.RemoveAll(target)
			}
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, mode|0o700); err != nil {
				if skip != nil {
					skip(target, err)
					continue
				}
				return n, err
			}
			_ = os.Chmod(target, mode)
		case tar.TypeReg:
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			_ = os.Remove(target)
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				if skip != nil {
					skip(target, err)
					continue
				}
				return n, err
			}
			if err := writeEntry(f, tr, hdr); err != nil {
				f.Close()
				return n, err
			}
			f.Close()
			_ = os.Chmod(target, mode)
		case tar.TypeSymlink:
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			_ = os.RemoveAll(target)
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				if skip != nil {
					skip(target, err)
					continue
				}
				return n, err
			}
		case tar.TypeLink:
			src := filepath.Join(root, filepath.Clean("/"+hdr.Linkname))
			_ = os.Remove(target)
			if err := os.Link(src, target); err != nil {
				return n, err
			}
		default:
			continue
		}
		_ = os.Lchown(target, hdr.Uid, hdr.Gid)
		if hdr.Typeflag != tar.TypeSymlink {
			_ = os.Chtimes(target, hdr.ModTime, hdr.ModTime)
		}
		n++
	}
}

// writeEntry writes a regular entry's data: as it comes, or, for a sparse file, each data segment at its offset after
// sizing the file, so its holes stay holes and the time follows its data, not its apparent size.
func writeEntry(f *os.File, tr io.Reader, hdr *tar.Header) error {
	m, ok := hdr.PAXRecords[SparseMapKey]
	if !ok {
		_, err := io.Copy(f, tr)
		return err
	}
	size, err := strconv.ParseInt(hdr.PAXRecords[SparseSizeKey], 10, 64)
	if err != nil || size < 0 {
		return fmt.Errorf("%s: bad sparse size", hdr.Name)
	}
	if err := f.Truncate(size); err != nil {
		return err
	}
	for _, seg := range strings.Split(m, ",") {
		if seg == "" {
			continue
		}
		off, length, ok := strings.Cut(seg, ":")
		o, err1 := strconv.ParseInt(off, 10, 64)
		l, err2 := strconv.ParseInt(length, 10, 64)
		if !ok || err1 != nil || err2 != nil || o < 0 || l < 0 || o+l > size {
			return fmt.Errorf("%s: bad sparse segment %q", hdr.Name, seg)
		}
		if _, err := f.Seek(o, io.SeekStart); err != nil {
			return err
		}
		if _, err := io.CopyN(f, tr, l); err != nil {
			return err
		}
	}
	return nil
}
