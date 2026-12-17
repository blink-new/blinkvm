package main

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// defaultPushDir is where push and `run --push` put a folder when --to is left out. The default image sets no working
// directory (commands start in /), and unpacking a project over / could replace system paths, so files go here and
// `run` starts the command here.
const defaultPushDir = "/work"

// pushFiles lists the files to send from dir, relative to it. In a git work tree it is `git ls-files -co
// --exclude-standard` (tracked plus untracked files that are not ignored); otherwise every file except .git and
// node_modules folders.
func pushFiles(dir string) ([]string, error) {
	if files, ok := gitFiles(dir); ok {
		return files, nil
	}
	var out []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != dir && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, path)
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	return out, err
}

func gitFiles(dir string) ([]string, bool) {
	if _, err := exec.LookPath("git"); err != nil {
		return nil, false
	}
	inside, err := exec.Command("git", "-C", dir, "rev-parse", "--is-inside-work-tree").Output()
	if err != nil || strings.TrimSpace(string(inside)) != "true" {
		return nil, false
	}
	raw, err := exec.Command("git", "-C", dir, "ls-files", "-co", "--exclude-standard", "-z").Output()
	if err != nil {
		return nil, false
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range strings.Split(string(raw), "\x00") {
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	sort.Strings(out)
	return out, true
}

// archiveStats counts what an archive held.
type archiveStats struct {
	Files int
	Bytes int64
}

// writePushArchive writes dir's push files as a tar.gz. Modes (and so executable bits) and symlinks are kept; owners
// are cleared so the files belong to the sandbox user. A listed path that no longer exists (deleted but still tracked)
// is skipped, and a listed folder (a git submodule) is sent whole, minus .git and node_modules.
func writePushArchive(w io.Writer, dir string) (archiveStats, error) {
	var st archiveStats
	files, err := pushFiles(dir)
	if err != nil {
		return st, err
	}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	add := func(rel string) error {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.IsDir() {
			sub, err := pushFiles(path)
			if err != nil {
				return err
			}
			for _, f := range sub {
				if err := addFile(tw, filepath.Join(path, filepath.FromSlash(f)), rel+"/"+f, &st); err != nil {
					return err
				}
			}
			return nil
		}
		return addFile(tw, path, rel, &st)
	}
	for _, rel := range files {
		if err := add(rel); err != nil {
			return st, err
		}
	}
	if err := tw.Close(); err != nil {
		return st, err
	}
	return st, gz.Close()
}

func addFile(tw *tar.Writer, path, name string, st *archiveStats) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0 {
		return nil // sockets, devices and folders are not sent
	}
	link := ""
	if info.Mode()&fs.ModeSymlink != 0 {
		if link, err = os.Readlink(path); err != nil {
			return err
		}
	}
	hdr, err := tar.FileInfoHeader(info, link)
	if err != nil {
		return err
	}
	hdr.Name = filepath.ToSlash(name)
	hdr.Uid, hdr.Gid, hdr.Uname, hdr.Gname = 0, 0, "", ""
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	st.Files++
	if !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := io.Copy(tw, f)
	st.Bytes += n
	return err
}

// pushDir uploads dir into the sandbox at to, streaming the archive as it is built.
func pushDir(c *Client, id, dir, to string) (map[string]any, archiveStats, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, archiveStats{}, err
	}
	if !info.IsDir() {
		return nil, archiveStats{}, usageErr(dir + " is not a folder; use `" + cliName + " cp` for a single file")
	}
	pr, pw := io.Pipe()
	done := make(chan archiveStats, 1)
	go func() {
		st, err := writePushArchive(pw, dir)
		pw.CloseWithError(err)
		done <- st
	}()
	var v map[string]any
	err = c.json("PUT", "/v1/sandboxes/"+id+"/files/archive", url.Values{"path": {to}}, pr, &v)
	_ = pr.Close()
	return v, <-done, err
}

func pushCmd(g globals, c *Client, args []string) error {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	to := fs.String("to", defaultPushDir, "")
	pos, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	id, pos, err := takeID(pos)
	if err != nil {
		return err
	}
	dir := "."
	if len(pos) > 0 {
		dir = pos[0]
	}
	v, st, err := pushDir(c, id, dir, *to)
	if err != nil {
		return err
	}
	if g.json {
		printJSON(v)
		return nil
	}
	fmt.Fprintf(os.Stderr, "pushed %s (%s) to %s:%s\n", plural(st.Files, "file"), humanBytes(st.Bytes), id, *to)
	return nil
}

func pullCmd(g globals, c *Client, args []string) error {
	pos, _, err := parse(flag.NewFlagSet("pull", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	id, pos, err := takeID(pos)
	if err != nil {
		return err
	}
	if len(pos) < 1 {
		return usageErr("usage: " + cliName + " pull [id] PATH [DIR]")
	}
	path := pos[0]
	dir := pullTarget(path)
	if len(pos) > 1 {
		dir = pos[1]
	}
	var st map[string]any
	if err := c.json("GET", "/v1/sandboxes/"+id+"/files/stat", url.Values{"path": {path}}, nil, &st); err != nil {
		return err
	}
	result := map[string]any{"path": dir}
	if st["type"] == "dir" {
		res, err := c.do("GET", "/v1/sandboxes/"+id+"/files/archive", url.Values{"path": {path}}, nil, "")
		if err != nil {
			return err
		}
		defer res.Body.Close()
		n, err := extractTarGz(res.Body, dir)
		if err != nil {
			return err
		}
		result["files"] = n
	} else {
		res, err := c.do("GET", "/v1/sandboxes/"+id+"/files", url.Values{"path": {path}}, nil, "")
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			dir = filepath.Join(dir, filepath.Base(path))
		}
		f, err := os.Create(dir)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, res.Body)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		result["path"], result["files"] = dir, 1
	}
	if g.json {
		printJSON(result)
		return nil
	}
	n, _ := result["files"].(int)
	fmt.Fprintf(os.Stderr, "pulled %s from %s:%s to %s\n", plural(n, "file"), id, path, result["path"])
	return nil
}

// pullTarget is where pull writes when DIR is left out: a folder named after the remote path, in the current folder.
func pullTarget(remotePath string) string {
	base := filepath.Base(strings.TrimRight(remotePath, "/"))
	if base == "" || base == "." || base == "/" || base == string(filepath.Separator) {
		return "."
	}
	return base
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
