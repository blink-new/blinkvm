package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/term"
)

// remote splits "<id>:<path>"; ok is false for a local path.
func remote(s string) (id, path string, ok bool) {
	if !strings.HasPrefix(s, "sbx_") {
		return "", "", false
	}
	id, path, ok = strings.Cut(s, ":")
	return id, path, ok && path != ""
}

func cp(g globals, c *Client, args []string) error {
	pos, _, err := parse(flag.NewFlagSet("cp", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	if err := need(pos, 2, "cp <src> <dst>   (one side is <id>:<path>)"); err != nil {
		return err
	}
	src, dst := pos[0], pos[1]
	sid, spath, sRemote := remote(src)
	did, dpath, dRemote := remote(dst)
	result := map[string]any{}
	switch {
	case !sRemote && dRemote:
		info, err := os.Stat(src)
		if err != nil {
			return err
		}
		if info.IsDir() {
			pr, pw := io.Pipe()
			go func() { pw.CloseWithError(writeTarGz(pw, src)) }()
			var v map[string]any
			if err := c.json("PUT", "/v1/sandboxes/"+did+"/files/archive", url.Values{"path": {dpath}}, pr, &v); err != nil {
				return err
			}
			result = v
		} else {
			f, err := os.Open(src)
			if err != nil {
				return err
			}
			defer f.Close()
			mode := fmt.Sprintf("%#o", info.Mode().Perm())
			var v map[string]any
			if err := c.json("PUT", "/v1/sandboxes/"+did+"/files", url.Values{"path": {dpath}, "mode": {mode}}, f, &v); err != nil {
				return err
			}
			result = v
		}
	case sRemote && !dRemote:
		var st map[string]any
		if err := c.json("GET", "/v1/sandboxes/"+sid+"/files/stat", url.Values{"path": {spath}}, nil, &st); err != nil {
			return err
		}
		if st["type"] == "dir" {
			res, err := c.do("GET", "/v1/sandboxes/"+sid+"/files/archive", url.Values{"path": {spath}}, nil, "")
			if err != nil {
				return err
			}
			defer res.Body.Close()
			n, err := extractTarGz(res.Body, dst)
			if err != nil {
				return err
			}
			result = map[string]any{"path": dst, "files": n}
		} else {
			res, err := c.do("GET", "/v1/sandboxes/"+sid+"/files", url.Values{"path": {spath}}, nil, "")
			if err != nil {
				return err
			}
			defer res.Body.Close()
			if info, err := os.Stat(dst); err == nil && info.IsDir() {
				dst = filepath.Join(dst, filepath.Base(spath))
			}
			f, err := os.Create(dst)
			if err != nil {
				return err
			}
			n, err := io.Copy(f, res.Body)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
			result = map[string]any{"path": dst, "size": n}
		}
	default:
		return usageErr("cp copies between this machine and a sandbox: one side must be <id>:<path>")
	}
	if g.json {
		printJSON(result)
	}
	return nil
}

func writeTarGz(w io.Writer, root string) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		link := ""
		if info.Mode()&fs.ModeSymlink != 0 {
			link, _ = os.Readlink(path)
		}
		hdr, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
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
				return err
			}
			_, err = io.Copy(tw, f)
			f.Close()
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// extractTarGz unpacks into dir, refusing entries and symlinks that would land outside it.
func extractTarGz(r io.Reader, dir string) (int, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, err
	}
	tr := tar.NewReader(gz)
	root, _ := filepath.Abs(dir)
	n := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		target := filepath.Join(root, filepath.Clean("/"+hdr.Name))
		if target != root && !strings.HasPrefix(target, root+string(filepath.Separator)) {
			return n, errors.New("archive entry escapes the target: " + hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return n, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return n, err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode).Perm())
			if err != nil {
				return n, err
			}
			_, err = io.Copy(f, tr)
			f.Close()
			if err != nil {
				return n, err
			}
			n++
		case tar.TypeSymlink:
			resolved := filepath.Join(filepath.Dir(target), hdr.Linkname)
			if filepath.IsAbs(hdr.Linkname) || !strings.HasPrefix(resolved, root) {
				continue // links out of the copied tree are skipped
			}
			_ = os.Symlink(hdr.Linkname, target)
		}
	}
}

func templates(g globals, c *Client, args []string) error {
	if len(args) == 0 {
		return usageErr("usage: " + cliName + " templates build|ls|rm|logs")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("templates", flag.ContinueOnError)
	file := fs.String("f", "", "")
	ctxDir := fs.String("context", "", "")
	noWait := fs.Bool("no-wait", false, "")
	pos, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	switch sub {
	case "ls", "list":
		var v any
		if err := c.json("GET", "/v1/templates", nil, nil, &v); err != nil {
			return err
		}
		printJSON(v)
		return nil
	case "rm", "delete", "logs":
		if err := need(pos, 1, "templates "+sub+" <name>"); err != nil {
			return err
		}
		method, path := "DELETE", "/v1/templates/"+pos[0]
		if sub == "logs" {
			method, path = "GET", path+"/logs"
		}
		var v map[string]any
		if err := c.json(method, path, nil, nil, &v); err != nil {
			return err
		}
		if sub == "logs" && !g.json {
			for _, l := range v["logs"].([]any) {
				fmt.Println(l)
			}
			return nil
		}
		printJSON(v)
		return nil
	case "build":
		if err := need(pos, 1, "templates build <name> (-f Dockerfile | --context DIR [-f path])"); err != nil {
			return err
		}
		name := pos[0]
		body := map[string]any{"name": name}
		if *ctxDir != "" {
			var up map[string]any
			if err := c.json("POST", "/v1/templates/uploads", nil, map[string]any{}, &up); err != nil {
				return err
			}
			pr, pw := io.Pipe()
			go func() { pw.CloseWithError(writeTarGz(pw, *ctxDir)) }()
			// S3 needs a length for a presigned PUT, so the context is buffered in a temporary file.
			tmp, err := os.CreateTemp("", "blink-context-*.tar.gz")
			if err != nil {
				return err
			}
			defer os.Remove(tmp.Name())
			size, err := io.Copy(tmp, pr)
			if err != nil {
				return err
			}
			_, _ = tmp.Seek(0, io.SeekStart)
			req, _ := http.NewRequest("PUT", fmt.Sprint(up["url"]), tmp)
			req.ContentLength = size
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				return err
			}
			res.Body.Close()
			if res.StatusCode >= 300 {
				return fmt.Errorf("context upload: HTTP %d", res.StatusCode)
			}
			body["contextUploadId"] = up["uploadId"]
			if *file != "" {
				body["dockerfilePath"] = *file
			}
		} else {
			if *file == "" {
				return usageErr("templates build needs -f Dockerfile or --context DIR")
			}
			b, err := os.ReadFile(*file)
			if err != nil {
				return err
			}
			body["dockerfile"] = string(b)
		}
		var t map[string]any
		if err := c.json("POST", "/v1/templates", nil, body, &t); err != nil {
			return err
		}
		for !*noWait && t["status"] == "building" {
			time.Sleep(3 * time.Second)
			if err := c.json("GET", "/v1/templates/"+name, nil, nil, &t); err != nil {
				return err
			}
			if !g.json {
				fmt.Fprint(os.Stderr, ".")
			}
		}
		if !g.json {
			fmt.Fprintln(os.Stderr)
		}
		if g.json {
			printJSON(t)
		} else {
			fmt.Printf("template %s: %v\n", name, t["status"])
		}
		if t["status"] == "failed" {
			return fmt.Errorf("build failed: %v (%s templates logs %s)", t["error"], cliName, name)
		}
		return nil
	}
	return usageErr("usage: " + cliName + " templates build|ls|rm|logs")
}

func models(g globals, c *Client, args []string) error {
	if len(args) == 0 {
		return usageErr("usage: " + cliName + " models upload <name> <file>... | ls | rm <name>")
	}
	sub, pos := args[0], args[1:]
	switch sub {
	case "ls", "list":
		var v any
		if err := c.json("GET", "/v1/models", nil, nil, &v); err != nil {
			return err
		}
		printJSON(v)
		return nil
	case "rm", "delete":
		if err := need(pos, 1, "models rm <name>"); err != nil {
			return err
		}
		var v any
		if err := c.json("DELETE", "/v1/models/"+pos[0], nil, nil, &v); err != nil {
			return err
		}
		printJSON(v)
		return nil
	case "upload":
		if err := need(pos, 2, "models upload <name> <file>..."); err != nil {
			return err
		}
		for _, path := range pos[1:] {
			var up map[string]any
			if err := c.json("POST", "/v1/models/"+pos[0]+"/files", url.Values{"path": {filepath.Base(path)}}, map[string]any{}, &up); err != nil {
				return err
			}
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			info, _ := f.Stat()
			req, _ := http.NewRequest("PUT", fmt.Sprint(up["url"]), f)
			req.ContentLength = info.Size()
			res, err := http.DefaultClient.Do(req)
			f.Close()
			if err != nil {
				return err
			}
			res.Body.Close()
			if res.StatusCode >= 300 {
				return fmt.Errorf("%s: upload HTTP %d", path, res.StatusCode)
			}
			if !g.json {
				fmt.Printf("uploaded %s (%d bytes)\n", path, info.Size())
			}
		}
		return nil
	}
	return usageErr("usage: " + cliName + " models upload|ls|rm")
}

// dialShell opens a sandbox's terminal: its options in the URL's query, the key in the Authorization header and never
// in the URL, which is what proxies and request logs keep.
func dialShell(ctx context.Context, c *Client, id, cmd string, cols, rows int) (*websocket.Conn, error) {
	q := url.Values{"cols": {fmt.Sprint(cols)}, "rows": {fmt.Sprint(rows)}}
	if cmd != "" {
		q.Set("cmd", cmd)
	}
	u := strings.Replace(c.URL, "http", "ws", 1) + "/v1/sandboxes/" + id + "/pty?" + q.Encode()
	ws, _, err := websocket.Dial(ctx, u, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + c.Token}},
	})
	return ws, err
}

// shell opens an interactive terminal in a sandbox.
func shell(c *Client, args []string) error {
	fs := flag.NewFlagSet("shell", flag.ContinueOnError)
	cmd := fs.String("cmd", "", "")
	pos, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	id, _, err := takeID(pos)
	if err != nil {
		return err
	}
	fd := int(os.Stdin.Fd())
	cols, rows := 120, 32
	if w, h, err := term.GetSize(int(os.Stdout.Fd())); err == nil {
		cols, rows = w, h
	}
	ctx := context.Background()
	ws, err := dialShell(ctx, c, id, *cmd, cols, rows)
	if err != nil {
		return errors.New(c.maskError(err.Error()))
	}
	defer ws.CloseNow()
	ws.SetReadLimit(16 << 20)
	if term.IsTerminal(fd) {
		old, err := term.MakeRaw(fd)
		if err == nil {
			defer term.Restore(fd, old)
		}
	}
	watchResize(func(w, h int) {
		b, _ := json.Marshal(map[string]any{"type": "resize", "cols": w, "rows": h})
		_ = ws.Write(ctx, websocket.MessageText, b)
	})
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 && ws.Write(ctx, websocket.MessageBinary, buf[:n]) != nil {
				return
			}
			if err != nil {
				return
			}
		}
	}()
	outW := c.masker().newWriter(os.Stdout)
	defer outW.Flush()
	for {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			return nil
		}
		if typ == websocket.MessageBinary {
			_, _ = outW.Write(data)
			continue
		}
		var m struct {
			Type     string `json:"type"`
			ExitCode int    `json:"exitCode"`
		}
		if json.Unmarshal(data, &m) == nil && m.Type == "exit" {
			if m.ExitCode != 0 {
				return exitCode(m.ExitCode)
			}
			return nil
		}
	}
}
