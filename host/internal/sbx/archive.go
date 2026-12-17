package sbx

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
)

// File watches and archives over the mux, in the relay's shapes: fs.watch as NDJSON (a "ready" line first), and
// directories as gzipped tar both ways through the image's tar (fs.archive.read, fs.archive.write).

// maxStderr is how much of tar's standard error the host keeps: the last 64 KB, where its final error is.
const maxStderr = 64 << 10

func tailOf(b []byte) []byte {
	if len(b) > maxStderr {
		return append([]byte(nil), b[len(b)-maxStderr:]...)
	}
	return b
}

func (s *Server) archiveRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/sandboxes/{id}/files/watch", s.guard("read", true, s.watch))
	mux.HandleFunc("GET /v1/sandboxes/{id}/files/archive", s.guard("read", true, s.archiveDown))
	mux.HandleFunc("PUT /v1/sandboxes/{id}/files/archive", s.guard("write", true, s.archiveUp))
}

func (s *Server) watch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, ok := guestPath(w, q.Get("path"))
	if !ok {
		return
	}
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	ctx := r.Context()
	st, err := mc.Open("fs.watch", map[string]any{"path": p, "recursive": truthy(q.Get("recursive"))}, nil, false)
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	// Watching ends when the client goes away.
	defer st.Abort()
	if _, err := st.Reply(ctx); err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	// Every field sent is masked for the sandbox's values from `secrets`, as the relay masks its watch events (issue
	// 1214): the paths of events, the watched path and the guest's errors, which name paths too.
	red := s.M.Redactor(r.PathValue("id"))
	lines := &lineMask{src: red}
	ready, _ := json.Marshal(map[string]any{"type": "ready", "path": red().String(p)})
	_, _ = w.Write(append(ready, '\n'))
	if fl != nil {
		fl.Flush()
	}
	// The guest's events are already NDJSON lines in the relay's shape.
	for {
		c, err := st.Next(ctx)
		if err != nil {
			var ev []byte
			var gerr *guestmux.Error
			if reason := authCancelReason(ctx); reason != "" {
				ev, _ = json.Marshal(map[string]any{"type": "error", "code": reason, "message": authCancelMessage(reason)})
			} else if errors.As(err, &gerr) {
				// The guest ended the watch (watch_incomplete, watch_root_gone): the client is told, so it opens the
				// watch again and lists the tree, never taking the end for a quiet close.
				ev, _ = json.Marshal(map[string]any{"type": "error", "code": gerr.Code, "message": red().String(gerr.Message)})
			}
			if ev != nil {
				_, _ = w.Write(append(ev, '\n'))
				if fl != nil {
					fl.Flush()
				}
			}
			return
		}
		data := lines.push(c.Data)
		if len(data) == 0 {
			continue
		}
		if _, err := w.Write(data); err != nil {
			return
		}
		if fl != nil {
			fl.Flush()
		}
	}
}

func (s *Server) archiveDown(w http.ResponseWriter, r *http.Request) {
	p, ok := guestPath(w, r.URL.Query().Get("path"))
	if !ok {
		return
	}
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	ctx := r.Context()
	// tar with -z writes a gzip header before it notices a missing directory, so the directory is checked first.
	info, err := mc.Unary(ctx, "fs.stat", map[string]any{"path": p, "follow": true})
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	if info["type"] != "dir" {
		reply(w, http.StatusBadRequest, map[string]any{"error": map[string]string{"code": "not_directory", "message": p + " is not a directory"}})
		return
	}
	st, err := mc.Open("fs.archive.read", map[string]any{"path": p}, nil, false)
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	defer st.Abort()
	_ = st.Grant(8 << 20)
	if _, err := st.Reply(ctx); err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	// tar's messages arrive as standard error; hold the first bytes back until tar has produced output, so a tar
	// that fails at once (no such directory) answers with an error rather than an empty archive.
	var stderr []byte
	started := false
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			if !started {
				dpFailCtx(w, ctx, err)
			}
			return
		}
		if c.Stderr {
			stderr = tailOf(append(stderr, c.Data...))
			continue
		}
		if !started {
			w.Header().Set("Content-Type", "application/gzip")
			w.WriteHeader(http.StatusOK)
			started = true
		}
		if _, err := w.Write(c.Data); err != nil {
			return
		}
	}
	res, err := st.Result(ctx)
	if !started {
		if err == nil && exitOf(res) != 0 {
			reply(w, http.StatusBadRequest, map[string]any{"error": map[string]string{"code": "archive_failed", "message": string(stderr)}})
			return
		}
		if err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		w.WriteHeader(http.StatusOK)
	}
}

func (s *Server) archiveUp(w http.ResponseWriter, r *http.Request) {
	p, ok := guestPath(w, r.URL.Query().Get("path"))
	if !ok {
		return
	}
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	ctx := r.Context()
	st, err := mc.Open("fs.archive.write", map[string]any{"path": p}, nil, false)
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	defer st.Abort()
	if _, err := st.Reply(ctx); err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	var stderr []byte
	done := make(chan struct{})
	go func() {
		// tar's messages, while the body goes in.
		defer close(done)
		for {
			c, err := st.Next(ctx)
			if err != nil {
				return
			}
			if c.Stderr {
				stderr = tailOf(append(stderr, c.Data...))
			}
		}
	}()
	stopBody := abortBodyOnCancel(ctx, w)
	defer stopBody()
	buf := make([]byte, 256<<10)
	for {
		if err := ctx.Err(); err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
		n, rerr := io.ReadFull(r.Body, buf)
		if err := ctx.Err(); err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
		end := rerr == io.EOF || rerr == io.ErrUnexpectedEOF
		if rerr != nil && !end {
			badRequest(w, "reading the body: "+rerr.Error())
			return
		}
		if err := st.Write(ctx, buf[:n], end); err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
		if end {
			break
		}
	}
	res, err := st.Result(ctx)
	<-done
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	if exitOf(res) != 0 {
		reply(w, http.StatusBadRequest, map[string]any{"error": map[string]string{"code": "extract_failed", "message": string(stderr)}})
		return
	}
	reply(w, http.StatusOK, map[string]any{"path": p})
}
