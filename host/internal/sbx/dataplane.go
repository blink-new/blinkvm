package sbx

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/redact"
)

// The data plane: files and commands served over the sandbox's mux connection, one stream per call, in the shapes
// the relay's data plane answers with (sandbox/agent/internal/guest), so SDKs need one code path for both.

// maxCollected caps stdout and stderr in an exec result; the rest is dropped and `truncated` set (as the relay). Tests
// lower it.
var maxCollected = 16 << 20

// maxListed caps a directory listing (as the relay).
const maxListed = 10000

func (s *Server) dataPlaneRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/sandboxes/{id}/files", s.guard("read", true, s.readFile))
	mux.HandleFunc("HEAD /v1/sandboxes/{id}/files", s.guard("read", true, s.readFile))
	mux.HandleFunc("PUT /v1/sandboxes/{id}/files", s.guard("write", true, s.writeFile))
	mux.HandleFunc("DELETE /v1/sandboxes/{id}/files", s.guard("write", true, s.removeFile))
	mux.HandleFunc("GET /v1/sandboxes/{id}/files/list", s.guard("read", true, s.listDir))
	mux.HandleFunc("GET /v1/sandboxes/{id}/files/stat", s.guard("read", true, s.statFile))
	mux.HandleFunc("POST /v1/sandboxes/{id}/files/mkdir", s.guard("write", true, s.mkdir))
	mux.HandleFunc("POST /v1/sandboxes/{id}/files/move", s.guard("write", true, s.move))
}

// abortBodyOnCancel sets the response controller's read deadline to now as soon as ctx ends, unblocking direct HTTP
// and host-link request-body reads on stalled or trickling uploads when a grant expires or is revoked. Its cleanup
// waits for any started callback to finish and clears the read deadline before returning so a racing callback cannot
// affect a reused HTTP/1.1 keep-alive connection after ServeHTTP returns.
func abortBodyOnCancel(ctx context.Context, w http.ResponseWriter) func() {
	rc := http.NewResponseController(w)
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = rc.SetReadDeadline(time.Now())
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			if !stop() {
				<-done
				_ = rc.SetReadDeadline(time.Time{})
			}
		})
	}
}

// dpFail answers in the relay's error shape: {"error": {"code", "message"}}.
func dpFail(w http.ResponseWriter, err error) {
	dpFailCtx(w, context.Background(), err)
}

func dpFailCtx(w http.ResponseWriter, ctx context.Context, err error) {
	if reason := authCancelReason(ctx); reason != "" {
		replyAuthCanceled(w, reason)
		return
	}
	if errors.Is(err, ErrForbidden) {
		reply(w, http.StatusForbidden, map[string]any{"error": map[string]any{"code": "forbidden", "message": err.Error(), "retryable": false}})
		return
	}
	var e *guestmux.Error
	switch {
	case errors.As(err, &e):
		reply(w, e.Status(), map[string]any{"error": map[string]string{"code": e.Code, "message": e.Message}})
	case errors.Is(err, ErrHostFull):
		reply(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]string{"code": "host_full", "message": err.Error()}})
	case errors.Is(err, ErrHostDraining):
		reply(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]string{"code": "host_draining", "message": err.Error()}})
	case strings.HasPrefix(err.Error(), "template_failed"):
		reply(w, http.StatusUnprocessableEntity, map[string]any{"error": map[string]string{"code": "template_failed", "message": err.Error()}})
	case errors.Is(err, ErrTemplatePreparing):
		// The team's template is being fetched and booted here: the same create succeeds shortly.
		w.Header().Set("Retry-After", "5")
		reply(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]string{"code": "template_preparing", "message": err.Error()}})
	case func() bool { _, ok := errEnded(err); return ok }():
		e, _ := errEnded(err)
		reply(w, http.StatusNotFound, map[string]any{"error": map[string]string{"code": "sandbox_ended",
			"reason": e.Code, "message": e.Message}})
	case errors.Is(err, ErrDiskFull):
		// A wake the disk cannot hold: the sandbox stays local and intact, and wakes once the disk has room.
		w.Header().Set("Retry-After", "30")
		reply(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]string{"code": "disk_full", "message": err.Error()}})
	case errors.Is(err, ErrBadTeam):
		reply(w, http.StatusBadRequest, map[string]any{"error": map[string]string{"code": "bad_team", "message": err.Error()}})
	case errors.Is(err, ErrTeamNotAllowed):
		reply(w, http.StatusForbidden, map[string]any{"error": map[string]string{"code": "team_not_allowed", "message": err.Error()}})
	case errors.Is(err, ErrStopping):
		w.Header().Set("Retry-After", "5")
		reply(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]string{"code": "host_stopping", "message": err.Error()}})
	case errors.Is(err, ErrNoDataPlane):
		reply(w, http.StatusNotImplemented, map[string]any{"error": map[string]string{"code": "not_on_host", "message": err.Error()}})
	case errors.Is(err, ErrInterrupted):
		reply(w, http.StatusConflict, map[string]any{"error": map[string]string{"code": "sandbox_interrupted", "message": err.Error()}})
	case errors.Is(err, context.Canceled):
		// The client went away; nobody reads the answer.
	default:
		code, msg := http.StatusInternalServerError, err.Error()
		switch {
		case errors.Is(err, ErrNotFound):
			code = http.StatusNotFound
		case errors.Is(err, ErrPaused), errors.Is(err, ErrLeaseExpired):
			code = http.StatusConflict
		}
		reply(w, code, map[string]any{"error": map[string]string{"code": strings.ReplaceAll(strings.ToLower(http.StatusText(code)), " ", "_"), "message": msg}})
	}
}

func badRequest(w http.ResponseWriter, msg string) {
	reply(w, http.StatusBadRequest, map[string]any{"error": map[string]string{"code": "bad_request", "message": msg}})
}

// writeBufPool reuses 256 KiB upload buffers across writeFile calls so small writes avoid allocating and zeroing 256 KiB.
var writeBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 256<<10)
		return &b
	},
}

func hostTimingMetric(name string, d time.Duration) string {
	return name + ";dur=" + strconv.FormatFloat(float64(d.Microseconds())/1000, 'f', 2, 64)
}

func setHostServerTiming(w http.ResponseWriter, woke Woke, metrics ...string) {
	var parts []string
	if wst := woke.ServerTiming(); wst != "" {
		parts = append(parts, wst)
	}
	parts = append(parts, metrics...)
	if len(parts) > 0 {
		w.Header().Set("Server-Timing", strings.Join(parts, ", "))
	}
}

func (s *Server) muxOf(w http.ResponseWriter, r *http.Request) *guestmux.Client {
	mc, _, _ := s.muxOfTimed(w, r)
	return mc
}

func (s *Server) muxOfTimed(w http.ResponseWriter, r *http.Request) (*guestmux.Client, Woke, time.Duration) {
	t0 := time.Now()
	mc, woke, err := s.M.Mux(r.Context(), owner(r), r.PathValue("id"))
	dur := time.Since(t0)
	if err != nil {
		dpFailCtx(w, r.Context(), err)
		return nil, woke, dur
	}
	if h := woke.Header(); h != "" {
		w.Header().Set("X-Sandbox-Woke", h)
	}
	return mc, woke, dur
}

// guestPath is a request's path as the guest takes it: required, and relative paths from the guest's working
// directory, as the relay resolves them.
func guestPath(w http.ResponseWriter, p string) (string, bool) {
	if p == "" {
		badRequest(w, "path is required")
		return "", false
	}
	return p, true
}

func truthy(v string) bool { return v == "1" || v == "true" }

// readFile: GET without Range opens fs.read directly (1 guestmux RPC, reading size/mode from its REPLY frame);
// HEAD and Range GETs stat first so HEAD avoids opening data and Range can answer 416 without reading.
func (s *Server) readFile(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	p, ok := guestPath(w, r.URL.Query().Get("path"))
	if !ok {
		return
	}
	mc, woke, muxDur := s.muxOfTimed(w, r)
	if mc == nil {
		return
	}
	ctx := r.Context()
	rangeHdr := r.Header.Get("Range")
	h := w.Header()
	var (
		size    int64
		off     int64
		length  int64
		partial bool
		mode    string
		st2     *guestmux.Stream
	)
	tGuest := time.Now()
	if r.Method == http.MethodHead || rangeHdr != "" {
		st, err := mc.Unary(ctx, "fs.stat", map[string]any{"path": p, "follow": true})
		if err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
		if st["type"] == "dir" {
			reply(w, http.StatusBadRequest, map[string]any{"error": map[string]string{"code": "is_a_directory",
				"message": p + " is a directory; use /files/list or /files/archive"}})
			return
		}
		size = int64(num(st["size"]))
		mode, _ = st["mode"].(string)
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Accept-Ranges", "bytes")
		if mode != "" {
			h.Set("X-File-Mode", mode)
		}
		var rangeOK bool
		off, length, partial, rangeOK = byteRange(rangeHdr, size)
		if !rangeOK {
			h.Set("Content-Range", fmt.Sprintf("bytes */%d", size))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		// Files that report size 0 (in /proc) are read to their end with no length.
		if size > 0 {
			h.Set("Content-Length", strconv.FormatInt(length, 10))
		}
		if r.Method == http.MethodHead {
			setHostServerTiming(w, woke,
				hostTimingMetric("host_mux", muxDur),
				hostTimingMetric("host_guest", time.Since(tGuest)),
				hostTimingMetric("host_total", time.Since(t0)),
			)
			w.WriteHeader(http.StatusOK)
			return
		}
		args := map[string]any{"path": p, "offset": off}
		if size > 0 {
			args["length"] = length
		}
		var err2 error
		st2, err2 = mc.Open("fs.read", args, nil, false)
		if err2 != nil {
			dpFailCtx(w, ctx, err2)
			return
		}
		defer st2.Abort()
		// Only grant beyond the 256 KiB initial window for bulk or unknown-size reads.
		if size == 0 || length > guestmux.InitialWindow {
			_ = st2.Grant(8 << 20)
		}
		if _, err := st2.Reply(ctx); err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
	} else {
		var err error
		st2, err = mc.Open("fs.read", map[string]any{"path": p, "offset": int64(0)}, nil, false)
		if err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
		defer st2.Abort()
		rep, err := st2.Reply(ctx)
		if err != nil {
			var ge *guestmux.Error
			if errors.As(err, &ge) && ge.Code == "is_a_directory" {
				reply(w, http.StatusBadRequest, map[string]any{"error": map[string]string{"code": "is_a_directory",
					"message": p + " is a directory; use /files/list or /files/archive"}})
				return
			}
			dpFailCtx(w, ctx, err)
			return
		}
		size = int64(num(rep["size"]))
		length = size
		// Only grant beyond the 256 KiB initial window for bulk or unknown-size reads.
		if size == 0 || size > guestmux.InitialWindow {
			_ = st2.Grant(8 << 20)
		}
		mode, _ = rep["mode"].(string)
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Accept-Ranges", "bytes")
		if mode != "" {
			h.Set("X-File-Mode", mode)
		}
		if size > 0 {
			h.Set("Content-Length", strconv.FormatInt(size, 10))
		}
	}
	setHostServerTiming(w, woke,
		hostTimingMetric("host_mux", muxDur),
		hostTimingMetric("host_guest_head", time.Since(tGuest)),
		hostTimingMetric("host_head", time.Since(t0)),
	)
	if partial {
		h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", off, off+length-1, size))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	f, _ := w.(http.Flusher)
	remaining := length
	for {
		c, err := st2.Next(ctx)
		if err != nil {
			// After the headers an error can only cut the body short; the client sees a short read.
			return
		}
		data := c.Data
		hitLimit := false
		if size > 0 {
			if remaining <= 0 {
				return
			}
			if int64(len(data)) > remaining {
				data = data[:remaining]
				hitLimit = true
			}
			remaining -= int64(len(data))
		}
		if _, err := w.Write(data); err != nil {
			return
		}
		// Only flush unknown-size streams (e.g. /proc or pipes); regular files keep inline response framing
		// for bodies <= MaxInlineBody and auto-stream once larger.
		if f != nil && size == 0 {
			f.Flush()
		}
		if hitLimit {
			return
		}
	}
}

// byteRange parses one "bytes=a-b", "bytes=a-" or "bytes=-n" range. Without one it is the whole file.
func byteRange(v string, size int64) (off, length int64, partial, ok bool) {
	if v == "" {
		return 0, size, false, true
	}
	spec, found := strings.CutPrefix(v, "bytes=")
	if !found || strings.Contains(spec, ",") {
		return 0, size, false, true // unsupported forms get the whole file, as a server may answer
	}
	a, b, _ := strings.Cut(spec, "-")
	switch {
	case a == "":
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n <= 0 {
			return 0, 0, false, false
		}
		n = min(n, size)
		return size - n, n, true, size > 0
	default:
		start, err := strconv.ParseInt(a, 10, 64)
		if err != nil || start < 0 || start >= size {
			return 0, 0, false, false
		}
		end := size - 1
		if b != "" {
			e, err := strconv.ParseInt(b, 10, 64)
			if err != nil || e < start {
				return 0, 0, false, false
			}
			end = min(e, size-1)
		}
		return start, end - start + 1, true, true
	}
}

func num(v any) float64 {
	f, _ := v.(float64)
	return f
}

// writeFile is fs.write: atomic, with missing parent directories made, the body streamed as it arrives.
func (s *Server) writeFile(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	q := r.URL.Query()
	p, ok := guestPath(w, q.Get("path"))
	if !ok {
		return
	}
	args := map[string]any{"path": p, "parents": true, "atomic": true}
	if m := q.Get("mode"); m != "" {
		if _, err := strconv.ParseUint(m, 8, 32); err != nil {
			badRequest(w, "mode must be octal, like 0755")
			return
		}
		args["mode"] = m
	}
	if u := q.Get("user"); u != "" {
		args["user"] = u
	}
	mc, woke, muxDur := s.muxOfTimed(w, r)
	if mc == nil {
		return
	}
	ctx := r.Context()
	stopBody := abortBodyOnCancel(ctx, w)
	defer stopBody()
	// The first piece goes with the open, so a small file is one round trip.
	bufPtr := writeBufPool.Get().(*[]byte)
	defer writeBufPool.Put(bufPtr)
	buf := *bufPtr
	if err := ctx.Err(); err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	n, rerr := io.ReadFull(r.Body, buf)
	if err := ctx.Err(); err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	first := buf[:n]
	end := rerr == io.EOF || rerr == io.ErrUnexpectedEOF
	if rerr != nil && !end {
		badRequest(w, "reading the body: "+rerr.Error())
		return
	}
	tGuest := time.Now()
	st, err := mc.Open("fs.write", args, first, end)
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	defer st.Abort()
	total := int64(n)
	for !end {
		if err := ctx.Err(); err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
		n, rerr = io.ReadFull(r.Body, buf)
		if err := ctx.Err(); err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
		end = rerr == io.EOF || rerr == io.ErrUnexpectedEOF
		if rerr != nil && !end {
			// The upload broke: Abort resets the stream, so the atomic write leaves the file untouched.
			badRequest(w, "reading the body: "+rerr.Error())
			return
		}
		if err := st.Write(ctx, buf[:n], end); err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
		total += int64(n)
	}
	res, err := st.Result(ctx)
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	size := total
	if v, ok := res["size"].(float64); ok {
		size = int64(v)
	}
	setHostServerTiming(w, woke,
		hostTimingMetric("host_mux", muxDur),
		hostTimingMetric("host_guest", time.Since(tGuest)),
		hostTimingMetric("host_total", time.Since(t0)),
	)
	reply(w, http.StatusOK, map[string]any{"path": p, "size": size})
}

func (s *Server) removeFile(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, ok := guestPath(w, q.Get("path"))
	if !ok {
		return
	}
	if path.Clean(p) == "/" {
		badRequest(w, "refusing to remove /")
		return
	}
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	if _, err := mc.Unary(r.Context(), "fs.remove", map[string]any{"path": p, "recursive": truthy(q.Get("recursive"))}); err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listDir(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	q := r.URL.Query()
	p, ok := guestPath(w, q.Get("path"))
	if !ok {
		return
	}
	args := map[string]any{"path": p}
	if truthy(q.Get("recursive")) {
		args["recursive"] = true
	} else if d, err := strconv.Atoi(q.Get("depth")); err == nil && d > 0 {
		args["depth"] = d
	}
	mc, woke, muxDur := s.muxOfTimed(w, r)
	if mc == nil {
		return
	}
	ctx := r.Context()
	tGuest := time.Now()
	st, err := mc.Open("fs.list", args, nil, false)
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	defer st.Abort()
	if _, err := st.Reply(ctx); err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	pathJSON, err := json.Marshal(p)
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	var out bytes.Buffer
	out.Grow(4096)
	out.WriteString(`{"path":`)
	out.Write(pathJSON)
	out.WriteString(`,"entries":[`)
	var carry []byte
	count := 0
	truncated := false
	for !truncated {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
		data := c.Data
		if len(carry) > 0 {
			carry = append(carry, data...)
			data = carry
		}
		for {
			i := bytes.IndexByte(data, '\n')
			if i < 0 {
				break
			}
			if i > 0 {
				if count > 0 {
					out.WriteByte(',')
				}
				out.Write(data[:i])
				count++
				if count >= maxListed {
					truncated = true
					break
				}
			}
			data = data[i+1:]
		}
		if len(data) > 0 {
			if cap(carry) >= len(data) {
				carry = carry[:len(data)]
				copy(carry, data)
			} else {
				carry = append([]byte(nil), data...)
			}
		} else {
			carry = carry[:0]
		}
	}
	if !truncated {
		if _, err := st.Result(ctx); err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
	}
	guestDur := time.Since(tGuest)
	if truncated {
		out.WriteString("],\"truncated\":true}\n")
	} else {
		out.WriteString("],\"truncated\":false}\n")
	}
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Type", "application/json")
	setHostServerTiming(w, woke,
		hostTimingMetric("host_mux", muxDur),
		hostTimingMetric("host_guest", guestDur),
		hostTimingMetric("host_total", time.Since(t0)),
	)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out.Bytes())
}

func (s *Server) statFile(w http.ResponseWriter, r *http.Request) {
	p, ok := guestPath(w, r.URL.Query().Get("path"))
	if !ok {
		return
	}
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	res, err := mc.Unary(r.Context(), "fs.stat", map[string]any{"path": p})
	if err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	reply(w, http.StatusOK, res)
}

func (s *Server) mkdir(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path    string `json:"path"`
		Parents *bool  `json:"parents"`
		Mode    string `json:"mode"`
		// User owns the folders the call makes (a name or a number), as a file write's user owns its new file.
		User string `json:"user"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		badRequest(w, err.Error())
		return
	}
	p, ok := guestPath(w, body.Path)
	if !ok {
		return
	}
	parents := body.Parents == nil || *body.Parents
	args := map[string]any{"path": p, "parents": parents}
	if body.Mode != "" {
		args["mode"] = body.Mode
	}
	if body.User != "" {
		args["user"] = body.User
	}
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	if parents {
		if st, err := mc.Unary(r.Context(), "fs.stat", map[string]any{"path": p, "follow": true}); err == nil && st["type"] == "dir" {
			reply(w, http.StatusOK, map[string]any{"path": p, "created": false})
			return
		}
	}
	if _, err := mc.Unary(r.Context(), "fs.mkdir", args); err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"path": p, "created": true})
}

func (s *Server) move(w http.ResponseWriter, r *http.Request) {
	var body struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		badRequest(w, err.Error())
		return
	}
	if body.From == "" || body.To == "" {
		badRequest(w, "from and to are required")
		return
	}
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	ctx := r.Context()
	// The relay makes the destination's directory first.
	if dir := path.Dir(body.To); dir != "." && dir != "/" {
		_, _ = mc.Unary(ctx, "fs.mkdir", map[string]any{"path": dir, "parents": true})
	}
	_, err := mc.Unary(ctx, "fs.move", map[string]any{"from": body.From, "to": body.To})
	var e *guestmux.Error
	if errors.As(err, &e) && (e.Errno == 18 || strings.Contains(e.Message, "os error 18")) {
		// EXDEV: a rename cannot cross filesystems (/tmp is its own); mv copies and removes instead.
		err = run(ctx, mc, []string{"mv", "-f", "--", body.From, body.To})
	}
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"path": body.To})
}

// run runs a command to its end and turns a non-zero exit into an error with its standard error.
func run(ctx context.Context, mc *guestmux.Client, argv []string) error {
	// A named session lets the command resume across a reset of the connection.
	st, err := mc.Open("exec", map[string]any{"cmd": argv, "session": newSessionID()}, nil, false)
	if err != nil {
		return err
	}
	defer st.Abort()
	if _, err := st.Reply(ctx); err != nil {
		return err
	}
	var stderr []byte
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if c.Stderr {
			stderr = tailOf(append(stderr, c.Data...))
		}
	}
	res, err := st.Result(ctx)
	if err != nil {
		return err
	}
	if exitOf(res) != 0 {
		return &guestmux.Error{Code: "io_error", Message: strings.TrimSpace(string(stderr))}
	}
	return nil
}

// execRequest is the relay's exec body. Cmd is a string run by the shell or a list of arguments.
type execRequest struct {
	Cmd       json.RawMessage   `json:"cmd"`
	Cwd       string            `json:"cwd,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	User      string            `json:"user,omitempty"`
	TimeoutMs int64             `json:"timeoutMs,omitempty"`
	// LeaderTimeoutMs kills the command's own process alone, not its process group as TimeoutMs does (the E2B front
	// door's Start deadline, as E2B's envd kills). A guest that predates it ignores it: the command runs on.
	LeaderTimeoutMs int64             `json:"leaderTimeoutMs,omitempty"`
	Stdin           *string           `json:"stdin,omitempty"`
	StdinBase64     string            `json:"stdinBase64,omitempty"`
	Background      bool              `json:"background,omitempty"`
	Tag             string            `json:"tag,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	// CallID, chosen by the client, starts the command at most once: it names the guest session ("c.<id>"), which
	// the guest refuses to open twice (spec section 5.1), and a repeat answers with the first call's process.
	CallID string `json:"callId,omitempty"`
	// CallFirst marks a call's first send; CallAgeMs is a repeat's age, on the client's monotonic clock (callonce.go).
	CallFirst bool  `json:"callFirst,omitempty"`
	CallAgeMs int64 `json:"callAgeMs,omitempty"`
	// Login runs a string command in a login bash (`/bin/bash -l -c`, the given PATH kept after the profile's), which
	// the guest builds itself, so it adds nothing to the request (issue 1926). Only a guest that offers it
	// (guestRunsLogin) gets it; for any other the call is refused before anything runs (login_unsupported), never run
	// outside a login bash.
	Login bool `json:"login,omitempty"`
}

// loginExecHeader is on every exec answer from a sandbox whose guest runs `login: true` commands: a client that sees it
// may send `login` to this sandbox. A sandbox resumed from an older guest's checkpoint has no such guest until it is
// created again, so the answer is per sandbox.
const loginExecHeader = "X-Login-Exec"

// guestRunsLogin says whether this sandbox's guest offers `login` on exec: its hello lists "exec.login" (a guest without
// bash does not).
func guestRunsLogin(mc *guestmux.Client) bool {
	return mc != nil && mc.HasFeature("exec.login")
}

// shownCmd is the command a process listing shows for args: a login command as the guest lists it,
// `/bin/bash -l -c <cmd>`.
func shownCmd(args map[string]any) any {
	if args["login"] == true {
		if s, ok := args["cmd"].(string); ok {
			return []string{"/bin/bash", "-l", "-c", s}
		}
	}
	return args["cmd"]
}

// loginUnsupported refuses a `login` call to a sandbox whose guest cannot run it; nothing ran, so the client sends the
// command its own way instead.
func loginUnsupported(w http.ResponseWriter) {
	reply(w, http.StatusBadRequest, map[string]any{"error": map[string]string{"code": "login_unsupported",
		"message": "this sandbox's guest predates login: true; send the command without it"}})
}

// muxExec runs one command over the mux and answers with the relay's result shape, plus the fields the host's
// earlier exec answered with (code, output), so older SDKs keep working.
func (s *Server) muxExec(w http.ResponseWriter, r *http.Request, mc *guestmux.Client, req execRequest, t0 time.Time, woke Woke, muxDur time.Duration) {
	session := sessionFor(req)
	id := r.PathValue("id")
	red := s.M.Redactor(id)
	unlock := s.calls.lock(id, req)
	defer unlock()
	if s.answerCall(w, r, mc, req, session, callOneShot, unlock) {
		return
	}
	env, err := s.mergeUserEnv(owner(r), id, req.Env, req.User)
	if err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	req.Env = env
	args, stdin, ok := execArgs(w, req, session, false, guestRunsLogin(mc))
	if !ok {
		return
	}
	ctx := r.Context()
	tGuest := time.Now()
	st, err := mc.Open("exec", args, nil, false)
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	finished := false
	// release is true for calls without a call id, or when the guest explicitly refused to spawn a call-id session.
	// On client cancel/timeout or transport error during Reply, mc.Open already sent the frame, so leave c.<callId>
	// alive for retries to re-attach without executing twice.
	release := req.CallID == ""
	sessionTaken := false
	startedPid := 0
	// pl keeps the command's output in the runtime log; outBytes is how much of it was received.
	var pl *ProcessLog
	var outBytes int64
	defer func() {
		if finished {
			pl.Close()
			st.Abort()
			// The exit is already recorded in s.procs (including keyed callId) and the full HTTP response has been
			// written, so release the guest session asynchronously off the critical path.
			go func() {
				bg, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_, _ = mc.Unary(bg, "session.release", map[string]any{"session": session})
			}()
			return
		}
		if release {
			pl.Cut()
			st.Abort()
			bg, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _ = mc.Unary(bg, "session.release", map[string]any{"session": session, "kill": true})
			return
		}
		// The client went away or the stream failed. A call with an id runs on and stays known: its client may come
		// back for it (a repeat, or a read by pid), as on a machine, and it counts as attached for callAttachedFor.
		if req.CallID != "" && !sessionTaken {
			st.Close()
			s.holdUntilExit(owner(r), id, mc, session, startedPid, req.CallID, args["cmd"], req.Cwd)
			if startedPid != 0 {
				// Its output goes on into the runtime log from where this call stopped reading it.
				s.tapLogs(id, session, startedPid, outBytes, pl)
			}
			return
		}
		pl.Cut()
		st.Abort()
	}()
	rep, err := st.Reply(ctx)
	if err != nil {
		if sessionExists(err, req) {
			sessionTaken = true
			s.answerCallAfterRace(w, r, mc, req, session, callOneShot, unlock)
			return
		}
		if req.CallID != "" && spawnRefused(err) {
			release = true
		}
		dpFailCtx(w, ctx, err)
		return
	}
	// While it runs, the command is a process the API started: signal and output reach it by pid.
	pid := int(num(rep["pid"]))
	s.procs.put(id, pid, procMeta{session: session, cmd: args["cmd"], cwd: req.Cwd, startedAt: s.procs.clock(), callID: req.CallID})
	unlock() // the process is recorded: a repeat now finds it
	startedPid = pid
	pl = s.M.ProcessLog(id, pid).Async()
	// A call with an id stays listed after it ends (callKeep), so a repeat is answered with it, not run again.
	if req.CallID == "" {
		defer s.procs.forget(id, pid, session)
	}
	if stdin != nil {
		go func() { _ = st.Write(ctx, stdin, true) }()
	}
	// Output is masked as it comes, stdout and stderr together in order (issue 1214), before the collection cap: a value
	// is never cut by the cap with its start kept.
	var stdout, stderr strings.Builder
	truncated := false
	// An output stops being collected at its first piece past the cap: a later, smaller piece never joins its kept
	// bytes into a value.
	var full [2]bool
	collect := func(ps []redact.Piece) {
		for _, p := range ps {
			b := &stdout
			if p.Tag == 1 {
				b = &stderr
			}
			if full[p.Tag] || b.Len()+len(p.Data) > maxCollected {
				full[p.Tag], truncated = true, true
				continue
			}
			b.Write(p.Data)
		}
	}
	mask := redact.NewMasker(red, 0)
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
		outBytes += int64(len(c.Data))
		pl.Write(c.Stderr, c.Data)
		collect(mask.Push(channelOf(c.Stderr), c.Data))
	}
	collect(mask.Flush())
	res, err := st.Result(ctx)
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	finished = true
	guestDur := time.Since(tGuest)
	exit := -1
	if v, ok := res["exitCode"].(float64); ok {
		exit = int(v)
	}
	s.procs.exitResult(id, pid, session, res, outBytes)
	out := map[string]any{
		"pid":        num(rep["pid"]),
		"exitCode":   exit,
		"stdout":     red().String(stdout.String()),
		"stderr":     red().String(stderr.String()),
		"durationMs": time.Since(t0).Milliseconds(),
		// The host's earlier exec shape; the two joined may form a value neither holds, so it is masked again.
		"code":     exit,
		"output":   red().String(stdout.String() + stderr.String()),
		"serverMs": ms(t0),
	}
	if sig, ok := res["signal"]; ok && sig != nil {
		out["signal"] = sig
	}
	if res["timedOut"] == true {
		out["timedOut"] = true
	}
	if truncated || res["dropped"] != nil && num(res["dropped"]) > 0 {
		out["truncated"] = true
	}
	setHostServerTiming(w, woke,
		hostTimingMetric("host_mux", muxDur),
		hostTimingMetric("host_guest", guestDur),
		hostTimingMetric("host_total", time.Since(t0)),
	)
	reply(w, http.StatusOK, out)
	s.M.NotifyFirstWork(id)
}

func newSessionID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "h" + hex.EncodeToString(b[:])
}
