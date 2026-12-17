package guest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/creack/pty"
)

// appHostHeader names the host a sandbox's server was asked for on its own origin (a preview host, or the SDK front
// door's <port>-<id> host): the controller sets it and strips a client's copy.
const appHostHeader = "X-Odr-App-Host"

// appHostMaskHeader names the Host a sandbox's server sees in place of the one asked for (E2B's maskRequestHost).
const appHostMaskHeader = "X-Odr-App-Host-Mask"

var appHostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*(:[0-9]{1,5})?$`)

// pty runs an interactive command on a pseudo-terminal over a WebSocket. Binary messages carry terminal bytes both
// ways; a text message {"type":"resize","cols":N,"rows":N} resizes, {"type":"input","data":"..."} types, and
// {"type":"close"} hangs up at once; the server ends with {"type":"exit","exitCode":N}.
//
// The terminal outlives its connection (issue 589): the first message is {"type":"session","id":"pty_...","offset":N},
// and when the connection is cut the shell keeps running for ptyKeep with the newest ptyRing bytes of its output kept.
// A client reconnects with GET /pty?session=<id>&from=<terminal bytes it received>: the answer starts with a session
// message (its offset, and the bytes it can no longer replay in dropped), then the output from there. A session the agent
// no longer keeps answers {"type":"error","code":"terminal_gone"} and closes. While a client is attached, a
// {"type":"heartbeat"} text message goes out every ptyHeartbeat, so it can tell a quiet shell from a dead connection.
// Older clients ignore the session and heartbeat messages.
func (s *Server) pty(w http.ResponseWriter, r *http.Request) {
	s.ptys.Add(1)
	defer s.ptys.Add(-1)
	q := r.URL.Query()
	if id := q.Get("session"); id != "" {
		from, _ := strconv.ParseInt(q.Get("from"), 10, 64)
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		ws.SetReadLimit(4 << 20)
		t := s.term(id)
		if t == nil {
			s.writeTermGone(r.Context(), ws)
			return
		}
		s.serveTerm(r.Context(), ws, t, from)
		return
	}
	spec := ExecSpec{Cwd: q.Get("cwd"), User: q.Get("user")}
	if cmd := q.Get("cmd"); cmd != "" {
		spec.Shell = cmd
	} else {
		spec.Cmd = []string{shell(), "-l"}
	}
	if env := q.Get("env"); env != "" {
		if err := json.Unmarshal([]byte(env), &spec.Env); err != nil {
			fail(w, 400, "bad_request", "env must be a JSON object")
			return
		}
	}
	cols, _ := strconv.Atoi(q.Get("cols"))
	rows, _ := strconv.Atoi(q.Get("rows"))
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 32
	}
	c, err := s.procs.BuildCmd(spec)
	if err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	c.Env = append(c.Env, "TERM=xterm-256color")
	// A PTY's process leads its own session; Setpgid conflicts with Setsid.
	c.SysProcAttr.Setpgid = false
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ws.SetReadLimit(4 << 20)
	f, err := pty.StartWithSize(c, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if err != nil {
		_ = ws.Close(websocket.StatusInternalError, err.Error())
		return
	}
	s.serveTerm(r.Context(), ws, s.newTerm(c, f), 0)
}

// ptyOutputHook and ptyExitHook, for tests only, run before each piece of terminal output or exit message is sent.
var (
	ptyOutputHook atomic.Pointer[func()]
	ptyExitHook   atomic.Pointer[func()]
)

// A background process that keeps the terminal open after the command exits keeps its output from ending: the exit
// goes out once the terminal has been quiet for ptyQuiet with its output all read, and at the latest ptyDrainMax after
// the exit. Every write to the client, the exit message's included, gets ptyWriteTimeout. A terminal outlives a cut
// connection for ptyKeep (the SDKs' re-attach budget), with its newest ptyRing bytes kept for the reconnect.
const (
	ptyQuiet        = 200 * time.Millisecond
	ptyDrainMax     = 5 * time.Second
	ptyWriteTimeout = 10 * time.Second
	ptyKeep         = 60 * time.Second
	ptyRing         = 1 << 20
	ptyPiece        = 32 << 10
)

// ptyHeartbeat is how often an attached client hears from a quiet terminal (tests shorten it).
var ptyHeartbeat = 5 * time.Second

// byteRing keeps the newest max bytes of a stream. It grows lazily while small and wraps in place once full so
// sustained streaming past max never allocates.
type byteRing struct {
	buf   []byte // when len < max, holds [0..len); once full (len == max), circular with oldest byte at head
	head  int    // index of the oldest byte in buf (0 until wrapped)
	start int64  // stream offset of the oldest byte kept
	end   int64  // stream offset after the newest byte kept
	max   int
}

func (r *byteRing) write(p []byte) {
	if len(p) == 0 || r.max <= 0 {
		return
	}
	if len(p) >= r.max {
		if len(r.buf) < r.max {
			r.buf = make([]byte, r.max)
		}
		copy(r.buf, p[len(p)-r.max:])
		r.head = 0
		r.end += int64(len(p))
		r.start = r.end - int64(r.max)
		return
	}
	if len(r.buf)+len(p) <= r.max {
		r.buf = append(r.buf, p...)
		r.end += int64(len(p))
		return
	}
	if len(r.buf) < r.max {
		full := make([]byte, r.max)
		keep := r.max - len(p)
		drop := len(r.buf) - keep
		copy(full, r.buf[drop:])
		copy(full[keep:], p)
		r.buf = full
		r.head = 0
		r.end += int64(len(p))
		r.start = r.end - int64(r.max)
		return
	}
	first := copy(r.buf[r.head:], p)
	if first < len(p) {
		copy(r.buf, p[first:])
	}
	r.head = (r.head + len(p)) % r.max
	r.end += int64(len(p))
	r.start = r.end - int64(r.max)
}

func (r *byteRing) readAt(from int64, limit int) []byte {
	if from < r.start {
		from = r.start
	}
	if from >= r.end || len(r.buf) == 0 {
		return nil
	}
	n := int(min(r.end-from, int64(limit)))
	out := make([]byte, n)
	pos := (r.head + int(from-r.start)) % len(r.buf)
	first := copy(out, r.buf[pos:])
	if first < n {
		copy(out[first:], r.buf)
	}
	return out
}

// term is one terminal: its command, its output since start (the newest ptyRing bytes), and the client attached.
type term struct {
	id  string
	cmd *exec.Cmd
	f   *os.File

	mu       sync.Mutex
	changed  chan struct{} // closed and replaced on every change
	ring     byteRing      // output from offset start to end
	sent     int64         // what the attached client has been sent: while attached, the reader waits for room above it
	client   uint64        // the attached connection's number, 0 while none is
	conns    uint64
	cancel   context.CancelFunc // cancels the attached connection on takeover or hangup
	ws       *websocket.Conn    // the attached connection, closed immediately on takeover or hangup
	waiting  bool               // the reader waits for the client to take output
	readEOF  bool
	lastOut  time.Time
	done     bool // the command exited and its output is all read: ring is complete
	code     int
	gone     bool
	timer    *time.Timer
	timerSeq uint64
}

func (t *term) isOwner(n uint64) bool {
	t.mu.Lock()
	ok := t.client == n && !t.gone
	t.mu.Unlock()
	return ok
}

func (t *term) notifyLocked() {
	close(t.changed)
	t.changed = make(chan struct{})
}

func (s *Server) term(id string) *term {
	s.termsMu.Lock()
	defer s.termsMu.Unlock()
	return s.terms[id]
}

func (s *Server) writeTermGone(parent context.Context, ws *websocket.Conn) {
	b, _ := json.Marshal(map[string]any{"type": "error", "code": "terminal_gone",
		"message": "the terminal's shell is gone: the sandbox keeps it " + s.ptyKeep.String() + " after its connection is cut"})
	wctx, cancel := context.WithTimeout(parent, s.ptyWrite)
	_ = ws.Write(wctx, websocket.MessageText, b)
	cancel()
	_ = ws.Close(4404, "terminal_gone")
}

// newTerm registers a started terminal and runs its reader and its waiter.
func (s *Server) newTerm(c *exec.Cmd, f *os.File) *term {
	var b [16]byte
	_, _ = rand.Read(b[:])
	t := &term{
		id:      "pty_" + hex.EncodeToString(b[:]),
		cmd:     c,
		f:       f,
		changed: make(chan struct{}),
		ring:    byteRing{max: ptyRing},
		lastOut: time.Now(),
	}
	s.termsMu.Lock()
	s.terms[t.id] = t
	s.termsMu.Unlock()
	go t.read()
	go s.wait(t)
	return t
}

// read takes the terminal's output into its buffer. While a client is attached it never drops a byte that client has
// not been sent: it waits for room instead, so the command blocks as it would on a slow terminal. While none is, the
// oldest bytes go first.
func (t *term) read() {
	buf := make([]byte, ptyPiece)
	for {
		n, err := t.f.Read(buf)
		if n > 0 {
			t.mu.Lock()
			for t.client != 0 && !t.gone && t.ring.end-t.sent+int64(n) > int64(t.ring.max) {
				t.waiting = true
				ch := t.changed
				t.mu.Unlock()
				<-ch
				t.mu.Lock()
			}
			t.waiting = false
			if t.gone {
				t.mu.Unlock()
				return
			}
			t.ring.write(buf[:n])
			t.lastOut = time.Now()
			t.notifyLocked()
			t.mu.Unlock()
		}
		if err != nil {
			t.mu.Lock()
			t.readEOF = true
			t.notifyLocked()
			t.mu.Unlock()
			return
		}
	}
}

// wait marks the terminal done once its command has exited and its output is all read: the reader got end of file,
// or nothing came for ptyQuiet (counted from the exit) while the reader was not waiting for the client, or
// ptyDrainMax passed.
func (s *Server) wait(t *term) {
	err := t.cmd.Wait()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	}
	exited := time.Now()
	deadline := exited.Add(ptyDrainMax)
	for {
		t.mu.Lock()
		last := t.lastOut
		if last.Before(exited) {
			last = exited
		}
		quiet := !t.waiting && time.Since(last) >= ptyQuiet
		if t.readEOF || quiet || time.Now().After(deadline) {
			t.done, t.code = true, code
			t.notifyLocked()
			t.mu.Unlock()
			break
		}
		t.mu.Unlock()
		time.Sleep(ptyQuiet / 4)
	}
	// Nothing reads the terminal any more: a background process still holding it must not block on it.
	_ = t.f.Close()
}

// detach ends connection n's hold on the terminal; the shell is kept for ptyKeep for a reconnect.
func (s *Server) detach(t *term, n uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.client != n {
		return
	}
	t.client = 0
	t.cancel = nil
	t.ws = nil
	t.notifyLocked()
	if !t.gone && t.timer == nil {
		t.timerSeq++
		seq := t.timerSeq
		t.timer = time.AfterFunc(s.ptyKeep, func() { s.expireTerm(t, seq) })
	}
}

// expireTerm hangs up a detached terminal when its keepalive timer fires, ignoring stale callbacks after a reconnect
// or a newer detach.
func (s *Server) expireTerm(t *term, seq uint64) {
	t.mu.Lock()
	if t.gone || t.client != 0 || t.timerSeq != seq {
		t.mu.Unlock()
		return
	}
	s.hangupLocked(t, 0)
}

// hangup ends the terminal: the command gets SIGHUP and the agent forgets it.
func (s *Server) hangup(t *term) { s.hangupOwner(t, 0) }

// hangupOwner ends the terminal unconditionally when owner == 0, or only if connection owner is still attached.
func (s *Server) hangupOwner(t *term, owner uint64) {
	t.mu.Lock()
	if t.gone || (owner != 0 && t.client != owner) {
		t.mu.Unlock()
		return
	}
	s.hangupLocked(t, owner)
}

// hangupLocked finishes hanging up t; the caller must hold t.mu, which hangupLocked releases.
func (s *Server) hangupLocked(t *term, owner uint64) {
	t.gone = true
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
	t.timerSeq++
	done := t.done
	cancel, ws := t.cancel, t.ws
	t.cancel, t.ws = nil, nil
	t.notifyLocked()
	t.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if ws != nil && owner == 0 {
		_ = ws.CloseNow()
	}
	if !done && t.cmd.Process != nil {
		_ = t.cmd.Process.Signal(syscall.SIGHUP)
	}
	_ = t.f.Close()
	s.termsMu.Lock()
	if s.terms[t.id] == t {
		delete(s.terms, t.id)
	}
	s.termsMu.Unlock()
}

// serveTerm attaches one connection to a terminal, from output offset from, until the command's exit is sent, the
// connection is cut, or another connection takes the terminal.
func (s *Server) serveTerm(parent context.Context, ws *websocket.Conn, t *term, from int64) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	t.mu.Lock()
	if t.gone {
		t.mu.Unlock()
		s.writeTermGone(parent, ws)
		return
	}
	prevCancel, prevWS := t.cancel, t.ws
	t.conns++
	me := t.conns
	t.client = me
	t.cancel = cancel
	t.ws = ws
	t.timerSeq++
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
	next, dropped := from, int64(0)
	if next > t.ring.end || next < 0 {
		next = t.ring.end
	}
	if next < t.ring.start {
		dropped, next = t.ring.start-next, t.ring.start
	}
	t.sent = next
	t.notifyLocked()
	t.mu.Unlock()
	defer ws.CloseNow()
	if prevCancel != nil {
		prevCancel()
	}
	if prevWS != nil {
		_ = prevWS.CloseNow()
	}
	write := func(typ websocket.MessageType, b []byte) bool {
		wctx, wcancel := context.WithTimeout(ctx, s.ptyWrite)
		defer wcancel()
		return ws.Write(wctx, typ, b) == nil
	}
	hello, _ := json.Marshal(map[string]any{"type": "session", "id": t.id, "offset": next, "dropped": dropped})
	if !write(websocket.MessageText, hello) {
		s.detach(t, me)
		return
	}
	go func() {
		for {
			typ, data, err := ws.Read(ctx)
			if err != nil {
				// The client is gone (it closed, or a write to it timed out): the shell is kept for a reconnect.
				cancel()
				return
			}
			if typ == websocket.MessageBinary {
				if !t.isOwner(me) {
					cancel()
					return
				}
				_, _ = t.f.Write(data)
				continue
			}
			var msg struct {
				Type string `json:"type"`
				Cols int    `json:"cols"`
				Rows int    `json:"rows"`
				Data string `json:"data"`
			}
			if json.Unmarshal(data, &msg) != nil {
				continue
			}
			switch msg.Type {
			case "resize":
				if !t.isOwner(me) {
					cancel()
					return
				}
				_ = pty.Setsize(t.f, &pty.Winsize{Cols: uint16(msg.Cols), Rows: uint16(msg.Rows)})
			case "input":
				if !t.isOwner(me) {
					cancel()
					return
				}
				_, _ = t.f.Write([]byte(msg.Data))
			case "close":
				// The client is done with the terminal: no reconnect will come (unless another connection took over).
				s.hangupOwner(t, me)
				cancel()
				return
			}
		}
	}()
	beat := time.NewTicker(ptyHeartbeat)
	defer beat.Stop()
	for {
		t.mu.Lock()
		if t.client != me || t.gone {
			t.mu.Unlock()
			_ = ws.Close(websocket.StatusNormalClosure, "the terminal was taken or ended")
			return
		}
		var piece []byte
		if next < t.ring.start {
			next = t.ring.start // cannot happen while attached: the reader waits for room
		}
		if next < t.ring.end {
			piece = t.ring.readAt(next, ptyPiece)
		}
		done, code, ch := t.done, t.code, t.changed
		t.mu.Unlock()
		if len(piece) > 0 {
			if h := ptyOutputHook.Load(); h != nil {
				(*h)()
			}
			// A client that stays connected but stops reading must not hold the terminal: a write past its deadline
			// ends this connection, and the shell is kept for a reconnect.
			if !write(websocket.MessageBinary, piece) {
				s.detach(t, me)
				return
			}
			next += int64(len(piece))
			t.mu.Lock()
			if t.client == me {
				t.sent = next
				t.notifyLocked()
			}
			t.mu.Unlock()
			continue
		}
		if done {
			if h := ptyExitHook.Load(); h != nil {
				(*h)()
			}
			b, _ := json.Marshal(map[string]any{"type": "exit", "exitCode": code})
			if !write(websocket.MessageText, b) {
				s.detach(t, me)
				return
			}
			_ = ws.Close(websocket.StatusNormalClosure, "exited")
			s.hangupOwner(t, me)
			return
		}
		select {
		case <-ch:
		case <-ctx.Done():
			s.detach(t, me)
			return
		case <-beat.C:
			if !write(websocket.MessageText, []byte(`{"type":"heartbeat"}`)) {
				s.detach(t, me)
				return
			}
		}
	}
}

// portTransport is the port proxy's transport: http.DefaultTransport's, dialing the loopback on both families.
var portTransport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = dialLoopback
	return t
}()

// dialLoopback dials addr; refused on 127.0.0.1, it dials the same port on ::1, as a server started on localhost binds
// ::1 alone where localhost resolves there first (Node 17 and later). Refused on both, the IPv4 error stands.
func dialLoopback(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	c, err := d.DialContext(ctx, network, addr)
	if err == nil || !errors.Is(err, syscall.ECONNREFUSED) {
		return c, err
	}
	host, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || host != "127.0.0.1" {
		return nil, err
	}
	if c6, err6 := d.DialContext(ctx, network, net.JoinHostPort("::1", port)); err6 == nil {
		return c6, nil
	}
	return nil, err
}

// portProxy forwards /ports/{port}/... to a server listening on that port inside the sandbox, WebSockets included.
// It dials the sandbox's own loopback, so servers bound to 127.0.0.1 or ::1 alone are reachable too.
func (s *Server) portProxy(w http.ResponseWriter, r *http.Request) {
	port, err := strconv.Atoi(r.PathValue("port"))
	if err != nil || port < 1 || port > 65535 {
		fail(w, 400, "bad_request", "port must be 1-65535")
		return
	}
	target := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	rp := &httputil.ReverseProxy{
		Transport: portTransport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = "/" + r.PathValue("rest")
			pr.Out.URL.RawPath = ""
			pr.Out.Host = r.Host
			pr.SetXForwarded()
			// On its own origin the server sees the host it was asked for (set by the controller, which strips a
			// client's copy), as behind any reverse proxy.
			if h := r.Header.Get(appHostHeader); h != "" && len(h) <= 253 && appHostPattern.MatchString(h) {
				pr.Out.Host = h
				pr.Out.Header.Set("X-Forwarded-Host", h)
			}
			pr.Out.Header.Del(appHostHeader)
			// The Host the server sees in place of the one asked for (E2B's maskRequestHost, set by the controller),
			// with the asked-for one kept in X-Forwarded-Host as E2B's proxy keeps it.
			if m := r.Header.Get(appHostMaskHeader); m != "" && len(m) <= 253+len(":65535") && appHostPattern.MatchString(m) {
				pr.Out.Host = m
			}
			pr.Out.Header.Del(appHostMaskHeader)
		},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			fail(w, 502, "port_unreachable", "nothing answered on port "+strconv.Itoa(port)+": "+err.Error())
		},
	}
	rp.ServeHTTP(w, r)
}
