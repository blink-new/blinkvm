package host

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/coder/websocket"
)

// maxChunk is the largest data frame the agent sends; bigger writes are split.
const maxChunk = 256 << 10

// relay serves tunnelled requests on one controller connection.
type relay struct {
	conn    *websocket.Conn
	handler http.Handler
	// dialGuest opens a WebSocket to the guest (for PTY and WebSocket port forwarding).
	dialGuest func(ctx context.Context, path string, h http.Header) (*websocket.Conn, error)

	mu      sync.Mutex
	streams map[uint32]*stream
}

type stream struct {
	cancel context.CancelFunc
	body   chan []byte // request body chunks; closed at "end"
	ws     chan wsMsg  // messages for the guest WebSocket
	closed bool

	// window is the controller's response window in bytes (0: none, an older controller). unacked counts response
	// bytes sent and not yet acknowledged; credit wakes a writer waiting for room.
	window  int64
	mu      sync.Mutex
	unacked int64
	credit  chan struct{}
}

// reserve waits until n more response bytes fit the stream's window, or the stream ends. With nothing outstanding a
// write always goes, so a chunk larger than the window cannot stall.
func (st *stream) reserve(ctx context.Context, n int64) error {
	if st == nil || st.window <= 0 {
		return nil
	}
	for {
		st.mu.Lock()
		if st.unacked == 0 || st.unacked+n <= st.window {
			st.unacked += n
			st.mu.Unlock()
			return nil
		}
		st.mu.Unlock()
		select {
		case <-st.credit:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// ack returns n bytes to the window: the controller's client read them.
func (st *stream) ack(n int64) {
	st.mu.Lock()
	st.unacked = max(0, st.unacked-n)
	st.mu.Unlock()
	select {
	case st.credit <- struct{}{}:
	default:
	}
}

type wsMsg struct {
	typ  websocket.MessageType
	data []byte
}

func newRelay(conn *websocket.Conn, h http.Handler, dial func(context.Context, string, http.Header) (*websocket.Conn, error)) *relay {
	return &relay{conn: conn, handler: h, dialGuest: dial, streams: map[uint32]*stream{}}
}

func (r *relay) sendControl(c tunnel.Control) error {
	b, _ := json.Marshal(c)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return r.conn.Write(ctx, websocket.MessageText, b)
}

func (r *relay) sendData(kind byte, s uint32, p []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return r.conn.Write(ctx, websocket.MessageBinary, tunnel.Frame(kind, s, p))
}

func (r *relay) drop(s uint32) {
	r.mu.Lock()
	st := r.streams[s]
	delete(r.streams, s)
	r.mu.Unlock()
	if st != nil {
		st.cancel()
	}
}

// closeAll cancels every stream, when the controller connection ends.
func (r *relay) closeAll() {
	r.mu.Lock()
	streams := r.streams
	r.streams = map[uint32]*stream{}
	r.mu.Unlock()
	for _, st := range streams {
		st.cancel()
	}
}

// handleControl processes a text frame from the controller. It returns false for frames it does not know, which the
// caller may handle itself.
func (r *relay) handleControl(c tunnel.Control) bool {
	switch c.T {
	case "req":
		// Internal endpoints answer only the controller's own calls; a client's path must be a plain one.
		if !c.I && !clientPathOK(pathOf(c.P)) {
			go r.refuse(c.S)
			return true
		}
		ctx, cancel := context.WithCancel(context.Background())
		st := &stream{cancel: cancel, window: c.W, credit: make(chan struct{}, 1)}
		if c.WS {
			st.ws = make(chan wsMsg, 64)
		} else {
			st.body = make(chan []byte, 64)
		}
		r.mu.Lock()
		r.streams[c.S] = st
		r.mu.Unlock()
		if c.WS {
			go r.serveWS(ctx, c, st)
		} else {
			go r.serveHTTP(ctx, c, st)
		}
	case "end":
		r.mu.Lock()
		st := r.streams[c.S]
		if st != nil && !st.closed {
			st.closed = true
			if st.body != nil {
				close(st.body)
			}
			if st.ws != nil {
				close(st.ws)
			}
		}
		r.mu.Unlock()
	case "cancel":
		r.drop(c.S)
	case "ack":
		r.mu.Lock()
		st := r.streams[c.S]
		r.mu.Unlock()
		if st != nil {
			st.ack(c.N)
		}
	default:
		return false
	}
	return true
}

// refuse answers a request the agent will not serve with a 404, the way an unknown path is answered.
func (r *relay) refuse(s uint32) {
	_ = r.sendControl(tunnel.Control{T: "res", S: s, St: 404, H: map[string]string{"content-type": "application/json"}})
	_ = r.sendData(tunnel.KindResBody, s, []byte(`{"error":{"code":"not_found","message":"not found"}}`))
	_ = r.sendControl(tunnel.Control{T: "end", S: s})
}

// handleData processes a binary frame from the controller.
func (r *relay) handleData(b []byte) {
	kind, s, p, err := tunnel.Parse(b)
	if err != nil {
		return
	}
	r.mu.Lock()
	st := r.streams[s]
	r.mu.Unlock()
	if st == nil || st.closed {
		return
	}
	data := append([]byte(nil), p...)
	switch kind {
	case tunnel.KindReqBody:
		if st.body != nil {
			st.body <- data
		}
	case tunnel.KindWSText, tunnel.KindWSBinary:
		if st.ws != nil {
			typ := websocket.MessageBinary
			if kind == tunnel.KindWSText {
				typ = websocket.MessageText
			}
			st.ws <- wsMsg{typ, data}
		}
	}
}

// chanReader turns the body channel into an io.Reader.
type chanReader struct {
	ch  <-chan []byte
	buf []byte
}

func (c *chanReader) Read(p []byte) (int, error) {
	for len(c.buf) == 0 {
		b, ok := <-c.ch
		if !ok {
			return 0, io.EOF
		}
		c.buf = b
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

// tunnelWriter is the http.ResponseWriter of a tunnelled request: the head goes as a "res" frame, the body as data
// frames as soon as it is written.
type tunnelWriter struct {
	r      *relay
	s      uint32
	header http.Header
	sent   bool
	failed bool
	// st and ctx bound the body by the stream's window (nil st: no window).
	st  *stream
	ctx context.Context
}

func (w *tunnelWriter) Header() http.Header { return w.header }

func (w *tunnelWriter) WriteHeader(status int) {
	if w.sent {
		return
	}
	w.sent = true
	h := map[string]string{}
	var cookies []string
	for k, v := range w.header {
		if strings.EqualFold(k, "Set-Cookie") {
			cookies = append(cookies, v...)
			continue
		}
		h[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	// A cookie's Expires holds a comma, so Set-Cookie values travel one by one, never joined.
	if len(cookies) > 0 {
		h["set-cookie"] = cookies[0]
	}
	if w.r.sendControl(tunnel.Control{T: "res", S: w.s, St: status, H: h, C: cookies}) != nil {
		w.failed = true
	}
}

func (w *tunnelWriter) Write(p []byte) (int, error) {
	if !w.sent {
		w.WriteHeader(200)
	}
	if w.failed {
		return 0, io.ErrClosedPipe
	}
	n := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = chunk[:maxChunk]
		}
		if w.st != nil {
			if err := w.st.reserve(w.ctx, int64(len(chunk))); err != nil {
				w.failed = true
				return n, err
			}
		}
		if err := w.r.sendData(tunnel.KindResBody, w.s, chunk); err != nil {
			w.failed = true
			return n, err
		}
		n += len(chunk)
		p = p[len(chunk):]
	}
	return n, nil
}

func (w *tunnelWriter) Flush() {}

func (r *relay) serveHTTP(ctx context.Context, c tunnel.Control, st *stream) {
	defer r.drop(c.S)
	req, err := http.NewRequestWithContext(ctx, c.M, "http://sandbox"+c.P, &chanReader{ch: st.body})
	if err != nil {
		_ = r.sendControl(tunnel.Control{T: "err", S: c.S, E: err.Error()})
		return
	}
	for k, v := range c.H {
		req.Header.Set(k, v)
	}
	// An unknown length must be -1: a server request with ContentLength 0 counts as having no body, and the reverse
	// proxy to the guest would drop it.
	req.ContentLength = -1
	if cl := c.H["content-length"]; cl != "" {
		fmt.Sscan(cl, &req.ContentLength)
	} else if c.M == "GET" || c.M == "HEAD" {
		req.ContentLength = 0
	}
	w := &tunnelWriter{r: r, s: c.S, header: http.Header{}, st: st, ctx: ctx}
	func() {
		defer func() {
			if p := recover(); p != nil {
				log.Printf("relay: handler panic on %s %s: %v", c.M, c.P, p)
				if !w.sent {
					http.Error(w, "internal error", 500)
				}
			}
		}()
		r.handler.ServeHTTP(w, req)
	}()
	if !w.sent {
		w.WriteHeader(200)
	}
	// Drain anything left of the request body so the reader goroutine is not stuck.
	go func() {
		for range st.body {
		}
	}()
	_ = r.sendControl(tunnel.Control{T: "end", S: c.S})
}

// guestWSHeader is what a tunnelled WebSocket carries to the app: its subprotocol and the app's cookies (the controller
// sends cookies only from the sandbox's own preview host).
func guestWSHeader(in map[string]string) http.Header {
	h := http.Header{}
	for k, v := range in {
		// The app's host on its own origin (set by the controller alone; the agent's port proxy hands it to the app).
		if k == "sec-websocket-protocol" || k == "cookie" || k == "x-odr-app-host" || k == "x-odr-app-host-mask" {
			h.Set(k, v)
		}
	}
	return h
}

func (r *relay) serveWS(ctx context.Context, c tunnel.Control, st *stream) {
	defer r.drop(c.S)
	gws, err := r.dialGuest(ctx, c.P, guestWSHeader(c.H))
	if err != nil {
		_ = r.sendControl(tunnel.Control{T: "res", S: c.S, St: 502, H: map[string]string{"content-type": "text/plain"}})
		_ = r.sendData(tunnel.KindResBody, c.S, []byte(err.Error()))
		_ = r.sendControl(tunnel.Control{T: "end", S: c.S})
		return
	}
	gws.SetReadLimit(16 << 20)
	defer gws.CloseNow()
	// The subprotocol the app chose goes back with the 101: a client that offered some (noVNC's "binary") closes a
	// socket whose answer names none.
	res := tunnel.Control{T: "res", S: c.S, St: 101}
	if p := gws.Subprotocol(); p != "" {
		res.H = map[string]string{"sec-websocket-protocol": p}
	}
	_ = r.sendControl(res)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			typ, data, err := gws.Read(ctx)
			if err != nil {
				return
			}
			kind := tunnel.KindWSBinary
			if typ == websocket.MessageText {
				kind = tunnel.KindWSText
			}
			if r.sendData(kind, c.S, data) != nil {
				return
			}
		}
	}()
loop:
	for {
		select {
		case m, ok := <-st.ws:
			if !ok {
				break loop
			}
			if gws.Write(ctx, m.typ, m.data) != nil {
				break loop
			}
		case <-done:
			break loop
		case <-ctx.Done():
			break loop
		}
	}
	_ = gws.Close(websocket.StatusNormalClosure, "")
	_ = r.sendControl(tunnel.Control{T: "end", S: c.S})
}
