// Package guestmux is the host's side of the guest mux (engine/mux/SPEC.md): one connection to a sandbox's data-plane
// agent, many streams on it, each with its own flow-control window. The sandbox API turns each data-plane call into
// one stream (spec section 8).
//
// A connection that a checkpoint, fork or resume resets is not a client hanging up: a client made with a redial
// function reconnects and resumes every open stream as spec section 5.2 says (exec and attach re-attach from the
// output bytes already received; reads reopen from where they were; atomic writes are written again whole; watches
// and idle reports reopen; unary operations run again), and no command is killed. Output is exactly once across a
// reset: a frame the old connection's reader delivers after its stream resumed is dropped (frame), never repeated or
// counted, and the guest keeps an exited session until every stream it closed with the exit has acknowledged that
// close, so a resumed stream gets the last output and the exit code. There are two exceptions: output that leaves
// the session's ring while the host is away is lost (past its 1 MiB, or given up when all rings reach 64 MiB), and
// Dropped counts it; and an exited session the guest no longer keeps when the host re-attaches (pushed out of the 64
// kept ones, one host connection was up 20 s without reading its exit, or its 5 minutes of lingering after the host
// read its exit ended) loses its last output and exit code: the re-attach gets session_not_found, and an exec sent
// again after its lost reply gets session_exists, so the command never runs twice. Standard input is at least once, in order: the guest passes on every byte it
// received before the reset, then the bytes it had not yet granted back are sent again, so a process may read that run
// of input twice, right after its first copy (exactly once needs an input offset in the attach reply, a spec change).
// Only port connections end, as after a network failure: the guest's TCP socket is gone.
package guestmux

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mux "github.com/blink-new/blinkvm/engine/mux/go"
)

// Port is the data-plane agent's vsock port (the guest's control agent listens on 10789).
const Port = 10790

// InitialWindow is the per-stream flow-control window granted at open (spec section 3.2).
const InitialWindow = 262144

const (
	initialWindow = InitialWindow
	// maxOutstanding caps the bytes sent on all streams and not yet granted back (spec section 3.2).
	maxOutstanding = 64 << 20
	// reconnectFor is how long a reset connection is redialled before its streams fail.
	reconnectFor = 20 * time.Second
)

// Error is a stream's or the connection's error: a reset's code and message.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Errno   int    `json:"errno,omitempty"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Status is the sandbox API's HTTP status for the error's code (spec section 7).
func (e *Error) Status() int {
	switch e.Code {
	case "bad_request", "is_a_directory", "not_directory", "exec_failed", "login_unsupported":
		return 400
	case "permission_denied":
		return 403
	case "not_found", "session_not_found":
		return 404
	case "already_exists", "not_empty", "read_only", "session_exists", "session_busy", "stdin_closed":
		return 409
	case "too_many_streams":
		return 429
	case "cancelled":
		return 499
	case "unknown_op":
		return 501
	case "protocol_error", "frame_too_large", "flow_control", "unsupported_version", "connection_refused":
		return 502
	case "shutdown", "connection_lost":
		return 503
	case "timeout":
		return 504
	case "no_space":
		return 507
	}
	return 500
}

// spoolBudget is the most of its uploads a client keeps, all streams together, to write them again after a reset.
// An upload past it keeps nothing and fails on a reset; the caller retries it whole (uploads are idempotent).
var spoolBudget int64 = 128 << 20

// ErrConnectionLost is what open streams report when the connection ends and cannot be resumed.
var ErrConnectionLost = &Error{Code: "connection_lost", Message: "the connection to the guest ended"}

// Redial reaches the agent again after a reset: a fresh connection, past any transport preamble.
type Redial func(ctx context.Context) (net.Conn, *bufio.Reader, error)

// Client is one mux connection, resumed across resets when it has a Redial. It is safe for concurrent use; each
// stream is used by one goroutine at a time (a reader and a writer may run at once).
type Client struct {
	redial Redial

	// wmu serializes writes; stream IDs are taken under it so opens reach the guest in increasing order.
	wmu sync.Mutex
	mu  sync.Mutex
	c   net.Conn
	r   *bufio.Reader
	// gen counts connections; a frame built for one generation is never written on the next.
	gen     int
	up      chan struct{} // closed while connected
	next    uint32
	streams map[uint32]*Stream
	err     error
	closed  bool
	done    chan struct{}
	// credit wakes writers waiting on the connection's outstanding cap.
	credit chan struct{}
	Hello  map[string]any
	// Resets counts connections resumed after a reset.
	Resets int
	// spooled is the upload bytes kept by streams that can still write theirs again (spoolBudget caps it).
	// It is atomic, never under m.mu: a stream counts its bytes holding its own lock, and the client takes m.mu before
	// a stream's lock.
	spooled atomic.Int64
	// frameHook, for tests only, runs on the reader before (handled false) and after (true) it handles a frame.
	frameHook atomic.Pointer[func(gen int, f mux.Frame, handled bool)]
	// reopenHook, for tests only, runs when a reopen for connection gen starts (done false) and when it returns.
	reopenHook atomic.Pointer[func(gen int, done bool)]
}

// Dial connects to a guest's data-plane agent through Firecracker's vsock proxy (the VM's v.sock), and redials it
// the same way after a reset.
// ErrPortRefused is a guest that refused the agent's port: the VMM closed the connection before "OK", so nothing in
// the guest listens there (a root file system without the agent).
var ErrPortRefused = errors.New("the guest refused the agent's port")

const (
	// vsockAttemptTimeout bounds a mux hello handshake or steady-state redial attempt.
	vsockAttemptTimeout = 250 * time.Millisecond
	// dialRetryBudget bounds total retry time in Dial / DialRetry when ctx has no shorter deadline.
	dialRetryBudget = 5 * time.Second
)

// vsockConnectTimeout escalates the per-attempt vsock CONNECT deadline (12 -> 25 -> 60 -> 125 -> 250 ms) so a first
// CONNECT dropped in Firecracker's post-restore TRANSPORT_RESET window recovers in ~12 ms instead of stalling 25-250 ms,
// while slower replies under heavy CPU contention still succeed on later attempts within dialRetryBudget.
func vsockConnectTimeout(attempt int) time.Duration {
	switch attempt {
	case 0:
		return 12 * time.Millisecond
	case 1:
		return 25 * time.Millisecond
	case 2:
		return 60 * time.Millisecond
	case 3:
		return 125 * time.Millisecond
	default:
		return vsockAttemptTimeout
	}
}

// vsockHelloTimeout escalates the per-attempt mux HELLO deadline (25 -> 75 -> 150 -> 250 ms). Because blink-guest
// writes its HELLO frame immediately inside accept() before waiting for host bytes, a post-restore TRANSPORT_RESET
// that drops the first HELLO recovers in ~25 ms instead of stalling 100-250 ms, while slower guests still succeed on
// later attempts without racing a second concurrent connection against blink-guest's single active link.
func vsockHelloTimeout(attempt int) time.Duration {
	switch attempt {
	case 0:
		return 25 * time.Millisecond
	case 1:
		return 75 * time.Millisecond
	case 2:
		return 150 * time.Millisecond
	default:
		return vsockAttemptTimeout
	}
}

func Dial(ctx context.Context, uds string) (*Client, error) {
	return DialRetry(ctx, uds, false)
}

// DialRetry connects to the guest's data-plane agent over Firecracker's vsock proxy and retries transient dial/handshake
// stalls (such as a CONNECT dropped during post-restore vsock TRANSPORT_RESET). When retryRefused is true (a guest that
// has already answered the data-plane port before going local/resetting), transient ErrPortRefused is retried as well;
// when false, ErrPortRefused returns immediately so no-agent templates fail fast.
func DialRetry(ctx context.Context, uds string, retryRefused bool) (*Client, error) {
	redial := func(ctx context.Context) (net.Conn, *bufio.Reader, error) {
		return dialVsockAttempt(ctx, uds, vsockAttemptTimeout)
	}
	deadline := time.Now().Add(dialRetryBudget)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	wait := time.Millisecond
	attempt := 0
	var lastErr error
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, context.DeadlineExceeded
		}
		attemptIdx := attempt
		attemptTO := min(vsockConnectTimeout(attemptIdx), rem)
		attempt++
		c, r, err := dialVsockAttempt(ctx, uds, attemptTO)
		if err == nil {
			rem = time.Until(deadline)
			if rem <= 0 {
				c.Close()
				return nil, context.DeadlineExceeded
			}
			mc, err := startAttempt(ctx, c, r, redial, min(vsockHelloTimeout(attemptIdx), rem))
			if err == nil {
				return mc, nil
			}
			lastErr = err
		} else {
			lastErr = err
			if !retryRefused && errors.Is(err, ErrPortRefused) {
				return nil, err
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		rem = time.Until(deadline)
		if rem <= 0 {
			return nil, lastErr
		}
		// Skip the inter-attempt sleep when the previous attempt already waited out a per-attempt timeout (e.g.
		// TRANSPORT_RESET swallowed CONNECT or HELLO), so the retry fires immediately.
		var netErr net.Error
		if errors.As(lastErr, &netErr) && netErr.Timeout() {
			continue
		}
		sleep := min(wait, rem)
		t := time.NewTimer(sleep)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
		wait = min(wait*2, 10*time.Millisecond)
	}
}

func dialVsockAttempt(ctx context.Context, uds string, attemptTimeout time.Duration) (net.Conn, *bufio.Reader, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", uds)
	if err != nil {
		return nil, nil, err
	}
	deadline := time.Now().Add(attemptTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	if _, err := fmt.Fprintf(c, "CONNECT %d\n", Port); err != nil {
		stop()
		c.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, err
	}
	r := bufio.NewReaderSize(c, 1<<20)
	line, err := r.ReadString('\n')
	if !stop() {
		c.Close()
		return nil, nil, ctx.Err()
	}
	if err != nil || !strings.HasPrefix(line, "OK ") {
		c.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if line == "" && errors.Is(err, io.EOF) {
			// Firecracker answers a port nothing in the guest listens on by closing the connection before "OK".
			return nil, nil, fmt.Errorf("vsock connect to port %d: %w", Port, ErrPortRefused)
		}
		return nil, nil, fmt.Errorf("vsock connect to port %d: %q %v", Port, strings.TrimSpace(line), err)
	}
	return c, r, nil
}

// New runs the handshake on a connection that already reaches the agent (tests, other transports); with a redial
// function the client resumes its streams after a reset.
func New(c net.Conn, redial ...Redial) (*Client, error) {
	var rd Redial
	if len(redial) > 0 {
		rd = redial[0]
	}
	return start(context.Background(), c, bufio.NewReaderSize(c, 1<<20), rd)
}

func start(ctx context.Context, c net.Conn, r *bufio.Reader, redial Redial) (*Client, error) {
	return startAttempt(ctx, c, r, redial, 5*time.Second)
}

func startAttempt(ctx context.Context, c net.Conn, r *bufio.Reader, redial Redial, attemptTimeout time.Duration) (*Client, error) {
	hello, err := handshakeAttempt(ctx, c, r, attemptTimeout)
	if err != nil {
		c.Close()
		return nil, err
	}
	up := make(chan struct{})
	close(up)
	m := &Client{redial: redial, c: c, r: r, up: up, next: 1, streams: map[uint32]*Stream{}, done: make(chan struct{}),
		credit: make(chan struct{}, 1), Hello: hello}
	go m.loop(c, r, 0)
	return m, nil
}

func handshakeAttempt(ctx context.Context, c net.Conn, r *bufio.Reader, attemptTimeout time.Duration) (map[string]any, error) {
	deadline := time.Now().Add(attemptTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	if _, err := c.Write(mux.AppendFrame(nil, 0, mux.TypeOpen, 0, []byte(`{"mux":1,"role":"host","agent":"odr-hostd"}`))); err != nil {
		stop()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	f, err := readFrame(r)
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil || f.Stream != 0 || f.Type != mux.TypeOpen {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("no hello from the guest: %v", err)
	}
	var hello map[string]any
	_ = json.Unmarshal(f.Payload, &hello)
	_ = c.SetDeadline(time.Time{})
	return hello, nil
}

// Err is the connection's error once it has ended for good, else nil.
// HasFeature says whether the guest's current hello lists f under "features", read under the lock a reset takes when it
// replaces the hello.
func (m *Client) HasFeature(f string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	fs, _ := m.Hello["features"].([]any)
	for _, x := range fs {
		if x == f {
			return true
		}
	}
	return false
}

func (m *Client) Err() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

// Close ends the connection for good; its open streams report ErrConnectionLost.
func (m *Client) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.fail(ErrConnectionLost)
	return nil
}

func readFrame(r *bufio.Reader) (mux.Frame, error) {
	var h [mux.HeaderSize]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return mux.Frame{}, err
	}
	n := binary.LittleEndian.Uint32(h[8:12])
	if n > mux.MaxPayload {
		return mux.Frame{}, &Error{Code: "frame_too_large", Message: fmt.Sprintf("%d bytes", n)}
	}
	buf := make([]byte, mux.HeaderSize+int(n))
	copy(buf, h[:])
	if _, err := io.ReadFull(r, buf[mux.HeaderSize:]); err != nil {
		return mux.Frame{}, err
	}
	f, _, err := mux.Parse(buf)
	return f, err
}

// writeGen writes frames built for connection generation gen; false when that connection is gone (the frames are
// dropped: a resumed stream sends again from its log).
func (m *Client) writeGen(gen int, b []byte) bool {
	m.wmu.Lock()
	defer m.wmu.Unlock()
	m.mu.Lock()
	c, cur, err := m.c, m.gen, m.err
	m.mu.Unlock()
	if err != nil || cur != gen {
		return false
	}
	if _, err := c.Write(b); err != nil {
		_ = c.Close() // the reader sees it and reconnects
		return false
	}
	return true
}

// connected waits until the client has a live connection and returns its generation.
func (m *Client) connected(ctx context.Context) (int, error) {
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		m.mu.Lock()
		up, gen, err := m.up, m.gen, m.err
		m.mu.Unlock()
		if err != nil {
			return 0, err
		}
		select {
		case <-up:
			return gen, nil
		default:
		}
		select {
		case <-up:
		case <-m.done:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

func (m *Client) fail(err error) { m.failOn(-1, err) }

// failOn ends the client for good with err, unless gen is a connection other than the current one (-1: any). It
// reports whether it did.
func (m *Client) failOn(gen int, err error) bool {
	m.mu.Lock()
	if m.err != nil || (gen >= 0 && m.gen != gen) {
		m.mu.Unlock()
		return false
	}
	m.err = err
	streams := m.streams
	m.streams = map[uint32]*Stream{}
	c := m.c
	m.mu.Unlock()
	for _, s := range streams {
		s.update(func() {
			if s.err == nil && !s.closed {
				s.err = err // the reason: a lost connection, the guest's reset, or another VM
			}
			s.releaseSpool()
		})
	}
	// done wakes waiters only once their streams hold the reason, so none reports a bare lost connection instead.
	close(m.done)
	_ = c.Close()
	return true
}

// Done returns a channel that closes once this mux client has permanently stopped.
func (m *Client) Done() <-chan struct{} {
	return m.done
}

func (m *Client) loop(c net.Conn, r *bufio.Reader, gen int) {
	for {
		f, err := readFrame(r)
		if err != nil {
			m.lost(c, gen)
			return
		}
		h := m.frameHook.Load()
		if f.Stream == 0 {
			if h != nil {
				(*h)(gen, f, false)
			}
			switch f.Type {
			case mux.TypePing:
				if f.Flags&mux.FlagACK == 0 {
					ack := mux.AppendFrame(nil, 0, mux.TypePing, mux.FlagACK, f.Payload)
					go m.writeGen(gen, ack) // never write on the reader
				}
			case mux.TypeReset:
				e := &Error{}
				_ = json.Unmarshal(f.Payload, e)
				// The guest's reset of an older connection, still in its reader after the client moved on, says nothing
				// about the current one.
				if m.failOn(gen, e) {
					return
				}
			}
			if h != nil {
				(*h)(gen, f, true)
			}
			continue
		}
		m.mu.Lock()
		s := m.streams[f.Stream]
		m.mu.Unlock()
		if s == nil {
			// A late frame for a stream this side already finished (spec 3.1, rule 5).
			continue
		}
		if h != nil {
			(*h)(gen, f, false)
		}
		m.frame(s, gen, f)
		if h != nil {
			(*h)(gen, f, true)
		}
	}
}

// frame hands a stream a frame read on connection gen.
func (m *Client) frame(s *Stream, gen int, f mux.Frame) {
	var reply, res map[string]any
	var data []byte
	e := &Error{}
	switch f.Type {
	case mux.TypeOpen:
		_ = json.Unmarshal(f.Payload, &reply)
	case mux.TypeData:
		data = append([]byte(nil), f.Payload...)
	case mux.TypeClose:
		_ = json.Unmarshal(f.Payload, &res)
		if res == nil {
			res = map[string]any{}
		}
	case mux.TypeReset:
		_ = json.Unmarshal(f.Payload, e)
		if e.Code == "" {
			e.Code = "internal"
		}
	}
	s.mu.Lock()
	// A frame from an older connection's reader, of any kind, is dropped here. The old reader can still hold frames
	// after a reset; once the stream has resumed (resumeAs moves it to the new connection in the same critical
	// section that sets its resume offset), the new connection sends those bytes, credits and results again, so taking
	// the old ones too would repeat output, count it twice or end a stream that goes on.
	if s.gen != gen {
		s.mu.Unlock()
		return
	}
	var wake, forget, reopen bool
	switch f.Type {
	case mux.TypeOpen:
		if s.replied {
			// The reply of a resumed stream: the caller had its reply. An attach that came back after its bytes left
			// the ring says how many were lost.
			if d, ok := reply["offset"].(float64); ok && s.op == "attach" && int64(d) > s.resumeAt {
				s.dropped += int64(d) - s.resumeAt
			}
			// A resumed watch is in place now: its reader is told to list the tree again, before its first event.
			if s.relist {
				s.relist = false
				s.chunks = append(s.chunks, Chunk{Data: []byte(`{"type":"overflow","missed":1,"reason":"the connection to the guest was made again"}` + "\n")})
			}
		} else {
			s.reply, s.replied = reply, true
		}
	case mux.TypeData:
		s.recv += int64(len(data))
		if len(data) > 0 {
			s.chunks = append(s.chunks, Chunk{Data: data, Stderr: f.Flags&mux.FlagStderr != 0, gen: s.gen})
		}
		if f.Flags&mux.FlagFIN != 0 {
			s.fin = true
		}
	case mux.TypeWindow:
		if len(f.Payload) == 4 {
			n := int64(binary.LittleEndian.Uint32(f.Payload))
			s.window += n
			s.granted += n
			// What the guest granted back it has passed on: drop it from the log, unless the whole upload must be
			// written again after a reset (an atomic write discards a partial file).
			if !s.keepAll {
				k := min(n, int64(s.outSent))
				s.out = s.out[k:]
				s.outSent -= int(k)
			}
			wake = true
		}
	case mux.TypeClose:
		s.result, s.closed = res, true
	case mux.TypeReset:
		switch {
		case e.Code == "session_exists" && s.retryExecLocked():
			// An exec sent again after a reset that finds its session had arrived: attach to it from the start.
			reopen = true
		case s.retried && e.Code == "not_found" && (s.op == "fs.move" || s.op == "fs.remove"):
			// A move or remove run again after a reset finds its work already done.
			s.result, s.closed = map[string]any{}, true
			forget = true
		default:
			s.err, s.reset = e, true
			s.releaseSpool()
			forget = true
		}
	}
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
	if wake {
		m.wake()
	}
	if reopen {
		// Not on the reader: a write here could wait on a guest that waits for this reader.
		go m.reopen(s, gen)
	}
	if forget {
		m.forget(s)
	}
}

// lost handles a connection that ended: it fails the streams, or reconnects and resumes them.
func (m *Client) lost(c net.Conn, gen int) {
	m.mu.Lock()
	if m.err != nil || m.closed || m.redial == nil || m.gen != gen {
		end := m.redial == nil || m.closed
		m.mu.Unlock()
		if end {
			m.fail(ErrConnectionLost)
		}
		return
	}
	m.gen++
	m.up = make(chan struct{})
	m.mu.Unlock()
	_ = c.Close()
	go m.reconnect(gen + 1)
}

// Reset drops the connection and resumes every stream on a new one. Call it after anything that resets the guest's
// vsock without the host's end noticing: a snapshot of a running VM ends the guest's connections, but the VMM leaves
// the host's open, so a stream that only reads (a command's output) would wait on it forever.
func (m *Client) Reset() {
	m.mu.Lock()
	c, gen, up := m.c, m.gen, m.up
	ok := m.err == nil && !m.closed && m.redial != nil
	m.mu.Unlock()
	select {
	case <-up:
	default:
		return // already reconnecting
	}
	if ok {
		m.lost(c, gen)
	}
}

func (m *Client) reconnect(gen int) {
	deadline := time.Now().Add(reconnectFor)
	var c net.Conn
	var r *bufio.Reader
	var hello map[string]any
	wait := 10 * time.Millisecond
	for {
		ctx, cancel := context.WithTimeout(context.Background(), vsockAttemptTimeout)
		var err error
		c, r, err = m.redial(ctx)
		cancel()
		if err == nil {
			if hello, err = handshakeAttempt(context.Background(), c, r, vsockAttemptTimeout); err == nil {
				break
			}
			c.Close()
		}
		if time.Now().After(deadline) || m.Err() != nil {
			log.Printf("guestmux: could not reconnect after a reset: %v", err)
			m.fail(ErrConnectionLost)
			return
		}
		time.Sleep(wait)
		wait = min(wait*2, 100*time.Millisecond)
	}
	// A changed generation is another VM (a clone or a restore), and a changed boot a restarted agent: either way its
	// sessions are not these streams'.
	m.mu.Lock()
	for _, k := range []string{"generation", "boot"} {
		if v, ok := m.Hello[k]; ok && fmt.Sprint(hello[k]) != fmt.Sprint(v) {
			m.mu.Unlock()
			c.Close()
			log.Printf("guestmux: after a reset the guest's %s is %v, was %v: streams end", k, hello[k], v)
			m.fail(&Error{Code: "connection_lost", Message: "the guest is not the same any more (its " + k + " changed)"})
			return
		}
	}
	m.mu.Unlock()

	m.wmu.Lock()
	m.mu.Lock()
	if m.err != nil || m.gen != gen {
		m.mu.Unlock()
		m.wmu.Unlock()
		c.Close()
		return
	}
	old := m.streams
	ids := make([]uint32, 0, len(old))
	for id := range old {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	m.streams = map[uint32]*Stream{}
	m.c, m.r, m.Hello = c, r, hello
	m.Resets++
	var opens []byte
	var failed, resumed []*Stream
	for _, id := range ids {
		s := old[id]
		nid := m.next
		op, args, ok := s.resumeAs(nid, gen)
		if !ok {
			failed = append(failed, s)
			continue
		}
		body, _ := json.Marshal(map[string]any{"op": op, "args": args})
		m.next += 2
		m.streams[nid] = s
		s.update(func() {}) // wakes a writer waiting on the old connection's window
		opens = mux.AppendFrame(opens, nid, mux.TypeOpen, 0, body)
		resumed = append(resumed, s)
	}
	m.mu.Unlock()
	_, werr := c.Write(opens)
	m.wmu.Unlock()
	names := make([]string, 0, len(resumed))
	for _, s := range resumed {
		names = append(names, s.op)
	}
	ended := make([]string, 0, len(failed))
	for _, s := range failed {
		ended = append(ended, s.op)
	}
	log.Printf("guestmux: connection reset, resumed %d streams %v, ended %d %v", len(resumed), names, len(failed), ended)
	for _, s := range failed {
		s.update(func() {
			if s.err == nil && !s.closed {
				s.err = ErrConnectionLost
			}
			s.releaseSpool()
		})
	}
	if werr != nil {
		_ = c.Close()
	}
	m.mu.Lock()
	close(m.up)
	m.mu.Unlock()
	go m.loop(c, r, gen)
	// Input the guest had not passed on, or a whole upload, goes again.
	for _, s := range resumed {
		go func() { _ = s.flush(context.Background()) }()
	}
}

// reserve counts n more upload bytes against the spool budget, or nothing and false when they would pass it.
func (m *Client) reserve(n int64) bool {
	for {
		cur := m.spooled.Load()
		if cur+n > spoolBudget {
			return false
		}
		if m.spooled.CompareAndSwap(cur, cur+n) {
			return true
		}
	}
}

// releaseSpool gives back the stream's share of the spool budget; every end of a stream calls it. It needs s.mu and
// takes no other lock.
func (s *Stream) releaseSpool() {
	if !s.keepAll {
		return
	}
	s.keepAll = false
	s.m.spooled.Add(-int64(len(s.out)))
	s.out = nil
	s.outSent = 0
}

func (m *Client) wake() {
	select {
	case m.credit <- struct{}{}:
	default:
	}
}

func (m *Client) forget(s *Stream) {
	m.mu.Lock()
	s.mu.Lock()
	id := s.id
	s.mu.Unlock()
	if m.streams[id] == s {
		delete(m.streams, id)
	}
	m.mu.Unlock()
	m.wake()
}

// outstanding is the bytes sent on all streams and not yet granted back.
func (m *Client) outstanding() int64 {
	m.mu.Lock()
	all := make([]*Stream, 0, len(m.streams))
	for _, s := range m.streams {
		all = append(all, s)
	}
	m.mu.Unlock()
	var n int64
	for _, s := range all {
		s.mu.Lock()
		if o := s.sent - s.granted; o > 0 {
			n += o
		}
		s.mu.Unlock()
	}
	return n
}

// Open starts an operation; data may be given to send right after the open, with fin to end the input there.
func (m *Client) Open(op string, args any, data []byte, fin bool) (*Stream, error) {
	return m.OpenContext(context.Background(), op, args, data, fin)
}

// OpenContext is Open bounded by ctx while waiting for the mux connection to come up.
func (m *Client) OpenContext(ctx context.Context, op string, args any, data []byte, fin bool) (*Stream, error) {
	if len(data) > initialWindow || len(data) > mux.MaxPayload {
		return nil, errors.New("guestmux: open data larger than the initial window")
	}
	body, err := json.Marshal(map[string]any{"op": op, "args": args})
	if err != nil {
		return nil, err
	}
	if len(body) > mux.MaxJSON {
		return nil, &Error{Code: "bad_request", Message: "arguments larger than 64 KiB"}
	}
	if _, err := m.connected(ctx); err != nil {
		return nil, err
	}
	m.wmu.Lock()
	defer m.wmu.Unlock()
	m.mu.Lock()
	if m.err != nil {
		err := m.err
		m.mu.Unlock()
		return nil, err
	}
	id, gen, c := m.next, m.gen, m.c
	m.next += 2
	// Keep the marshaled open payload and unmarshal args lazily only if the connection resets and needs resumeArgs.
	s := &Stream{m: m, id: id, gen: gen, op: op, rawBody: body, window: initialWindow, changed: make(chan struct{}),
		keepAll: op == "fs.write"}
	m.streams[id] = s
	m.mu.Unlock()
	b := mux.AppendFrame(nil, id, mux.TypeOpen, 0, body)
	if data != nil || fin {
		s.out = append(s.out, data...)
		s.outSent = len(data)
		flags := uint8(0)
		if fin {
			flags = mux.FlagFIN
			s.finWanted, s.finSent = true, true
		}
		b = mux.AppendFrame(b, id, mux.TypeData, flags, data)
		s.window -= int64(len(data))
		s.sent += int64(len(data))
	}
	if _, err := c.Write(b); err != nil {
		_ = c.Close() // the reader reconnects and resumes this stream, or fails it
	}
	return s, nil
}

// Unary runs an operation that answers with its close alone and returns that close's result.
func (m *Client) Unary(ctx context.Context, op string, args any) (map[string]any, error) {
	s, err := m.Open(op, args, nil, false)
	if err != nil {
		return nil, err
	}
	defer s.Abort()
	return s.Result(ctx)
}

// decodedArgs returns the stream's arguments map, decoding rawBody on demand (only needed across connection resets).
// Caller holds s.mu.
func (s *Stream) decodedArgs() map[string]any {
	if s.args == nil && len(s.rawBody) > 0 {
		var env struct {
			Args map[string]any `json:"args"`
		}
		_ = json.Unmarshal(s.rawBody, &env)
		s.args = env.Args
		s.rawBody = nil
	}
	return s.args
}

// retryExecLocked reports that a stream is an exec sent again after a reset, and turns it into an attach from the
// start of its output: the guest answered session_exists, so the first exec had arrived. It needs s.mu.
func (s *Stream) retryExecLocked() bool {
	if !s.execAgain || s.op != "exec" {
		return false
	}
	sess, _ := s.decodedArgs()["session"].(string)
	s.execAgain = false
	s.op, s.args, s.rawBody, s.resumeAt, s.recv = "attach", map[string]any{"session": sess, "offset": float64(0)}, nil, 0, 0
	return true
}

// reopen sends a stream's operation again under a new ID on connection gen (an exec that turned into an attach),
// with its input from the start. A stream that a later reset already resumed on a newer connection has its attach
// there: a second one would stay attached on the guest with nobody granting its window back.
func (m *Client) reopen(s *Stream, gen int) {
	if h := m.reopenHook.Load(); h != nil {
		(*h)(gen, false)
		defer (*h)(gen, true)
	}
	m.wmu.Lock()
	m.mu.Lock()
	if m.err != nil {
		m.mu.Unlock()
		m.wmu.Unlock()
		return
	}
	s.mu.Lock()
	if s.gen != gen {
		s.mu.Unlock()
		m.mu.Unlock()
		m.wmu.Unlock()
		return
	}
	old := s.id
	body, _ := json.Marshal(map[string]any{"op": s.op, "args": s.decodedArgs()})
	nid := m.next
	m.next += 2
	s.id = nid
	s.window, s.sent, s.granted, s.outSent, s.finSent = initialWindow, 0, 0, 0, false
	s.mu.Unlock()
	delete(m.streams, old)
	m.streams[nid] = s
	c, cur := m.c, m.gen
	m.mu.Unlock()
	if cur == gen {
		if _, err := c.Write(mux.AppendFrame(nil, nid, mux.TypeOpen, 0, body)); err != nil {
			_ = c.Close()
		}
	}
	m.wmu.Unlock()
	go func() { _ = s.flush(context.Background()) }()
}

// Chunk is one data frame's payload from the guest.
type Chunk struct {
	Data   []byte
	Stderr bool
	// gen is the connection it came on: only a chunk of the current connection is granted back on it.
	gen int
}

// Stream is one operation. Read its reply, then its data, then its result; or Abort it.
type Stream struct {
	m       *Client
	op      string
	args    map[string]any
	rawBody []byte

	wmu sync.Mutex // one flush at a time
	mu  sync.Mutex
	// changed is closed and replaced on every change, so every waiter (a reader and a writer) wakes.
	changed chan struct{}
	id      uint32
	gen     int
	window  int64 // bytes this side may still send on this connection
	sent    int64
	granted int64
	// out is this side's input not yet granted back (or, with keepAll, the whole upload); outSent of it went out on
	// this connection. finWanted is the input's end; finSent says it went out on this connection.
	out       []byte
	outSent   int
	keepAll   bool
	finWanted bool
	finSent   bool
	// recv counts the guest's data bytes received; a resumed stream asks for what follows them.
	recv      int64
	execAgain bool // the exec itself was sent again after a reset (its open may have been lost)
	resumeAt  int64
	dropped   int64
	retried   bool
	// relist: a watch resumed on a new connection owes its reader an overflow line, queued at its OPEN reply.
	relist  bool
	reply   map[string]any
	replied bool
	chunks  []Chunk
	fin     bool
	result  map[string]any
	closed  bool // the guest's close arrived
	reset   bool
	err     error
	ended   bool // this side sent its close or a reset
}

// ID is the stream's number on the current connection.
func (s *Stream) ID() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.id
}

// Dropped is how many output bytes a resumed attach lost because they had left the guest's ring.
func (s *Stream) Dropped() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}

// resumeAs says how the stream continues on a new connection (spec section 5.2), or false when it cannot. A stream
// that continues moves to connection gen as stream id in the same critical section that sets its resume offset, so
// frame drops whatever the old connection's reader still delivers for it.
func (s *Stream) resumeAs(id uint32, gen int) (string, map[string]any, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	op, args, ok := s.resumeArgs()
	if ok {
		s.id, s.gen = id, gen
		s.window, s.sent, s.granted = initialWindow, 0, 0
		s.outSent, s.finSent = 0, false
		s.retried = true
		if op == "fs.watch" {
			// The new watch starts with nothing queued: changes made while the connection was down are not in it, so
			// its reader is told to list the tree again (SPEC 5.2), once the new watch is in place (its OPEN reply)
			// and before its first event.
			s.relist = true
		}
	}
	return op, args, ok
}

// resumeArgs is resumeAs's operation and arguments, and resets the received count they start from. It needs s.mu.
func (s *Stream) resumeArgs() (string, map[string]any, bool) {
	if s.closed || s.reset || s.ended {
		return "", nil, false
	}
	args := map[string]any{}
	for k, v := range s.decodedArgs() {
		args[k] = v
	}
	num := func(k string) int64 {
		f, _ := args[k].(float64)
		return int64(f)
	}
	switch s.op {
	case "exec", "attach":
		sess, _ := args["session"].(string)
		if sess == "" {
			return "", nil, false
		}
		if s.op == "exec" && !s.replied {
			// The open may have been lost in the reset: send the same exec again. Its session makes that safe: if it
			// had arrived, the guest answers session_exists and the stream attaches instead (spec 5.1).
			s.execAgain = true
			return "exec", args, true
		}
		base := int64(0)
		if s.op == "attach" {
			base = num("offset")
		}
		s.resumeAt = base + s.recv
		out := map[string]any{"session": sess, "offset": s.resumeAt}
		if s.op == "attach" {
			for _, k := range []string{"follow", "output"} {
				if v, ok := args[k]; ok {
					out[k] = v
				}
			}
		}
		// The stream becomes an attach: it re-attaches again the same way after a later reset.
		s.op, s.args = "attach", map[string]any{"session": sess, "offset": float64(s.resumeAt)}
		for _, k := range []string{"follow", "output"} {
			if v, ok := out[k]; ok {
				s.args[k] = v
			}
		}
		s.recv = 0
		return "attach", out, true
	case "fs.read":
		args["offset"] = num("offset") + s.recv
		if l, ok := args["length"].(float64); ok {
			args["length"] = int64(l) - s.recv
		}
		s.args = map[string]any{"path": args["path"], "offset": float64(args["offset"].(int64))}
		if l, ok := args["length"].(int64); ok {
			s.args["length"] = float64(l)
		}
		s.recv = 0
		return "fs.read", args, true
	case "fs.write":
		// The guest discarded the partial file (atomic) or writes from offset 0 again: the whole upload goes again.
		if !s.keepAll {
			return "", nil, false
		}
		return "fs.write", args, true
	case "fs.watch", "sys.idle", "sys.events":
		return s.op, args, true
	case "fs.list", "session.list", "proc.list":
		// Lists run again only when no line of them had arrived.
		return s.op, args, s.recv == 0
	case "port.connect", "fs.archive.read", "fs.archive.write":
		return "", nil, false
	}
	// Unary operations run again: all are safe to repeat (a retried move or remove that finds nothing is done).
	return s.op, args, s.recv == 0
}

func (s *Stream) update(f func()) {
	s.mu.Lock()
	f()
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
}

// wait blocks until ready reports true (checked under the lock), the context ends or the stream fails. A reset
// connection is not a failure while it is being resumed.
func (s *Stream) wait(ctx context.Context, ready func() bool) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.mu.Lock()
		ok := ready()
		err := s.err
		changed := s.changed
		s.mu.Unlock()
		if ok {
			return nil
		}
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		case <-s.m.done:
			// One more pass picks up the error fail() set.
			s.mu.Lock()
			if s.err == nil && !s.closed {
				s.err = ErrConnectionLost
			}
			s.mu.Unlock()
		}
	}
}

// Reply waits for a streaming operation's reply. A unary operation, or one refused, has none: the result or the
// error comes back instead.
func (s *Stream) Reply(ctx context.Context) (map[string]any, error) {
	err := s.wait(ctx, func() bool { return s.replied || s.closed })
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if s.replied {
		return s.reply, nil
	}
	return s.result, nil
}

// Next returns the guest's next data, granting the window back as it is taken. At the end of the guest's data it
// returns io.EOF.
func (s *Stream) Next(ctx context.Context) (Chunk, error) {
	if err := ctx.Err(); err != nil {
		return Chunk{}, err
	}
	err := s.wait(ctx, func() bool { return len(s.chunks) > 0 || s.fin || s.closed })
	s.mu.Lock()
	if err != nil && (ctx.Err() != nil || len(s.chunks) == 0) {
		s.mu.Unlock()
		return Chunk{}, err
	}
	if len(s.chunks) == 0 {
		s.mu.Unlock()
		return Chunk{}, io.EOF
	}
	c := s.chunks[0]
	s.chunks = s.chunks[1:]
	// Once the guest has sent FlagFIN (or closed), it will send no more data on this stream, so a WINDOW credit frame is wasted.
	done := s.ended || s.closed || s.fin
	id, gen := s.id, s.gen
	s.mu.Unlock()
	// A chunk from an earlier connection is not granted on this one: the guest's window there started afresh.
	if !done && len(c.Data) > 0 && c.gen == gen {
		s.m.writeGen(gen, mux.AppendFrame(nil, id, mux.TypeWindow, 0, binary.LittleEndian.AppendUint32(nil, uint32(len(c.Data)))))
	}
	return c, nil
}

// Grant lets the guest send n bytes beyond what it may already send (a bulk read grants several MiB at once).
func (s *Stream) Grant(n uint32) error {
	s.mu.Lock()
	id, gen := s.id, s.gen
	s.mu.Unlock()
	s.m.writeGen(gen, mux.AppendFrame(nil, id, mux.TypeWindow, 0, binary.LittleEndian.AppendUint32(nil, n)))
	return nil
}

// Write sends data to the guest within the stream's window and the connection's cap; fin ends the input. It returns
// when the data went out; across a reset it goes out again on the resumed stream.
func (s *Stream) Write(ctx context.Context, p []byte, fin bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed || s.reset {
		s.mu.Unlock()
		return nil // the guest finished first (an error, or it needed no more input): the result says what happened
	}
	if s.keepAll && !s.m.reserve(int64(len(p))) {
		// Past the client's budget: keep nothing more. The bytes the guest has granted go now, so the stream holds
		// only what is in flight; a reset under it fails the upload, and the caller retries it whole.
		s.keepAll = false
		s.m.spooled.Add(-int64(len(s.out)))
		k := min(int(s.granted), s.outSent)
		s.out = s.out[k:]
		s.outSent -= k
	}
	s.out = append(s.out, p...)
	if fin {
		s.finWanted = true
	}
	s.mu.Unlock()
	return s.flush(ctx)
}

// flush sends what of out has not gone out on this connection, then FIN if it is wanted.
func (s *Stream) flush(ctx context.Context) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var frame []byte
		var gen int
		var n int64
		err := s.wait(ctx, func() bool {
			if s.closed || s.reset || s.ended {
				return true
			}
			rest := int64(len(s.out) - s.outSent)
			if rest == 0 {
				return true
			}
			n = min(s.window, rest, mux.MaxPayload)
			return n > 0
		})
		if err != nil {
			return err
		}
		if _, err := s.m.connected(ctx); err != nil {
			return err
		}
		s.mu.Lock()
		if s.closed || s.reset || s.ended {
			s.mu.Unlock()
			return nil
		}
		if err := s.err; err != nil {
			// A reset this stream could not resume (an upload past the spool budget): its frames would go nowhere.
			s.mu.Unlock()
			return err
		}
		rest := int64(len(s.out) - s.outSent)
		if rest == 0 && (!s.finWanted || s.finSent) {
			s.mu.Unlock()
			return nil
		}
		n = min(s.window, rest, mux.MaxPayload)
		if rest > 0 && n <= 0 {
			s.mu.Unlock()
			continue
		}
		last := s.finWanted && n == rest
		flags := uint8(0)
		if last {
			flags = mux.FlagFIN
		}
		frame = mux.AppendFrame(nil, s.id, mux.TypeData, flags, s.out[s.outSent:s.outSent+int(n)])
		gen = s.gen
		s.mu.Unlock()
		for n > 0 && s.m.outstanding()+n > maxOutstanding {
			if err := ctx.Err(); err != nil {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-s.m.credit:
			case <-s.m.done:
				return ErrConnectionLost
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.m.writeGen(gen, frame) {
			s.mu.Lock()
			if s.gen == gen {
				s.outSent += int(n)
				s.window -= n
				s.sent += n
				if last {
					s.finSent = true
				}
			}
			s.mu.Unlock()
		}
		// On a reset the resumed stream starts again from outSent 0; the loop picks it up.
	}
}

// Result waits for the guest's close and answers it; the stream is finished afterwards. A reset is returned as its
// *Error.
func (s *Stream) Result(ctx context.Context) (map[string]any, error) {
	if err := s.wait(ctx, func() bool { return s.closed }); err != nil {
		return nil, err
	}
	s.finish(false, false)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.result, nil
}

// Peek waits for the guest's close and returns its result without answering it: an exit stays unacknowledged, so the
// guest keeps the session and its output for a re-attach, until Ack answers it (or Close detaches without answering).
func (s *Stream) Peek(ctx context.Context) (map[string]any, error) {
	if err := s.wait(ctx, func() bool { return s.closed }); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.result, nil
}

// Ack answers the guest's close (after Peek): the exit is acknowledged and the stream finished.
func (s *Stream) Ack() { s.finish(false, false) }

// Close ends this side of the stream with a close, not a reset: the operation goes on in the guest (a detached exec)
// or ends as the operation defines (attach for input without FIN). It carries {"detach":true} so a guest that already
// closed the stream with an exit (a fast background command, or a disconnect racing exit) keeps the session instead of
// treating the detach as an exit acknowledgement.
func (s *Stream) Close() { s.finish(false, true) }

// CloseWith ends this side of a stream the host sends data on with a close that carries result (a fan-out shard's
// result, spec section 5.6). The guest answers with its own close; nothing more is read from the stream.
func (s *Stream) CloseWith(result any) error {
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	// Every byte written goes out before the close.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.flush(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	s.releaseSpool()
	s.rawBody = nil
	if s.ended || s.reset {
		s.mu.Unlock()
		return nil
	}
	s.ended = true
	id, gen := s.id, s.gen
	s.mu.Unlock()
	s.m.writeGen(gen, mux.AppendFrame(nil, id, mux.TypeClose, 0, b))
	s.m.forget(s)
	s.update(func() {})
	return nil
}

// Abort ends the stream if it is still open: a reset `cancelled` when the guest has not closed it, else this side's
// close. A request whose client went away aborts its stream, so the guest stops the work for it.
func (s *Stream) Abort() { s.finish(true, false) }

func (s *Stream) finish(cancel, detach bool) {
	// Input still going out (a detach right after the last write) leaves before the close.
	if !cancel {
		_ = s.flushQuick()
	}
	s.mu.Lock()
	s.releaseSpool()
	s.rawBody = nil
	if s.ended || s.reset {
		s.mu.Unlock()
		return
	}
	s.ended = true
	closed := s.closed
	id, gen := s.id, s.gen
	s.mu.Unlock()
	if closed || !cancel {
		var payload []byte
		if detach {
			payload = []byte(`{"detach":true}`)
		}
		s.m.writeGen(gen, mux.AppendFrame(nil, id, mux.TypeClose, 0, payload))
	} else {
		s.m.writeGen(gen, mux.AppendFrame(nil, id, mux.TypeReset, 0, []byte(`{"code":"cancelled","message":"the host gave up on the stream"}`)))
	}
	s.m.forget(s)
	s.update(func() {})
}

// flushQuick sends pending input when it can do so without waiting long.
func (s *Stream) flushQuick() error {
	s.mu.Lock()
	pending := len(s.out) > s.outSent || (s.finWanted && !s.finSent)
	s.mu.Unlock()
	if !pending {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return s.flush(ctx)
}
