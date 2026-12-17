package guest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// A terminal outlives a cut connection (issue 589, step 2): the client reconnects with its session id and the bytes
// it received, and gets the rest of the output and the exit, nothing lost or repeated.

type termClient struct {
	t    *testing.T
	ws   *websocket.Conn
	id   string
	got  int64
	out  strings.Builder
	exit map[string]any
	msgs []map[string]any
}

func dialTerm(t *testing.T, ctx context.Context, srv *httptest.Server, query string) *termClient {
	t.Helper()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/pty?"+query, nil)
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadLimit(4 << 20)
	return &termClient{t: t, ws: ws}
}

// readUntil reads until cond holds or the connection ends; it returns false on the end.
func (c *termClient) readUntil(ctx context.Context, cond func() bool) bool {
	for !cond() {
		typ, data, err := c.ws.Read(ctx)
		if err != nil {
			return false
		}
		if typ == websocket.MessageBinary {
			c.out.Write(data)
			c.got += int64(len(data))
			continue
		}
		var m map[string]any
		_ = json.Unmarshal(data, &m)
		c.msgs = append(c.msgs, m)
		switch m["type"] {
		case "session":
			c.id, _ = m["id"].(string)
			if off, ok := m["offset"].(float64); ok {
				c.got = int64(off)
			}
		case "exit":
			c.exit = m
		}
	}
	return true
}

func TestATerminalOutlivesACutConnectionAndReconnects(t *testing.T) {
	srv := httptest.NewServer(NewServer())
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := "echo one; sleep 0.8; echo two"
	a := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape(cmd))
	a.readUntil(ctx, func() bool { return strings.Contains(a.out.String(), "one") })
	if a.id == "" {
		t.Fatal("no session message")
	}
	_ = a.ws.CloseNow() // the connection is cut, as a controller deploy does
	time.Sleep(100 * time.Millisecond)
	b := dialTerm(t, ctx, srv, "session="+a.id+"&from="+strconv.FormatInt(a.got, 10))
	defer b.ws.CloseNow()
	b.readUntil(ctx, func() bool { return b.exit != nil })
	all := strings.ReplaceAll(a.out.String()+b.out.String(), "\r", "")
	if all != "one\ntwo\n" || b.exit["exitCode"] != float64(0) {
		t.Fatalf("output %q exit %v: lost or repeated across the reconnect", all, b.exit)
	}
}

func TestInputAfterAReconnectReachesTheSameShell(t *testing.T) {
	srv := httptest.NewServer(NewServer())
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape("echo ready; read x; echo got-$x"))
	a.readUntil(ctx, func() bool { return strings.Contains(a.out.String(), "ready") })
	_ = a.ws.CloseNow()
	time.Sleep(100 * time.Millisecond)
	b := dialTerm(t, ctx, srv, "session="+a.id+"&from="+strconv.FormatInt(a.got, 10))
	defer b.ws.CloseNow()
	b.readUntil(ctx, func() bool { return b.id != "" })
	if err := b.ws.Write(ctx, websocket.MessageBinary, []byte("abc\n")); err != nil {
		t.Fatal(err)
	}
	b.readUntil(ctx, func() bool { return b.exit != nil })
	if !strings.Contains(b.out.String(), "got-abc") {
		t.Fatalf("output after the reconnect %q", b.out.String())
	}
}

func TestATerminalNotReconnectedWithinItsKeepIsGone(t *testing.T) {
	s := NewServer()
	s.ptyKeep = 200 * time.Millisecond
	srv := httptest.NewServer(s)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape("echo up; sleep 30"))
	a.readUntil(ctx, func() bool { return strings.Contains(a.out.String(), "up") })
	_ = a.ws.CloseNow()
	deadline := time.Now().Add(5 * time.Second)
	for s.term(a.id) != nil {
		if time.Now().After(deadline) {
			t.Fatal("the terminal was kept past its keep")
		}
		time.Sleep(20 * time.Millisecond)
	}
	b := dialTerm(t, ctx, srv, "session="+a.id+"&from="+strconv.FormatInt(a.got, 10))
	defer b.ws.CloseNow()
	b.readUntil(ctx, func() bool { return len(b.msgs) > 0 })
	if len(b.msgs) == 0 || b.msgs[0]["type"] != "error" || b.msgs[0]["code"] != "terminal_gone" {
		t.Fatalf("reconnect to a gone terminal: %v", b.msgs)
	}
}

func TestACloseMessageHangsUpAtOnce(t *testing.T) {
	s := NewServer()
	srv := httptest.NewServer(s)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape("echo up; sleep 30"))
	a.readUntil(ctx, func() bool { return strings.Contains(a.out.String(), "up") })
	if err := a.ws.Write(ctx, websocket.MessageText, []byte(`{"type":"close"}`)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for s.term(a.id) != nil {
		if time.Now().After(deadline) {
			t.Fatal("a closed terminal is still kept")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAQuietTerminalSendsHeartbeats(t *testing.T) {
	old := ptyHeartbeat
	ptyHeartbeat = 50 * time.Millisecond
	defer func() { ptyHeartbeat = old }()
	srv := httptest.NewServer(NewServer())
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape("sleep 1"))
	defer a.ws.CloseNow()
	beats := 0
	a.readUntil(ctx, func() bool {
		beats = 0
		for _, m := range a.msgs {
			if m["type"] == "heartbeat" {
				beats++
			}
		}
		return beats >= 3
	})
	if beats < 3 {
		t.Fatalf("heartbeats %d", beats)
	}
}

func TestPTYSessionIDsAre128Bit(t *testing.T) {
	s := NewServer()
	srv := httptest.NewServer(s)
	defer srv.Close()
	defer s.Close(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape("echo hi"))
	defer a.ws.CloseNow()
	a.readUntil(ctx, func() bool { return a.exit != nil })
	if !regexp.MustCompile(`^pty_[0-9a-f]{32}$`).MatchString(a.id) {
		t.Fatalf("session id %q: want pty_ followed by 32 hex chars (128 bits)", a.id)
	}
}

// Regression for P1: if hangup(t) sets t.gone = true after s.term(id) returned t and before serveTerm locks t.mu,
// serveTerm must report terminal_gone (4404) instead of emitting a session message.
func TestServeTermAfterHangupReturnsTerminalGone4404(t *testing.T) {
	s := NewServer()
	srv := httptest.NewServer(s)
	defer srv.Close()
	defer s.Close(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape("echo up; sleep 30"))
	defer a.ws.CloseNow()
	a.readUntil(ctx, func() bool { return strings.Contains(a.out.String(), "up") })
	term := s.term(a.id)
	if term == nil {
		t.Fatal("missing term")
	}
	s.hangup(term)

	raceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		s.serveTerm(r.Context(), ws, term, a.got)
	}))
	defer raceSrv.Close()

	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(raceSrv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	typ, data, err := ws.Read(ctx)
	if err != nil {
		t.Fatalf("expected terminal_gone message, got err: %v", err)
	}
	if typ != websocket.MessageText {
		t.Fatalf("expected text message, got %v", typ)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if m["type"] != "error" || m["code"] != "terminal_gone" {
		t.Fatalf("got %v, want error/terminal_gone (never session)", m)
	}
	_, _, err = ws.Read(ctx)
	if status := websocket.CloseStatus(err); status != 4404 {
		t.Fatalf("close status %v (err %v), want 4404", status, err)
	}
}

// Regression for P2: Server.Close hangs up both active and detached kept terminals and stops their keepalive timers.
func TestServerCloseHangsUpActiveAndDetachedTerminals(t *testing.T) {
	s := NewServer()
	s.ptyKeep = 60 * time.Second
	srv := httptest.NewServer(s)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	active := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape("echo a; sleep 30"))
	defer active.ws.CloseNow()
	active.readUntil(ctx, func() bool { return strings.Contains(active.out.String(), "a") })
	ta := s.term(active.id)

	detached := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape("echo b; sleep 30"))
	detached.readUntil(ctx, func() bool { return strings.Contains(detached.out.String(), "b") })
	tb := s.term(detached.id)
	_ = detached.ws.CloseNow()

	deadline := time.Now().Add(5 * time.Second)
	for {
		tb.mu.Lock()
		ok := tb.client == 0 && tb.timer != nil
		tb.mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("detached terminal did not start its keepalive timer")
		}
		time.Sleep(10 * time.Millisecond)
	}

	s.Close(context.Background())

	if s.term(active.id) != nil || s.term(detached.id) != nil {
		t.Fatalf("terms still registered after Server.Close")
	}
	ta.mu.Lock()
	aGone, aTimer := ta.gone, ta.timer
	ta.mu.Unlock()
	tb.mu.Lock()
	bGone, bTimer := tb.gone, tb.timer
	tb.mu.Unlock()
	if !aGone || aTimer != nil || !bGone || bTimer != nil {
		t.Fatalf("after Close: active(gone=%v, timer=%v) detached(gone=%v, timer=%v)", aGone, aTimer, bGone, bTimer)
	}
	deadline = time.Now().Add(5 * time.Second)
	for s.ptys.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("active pty handler still running after Server.Close: ptys=%d", s.ptys.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Regression for P2: if writing the exit frame fails, detach and keep the exited terminal through ptyKeep so a
// reconnecting client still receives the exit code.
func TestExitWriteFailureRetainsTerminalForReconnect(t *testing.T) {
	s := NewServer()
	s.ptyKeep = 5 * time.Second
	srv := httptest.NewServer(s)
	defer srv.Close()
	defer s.Close(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	a := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape("echo bye; read x; exit 7"))
	defer a.ws.CloseNow()
	a.readUntil(ctx, func() bool { return strings.Contains(a.out.String(), "bye") })
	term := s.term(a.id)
	if term == nil {
		t.Fatal("missing term")
	}

	var firstExit atomic.Bool
	hook := func() {
		if firstExit.CompareAndSwap(false, true) {
			term.mu.Lock()
			c := term.cancel
			term.mu.Unlock()
			if c != nil {
				c()
			}
			_ = a.ws.CloseNow()
		}
	}
	ptyExitHook.Store(&hook)
	defer ptyExitHook.Store(nil)

	if err := a.ws.Write(ctx, websocket.MessageBinary, []byte("go\n")); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		term.mu.Lock()
		detached := term.done && term.client == 0
		gone := term.gone
		term.mu.Unlock()
		if gone {
			t.Fatal("terminal was hung up when exit write failed instead of being retained for reconnect")
		}
		if detached {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for exited terminal to detach")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s.term(a.id) == nil {
		t.Fatal("exited terminal was deleted from s.terms on exit write failure")
	}

	b := dialTerm(t, ctx, srv, "session="+a.id+"&from="+strconv.FormatInt(a.got, 10))
	defer b.ws.CloseNow()
	// Drain until the server closes so the client acknowledges the close frame immediately.
	b.readUntil(ctx, func() bool { return false })
	if b.exit == nil || b.exit["exitCode"] != float64(7) {
		t.Fatalf("reconnected exit = %v, want exitCode 7", b.exit)
	}
	deadline = time.Now().Add(5 * time.Second)
	for s.term(a.id) != nil {
		if time.Now().After(deadline) {
			t.Fatal("terminal was not cleaned up after successful exit delivery")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Regression for P2: byteRing keeps the newest max bytes accurately across wrap boundaries and does zero allocations
// per write once full.
func TestByteRingWrapsWithoutAllocating(t *testing.T) {
	r := byteRing{max: 10}
	r.write([]byte("abcd"))
	if got := string(r.readAt(0, 100)); got != "abcd" || r.start != 0 || r.end != 4 {
		t.Fatalf("step 1: got %q [%d,%d)", got, r.start, r.end)
	}
	r.write([]byte("efghij"))
	if got := string(r.readAt(0, 100)); got != "abcdefghij" || r.start != 0 || r.end != 10 {
		t.Fatalf("step 2: got %q [%d,%d)", got, r.start, r.end)
	}
	r.write([]byte("klm"))
	if got := string(r.readAt(3, 100)); got != "defghijklm" || r.start != 3 || r.end != 13 {
		t.Fatalf("step 3: got %q [%d,%d)", got, r.start, r.end)
	}
	if got := string(r.readAt(8, 4)); got != "ijkl" {
		t.Fatalf("step 3 slice across wrap: got %q, want ijkl", got)
	}
	r.write([]byte("nopqrstuv"))
	if got := string(r.readAt(12, 100)); got != "mnopqrstuv" || r.start != 12 || r.end != 22 {
		t.Fatalf("step 4: got %q [%d,%d)", got, r.start, r.end)
	}
	r.write([]byte("0123456789XY"))
	if got := string(r.readAt(24, 100)); got != "23456789XY" || r.start != 24 || r.end != 34 {
		t.Fatalf("step 5 oversized: got %q [%d,%d)", got, r.start, r.end)
	}

	r2 := byteRing{max: 10}
	r2.write([]byte("abcdef"))
	r2.write([]byte("ghijkl"))
	if got := string(r2.readAt(2, 100)); got != "cdefghijkl" || r2.start != 2 || r2.end != 12 {
		t.Fatalf("partial-to-full transition: got %q [%d,%d)", got, r2.start, r2.end)
	}

	big := byteRing{max: ptyRing}
	big.write(make([]byte, ptyRing))
	chunk := make([]byte, ptyPiece)
	allocs := testing.AllocsPerRun(50, func() { big.write(chunk) })
	if allocs != 0 {
		t.Fatalf("byteRing.write allocated %.1f times per call past 1 MiB, want 0", allocs)
	}
}

// Regression for P2: double-attach takeover cancels/closes the superseded connection immediately (even if blocked in
// ws.Write) and prevents the stale connection from writing input or hanging up the shell on "close".
func TestDoubleAttachTakeoverUnblocksStalledConnAndIgnoresStaleClient(t *testing.T) {
	// Part A: stalled connection with 10 s write timeout is cancelled immediately on takeover.
	s := NewServer()
	s.ptyWrite = 10 * time.Second
	srv := httptest.NewServer(s)
	defer srv.Close()
	defer s.Close(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	a := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape("exec yes"))
	defer a.ws.CloseNow()
	a.readUntil(ctx, func() bool { return a.id != "" })
	term := s.term(a.id)
	// Stop reading from a so yes fills the socket buffer and stalls a's server-side ws.Write.
	deadline := time.Now().Add(5 * time.Second)
	for {
		term.mu.Lock()
		n := term.ring.end
		term.mu.Unlock()
		if n > ptyPiece {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("yes produced no output")
		}
		time.Sleep(10 * time.Millisecond)
	}

	takeoverStart := time.Now()
	b := dialTerm(t, ctx, srv, "session="+a.id+"&from="+strconv.FormatInt(a.got, 10))
	defer b.ws.CloseNow()
	b.readUntil(ctx, func() bool { return b.id != "" && b.out.Len() > 0 })
	deadline = time.Now().Add(3 * time.Second)
	for s.ptys.Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("superseded handler stalled instead of closing immediately: ptys=%d after %v", s.ptys.Load(), time.Since(takeoverStart))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if took := time.Since(takeoverStart); took >= 3*time.Second {
		t.Fatalf("takeover took %v (expected immediate cancel, not 10 s write timeout)", took)
	}
	_ = b.ws.Write(ctx, websocket.MessageText, []byte(`{"type":"close"}`))

	// Part B: stale connection cannot write input or hang up the shell after takeover.
	c := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape("echo ready; read x; echo got-$x"))
	defer c.ws.CloseNow()
	c.readUntil(ctx, func() bool { return strings.Contains(c.out.String(), "ready") })
	term2 := s.term(c.id)
	term2.mu.Lock()
	firstClient := term2.client
	term2.mu.Unlock()

	d := dialTerm(t, ctx, srv, "session="+c.id+"&from="+strconv.FormatInt(c.got, 10))
	defer d.ws.CloseNow()
	d.readUntil(ctx, func() bool { return d.id != "" })

	if term2.isOwner(firstClient) {
		t.Fatal("superseded client still reported as owner")
	}
	// Simulate an in-flight "close" message from the superseded connection after takeover.
	s.hangupOwner(term2, firstClient)
	if s.term(c.id) == nil {
		t.Fatal("stale connection's hangup killed the new owner's terminal")
	}
	// Superseded connection is closed immediately by the server.
	rctx, rcancel := context.WithTimeout(ctx, 2*time.Second)
	_, _, readErr := c.ws.Read(rctx)
	rcancel()
	if readErr == nil {
		t.Fatal("expected superseded connection to be closed")
	}

	if err := d.ws.Write(ctx, websocket.MessageBinary, []byte("good\n")); err != nil {
		t.Fatal(err)
	}
	d.readUntil(ctx, func() bool { return d.exit != nil })
	if !strings.Contains(d.out.String(), "got-good") || d.exit["exitCode"] != float64(0) {
		t.Fatalf("new owner output %q exit %v", d.out.String(), d.exit)
	}
}

// Regression for P1: a stale time.AfterFunc callback that was already scheduled before serveTerm called timer.Stop()
// must not hang up a re-attached terminal or a later detached terminal armed with a newer timerSeq.
func TestStaleKeepaliveTimerDoesNotHangupReattachedOrRedetachedTerminal(t *testing.T) {
	s := NewServer()
	s.ptyKeep = 30 * time.Second
	srv := httptest.NewServer(s)
	defer srv.Close()
	defer s.Close(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	a := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape("echo ready; read x; echo got-$x"))
	a.readUntil(ctx, func() bool { return strings.Contains(a.out.String(), "ready") })
	term := s.term(a.id)
	if term == nil {
		t.Fatal("missing term")
	}

	// First detach arms a keepalive timer with firstSeq.
	_ = a.ws.CloseNow()
	var firstSeq uint64
	deadline := time.Now().Add(5 * time.Second)
	for {
		term.mu.Lock()
		ok := term.client == 0 && term.timer != nil
		firstSeq = term.timerSeq
		term.mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for first detach")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Re-attach client b; serveTerm clears t.timer and advances timerSeq.
	b := dialTerm(t, ctx, srv, "session="+a.id+"&from="+strconv.FormatInt(a.got, 10))
	b.readUntil(ctx, func() bool { return b.id != "" })
	term.mu.Lock()
	attachedClient, attachedTimer, attachedSeq := term.client, term.timer, term.timerSeq
	term.mu.Unlock()
	if attachedClient == 0 || attachedTimer != nil || attachedSeq <= firstSeq {
		t.Fatalf("after re-attach: client=%d timer=%v seq=%d (firstSeq=%d)", attachedClient, attachedTimer, attachedSeq, firstSeq)
	}

	// Invoke the stale timer callback concurrently while b is attached: live shell and connection must survive.
	staleDone := make(chan struct{})
	go func() {
		defer close(staleDone)
		s.expireTerm(term, firstSeq)
	}()
	<-staleDone
	term.mu.Lock()
	stillAlive := !term.gone && term.client == attachedClient
	term.mu.Unlock()
	if !stillAlive || s.term(a.id) != term {
		t.Fatal("stale timer callback hung up the re-attached terminal")
	}

	// Second detach arms a new timer with secondSeq > firstSeq.
	_ = b.ws.CloseNow()
	var secondSeq uint64
	deadline = time.Now().Add(5 * time.Second)
	for {
		term.mu.Lock()
		ok := term.client == 0 && term.timer != nil
		secondSeq = term.timerSeq
		term.mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for second detach")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if secondSeq <= attachedSeq {
		t.Fatalf("second detach did not advance timerSeq: second=%d attached=%d", secondSeq, attachedSeq)
	}

	// Invoke the stale first timer callback again while detached (client == 0): timerSeq mismatch must protect the shell.
	s.expireTerm(term, firstSeq)
	term.mu.Lock()
	detachedAlive := !term.gone && term.client == 0 && term.timer != nil && term.timerSeq == secondSeq
	term.mu.Unlock()
	if !detachedAlive || s.term(a.id) != term {
		t.Fatal("stale timer callback hung up a terminal after a second detach armed a newer timer")
	}

	// Re-attach client c, fire the now-stale second timer callback, and prove the live shell runs to completion.
	c := dialTerm(t, ctx, srv, "session="+a.id+"&from="+strconv.FormatInt(b.got, 10))
	defer c.ws.CloseNow()
	c.readUntil(ctx, func() bool { return c.id != "" })
	s.expireTerm(term, secondSeq)
	if s.term(a.id) != term {
		t.Fatal("stale second timer callback hung up client c's terminal")
	}
	if err := c.ws.Write(ctx, websocket.MessageBinary, []byte("alive\n")); err != nil {
		t.Fatal(err)
	}
	c.readUntil(ctx, func() bool { return c.exit != nil })
	if !strings.Contains(c.out.String(), "got-alive") || c.exit["exitCode"] != float64(0) {
		t.Fatalf("output %q exit %v, want got-alive and exitCode 0", c.out.String(), c.exit)
	}

	// Confirm a matching seq does expire a detached terminal.
	d := dialTerm(t, ctx, srv, "cmd="+url.QueryEscape("echo up; sleep 30"))
	d.readUntil(ctx, func() bool { return strings.Contains(d.out.String(), "up") })
	term2 := s.term(d.id)
	if term2 == nil {
		t.Fatal("missing term2")
	}
	_ = d.ws.CloseNow()
	var currentSeq uint64
	deadline = time.Now().Add(5 * time.Second)
	for {
		term2.mu.Lock()
		ok := term2.client == 0 && term2.timer != nil
		currentSeq = term2.timerSeq
		term2.mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for term2 detach")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.expireTerm(term2, currentSeq)
	term2.mu.Lock()
	term2Gone := term2.gone
	term2.mu.Unlock()
	if !term2Gone || s.term(d.id) != nil {
		t.Fatal("matching timerSeq did not expire detached terminal")
	}
}
