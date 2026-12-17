package hostlink

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/coder/websocket"
)

// fakeController accepts one link connection, hands the test a way to send frames and a channel of what the host
// sends back.
type fakeController struct {
	srv  *httptest.Server
	conn chan *websocket.Conn
	auth chan string
}

func newFakeController(t *testing.T) *fakeController {
	f := &fakeController{conn: make(chan *websocket.Conn, 1), auth: make(chan string, 1)}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.auth <- r.Header.Get("Authorization") + "|" + r.Header.Get("X-Odr-Boot-Id")
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		c.SetReadLimit(8 << 20)
		f.conn <- c
		<-r.Context().Done()
	}))
	t.Cleanup(f.srv.Close)
	return f
}

type event struct {
	ctl  *tunnel.Control
	id   uint32 // a data frame's stream
	data []byte
}

// start runs a Link against the fake controller and returns the controller's end of the connection.
func start(t *testing.T, h http.Handler) (*websocket.Conn, chan event) {
	t.Helper()
	f := newFakeController(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l := &Link{URL: "ws" + strings.TrimPrefix(f.srv.URL, "http") + "/fast/v1/hosts/h1/link", Token: "host-token", BootID: "boot-1",
		Handler: h, Auth: testAuth}
	l.Offer()
	go l.Run(ctx)
	var c *websocket.Conn
	select {
	case c = <-f.conn:
	case <-time.After(5 * time.Second):
		t.Fatal("the link did not connect")
	}
	if a := <-f.auth; a != "Bearer host-token|boot-1" {
		t.Fatalf("link authorization %q", a)
	}
	events := make(chan event, 1024)
	go readEvents(ctx, c, events)
	return c, events
}

// readEvents passes what the host sends on the link to events until the connection ends.
func readEvents(ctx context.Context, c *websocket.Conn, events chan event) {
	for {
		typ, data, err := c.Read(ctx)
		if err != nil {
			close(events)
			return
		}
		if typ == websocket.MessageBinary {
			_, id, p, _ := tunnel.Parse(data)
			events <- event{id: id, data: append([]byte(nil), p...)}
			continue
		}
		var m tunnel.Control
		_ = json.Unmarshal(data, &m)
		events <- event{ctl: &m}
	}
}

func send(t *testing.T, c *websocket.Conn, m tunnel.Control) {
	b, _ := json.Marshal(m)
	if err := c.Write(context.Background(), websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
}

// collect reads one stream's answer: status, body, until its "end".
func collect(t *testing.T, events chan event, timeout time.Duration) (int, map[string]string, string) {
	t.Helper()
	status := 0
	var h map[string]string
	var body strings.Builder
	deadline := time.After(timeout)
	for {
		select {
		case e, ok := <-events:
			if !ok {
				t.Fatal("link closed")
			}
			if e.ctl == nil {
				body.Write(e.data)
				continue
			}
			switch e.ctl.T {
			case "res":
				status, h = e.ctl.St, e.ctl.H
			case "end", "err":
				return status, h, body.String()
			}
		case <-deadline:
			t.Fatalf("timed out; got %d %q", status, body.String())
		}
	}
}

func TestLinkServesTheHandler(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("x-seen", r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization"))
		w.WriteHeader(201)
		_, _ = w.Write([]byte("echo:" + string(b)))
	})
	c, events := start(t, h)
	send(t, c, tunnel.Control{T: "req", S: 3, M: "POST", P: "/v1/sandboxes/h1-ab/exec?stream=1",
		H: map[string]string{"authorization": tokenFor("t1"), "content-type": "application/json"}, W: 1 << 20})
	_ = c.Write(context.Background(), websocket.MessageBinary, tunnel.Frame(tunnel.KindReqBody, 3, []byte(`{"cmd":`)))
	_ = c.Write(context.Background(), websocket.MessageBinary, tunnel.Frame(tunnel.KindReqBody, 3, []byte(`"ls"}`)))
	send(t, c, tunnel.Control{T: "end", S: 3})
	st, hd, body := collect(t, events, 5*time.Second)
	if st != 201 || body != `echo:{"cmd":"ls"}` || hd["x-seen"] != "POST /v1/sandboxes/h1-ab/exec?stream=1 "+tokenFor("t1") {
		t.Fatalf("got %d %v %q", st, hd, body)
	}
}

func TestLinkRefusesInternalAndOtherPaths(t *testing.T) {
	reached := make(chan string, 8)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached <- r.URL.Path })
	c, events := start(t, h)
	for i, p := range []string{"/_host/stats", "/v1/stats", "/v1/sandboxes/x/_debug", "/v1/sandboxes/../stats",
		"/v1/sandboxesx", "/v1//sandboxes", "/v1/sandboxes/a%2F..", "/"} {
		// "i" is the container relay's internal flag: the host link never honours it.
		send(t, c, tunnel.Control{T: "req", S: uint32(10 + i), M: "GET", P: p, I: true})
		st, _, body := collect(t, events, 5*time.Second)
		if st != 404 || !strings.Contains(body, "not_found") {
			t.Fatalf("%s: got %d %q", p, st, body)
		}
	}
	// A WebSocket to an internal path is refused like any other call (ws_test.go covers the sockets that pass).
	send(t, c, tunnel.Control{T: "req", S: 30, M: "GET", P: "/_host/pty", WS: true, I: true})
	if st, _, body := collect(t, events, 5*time.Second); st != 404 || !strings.Contains(body, "not_found") {
		t.Fatalf("websocket: got %d %q", st, body)
	}
	select {
	case p := <-reached:
		t.Fatalf("the handler was reached for %s", p)
	default:
	}
}

func TestPathOK(t *testing.T) {
	for p, want := range map[string]bool{
		"/v1/sandboxes": true, "/v1/sandboxes/h1-ab": true, "/v1/sandboxes/h1-ab/files/stat": true,
		"/v1/sandboxes/h1-ab/_x": false, "/_host": false, "/v1/stats": false, "/v1/sandboxes/./x": false,
		"/v1/sandboxes//x": false, "/v1/sandboxes/a\\b": false,
		"/v1/kept": true, "/v1/kept/h1-k0000000000000001": true,
		"/v1/kept/": false, "/v1/kept-extra": false, "/v1/kept/./x": false,
		"/v1/kept/..": false, "/v1/kept/_internal": false, "/v1/kept/%2e": false,
		"/v1/kept/a\\b": false, "/v1/kept//x": false, "/v1/kept/id/nested": false,
		// Below a port's root the path is the app's: underscores and escapes pass, nothing that leaves the route.
		"/v1/sandboxes/h1-ab/ports/3000/_next/static/a.js": true, "/v1/sandboxes/h1-ab/ports/3000/a%20b.png": true,
		"/v1/sandboxes/h1-ab/ports/3000": true, "/v1/sandboxes/h1-ab/ports/3000/": true,
		"/v1/sandboxes/h1-ab/ports/3000/%2e%2e/files": false, "/v1/sandboxes/h1-ab/ports/3000/../x": false,
		"/v1/sandboxes/h1-ab/ports/3000//x": false, "/v1/sandboxes/h1-ab/ports/3000/a%5cb": false,
		"/v1/sandboxes/h1-ab/ports/3000/a%00": false, "/v1/sandboxes/_x/ports/3000/a": false,
		"/v1/sandboxes/h1-ab/ports/3000x/_y": false, "/v1/sandboxes/h1-ab/ports/3000/%zz": false,
	} {
		if PathOK(p) != want {
			t.Errorf("%s: want %v", p, want)
		}
	}
}

// The window bounds what the host sends ahead of the controller's acks; an ack lets the rest through.
func TestLinkWindowAndAck(t *testing.T) {
	// The host says when it waits at the window; the test acks only what it has read, as the controller does. No
	// step waits on the clock: the deadline below only stops a hang.
	full := make(chan int64, 16)
	onFull := func(unacked int64) { full <- unacked }
	windowFull.Store(&onFull)
	t.Cleanup(func() { windowFull.Store(nil) })
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 3*MaxChunk))
	})
	c, events := start(t, h)
	send(t, c, tunnel.Control{T: "req", S: 5, M: "GET", P: "/v1/sandboxes/h1-ab/files?path=/big", W: MaxChunk})
	hang := time.After(30 * time.Second)
	got, acked := 0, 0
	for round := 1; round <= 2; round++ {
		// The host fills the window and waits: exactly one window outstanding, never more.
		select {
		case u := <-full:
			if u != MaxChunk {
				t.Fatalf("round %d: the host waits with %d bytes outstanding, want %d", round, u, MaxChunk)
			}
		case <-hang:
			t.Fatalf("round %d: the host never filled the window (%d bytes read)", round, got)
		}
		for got < acked+MaxChunk {
			select {
			case e := <-events:
				if e.ctl != nil && e.ctl.T == "end" {
					t.Fatalf("round %d: ended at %d bytes", round, got)
				}
				got += len(e.data)
			case <-hang:
				t.Fatalf("round %d: stalled at %d bytes", round, got)
			}
		}
		if got != acked+MaxChunk {
			t.Fatalf("round %d: read %d bytes past %d acked, want one window (%d)", round, got-acked, acked, MaxChunk)
		}
		// Ack exactly what was read: the host sends the next window.
		send(t, c, tunnel.Control{T: "ack", S: 5, N: int64(got - acked)})
		acked = got
	}
	for {
		select {
		case e := <-events:
			got += len(e.data)
			if e.ctl != nil && e.ctl.T == "end" {
				if got != 3*MaxChunk {
					t.Fatalf("got %d bytes", got)
				}
				return
			}
		case <-hang:
			t.Fatalf("stalled at %d bytes after the last ack", got)
		}
	}
}

// Acks count bytes the controller has read, so they never run ahead of what was sent: an ack ahead is not credit.
// (The test this replaces acked three windows ahead, and the host, which stops unacked at zero, rightly kept the
// window shut, so it failed whenever the acks overtook the host's writer.)
func TestAcksAheadOfTheBytesAreNotCredit(t *testing.T) {
	st := &stream{window: MaxChunk, credit: make(chan struct{}, 1)}
	ctx := context.Background()
	if err := st.reserve(ctx, MaxChunk); err != nil {
		t.Fatal(err)
	}
	st.ack(3 * MaxChunk) // one window read, two acked ahead
	if err := st.reserve(ctx, MaxChunk); err != nil {
		t.Fatal(err)
	}
	waiting := make(chan error, 1)
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	waited := make(chan int64, 1)
	onFull := func(u int64) { waited <- u }
	windowFull.Store(&onFull)
	defer windowFull.Store(nil)
	go func() { waiting <- st.reserve(wctx, MaxChunk) }()
	if u := <-waited; u != MaxChunk {
		t.Fatalf("waits with %d outstanding", u)
	}
	st.ack(MaxChunk) // the controller reads the second window
	if err := <-waiting; err != nil {
		t.Fatal(err)
	}
}

// A "cancel" ends the call: the handler's context is cancelled and no "end" follows.
func TestLinkCancel(t *testing.T) {
	cancelled := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(cancelled)
	})
	c, events := start(t, h)
	send(t, c, tunnel.Control{T: "req", S: 9, M: "POST", P: "/v1/sandboxes/h1-ab/exec?stream=1"})
	send(t, c, tunnel.Control{T: "end", S: 9})
	select {
	case e := <-events:
		if e.ctl == nil || e.ctl.T != "res" {
			t.Fatalf("want res, got %+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no head")
	}
	send(t, c, tunnel.Control{T: "cancel", S: 9})
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler was not cancelled")
	}
	select {
	case e := <-events:
		if e.ctl != nil && e.ctl.T == "end" {
			t.Fatal("a cancelled stream sent end")
		}
	case <-time.After(200 * time.Millisecond):
	}
}

// A call whose handler leaves its request body unread is cut once it passes MaxUnreadBody; the link reads on, so
// another call on it is served and acks and cancels keep flowing.
func TestAnUnreadBodyCutsItsCallNotTheLink(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/exec") {
			buf := make([]byte, 16) // reads the start of its JSON and never the rest, as exec does
			_, _ = io.ReadFull(r.Body, buf)
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		_, _ = w.Write(make([]byte, 3*MaxChunk))
	})
	c, events := start(t, h)
	send(t, c, tunnel.Control{T: "req", S: 1, M: "POST", P: "/v1/sandboxes/h1-ab/exec?stream=1"})
	chunk := make([]byte, MaxChunk)
	for i := 0; i < MaxUnreadBody/MaxChunk+4; i++ {
		if err := c.Write(context.Background(), websocket.MessageBinary, tunnel.Frame(tunnel.KindReqBody, 1, chunk)); err != nil {
			t.Fatal(err)
		}
	}
	// The second call, with a window that needs acks to finish.
	send(t, c, tunnel.Control{T: "req", S: 2, M: "GET", P: "/v1/sandboxes/h1-ab/files?path=/f", W: MaxChunk})
	var cut, served bool
	got := 0
	deadline := time.After(5 * time.Second)
	for !(cut && served) {
		select {
		case e, ok := <-events:
			if !ok {
				t.Fatal("the link closed")
			}
			if e.ctl == nil {
				got += len(e.data)
				// The controller acks what it read, so the host sends the rest.
				send(t, c, tunnel.Control{T: "ack", S: 2, N: int64(len(e.data))})
				continue
			}
			switch {
			case e.ctl.T == "err" && e.ctl.S == 1:
				if !strings.Contains(e.ctl.E, "request_body_unread") {
					t.Fatalf("cut with %q", e.ctl.E)
				}
				cut = true
			case e.ctl.T == "end" && e.ctl.S == 2:
				served = got == 3*MaxChunk
				if !served {
					t.Fatalf("second call ended after %d bytes", got)
				}
			}
		case <-deadline:
			t.Fatalf("cut %v, second call served %v (%d bytes): the read loop is stuck", cut, served, got)
		}
	}
}

// The host acknowledges request-body bytes as its handler takes them, so the controller can send a large upload
// through a bounded window.
func TestTheHostAcksRequestBytesAsTheHandlerReadsThem(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte(itoa(n)))
	})
	c, events := start(t, h)
	send(t, c, tunnel.Control{T: "req", S: 4, M: "PUT", P: "/v1/sandboxes/h1-ab/files?path=/f"})
	for i := 0; i < 4; i++ {
		_ = c.Write(context.Background(), websocket.MessageBinary, tunnel.Frame(tunnel.KindReqBody, 4, make([]byte, MaxChunk)))
	}
	send(t, c, tunnel.Control{T: "end", S: 4})
	acked := int64(0)
	var body strings.Builder
	deadline := time.After(5 * time.Second)
	for {
		select {
		case e := <-events:
			if e.ctl == nil {
				body.Write(e.data)
				continue
			}
			if e.ctl.T == "ack" && e.ctl.S == 4 {
				acked += e.ctl.N
			}
			if e.ctl.T == "end" {
				if acked != 4*MaxChunk || body.String() != itoa(4*MaxChunk) {
					t.Fatalf("acked %d, answered %q", acked, body.String())
				}
				return
			}
		case <-deadline:
			t.Fatalf("acked %d", acked)
		}
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// A stalled upload (its handler reads nothing, the controller stops at the window) neither delays another call nor
// lets the keepalive lapse: pings are answered while it waits.
func TestAStalledUploadKeepsTheKeepaliveAndOtherCalls(t *testing.T) {
	stalled := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			<-r.Context().Done() // a sandbox that never takes the upload
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	c, events := start(t, h)
	send(t, c, tunnel.Control{T: "req", S: 1, M: "PUT", P: "/v1/sandboxes/h1-ab/files?path=/big"})
	for i := 0; i < ReqWindow/MaxChunk; i++ {
		_ = c.Write(context.Background(), websocket.MessageBinary, tunnel.Frame(tunnel.KindReqBody, 1, make([]byte, MaxChunk)))
	}
	close(stalled)
	for i := 0; i < 3; i++ {
		pctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := c.Ping(pctx)
		cancel()
		if err != nil {
			t.Fatalf("ping %d while an upload stalls: %v", i, err)
		}
	}
	send(t, c, tunnel.Control{T: "req", S: 2, M: "GET", P: "/v1/sandboxes/h1-ab/files?path=/small"})
	deadline := time.After(5 * time.Second)
	for {
		select {
		case e := <-events:
			if e.ctl != nil && e.ctl.T == "end" && e.ctl.S == 2 {
				return
			}
			if e.ctl != nil && e.ctl.S == 1 && (e.ctl.T == "err" || e.ctl.T == "end") {
				t.Fatalf("the stalled upload was ended within its window: %+v", e.ctl)
			}
		case <-deadline:
			t.Fatal("another call waited on the stalled upload")
		}
	}
}

// dialCounter is a controller that counts link dials and answers them with status (0: accept the WebSocket).
func dialCounter(t *testing.T, status int) (url string, dials func() int) {
	var mu sync.Mutex
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		if status != 0 {
			http.Error(w, "not found", status)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		_, _, _ = c.Read(r.Context())
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/fast/v1/hosts/h1/link", func() int {
		mu.Lock()
		defer mu.Unlock()
		return n
	}
}

// A host whose controller does not offer links never dials; an offer that comes later is picked up at once.
func TestTheLinkDialsOnlyAfterTheControllersOffer(t *testing.T) {
	url, dials := dialCounter(t, 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &Link{URL: url, Token: "t", BootID: "b", Handler: http.NotFoundHandler(), Auth: testAuth}
	go l.Run(ctx)
	time.Sleep(300 * time.Millisecond)
	if n := dials(); n != 0 {
		t.Fatalf("%d dials without an offer", n)
	}
	l.Offer()
	deadline := time.Now().Add(3 * time.Second)
	for dials() == 0 || !l.Connected() {
		if time.Now().After(deadline) {
			t.Fatalf("no link within 3 s of the offer (%d dials)", dials())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A controller that refuses the link (no route, no HOST_LINK) is dialled again only after minutes, unless it offers
// the link again.
func TestARefusedLinkWaitsMinutesUnlessOfferedAgain(t *testing.T) {
	url, dials := dialCounter(t, http.StatusNotFound)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &Link{URL: url, Token: "t", BootID: "b", Handler: http.NotFoundHandler(), RefusedWait: time.Minute, Auth: testAuth}
	l.Offer()
	go l.Run(ctx)
	time.Sleep(800 * time.Millisecond)
	if n := dials(); n != 1 {
		t.Fatalf("%d dials in 800 ms after a 404, want 1", n)
	}
	l.Offer() // the controller's next hello reply offers the link
	deadline := time.Now().Add(3 * time.Second)
	for dials() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("a new offer did not end the wait")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// stopStatus runs a Link, stops its daemon (ctx ends) and returns the close status the controller reads.
func stopStatus(t *testing.T, restarting func() bool) websocket.StatusCode {
	t.Helper()
	f := newFakeController(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &Link{URL: "ws" + strings.TrimPrefix(f.srv.URL, "http") + "/fast/v1/hosts/h1/link", Token: "t", BootID: "b",
		Handler: http.NotFoundHandler(), Auth: testAuth, Restarting: restarting}
	l.Offer()
	done := make(chan struct{})
	go func() { l.Run(ctx); close(done) }()
	var c *websocket.Conn
	select {
	case c = <-f.conn:
	case <-time.After(5 * time.Second):
		t.Fatal("the link did not connect")
	}
	<-f.auth
	for i := 0; !l.Connected() && i < 500; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	cancel() // the daemon's stop
	rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer rcancel()
	_, _, err := c.Read(rctx)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the close")
	}
	return websocket.CloseStatus(err)
}

// A marked restart says goodbye: the link closes with CloseHostStopping, so the controller answers the calls it carries
// to this host 503 host_stopping until the restarted daemon links again.
func TestAMarkedRestartClosesTheLinkWithTheGoodbye(t *testing.T) {
	if got := stopStatus(t, func() bool { return true }); got != CloseHostStopping {
		t.Fatalf("close status %d, want %d", got, CloseHostStopping)
	}
}

// A plain stop (SIGTERM with no restart marked: a power-off after a drain, a Spot reclaim, a scale-in) never sends the
// goodbye: the link closes going away, and the controller answers host_unreachable at once.
func TestAPlainStopNeverSendsTheGoodbye(t *testing.T) {
	for name, restarting := range map[string]func() bool{"unmarked": func() bool { return false }, "no check": nil} {
		if got := stopStatus(t, restarting); got != websocket.StatusGoingAway {
			t.Fatalf("%s: close status %d, want %d", name, got, websocket.StatusGoingAway)
		}
	}
}

// A handler that gives up part way (an app's answer cut off, http.ErrAbortHandler) ends its stream with "err", never
// with "end": the controller fails the answer instead of passing a partial body as whole.
func TestACutOffAnswerEndsInAnError(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("part"))
		panic(http.ErrAbortHandler)
	})
	c, events := start(t, h)
	send(t, c, tunnel.Control{T: "req", S: 5, M: "GET", P: "/v1/sandboxes/h1-ab/ports/3000/app.js",
		H: map[string]string{"authorization": tokenFor("t1")}, W: 1 << 20})
	deadline := time.After(5 * time.Second)
	for {
		select {
		case e, ok := <-events:
			if !ok {
				t.Fatal("link closed")
			}
			if e.ctl == nil {
				continue
			}
			switch e.ctl.T {
			case "end":
				t.Fatal("a cut-off answer ended as complete")
			case "err":
				return
			}
		case <-deadline:
			t.Fatal("no end of the stream")
		}
	}
}

// A 503 with Retry-After (e.g. wrong-continent Anycast POP refusal) closes the TCP connection instead of pooling it
// and waits at least Retry-After before dialing a fresh TCP connection.
func TestServiceUnavailableRetryAfterUsesFreshTCPConnection(t *testing.T) {
	var mu sync.Mutex
	var remoteAddrs []string
	var times []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		remoteAddrs = append(remoteAddrs, r.RemoteAddr)
		times = append(times, time.Now())
		n := len(remoteAddrs)
		mu.Unlock()
		if n == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("wrong continent\n"))
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		_, _, _ = c.Read(r.Context())
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &Link{
		URL:     "ws" + strings.TrimPrefix(srv.URL, "http"),
		Token:   "tok",
		BootID:  "boot-1",
		Handler: http.NewServeMux(),
		Auth:    testAuth,
	}
	l.Offer()
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.Run(ctx)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if l.Connected() {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !l.Connected() {
		t.Fatal("link did not connect on second attempt after 503 Retry-After")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit on cancel")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(remoteAddrs) < 2 {
		t.Fatalf("expected at least 2 dial attempts, got %d", len(remoteAddrs))
	}
	if remoteAddrs[0] == remoteAddrs[1] {
		t.Fatalf("503 retry reused the same TCP socket (%s); DisableKeepAlives must force a fresh dial", remoteAddrs[0])
	}
	if gap := times[1].Sub(times[0]); gap < 850*time.Millisecond {
		t.Fatalf("expected Retry-After >= 1s wait between attempts, got %s", gap)
	}
}
