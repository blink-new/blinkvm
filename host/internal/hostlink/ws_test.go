package hostlink

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/coder/websocket"
)

// echoWS upgrades and echoes every message back, then closes with the code a "close:<code>" text message names.
func echoWS(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			http.Error(w, `{"error":"not a socket"}`, http.StatusNotFound)
			return
		}
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"vite-hmr"}})
		if err != nil {
			return
		}
		defer c.CloseNow()
		// The handler sees the verified team from the link's Bind and the path it was asked for.
		_ = c.Write(r.Context(), websocket.MessageText, []byte("hello "+teamOf(r)+" "+r.URL.RequestURI()))
		for {
			typ, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if s := string(data); strings.HasPrefix(s, "close:") {
				_ = c.Close(websocket.StatusCode(4404), "terminal_gone")
				return
			}
			if err := c.Write(r.Context(), typ, data); err != nil {
				return
			}
		}
	})
}

func teamOf(r *http.Request) string {
	v, _ := r.Context().Value(verifiedTeam{}).(string)
	return v
}

// nextEvent waits for the next event of stream id.
func nextEvent(t *testing.T, events chan event, id uint32) event {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case e, ok := <-events:
			if !ok {
				t.Fatal("link closed")
			}
			if e.ctl != nil && e.ctl.S != id && e.ctl.S != 0 {
				continue
			}
			if e.ctl == nil && e.id != id {
				continue
			}
			return e
		case <-deadline:
			t.Fatal("timed out waiting for the stream")
		}
	}
}

func openWS(t *testing.T, c *websocket.Conn, events chan event, id uint32, path string) *tunnel.Control {
	t.Helper()
	send(t, c, tunnel.Control{T: "req", S: id, M: "GET", P: path, WS: true,
		H: map[string]string{"authorization": tokenFor("t1"), "sec-websocket-protocol": "vite-hmr, other"}})
	e := nextEvent(t, events, id)
	if e.ctl == nil || e.ctl.T != "res" {
		t.Fatalf("first event %+v", e)
	}
	return e.ctl
}

func TestLinkCarriesAWebSocketBothWays(t *testing.T) {
	c, events := start(t, echoWS(t))
	res := openWS(t, c, events, 5, "/v1/sandboxes/h1-ab/ports/5173/?token=x")
	if res.St != 101 || res.H["sec-websocket-protocol"] != "vite-hmr" {
		t.Fatalf("upgrade answered %d %v", res.St, res.H)
	}
	hello := nextEvent(t, events, 5)
	if hello.ctl != nil || string(hello.data) != "hello t1 /v1/sandboxes/h1-ab/ports/5173/?token=x" {
		t.Fatalf("hello %+v %q", hello.ctl, hello.data)
	}
	_ = c.Write(context.Background(), websocket.MessageBinary, tunnel.Frame(tunnel.KindWSText, 5, []byte("ping")))
	_ = c.Write(context.Background(), websocket.MessageBinary, tunnel.Frame(tunnel.KindWSBinary, 5, []byte{0, 1, 2}))
	got := []string{}
	for len(got) < 2 {
		e := nextEvent(t, events, 5)
		if e.ctl != nil {
			t.Fatalf("unexpected control %+v", e.ctl)
		}
		got = append(got, string(e.data))
	}
	if got[0] != "ping" || got[1] != "\x00\x01\x02" {
		t.Fatalf("echo %q", got)
	}
	// The controller's end closes the socket, and the handler's close comes back as the stream's end.
	send(t, c, tunnel.Control{T: "end", S: 5})
	e := nextEvent(t, events, 5)
	if e.ctl == nil || e.ctl.T != "end" {
		t.Fatalf("after end %+v", e)
	}
}

func TestAHandlersCloseCodeReachesTheController(t *testing.T) {
	c, events := start(t, echoWS(t))
	if res := openWS(t, c, events, 7, "/v1/sandboxes/h1-ab/pty"); res.St != 101 {
		t.Fatalf("upgrade %d", res.St)
	}
	nextEvent(t, events, 7) // hello
	_ = c.Write(context.Background(), websocket.MessageBinary, tunnel.Frame(tunnel.KindWSText, 7, []byte("close:")))
	e := nextEvent(t, events, 7)
	if e.ctl == nil || e.ctl.T != "end" || e.ctl.St != 4404 || e.ctl.E != "terminal_gone" {
		t.Fatalf("close %+v", e.ctl)
	}
}

func TestARefusedUpgradeIsAnHTTPAnswer(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":{"code":"port_unreachable"}}`))
	})
	c, events := start(t, h)
	send(t, c, tunnel.Control{T: "req", S: 9, M: "GET", P: "/v1/sandboxes/h1-ab/ports/3000/", WS: true,
		H: map[string]string{"authorization": tokenFor("t1")}})
	st, hd, body := collect(t, events, 5*time.Second)
	if st != http.StatusBadGateway || hd["content-type"] != "application/json" || !strings.Contains(body, "port_unreachable") {
		t.Fatalf("got %d %v %q", st, hd, body)
	}
}

func TestASocketIsRefusedWithoutAValidToken(t *testing.T) {
	c, events := start(t, echoWS(t))
	send(t, c, tunnel.Control{T: "req", S: 11, M: "GET", P: "/v1/sandboxes/h1-ab/pty", WS: true,
		H: map[string]string{"authorization": badTokenFor("t1")}})
	st, _, body := collect(t, events, 5*time.Second)
	if st != http.StatusUnauthorized || !strings.Contains(body, "unauthorized") {
		t.Fatalf("got %d %q", st, body)
	}
	send(t, c, tunnel.Control{T: "req", S: 13, M: "GET", P: "/_internal/pty", WS: true,
		H: map[string]string{"authorization": tokenFor("t1")}})
	if st, _, _ := collect(t, events, 5*time.Second); st != http.StatusNotFound {
		t.Fatalf("internal path %d", st)
	}
}

// A socket whose handler stops reading is cut once it holds MaxWSUnread; the link and its other calls go on.
func TestAnUnreadSocketIsCutNotTheLink(t *testing.T) {
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			_, _ = w.Write([]byte("plain"))
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		<-block
	})
	c, events := start(t, h)
	if res := openWS(t, c, events, 15, "/v1/sandboxes/h1-ab/ports/8080/"); res.St != 101 {
		t.Fatalf("upgrade %d", res.St)
	}
	chunk := make([]byte, 512<<10)
	var cut atomic.Bool
	go func() {
		for i := 0; i < 2*MaxWSUnread/len(chunk)+8 && !cut.Load(); i++ {
			if c.Write(context.Background(), websocket.MessageBinary, tunnel.Frame(tunnel.KindWSBinary, 15, chunk)) != nil {
				return
			}
		}
	}()
	e := nextEvent(t, events, 15)
	cut.Store(true)
	if e.ctl == nil || e.ctl.T != "err" || !strings.HasPrefix(e.ctl.E, "ws_unread") {
		t.Fatalf("cut %+v", e.ctl)
	}
	send(t, c, tunnel.Control{T: "req", S: 17, M: "GET", P: "/v1/sandboxes/h1-ab/files",
		H: map[string]string{"authorization": tokenFor("t1")}})
	if st, _, body := collect(t, events, 5*time.Second); st != 200 || body != "plain" {
		t.Fatalf("after the cut %d %q", st, body)
	}
}

// The controller's "auth" frame reaches the call's grant only through Admission.Renew, with the context the call was
// bound with; a token that fails the check renews nothing.
func TestTheControllersAuthFrameRenewsTheCallsGrant(t *testing.T) {
	type key struct{}
	renewed := make(chan string, 4)
	auth := func(authorization string) Admission {
		a := testAuth(authorization)
		if a.Status != 0 {
			return a
		}
		return Admission{Team: a.Team, Bind: func(ctx context.Context) context.Context {
			return context.WithValue(a.Bind(ctx), key{}, "call-1")
		}, Renew: func(bound context.Context) bool {
			v, _ := bound.Value(key{}).(string)
			renewed <- v + " " + authorization
			return true
		}}
	}
	f := newFakeController(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l := &Link{URL: "ws" + strings.TrimPrefix(f.srv.URL, "http") + "/fast/v1/hosts/h1/link", Token: "host-token",
		BootID: "boot-1", Handler: echoWS(t), Auth: auth}
	l.Offer()
	go l.Run(ctx)
	c := <-f.conn
	<-f.auth
	events := make(chan event, 64)
	go readEvents(ctx, c, events)
	if res := openWS(t, c, events, 19, "/v1/sandboxes/h1-ab/pty"); res.St != 101 {
		t.Fatalf("upgrade %d", res.St)
	}
	nextEvent(t, events, 19)
	send(t, c, tunnel.Control{T: "auth", S: 19, H: map[string]string{"authorization": badTokenFor("t1")}})
	send(t, c, tunnel.Control{T: "auth", S: 19, H: map[string]string{"authorization": tokenFor("t1")}})
	select {
	case got := <-renewed:
		if got != "call-1 "+tokenFor("t1") {
			t.Fatalf("renewed %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the grant was not renewed")
	}
	select {
	case got := <-renewed:
		t.Fatalf("a second renewal %q", got)
	case <-time.After(100 * time.Millisecond):
	}
}

// A socket's messages hold the link's budget from arrival until their write to the handler returns, empty ones too,
// and a socket may queue at most maxWSQueued of them.
func TestTheInboxChargesEveryMessageUntilItIsWritten(t *testing.T) {
	bud := newBodyBudget(LinkBodyBudget, TeamBodyBudget)
	q := newWSInbox(bud, "t1")
	if _, ok := q.push(websocket.MessageText, nil); !ok {
		t.Fatal("an empty message was refused")
	}
	if r, _, _, _, _ := bud.use(); r != wsMsgOverhead {
		t.Fatalf("an empty message holds %d", r)
	}
	m, err := q.pop(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r, b, _, _, _ := bud.use(); r != wsMsgOverhead || b != wsMsgOverhead {
		t.Fatalf("a message being written holds %d/%d", r, b)
	}
	q.done(m)
	if r, b, _, _, _ := bud.use(); r != 0 || b != 0 {
		t.Fatalf("a written message still holds %d/%d", r, b)
	}
	for i := 0; i < maxWSQueued; i++ {
		if _, ok := q.push(websocket.MessageBinary, nil); !ok {
			t.Fatalf("refused at %d", i)
		}
	}
	if why, ok := q.push(websocket.MessageBinary, nil); ok || !strings.HasPrefix(why, "ws_unread") {
		t.Fatalf("message %d: %v %q", maxWSQueued+1, ok, why)
	}
	m, _ = q.pop(context.Background())
	q.close()
	q.done(m) // after close, which gave everything back, done gives nothing twice
	if r, b, _, _, _ := bud.use(); r != 0 || b != 0 {
		t.Fatalf("after close %d/%d", r, b)
	}
}

// A refused upgrade comes back whole: a redirect as a redirect (never followed on the host), every cookie on its own,
// and a body past the WebSocket client's 1 KiB.
func TestARefusedUpgradeComesBackWhole(t *testing.T) {
	big := strings.Repeat("x", 5000)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/old") {
			http.Redirect(w, r, "/new", http.StatusFound)
			return
		}
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(big))
	})
	c, events := start(t, h)
	send(t, c, tunnel.Control{T: "req", S: 21, M: "GET", P: "/v1/sandboxes/h1-ab/ports/3000/old", WS: true,
		H: map[string]string{"authorization": tokenFor("t1")}})
	if st, hd, _ := collect(t, events, 5*time.Second); st != http.StatusFound || hd["location"] != "/new" {
		t.Fatalf("redirect %d %v", st, hd)
	}
	send(t, c, tunnel.Control{T: "req", S: 23, M: "GET", P: "/v1/sandboxes/h1-ab/ports/3000/x", WS: true,
		H: map[string]string{"authorization": tokenFor("t1")}})
	first := nextEvent(t, events, 23)
	if first.ctl == nil || first.ctl.St != http.StatusForbidden || len(first.ctl.C) != 2 {
		t.Fatalf("refusal head %+v", first.ctl)
	}
	_, _, body := collect(t, events, 5*time.Second)
	if body != big {
		t.Fatalf("refusal body %d bytes", len(body))
	}
}

// The controller's close of its side carries its client's code to the handler's socket; an app socket that ends
// without a close frame does not read as a clean close.
func TestCloseCodesPassBothWays(t *testing.T) {
	got := make(chan websocket.StatusCode, 2)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		if strings.HasSuffix(r.URL.Path, "/drop") {
			// The app drops its connection with no close frame.
			_ = ws.CloseNow()
			return
		}
		_, _, err = ws.Read(r.Context())
		got <- websocket.CloseStatus(err)
	})
	c, events := start(t, h)
	if res := openWS(t, c, events, 25, "/v1/sandboxes/h1-ab/ports/3000/ws"); res.St != 101 {
		t.Fatalf("upgrade %d", res.St)
	}
	send(t, c, tunnel.Control{T: "end", S: 25, St: 4001, E: "client says bye"})
	select {
	case code := <-got:
		if code != 4001 {
			t.Fatalf("the app saw %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the app never saw the close")
	}
	if res := openWS(t, c, events, 27, "/v1/sandboxes/h1-ab/ports/3000/drop"); res.St != 101 {
		t.Fatalf("upgrade %d", res.St)
	}
	e := nextEvent(t, events, 27)
	if e.ctl == nil || e.ctl.T != "end" || e.ctl.St == 1000 || e.ctl.St == 0 {
		t.Fatalf("a dropped socket ended %+v", e.ctl)
	}
}

// An app's message is taken from the link's and its team's body budget piece by piece as it is read: one that does
// not fit is refused (its socket is cut), and what it took goes back.
func TestAnAppMessageIsReadWithinTheBodyBudget(t *testing.T) {
	bud := newBodyBudget(1<<20, 256<<10)
	data, held, err := readBudgeted(bytes.NewReader(make([]byte, 100<<10)), bud, "acme")
	if err != nil || len(data) != 100<<10 || held != 100<<10 {
		t.Fatalf("a message that fits: %d bytes, held %d, %v", len(data), held, err)
	}
	if r, b, _, _, _ := bud.use(); r != held || b != held {
		t.Fatalf("budget while held: reserved %d buffered %d", r, b)
	}
	giveBack(bud, "acme", held)
	_, held, err = readBudgeted(bytes.NewReader(make([]byte, 300<<10)), bud, "acme")
	if !errors.Is(err, errWSBudget) {
		t.Fatalf("a message past the team's share: %v", err)
	}
	giveBack(bud, "acme", held)
	if r, b, _, _, _ := bud.use(); r != 0 || b != 0 {
		t.Fatalf("budget after: reserved %d buffered %d", r, b)
	}
}

// The controller's public preview authority becomes the app's Host; a value that is not a host name is ignored.
func TestThePublicPreviewHostIsTheAppsHost(t *testing.T) {
	if h := publicHost(map[string]string{"X-Odr-Public-Host": "8080-h1-ab.preview.example"}); h != "8080-h1-ab.preview.example" {
		t.Fatalf("got %q", h)
	}
	for _, bad := range []string{"evil.example/path", "a b", ""} {
		if h := publicHost(map[string]string{"x-odr-public-host": bad}); h != "" {
			t.Fatalf("%q passed as %q", bad, h)
		}
	}
}
