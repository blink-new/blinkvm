package sbx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/blink-new/blinkvm/host/internal/hostlink"
	"github.com/coder/websocket"
)

// linkFrames is the controller's end of a real host link: frames it sends, and each stream's events.
type linkFrames struct {
	t   *testing.T
	ctl *websocket.Conn
	ev  chan linkEvent
	// held are events read while waiting for another stream.
	held map[uint32][]linkEvent
}

type linkEvent struct {
	ctl  *tunnel.Control
	id   uint32
	data []byte
}

func (l *linkFrames) send(c tunnel.Control) {
	b, _ := json.Marshal(c)
	if err := l.ctl.Write(context.Background(), websocket.MessageText, b); err != nil {
		l.t.Fatal(err)
	}
}

func (l *linkFrames) data(kind byte, id uint32, p []byte) {
	if err := l.ctl.Write(context.Background(), websocket.MessageBinary, tunnel.Frame(kind, id, p)); err != nil {
		l.t.Fatal(err)
	}
}

// next is stream id's next event.
func (l *linkFrames) next(id uint32, timeout time.Duration) linkEvent {
	l.t.Helper()
	if q := l.held[id]; len(q) > 0 {
		l.held[id] = q[1:]
		return q[0]
	}
	deadline := time.After(timeout)
	for {
		select {
		case e := <-l.ev:
			sid := e.id
			if e.ctl != nil {
				sid = e.ctl.S
			}
			if sid == id {
				return e
			}
			l.held[sid] = append(l.held[sid], e)
		case <-deadline:
			l.t.Fatalf("stream %d: nothing within %s", id, timeout)
		}
	}
}

// output reads stream id's binary messages until they hold want, skipping the terminal's text messages.
func (l *linkFrames) output(id uint32, want string) {
	l.t.Helper()
	got := ""
	for !strings.Contains(got, want) {
		e := l.next(id, 10*time.Second)
		if e.ctl != nil {
			l.t.Fatalf("stream %d ended (%+v) before %q; got %q", id, e.ctl, want, got)
		}
		if !strings.HasPrefix(string(e.data), "{") {
			got += string(e.data)
		}
	}
}

func startLinkFrames(t *testing.T, api *Server) *linkFrames {
	t.Helper()
	conns := make(chan *websocket.Conn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		c.SetReadLimit(8 << 20)
		conns <- c
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l := &hostlink.Link{URL: "ws" + strings.TrimPrefix(srv.URL, "http"), Token: "t", BootID: "b",
		Handler: api.Handler(), Auth: LinkAuth(api.Tokens)}
	l.Offer()
	go l.Run(ctx)
	var c *websocket.Conn
	select {
	case c = <-conns:
	case <-time.After(10 * time.Second):
		t.Fatal("the link did not connect")
	}
	lf := &linkFrames{t: t, ctl: c, ev: make(chan linkEvent, 1024), held: map[uint32][]linkEvent{}}
	go func() {
		for {
			typ, data, err := c.Read(ctx)
			if err != nil {
				return
			}
			if typ == websocket.MessageBinary {
				_, id, p, _ := tunnel.Parse(data)
				lf.ev <- linkEvent{id: id, data: append([]byte(nil), p...)}
				continue
			}
			var m tunnel.Control
			_ = json.Unmarshal(data, &m)
			lf.ev <- linkEvent{ctl: &m}
		}
	}()
	return lf
}

// A terminal carried over the link runs through the real handler, and outlives its first carried token while the
// controller renews it; without a renewal, or with another caller's token, it ends at that token's expiry (4401).
func TestATerminalOverTheLinkOutlivesItsFirstGrantWhenRenewed(t *testing.T) {
	srv, priv, api := dpServerS(t, &muxRuntime{t: t})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	path := "/v1/sandboxes/" + sb["id"].(string) + "/pty?cmd=cat"
	lf := startLinkFrames(t, api)
	carriedTok := func(session string, life time.Duration) string {
		return "Bearer " + signToken(priv, Claims{Team: "acme", Session: session, Scope: "sandbox", Carried: true,
			Exp: time.Now().Add(life).Unix()})
	}
	open := func(id uint32, tok string) {
		lf.send(tunnel.Control{T: "req", S: id, M: "GET", P: path, WS: true, H: map[string]string{"authorization": tok}})
		if e := lf.next(id, 10*time.Second); e.ctl == nil || e.ctl.T != "res" || e.ctl.St != 101 {
			t.Fatalf("stream %d upgrade %+v", id, e.ctl)
		}
	}
	open(1, carriedTok("s1", 2*time.Second))
	open(3, carriedTok("s1", 2*time.Second))
	open(5, carriedTok("s1", 2*time.Second))
	lf.data(tunnel.KindWSBinary, 1, []byte("before\n"))
	lf.output(1, "before\n")
	// Stream 1 is renewed by the controller; stream 3 gets another session's token, which renews nothing; stream 5
	// gets no renewal.
	lf.send(tunnel.Control{T: "auth", S: 1, H: map[string]string{"authorization": carriedTok("s1", 5*time.Minute)}})
	lf.send(tunnel.Control{T: "auth", S: 3, H: map[string]string{"authorization": carriedTok("s2", 5*time.Minute)}})
	for _, id := range []uint32{3, 5} {
		for {
			e := lf.next(id, 10*time.Second)
			if e.ctl == nil {
				continue
			}
			if e.ctl.T != "end" || e.ctl.St != 4401 {
				t.Fatalf("stream %d ended %+v", id, e.ctl)
			}
			break
		}
	}
	lf.data(tunnel.KindWSBinary, 1, []byte("after\n"))
	lf.output(1, "after\n")
}

// A carried grant that names the caller's team key (as the controller mints for every carried data-plane call) ends
// an open terminal over the link at once (4401) when the key is revoked, and the link refuses the next carried call
// (a port) with it, long before the grant's own expiry. A carried grant without the key ID is not reached.
func TestACarriedTerminalAndPortEndWhenTheirTeamKeyIsRevoked(t *testing.T) {
	srv, priv, api := dpServerS(t, &muxRuntime{t: t})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string)
	lf := startLinkFrames(t, api)
	carried := "Bearer " + signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox:v2", Carried: true,
		Scopes: allScopes(), Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k1", Exp: time.Now().Add(5 * time.Minute).Unix()})
	lf.send(tunnel.Control{T: "req", S: 1, M: "GET", P: base + "/pty?cmd=cat", WS: true, H: map[string]string{"authorization": carried}})
	if e := lf.next(1, 10*time.Second); e.ctl == nil || e.ctl.T != "res" || e.ctl.St != 101 {
		t.Fatalf("terminal upgrade %+v", e.ctl)
	}
	lf.data(tunnel.KindWSBinary, 1, []byte("before\n"))
	lf.output(1, "before\n")
	// The grant a non-expiring team key's carried call got before (legacy scope, no key ID): no revocation names it.
	legacy := "Bearer " + signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Carried: true,
		Exp: time.Now().Add(5 * time.Minute).Unix()})
	lf.send(tunnel.Control{T: "req", S: 5, M: "GET", P: base + "/pty?cmd=cat", WS: true, H: map[string]string{"authorization": legacy}})
	if e := lf.next(5, 10*time.Second); e.ctl == nil || e.ctl.T != "res" || e.ctl.St != 101 {
		t.Fatalf("legacy terminal upgrade %+v", e.ctl)
	}
	revoked := time.Now()
	api.Tokens.RevokeTokens("acme", []string{"k1"}, time.Now().Add(6*time.Minute))
	for {
		e := lf.next(1, 10*time.Second)
		if e.ctl == nil {
			continue
		}
		if e.ctl.T != "end" || e.ctl.St != 4401 {
			t.Fatalf("terminal ended %+v", e.ctl)
		}
		break
	}
	if d := time.Since(revoked); d > 5*time.Second {
		t.Fatalf("terminal ended %s after the revocation", d)
	}
	// The one without the key ID still takes input: it would last until its grant expired.
	lf.data(tunnel.KindWSBinary, 5, []byte("still\n"))
	lf.output(5, "still\n")
	lf.send(tunnel.Control{T: "req", S: 3, M: "GET", P: base + "/ports/3000/", H: map[string]string{"authorization": carried}})
	for {
		e := lf.next(3, 10*time.Second)
		if e.ctl == nil {
			continue
		}
		if e.ctl.T != "res" || e.ctl.St != http.StatusUnauthorized {
			t.Fatalf("port call after the revocation %+v", e.ctl)
		}
		break
	}
}
