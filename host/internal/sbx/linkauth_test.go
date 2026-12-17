package sbx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/blink-new/blinkvm/host/internal/hostlink"
	"github.com/coder/websocket"
)

// linkCall carries one call over a real host link to the real handler and returns its status and body.
func linkCall(t *testing.T, ctl *websocket.Conn, id uint32, authorization string) (int, string) {
	t.Helper()
	b, _ := json.Marshal(tunnel.Control{T: "req", S: id, M: "GET", P: "/v1/sandboxes",
		H: map[string]string{"authorization": authorization}})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := ctl.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
	status := 0
	var body strings.Builder
	for {
		typ, data, err := ctl.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if typ == websocket.MessageBinary {
			_, _, p, _ := tunnel.Parse(data)
			body.Write(p)
			continue
		}
		var m tunnel.Control
		_ = json.Unmarshal(data, &m)
		switch {
		case m.S != id:
		case m.T == "res":
			status = m.St
		case m.T == "end" || m.T == "err":
			return status, strings.TrimSpace(body.String())
		}
	}
}

func startLink(t *testing.T, v *Verifier) *websocket.Conn {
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
		Handler: (&Server{M: New(&fakeRuntime{}, Options{Max: 1}, "h1"), Tokens: v}).Handler(), Auth: LinkAuth(v)}
	l.Offer()
	go l.Run(ctx)
	select {
	case c := <-conns:
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("the link did not connect")
		return nil
	}
}

// A carried call's token is checked once, in the link before the call reserves any budget, and the handler serves
// it from those claims without a second check; a token that fails gets the handler's own 401, and no key yet its 503.
func TestTheLinkChecksTheTokenOnceForTheHandler(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	var checks atomic.Int64
	v.checked = func() { checks.Add(1) }
	ctl := startLink(t, v)
	good := signToken(priv, Claims{Team: "t1", Session: "s1", Scope: "sandbox", Exp: time.Now().Add(time.Minute).Unix(), Carried: true})
	if st, body := linkCall(t, ctl, 1, "Bearer "+good); st != http.StatusOK {
		t.Fatalf("a good token: %d %s", st, body)
	}
	if n := checks.Load(); n != 1 {
		t.Fatalf("the token was checked %d times, want once", n)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	bad := signToken(other, Claims{Team: "t1", Session: "s1", Scope: "sandbox", Exp: time.Now().Add(time.Minute).Unix()})
	for i, a := range []string{"Bearer " + bad, "", "Basic x"} {
		if st, body := linkCall(t, ctl, uint32(10+i), a); st != http.StatusUnauthorized || body != `{"error":"unauthorized"}` {
			t.Fatalf("%q: %d %s", a, st, body)
		}
	}
	empty, _ := NewVerifier("", nil)
	if st, _ := linkCall(t, startLink(t, empty), 20, "Bearer "+good); st != http.StatusServiceUnavailable {
		t.Fatalf("before the key arrives: %d, want 503 as the handler answers", st)
	}
}

// A request that arrives with claims in its context is served from them; nothing a direct client sends puts them
// there, so a direct call without a token is still refused.
func TestOnlyTheLinkSkipsTheHandlersCheck(t *testing.T) {
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)), nil)
	srv := httptest.NewServer((&Server{M: New(&fakeRuntime{}, Options{Max: 1}, "h1"), Tokens: v}).Handler())
	defer srv.Close()
	res, err := http.Get(srv.URL + "/v1/sandboxes")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a direct call without a token: %d", res.StatusCode)
	}
}

// The memory guard's reserve always covers what one host link may make the daemon hold for request bodies, with
// room to spare: a host set lower is raised to the minimum.
func TestTheMemoryReserveCoversTheLinkBudget(t *testing.T) {
	if MinMemoryReserveMiB < 4*(hostlink.MaxHeld>>20) || DefaultMemoryReserveMiB < MinMemoryReserveMiB {
		t.Fatalf("reserve %d MiB (minimum %d) for a link that holds up to %d MiB",
			DefaultMemoryReserveMiB, MinMemoryReserveMiB, hostlink.MaxHeld>>20)
	}
	for in, want := range map[int]int{0: DefaultMemoryReserveMiB, -1: DefaultMemoryReserveMiB, 64: MinMemoryReserveMiB,
		MinMemoryReserveMiB: MinMemoryReserveMiB, 4096: 4096} {
		if got := MemoryReserveMiB(in); got != want {
			t.Errorf("memoryReserveMiB %d: %d, want %d", in, got, want)
		}
	}
}
