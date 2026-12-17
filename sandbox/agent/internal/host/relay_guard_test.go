package host

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/coder/websocket"
)

// frameOrControl is one message the fake controller received from the agent.
type frameOrControl struct {
	control *tunnel.Control
	stream  uint32
	data    []byte
}

// fakeController starts a controller the agent's relay dials; it returns the agent-side relay, a function that sends
// control frames to the agent, and the messages the controller receives.
func fakeController(t *testing.T, handler http.Handler) (send func(tunnel.Control), got <-chan frameOrControl) {
	t.Helper()
	ready := make(chan *websocket.Conn, 1)
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		c.SetReadLimit(8 << 20)
		ready <- c
		<-r.Context().Done()
	}))
	t.Cleanup(ctrl.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ctrl.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadLimit(8 << 20)
	rl := newRelay(conn, handler, nil)
	go func() {
		for {
			typ, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			if typ == websocket.MessageBinary {
				rl.handleData(data)
				continue
			}
			var c tunnel.Control
			if json.Unmarshal(data, &c) == nil {
				rl.handleControl(c)
			}
		}
	}()
	c := <-ready
	out := make(chan frameOrControl, 256)
	go func() {
		for {
			typ, data, err := c.Read(ctx)
			if err != nil {
				close(out)
				return
			}
			if typ == websocket.MessageBinary {
				_, s, p, _ := tunnel.Parse(data)
				out <- frameOrControl{stream: s, data: append([]byte(nil), p...)}
				continue
			}
			var m tunnel.Control
			_ = json.Unmarshal(data, &m)
			out <- frameOrControl{control: &m, stream: m.S}
		}
	}()
	var mu sync.Mutex
	return func(v tunnel.Control) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := json.Marshal(v)
		_ = c.Write(ctx, websocket.MessageText, b)
	}, out
}

// next waits for the next message, failing the test after two seconds.
func next(t *testing.T, got <-chan frameOrControl) frameOrControl {
	t.Helper()
	select {
	case m, ok := <-got:
		if !ok {
			t.Fatal("the connection closed")
		}
		return m
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the agent")
	}
	return frameOrControl{}
}

// A client's request for an internal path, escaped or not, is refused without reaching the handler; the controller's
// own call (marked "i") reaches it.
func TestRelayServesInternalPathsOnlyToTheController(t *testing.T) {
	var mu sync.Mutex
	var served []string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		served = append(served, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(204)
	})
	send, got := fakeController(t, handler)
	for i, p := range []string{"/_host/init", "/%5fhost/init", "/files/%2e%2e/_host/init", "/x%2F..%2F_host/init"} {
		s := uint32(10 + i)
		send(tunnel.Control{T: "req", S: s, M: "POST", P: p})
		send(tunnel.Control{T: "end", S: s})
		res := next(t, got)
		if res.control == nil || res.control.T != "res" || res.control.St != 404 || res.stream != s {
			t.Fatalf("%s: got %+v, want a 404 head", p, res.control)
		}
		for m := next(t, got); m.control == nil || m.control.T != "end"; m = next(t, got) {
		}
	}
	send(tunnel.Control{T: "req", S: 20, M: "POST", P: "/_host/init", I: true})
	send(tunnel.Control{T: "end", S: 20})
	if res := next(t, got); res.control == nil || res.control.St != 204 {
		t.Fatalf("internal call: got %+v, want 204", res.control)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(served) != 1 || served[0] != "/_host/init" {
		t.Fatalf("handler saw %v, want only the controller's call", served)
	}
}

// With a window, the agent sends no more than the window ahead of the controller's acknowledgements.
func TestRelayResponseWindowWaitsForAcks(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 3*maxChunk))
	})
	send, got := fakeController(t, handler)
	send(tunnel.Control{T: "req", S: 1, M: "GET", P: "/files", W: maxChunk})
	send(tunnel.Control{T: "end", S: 1})
	if res := next(t, got); res.control == nil || res.control.T != "res" {
		t.Fatalf("got %+v, want the head", res.control)
	}
	body := 0
	expectBody := func(want int) {
		t.Helper()
		for body < want {
			m := next(t, got)
			if m.control != nil {
				t.Fatalf("got %+v before %d body bytes", m.control, want)
			}
			body += len(m.data)
		}
		select {
		case m := <-got:
			if m.control == nil {
				t.Fatalf("the agent sent %d bytes past the window", len(m.data))
			}
			if m.control.T != "end" || want != 3*maxChunk {
				t.Fatalf("unexpected %+v", m.control)
			}
		case <-time.After(300 * time.Millisecond):
		}
	}
	expectBody(maxChunk)
	send(tunnel.Control{T: "ack", S: 1, N: maxChunk})
	expectBody(2 * maxChunk)
	send(tunnel.Control{T: "ack", S: 1, N: maxChunk})
	expectBody(3 * maxChunk)
}

// Several Set-Cookie headers reach the controller one by one (C), never joined into one value; H keeps the first for an
// older controller.
func TestRelayKeepsEachSetCookie(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "sid=1; Path=/; Expires=Wed, 09 Dec 2026 10:00:00 GMT")
		w.Header().Add("Set-Cookie", "theme=dark; Path=/")
		w.Header().Add("Vary", "Accept")
		w.Header().Add("Vary", "Cookie")
		w.WriteHeader(200)
	})
	send, got := fakeController(t, handler)
	send(tunnel.Control{T: "req", S: 3, M: "GET", P: "/ports/3000/login", W: 1 << 20})
	send(tunnel.Control{T: "end", S: 3})
	for {
		m := next(t, got)
		if m.control == nil || m.control.T != "res" {
			continue
		}
		want := []string{"sid=1; Path=/; Expires=Wed, 09 Dec 2026 10:00:00 GMT", "theme=dark; Path=/"}
		if strings.Join(m.control.C, "|") != strings.Join(want, "|") {
			t.Fatalf("cookies %q", m.control.C)
		}
		if m.control.H["set-cookie"] != want[0] || m.control.H["vary"] != "Accept, Cookie" {
			t.Fatalf("headers %v", m.control.H)
		}
		return
	}
}

// A tunnelled WebSocket carries its subprotocol, the app's cookies and the app's host (the controller's, issue 719) to
// the app, and nothing else the client sent.
func TestGuestWebSocketHeader(t *testing.T) {
	h := guestWSHeader(map[string]string{
		"sec-websocket-protocol": "graphql-ws",
		"cookie":                 "sid=1; theme=dark",
		"x-odr-app-host":         "3000-sbxa.sdk.test",
		"authorization":          "Bearer x",
		"x-odr-team":             "acme",
	})
	if h.Get("Sec-WebSocket-Protocol") != "graphql-ws" || h.Get("Cookie") != "sid=1; theme=dark" ||
		h.Get("X-Odr-App-Host") != "3000-sbxa.sdk.test" || len(h) != 3 {
		t.Fatalf("header %v", h)
	}
}
