package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestClientRunResetsBackoffAfterHealthySession(t *testing.T) {
	// Verify that a healthy session resets reconnect backoff instead of letting it ratchet permanently to 16 s.
	// Use a short custom reset threshold via resetBackoff helper logic + live Run test with fast reconnects.
	if got := nextBackoff(16*time.Second, 2*time.Minute); got != initialBackoff {
		t.Fatalf("after 2m healthy session: got %s, want %s", got, initialBackoff)
	}
	if got := nextBackoff(250*time.Millisecond, 5*time.Second); got != 500*time.Millisecond {
		t.Fatalf("after 5s short session: got %s, want 500ms", got)
	}
	if got := nextBackoff(8*time.Second, 5*time.Second); got != 16*time.Second {
		t.Fatalf("doubling below 10s cap: got %s, want 16s", got)
	}
	if got := nextBackoff(16*time.Second, 5*time.Second); got != 16*time.Second {
		t.Fatalf("capped backoff must stay 16s: got %s, want 16s", got)
	}

	// End-to-end Run smoke: client connects, sends hello, and reconnects cleanly when server closes the socket.
	var mu sync.Mutex
	connects := 0
	second := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		_, _, err = c.Read(r.Context()) // read hello
		if err != nil {
			return
		}
		mu.Lock()
		connects++
		n := connects
		mu.Unlock()
		if n == 1 {
			_ = c.Close(websocket.StatusGoingAway, "drop")
			return
		}
		if n == 2 {
			close(second)
		}
		<-r.Context().Done()
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cl := NewClient("ws"+strings.TrimPrefix(srv.URL, "http"), "tok", func() Msg { return Msg{Type: "hello"} })
	done := make(chan struct{})
	go func() {
		cl.Run(ctx)
		close(done)
	}()
	select {
	case <-second:
	case <-time.After(3 * time.Second):
		t.Fatal("client did not reconnect within 3s")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit on cancel")
	}
}
