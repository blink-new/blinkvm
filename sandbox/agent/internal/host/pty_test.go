package host

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/blink-new/blinkvm/sandbox/agent/internal/guest"
	"github.com/coder/websocket"
)

// A controller opens a PTY through the tunnel; the host dials the guest's WebSocket over its Unix socket.
func TestRelayOpensGuestPTY(t *testing.T) {
	dir, _ := os.MkdirTemp("/tmp", "odr")
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "guest.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(l, guest.NewServer())
	h := New(Config{SandboxID: "sbx_test", RunDir: dir})
	h.prepared = &PrepareSpec{Image: "x"}

	got := make(chan string, 1)
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		ctx := context.Background()
		b, _ := json.Marshal(tunnel.Control{T: "req", S: 3, M: "GET", P: "/pty?cmd=read+x%3B+echo+got-$x", WS: true})
		_ = c.Write(ctx, websocket.MessageText, b)
		_ = c.Write(ctx, websocket.MessageBinary, tunnel.Frame(tunnel.KindWSBinary, 3, []byte("typed\n")))
		var out strings.Builder
		for {
			typ, data, err := c.Read(ctx)
			if err != nil {
				got <- out.String() + " read error: " + err.Error()
				return
			}
			if typ == websocket.MessageBinary {
				_, _, p, _ := tunnel.Parse(data)
				out.Write(p)
				continue
			}
			var m tunnel.Control
			_ = json.Unmarshal(data, &m)
			if m.T == "res" {
				out.WriteString("[" + itoa(m.St) + "]")
			}
			if m.T == "end" {
				got <- out.String()
				return
			}
		}
	}))
	defer ctrl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ctrl.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	rl := newRelay(conn, h.mux, h.dialGuestWS)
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
			_ = json.Unmarshal(data, &c)
			rl.handleControl(c)
		}
	}()
	select {
	case s := <-got:
		if !strings.Contains(s, "[101]") || !strings.Contains(s, "got-typed") || !strings.Contains(s, `"exit"`) {
			t.Fatalf("got %q", s)
		}
	case <-ctx.Done():
		t.Fatal("timed out")
	}
}
