package host

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/coder/websocket"
)

// A WebSocket through the relay offers the client's subprotocols to the app, and the one the app chose goes back with
// the 101 (noVNC offers "binary" and closes a socket whose answer names none; issue 872).
func TestRelayWebSocketCarriesTheChosenSubprotocol(t *testing.T) {
	for _, tc := range []struct{ offered, chosen string }{
		{"binary, base64", "binary"},
		{"", ""},
	} {
		t.Run("offered="+tc.offered, func(t *testing.T) {
			offeredToApp := make(chan string, 1)
			app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				offeredToApp <- r.Header.Get("Sec-WebSocket-Protocol")
				c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"binary"}})
				if err != nil {
					return
				}
				defer c.CloseNow()
				typ, data, err := c.Read(r.Context())
				if err != nil {
					return
				}
				_ = c.Write(r.Context(), typ, append([]byte("echo:"), data...))
			}))
			defer app.Close()

			type result struct {
				head tunnel.Control
				echo string
			}
			got := make(chan result, 1)
			ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				ctx := r.Context()
				req := tunnel.Control{T: "req", S: 5, M: "GET", P: "/ports/6080/websockify", WS: true}
				if tc.offered != "" {
					req.H = map[string]string{"sec-websocket-protocol": tc.offered}
				}
				b, _ := json.Marshal(req)
				_ = c.Write(ctx, websocket.MessageText, b)
				var res result
				for {
					typ, data, err := c.Read(ctx)
					if err != nil {
						got <- res
						return
					}
					if typ == websocket.MessageBinary {
						_, _, p, _ := tunnel.Parse(data)
						res.echo = string(p)
						got <- res
						return
					}
					var m tunnel.Control
					_ = json.Unmarshal(data, &m)
					if m.T == "res" {
						res.head = m
						_ = c.Write(ctx, websocket.MessageBinary, tunnel.Frame(tunnel.KindWSBinary, 5, []byte("hi")))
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
			defer conn.CloseNow()
			appURL := "ws" + strings.TrimPrefix(app.URL, "http")
			rl := newRelay(conn, http.NotFoundHandler(), func(ctx context.Context, path string, h http.Header) (*websocket.Conn, error) {
				return dialWS(ctx, appURL+path, http.DefaultClient, h)
			})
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
			case res := <-got:
				if res.head.St != 101 || res.head.H["sec-websocket-protocol"] != tc.chosen || res.echo != "echo:hi" {
					t.Fatalf("offered %q: head %+v, echo %q", tc.offered, res.head, res.echo)
				}
				if tc.chosen == "" && res.head.H != nil {
					t.Fatalf("no subprotocol was chosen, yet the 101 names %v", res.head.H)
				}
			case <-ctx.Done():
				t.Fatal("timed out")
			}
			if o := <-offeredToApp; strings.ReplaceAll(o, " ", "") != strings.ReplaceAll(tc.offered, " ", "") {
				t.Fatalf("the app was offered %q, the client %q", o, tc.offered)
			}
		})
	}
}
