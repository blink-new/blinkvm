package host

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/coder/websocket"
)

// A fake controller sends a tunnelled POST and reads the streamed answer.
func TestRelayCarriesRequestAndResponse(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("x-path", r.URL.Path+"?"+r.URL.RawQuery)
		w.WriteHeader(201)
		_, _ = w.Write([]byte("echo:"))
		_, _ = w.Write(b)
	})
	got := make(chan string, 1)
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		ctx := context.Background()
		send := func(v tunnel.Control) {
			b, _ := json.Marshal(v)
			_ = c.Write(ctx, websocket.MessageText, b)
		}
		send(tunnel.Control{T: "req", S: 9, M: "POST", P: "/exec?stream=1", H: map[string]string{"content-type": "text/plain"}})
		_ = c.Write(ctx, websocket.MessageBinary, tunnel.Frame(tunnel.KindReqBody, 9, []byte("hello ")))
		_ = c.Write(ctx, websocket.MessageBinary, tunnel.Frame(tunnel.KindReqBody, 9, []byte("world")))
		send(tunnel.Control{T: "end", S: 9})
		var out strings.Builder
		for {
			typ, data, err := c.Read(ctx)
			if err != nil {
				return
			}
			if typ == websocket.MessageBinary {
				_, s, p, _ := tunnel.Parse(data)
				if s == 9 {
					out.Write(p)
				}
				continue
			}
			var m tunnel.Control
			_ = json.Unmarshal(data, &m)
			switch m.T {
			case "res":
				out.WriteString(m.H["x-path"] + " " + itoa(m.St) + " ")
			case "end":
				got <- out.String()
				return
			}
		}
	}))
	defer ctrl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ctrl.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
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
			_ = json.Unmarshal(data, &c)
			rl.handleControl(c)
		}
	}()
	select {
	case s := <-got:
		if s != "/exec?stream=1 201 echo:hello world" {
			t.Fatalf("got %q", s)
		}
	case <-ctx.Done():
		t.Fatal("timed out")
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestAllowlistMatching(t *testing.T) {
	p := NetworkPolicy{Mode: "allowlist", Allow: []string{"pypi.org", "*.github.com"}}
	for host, want := range map[string]bool{
		"pypi.org": true, "PYPI.org.": true, "files.pypi.org": false, "github.com": false,
		"api.github.com": true, "evilgithub.com": false, "github.com.evil.io": false,
	} {
		if p.allowed(host) != want {
			t.Errorf("%s: want %v", host, want)
		}
	}
	if (NetworkPolicy{Mode: "allowlist", Allow: []string{"bad host"}}).validate() == nil {
		t.Error("accepted a bad pattern")
	}
}

func TestParseSNI(t *testing.T) {
	// A minimal ClientHello carrying server_name "example.com".
	name := "example.com"
	sni := []byte{0, 0} // extension type server_name
	list := append([]byte{0, byte(len(name) >> 8), byte(len(name))}, name...)
	ext := append([]byte{byte((len(list) + 2) >> 8), byte(len(list) + 2), byte(len(list) >> 8), byte(len(list))}, list...)
	sni = append(sni, ext...)
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)          // session id
	body = append(body, 0, 2, 0, 1) // cipher suites
	body = append(body, 1, 0)       // compression
	body = append(body, byte(len(sni)>>8), byte(len(sni)))
	body = append(body, sni...)
	hs := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	if got := parseSNI(hs); got != name {
		t.Fatalf("got %q", got)
	}
}

func TestGatewayIP(t *testing.T) {
	if gw, _ := gatewayIP("198.18.250.0/24"); gw != "198.18.250.1" {
		t.Fatal(gw)
	}
}

func TestSnapshotExclusions(t *testing.T) {
	for p, want := range map[string]bool{"/.odr/run": true, "/proc": true, "/etc/hosts": true, "/etc/passwd": false, "/devx": false} {
		if snapshotExcluded(p) != want {
			t.Errorf("%s", p)
		}
	}
}
