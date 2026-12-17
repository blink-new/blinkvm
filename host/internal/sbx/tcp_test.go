package sbx

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// tcpEcho is a TCP server on the test machine, where the fake guest's port.connect dials: it echoes each line with a
// prefix, and says "eof" once the client half-closes.
func tcpEcho(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err == io.EOF {
						_, _ = c.Write([]byte("eof\n"))
						return
					}
					if err != nil {
						return
					}
					_, _ = c.Write([]byte("echo:" + line))
				}
			}(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func readLine(ctx context.Context, t *testing.T, ws *websocket.Conn, got *string) string {
	t.Helper()
	for !strings.Contains(*got, "\n") {
		typ, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("read: %v (got %q)", err, *got)
		}
		if typ == websocket.MessageBinary {
			*got += string(b)
		}
	}
	i := strings.Index(*got, "\n")
	line := (*got)[:i+1]
	*got = (*got)[i+1:]
	return line
}

func TestATCPTunnelCarriesBytesToTheGuestsOwnPortAndHalfCloses(t *testing.T) {
	port := tcpEcho(t)
	srv, priv := dpServer(t, &muxRuntime{t: t})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := strings.Replace(srv.URL, "http", "ws", 1) + "/v1/sandboxes/" + sb["id"].(string) + "/tcp/"
	opts := &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.tok}}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ws, _, err := websocket.Dial(ctx, base+strconv.Itoa(port), opts)
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, m := range []string{"hello\n", strings.Repeat("x", 100_000) + "\n"} {
		if err := ws.Write(ctx, websocket.MessageBinary, []byte(m)); err != nil {
			t.Fatal(err)
		}
		if line := readLine(ctx, t, ws, &got); line != "echo:"+m {
			t.Fatalf("echo of %d bytes: got %d bytes", len(m), len(line))
		}
	}
	// A half close reaches the guest's server as EOF; its last words come back, then the tunnel ends with 1000.
	if err := ws.Write(ctx, websocket.MessageText, []byte(`{"type":"eof"}`)); err != nil {
		t.Fatal(err)
	}
	if line := readLine(ctx, t, ws, &got); line != "eof\n" {
		t.Fatalf("after eof: %q", line)
	}
	_, _, err = ws.Read(ctx)
	if websocket.CloseStatus(err) != websocket.StatusNormalClosure {
		t.Fatalf("the guest's close ended the tunnel with %v, want 1000", err)
	}

	// Nothing listening: 502 port_unreachable before any upgrade, and fail-fast (no HTTP portProxy retry).
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadPort := dead.Addr().(*net.TCPAddr).Port
	_ = dead.Close()
	deadStart := time.Now()
	_, res, err := websocket.Dial(ctx, base+strconv.Itoa(deadPort), opts)
	if err == nil || res == nil || res.StatusCode != http.StatusBadGateway {
		t.Fatalf("a port nothing listens on: %v %v", res, err)
	}
	if elapsed := time.Since(deadStart); elapsed >= 500*time.Millisecond {
		t.Fatalf("tcp tunnel closed port took %s, want fail-fast (<500ms)", elapsed)
	}
	b, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(b), "port_unreachable") {
		t.Fatalf("a port nothing listens on: %s", b)
	}
	// Only a port number.
	for _, p := range []string{"0", "65536", "22a", "022", "-1"} {
		_, res, err := websocket.Dial(ctx, base+p, opts)
		if err == nil || res == nil || res.StatusCode != http.StatusBadRequest {
			t.Fatalf("port %q: %v %v", p, res, err)
		}
	}
}

func TestATCPTunnelNeedsExecAndClosesWith4401WhenItsKeyIsRevoked(t *testing.T) {
	port := tcpEcho(t)
	srv, v, _, priv := scopedTestServer(t, &muxRuntime{t: t}, nil)
	exp := time.Now().Unix() + 300
	root := dpClient{t: t, url: srv.URL, tok: signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp})}
	code, sb := root.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, sb)
	}
	url := strings.Replace(srv.URL, "http", "ws", 1) + "/v1/sandboxes/" + sb["id"].(string) + "/tcp/" + strconv.Itoa(port)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dial := func(tok string) (*websocket.Conn, *http.Response, error) {
		return websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + tok}}})
	}

	// A token that may read but not run anything opens no tunnel.
	read := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
		Scopes: []string{"read"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-read"})
	if _, res, err := dial(read); err == nil || res == nil || res.StatusCode != http.StatusForbidden {
		t.Fatalf("a read-only token: %v %v", res, err)
	}
	// Another sandbox's token opens no tunnel to this one.
	other := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
		Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "list", IDs: []string{"h1-0000000000000000"}}, TokenKid: "k-other"})
	if _, res, err := dial(other); err == nil || res == nil || res.StatusCode != http.StatusForbidden {
		t.Fatalf("another sandbox's token: %v %v", res, err)
	}

	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
		Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "list", IDs: []string{sb["id"].(string)}}, TokenKid: "k-ssh"})
	ws, _, err := dial(tok)
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	_ = ws.Write(ctx, websocket.MessageBinary, []byte("one\n"))
	if line := readLine(ctx, t, ws, &got); line != "echo:one\n" {
		t.Fatalf("before revocation: %q", line)
	}
	revokedAt := time.Now()
	v.RevokeTokens("acme", []string{"k-ssh"}, time.Now().Add(6*time.Minute))
	for {
		_, _, err := ws.Read(ctx)
		if err == nil {
			continue
		}
		if websocket.CloseStatus(err) != websocket.StatusCode(4401) {
			t.Fatalf("revocation closed the tunnel with %v, want 4401", err)
		}
		break
	}
	if d := time.Since(revokedAt); d > 2*time.Second {
		t.Fatalf("the tunnel closed %v after its key was revoked", d)
	}
}

// tcpServer runs a TCP server on the test machine, where the fake guest's port.connect dials, handling each connection
// with fn.
func tcpServer(t *testing.T, fn func(net.Conn)) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go fn(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestARevokedTunnelWhoseClientStoppedReadingIsGoneWithinTheGrace(t *testing.T) {
	grace := ptyCloseGraceMs.Load()
	ptyCloseGraceMs.Store(300)
	t.Cleanup(func() { ptyCloseGraceMs.Store(grace) })
	// The guest's server floods the tunnel; the client reads once, then stops, so the host's writes stall.
	port := tcpServer(t, func(c net.Conn) {
		defer c.Close()
		chunk := make([]byte, 64<<10)
		for {
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	})
	srv, v, _, priv := scopedTestServer(t, &muxRuntime{t: t}, nil)
	exp := time.Now().Unix() + 300
	root := dpClient{t: t, url: srv.URL, tok: signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp})}
	_, sb := root.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
		Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-stall"})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	url := strings.Replace(srv.URL, "http", "ws", 1) + "/v1/sandboxes/" + sb["id"].(string) + "/tcp/" + strconv.Itoa(port)
	ws, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + tok}}})
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadLimit(1 << 20)
	if _, _, err := ws.Read(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond) // the host's write to this client stalls
	v.RevokeTokens("acme", []string{"k-stall"}, time.Now().Add(6*time.Minute))
	// The client keeps not reading past the grace: the host must drop the socket by itself. Had it waited for the
	// client (the stalled write's 10-second timeout), the client's next reads would unblock that write and the close
	// would come as a 4401 frame after them; dropped during the grace, what was in flight drains and the socket ends
	// with no close frame.
	time.Sleep(300*time.Millisecond + time.Second)
	rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
	defer rcancel()
	for {
		_, _, err := ws.Read(rctx)
		if err == nil {
			continue
		}
		if rctx.Err() != nil {
			t.Fatal("the socket was still open after the grace")
		}
		if websocket.CloseStatus(err) == websocket.StatusCode(4401) {
			t.Fatalf("the host waited for the stalled client before closing: %v", err)
		}
		break
	}
}

func TestATunnelWhoseGuestMuxIsLostDuringAnUploadClosesWith1011(t *testing.T) {
	// The guest's server never reads, so the client's upload waits on the guest's flow control; then the host's mux
	// connection to the guest is lost.
	port := tcpServer(t, func(c net.Conn) {
		defer c.Close()
		time.Sleep(5 * time.Second)
	})
	rt := &muxRuntime{t: t}
	srv, priv := dpServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	url := strings.Replace(srv.URL, "http", "ws", 1) + "/v1/sandboxes/" + sb["id"].(string) + "/tcp/" + strconv.Itoa(port)
	ws, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.tok}}})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		chunk := make([]byte, 256<<10)
		for ctx.Err() == nil {
			if ws.Write(ctx, websocket.MessageBinary, chunk) != nil {
				return
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	_ = rt.guest().Conn().Close()
	for {
		_, _, err := ws.Read(ctx)
		if err == nil {
			continue
		}
		if s := websocket.CloseStatus(err); s != websocket.StatusInternalError {
			t.Fatalf("a guest lost during an upload closed the tunnel with %d (%v), want 1011", s, err)
		}
		break
	}
}

func TestATunnelWhoseGuestMuxIsLostMidTransferClosesWith1011NotAsComplete(t *testing.T) {
	// The guest's server sends a little and holds the connection; then the host's mux connection to the guest is lost
	// mid-transfer (port.connect does not resume): a cut, never a clean end.
	port := tcpServer(t, func(c net.Conn) {
		defer c.Close()
		_, _ = c.Write([]byte("partial"))
		time.Sleep(5 * time.Second)
	})
	rt := &muxRuntime{t: t}
	srv, priv := dpServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	url := strings.Replace(srv.URL, "http", "ws", 1) + "/v1/sandboxes/" + sb["id"].(string) + "/tcp/" + strconv.Itoa(port)
	ws, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.tok}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, b, err := ws.Read(ctx); err != nil || string(b) != "partial" {
		t.Fatalf("first bytes: %q %v", b, err)
	}
	_ = rt.guest().Conn().Close()
	for {
		_, _, err := ws.Read(ctx)
		if err == nil {
			continue
		}
		if s := websocket.CloseStatus(err); s != websocket.StatusInternalError {
			t.Fatalf("a lost guest connection closed the tunnel with %d (%v), want 1011", s, err)
		}
		break
	}
}
