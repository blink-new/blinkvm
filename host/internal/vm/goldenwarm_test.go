package vm

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/guestmux/fakeguest"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

func TestGoldenWarmPort(t *testing.T) {
	sdkWaitForPort := func(port int, user string) string {
		run := fmt.Sprintf(`sh -c '(command -v bash >/dev/null && bash -c '\''echo > /dev/tcp/127.0.0.1/%d'\'') 2>/dev/null || (command -v nc >/dev/null && nc -z 127.0.0.1 %d) || (command -v ss >/dev/null && ss -ltn | grep -q '\'':%d '\'')'`, port, port, port)
		if user != "root" {
			run = fmt.Sprintf(`su -s /bin/sh '%s' -c '(command -v bash >/dev/null && bash -c '\''echo > /dev/tcp/127.0.0.1/%d'\'') 2>/dev/null || (command -v nc >/dev/null && nc -z 127.0.0.1 %d) || (command -v ss >/dev/null && ss -ltn | grep -q '\'':%d '\'')'`, user, port, port, port)
		}
		return "#!/bin/sh\n" +
			"setsid sh -c 'vite --port 3000' >/var/log/blinkvm-start.log 2>&1 </dev/null &\n" +
			"until " + run + " >/dev/null 2>&1; do\n" +
			"  sleep 0.2\n" +
			"done\n"
	}

	e2bScript := func(readyCmd string) string {
		// Mirror src/frontdoors/e2b/templates.ts double single-quote escaping through loginShell() + shq().
		shq := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
		login := "/bin/sh -c " + shq(`exec /bin/bash -l -c "$0"`) + " " + shq(readyCmd)
		return "#!/bin/sh\n" +
			"as_user() { sh -c \"$1\"; }\n" +
			"ready() { as_user " + shq(login) + " >/dev/null 2>&1; }\n" +
			"setsid sh -c 'npm run dev -- --port 3000' >/var/log/e2b-start.log 2>&1 < /dev/null &\n" +
			"until ready; do\n" +
			"  sleep 0.2\n" +
			"done\n"
	}

	cases := []struct {
		name   string
		script string
		want   int
	}{
		{"sdk root waitForPort 3000", sdkWaitForPort(3000, "root"), 3000},
		{"sdk non-root waitForPort 5173", sdkWaitForPort(5173, "user"), 5173},
		{"e2b ss -tuln grep :3000", e2bScript(`ss -tuln | grep :3000`), 3000},
		{"e2b ss -ltn grep -q ':3000 '", e2bScript(`ss -ltn | grep -q ':3000 '`), 3000},
		{"e2b ss -Htuln sport = :8080", e2bScript(`test -n "$(ss -Htuln sport = :8080)"`), 8080},
		{"e2b bracket ss -Htuln sport = :5173 with KEEP_PATH", e2bScript(`if [ -n "${E2B_STEP_PATH-}" ]; then PATH="$PATH"; fi; unset E2B_STEP_PATH; [ -n "$(ss -Htuln sport = :5173)" ]`), 5173},
		{"e2b nc -z 127.0.0.1 4000", e2bScript(`nc -z 127.0.0.1 4000`), 4000},
		{"e2b nc -z -w 1 localhost 4001", e2bScript(`nc -z -w 1 localhost 4001`), 4001},
		{"e2b /dev/tcp/localhost/9000", e2bScript(`bash -c 'echo > /dev/tcp/localhost/9000'`), 9000},
		{"e2b waitForURL skipped", e2bScript(`curl -s -o /dev/null -w "%{http_code}" http://localhost:3000 | grep -q "200"`), 0},
		{"sdk waitForURL skipped", "#!/bin/sh\nuntil sh -c '(command -v curl >/dev/null && curl -fsS -o /dev/null --max-time 2 '\\''http://localhost:3000/'\\'') || (command -v wget >/dev/null && wget -q -O /dev/null -T 2 '\\''http://localhost:3000/'\\'')' >/dev/null 2>&1; do\n  sleep 0.2\ndone\n", 0},
		{"mixed curl and ss skipped", e2bScript(`ss -tuln | grep :3000 && curl -sf http://localhost:3000/health`), 0},
		{"custom compound file+port check skipped", e2bScript(`test -f /tmp/ready && nc -z localhost 3000`), 0},
		{"custom trailing command skipped", e2bScript(`[ -n "$(ss -Htuln sport = :3000)" ] && touch /tmp/ready`), 0},
		{"waitForProcess skipped", e2bScript(`pgrep -x node`), 0},
		{"waitForFile skipped", e2bScript(`[ -e /tmp/ready ]`), 0},
		{"waitForTimeout skipped", e2bScript(`sleep 5`), 0},
		{"true ready check skipped (port only in startCmd)", e2bScript(`true`), 0},
		{"ambiguous multiple ports skipped", e2bScript(`nc -z 127.0.0.1 3000 && nc -z 127.0.0.1 5432`), 0},
		{"ambiguous fallback two ports skipped", e2bScript(`nc -z 127.0.0.1 3000 || nc -z 127.0.0.1 5432`), 0},
		{"ambiguous grep two ports skipped", e2bScript(`ss -tuln | grep -E ':3000|:5432'`), 0},
		{"port 0 invalid", e2bScript(`nc -z 127.0.0.1 0`), 0},
		{"port > 65535 invalid", e2bScript(`nc -z 127.0.0.1 70000`), 0},
		{"non-loopback nc skipped", e2bScript(`nc -z 10.0.0.1 3000`), 0},
		{"udp-only ss skipped", e2bScript(`ss -uln | grep :53`), 0},
		{"empty script", "", 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := goldenWarmPort(tc.script); got != tc.want {
				t.Fatalf("goldenWarmPort() = %d, want %d", got, tc.want)
			}
		})
	}
}

func startFakeGuestClient(t *testing.T, startHook string) *guestmux.Client {
	t.Helper()
	root := t.TempDir()
	if startHook != "" {
		p := filepath.Join(root, "etc", "e2b", "start")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(startHook), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	a, b := net.Pipe()
	_ = fakeguest.Serve(b, root)
	mc, err := guestmux.New(a, nil)
	if err != nil {
		_ = a.Close()
		_ = b.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = mc.Close()
	})
	return mc
}

func waitForPortHook(port int) string {
	return fmt.Sprintf("#!/bin/sh\nuntil sh -c '(command -v nc >/dev/null && nc -z 127.0.0.1 %d) || (command -v ss >/dev/null && ss -ltn | grep -q '\\'':%d '\\'')' >/dev/null 2>&1; do\n  sleep 0.2\ndone\n", port, port)
}

func assertMuxHealthy(t *testing.T, mc *guestmux.Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := mc.Unary(ctx, "sys.info", nil); err != nil {
		t.Fatalf("guestmux client unhealthy after warm: %v", err)
	}
}

func TestMaybeWarmGoldenHTTP_WarmsHTTPServer(t *testing.T) {
	var hits atomic.Int32
	var gotMethod, gotPath, gotHost, gotConn atomic.Value
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotMethod.Store(r.Method)
		gotPath.Store(r.URL.Path)
		gotHost.Store(r.Host)
		gotConn.Store(r.Header.Get("Connection"))
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html><body>warmed</body></html>")
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })

	port := l.Addr().(*net.TCPAddr).Port
	mc := startFakeGuestClient(t, waitForPortHook(port))

	timings := map[string]time.Duration{}
	if !maybeWarmGoldenHTTP(context.Background(), mc, &protocol.E2bMeta{
		HasStartHook: true,
		StartReady:   true,
	}, timings) {
		t.Fatalf("expected maybeWarmGoldenHTTP to return true when warming")
	}

	if hits.Load() != 1 {
		t.Fatalf("expected 1 warm GET /, got %d", hits.Load())
	}
	if gotMethod.Load() != http.MethodGet || gotPath.Load() != "/" {
		t.Fatalf("unexpected request: %v %v", gotMethod.Load(), gotPath.Load())
	}
	wantHost := fmt.Sprintf("localhost:%d", port)
	if gotHost.Load() != wantHost {
		t.Fatalf("Host = %v, want %q", gotHost.Load(), wantHost)
	}
	if !strings.EqualFold(fmt.Sprint(gotConn.Load()), "close") {
		t.Fatalf("Connection = %v, want close", gotConn.Load())
	}
	if _, ok := timings["http_warm"]; !ok {
		t.Fatalf("expected http_warm timing to be recorded")
	}
	assertMuxHealthy(t, mc)
}

func TestMaybeWarmGoldenHTTP_SkipsWaitForURLAndNonReady(t *testing.T) {
	var hits atomic.Int32
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	port := l.Addr().(*net.TCPAddr).Port

	t.Run("waitForURL skipped", func(t *testing.T) {
		hook := fmt.Sprintf("#!/bin/sh\nuntil sh -c 'curl -fsS -o /dev/null http://localhost:%d/' >/dev/null 2>&1; do sleep 0.2; done\n", port)
		mc := startFakeGuestClient(t, hook)
		timings := map[string]time.Duration{}
		if maybeWarmGoldenHTTP(context.Background(), mc, &protocol.E2bMeta{HasStartHook: true, StartReady: true}, timings) {
			t.Fatalf("waitForURL template should return false")
		}
		if hits.Load() != 0 {
			t.Fatalf("waitForURL template should not be warmed, got %d hits", hits.Load())
		}
		if _, ok := timings["http_warm"]; ok {
			t.Fatalf("unexpected http_warm timing when skipped")
		}
		assertMuxHealthy(t, mc)
	})

	for _, tc := range []struct {
		name string
		meta *protocol.E2bMeta
	}{
		{"nil meta", nil},
		{"no start hook", &protocol.E2bMeta{HasStartHook: false, StartReady: true}},
		{"start not ready", &protocol.E2bMeta{HasStartHook: true, StartReady: false}},
		{"probe error", &protocol.E2bMeta{HasStartHook: true, StartReady: true, ProbeError: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mc := startFakeGuestClient(t, waitForPortHook(port))
			timings := map[string]time.Duration{}
			if maybeWarmGoldenHTTP(context.Background(), mc, tc.meta, timings) {
				t.Fatalf("meta %+v should return false", tc.meta)
			}
			if hits.Load() != 0 {
				t.Fatalf("meta %+v should not warm, got %d hits", tc.meta, hits.Load())
			}
			if _, ok := timings["http_warm"]; ok {
				t.Fatalf("unexpected http_warm timing for %s", tc.name)
			}
			assertMuxHealthy(t, mc)
		})
	}
}

func TestMaybeWarmGoldenHTTP_Non2xxAndKeepAlive(t *testing.T) {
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
				buf := make([]byte, 1024)
				_, _ = c.Read(buf)
				// Respond 500 with Content-Length and intentionally keep the TCP socket open.
				_, _ = c.Write([]byte("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nfail"))
				time.Sleep(5 * time.Second)
			}(c)
		}
	}()

	port := l.Addr().(*net.TCPAddr).Port
	mc := startFakeGuestClient(t, waitForPortHook(port))
	start := time.Now()
	status, nread, werr := warmGoldenHTTP(context.Background(), mc, port)
	elapsed := time.Since(start)
	if werr != nil {
		t.Fatalf("warmGoldenHTTP returned error: %v", werr)
	}
	if status != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", status)
	}
	if nread == 0 {
		t.Fatalf("expected non-zero nread")
	}
	if elapsed > time.Second {
		t.Fatalf("keep-alive response stalled for %s", elapsed)
	}
	assertMuxHealthy(t, mc)
}

func TestMaybeWarmGoldenHTTP_CapsLargeBody(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := make([]byte, 64<<10)
		for range 64 { // 4 MiB
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })

	port := l.Addr().(*net.TCPAddr).Port
	mc := startFakeGuestClient(t, waitForPortHook(port))
	status, nread, werr := warmGoldenHTTP(context.Background(), mc, port)
	if werr != nil {
		t.Fatalf("warmGoldenHTTP returned error on large body: %v", werr)
	}
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if nread != goldenHTTPWarmMaxBytes {
		t.Fatalf("nread = %d, want cap %d", nread, goldenHTTPWarmMaxBytes)
	}
	assertMuxHealthy(t, mc)
}

func TestMaybeWarmGoldenHTTP_NonHTTPBinaryServiceHarmlessAndFast(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"binary no newline", []byte{0x00, 0x01, 0x02, 0x03}},
		{"redis error keep open", []byte("-ERR unknown command 'GET / HTTP/1.1'\r\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
						buf := make([]byte, 1024)
						_, _ = c.Read(buf)
						_, _ = c.Write(tc.payload)
						// Stay open to verify we bail immediately instead of waiting for timeout.
						time.Sleep(5 * time.Second)
					}(c)
				}
			}()

			port := l.Addr().(*net.TCPAddr).Port
			mc := startFakeGuestClient(t, waitForPortHook(port))
			timings := map[string]time.Duration{}
			start := time.Now()
			maybeWarmGoldenHTTPWithTimeout(context.Background(), mc, &protocol.E2bMeta{
				HasStartHook: true,
				StartReady:   true,
			}, timings, 3*time.Second)
			elapsed := time.Since(start)
			if elapsed > time.Second {
				t.Fatalf("non-HTTP service stalled for %s (should abort immediately)", elapsed)
			}
			if _, ok := timings["http_warm"]; !ok {
				t.Fatalf("expected http_warm timing")
			}
			assertMuxHealthy(t, mc)
		})
	}
}

func TestMaybeWarmGoldenHTTP_TimeoutBounded(t *testing.T) {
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
				// Read request and never reply.
				buf := make([]byte, 1024)
				_, _ = c.Read(buf)
				time.Sleep(5 * time.Second)
			}(c)
		}
	}()

	port := l.Addr().(*net.TCPAddr).Port
	mc := startFakeGuestClient(t, waitForPortHook(port))
	timings := map[string]time.Duration{}
	start := time.Now()
	maybeWarmGoldenHTTPWithTimeout(context.Background(), mc, &protocol.E2bMeta{
		HasStartHook: true,
		StartReady:   true,
	}, timings, 150*time.Millisecond)
	elapsed := time.Since(start)
	if elapsed < 100*time.Millisecond || elapsed > time.Second {
		t.Fatalf("timeout elapsed = %s, want ~150ms", elapsed)
	}
	if _, ok := timings["http_warm"]; !ok {
		t.Fatalf("expected http_warm timing")
	}
	assertMuxHealthy(t, mc)
}

func TestMaybeWarmGoldenHTTP_ConnectionRefusedHarmless(t *testing.T) {
	// Grab and close a port so nothing listens on it.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()

	mc := startFakeGuestClient(t, waitForPortHook(port))
	timings := map[string]time.Duration{}
	if !maybeWarmGoldenHTTP(context.Background(), mc, &protocol.E2bMeta{
		HasStartHook: true,
		StartReady:   true,
	}, timings) {
		t.Fatalf("expected maybeWarmGoldenHTTP to return true when warming")
	}
	if _, ok := timings["http_warm"]; !ok {
		t.Fatalf("expected http_warm timing")
	}
	assertMuxHealthy(t, mc)
}
