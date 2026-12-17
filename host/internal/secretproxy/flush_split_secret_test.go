package secretproxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// A secret echoed across two upstream flushes must never reach the guest in pieces, even though
// chunk 1 is now flushed to the guest before chunk 2 exists.
func TestSplitSecretStaysRedactedUnderPerChunkFlush(t *testing.T) {
	const secret = "SECRET-SPLIT-VALUE-0123456789abcdef"
	for _, ct := range []string{"application/x-ndjson", "application/octet-stream", "text/event-stream"} {
		t.Run(ct, func(t *testing.T) {
			up := newTestUpstreamBundle(t)
			gate := make(chan struct{})
			var once sync.Once
			release := func() { once.Do(func() { close(gate) }) }
			defer release()
			up.addHTTPS(t, "echo.split.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", ct)
				w.WriteHeader(200)
				fl := w.(http.Flusher)
				// Enough leading bytes that the scrubber's safe region is non-empty before the split.
				_, _ = w.Write([]byte(strings.Repeat("a", 100) + "|" + secret[:12]))
				fl.Flush()
				select {
				case <-gate:
				case <-r.Context().Done():
					return
				}
				_, _ = w.Write([]byte(secret[12:] + "|tail\n"))
				fl.Flush()
			}))
			mgr := NewManager(Options{Dialer: up.dialer(), UpstreamTLSConfig: up.upstreamTLS()})
			httpsAddr, _ := startTestListeners(t, mgr)
			caPEM, _, err := mgr.ApplyPolicy("sbx-split", netip.MustParseAddr("127.0.0.1"), Policy{
				SandboxID: "sbx-split",
				Rules:     []Rule{{Name: "k", Value: secret, Hosts: []string{"echo.split.test"}, Header: "Authorization", Prefix: "Bearer "}},
			})
			if err != nil {
				t.Fatal(err)
			}
			c := guestHTTPSClient(t, httpsAddr, caPEM)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://echo.split.test/x", nil)
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			// Read everything the guest gets before chunk 2 is released.
			var got []byte
			buf := make([]byte, 4096)
			deadline := time.Now().Add(400 * time.Millisecond)
			type rr struct {
				n   int
				err error
			}
			ch := make(chan rr, 1)
			for time.Now().Before(deadline) {
				go func() { n, e := resp.Body.Read(buf); ch <- rr{n, e} }()
				select {
				case x := <-ch:
					got = append(got, buf[:x.n]...)
					if x.err != nil {
						t.Fatalf("early err %v", x.err)
					}
					continue
				case <-time.After(time.Until(deadline)):
				}
				break
			}
			early := string(got)
			t.Logf("before chunk 2 the guest got %d bytes", len(got))
			if strings.Contains(early, secret[:4]) {
				t.Fatalf("secret prefix leaked before chunk 2: %q", early)
			}
			if len(got) == 0 {
				t.Fatalf("nothing flushed before chunk 2 (scrubber safe region not flushed)")
			}
			release()
			x := <-ch // pending read
			got = append(got, buf[:x.n]...)
			rest, _ := io.ReadAll(resp.Body)
			all := string(got) + string(rest)
			if strings.Contains(all, secret) || strings.Contains(all, secret[:12]) || strings.Contains(all, secret[12:]) {
				t.Fatalf("secret leaked: %q", all)
			}
			if !strings.Contains(all, "[REDACTED]|tail") {
				t.Fatalf("unexpected body %q", all)
			}
		})
	}
}

type smallReader struct {
	left, chunk int
}

func (s *smallReader) Read(p []byte) (int, error) {
	if s.left <= 0 {
		return 0, io.EOF
	}
	n := min(s.chunk, len(p), s.left)
	s.left -= n
	return n, nil
}

func benchStreamCopy(b *testing.B, chunk int, flush bool) {
	const total = 16 << 20
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		streamCopy(w, &smallReader{left: total, chunk: chunk}, flush)
	}))
	defer srv.Close()
	b.SetBytes(total)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := http.Get(srv.URL)
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

func BenchmarkReviewStreamCopy(b *testing.B) {
	for _, chunk := range []int{512, 4096, 16384, 32768} {
		for _, flush := range []bool{false, true} {
			name := "chunk" + itoaR(chunk) + "/flush=" + map[bool]string{false: "no", true: "yes"}[flush]
			b.Run(name, func(b *testing.B) { benchStreamCopy(b, chunk, flush) })
		}
	}
}

func itoaR(n int) string {
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
