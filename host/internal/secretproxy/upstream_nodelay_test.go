//go:build linux || darwin

package secretproxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"syscall"
	"testing"
)

// nagleProbe is an upstream connection that reads its socket's TCP_NODELAY when the proxy first writes to it (the TLS
// ClientHello), after the proxy's dial returned.
type nagleProbe struct {
	*net.TCPConn
	once    sync.Once
	noDelay int
	err     error
}

func (p *nagleProbe) Write(b []byte) (int, error) {
	p.once.Do(func() {
		raw, err := p.SyscallConn()
		if err != nil {
			p.err = err
			return
		}
		var serr error
		if err := raw.Control(func(fd uintptr) {
			p.noDelay, serr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY)
		}); err != nil {
			p.err = err
		} else if serr != nil {
			p.err = serr
		}
	})
	return p.TCPConn.Write(b)
}

// Every upstream connection runs with Nagle off (TCP_NODELAY), even from a dialer that turned it on.
func TestUpstreamConnectionsKeepNagleOff(t *testing.T) {
	up := newTestUpstreamBundle(t)
	up.addHTTPS(t, "api.nodelay.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte("ok"))
	}))
	var mu sync.Mutex
	var probes []*nagleProbe
	d := up.dialer()
	inner := d.DialContext
	d.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := inner(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		tc := c.(*net.TCPConn)
		// A dialer that leaves Nagle on, as a wrapped or custom one may.
		_ = tc.SetNoDelay(false)
		p := &nagleProbe{TCPConn: tc, noDelay: -1}
		mu.Lock()
		probes = append(probes, p)
		mu.Unlock()
		return p, nil
	}
	mgr := NewManager(Options{Dialer: d, UpstreamTLSConfig: up.upstreamTLS()})
	t.Cleanup(func() { _ = mgr.Close() })
	if _, _, err := mgr.ApplyPolicy("sbx-nd", netip.MustParseAddr("127.0.0.1"), Policy{SandboxID: "sbx-nd"}); err != nil {
		t.Fatal(err)
	}
	_, cp, _ := mgr.lookupByID("sbx-nd")
	req, _ := http.NewRequest(http.MethodGet, "https://api.nodelay.test/v1/models", nil)
	resp, err := mgr.roundTrip(context.Background(), req, "api.nodelay.test", 443, cp.allowIPs, mgr.ipCheckFor("sbx-nd", cp))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(probes) != 1 {
		t.Fatalf("%d upstream connections, want 1", len(probes))
	}
	p := probes[0]
	if p.err != nil {
		t.Fatalf("getsockopt: %v", p.err)
	}
	if p.noDelay <= 0 {
		t.Fatalf("the upstream connection wrote with Nagle on (TCP_NODELAY %d)", p.noDelay)
	}
}
