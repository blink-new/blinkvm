package guestmux

import (
	"bufio"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux/fakeguest"
)

func TestOpenContextRespectsDeadlineWhileReconnecting(t *testing.T) {
	a, b := net.Pipe()
	g := fakeguest.Serve(b, t.TempDir())
	redial := func(ctx context.Context) (net.Conn, *bufio.Reader, error) {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	mc, err := New(a, redial)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mc.Close() })

	// Force disconnect so the client enters its reconnect loop.
	_ = g.Conn().Close()
	// Give the reader goroutine a moment to observe EOF and mark the link down.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mc.mu.Lock()
		select {
		case <-mc.up:
			mc.mu.Unlock()
			time.Sleep(5 * time.Millisecond)
			continue
		default:
			mc.mu.Unlock()
		}
		break
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = mc.OpenContext(ctx, "fs.read", map[string]any{"path": "/etc/e2b/start"}, nil, false)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("OpenContext err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > time.Second {
		t.Fatalf("OpenContext took %s, expected ~120ms bound", elapsed)
	}
}
