package vsockport

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// vmm serves a VMM's vsock socket whose guest refuses the first refusals connects, then accepts.
func vmm(t *testing.T, refusals int64) (string, *atomic.Int64) {
	t.Helper()
	dir, err := os.MkdirTemp("", "vp") // a unix socket path must stay short
	if err != nil {
		t.Fatal(err)
	}
	uds := filepath.Join(dir, "v.sock")
	l, err := net.Listen("unix", uds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close(); _ = os.RemoveAll(dir) })
	var n atomic.Int64
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
					return
				}
				if n.Add(1) > refusals {
					_, _ = c.Write([]byte("OK 1073741824\n"))
				}
			}()
		}
	}()
	return uds, &n
}

// An agent that starts late is waited for; one that never listens is refused after the bound, as ErrRefused.
func TestWaitWaitsForALateAgentAndRefusesOneThatNeverListens(t *testing.T) {
	ctx := context.Background()
	late, probes := vmm(t, 3)
	if err := Wait(ctx, late, 10790, 2*time.Second, 10*time.Millisecond); err != nil || probes.Load() != 4 {
		t.Fatalf("a late agent: %v after %d probes", err, probes.Load())
	}
	never, _ := vmm(t, 1<<30)
	t0 := time.Now()
	err := Wait(ctx, never, 10790, 200*time.Millisecond, 10*time.Millisecond)
	if !errors.Is(err, ErrRefused) || time.Since(t0) < 200*time.Millisecond || time.Since(t0) > 2*time.Second {
		t.Fatalf("an agent that never listens: %v after %s", err, time.Since(t0))
	}
	if err := Probe(ctx, filepath.Join(t.TempDir(), "none"), 10790); err == nil || errors.Is(err, ErrRefused) {
		t.Fatalf("no VMM: %v", err)
	}
}
