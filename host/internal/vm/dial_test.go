package vm

import (
	"bufio"
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWaitDialGuestFastBackoffSucceeds(t *testing.T) {
	var attempts atomic.Int32
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	start := time.Now()
	c, r, err := waitDialGuest(context.Background(), "/unused.sock", nil, time.Second, func(context.Context, string) (net.Conn, *bufio.Reader, error) {
		if attempts.Add(1) < 4 {
			return nil, nil, errors.New("not listening yet")
		}
		return c1, bufio.NewReader(c1), nil
	})
	if err != nil {
		t.Fatalf("waitDialGuest returned error: %v", err)
	}
	if c != c1 || r == nil {
		t.Fatal("waitDialGuest did not return dialed connection")
	}
	if got := attempts.Load(); got != 4 {
		t.Fatalf("expected 4 attempts, got %d", got)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("expected fast sub-millisecond backoff retry, took %s", elapsed)
	}
}

func TestWaitDialGuestStopsOnExitAndCancel(t *testing.T) {
	exited := make(chan struct{})
	close(exited)
	start := time.Now()
	_, _, err := waitDialGuest(context.Background(), "/unused.sock", exited, 2*time.Second, func(context.Context, string) (net.Conn, *bufio.Reader, error) {
		return nil, nil, errors.New("connection refused")
	})
	if err == nil || !strings.Contains(err.Error(), "VM exited") {
		t.Fatalf("expected VM exited error, got %v", err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("expected prompt return on VM exit, took %s", time.Since(start))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = waitDialGuest(ctx, "/unused.sock", nil, 2*time.Second, func(context.Context, string) (net.Conn, *bufio.Reader, error) {
		return nil, nil, errors.New("connection refused")
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestDialGuestRetryRecoversFromStalledConnectAndHonorsCancel(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "v.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var attempt atomic.Int32
	hold := make(chan struct{})
	defer close(hold)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := attempt.Add(1)
			go func(conn net.Conn, idx int32) {
				defer conn.Close()
				r := bufio.NewReader(conn)
				_, _ = r.ReadString('\n')
				if idx == 1 {
					// Simulate CONNECT dropped during post-restore vsock TRANSPORT_RESET.
					<-hold
					return
				}
				_, _ = conn.Write([]byte("OK 12345\n"))
				<-hold
			}(c, n)
		}
	}()

	// Attempt 1 stalls; waitDialGuest with newDialGuestRetry must time out in ~25ms and succeed on attempt 2 (< 150ms, never 250ms).
	start := time.Now()
	in := &Instance{vsock: sock}
	if err := in.Reconnect(context.Background()); err != nil {
		t.Fatalf("Reconnect failed after stalled attempt 1: %v", err)
	}
	took := time.Since(start)
	_ = in.conn.Close()
	if took > 150*time.Millisecond {
		t.Fatalf("Reconnect took %s after 1 stalled attempt, want < 150ms", took)
	}
	if got := attempt.Load(); got < 2 {
		t.Fatalf("attempts = %d, want >= 2", got)
	}

	// Slow guest answering after 70ms (past 25ms and 50ms attempts, inside 100ms 3rd attempt) still succeeds.
	sockSlow := filepath.Join(t.TempDir(), "v-slow.sock")
	lnSlow, err := net.Listen("unix", sockSlow)
	if err != nil {
		t.Fatalf("listen slow: %v", err)
	}
	defer lnSlow.Close()
	go func() {
		for {
			c, err := lnSlow.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				r := bufio.NewReader(conn)
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				select {
				case <-time.After(70 * time.Millisecond):
				case <-hold:
					return
				}
				_, _ = conn.Write([]byte("OK 12345\n"))
				<-hold
			}(c)
		}
	}()
	inSlow := &Instance{vsock: sockSlow}
	if err := inSlow.Reconnect(context.Background()); err != nil {
		t.Fatalf("Reconnect against 70ms slow guest failed: %v", err)
	}
	_ = inSlow.conn.Close()

	// Context cancellation must unblock a stalled dialGuestAttempt promptly.
	attempt.Store(0)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(40*time.Millisecond, cancel)
	start = time.Now()
	_, _, err = dialGuest(ctx, sock)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if time.Since(start) > 400*time.Millisecond {
		t.Fatalf("dialGuest did not honor cancel promptly: %s", time.Since(start))
	}
}

func TestExecContextLazyReconnectWhenConnNil(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "v.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
		_, _ = c.Write([]byte("OK 12345\n"))
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
		_, _ = c.Write([]byte(`{"kind":"done","code":0,"detail":"ok"}` + "\n"))
	}()

	in := &Instance{vsock: sock}
	ev, err := in.ExecContext(context.Background(), "true", 2*time.Second)
	if err != nil {
		t.Fatalf("ExecContext with nil conn failed: %v", err)
	}
	if in.conn != nil {
		_ = in.conn.Close()
	}
	if ev.Kind != "done" || ev.Code != 0 || ev.Detail != "ok" {
		t.Fatalf("unexpected event: %+v", ev)
	}
}
