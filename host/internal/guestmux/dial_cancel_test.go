package guestmux

import (
	"bufio"
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	mux "github.com/blink-new/blinkvm/engine/mux/go"
)

func TestDialHonorsContextCancellationInVsockAndHandshake(t *testing.T) {
	for _, mode := range []string{"stall_vsock", "stall_handshake"} {
		t.Run(mode, func(t *testing.T) {
			sock := filepath.Join(t.TempDir(), "v.sock")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()
			done := make(chan struct{})
			hold := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				r := bufio.NewReader(conn)
				_, _ = r.ReadString('\n') // CONNECT 5001\n
				if mode == "stall_handshake" {
					_, _ = conn.Write([]byte("OK 12345\n"))
				}
				<-hold
			}()

			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(40*time.Millisecond, cancel)
			t0 := time.Now()
			_, err = Dial(ctx, sock)
			took := time.Since(t0)
			close(hold)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled, got %v", err)
			}
			if errors.Is(err, ErrPortRefused) {
				t.Fatalf("cancellation must not report ErrPortRefused: %v", err)
			}
			if took > 500*time.Millisecond {
				t.Fatalf("Dial did not unblock promptly on cancel: %v", took)
			}
			<-done
		})
	}
}

func TestDialPostReturnCancelDoesNotBreakClient(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "v.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		_, _ = r.ReadString('\n')
		_, _ = conn.Write([]byte("OK 12345\n"))
		if _, err := readFrame(r); err != nil {
			return
		}
		_, _ = conn.Write(mux.AppendFrame(nil, 0, mux.TypeOpen, 0, []byte(`{"mux":1}`)))
		// Wait for client close.
		_, _ = readFrame(r)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	mc, err := Dial(ctx, sock)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	// Cancelling the dial context after Dial returns must not expire the live connection's deadline.
	cancel()
	time.Sleep(20 * time.Millisecond)
	if err := mc.Err(); err != nil {
		t.Fatalf("live client failed after dial ctx cancel: %v", err)
	}
	_ = mc.Close()
	<-srvDone
}

func TestDialRetryRecoversFromStalledConnectAndTransientRefusal(t *testing.T) {
	// 1. Stalled first CONNECT (dropped in post-restore TRANSPORT_RESET window) retries in ~500 ms and succeeds.
	sockStall := filepath.Join(t.TempDir(), "v-stall-retry.sock")
	lnStall, err := net.Listen("unix", sockStall)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lnStall.Close()
	var nStall int
	hold := make(chan struct{})
	defer close(hold)
	go func() {
		for {
			conn, err := lnStall.Accept()
			if err != nil {
				return
			}
			nStall++
			idx := nStall
			go func(c net.Conn, attempt int) {
				defer c.Close()
				r := bufio.NewReader(c)
				_, _ = r.ReadString('\n')
				if attempt == 1 {
					<-hold
					return
				}
				_, _ = c.Write([]byte("OK 12345\n"))
				if _, err := readFrame(r); err != nil {
					return
				}
				_, _ = c.Write(mux.AppendFrame(nil, 0, mux.TypeOpen, 0, []byte(`{"mux":1}`)))
				<-hold
			}(conn, idx)
		}
	}()

	t0 := time.Now()
	mc, err := Dial(context.Background(), sockStall)
	if err != nil {
		t.Fatalf("Dial after 1 stalled CONNECT failed: %v", err)
	}
	took := time.Since(t0)
	_ = mc.Close()
	if took > 150*time.Millisecond {
		t.Fatalf("Dial took %s after 1 stalled CONNECT, want < 150ms (escalating 25ms first attempt)", took)
	}

	// 1b. Slow guest answering after 70 ms (past 25ms + 50ms attempts, inside 100ms 3rd attempt) still succeeds.
	sockSlow := filepath.Join(t.TempDir(), "v-slow-retry.sock")
	lnSlow, err := net.Listen("unix", sockSlow)
	if err != nil {
		t.Fatalf("listen slow: %v", err)
	}
	defer lnSlow.Close()
	go func() {
		for {
			conn, err := lnSlow.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				select {
				case <-time.After(70 * time.Millisecond):
				case <-hold:
					return
				}
				if _, err := c.Write([]byte("OK 12345\n")); err != nil {
					return
				}
				if _, err := readFrame(r); err != nil {
					return
				}
				_, _ = c.Write(mux.AppendFrame(nil, 0, mux.TypeOpen, 0, []byte(`{"mux":1}`)))
				<-hold
			}(conn)
		}
	}()
	mcSlow, err := Dial(context.Background(), sockSlow)
	if err != nil {
		t.Fatalf("Dial against 70ms slow guest failed: %v", err)
	}
	_ = mcSlow.Close()

	// 2. Transient ErrPortRefused: retryRefused=false fails fast; retryRefused=true retries and succeeds.
	sockRef := filepath.Join(t.TempDir(), "v-refuse-retry.sock")
	lnRef, err := net.Listen("unix", sockRef)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lnRef.Close()
	var nRef int
	go func() {
		for {
			conn, err := lnRef.Accept()
			if err != nil {
				return
			}
			nRef++
			idx := nRef
			go func(c net.Conn, attempt int) {
				defer c.Close()
				r := bufio.NewReader(c)
				_, _ = r.ReadString('\n')
				if attempt <= 3 {
					return // immediate EOF => ErrPortRefused
				}
				_, _ = c.Write([]byte("OK 12345\n"))
				if _, err := readFrame(r); err != nil {
					return
				}
				_, _ = c.Write(mux.AppendFrame(nil, 0, mux.TypeOpen, 0, []byte(`{"mux":1}`)))
				<-hold
			}(conn, idx)
		}
	}()

	if _, err := DialRetry(context.Background(), sockRef, false); !errors.Is(err, ErrPortRefused) {
		t.Fatalf("DialRetry(retryRefused=false) = %v, want ErrPortRefused", err)
	}
	mc2, err := DialRetry(context.Background(), sockRef, true)
	if err != nil {
		t.Fatalf("DialRetry(retryRefused=true) failed after transient refusals: %v", err)
	}
	_ = mc2.Close()
}

func TestDialRetryRecoversFromStalledHelloPromptly(t *testing.T) {
	// Stalled first HELLO (Firecracker TRANSPORT_RESET dropped the frame right after OK) retries in ~25 ms and succeeds.
	sock := filepath.Join(t.TempDir(), "v-hello-stall.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	var n int
	hold := make(chan struct{})
	defer close(hold)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			n++
			idx := n
			go func(c net.Conn, attempt int) {
				defer c.Close()
				r := bufio.NewReader(c)
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				_, _ = c.Write([]byte("OK 12345\n"))
				if _, err := readFrame(r); err != nil {
					return
				}
				if attempt == 1 {
					<-hold
					return
				}
				_, _ = c.Write(mux.AppendFrame(nil, 0, mux.TypeOpen, 0, []byte(`{"mux":1}`)))
				<-hold
			}(conn, idx)
		}
	}()

	t0 := time.Now()
	mc, err := Dial(context.Background(), sock)
	if err != nil {
		t.Fatalf("Dial after 1 stalled HELLO failed: %v", err)
	}
	took := time.Since(t0)
	_ = mc.Close()
	if took > 120*time.Millisecond {
		t.Fatalf("Dial took %s after 1 stalled HELLO, want < 120ms (25ms first HELLO attempt, no sleep)", took)
	}
}
