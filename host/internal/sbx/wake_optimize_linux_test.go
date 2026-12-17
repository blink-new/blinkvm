//go:build linux

package sbx

import (
	"bufio"
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/vm"
)

func TestPreDialMuxDoesNotLatchNoAgentAndHonorsCancel(t *testing.T) {
	// 1. Immediate EOF (transient ErrPortRefused during vsock-reset-on-restore) must NOT latch c.noAgent when
	// latchNoAgent is false (speculative Activate pre-dial), whereas latchNoAgent=true (post-Activate Mux) still latches it.
	sockRefuse := filepath.Join(t.TempDir(), "v-refuse.sock")
	lnRefuse, err := net.Listen("unix", sockRefuse)
	if err != nil {
		t.Fatalf("listen refuse: %v", err)
	}
	defer lnRefuse.Close()
	go func() {
		for {
			conn, err := lnRefuse.Accept()
			if err != nil {
				return
			}
			// Drain CONNECT line before closing so Linux delivers clean EOF (as Firecracker does on port refusal).
			_, _ = bufio.NewReader(conn).ReadString('\n')
			_ = conn.Close()
		}
	}()

	in := &vm.Instance{}
	c := &vmClone{in: in}
	_, err = c.muxForPath(context.Background(), in, sockRefuse, false)
	if !errors.Is(err, ErrNoDataPlane) {
		t.Fatalf("expected ErrNoDataPlane from refusing stub, got %v", err)
	}
	if c.noAgent {
		t.Fatalf("speculative pre-dial (latchNoAgent=false) must not latch c.noAgent")
	}

	// Post-Activate dial with latchNoAgent=true still latches c.noAgent.
	_, err = c.muxForPath(context.Background(), in, sockRefuse, true)
	if !errors.Is(err, ErrNoDataPlane) {
		t.Fatalf("expected ErrNoDataPlane, got %v", err)
	}
	if !c.noAgent {
		t.Fatalf("post-Activate dial (latchNoAgent=true) should latch c.noAgent")
	}

	// 2. Stalled vsock stub unblocks promptly when context is cancelled (never blocks 5-10s holding c.mmu).
	sockStall := filepath.Join(t.TempDir(), "v-stall.sock")
	lnStall, err := net.Listen("unix", sockStall)
	if err != nil {
		t.Fatalf("listen stall: %v", err)
	}
	defer lnStall.Close()
	go func() {
		conn, err := lnStall.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		_, _ = r.ReadString('\n')
		_, _ = r.ReadByte()
	}()

	c2 := &vmClone{in: in}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(40*time.Millisecond, cancel)
	t0 := time.Now()
	_, err = c2.muxForPath(ctx, in, sockStall, false)
	took := time.Since(t0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if c2.noAgent {
		t.Fatalf("cancelled pre-dial must not latch c.noAgent")
	}
	if took > 500*time.Millisecond {
		t.Fatalf("muxForPath did not unblock promptly on cancel: %v", took)
	}

	// 3. A clone that already had blink-guest before going local (hadAgent=true, mc=nil) retries transient
	// ErrPortRefused on wake and never latches c.noAgent=true (which would permanently return HTTP 501).
	c3 := &vmClone{in: in, hadAgent: true}
	ctx3, cancel3 := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel3()
	_, err = c3.muxForPath(ctx3, in, sockRefuse, true)
	if err == nil {
		t.Fatal("expected error against perpetually refusing stub")
	}
	if errors.Is(err, ErrNoDataPlane) || c3.noAgent {
		t.Fatalf("clone with hadAgent=true must never latch noAgent on transient wake refusal: err=%v noAgent=%v", err, c3.noAgent)
	}

	// 4. Fresh preferAgent probe (retryRefused=true, latchNoAgent=false): retries transient ErrPortRefused without
	// latching c.noAgent so a fallback to dual-dial leaves c.noAgent=false and c.hadAgent=false.
	c4 := &vmClone{in: in, preferAgent: true}
	ctx4, cancel4 := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel4()
	_, err = c4.muxForPathOpts(ctx4, in, sockRefuse, false, true)
	if err == nil {
		t.Fatal("expected error against perpetually refusing stub")
	}
	if errors.Is(err, ErrNoDataPlane) || c4.noAgent || c4.hadAgent {
		t.Fatalf("preferAgent probe must not latch noAgent or hadAgent on refusal: err=%v noAgent=%v hadAgent=%v", err, c4.noAgent, c4.hadAgent)
	}
}
