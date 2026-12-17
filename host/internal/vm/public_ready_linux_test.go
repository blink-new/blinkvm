//go:build linux

package vm

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/jail"
)

func TestLaunchUnclaimedRefusesFromAndLinkGolden(t *testing.T) {
	h := &SharedHost{}
	if _, err := h.LaunchUnclaimed(context.Background(), LaunchOptions{
		ID: "pub-1", From: &Local{},
	}); err == nil {
		t.Fatal("LaunchUnclaimed allowed From != nil")
	}
	if _, err := h.LaunchUnclaimed(context.Background(), LaunchOptions{
		ID: "pub-2", LinkGolden: true,
	}); err == nil {
		t.Fatal("LaunchUnclaimed allowed LinkGolden=true")
	}
}

func TestBindTeamAtomicNoDoubleClaim(t *testing.T) {
	h := &SharedHost{}
	in := &Instance{ID: "pub-1", iso: &Isolation{Unclaimed: true}}

	// 16 goroutines race to claim the same instance: at most one passes the atomic CAS gate.
	// (Because in.Jail is nil, the winner fails immediately after claiming, while every other goroutine
	// MUST receive the "already claimed" error and never pass the gate.)
	var alreadyClaimed atomic.Int32
	var passedGate atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := h.BindTeam(in, SandboxDomain("team-a"), "sbx-1")
			if err == nil {
				t.Errorf("expected error for nil Jail, got nil")
				return
			}
			if errors.Is(err, ErrAlreadyClaimed) {
				alreadyClaimed.Add(1)
			} else {
				passedGate.Add(1)
			}
		}()
	}
	wg.Wait()
	if passedGate.Load() != 1 || alreadyClaimed.Load() != 15 {
		t.Fatalf("passedGate=%d alreadyClaimed=%d, want 1 and 15", passedGate.Load(), alreadyClaimed.Load())
	}
}

func TestKeepGIDFailClosedWhileUnclaimed(t *testing.T) {
	in := &Instance{
		ID:   "pub-1",
		Jail: &jail.Jail{GID: EphemFirstGID + 7},
		iso:  &Isolation{Unclaimed: true},
	}
	if _, err := in.keepGID(); err == nil {
		t.Fatal("keepGID() succeeded on Unclaimed instance; must fail closed")
	}
	// After BindTeam sets KeepGID and clears Unclaimed, keepGID returns the claiming team's GID (not EphemFirstGID).
	in.iso.Unclaimed = false
	in.iso.KeepGID = 810042
	gid, err := in.keepGID()
	if err != nil {
		t.Fatalf("keepGID() after bind failed: %v", err)
	}
	if gid != 810042 {
		t.Fatalf("keepGID() = %d, want 810042", gid)
	}
}
