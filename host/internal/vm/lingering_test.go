package vm

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// A VMM that outlived its failed start keeps its jail and slot, and its LingeringError's Gone stays open, until it
// exits; then the jail is released, the slot given back, and Gone closes, in that order (review P1, pool.go:1284).
func TestAFailedStartsVMMIsHeldUntilItExits(t *testing.T) {
	exited := make(chan struct{})
	var released, given atomic.Bool
	before := SlotsHeld()
	gone := holdUntilExited(exited, func() error { released.Store(true); return nil }, func() {
		if !released.Load() {
			t.Error("the slot was given back before the jail was released")
		}
		given.Store(true)
	})
	err := error(&LingeringError{Err: context.Canceled, gone: gone})
	var gt interface{ Gone() <-chan struct{} }
	if !errors.As(err, &gt) || !errors.Is(err, context.Canceled) {
		t.Fatalf("the error neither tells its Gone nor unwraps: %v", err)
	}
	select {
	case <-gt.Gone():
		t.Fatal("Gone closed while the VMM still runs")
	case <-time.After(50 * time.Millisecond):
	}
	if released.Load() || given.Load() || SlotsHeld() != before+1 {
		t.Fatalf("the VMM's jail or slot was let go while it runs (released %v, given %v, held %d)",
			released.Load(), given.Load(), SlotsHeld()-before)
	}
	close(exited)
	select {
	case <-gt.Gone():
	case <-time.After(3 * time.Second):
		t.Fatal("Gone did not close once the VMM exited")
	}
	if !released.Load() || !given.Load() || SlotsHeld() != before {
		t.Fatalf("after the VMM exited: released %v, given %v, held %d", released.Load(), given.Load(), SlotsHeld()-before)
	}
}
