package sbx

import (
	"context"
	"testing"
	"time"
)

// A ready clone whose VM dies in stock (the kernel's OOM killer) leaves the stock at once and is destroyed, so its
// room comes back and the refill makes another; the next create is served from a live clone, never the dead one
// (issue 2457).
func TestAReadyCloneWhoseVMDiesInStockLeavesItAndIsReplaced(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second,
		Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}, Ready: map[string]int{"t2": 2}})
	readyOf := func() []Clone {
		h.m.mu.Lock()
		defer h.m.mu.Unlock()
		return append([]Clone(nil), h.m.ready["t2"]...)
	}
	h.m.refill(context.Background())
	waitFor(t, func() bool { return len(readyOf()) == 2 })
	dead := readyOf()[0].(*idleClone)

	dead.kill()
	waitFor(t, func() bool {
		for _, c := range readyOf() {
			if c == Clone(dead) {
				return false
			}
		}
		return true
	})
	waitFor(t, func() bool { return dead.gone.Load() })

	h.m.refill(context.Background())
	waitFor(t, func() bool { return len(readyOf()) == 2 })
	for _, c := range readyOf() {
		if c == Clone(dead) {
			t.Fatal("the dead clone came back into stock")
		}
	}
	_, c := h.create()
	if c == dead {
		t.Fatal("a create was handed the clone whose VM died in stock")
	}
}

// A clone a create claimed is no longer the stock's: its VM ending later (the sandbox's own end) takes nothing out of
// the stock and destroys nothing there.
func TestAClaimedReadyCloneEndingLeavesTheStockAlone(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second,
		Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}, Ready: map[string]int{"t2": 2}})
	h.m.refill(context.Background())
	waitFor(t, func() bool { h.m.mu.Lock(); defer h.m.mu.Unlock(); return len(h.m.ready["t2"]) == 2 })
	_, claimed := h.create()
	h.m.refill(context.Background())
	waitFor(t, func() bool { h.m.mu.Lock(); defer h.m.mu.Unlock(); return len(h.m.ready["t2"]) == 2 })
	h.m.mu.Lock()
	stock := append([]Clone(nil), h.m.ready["t2"]...)
	h.m.mu.Unlock()

	claimed.kill()
	time.Sleep(100 * time.Millisecond)
	h.m.mu.Lock()
	defer h.m.mu.Unlock()
	if len(h.m.ready["t2"]) != 2 {
		t.Fatalf("the stock holds %d clones after a claimed clone's VM ended", len(h.m.ready["t2"]))
	}
	for i, c := range h.m.ready["t2"] {
		if c != stock[i] || c.(*idleClone).gone.Load() {
			t.Fatalf("stock clone %d was changed or destroyed", i)
		}
	}
}
