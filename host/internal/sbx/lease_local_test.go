package sbx

import (
	"context"
	"testing"
	"time"
)

// Issue 2059: a sandbox the lease sweep paused in RAM stays there only while its lease is out. Once the controller
// renews the lease, it is kept as an idle sandbox is: it goes local after LocalAfter (its state on this host's disk,
// not only in RAM), and its next call still wakes it, as a lease pause promises. Before, one whose lease lapsed for a
// moment sat in RAM for 38 hours with nothing newer than its last checkpoint anywhere.
func TestALeasePausedSandboxGoesLocalOnceItsLeaseIsBack(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	h.m.EnableLeases()
	id, c := h.create()
	c.sid = id
	s, err := h.m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	// The provisional lease runs out: the sweep pauses it in RAM.
	h.advance(ProvisionalLease + time.Second)
	h.m.sweep(ctx)
	s.mu.Lock()
	leasePaused := s.paused && s.leasePaused
	s.mu.Unlock()
	if !leasePaused {
		t.Fatal("the sweep did not pause it for its lease")
	}
	// While the lease is out it waits in RAM, as before.
	h.advance(2 * time.Minute)
	h.step()
	if c.locals.Load() != 0 {
		t.Fatal("it went local while its lease was out")
	}
	// The lease is back: it stays in memory until LocalAfter has passed since then (the sweep gave it no warm time),
	// takes no stored checkpoint of its own, and then goes local.
	h.m.Leases(h.now.Add(time.Hour), map[string]int{id: 1})
	s.mu.Lock()
	movableNow := movable(s, h.now) && s.movableMem.Load() > 0
	s.mu.Unlock()
	if !movableNow {
		t.Fatal("a lease-paused sandbox whose lease is back is not movable")
	}
	h.step()
	h.advance(30 * time.Second)
	h.step()
	s.mu.Lock()
	checkpointed := s.pausedCheckpointed
	s.mu.Unlock()
	if c.locals.Load() != 0 || checkpointed {
		t.Fatalf("within LocalAfter of its lease's return: %d moves to local, paused checkpoint %v; want 0, false",
			c.locals.Load(), checkpointed)
	}
	h.advance(31 * time.Second)
	h.step()
	if c.locals.Load() == 0 {
		t.Fatal("a lease-paused sandbox whose lease is back stayed in RAM")
	}
	// Its next call wakes it, as a lease pause promises.
	if _, _, err := h.m.Use(ctx, me, id); err != nil {
		t.Fatalf("the call after its lease came back: %v", err)
	}
	s.mu.Lock()
	paused, lp := s.paused, s.leasePaused
	s.mu.Unlock()
	if paused || lp {
		t.Fatalf("after a call with its lease back: paused %v, lease paused %v", paused, lp)
	}
}
