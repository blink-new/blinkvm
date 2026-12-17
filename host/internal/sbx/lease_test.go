package sbx

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// leased returns a manager with leases on and a clock the test moves, and one sandbox created at t0.
func leased(t *testing.T) (*Manager, *fakeRuntime, *time.Time, string) {
	t.Helper()
	rt := &fakeRuntime{}
	m := New(rt, Options{Max: 4}, "h1")
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	m.EnableLeases()
	c, err := m.Create(context.Background(), me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	return m, rt, &now, c.ID
}

func TestLeaseExpiryPausesAndARenewedLeaseResumes(t *testing.T) {
	ctx := context.Background()
	m, _, now, id := leased(t)
	// The provisional lease counts from the create's return.
	*now = now.Add(ProvisionalLease - time.Second)
	m.sweep(ctx)
	if _, err := m.Exec(ctx, me, id, "true"); err != nil {
		t.Fatalf("within the provisional lease: %v", err)
	}
	*now = now.Add(2 * time.Second)
	m.sweep(ctx)
	if all := m.All(); len(all) != 1 || !all[0].Paused {
		t.Fatalf("expired lease must pause: %+v", all)
	}
	if _, err := m.Exec(ctx, me, id, "true"); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("exec on an expired lease: %v", err)
	}
	m.Leases(now.Add(time.Minute), map[string]int{id: 1})
	if r, err := m.Exec(ctx, me, id, "echo back"); err != nil || r.Output != "ran echo back" {
		t.Fatalf("a renewed lease resumes on the next call: %+v %v", r, err)
	}
}

func TestAQuietControllerNeverDestroysButAReachableOneThatDropsASandboxDoes(t *testing.T) {
	ctx := context.Background()
	m, rt, now, id := leased(t)
	m.Leases(now.Add(time.Minute), map[string]int{id: 1})
	// The controller goes quiet for an hour: the sandbox is paused, never destroyed.
	for i := 0; i < 60; i++ {
		*now = now.Add(time.Minute)
		m.sweep(ctx)
	}
	if len(m.All()) != 1 || rt.destroyed.Load() != 0 {
		t.Fatalf("quiet controller destroyed a sandbox: %+v", m.All())
	}
	// The controller is back and keeps sending leases that leave it out: after DropAfter it is destroyed.
	for i := 0; i < 11; i++ {
		*now = now.Add(time.Minute)
		m.Leases(now.Add(time.Minute), map[string]int{})
		m.sweep(ctx)
	}
	if len(m.All()) != 0 || rt.destroyed.Load() != 1 {
		t.Fatalf("a sandbox a reachable controller dropped must go: %+v", m.All())
	}
}

func TestStopDestroysAtOnceAndStandaloneHostsHaveNoLeases(t *testing.T) {
	ctx := context.Background()
	m, rt, _, id := leased(t)
	m.Stop([]string{id, "unknown"}, nil)
	if len(m.All()) != 0 || rt.destroyed.Load() != 1 {
		t.Fatalf("stop: %+v", m.All())
	}
	// Without a controller (no EnableLeases): no expiry, and leases and stop messages are ignored.
	free := New(&fakeRuntime{}, Options{Max: 2}, "h2")
	now := time.Unix(1_800_000_000, 0)
	free.now = func() time.Time { return now }
	c, err := free.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	free.sweep(ctx)
	free.Stop([]string{c.ID}, nil)
	if _, err := free.Exec(ctx, me, c.ID, "true"); err != nil {
		t.Fatalf("standalone: %v", err)
	}
}

// Concurrent destroys, stops and sweep drops release a clone once: the room they free is counted once.
func TestConcurrentEndsReleaseOnce(t *testing.T) {
	ctx := context.Background()
	for round := 0; round < 50; round++ {
		m, rt, now, id := leased(t)
		// The controller is reachable and has left the sandbox out for longer than DropAfter.
		m.Leases(now.Add(time.Minute), map[string]int{})
		m.mu.Lock()
		m.live[id].lastListed = now.Add(-DropAfter - time.Minute)
		m.mu.Unlock()
		var wg sync.WaitGroup
		wg.Add(4)
		go func() { defer wg.Done(); _ = m.Destroy(me, id) }()
		go func() { defer wg.Done(); _ = m.Destroy(me, id) }()
		go func() { defer wg.Done(); m.Stop([]string{id}, nil) }()
		go func() { defer wg.Done(); m.sweep(ctx) }()
		wg.Wait()
		m.mu.Lock()
		count, live := m.count, len(m.live)
		m.mu.Unlock()
		if count != 0 || live != 0 || rt.destroyed.Load() != 1 {
			t.Fatalf("round %d: count %d, live %d, clones destroyed %d", round, count, live, rt.destroyed.Load())
		}
	}
}

func TestResumeAfterTheLeaseReturnsAndCallsOnAnEndedSandbox(t *testing.T) {
	ctx := context.Background()
	m, _, now, id := leased(t)
	*now = now.Add(ProvisionalLease + time.Second)
	m.sweep(ctx)
	m.Leases(now.Add(time.Minute), map[string]int{id: 1})
	// The lease came back: Resume succeeds (the check resumed it) instead of answering "not paused".
	if err := m.Resume(ctx, me, id); err != nil {
		t.Fatalf("resume after the lease returned: %v", err)
	}
	// A call that already holds the sandbox when it ends answers not found, never runs on the released clone.
	s, err := m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	if !m.takeAndEnd(s, endOwner) {
		t.Fatal("take")
	}
	if _, err := m.Exec(ctx, me, id, "true"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("exec after the end: %v", err)
	}
	s.mu.Lock()
	gone := s.gone
	s.mu.Unlock()
	if !gone {
		t.Fatal("an ended sandbox is marked gone")
	}
}
