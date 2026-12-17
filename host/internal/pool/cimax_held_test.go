package pool

import (
	"sync/atomic"
	"testing"
	"time"
)

// TestCIMaxVMsCountsVMMsTheHostHoldsOutside (review P1, pool.go:1150): a VMM of the daemon before that survived its
// restart cleanup (a fenced slot, vm.SharedHost.FencedVMs) counts under ciMaxVms=1 though the new manager holds no VM;
// once its slot is clean the next team is admitted. With no cap it changes nothing.
func TestCIMaxVMsCountsVMMsTheHostHoldsOutside(t *testing.T) {
	var fenced atomic.Int32
	fenced.Store(1)
	held := func(m *Manager) {
		m.HeldVMs = func() (int, time.Time) { return int(fenced.Load()), time.Now().Add(-time.Minute) }
	}
	rt := &capRuntime{}
	m, s := newCapManagerWith(t, 1, rt, false, held)
	next := refusedThroughout(t, m, s, rt, ownB, 1, 100*time.Millisecond)
	fenced.Store(0)
	admittedEventually(t, m, s, rt, ownB, next)

	rt0 := &capRuntime{}
	fenced.Store(1)
	m0, s0 := newCapManagerWith(t, 0, rt0, false, held)
	m0.Deliver(start(ownB, 1))
	waitFor(t, "a start admitted with no cap", func() bool { return rt0.restores() == 1 })
	if refusedRunner(s0, 1) {
		t.Fatal("a host with no ciMaxVms refused a start for a fenced slot")
	}
}
