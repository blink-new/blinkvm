package pool

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

func latestState(s *sent) (control.Msg, bool) {
	states := s.of("state")
	if len(states) == 0 {
		return control.Msg{}, false
	}
	return states[len(states)-1], true
}

func TestReclaimableStateCountsOnlyIdleReadyClonesOnTrustedHost(t *testing.T) {
	s := &sent{}
	rt := &fakeRuntime{}
	slots := make([]*netslot.Slot, 6)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	m := New(Config{
		Sizes: map[string]control.SizeSpec{
			"linux-x64-2cpu": {VCPUs: 2, MemMiB: 4096},
			"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192},
		},
		CapVCPUs:   24,
		CapMemMiB:  49152,
		IdleGrace:  20 * time.Millisecond,
		StockSpare: 0,
		Trusted:    &Trusted{Accounts: []string{ownA, ownB}, Egress: "open"},
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	poolA := "orga/*:linux-x64-4cpu"
	poolB := "orgb/*:linux-x64-2cpu"
	poolRetire := "orgb/*:linux-x64-4cpu"
	m.Deliver(control.Msg{
		Type: "targets",
		Targets: map[string]control.Target{
			poolA:      {Size: "linux-x64-4cpu", Idle: 2, AccountID: ownA, Domain: ownA, Egress: "open"},
			poolB:      {Size: "linux-x64-2cpu", Idle: 1, AccountID: ownB, Domain: ownB, Egress: "open"},
			poolRetire: {Size: "linux-x64-4cpu", Idle: 1, AccountID: ownB, Domain: ownB, Egress: "open"},
		},
	})
	// Bring poolB online strictly before poolA so its idleSinceMs is oldest.
	m.Deliver(control.Msg{Type: "minted", PoolKey: poolB, Configs: []control.JitConfig{{RunnerID: 101, RunnerName: "r-101", Encoded: "cfg"}}})
	waitFor(t, "poolB idle", func() bool {
		st, ok := latestState(s)
		return ok && st.Pools[poolB].Idle == 1
	})
	time.Sleep(10 * time.Millisecond)
	m.Deliver(control.Msg{Type: "minted", PoolKey: poolA, Configs: []control.JitConfig{
		{RunnerID: 102, RunnerName: "r-102", Encoded: "cfg"},
		{RunnerID: 103, RunnerName: "r-103", Encoded: "cfg"},
	}})
	m.Deliver(control.Msg{Type: "minted", PoolKey: poolRetire, Configs: []control.JitConfig{{RunnerID: 104, RunnerName: "r-104", Encoded: "cfg"}}})
	// Start an idle one-shot runner that must stay excluded from reclaimable capacity.
	m.Deliver(control.Msg{
		Type: "start", PoolKey: "orga/repo:linux-x64-4cpu", AccountID: ownA, Size: "linux-x64-4cpu",
		Configs: []control.JitConfig{{RunnerID: 105, RunnerName: "r-105", Encoded: "cfg"}},
	})
	waitFor(t, "all five VMs online", func() bool {
		st, ok := latestState(s)
		return ok && st.Pools[poolA].Idle == 2 && st.Pools[poolB].Idle == 1 && st.Pools[poolRetire].Idle == 1 && st.Pools["orga/repo:linux-x64-4cpu"].Idle == 1
	})
	// Move runner 103 to busy so it is excluded.
	for _, g := range rt.all() {
		if g.started.Hostname == "r-103" {
			g.events <- protocol.Event{Kind: "job", Job: "build"}
		}
	}
	// Drop poolRetire's target so runner 104 enters retiring (without replying "retired").
	m.Deliver(control.Msg{
		Type: "targets",
		Targets: map[string]control.Target{
			poolA: {Size: "linux-x64-4cpu", Idle: 2, AccountID: ownA, Domain: ownA, Egress: "open"},
			poolB: {Size: "linux-x64-2cpu", Idle: 1, AccountID: ownB, Domain: ownB, Egress: "open"},
		},
	})
	waitFor(t, "runner 104 retiring and 103 busy", func() bool {
		st, ok := latestState(s)
		return ok && st.Pools[poolA].Busy == 1 && len(s.of("retire")) > 0 && st.ReclaimableVCPUs == 6
	})
	st, _ := latestState(s)
	if st.ReclaimableVCPUs != 6 || st.ReclaimableMemMiB != 12288 {
		t.Fatalf("reclaimable = (%d vCPU, %d MiB), want (6, 12288)", st.ReclaimableVCPUs, st.ReclaimableMemMiB)
	}
	if len(st.ReclaimableClones) != 2 || st.ReclaimableClones[0].RunnerID != 101 || st.ReclaimableClones[1].RunnerID != 102 {
		t.Fatalf("reclaimableClones = %+v, want [101, 102] oldest first", st.ReclaimableClones)
	}

	// Untrusted shared hosts never report reclaimable clones.
	ss := &sent{}
	srt := &fakeRuntime{}
	sm := New(Config{
		Sizes:     map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:  8,
		CapMemMiB: 16384,
		Shared:    true,
	}, srt, ss, []*netslot.Slot{{Index: 1}, {Index: 2}})
	sctx, scancel := context.WithCancel(context.Background())
	defer scancel()
	go sm.Run(sctx)
	sm.Deliver(control.Msg{
		Type: "start", PoolKey: "cust/repo:linux-x64-4cpu", AccountID: customer, Size: "linux-x64-4cpu",
		Configs: []control.JitConfig{{RunnerID: 901, RunnerName: "c-901", Encoded: "cfg"}},
	})
	waitFor(t, "shared start VM online", func() bool {
		cur, ok := latestState(ss)
		return ok && cur.Pools["cust/repo:linux-x64-4cpu"].Idle == 1
	})
	cur, _ := latestState(ss)
	if cur.ReclaimableVCPUs != 0 || cur.ReclaimableMemMiB != 0 || len(cur.ReclaimableClones) != 0 {
		t.Fatalf("shared host reported reclaimable state: %+v", cur)
	}
}

func TestReclaimRetiredHoldsCapacityUntilGoneAndPausesRefill(t *testing.T) {
	s := &sent{}
	rt := &fakeRuntime{holdGone: true}
	var goneMu sync.Mutex
	closedGone := map[chan struct{}]bool{}
	closeGone := func(ch chan struct{}) {
		if ch == nil {
			return
		}
		goneMu.Lock()
		defer goneMu.Unlock()
		if !closedGone[ch] {
			closedGone[ch] = true
			close(ch)
		}
	}
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap: capacity.Resources{VCPUs: 8, MemMiB: 16384},
	})
	slots := []*netslot.Slot{{Index: 1}, {Index: 2}}
	m := New(Config{
		Sizes:       map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:    8,
		CapMemMiB:   16384,
		Budget:      budget,
		IdleGrace:   50 * time.Millisecond,
		ReclaimHold: 600 * time.Millisecond,
		StockSpare:  1,
		Trusted:     &Trusted{Accounts: []string{ownA, ownB}, Egress: "open"},
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		m.Run(ctx)
	}()
	t.Cleanup(func() {
		for _, g := range rt.all() {
			closeGone(g.gone)
		}
		cancel()
		<-runDone
		for _, g := range rt.all() {
			closeGone(g.gone)
		}
	})

	poolA := "orga/*:linux-x64-4cpu"
	poolB := "orgb/*:linux-x64-4cpu"
	m.Deliver(control.Msg{
		Type: "targets",
		Targets: map[string]control.Target{
			poolA: trustedTarget(ownA),
			poolB: trustedTarget(ownB),
		},
	})
	m.Deliver(control.Msg{Type: "minted", PoolKey: poolA, Configs: []control.JitConfig{{RunnerID: 200, RunnerName: "a-200", Encoded: "cfg"}}})
	// Include spare stock 202 so reconcile would immediately refill poolB if ReclaimHold were absent.
	m.Deliver(control.Msg{Type: "minted", PoolKey: poolB, Configs: []control.JitConfig{
		{RunnerID: 201, RunnerName: "b-201", Encoded: "cfg"},
		{RunnerID: 202, RunnerName: "b-202", Encoded: "cfg"},
	}})
	waitFor(t, "host full with two idle clones", func() bool {
		st, ok := latestState(s)
		return ok && st.FreeVCPUs == 0 && st.ReclaimableVCPUs == 8 && st.Pools[poolB].Stock == 1
	})
	var victim *fakeGuest
	for _, g := range rt.all() {
		if g.started.Hostname == "a-200" {
			g.events <- protocol.Event{Kind: "job", Job: "wave-1"}
		} else if g.started.Hostname == "b-201" {
			victim = g
		}
	}
	waitFor(t, "runner 200 busy", func() bool {
		st, ok := latestState(s)
		return ok && st.Pools[poolA].Busy == 1 && st.ReclaimableVCPUs == 4
	})

	m.Deliver(control.Msg{
		Type:    "retired",
		Reason:  "reclaim",
		Configs: []control.JitConfig{{RunnerID: 201, RunnerName: "b-201"}},
	})
	select {
	case <-victim.destroyed:
	case <-time.After(2 * time.Second):
		t.Fatal("victim guest was not destroyed")
	}
	waitFor(t, "victim removed from reclaimableClones while Gone blocks free capacity", func() bool {
		st, ok := latestState(s)
		return ok && st.ReclaimableVCPUs == 0 && len(st.ReclaimableClones) == 0
	})
	stBeforeGone, _ := latestState(s)
	if stBeforeGone.FreeVCPUs != 0 || stBeforeGone.FreeMemMiB != 0 {
		t.Fatalf("capacity freed before Gone closed: free=(%d vCPU, %d MiB), want (0, 0)", stBeforeGone.FreeVCPUs, stBeforeGone.FreeMemMiB)
	}
	if room := budget.Room(capacity.ClassCI); room.VCPUs != 0 || room.MemMiB != 0 {
		t.Fatalf("budget released before Gone closed: room=%+v, want zero", room)
	}

	// Once VMM teardown finishes, capacity and shared budget open while poolB's stock stays held during ReclaimHold.
	closeGone(victim.gone)
	waitFor(t, "reclaimed slot freed", func() bool {
		st, ok := latestState(s)
		return ok && st.FreeVCPUs == 4 && st.FreeMemMiB == 8192
	})
	if room := budget.Room(capacity.ClassCI); room.VCPUs != 4 || room.MemMiB != 8192 {
		t.Fatalf("budget room after Gone closed = (%d vCPU, %d MiB), want (4, 8192)", room.VCPUs, room.MemMiB)
	}
	time.Sleep(80 * time.Millisecond)
	stHeld, _ := latestState(s)
	if stHeld.FreeVCPUs != 4 || stHeld.Pools[poolB].Booting != 0 || stHeld.Pools[poolB].Idle != 0 {
		t.Fatalf("speculative refill consumed reclaimed slot during hold: %+v", stHeld)
	}

	m.Deliver(control.Msg{
		Type: "start", PoolKey: "orga/repo:linux-x64-4cpu", AccountID: ownA, Size: "linux-x64-4cpu",
		Configs: []control.JitConfig{{RunnerID: 203, RunnerName: "a-203", Encoded: "cfg"}},
	})
	waitFor(t, "overflow start online in reclaimed slot", func() bool {
		st, ok := latestState(s)
		return ok && st.Pools["orga/repo:linux-x64-4cpu"].Idle == 1 && st.FreeVCPUs == 0
	})

	// Once the overflow VM exits and ReclaimHold elapses, poolB refills from its held spare stock.
	var overflow *fakeGuest
	for _, g := range rt.all() {
		if g.started.Hostname == "a-203" {
			overflow = g
		}
	}
	if overflow == nil {
		t.Fatal("overflow guest a-203 not found")
	}
	overflow.events <- protocol.Event{Kind: "exit"}
	select {
	case <-overflow.destroyed:
	case <-time.After(2 * time.Second):
		t.Fatal("overflow guest was not destroyed on exit")
	}
	closeGone(overflow.gone)
	waitFor(t, "poolB idle-target refill resumes after ReclaimHold expires", func() bool {
		st, ok := latestState(s)
		return ok && st.Pools[poolB].Idle == 1 && st.Pools[poolB].Stock == 0 && st.FreeVCPUs == 0
	})
}

func TestReclaimRetiredSkipsCloneThatTurnedBusy(t *testing.T) {
	m, s, rt, cancel := newTrustedManager(t)
	defer cancel()

	poolB := "orgb/*:linux-x64-4cpu"
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{poolB: trustedTarget(ownB)}})
	m.Deliver(control.Msg{Type: "minted", PoolKey: poolB, Configs: []control.JitConfig{{RunnerID: 301, RunnerName: "b-301", Encoded: "cfg"}}})
	waitFor(t, "runner 301 idle", func() bool {
		st, ok := latestState(s)
		return ok && st.Pools[poolB].Idle == 1 && st.ReclaimableVCPUs == 4
	})
	g := rt.all()[0]
	g.events <- protocol.Event{Kind: "job", Job: "urgent"}
	waitFor(t, "runner 301 busy", func() bool {
		st, ok := latestState(s)
		return ok && st.Pools[poolB].Busy == 1
	})
	before := len(s.of("state"))
	m.Deliver(control.Msg{
		Type:    "retired",
		Reason:  "reclaim",
		Configs: []control.JitConfig{{RunnerID: 301, RunnerName: "b-301"}},
	})
	waitFor(t, "immediate state emitted after busy reclaim miss", func() bool {
		return len(s.of("state")) > before
	})
	select {
	case <-g.destroyed:
		t.Fatal("busy clone was destroyed by reclaim retired frame")
	default:
	}
	st, _ := latestState(s)
	if st.Pools[poolB].Busy != 1 || st.FreeVCPUs != 24 || st.ReclaimableVCPUs != 0 {
		t.Fatalf("unexpected state after skipping busy clone: %+v", st)
	}
}

type oomGuest struct {
	*fakeGuest
	scoresMu sync.Mutex
	scores   []int
	last     atomic.Int64
}

func (g *oomGuest) SetOOMScore(adj int) {
	g.scoresMu.Lock()
	g.scores = append(g.scores, adj)
	g.scoresMu.Unlock()
	g.last.Store(int64(adj))
}

type oomRuntime struct {
	mu     sync.Mutex
	guests []*oomGuest
}

func (r *oomRuntime) Restore(_ context.Context, _, _, team string, _ *netslot.Slot) (Guest, error) {
	g := &oomGuest{
		fakeGuest: &fakeGuest{
			events:    make(chan protocol.Event, 16),
			exited:    make(chan struct{}),
			destroyed: make(chan struct{}),
			team:      team,
		},
	}
	g.last.Store(-1)
	r.mu.Lock()
	r.guests = append(r.guests, g)
	r.mu.Unlock()
	return g, nil
}

func TestBusyCIRunnerLowersOOMScore(t *testing.T) {
	s := &sent{}
	rt := &oomRuntime{}
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:  8,
		CapMemMiB: 16384,
		Trusted:   &Trusted{Accounts: []string{ownA}, Egress: "open"},
	}, rt, s, []*netslot.Slot{{Index: 1}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	poolA := "orga/*:linux-x64-4cpu"
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{poolA: trustedTarget(ownA)}})
	m.Deliver(control.Msg{Type: "minted", PoolKey: poolA, Configs: configs(1, 401)})
	waitFor(t, "runner idle", func() bool {
		st, ok := latestState(s)
		return ok && st.Pools[poolA].Idle == 1
	})
	rt.mu.Lock()
	g := rt.guests[0]
	rt.mu.Unlock()
	if got := g.last.Load(); got != -1 {
		t.Fatalf("idle clone OOM score adjusted to %d, want untouched start score", got)
	}
	g.events <- protocol.Event{Kind: "job", Job: "ci"}
	waitFor(t, "busy clone OOM score lowered", func() bool {
		return g.last.Load() == OOMBusyCI
	})
}
