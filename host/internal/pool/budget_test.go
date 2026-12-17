package pool

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

func TestPoolSharesHostBudgetWithSandboxesAndRetainsCIFloor(t *testing.T) {
	capRes := capacity.Resources{VCPUs: 10, MemMiB: 10000, DiskMiB: 50000}
	ciFloor, sbxFloor := capacity.DefaultFloors(capRes) // CI: 6/6000/30000, sandbox: 2/2500/12500
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap:          capRes,
		FloorCI:      ciFloor,
		FloorSandbox: sbxFloor,
	})
	// Fill the entire sandbox allowance (25% floor + 15% slack = 4 vCPUs, 4000 MiB, 20000 MiB disk).
	sbxBurst := capacity.Resources{VCPUs: 4, MemMiB: 4000, DiskMiB: 20000}
	if c, m, d := budget.TryReserve(capacity.ClassSandbox, sbxBurst); !c || !m || !d {
		t.Fatalf("sandbox burst setup failed: %v %v %v", c, m, d)
	}
	slots := make([]*netslot.Slot, 8)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	rt := &fakeRuntime{}
	out := &sent{}
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"s2": {VCPUs: 2, MemMiB: 2000}},
		DiskMiB:   map[string]int{"s2": 10000},
		CapVCPUs:  capRes.VCPUs,
		CapMemMiB: capRes.MemMiB,
		Shared:    true,
		Budget:    budget,
	}, rt, out, slots)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		m.Run(ctx)
		close(done)
	}()

	startJob := func(id int64) {
		m.Deliver(control.Msg{
			Type:      "start",
			PoolKey:   "org/*:s2",
			Size:      "s2",
			AccountID: "100001",
			Configs:   []control.JitConfig{{RunnerID: id, RunnerName: fmt.Sprintf("r-%d", id)}},
		})
	}
	// Three 2-vCPU CI jobs (6 vCPUs, 6000 MiB, 30000 MiB disk) fit right into CI's reserved 60% floor.
	for i := int64(1); i <= 3; i++ {
		startJob(i)
	}
	waitUntil := func(cond func() bool, msg string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal(msg)
	}
	waitUntil(func() bool {
		rt.mu.Lock()
		defer rt.mu.Unlock()
		return len(rt.guests) == 3
	}, "expected 3 CI runner VMs to fit in the reserved 60% floor")

	// A fourth CI job would oversubscribe the host (12 > 10 vCPUs) and must fail cleanly.
	startJob(4)
	waitUntil(func() bool {
		for _, msg := range out.of("event") {
			for _, ev := range msg.Events {
				if ev.RunnerID == 4 && ev.Kind == "failed" {
					return true
				}
			}
		}
		return false
	}, "expected fourth CI job to be refused when host budget is full")

	tot := budget.Used(capacity.ClassCI)
	if tot != ciFloor {
		t.Fatalf("CI budget usage = %+v, want %+v", tot, ciFloor)
	}
	if sbx := budget.Used(capacity.ClassSandbox); tot.VCPUs+sbx.VCPUs > capRes.VCPUs ||
		tot.MemMiB+sbx.MemMiB > capRes.MemMiB || tot.DiskMiB+sbx.DiskMiB > capRes.DiskMiB {
		t.Fatalf("oversubscribed: ci=%+v sbx=%+v cap=%+v", tot, sbx, capRes)
	}

	// Shutting down returns every CI reservation to the shared budget.
	cancel()
	<-done
	if got := budget.Used(capacity.ClassCI); got != (capacity.Resources{}) {
		t.Fatalf("CI budget leaked after shutdown: %+v", got)
	}
}

type blockingDestroyGuest struct {
	fakeGuest
	started chan struct{}
	release chan struct{}
}

func (g *blockingDestroyGuest) Destroy() error {
	close(g.started)
	<-g.release
	return g.fakeGuest.Destroy()
}

func TestPoolStateReportsUnusedSandboxFloorAndHoldsBudgetUntilDestroy(t *testing.T) {
	capRes := capacity.Resources{VCPUs: 16, MemMiB: 16000}
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap:          capRes,
		FloorCI:      capacity.Resources{VCPUs: 10, MemMiB: 10000},
		FloorSandbox: capacity.Resources{VCPUs: 4, MemMiB: 4000},
	})
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"s2": {VCPUs: 2, MemMiB: 2000}},
		CapVCPUs:  16,
		CapMemMiB: 16000,
		Budget:    budget,
	}, &fakeRuntime{}, &sent{}, []*netslot.Slot{{Index: 1}, {Index: 2}})

	st := m.State()
	if st.FreeVCPUs != 12 || st.SandboxFloorVCPUs != 4 || st.FreeMemMiB != 12000 || st.SandboxFloorMemMiB != 4000 {
		t.Fatalf("idle state = free(%d,%d) sbxFloor(%d,%d)", st.FreeVCPUs, st.FreeMemMiB, st.SandboxFloorVCPUs, st.SandboxFloorMemMiB)
	}
	budget.TryReserve(capacity.ClassSandbox, capacity.Resources{VCPUs: 2, MemMiB: 1500})
	st = m.State()
	if st.SandboxFloorVCPUs != 2 || st.SandboxFloorMemMiB != 2500 {
		t.Fatalf("partial sandbox floor = (%d,%d), want (2,2500)", st.SandboxFloorVCPUs, st.SandboxFloorMemMiB)
	}
	budget.Release(capacity.ClassSandbox, capacity.Resources{VCPUs: 2, MemMiB: 1500})

	// Destroy holds the shared budget reservation until guest.Destroy() returns.
	if !m.tryReserve("s2") {
		t.Fatal("tryReserve failed")
	}
	g := &blockingDestroyGuest{fakeGuest: fakeGuest{events: make(chan protocol.Event), exited: make(chan struct{}), destroyed: make(chan struct{})}, started: make(chan struct{}), release: make(chan struct{})}
	v := &runnerVM{id: "vm-1", size: "s2", guest: g, slot: m.slots[0]}
	m.usedCPU, m.usedMem = 2, 2000
	m.vms[v.id] = v
	m.destroy(v, "test")
	<-g.started
	if got := budget.Used(capacity.ClassCI).VCPUs; got != 2 {
		t.Fatalf("CI budget released before Destroy finished: used=%d, want 2", got)
	}
	close(g.release)
	deadline := time.Now().Add(2 * time.Second)
	for budget.Used(capacity.ClassCI).VCPUs != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := budget.Used(capacity.ClassCI).VCPUs; got != 0 {
		t.Fatalf("CI budget still held after Destroy completed: used=%d", got)
	}
}

func TestPoolShutdownReleasesLentFanoutBudget(t *testing.T) {
	capRes := capacity.Resources{VCPUs: 12, MemMiB: 12000}
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capRes})
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"s2": {VCPUs: 2, MemMiB: 2000}},
		CapVCPUs:  12,
		CapMemMiB: 12000,
		Budget:    budget,
	}, &fakeRuntime{}, &sent{}, []*netslot.Slot{{Index: 1}, {Index: 2}, {Index: 3}})
	if c, mem, d := budget.TryReserve(capacity.ClassCI, capacity.Resources{VCPUs: 6, MemMiB: 6000}); !c || !mem || !d {
		t.Fatal("reserve setup failed")
	}
	m.usedCPU, m.usedMem = 6, 6000
	m.vms["parent"] = &runnerVM{id: "parent", size: "s2", lent: 2}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.Run(ctx)
	if got := budget.Used(capacity.ClassCI); got != (capacity.Resources{}) {
		t.Fatalf("lent fan-out budget leaked on shutdown: %+v", got)
	}
}

type blockingRestoreRuntime struct {
	fakeRuntime
	entered chan struct{}
	unblock chan struct{}
	guest   Guest
}

func (r *blockingRestoreRuntime) Restore(context.Context, string, string, string, *netslot.Slot) (Guest, error) {
	close(r.entered)
	<-r.unblock
	return r.guest, nil
}

func TestPoolShutdownMidRestoreDefersBudgetReleaseUntilDiscardedGuestDestroyed(t *testing.T) {
	capRes := capacity.Resources{VCPUs: 8, MemMiB: 8000}
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capRes})
	g := &blockingDestroyGuest{
		fakeGuest: fakeGuest{events: make(chan protocol.Event), exited: make(chan struct{}), destroyed: make(chan struct{})},
		started:   make(chan struct{}),
		release:   make(chan struct{}),
	}
	rt := &blockingRestoreRuntime{entered: make(chan struct{}), unblock: make(chan struct{}), guest: g}
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"s2": {VCPUs: 2, MemMiB: 2000}},
		CapVCPUs:  8,
		CapMemMiB: 8000,
		Shared:    true,
		Budget:    budget,
	}, rt, &sent{}, []*netslot.Slot{{Index: 1}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		m.Run(ctx)
		close(done)
	}()
	m.Deliver(control.Msg{
		Type: "start", PoolKey: "100001/repo:s2", Team: "100001", Size: "s2",
		Configs: []control.JitConfig{{RunnerID: 1, RunnerName: "r-1", Encoded: "enc"}},
	})
	<-rt.entered
	cancel()
	<-done
	if got := budget.Used(capacity.ClassCI).VCPUs; got != 2 {
		t.Fatalf("CI budget released while Restore was still in flight: used=%d, want 2", got)
	}
	close(rt.unblock)
	<-g.started
	if got := budget.Used(capacity.ClassCI).VCPUs; got != 2 {
		t.Fatalf("CI budget released before discarded guest Destroy finished: used=%d, want 2", got)
	}
	close(g.release)
	deadline := time.Now().Add(2 * time.Second)
	for budget.Used(capacity.ClassCI).VCPUs != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := budget.Used(capacity.ClassCI); got != (capacity.Resources{}) {
		t.Fatalf("CI budget leaked after discarded guest Destroy finished: %+v", got)
	}
}

type shutdownReturningFanout struct {
	mu           sync.Mutex
	lenders      map[string]Lender
	guests       map[string]*fakeGuest
	returnOnStop map[string][]*netslot.Slot
}

func (f *shutdownReturningFanout) Watch(ctx context.Context, guest Guest, id, _ string, l Lender) {
	f.mu.Lock()
	if f.lenders == nil {
		f.lenders = map[string]Lender{}
	}
	if f.guests == nil {
		f.guests = map[string]*fakeGuest{}
	}
	f.lenders[id] = l
	if fg, ok := guest.(*fakeGuest); ok {
		f.guests[id] = fg
	}
	f.mu.Unlock()
	<-ctx.Done()
	f.mu.Lock()
	ret := f.returnOnStop[id]
	f.mu.Unlock()
	if len(ret) > 0 {
		l.Return(ret)
	}
}

func (f *shutdownReturningFanout) setReturnOnStop(id string, slots []*netslot.Slot) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.returnOnStop == nil {
		f.returnOnStop = map[string][]*netslot.Slot{}
	}
	f.returnOnStop[id] = slots
}

func TestPoolShutdownReleasesOrphanedLentBudgetWithoutDoubleRelease(t *testing.T) {
	capRes := capacity.Resources{VCPUs: 32, MemMiB: 32000, DiskMiB: 160000}
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capRes})
	// Hold a sentinel CI reservation so any accidental double-release drops below sentinel instead of clamping at zero.
	sentinel := capacity.Resources{VCPUs: 1, MemMiB: 1000, DiskMiB: 5000}
	if c, mem, d := budget.TryReserve(capacity.ClassCI, sentinel); !c || !mem || !d {
		t.Fatalf("sentinel reserve failed: %v %v %v", c, mem, d)
	}
	slots := make([]*netslot.Slot, 12)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	fan := &shutdownReturningFanout{}
	rt := &fakeRuntime{}
	out := &sent{}
	m := New(Config{
		Sizes: map[string]control.SizeSpec{
			"s2": {VCPUs: 2, MemMiB: 2000},
			"s4": {VCPUs: 4, MemMiB: 4000},
		},
		DiskMiB:   map[string]int{"s2": 10000, "s4": 20000},
		CapVCPUs:  capRes.VCPUs,
		CapMemMiB: capRes.MemMiB,
		Trusted:   &Trusted{Accounts: []string{"100001"}},
		Fanout:    fan,
		Budget:    budget,
	}, rt, out, slots)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		m.Run(ctx)
		close(done)
	}()

	startJob := func(runnerID int64, size string) {
		m.Deliver(control.Msg{
			Type:      "start",
			PoolKey:   "org/*:" + size,
			Size:      size,
			AccountID: "100001",
			Configs:   []control.JitConfig{{RunnerID: runnerID, RunnerName: fmt.Sprintf("r-%d", runnerID)}},
		})
	}
	// Four parents across two sizes: vm1(s2), vm2(s4), vm3(s2), vm4(s2).
	startJob(1, "s2")
	startJob(2, "s4")
	startJob(3, "s2")
	startJob(4, "s2")

	waitUntil := func(cond func() bool, msg string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal(msg)
	}

	waitUntil(func() bool {
		online := 0
		for _, msg := range out.of("event") {
			for _, ev := range msg.Events {
				if ev.Kind == "online" {
					online++
				}
			}
		}
		if online < 4 {
			return false
		}
		fan.mu.Lock()
		defer fan.mu.Unlock()
		return len(fan.lenders) == 4 && len(fan.guests) == 4
	}, "expected all 4 job VMs to come online and register fan-out watchers")

	idByRunner := map[string]string{}
	fan.mu.Lock()
	for id, fg := range fan.guests {
		idByRunner[fg.started.Hostname] = id
	}
	p1, p2, p3, p4 := idByRunner["r-1"], idByRunner["r-2"], idByRunner["r-3"], idByRunner["r-4"]
	l1, l2, l3, l4 := fan.lenders[p1], fan.lenders[p2], fan.lenders[p3], fan.lenders[p4]
	g1, g2, g3 := fan.guests[p1], fan.guests[p2], fan.guests[p3]
	fan.mu.Unlock()

	slots1, err := l1.Grant(ctx, 2)
	if err != nil || len(slots1) != 2 {
		t.Fatalf("p1 Grant(2) = %d, %v", len(slots1), err)
	}
	slots2, err := l2.Grant(ctx, 1)
	if err != nil || len(slots2) != 1 {
		t.Fatalf("p2 Grant(1) = %d, %v", len(slots2), err)
	}
	slots3, err := l3.Grant(ctx, 1)
	if err != nil || len(slots3) != 1 {
		t.Fatalf("p3 Grant(1) = %d, %v", len(slots3), err)
	}
	slots4, err := l4.Grant(ctx, 1)
	if err != nil || len(slots4) != 1 {
		t.Fatalf("p4 Grant(1) = %d, %v", len(slots4), err)
	}

	// Base VMs: 3*s2 + 1*s4 = 10 vCPU. Lent: 4*s2 + 1*s4 = 12 vCPU. Plus sentinel (1) = 23 vCPU.
	wantAll := capacity.Resources{VCPUs: 23, MemMiB: 23000, DiskMiB: 115000}
	if got := budget.Used(capacity.ClassCI); got != wantAll {
		t.Fatalf("budget after grants = %+v, want %+v", got, wantAll)
	}

	// Destroy parents p1, p2, p3 while their lent slots are still out; keep p4 live in m.vms.
	g1.crash()
	g2.crash()
	g3.crash()
	// After p1(s2), p2(s4), p3(s2) base VMs are destroyed (-8 vCPU): sentinel(1) + p4 base(2) + lent(4*s2 + 1*s4 = 12) = 15 vCPU.
	wantAfterDestroy := capacity.Resources{VCPUs: 15, MemMiB: 15000, DiskMiB: 75000}
	waitUntil(func() bool {
		return budget.Used(capacity.ClassCI) == wantAfterDestroy
	}, fmt.Sprintf("expected budget to reach %+v after destroying p1/p2/p3, got %+v", wantAfterDestroy, budget.Used(capacity.ClassCI)))

	// Apply partial return for p1 (1 of 2) and full return for p3 (1 of 1) BEFORE shutdown.
	l1.Return(slots1[:1])
	l3.Return(slots3)
	// Remaining: sentinel(1) + p4 base(2) + p1 orphaned(2) + p2 orphaned(4) + p4 lent(2) = 11 vCPU.
	wantBeforeShutdown := capacity.Resources{VCPUs: 11, MemMiB: 11000, DiskMiB: 55000}
	waitUntil(func() bool {
		return budget.Used(capacity.ClassCI) == wantBeforeShutdown
	}, fmt.Sprintf("expected budget to reach %+v after pre-shutdown returns, got %+v", wantBeforeShutdown, budget.Used(capacity.ClassCI)))

	// Have watchers send returns DURING shutdown for remaining orphaned loans (p1, p2), an already-returned
	// parent (p3), and the live parent still in m.vms (p4).
	fan.setReturnOnStop(p1, slots1[1:])
	fan.setReturnOnStop(p2, slots2)
	fan.setReturnOnStop(p3, slots3)
	fan.setReturnOnStop(p4, slots4)

	cancel()
	<-done

	// A late Return after shutdown must also be discarded cleanly without underflowing budget.
	l2.Return(slots2)

	if got := budget.Used(capacity.ClassCI); got != sentinel {
		t.Fatalf("CI budget after shutdown = %+v, want exact sentinel %+v (leak or double-release)", got, sentinel)
	}
	if m.usedCPU != 0 || m.usedMem != 0 {
		t.Fatalf("pool counters after shutdown = (cpu=%d, mem=%d), want (0, 0)", m.usedCPU, m.usedMem)
	}
	if len(m.orphanedLent) != 0 {
		t.Fatalf("orphanedLent not cleared after shutdown: %+v", m.orphanedLent)
	}
	budget.Release(capacity.ClassCI, sentinel)
	if got := budget.Used(capacity.ClassCI); got != (capacity.Resources{}) {
		t.Fatalf("CI budget after releasing sentinel = %+v, want zero", got)
	}
}
