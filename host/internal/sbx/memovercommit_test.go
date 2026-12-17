package sbx

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

type physLocalClone struct {
	fakeClone
	onLocal func()
}

func (c *physLocalClone) ToLocal(context.Context, []byte) error {
	if c.onLocal != nil {
		c.onLocal()
	}
	return nil
}

func (c *physLocalClone) FromLocal(context.Context) error { return nil }
func (c *physLocalClone) LocalDir() string                { return "" }

// TestPhysicalMemoryGuardOnOvercommit: when CheckPhysicalMemory is on (sandbox-only memory overcommit), a create
// evicts warm sandboxes to local while physical memory is below reserve, succeeds once physical memory recovers, and
// fails closed with ErrHostFull if nothing can be moved; wakes of existing local sandboxes stay unaffected.
func TestPhysicalMemoryGuardOnOvercommit(t *testing.T) {
	ctx := context.Background()
	var low atomic.Bool
	low.Store(true)

	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 16, MemMiB: 16000}})
	m := New(&hardeningRuntime{root: t.TempDir()}, Options{
		Max: 16, Idle: -1, Budget: budget,
		Sizes:               map[string]Size{"default": {VCPUs: 2, MemMiB: 2048}},
		MemoryLow:           low.Load,
		CheckPhysicalMemory: true,
	}, "h1")

	// With physical memory low and no movable warm sandboxes, FreeMiB reports 0 and creates fail closed.
	if rep := m.Memory(); rep.FreeMiB != 0 {
		t.Fatalf("FreeMiB while physical memory low with no warm = %d, want 0", rep.FreeMiB)
	}
	if err := m.reserve(ctx, "t1", "default", nil, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("create while physical memory low = %v, want ErrHostFull", err)
	}

	// An existing local sandbox's wake is also gated by CheckPhysicalMemory (issue 1154) so wakes cannot OOM the host.
	if err := m.reserve(ctx, "t1", "default", &sandbox{id: "sbx_existing"}, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("wake while physical memory low with nothing movable = %v, want ErrHostFull", err)
	}

	// Add a warm movable sandbox whose move to local clears physical memory pressure.
	var moved atomic.Int32
	warmClone := &physLocalClone{
		onLocal: func() {
			moved.Add(1)
			low.Store(false)
		},
	}
	warmSbx := &sandbox{
		id:       "sbx_warm_1",
		template: "default",
		clone:    warmClone,
		idle:     idleState{state: StateWarm, warmSince: time.Now().Add(-time.Minute)},
	}
	warmMem := m.memOf("default")
	budget.Charge(capacity.ClassSandbox, capacity.Resources{VCPUs: 2, MemMiB: warmMem})
	m.mu.Lock()
	m.live[warmSbx.id] = warmSbx
	m.count++
	m.memUsed += warmMem
	m.mu.Unlock()

	// Memory report exposes only the reclaimable warm memory while low is true.
	if rep := m.Memory(); rep.FreeMiB != rep.WarmMiB || rep.WarmMiB != warmMem {
		t.Fatalf("Memory() while low with warm sandbox: free=%d warm=%d want both %d", rep.FreeMiB, rep.WarmMiB, warmMem)
	}

	// Create triggers eviction of the warm sandbox to local; once low clears, admission succeeds.
	if err := m.reserve(ctx, "t1", "default", nil, 0); err != nil {
		t.Fatalf("create after warm eviction cleared physical pressure: %v", err)
	}
	if moved.Load() != 1 {
		t.Fatalf("moved = %d, want 1", moved.Load())
	}

	// R2 regression: claiming a ready clone (startReady) is also gated by physical memory pressure.
	low.Store(true)
	m.mu.Lock()
	m.ready["default"] = append(m.ready["default"], &fakeClone{})
	m.mu.Unlock()
	if err := m.admitVM(ctx, start{kind: startReady, t: "default", team: "t1"}, func() {}); !errors.Is(err, ErrHostFull) {
		t.Fatalf("startReady while physical memory low with nothing movable = %v, want ErrHostFull", err)
	}
	// With a movable warm sandbox whose eviction clears MemoryLow, startReady evicts it and succeeds.
	var movedReady atomic.Int32
	warmSbx2 := &sandbox{
		id:       "sbx_warm_2",
		template: "default",
		clone: &physLocalClone{onLocal: func() {
			movedReady.Add(1)
			low.Store(false)
		}},
		idle: idleState{state: StateWarm, warmSince: time.Now().Add(-time.Minute)},
	}
	budget.Charge(capacity.ClassSandbox, capacity.Resources{VCPUs: 2, MemMiB: warmMem})
	m.mu.Lock()
	m.live[warmSbx2.id] = warmSbx2
	m.count++
	m.memUsed += warmMem
	m.mu.Unlock()
	if err := m.admitVM(ctx, start{kind: startReady, t: "default", team: "t1"}, func() {}); err != nil {
		t.Fatalf("startReady after warm eviction cleared physical pressure: %v", err)
	}
	if movedReady.Load() != 1 {
		t.Fatalf("movedReady = %d, want 1", movedReady.Load())
	}

	// ShapeFreeMiB under physical pressure is only what moving warm sandboxes to local frees: never the budget's room
	// beside it, and never below 0 when queued resumes take more than the budget has left. The manager must be able to
	// make shaped templates, or it reports no ShapeFreeMiB at all.
	low.Store(true)
	shapeBudget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 16, MemMiB: 4000}})
	ms, _ := newShapedTestManager(t, Options{
		Idle: -1, Budget: shapeBudget, MemoryLow: low.Load, CheckPhysicalMemory: true,
	})
	shapedWarm := ms.memOf("default")
	shapeBudget.Charge(capacity.ClassSandbox, capacity.Resources{VCPUs: 1, MemMiB: shapedWarm})
	ms.mu.Lock()
	ms.live["sbx_warm_3"] = &sandbox{
		id:       "sbx_warm_3",
		template: "default",
		clone:    &physLocalClone{},
		idle:     idleState{state: StateWarm, warmSince: time.Now().Add(-time.Minute)},
	}
	ms.count++
	ms.memUsed += shapedWarm
	ms.mu.Unlock()
	shapeFree := func() int {
		t.Helper()
		rep := ms.Memory()
		if rep.ShapeFreeMiB == nil {
			t.Fatal("ShapeFreeMiB missing on a host with shapes")
		}
		return *rep.ShapeFreeMiB
	}
	if got, want := shapeFree(), guestMiBWithin(shapedWarm); got != want {
		t.Fatalf("ShapeFreeMiB under physical pressure with budget room = %d, want %d (the warm sandbox's only)", got, want)
	}
	ms.mu.Lock()
	ms.waitNeed = 4000 // memRoom = 4000 - shapedWarm - 4000 = -shapedWarm, so memRoom + reclaimMiB = 0
	ms.mu.Unlock()
	if got := shapeFree(); got != 0 {
		t.Fatalf("ShapeFreeMiB when memRoom + reclaimMiB == 0 under physical pressure = %d, want 0", got)
	}
	ms.mu.Lock()
	ms.waitNeed = 0
	ms.mu.Unlock()
	low.Store(false)
	if got, want := shapeFree(), guestMiBWithin(4000); got != want {
		t.Fatalf("ShapeFreeMiB once physical memory recovers = %d, want %d (budget room plus the warm sandbox)", got, want)
	}
}

// TestPhysicalMemoryGuardOffByDefault: a manager without CheckPhysicalMemory (every host that sets no
// sandboxApi.memOvercommit) behaves as before the guard: low physical memory neither refuses a create nor clamps the
// memory it reports, so placement and admission are main's.
func TestPhysicalMemoryGuardOffByDefault(t *testing.T) {
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 16, MemMiB: 16000}})
	m := New(&hardeningRuntime{root: t.TempDir()}, Options{
		Max: 16, Idle: -1, Budget: budget,
		Sizes:     map[string]Size{"default": {VCPUs: 2, MemMiB: 2048}},
		MemoryLow: func() bool { return true },
	}, "h1")
	for _, kind := range []startKind{startCreate, startReady, startRefill, startBoot, startWake} {
		m.mu.Lock()
		low := m.physMemLowLocked(start{kind: kind, t: "default"})
		m.mu.Unlock()
		if low {
			t.Fatalf("physMemLowLocked(kind %v) with CheckPhysicalMemory unset = true, want false", kind)
		}
	}
	if rep := m.Memory(); rep.FreeMiB != 16000 {
		t.Fatalf("FreeMiB with CheckPhysicalMemory unset = %d, want 16000 (unclamped)", rep.FreeMiB)
	}
	if err := m.reserve(context.Background(), "t1", "default", nil, 0); err != nil {
		t.Fatalf("create with CheckPhysicalMemory unset and memory low = %v, want admitted", err)
	}
}

// TestPhysicalMemoryGuardBurstAndReserveMem (issue 1154): against a MemAvailable reading just above reserve, a burst
// of creates and wakes cannot all pass the same reading — admitted-but-not-yet-resident memory and needMem are
// subtracted so projected MemAvailable never falls below reserve, warm sandboxes are evicted first, and ReserveMem is
// gated on the same fresh reading.
func TestPhysicalMemoryGuardBurstAndReserveMem(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	var avail atomic.Int64
	avail.Store(2100) // just 52 MiB above 2048 MiB reserve

	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 64, MemMiB: 64000}})
	m := New(&hardeningRuntime{root: t.TempDir()}, Options{
		Max: 32, Idle: -1, Budget: budget,
		Sizes:               map[string]Size{"default": {VCPUs: 2, MemMiB: 2048}},
		MemAvailableMiB:     func() int { return int(avail.Load()) },
		MemReserveMiB:       2048,
		PhysSettleWindow:    15 * time.Second,
		CheckPhysicalMemory: true,
	}, "h1")
	m.now = func() time.Time { return now }

	need := m.memOf("default") // 2084 MiB

	// Scenario from #1154: MemAvailable=2100, reserve=2048, no warm sandboxes -> even 1 create or wake is refused.
	if err := m.reserve(ctx, "t1", "default", nil, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("create at avail=2100 reserve=2048 = %v, want ErrHostFull", err)
	}
	if err := m.reserve(ctx, "t1", "default", &sandbox{id: "sbx_w0"}, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("wake at avail=2100 reserve=2048 = %v, want ErrHostFull", err)
	}
	if _, err := m.ReserveMem(512, nil); !errors.Is(err, ErrHostFull) {
		t.Fatalf("ReserveMem(512) at avail=2100 reserve=2048 = %v, want ErrHostFull", err)
	}

	// Headroom for exactly 2 VMs (2048 + 2*2084 + 100 = 6316 MiB): a burst of creates and wakes against the same
	// unchanged MemAvailable reading admits at most 2, refusing the 3rd before projected MemAvailable drops below reserve.
	avail.Store(int64(2048 + 2*need + 100))
	if err := m.reserve(ctx, "t1", "default", nil, 0); err != nil {
		t.Fatalf("burst create #1 = %v, want nil", err)
	}
	if err := m.reserve(ctx, "t1", "default", &sandbox{id: "sbx_w1"}, 0); err != nil {
		t.Fatalf("burst wake #2 = %v, want nil", err)
	}
	if err := m.reserve(ctx, "t1", "default", nil, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("burst create #3 against same reading = %v, want ErrHostFull", err)
	}
	if err := m.reserve(ctx, "t1", "default", &sandbox{id: "sbx_w2"}, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("burst wake #4 against same reading = %v, want ErrHostFull", err)
	}
	// Memory() reflects only the remaining unallocated physical headroom (~100 MiB).
	if rep := m.Memory(); rep.FreeMiB != 100 {
		t.Fatalf("FreeMiB after 2 pending admissions = %d, want 100", rep.FreeMiB)
	}

	// Add a warm sandbox whose eviction raises MemAvailable by 1 VM -> wake #4 evicts it and succeeds.
	var moved atomic.Int32
	warmSbx := &sandbox{
		id:       "sbx_warm_burst",
		template: "default",
		clone: &physLocalClone{onLocal: func() {
			moved.Add(1)
			avail.Add(int64(need))
		}},
		idle: idleState{state: StateWarm, warmSince: now.Add(-time.Minute)},
	}
	budget.Charge(capacity.ClassSandbox, capacity.Resources{VCPUs: 2, MemMiB: need})
	m.mu.Lock()
	m.live[warmSbx.id] = warmSbx
	m.count++
	m.memUsed += need
	m.mu.Unlock()
	if err := m.reserve(ctx, "t1", "default", &sandbox{id: "sbx_w2"}, 0); err != nil {
		t.Fatalf("wake after evicting warm sandbox = %v, want nil", err)
	}
	if moved.Load() != 1 {
		t.Fatalf("warm sandboxes moved for wake = %d, want 1", moved.Load())
	}

	// Once PhysSettleWindow elapses, admitted VMs are reflected in real MemAvailable (say each touched 323 MiB).
	now = now.Add(16 * time.Second)
	avail.Store(2048 + 1500) // room for one 1000 MiB ReserveMem hold, not two
	rel1, err := m.ReserveMem(1000, nil)
	if err != nil {
		t.Fatalf("ReserveMem #1 (1000 MiB) = %v, want nil", err)
	}
	if _, err := m.ReserveMem(1000, nil); !errors.Is(err, ErrHostFull) {
		t.Fatalf("concurrent ReserveMem #2 against same reading = %v, want ErrHostFull", err)
	}
	rel1()
	// Releasing the hold drops its pending reservation immediately.
	rel2, err := m.ReserveMem(1000, nil)
	if err != nil {
		t.Fatalf("ReserveMem after release = %v, want nil", err)
	}
	rel2()

	// refillFitsLocked records physPending so concurrent refills cannot burst past MemAvailable.
	now = now.Add(16 * time.Second)
	avail.Store(int64(2048 + need + 100)) // headroom for exactly 1 refill
	m.mu.Lock()
	ok1 := m.refillFitsLocked("default")
	ok2 := m.refillFitsLocked("default")
	m.mu.Unlock()
	if !ok1 || ok2 {
		t.Fatalf("refillFitsLocked burst = (%v, %v), want (true, false)", ok1, ok2)
	}

	// startReady preempts a ReserveMem hold whose physPending blocks claiming a ready clone.
	now = now.Add(16 * time.Second)
	avail.Store(int64(2048 + need + 100))
	var uploadCanceled atomic.Int32
	relUp, err := m.ReserveMem(1024, func() { uploadCanceled.Add(1) })
	if err != nil {
		t.Fatalf("ReserveMem(1024) = %v, want nil", err)
	}
	defer relUp()
	m.mu.Lock()
	m.ready["default"] = append(m.ready["default"], &fakeClone{})
	m.mu.Unlock()
	if err := m.admitVM(ctx, start{kind: startReady, t: "default", team: "t1"}, func() {}); err != nil {
		t.Fatalf("startReady should preempt ReserveMem hold, got %v", err)
	}
	if uploadCanceled.Load() != 1 {
		t.Fatalf("ReserveMem cancel calls = %d, want 1", uploadCanceled.Load())
	}
}
