package sbx

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

func TestActiveVCPUAdmissionGuard(t *testing.T) {
	ctx := context.Background()
	var activeMilli atomic.Int64 // active vCPUs * 1000
	activeFn := func() float64 { return float64(activeMilli.Load()) / 1000.0 }

	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 28, MemMiB: 32000}})
	m := New(&hardeningRuntime{root: t.TempDir()}, Options{
		Max: 20, Idle: -1, Budget: budget,
		Sizes: map[string]Size{
			"default":         {VCPUs: 2, MemMiB: 2048},
			"default~7c4096m": {VCPUs: 7, MemMiB: 4096},
			"default~8c4096m": {VCPUs: 8, MemMiB: 4096},
		},
		ActiveVCPUs:        activeFn,
		PhysicalCores:      7,
		EnforceActiveVCPUs: true,
	}, "h1")

	// Under physical cores (3.0 + 2 <= 7): create succeeds and report exposes activeVcpus + physicalCores.
	activeMilli.Store(3000)
	if err := m.reserve(ctx, "t1", "default", nil, 0); err != nil {
		t.Fatalf("create at 3.0 active / 7 cores = %v, want nil", err)
	}
	rep := m.Memory()
	if rep.ActiveVCPUs == nil || *rep.ActiveVCPUs != 3.0 || rep.PhysicalCores != 7 {
		t.Fatalf("Memory() active=%v phys=%d, want 3.0 / 7", rep.ActiveVCPUs, rep.PhysicalCores)
	}
	if rep.FreeVCPUs != 4 {
		t.Fatalf("FreeVCPUs at 3.0 active / 7 cores = %d, want 4", rep.FreeVCPUs)
	}

	// Add a warm movable sandbox: when active vCPUs exceed physical cores, a create must refuse WITHOUT evicting it.
	var moved atomic.Int32
	warmSbx := &sandbox{
		id:       "sbx_warm_keep",
		template: "default",
		clone:    &physLocalClone{onLocal: func() { moved.Add(1) }},
		idle:     idleState{state: StateWarm, warmSince: time.Now().Add(-time.Minute)},
	}
	warmMem := m.memOf("default")
	budget.Charge(capacity.ClassSandbox, capacity.Resources{VCPUs: 2, MemMiB: warmMem})
	m.mu.Lock()
	m.live[warmSbx.id] = warmSbx
	m.count++
	m.memUsed += warmMem
	m.mu.Unlock()

	// At 5.5 active vCPUs on 7 physical cores, a 2-vCPU create would reach 7.5 > 7: refused without evicting warm.
	activeMilli.Store(5500)
	if err := m.reserve(ctx, "t1", "default", nil, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("create at 5.5 active / 7 cores = %v, want ErrHostFull", err)
	}
	if moved.Load() != 0 {
		t.Fatalf("warm sandboxes evicted on active-CPU refusal = %d, want 0", moved.Load())
	}
	if rep := m.Memory(); rep.FreeVCPUs != 1 {
		t.Fatalf("FreeVCPUs at 5.5 active / 7 cores = %d, want 1", rep.FreeVCPUs)
	}

	// Claiming a ready clone (startReady) is also refused at 5.5 active / 7 cores.
	m.mu.Lock()
	m.ready["default"] = append(m.ready["default"], &fakeClone{})
	m.mu.Unlock()
	if err := m.admitVM(ctx, start{kind: startReady, t: "default", team: "t1"}, func() {}); !errors.Is(err, ErrHostFull) {
		t.Fatalf("startReady at 5.5 active / 7 cores = %v, want ErrHostFull", err)
	}

	// Waking an existing local sandbox is NEVER blocked by the active-vCPU create gate.
	activeMilli.Store(7500)
	if err := m.reserve(ctx, "t1", "default", &sandbox{id: "sbx_local"}, 0); err != nil {
		t.Fatalf("wake of existing local sandbox at 7.5 active / 7 cores = %v, want nil", err)
	}

	// Refills pass the create rule: blocked where a 2-vCPU create is (6.5 + 2 > 7), allowed where it fits (5 + 2 <= 7).
	cpuOK := func(kind startKind, tmpl string) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		_, ok, _, _ := m.checkAdmitLocked(start{kind: kind, t: tmpl})
		return ok
	}
	if cpuOK(startRefill, "default") {
		t.Fatal("startRefill allowed at 7.5 active / 7 cores, want blocked")
	}
	activeMilli.Store(6500)
	if cpuOK(startRefill, "default") {
		t.Fatal("startRefill allowed at 6.5 active / 7 cores, where a create is refused, want blocked")
	}
	activeMilli.Store(5000)
	if !cpuOK(startRefill, "default") {
		t.Fatal("startRefill blocked at 5.0 active / 7 cores, want allowed")
	}

	// Monotonicity when idle (0 < active < 0.5): both 7-vCPU (== phys) and 8-vCPU (> phys) shapes fit,
	// and both are refused once active >= 0.5.
	activeMilli.Store(250)
	if !cpuOK(startCreate, "default~7c4096m") {
		t.Fatal("7-vCPU shape blocked at 0.25 active on 7-core host, want allowed")
	}
	if !cpuOK(startCreate, "default~8c4096m") {
		t.Fatal("8-vCPU shape blocked on idle 7-core host, want allowed")
	}
	activeMilli.Store(600)
	if cpuOK(startCreate, "default~7c4096m") {
		t.Fatal("7-vCPU shape allowed at 0.6 active on 7-core host, want blocked")
	}
	if cpuOK(startCreate, "default~8c4096m") {
		t.Fatal("8-vCPU shape allowed at 0.6 active on 7-core host, want blocked")
	}

	// Refusing on activeCPUFull must not preempt an outside ReserveMem hold even when memory is also tight.
	var preempted atomic.Int32
	rel, err := m.ReserveMem(1024, func() { preempted.Add(1) })
	if err != nil {
		t.Fatalf("ReserveMem: %v", err)
	}
	defer rel()
	activeMilli.Store(6000)
	if err := m.reserve(ctx, "t1", "default", nil, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("create at 6.0 active = %v, want ErrHostFull", err)
	}
	if preempted.Load() != 0 {
		t.Fatalf("ReserveMem hold preempted on active-CPU refusal = %d, want 0", preempted.Load())
	}
}

// TestRefillsLeaveCreatesTheCores: on a host with 3 physical cores for VMs (an m8i.2xlarge), a refill is refused
// wherever a 2-vCPU create is, and the clones still being made count as active, so the host's own ready clones never
// take the cores a caller's create needs (production, Dec 12: refills ran up to 3 active vCPUs while every create past
// 1.0 got host_full).
func TestRefillsLeaveCreatesTheCores(t *testing.T) {
	var activeMilli atomic.Int64
	m := New(&hardeningRuntime{root: t.TempDir()}, Options{
		Max: 20, Idle: -1,
		Budget:             capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 12, MemMiB: 27608}}),
		Sizes:              map[string]Size{"default": {VCPUs: 2, MemMiB: 2048}},
		ActiveVCPUs:        func() float64 { return float64(activeMilli.Load()) / 1000.0 },
		PhysicalCores:      3,
		EnforceActiveVCPUs: true,
	}, "h1")
	cpuOK := func(kind startKind) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		_, ok, _, _ := m.checkAdmitLocked(start{kind: kind, t: "default"})
		return ok
	}
	for _, milli := range []int64{0, 400, 900, 1000, 1100, 1900, 2500, 2999} {
		activeMilli.Store(milli)
		if create, refill := cpuOK(startCreate), cpuOK(startRefill); refill != create {
			t.Fatalf("at %.1f active / 3 cores: refill allowed %v, create allowed %v; want the same", float64(milli)/1000, refill, create)
		}
	}
	// One clone being made (2 vCPUs not yet in the measured figure): a second refill would pass 3 cores, so it waits.
	activeMilli.Store(0)
	m.mu.Lock()
	m.filling["default"] = 1
	m.mu.Unlock()
	if cpuOK(startRefill) {
		t.Fatal("second refill allowed with one clone filling on 3 cores, want refused")
	}
	// The create rule itself is unchanged: an idle host admits a create.
	if !cpuOK(startCreate) {
		t.Fatal("create refused on an idle host, want allowed")
	}
	m.mu.Lock()
	m.filling["default"] = 0
	m.mu.Unlock()
	if !cpuOK(startRefill) {
		t.Fatal("refill refused on an idle host with nothing filling, want allowed")
	}
}

// TestARefillShortOfCoresEndsNoOtherTeamsClone: on a jailed host, a refill refused for the host's measured cores ends
// no ready clone a team further down holds, since a paused clone uses no CPU and ending it frees none; the refill waits.
func TestARefillShortOfCoresEndsNoOtherTeamsClone(t *testing.T) {
	ctx := context.Background()
	rt := newJailedFakeRuntime(t.TempDir(), true)
	const teamA, teamB = "teama", "teamb"
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 12, MemMiB: 27608}})
	m := New(rt, Options{
		Max: 20, Idle: -1, Budget: budget,
		Ready:              map[string]int{"default": 2},
		ReadyTeams:         []string{teamA, teamB},
		Sizes:              map[string]Size{"default": {VCPUs: 2, MemMiB: 2048}},
		ActiveVCPUs:        func() float64 { return 0 },
		PhysicalCores:      3,
		EnforceActiveVCPUs: true,
	}, "h1")
	c, err := rt.RestoreFor(ctx, teamB, "default", "rb1", false)
	if err != nil {
		t.Fatal(err)
	}
	ka := teamTemplate{team: teamA, template: "default"}
	kb := teamTemplate{team: teamB, template: "default"}
	m.mu.Lock()
	m.teamReady[kb] = []Clone{c}
	m.addVM("default", 1)
	budget.Charge(capacity.ClassSandbox, m.readyRes("default"))
	m.teamFilling[ka] = 1 // team a's first clone is being made: a second would pass 3 cores
	m.addVM("default", 1)
	budget.Charge(capacity.ClassSandbox, m.readyRes("default"))
	m.mu.Unlock()

	m.refill(ctx)

	m.mu.Lock()
	readyB, fillingA := len(m.teamReady[kb]), m.teamFilling[ka]
	m.mu.Unlock()
	if readyB != 1 || fillingA != 1 {
		t.Fatalf("after a refill pass short of cores: team b ready %d, team a filling %d; want 1 and 1", readyB, fillingA)
	}
}
