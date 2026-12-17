package sbx

import (
	"context"
	"errors"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

// Issue 746: a local sandbox's wake on a host whose sandbox vCPUs are all taken shares the CPU (up to
// WakeCPUOvercommit times the cap) rather than fail, while a create keeps the cap and memory stays bounded for both.
func TestWakeTakesVCPUsPastTheCapUpToItsFactorAndCreatesKeepTheCap(t *testing.T) {
	ctx := context.Background()
	run := func(factor float64) (*Manager, *capacity.Budget) {
		budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 4, MemMiB: 8000}})
		m := New(&hardeningRuntime{root: t.TempDir()}, Options{
			Max: 16, Idle: -1, Budget: budget, WakeCPUOvercommit: factor,
			Sizes: map[string]Size{"default": {VCPUs: 2, MemMiB: 400}},
		}, "h1")
		// Running sandboxes hold every vCPU of the cap; memory has room.
		budget.TryReserve(capacity.ClassSandbox, capacity.Resources{VCPUs: 4})
		return m, budget
	}
	m, budget := run(0) // the default, 2
	if err := m.reserve(ctx, "t1", "default", nil, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a create past the cap: %v, want host full", err)
	}
	for _, id := range []string{"sbx_w1", "sbx_w2"} {
		if err := m.reserve(ctx, "t1", "default", &sandbox{id: id}, 0); err != nil {
			t.Fatalf("wake %s: %v", id, err)
		}
	}
	if got := budget.Used(capacity.ClassSandbox).VCPUs; got != 8 {
		t.Fatalf("vCPUs held = %d, want 8 (twice the cap)", got)
	}
	// Twice the cap is all a wake may take.
	if err := m.reserve(ctx, "t1", "default", &sandbox{id: "sbx_w3"}, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a wake past twice the cap: %v, want host full", err)
	}
	if got := m.Memory().WakesOverVcpuCap; got != 2 {
		t.Fatalf("wakesOverVcpuCap = %d, want 2", got)
	}
	// A create on a host past its cap is refused: the cap holds for creates.
	if err := m.reserve(ctx, "t1", "default", nil, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a create on a host past its cap: %v, want host full", err)
	}
	// 1: no wake past the cap.
	m1, _ := run(1)
	if err := m1.reserve(ctx, "t1", "default", &sandbox{id: "sbx_w1"}, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a wake with factor 1: %v, want host full", err)
	}
	if got := m1.Memory().WakesOverVcpuCap; got != 0 {
		t.Fatalf("wakesOverVcpuCap = %d, want 0", got)
	}
	// Memory stays bounded for a wake: a sandbox bigger than the memory left is refused.
	mm := New(&hardeningRuntime{root: t.TempDir()}, Options{
		Max: 16, Idle: -1, Budget: capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 4, MemMiB: 300}}),
		Sizes: map[string]Size{"default": {VCPUs: 2, MemMiB: 400}},
	}, "h1")
	if err := mm.reserve(ctx, "t1", "default", &sandbox{id: "sbx_w1"}, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a wake past the memory: %v, want host full", err)
	}
	// A nested host's VMs may hold only VMVCPULimit vCPUs, and past 90% of it every warm sandbox moves to local: 7 here
	// (90%: 6) leaves one 2-vCPU wake past the cap of 4.
	mn := New(&hardeningRuntime{root: t.TempDir()}, Options{
		Max: 16, Idle: -1, VMVCPULimit: 7,
		Budget: capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 4, MemMiB: 8000}}),
		Sizes:  map[string]Size{"default": {VCPUs: 2, MemMiB: 400}},
	}, "h1")
	mn.o.Budget.TryReserve(capacity.ClassSandbox, capacity.Resources{VCPUs: 4})
	if err := mn.reserve(ctx, "t1", "default", &sandbox{id: "sbx_w1"}, 0); err != nil {
		t.Fatalf("a wake within the VM limit: %v", err)
	}
	if err := mn.reserve(ctx, "t1", "default", &sandbox{id: "sbx_w2"}, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a wake past the VM limit: %v, want host full", err)
	}
}

// On a host that runs CI beside sandboxes, CI's vCPU floor is its own: a wake gets no room past the cap there.
func TestWakeTakesNoVCPUsFromCIsFloor(t *testing.T) {
	ctx := context.Background()
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap:          capacity.Resources{VCPUs: 8, MemMiB: 8000},
		FloorCI:      capacity.Resources{VCPUs: 4},
		FloorSandbox: capacity.Resources{VCPUs: 2},
	})
	m := New(&hardeningRuntime{root: t.TempDir()}, Options{
		Max: 16, Idle: -1, Budget: budget, Sizes: map[string]Size{"default": {VCPUs: 2, MemMiB: 400}},
	}, "h1")
	// Sandboxes hold all they may (the cap less CI's unused floor).
	if c, _, _ := budget.TryReserve(capacity.ClassSandbox, capacity.Resources{VCPUs: 4}); !c {
		t.Fatal("setup")
	}
	if err := m.reserve(ctx, "t1", "default", &sandbox{id: "sbx_w1"}, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a wake into CI's floor: %v, want host full", err)
	}
	if c, _, _ := budget.TryReserve(capacity.ClassCI, capacity.Resources{VCPUs: 4}); !c {
		t.Fatal("CI lost its floor")
	}
	if got := m.Memory().WakesOverVcpuCap; got != 0 {
		t.Fatalf("wakesOverVcpuCap = %d, want 0", got)
	}
}

// On a mixed host the manager counts no extra room either: a wake that cannot fit moves no warm sandbox for vCPUs the
// Budget would never give it (review of #881).
func TestWakeOnAMixedHostMovesNoWarmSandboxForRoomItWouldNotGet(t *testing.T) {
	ctx := context.Background()
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap:          capacity.Resources{VCPUs: 8, MemMiB: 8000},
		FloorCI:      capacity.Resources{VCPUs: 4},
		FloorSandbox: capacity.Resources{VCPUs: 2},
	})
	warmClone := &hardeningClone{root: t.TempDir()}
	rt := &hardeningRuntime{
		root:      warmClone.root,
		nextClone: func(team, template, id string) *hardeningClone { warmClone.id = id; return warmClone },
	}
	m := New(rt, Options{
		Max: 8, Idle: -1, Budget: budget,
		Sizes: map[string]Size{"default": {VCPUs: 2, MemMiB: 300}, "big": {VCPUs: 4, MemMiB: 300}},
	}, "h1")
	o := Owner{Team: "100001", Session: "s"}
	cr, err := m.Create(ctx, o, "default", true)
	if err != nil {
		t.Fatal(err)
	}
	s := m.live[cr.ID]
	s.mu.Lock()
	s.idle.state = StateWarm
	m.syncMovable(s)
	s.mu.Unlock()
	// Sandboxes hold all they may (8 less CI's unused floor of 4): moving the warm one frees 2 of the 4 a wake needs.
	if c, _, _ := budget.TryReserve(capacity.ClassSandbox, capacity.Resources{VCPUs: 2}); !c {
		t.Fatal("setup")
	}
	if err := m.reserve(ctx, o.Team, "big", &sandbox{id: "sbx_w"}, 0); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a wake that cannot fit: %v, want host full", err)
	}
	if n := warmClone.toLocalN.Load(); n != 0 {
		t.Fatalf("the warm sandbox moved to local %d time(s) for room the wake could not get", n)
	}
}
