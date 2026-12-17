package pool

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/netslot"
)

// A jailed pool host for our own accounts (pull request 410): their pools refill ahead, each account
// in its own trust domain; every other account is refused, whatever the controller's messages say.

const ownA, ownB, customer = "1001", "1002", "2001"

func newTrustedManager(t *testing.T) (*Manager, *sent, *fakeRuntime, context.CancelFunc) {
	t.Helper()
	return newTrustedManagerShared(t, false)
}

// newTrustedManagerShared also takes customers' start orders when shared is set.
func newTrustedManagerShared(t *testing.T, shared bool) (*Manager, *sent, *fakeRuntime, context.CancelFunc) {
	t.Helper()
	s := &sent{}
	rt := &fakeRuntime{}
	slots := make([]*netslot.Slot, 8)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	m := New(Config{
		Sizes:      map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:   28,
		CapMemMiB:  1 << 20,
		IdleGrace:  50 * time.Millisecond,
		StockSpare: 1,
		StartIdle:  60 * time.Millisecond,
		Trusted:    &Trusted{Accounts: []string{ownA, ownB}, Egress: "open"},
		Shared:     shared,
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	go m.Run(ctx)
	return m, s, rt, cancel
}

func trustedTarget(account string) control.Target {
	return control.Target{Size: "linux-x64-4cpu", Idle: 1, AccountID: account, Domain: account, Egress: "open"}
}

func TestATrustedPoolRefillsAheadUnderItsAccountID(t *testing.T) {
	m, s, rt, cancel := newTrustedManager(t)
	defer cancel()
	key := "ourorg/*:linux-x64-4cpu"
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{key: trustedTarget(ownA)}})
	waitFor(t, "a mint request", func() bool { return len(s.of("mint")) > 0 })
	m.Deliver(control.Msg{Type: "minted", PoolKey: key, Configs: configs(2, 100)})
	waitFor(t, "one runner", func() bool { return len(rt.all()) == 1 })
	if got := rt.all()[0].team; got != ownA {
		t.Fatalf("the VM was launched for %q, want the account id %s, never the pool key's login", got, ownA)
	}
	waitFor(t, "an online event naming the domain and the account", func() bool {
		for _, e := range eventsOf(s, "online") {
			if e.Team == ownA && e.AccountID == ownA {
				return true
			}
		}
		return false
	})
}

func TestATrustedHostRefusesOtherAccountsAndDisagreeingTargets(t *testing.T) {
	m, s, rt, cancel := newTrustedManager(t)
	defer cancel()
	bad := map[string]control.Target{
		"cust/*:linux-x64-4cpu":  trustedTarget(customer),                                              // not on the list
		"login/*:linux-x64-4cpu": {Size: "linux-x64-4cpu", Idle: 1},                                    // no account id
		"dom/*:linux-x64-4cpu":   {Size: "linux-x64-4cpu", Idle: 1, AccountID: ownA, Domain: "other"},  // another domain
		"egr/*:linux-x64-4cpu":   {Size: "linux-x64-4cpu", Idle: 1, AccountID: ownB, Egress: "hosted"}, // other egress
	}
	m.Deliver(control.Msg{Type: "targets", Targets: bad})
	// Registrations sent ahead for a pool it refused are reported killed, so the controller deletes them.
	m.Deliver(control.Msg{Type: "minted", PoolKey: "cust/*:linux-x64-4cpu", Configs: configs(1, 300)})
	m.Deliver(control.Msg{Type: "spawn", PoolKey: "cust/*:linux-x64-4cpu", Count: 1, Configs: configs(1, 301)})
	waitFor(t, "both registrations reported killed", func() bool {
		n := 0
		for _, e := range eventsOf(s, "killed") {
			if e.RunnerID == 300 || e.RunnerID == 301 {
				n++
			}
		}
		return n == 2
	})
	time.Sleep(60 * time.Millisecond)
	if n := len(rt.all()); n != 0 {
		t.Fatalf("started %d VMs for refused pools", n)
	}
	if n := len(s.of("mint")); n != 0 {
		t.Fatalf("asked for %d registrations for refused pools", n)
	}
}

func TestATrustedHostStartsOnlyItsAccountsJobs(t *testing.T) {
	m, s, rt, cancel := newTrustedManager(t)
	defer cancel()
	order := start(customer, 7)
	order.AccountID = customer
	m.Deliver(order)
	waitFor(t, "a failed event for the customer", func() bool {
		for _, e := range eventsOf(s, "failed") {
			if e.RunnerID == 7 {
				return true
			}
		}
		return false
	})
	ours := start(ownB, 8)
	ours.AccountID = ownB
	m.Deliver(ours)
	waitFor(t, "our account's VM", func() bool { return len(rt.all()) == 1 })
	if got := rt.all()[0].team; got != ownB {
		t.Fatalf("the hand-over VM was launched for %q, want %s", got, ownB)
	}
}

func TestRetireTeamOnATrustedHostEndsOnlyThatAccount(t *testing.T) {
	m, _, rt, cancel := newTrustedManager(t)
	defer cancel()
	for i, acct := range []string{ownA, ownB} {
		o := start(acct, int64(10+i))
		o.AccountID = acct
		m.Deliver(o)
	}
	waitFor(t, "two VMs", func() bool { return len(rt.all()) == 2 })
	m.Deliver(control.Msg{Type: "retire-team", Team: ownA})
	waitFor(t, "account A's VM destroyed", func() bool {
		for _, g := range rt.all() {
			if g.team == ownA && !g.isDestroyed() {
				return false
			}
		}
		return true
	})
	for _, g := range rt.all() {
		if g.team == ownB && g.isDestroyed() {
			t.Fatal("retiring account A destroyed account B's VM")
		}
	}
}

func TestAssignedLeavesATrustedPoolsReadyClones(t *testing.T) {
	m, s, rt, cancel := newTrustedManagerShared(t, true) // a host that also takes customers' start orders
	defer cancel()
	key := "ourorg/*:linux-x64-4cpu"
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{key: trustedTarget(ownA)}})
	waitFor(t, "a mint request", func() bool { return len(s.of("mint")) > 0 })
	m.Deliver(control.Msg{Type: "minted", PoolKey: key, Configs: configs(1, 500)})
	waitFor(t, "a ready clone", func() bool { return len(rt.all()) == 1 })
	m.Deliver(control.Msg{Type: "assigned", RunnerIDs: nil})
	time.Sleep(60 * time.Millisecond)
	if rt.all()[0].isDestroyed() {
		t.Fatal("an empty assigned list destroyed a trusted pool's ready clone")
	}
}

func TestATrustedHostEndsAStartOrderVMTheControllerNeverAssigned(t *testing.T) {
	m, s, rt, cancel := newTrustedManager(t)
	defer cancel()
	o := start(ownA, 600)
	o.AccountID = ownA
	m.Deliver(o)
	waitFor(t, "the start order's VM", func() bool { return len(rt.all()) == 1 })
	m.Deliver(control.Msg{Type: "assigned", RunnerIDs: []int64{999}})
	waitFor(t, "the unassigned VM destroyed and audited", func() bool {
		return rt.all()[0].isDestroyed() && len(eventsOf(s, "unassigned")) == 1
	})
}

func (g *fakeGuest) isDestroyed() bool {
	select {
	case <-g.destroyed:
		return true
	default:
		return false
	}
}

type jailedFakeChild struct {
	cgroup    string
	destroyed chan struct{}
	once      sync.Once
}

func (c *jailedFakeChild) Destroy() error {
	c.once.Do(func() { close(c.destroyed) })
	return nil
}

func (c *jailedFakeChild) MeterTarget() (string, int, string) { return c.cgroup, 0, "" }

func TestTrustedHostAllowsFanoutWithLimitsMeteringAndParentTeardown(t *testing.T) {
	s := &sent{}
	rt := &fakeRuntime{}
	slots := make([]*netslot.Slot, 8)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	fan := &fakeFanout{}
	var diskLimit atomic.Int64
	diskLimit.Store(8)
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:  16,
		CapMemMiB: 32768,
		Trusted:   &Trusted{Accounts: []string{ownA, ownB}, Egress: "open"},
		Fanout:    fan,
	}, rt, s, slots)
	m.FitChildren = func(_, _ string, want int) int { return min(want, int(diskLimit.Load())) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	oA := start(ownA, 701)
	oA.PoolKey, oA.AccountID = "org-a/*:linux-x64-4cpu", ownA
	oB := start(ownB, 702)
	oB.PoolKey, oB.AccountID = "org-b/*:linux-x64-4cpu", ownB
	m.Deliver(oA)
	m.Deliver(oB)
	waitFor(t, "both trusted VMs registered with fan-out", func() bool {
		fan.mu.Lock()
		defer fan.mu.Unlock()
		return len(fan.lenders) == 2
	})
	var parentA, parentB *fakeGuest
	for _, g := range rt.all() {
		if g.team == ownA {
			parentA = g
		} else if g.team == ownB {
			parentB = g
		}
	}
	fan.mu.Lock()
	lA := fan.lenders["vm1"]
	fan.mu.Unlock()
	if lA == nil {
		t.Fatalf("missing lender for vm1: %v", fan.lenders)
	}

	// Host holds 16 vCPUs / 32768 MiB; parents A and B hold 8 vCPUs / 16384 MiB, leaving room for 2 children.
	got, err := lA.Grant(ctx, 4)
	if err != nil || len(got) != 2 {
		t.Fatalf("Grant(4) = %d slots, %v; want 2", len(got), err)
	}
	if more, merr := lA.Grant(ctx, 2); merr != nil || len(more) != 0 {
		t.Fatalf("full host Grant(2) = %d slots, %v; want 0, nil", len(more), merr)
	}
	waitFor(t, "state report reflects zero free capacity", func() bool {
		states := s.of("state")
		return len(states) > 0 && states[len(states)-1].FreeVCPUs == 0 && states[len(states)-1].FreeMemMiB == 0
	})

	// Register a jailed child and confirm cgroup-only metering under ownA plus pool Busy reporting.
	const cg = "/sys/fs/cgroup/odr/d810000/vm3001"
	ch := &jailedFakeChild{cgroup: cg, destroyed: make(chan struct{})}
	lA.Child("vm1-f1-1", ch)
	waitFor(t, "child metered by jailed cgroup under parent team and counted busy", func() bool {
		metered := false
		for _, v := range m.VMs() {
			if v.ID == "vm1-f1-1" && v.Team == ownA && v.Cgroup == cg && v.PID == 0 && v.Tap == "" && v.VCPUs == 4 && v.MemMiB == 8192 {
				metered = true
				break
			}
		}
		states := s.of("state")
		return metered && len(states) > 0 && states[len(states)-1].Pools["org-a/*:linux-x64-4cpu"].Busy >= 1
	})

	// Return slots and confirm FitChildren caps grants when disk headroom holds only 1 child.
	lA.Return(got)
	diskLimit.Store(1)
	capped, err := lA.Grant(ctx, 4)
	if err != nil || len(capped) != 1 {
		t.Fatalf("disk-capped Grant(4) = %d slots, %v; want 1", len(capped), err)
	}
	lA.Return(capped)

	// Sudden parent VMM death (closing exited and events) destroys parent A's child and leaves parent B untouched.
	parentA.exitOnce.Do(func() { close(parentA.exited) })
	close(parentA.events)
	select {
	case <-ch.destroyed:
	case <-time.After(3 * time.Second):
		t.Fatal("jailed fan-out child outlived killed parent")
	}
	if parentB.isDestroyed() {
		t.Fatal("tearing down account A destroyed account B's VM")
	}
}

func TestSharedCustomerHostRefusesFanoutWithErrNoFanout(t *testing.T) {
	s := &sent{}
	rt := &fakeRuntime{}
	fan := &fakeFanout{}
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:  16,
		CapMemMiB: 32768,
		Shared:    true,
		Fanout:    fan,
	}, rt, s, []*netslot.Slot{{Index: 1}, {Index: 2}, {Index: 3}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	order := start(customer, 801)
	order.AccountID = customer
	m.Deliver(order)
	waitFor(t, "customer VM restored", func() bool { return len(rt.all()) == 1 })
	time.Sleep(50 * time.Millisecond)
	fan.mu.Lock()
	watched := len(fan.lenders)
	fan.mu.Unlock()
	if watched != 0 {
		t.Fatalf("shared customer host watched %d VMs for fan-out, want 0", watched)
	}
	l := &lender{m: m, parent: "vm1", size: "linux-x64-4cpu"}
	slots, err := l.Grant(ctx, 2)
	if !errors.Is(err, ErrNoFanout) || len(slots) != 0 {
		t.Fatalf("shared host Grant(2) = (%d slots, %v), want (0, ErrNoFanout)", len(slots), err)
	}
}

func TestDiskBudgetRoomRespectsReserveAndCustomerTaken(t *testing.T) {
	const gib = 1 << 30
	b := NewDiskBudget(50 * gib)
	b.MeasureWith(func() (int64, error) { return 50 * gib, nil })
	if got, want := b.Room(true), int64(40*gib); got != want {
		t.Fatalf("trusted Room = %d, want %d", got, want)
	}
	if !b.Take(15 * gib) {
		t.Fatal("Take(15 GiB) failed")
	}
	if got, want := b.Room(true), int64(25*gib); got != want {
		t.Fatalf("trusted Room after customer Take = %d, want %d", got, want)
	}
	if got, want := b.Room(false), int64(25*gib); got != want {
		t.Fatalf("customer Room after Take = %d, want %d", got, want)
	}
}

type blockingWatchFanout struct {
	started chan Lender
	release chan struct{}
	onExit  func(Lender)
}

func (f *blockingWatchFanout) Watch(ctx context.Context, _ Guest, _, _ string, l Lender) {
	f.started <- l
	<-ctx.Done()
	<-f.release
	if f.onExit != nil {
		f.onExit(l)
	}
}

func TestManagerShutdownWaitsForWatchersAndDoesNotBlockLenderOnFullUpdates(t *testing.T) {
	inFlightChild := &jailedFakeChild{cgroup: "/sys/fs/cgroup/odr/d1/c1", destroyed: make(chan struct{})}
	lateChild := &jailedFakeChild{cgroup: "/sys/fs/cgroup/odr/d1/c2", destroyed: make(chan struct{})}
	fan := &blockingWatchFanout{
		started: make(chan Lender, 1),
		release: make(chan struct{}),
		onExit: func(l Lender) {
			l.Child("vm1-c1", inFlightChild)
			l.ChildGone("vm1-c1")
			l.Return(nil)
		},
	}
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:  16,
		CapMemMiB: 32768,
		Trusted:   &Trusted{Accounts: []string{ownA}, Egress: "open"},
		Fanout:    fan,
	}, &fakeRuntime{}, &sent{}, []*netslot.Slot{{Index: 1}, {Index: 2}})
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		m.Run(ctx)
	}()
	o := start(ownA, 901)
	o.AccountID = ownA
	m.Deliver(o)
	var l Lender
	select {
	case l = <-fan.started:
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not start")
	}

	cancel()
	select {
	case <-runDone:
		t.Fatal("Manager.Run returned before in-flight Fanout.Watch exited")
	case <-time.After(50 * time.Millisecond):
	}
	// Fill m.updates before unblocking the watcher so shutdown must drain instead of deadlocking.
	for fill := true; fill; {
		select {
		case m.updates <- update{kind: "log"}:
		default:
			fill = false
		}
	}
	close(fan.release)
	select {
	case <-runDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Manager.Run deadlocked waiting for watcher during shutdown")
	}
	select {
	case <-inFlightChild.destroyed:
	default:
		t.Fatal("in-flight child registered during shutdown was not destroyed")
	}

	// Refill m.updates after shutdown and confirm lender calls exit immediately and destroy a late child.
	for fill := true; fill; {
		select {
		case m.updates <- update{kind: "log"}:
		default:
			fill = false
		}
	}
	postDone := make(chan struct{})
	go func() {
		defer close(postDone)
		l.Child("vm1-c2", lateChild)
		l.ChildGone("vm1-c2")
		l.Return(nil)
	}()
	select {
	case <-postDone:
	case <-time.After(3 * time.Second):
		t.Fatal("lender update blocked after Manager.Run shutdown with full updates channel")
	}
	select {
	case <-lateChild.destroyed:
	default:
		t.Fatal("late child passed to lender.Child after shutdown was not destroyed")
	}
}
