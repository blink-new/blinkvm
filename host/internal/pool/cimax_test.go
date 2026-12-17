package pool

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// capGuest is a fakeGuest whose Destroy can be held, to keep a destroyed VM's VMM teardown in flight.
type capGuest struct {
	*fakeGuest
	destroying chan struct{} // closed when Destroy is first called
	hold       chan struct{} // when non-nil, Destroy waits for it to close
	enterOnce  sync.Once
}

func (g *capGuest) Destroy() error {
	g.enterOnce.Do(func() { close(g.destroying) })
	if g.hold != nil {
		<-g.hold
	}
	return g.fakeGuest.Destroy()
}

// capRuntime restores capGuests; holdRestore keeps every restore in flight until it closes, and holdDestroy keeps
// every guest's Destroy in flight until it closes.
type capRuntime struct {
	mu          sync.Mutex
	calls       int
	guests      []*capGuest
	holdRestore chan struct{}
	holdDestroy chan struct{}
	// ignoreCancel keeps a held restore running after its context is canceled, as a restore past its cancel point does.
	ignoreCancel bool
	// holdGone, when non-nil, keeps every guest's Gone open after Destroy until it closes: a VMM that outlived the
	// kill's bounded wait (vm.Instance.Destroy).
	holdGone chan struct{}
	// lingerFirst, when non-nil, fails the first restore with an error whose VMM lingers until it closes
	// (vm.LingeringError).
	lingerFirst chan struct{}
	returned    int
}

// lingerErr is a failed restore whose VMM is still shutting down (vm.LingeringError).
type lingerErr struct{ gone <-chan struct{} }

func (e *lingerErr) Error() string         { return "restore failed; its VMM is still shutting down" }
func (e *lingerErr) Gone() <-chan struct{} { return e.gone }

func (r *capRuntime) Restore(ctx context.Context, _, _, team string, _ *netslot.Slot) (Guest, error) {
	r.mu.Lock()
	r.calls++
	hold := r.holdRestore
	r.mu.Unlock()
	if hold != nil && r.ignoreCancel {
		<-hold
	} else if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.returned++
	if r.lingerFirst != nil {
		gone := r.lingerFirst
		r.lingerFirst = nil
		return nil, &lingerErr{gone: gone}
	}
	g := &capGuest{
		fakeGuest: &fakeGuest{events: make(chan protocol.Event, 16), exited: make(chan struct{}),
			destroyed: make(chan struct{}), team: team, gone: r.holdGone},
		destroying: make(chan struct{}),
		hold:       r.holdDestroy,
	}
	r.guests = append(r.guests, g)
	return g, nil
}

func (r *capRuntime) restoresReturned() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.returned
}

func (r *capRuntime) restores() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *capRuntime) guest(i int) *capGuest {
	r.mu.Lock()
	defer r.mu.Unlock()
	if i >= len(r.guests) {
		return nil
	}
	return r.guests[i]
}

// newCapManager is a host shared by teams, with room for three VMs of the size by CPU, memory and network slots, and
// a CI VM cap of maxVMs (0: none).
func newCapManager(t *testing.T, maxVMs int, rt Runtime, trusted bool) (*Manager, *sent) {
	t.Helper()
	return newCapManagerWith(t, maxVMs, rt, trusted, nil)
}

// newCapManagerWith is newCapManager with before applied to the manager before it runs.
func newCapManagerWith(t *testing.T, maxVMs int, rt Runtime, trusted bool, before func(*Manager)) (*Manager, *sent) {
	t.Helper()
	s := &sent{}
	slots := []*netslot.Slot{{Index: 1}, {Index: 2}, {Index: 3}}
	cfg := Config{
		MaxVMs:      maxVMs,
		Sizes:       map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:    12,
		CapMemMiB:   1 << 20,
		Shared:      true,
		StartIdle:   time.Hour,
		PrepareIdle: time.Hour,
		IdleGrace:   time.Hour,
	}
	if trusted {
		cfg.Trusted = &Trusted{Accounts: []string{ownA, ownB}, Egress: "open"}
	}
	m := New(cfg, rt, s, slots)
	if before != nil {
		before(m)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		m.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return m, s
}

// releaser returns a channel and its close, safe to call more than once; the close also runs at cleanup (before the
// manager's, which waits for held restores and teardowns), so a failing test never hangs.
func releaser(t *testing.T) (chan struct{}, func()) {
	t.Helper()
	ch := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(ch) }) }
	t.Cleanup(release)
	return ch, release
}

func refusedRunner(s *sent, runnerID int64) bool {
	for _, ev := range eventsOf(s, "failed") {
		if ev.RunnerID == runnerID && ev.Detail == "no room on this host" {
			return true
		}
	}
	return false
}

func hasEvent(s *sent, kind string, runnerID int64) bool {
	for _, ev := range eventsOf(s, kind) {
		if ev.RunnerID == runnerID {
			return true
		}
	}
	return false
}

// ciHeldStates puts the host's first CI VM (team ownA, runner 1) in each state that holds host resources.
var ciHeldStates = []struct {
	name string
	// trusted runs the case on a jailed host keeping ready clones for ownA.
	trusted bool
	setup   func(t *testing.T, m *Manager, s *sent, rt *capRuntime)
}{
	{name: "booting", setup: func(t *testing.T, m *Manager, s *sent, rt *capRuntime) {
		rt.holdRestore, _ = releaser(t)
		m.Deliver(start(ownA, 1))
		waitFor(t, "the first VM restoring", func() bool { return rt.restores() == 1 })
	}},
	{name: "idle", setup: func(t *testing.T, m *Manager, s *sent, rt *capRuntime) {
		m.Deliver(start(ownA, 1))
		waitFor(t, "the first runner online", func() bool { return hasEvent(s, "online", 1) })
	}},
	{name: "busy", setup: func(t *testing.T, m *Manager, s *sent, rt *capRuntime) {
		m.Deliver(start(ownA, 1))
		waitFor(t, "the first runner online", func() bool { return hasEvent(s, "online", 1) })
		rt.guest(0).events <- protocol.Event{Kind: "job", Job: "build"}
		waitFor(t, "the first runner busy", func() bool { return hasEvent(s, "job", 1) })
	}},
	{name: "ending", setup: func(t *testing.T, m *Manager, s *sent, rt *capRuntime) {
		// The job is done but the runner has not exited: its VMM and the team's code still run.
		m.Deliver(start(ownA, 1))
		waitFor(t, "the first runner online", func() bool { return hasEvent(s, "online", 1) })
		rt.guest(0).events <- protocol.Event{Kind: "job", Job: "build"}
		rt.guest(0).events <- protocol.Event{Kind: "done", Job: "build", Result: "succeeded"}
		waitFor(t, "the first job done", func() bool { return hasEvent(s, "done", 1) })
	}},
	{name: "tearing down", setup: func(t *testing.T, m *Manager, s *sent, rt *capRuntime) {
		// The runner exited and the VM was destroyed, but its VMM teardown has not returned.
		rt.holdDestroy, _ = releaser(t)
		m.Deliver(start(ownA, 1))
		waitFor(t, "the first runner online", func() bool { return hasEvent(s, "online", 1) })
		rt.guest(0).events <- protocol.Event{Kind: "exit"}
		waitFor(t, "the first VM's teardown begun", func() bool {
			select {
			case <-rt.guest(0).destroying:
				return true
			default:
				return false
			}
		})
	}},
	{name: "prepared clone", setup: func(t *testing.T, m *Manager, s *sent, rt *capRuntime) {
		m.Deliver(control.Msg{Type: "prepare", ReqID: "p1", PoolKey: ownA + "/app:linux-x64-4cpu", AccountID: ownA,
			Size: "linux-x64-4cpu"})
		waitFor(t, "the prepared clone restoring", func() bool { return rt.restores() == 1 })
	}},
	{name: "ready spare", trusted: true, setup: func(t *testing.T, m *Manager, s *sent, rt *capRuntime) {
		key := "ourorg/*:linux-x64-4cpu"
		m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{key: trustedTarget(ownA)}})
		waitFor(t, "a mint request", func() bool { return len(s.of("mint")) > 0 })
		m.Deliver(control.Msg{Type: "minted", PoolKey: key, Configs: configs(1, 1)})
		waitFor(t, "the ready spare online", func() bool { return hasEvent(s, "online", 1) })
	}},
}

// TestCIMaxVMsRefusesASecondTeamWhileAnyCIVMHoldsTheHost: with ciMaxVms=1 and one CI VM in any state that holds the
// host (booting, idle, busy, ending, tearing down, a prepared clone or a ready spare), a second team's start order is
// refused with the failed "no room on this host" event the controller already answers with the job's own machine,
// and no second VM is restored, though CPU, memory and network slots have room for two more.
func TestCIMaxVMsRefusesASecondTeamWhileAnyCIVMHoldsTheHost(t *testing.T) {
	for _, tc := range ciHeldStates {
		t.Run(tc.name, func(t *testing.T) {
			rt := &capRuntime{}
			m, s := newCapManager(t, 1, rt, tc.trusted)
			tc.setup(t, m, s, rt)
			m.Deliver(start(ownB, 2))
			waitFor(t, "the second team's start refused", func() bool { return refusedRunner(s, 2) })
			if n := rt.restores(); n != 1 {
				t.Fatalf("restores = %d, want 1: a second CI VM was started under ciMaxVms=1", n)
			}
		})
	}
}

// TestCIMaxVMsZeroLeavesAdmissionUnchanged: with no cap (0), the same second start is admitted in every state, as
// before: the count changes nothing on a host without ciMaxVms.
func TestCIMaxVMsZeroLeavesAdmissionUnchanged(t *testing.T) {
	for _, tc := range ciHeldStates {
		if tc.name == "booting" {
			continue // a held restore would hold the second VM too; covered by the other states
		}
		t.Run(tc.name, func(t *testing.T) {
			rt := &capRuntime{}
			m, s := newCapManager(t, 0, rt, tc.trusted)
			tc.setup(t, m, s, rt)
			m.Deliver(start(ownB, 2))
			waitFor(t, "the second VM restored", func() bool { return rt.restores() == 2 })
			if refusedRunner(s, 2) {
				t.Fatal("the second start was refused with no ciMaxVms")
			}
		})
	}
}

// TestCIMaxVMsFreesOnceTheTeardownReturns: a VM destroyed under ciMaxVms=1 holds the cap only until its VMM teardown
// returns; then the next team's start order is admitted, so a refusal never sticks.
func TestCIMaxVMsFreesOnceTheTeardownReturns(t *testing.T) {
	rt := &capRuntime{}
	m, s := newCapManager(t, 1, rt, false)
	var release func()
	rt.holdDestroy, release = releaser(t)
	m.Deliver(start(ownA, 1))
	waitFor(t, "the first runner online", func() bool { return hasEvent(s, "online", 1) })
	rt.guest(0).events <- protocol.Event{Kind: "exit"}
	<-rt.guest(0).destroying
	m.Deliver(start(ownB, 2))
	waitFor(t, "the start refused during teardown", func() bool { return refusedRunner(s, 2) })
	release()
	admittedEventually(t, m, s, rt, ownB, 3)
}

// TestCIMaxVMsCountsAVMDestroyedMidRestoreUntilItsRestoreEnds: a prepared clone canceled while its restore is still in
// flight holds the cap until that restore ends and its guest is destroyed; then the next start is admitted.
func TestCIMaxVMsCountsAVMDestroyedMidRestoreUntilItsRestoreEnds(t *testing.T) {
	rt := &capRuntime{ignoreCancel: true}
	m, s := newCapManager(t, 1, rt, false)
	var release func()
	rt.holdRestore, release = releaser(t)
	m.Deliver(control.Msg{Type: "prepare", ReqID: "p1", PoolKey: ownA + "/app:linux-x64-4cpu", AccountID: ownA,
		Size: "linux-x64-4cpu"})
	waitFor(t, "the prepared clone restoring", func() bool { return rt.restores() == 1 })
	m.Deliver(control.Msg{Type: "cancel-prepare", ReqID: "p1", AccountID: ownA})
	m.Deliver(start(ownB, 2))
	waitFor(t, "the start refused while the canceled clone still restores", func() bool { return refusedRunner(s, 2) })
	release()
	waitFor(t, "the restored clone destroyed", func() bool {
		g := rt.guest(0)
		return g != nil && g.isDestroyed()
	})
	admittedEventually(t, m, s, rt, ownB, 3)
}

// refusedThroughout delivers start orders for team, one at a time, for d, and fails the test if any is admitted (rt
// restores again): the window a capped host must hold stays closed however the manager's updates and orders interleave.
func refusedThroughout(t *testing.T, m *Manager, s *sent, rt *capRuntime, team string, firstID int64, d time.Duration) int64 {
	t.Helper()
	before := rt.restores()
	id := firstID
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		m.Deliver(start(team, id))
		waitFor(t, "an answer to the start", func() bool { return refusedRunner(s, id) || rt.restores() > before })
		if rt.restores() > before {
			t.Fatalf("start %d was admitted while the first VM's VMM was not gone: a capped host held two CI VMs", id)
		}
		id++
	}
	return id
}

// admittedEventually delivers start orders for team, one at a time, until one is admitted (rt restores again).
func admittedEventually(t *testing.T, m *Manager, s *sent, rt *capRuntime, team string, firstID int64) {
	t.Helper()
	before := rt.restores()
	id := firstID
	m.Deliver(start(team, id))
	waitFor(t, "a start admitted once the first VM's VMM is gone", func() bool {
		if rt.restores() > before {
			return true
		}
		if refusedRunner(s, id) {
			id++
			m.Deliver(start(team, id))
		}
		return false
	})
}

// TestCIMaxVMsHoldsUntilTheVMMIsGone (review P1, pool.go:2079): a VM whose Destroy returned while its VMM outlived the
// kill's bounded wait (Gone still open) still counts under ciMaxVms=1; the next team is admitted only once Gone closes.
func TestCIMaxVMsHoldsUntilTheVMMIsGone(t *testing.T) {
	rt := &capRuntime{}
	var releaseGone func()
	m, s := newCapManagerWith(t, 1, rt, false, func(*Manager) { rt.holdGone, releaseGone = releaser(t) })
	t.Cleanup(releaseGone) // before the manager's own cleanup
	m.Deliver(start(ownA, 1))
	waitFor(t, "the first runner online", func() bool { return hasEvent(s, "online", 1) })
	rt.guest(0).events <- protocol.Event{Kind: "exit"}
	// The exit event goes out after Destroy returned and the slot came back: the window the finding names.
	waitFor(t, "the first VM's exit reported", func() bool { return hasEvent(s, "exit", 1) })
	if !rt.guest(0).isDestroyed() {
		t.Fatal("the first VM was not destroyed")
	}
	next := refusedThroughout(t, m, s, rt, ownB, 2, 300*time.Millisecond)
	releaseGone()
	admittedEventually(t, m, s, rt, ownB, next)
}

// TestCIMaxVMsHoldsAFailedRestoresLingeringVMM (review P1, pool.go:1284, ordinary failure): a restore that failed after
// its VMM started (vm.LingeringError, Gone still open) still counts under ciMaxVms=1 until Gone closes.
func TestCIMaxVMsHoldsAFailedRestoresLingeringVMM(t *testing.T) {
	rt := &capRuntime{}
	var releaseGone func()
	m, s := newCapManagerWith(t, 1, rt, false, func(*Manager) { rt.lingerFirst, releaseGone = releaser(t) })
	t.Cleanup(releaseGone)
	m.Deliver(start(ownA, 1))
	waitFor(t, "the first restore failed", func() bool { return hasEvent(s, "failed", 1) })
	next := refusedThroughout(t, m, s, rt, ownB, 2, 300*time.Millisecond)
	releaseGone()
	admittedEventually(t, m, s, rt, ownB, next)
}

// TestCIMaxVMsHoldsACanceledRestoresLingeringVMM (review P1, pool.go:1284, cancel): a prepared clone canceled during its
// restore, whose restore then fails with its VMM still shutting down (vm.LingeringError), still counts under
// ciMaxVms=1 until Gone closes.
func TestCIMaxVMsHoldsACanceledRestoresLingeringVMM(t *testing.T) {
	rt := &capRuntime{ignoreCancel: true}
	var releaseRestore, releaseGone func()
	m, s := newCapManagerWith(t, 1, rt, false, func(*Manager) {
		rt.holdRestore, releaseRestore = releaser(t)
		rt.lingerFirst, releaseGone = releaser(t)
	})
	t.Cleanup(releaseRestore)
	t.Cleanup(releaseGone)
	m.Deliver(control.Msg{Type: "prepare", ReqID: "p1", PoolKey: ownA + "/app:linux-x64-4cpu", AccountID: ownA,
		Size: "linux-x64-4cpu"})
	waitFor(t, "the prepared clone restoring", func() bool { return rt.restores() == 1 })
	m.Deliver(control.Msg{Type: "cancel-prepare", ReqID: "p1", AccountID: ownA})
	m.Deliver(start(ownB, 2))
	waitFor(t, "the start refused while the canceled clone still restores", func() bool { return refusedRunner(s, 2) })
	releaseRestore()
	waitFor(t, "the canceled clone's restore failed", func() bool { return rt.restoresReturned() == 1 })
	next := refusedThroughout(t, m, s, rt, ownB, 3, 300*time.Millisecond)
	releaseGone()
	admittedEventually(t, m, s, rt, ownB, next)
}
