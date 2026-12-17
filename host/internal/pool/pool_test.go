package pool

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/sbx"
)

type sent struct {
	mu   sync.Mutex
	msgs []control.Msg
}

func (s *sent) Send(_ context.Context, m control.Msg) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.msgs = append(s.msgs, m)
	return nil
}

func (s *sent) of(kind string) []control.Msg {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []control.Msg
	for _, m := range s.msgs {
		if m.Type == kind {
			out = append(out, m)
		}
	}
	return out
}

// fakeGuest comes online at once and takes a job when told to.
type fakeGuest struct {
	events    chan protocol.Event
	exited    chan struct{}
	gone      chan struct{} // when non-nil, stays open after Destroy until closed to simulate lingering VM teardown
	destroyed chan struct{}
	once      sync.Once
	exitOnce  sync.Once
	started   protocol.Request
	team      string
	// stops counts StopRunner calls; stopExit has the runner exit on one, as Runner.Listener does on Ctrl-C.
	stops    atomic.Int32
	stopExit bool
}

func (g *fakeGuest) StopRunner(context.Context) error {
	g.stops.Add(1)
	if g.stopExit {
		g.events <- protocol.Event{Kind: "exit"}
	}
	return nil
}

func (g *fakeGuest) Start(req protocol.Request) (<-chan protocol.Event, error) {
	g.started = req
	g.events <- protocol.Event{Kind: "started"}
	g.events <- protocol.Event{Kind: "online"}
	return g.events, nil
}

func (g *fakeGuest) Destroy() error {
	g.once.Do(func() { close(g.destroyed) })
	g.exitOnce.Do(func() { close(g.exited) })
	return nil
}

// crash ends the VMM on its own: the guest's events stop and the process exits, with no "done" and no "exit".
func (g *fakeGuest) crash() {
	close(g.events)
	g.exitOnce.Do(func() { close(g.exited) })
}

func (g *fakeGuest) ExitReason() string {
	select {
	case <-g.exited:
		return "exit status 1: Unexpected exit reason on vcpu run: KVM_EXIT_FAIL_ENTRY"
	default:
		return ""
	}
}
func (g *fakeGuest) Exited() <-chan struct{} { return g.exited }

func (g *fakeGuest) Gone() <-chan struct{} {
	if g.gone != nil {
		return g.gone
	}
	return g.exited
}

func (g *fakeGuest) MeterTarget() (string, int, string) {
	return "/sys/fs/cgroup/odr/d" + g.team + "/vm1", 4242, "tap-" + g.team
}

type fakeRuntime struct {
	mu     sync.Mutex
	guests []*fakeGuest
	// refuse makes the next restores fail (a shared host's disk with no quota left).
	refuse error
	// holdGone leaves each guest's Gone() channel open until the test closes it.
	holdGone bool
	// stopExit has each guest's runner exit when told to stop.
	stopExit bool
}

func (r *fakeRuntime) Restore(_ context.Context, _, _, team string, _ *netslot.Slot) (Guest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refuse != nil {
		return nil, r.refuse
	}
	g := &fakeGuest{events: make(chan protocol.Event, 16), exited: make(chan struct{}), destroyed: make(chan struct{}), team: team, stopExit: r.stopExit}
	if r.holdGone {
		g.gone = make(chan struct{})
	}
	r.guests = append(r.guests, g)
	return g, nil
}

func (r *fakeRuntime) all() []*fakeGuest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*fakeGuest(nil), r.guests...)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

const pk = "acme/*:linux-x64-4cpu"

func newManager(t *testing.T, capVCPUs int) (*Manager, *sent, *fakeRuntime, context.CancelFunc) {
	t.Helper()
	s := &sent{}
	rt := &fakeRuntime{}
	slots := make([]*netslot.Slot, 8)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	m := New(Config{
		Sizes:      map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:   capVCPUs,
		CapMemMiB:  1 << 20,
		IdleGrace:  50 * time.Millisecond,
		StockSpare: 1,
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	go m.Run(ctx)
	return m, s, rt, cancel
}

func configs(n int, first int64) []control.JitConfig {
	out := make([]control.JitConfig, n)
	for i := range out {
		out[i] = control.JitConfig{RunnerID: first + int64(i), RunnerName: "r", Encoded: "cfg"}
	}
	return out
}

func TestFillsTargetFromMintedStockAndAsksAhead(t *testing.T) {
	m, s, rt, cancel := newManager(t, 28)
	defer cancel()
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{pk: {Size: "linux-x64-4cpu", Idle: 2}}})
	waitFor(t, "a mint request", func() bool { return len(s.of("mint")) > 0 })
	if got := s.of("mint")[0]; got.PoolKey != pk || got.Count != 3 {
		t.Fatalf("mint = %+v, want 3 configurations (2 to start, 1 spare) for %s", got, pk)
	}
	m.Deliver(control.Msg{Type: "minted", PoolKey: pk, Configs: configs(3, 100)})
	waitFor(t, "two runners", func() bool { return len(rt.all()) == 2 })
	waitFor(t, "an online event", func() bool {
		for _, e := range s.of("event") {
			for _, ev := range e.Events {
				if ev.Kind == "online" {
					return true
				}
			}
		}
		return false
	})
	time.Sleep(50 * time.Millisecond)
	if n := len(rt.all()); n != 2 {
		t.Fatalf("started %d runners, want exactly the target of 2", n)
	}
}

// A refused mint is not asked for again on the next pass: the pool waits out its answer window first, so a refusal
// that stands (a budget, a policy, the GitHub floor) costs the controller one request per pool every 15 s.
func TestARefusedMintIsAskedAgainOnlyAfterTheAnswerWindow(t *testing.T) {
	m, s, _, cancel := newManager(t, 28)
	defer cancel()
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{pk: {Size: "linux-x64-4cpu", Idle: 2}}})
	waitFor(t, "a mint request", func() bool { return len(s.of("mint")) == 1 })
	m.Deliver(control.Msg{Type: "minted", PoolKey: pk, Error: "GitHub budget: under the reserve"})
	time.Sleep(700 * time.Millisecond) // several reconcile passes
	if n := len(s.of("mint")); n != 1 {
		t.Fatalf("asked %d times within 700 ms of a refusal, want 1 until the answer window passes", n)
	}
}

func TestRefillsWhenARunnerTakesAJobAndRespectsCapacity(t *testing.T) {
	m, s, rt, cancel := newManager(t, 8) // room for two 4-vCPU VMs
	defer cancel()
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{pk: {Size: "linux-x64-4cpu", Idle: 2}}})
	m.Deliver(control.Msg{Type: "minted", PoolKey: pk, Configs: configs(4, 100)})
	waitFor(t, "two runners", func() bool { return len(rt.all()) == 2 })
	// Both online (their Start has returned), so the test may use their event channels.
	waitFor(t, "both online", func() bool {
		n := 0
		for _, e := range s.of("event") {
			for _, ev := range e.Events {
				if ev.Kind == "online" {
					n++
				}
			}
		}
		return n == 2
	})
	// One runner takes a job: it is busy, so the pool is one idle short, but the host is full.
	rt.all()[0].events <- protocol.Event{Kind: "job", Job: "build"}
	time.Sleep(100 * time.Millisecond)
	if n := len(rt.all()); n != 2 {
		t.Fatalf("started %d runners on a full host, want 2", n)
	}
	// The job ends and the VM goes away: its capacity comes back and the pool refills.
	g := rt.all()[0]
	g.events <- protocol.Event{Kind: "done", Job: "build", Result: "Succeeded"}
	g.events <- protocol.Event{Kind: "exit"}
	close(g.events)
	_ = g.Destroy()
	waitFor(t, "a replacement runner", func() bool { return len(rt.all()) == 3 })
	if n := len(eventsOf(s, "died")); n != 0 {
		t.Fatalf("a VM that finished its job was reported dead %d times", n)
	}
}

// eventsOf is every runner event of one kind the host sent.
func eventsOf(s *sent, kind string) []control.RunnerEvent {
	var out []control.RunnerEvent
	for _, e := range s.of("event") {
		for _, ev := range e.Events {
			if ev.Kind == kind {
				out = append(out, ev)
			}
		}
	}
	return out
}

func TestAVMThatDiesUnderItsJobIsReported(t *testing.T) {
	m, s, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	m.Deliver(start("1001", 7))
	waitFor(t, "one VM", func() bool { return len(rt.all()) == 1 })
	waitFor(t, "the runner online", func() bool { return len(eventsOf(s, "online")) == 1 })
	g := rt.all()[0]
	g.events <- protocol.Event{Kind: "job", Job: "build"}
	waitFor(t, "the job", func() bool { return len(eventsOf(s, "job")) == 1 })
	g.crash()
	waitFor(t, "a died event", func() bool { return len(eventsOf(s, "died")) == 1 })
	d := eventsOf(s, "died")[0]
	if d.Job != "build" || d.RunnerID != 7 || d.Team != "1001" || !strings.Contains(d.Detail, "KVM_EXIT_FAIL_ENTRY") {
		t.Fatalf("died event %+v, want job build, runner 7, team 1001 and the VMM's exit reason", d)
	}
	// Its room is free again: two 4-vCPU VMs fit.
	m.Deliver(start("1002", 8))
	m.Deliver(start("1001", 9))
	waitFor(t, "two more VMs", func() bool { return len(rt.all()) == 3 })
}

func TestAVMTheControllerNeverAssignedIsDestroyedAndReported(t *testing.T) {
	m, s, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	m.Deliver(start("1001", 7))
	m.Deliver(start("1002", 8))
	waitFor(t, "two VMs online", func() bool { return len(eventsOf(s, "online")) == 2 })
	m.Deliver(control.Msg{Type: "assigned", RunnerIDs: []int64{7}})
	waitFor(t, "an unassigned event", func() bool { return len(eventsOf(s, "unassigned")) == 1 })
	if u := eventsOf(s, "unassigned")[0]; u.RunnerID != 8 || u.Team != "1002" {
		t.Fatalf("unassigned event %+v, want runner 8 of team 1002", u)
	}
	// The manager reports the VM and then destroys it, so the event can arrive before the destroy has finished: wait for
	// the destroy, then count.
	count := func() (destroyed, kept int) {
		for _, g := range rt.all() {
			select {
			case <-g.destroyed:
				destroyed++
			default:
				kept++
			}
		}
		return destroyed, kept
	}
	waitFor(t, "the unassigned VM destroyed", func() bool { d, _ := count(); return d >= 1 })
	if destroyed, kept := count(); destroyed != 1 || kept != 1 {
		t.Fatalf("destroyed %d and kept %d VMs, want 1 and 1", destroyed, kept)
	}
}

func TestAHostWithOneOwnerIgnoresTheAssignedList(t *testing.T) {
	m, s, rt, cancel := newManager(t, 28)
	defer cancel()
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{pk: {Size: "linux-x64-4cpu", Idle: 1}}})
	m.Deliver(control.Msg{Type: "minted", PoolKey: pk, Configs: configs(1, 100)})
	waitFor(t, "the target runner", func() bool { return len(rt.all()) == 1 })
	m.Deliver(control.Msg{Type: "assigned"})
	time.Sleep(50 * time.Millisecond)
	if n := len(eventsOf(s, "unassigned")); n != 0 {
		t.Fatalf("a pool host destroyed %d VMs on an assigned list", n)
	}
}

func TestAnIdleVMThatEndsIsNotReportedDead(t *testing.T) {
	m, s, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	m.Deliver(start("1001", 7))
	waitFor(t, "the runner online", func() bool { return len(eventsOf(s, "online")) == 1 })
	rt.all()[0].crash()
	time.Sleep(100 * time.Millisecond)
	if n := len(eventsOf(s, "died")); n != 0 {
		t.Fatalf("an idle VM was reported dead under a job %d times", n)
	}
}

func TestBurstSpawnAddsRunnersBeyondTheTarget(t *testing.T) {
	m, _, rt, cancel := newManager(t, 28)
	defer cancel()
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{pk: {Size: "linux-x64-4cpu", Idle: 1}}})
	m.Deliver(control.Msg{Type: "minted", PoolKey: pk, Configs: configs(1, 100)})
	waitFor(t, "the target runner", func() bool { return len(rt.all()) == 1 })
	m.Deliver(control.Msg{Type: "spawn", PoolKey: pk, Count: 2, Configs: configs(2, 200)})
	waitFor(t, "two burst runners", func() bool { return len(rt.all()) == 3 })
}

func TestRetiresIdleRunnersOnlyAfterTheControllerDeletesThem(t *testing.T) {
	m, s, rt, cancel := newManager(t, 28)
	defer cancel()
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{pk: {Size: "linux-x64-4cpu", Idle: 2}}})
	m.Deliver(control.Msg{Type: "minted", PoolKey: pk, Configs: configs(3, 100)})
	waitFor(t, "two runners", func() bool { return len(rt.all()) == 2 })
	waitFor(t, "both online", func() bool {
		n := 0
		for _, e := range s.of("event") {
			for _, ev := range e.Events {
				if ev.Kind == "online" {
					n++
				}
			}
		}
		return n == 2
	})
	// The target drops to zero: the manager asks to retire both, and keeps the VMs until the controller confirms.
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{pk: {Size: "linux-x64-4cpu", Idle: 0}}})
	waitFor(t, "a retire request", func() bool { return len(s.of("retire")) > 0 })
	for _, g := range rt.all() {
		select {
		case <-g.destroyed:
			t.Fatal("a VM was destroyed before its registration was deleted")
		default:
		}
	}
	var ids []control.JitConfig
	for _, r := range s.of("retire") {
		for _, c := range r.Configs {
			if c.RunnerID == 100 || c.RunnerID == 101 {
				ids = append(ids, c)
			}
		}
	}
	m.Deliver(control.Msg{Type: "retired", Configs: ids})
	waitFor(t, "both VMs destroyed", func() bool {
		for _, g := range rt.all() {
			select {
			case <-g.destroyed:
			default:
				return false
			}
		}
		return true
	})
}

func TestDrainStopsRefillingAndReportsDrained(t *testing.T) {
	m, _, rt, cancel := newManager(t, 28)
	defer cancel()
	drained := make(chan struct{})
	m.OnDrained = func() { close(drained) }
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{pk: {Size: "linux-x64-4cpu", Idle: 1}}})
	m.Deliver(control.Msg{Type: "minted", PoolKey: pk, Configs: configs(2, 100)})
	waitFor(t, "a runner", func() bool { return len(rt.all()) == 1 })
	m.Deliver(control.Msg{Type: "drain", Reason: "test"})
	// The idle runner is retired once the controller confirms; then the host is empty and drained.
	m.Deliver(control.Msg{Type: "retired", Configs: configs(1, 100)})
	select {
	case <-drained:
	case <-time.After(3 * time.Second):
		t.Fatal("never drained")
	}
}

func newSharedManager(t *testing.T, capVCPUs int) (*Manager, *sent, *fakeRuntime, context.CancelFunc) {
	t.Helper()
	s := &sent{}
	rt := &fakeRuntime{}
	slots := make([]*netslot.Slot, 8)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:  capVCPUs,
		CapMemMiB: 1 << 20,
		Shared:    true,
		StartIdle: 60 * time.Millisecond,
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	go m.Run(ctx)
	return m, s, rt, cancel
}

func start(team string, id int64) control.Msg {
	return control.Msg{
		Type: "start", PoolKey: team + "/app:linux-x64-4cpu", Team: team, Size: "linux-x64-4cpu",
		Configs: []control.JitConfig{{RunnerID: id, RunnerName: "odrf-x", Encoded: "cfg"}},
	}
}

func TestStartOrderRunsOneVMWithItsRegistrationAndNeverMints(t *testing.T) {
	m, s, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	m.Deliver(start("1001", 7))
	waitFor(t, "one VM", func() bool { return len(rt.all()) == 1 })
	waitFor(t, "the runner online", func() bool {
		for _, e := range s.of("event") {
			for _, ev := range e.Events {
				if ev.Kind == "online" && ev.Team == "1001" {
					return true
				}
			}
		}
		return false
	})
	if got := rt.all()[0].started.JitConfig; got != "cfg" {
		t.Fatalf("the guest got registration %q, want the one sent with the order", got)
	}
	if got := rt.all()[0].team; got != "1001" {
		t.Fatalf("the VM was restored for team %q, want the order's team (its trust domain)", got)
	}
	time.Sleep(30 * time.Millisecond)
	if n := len(s.of("mint")); n != 0 {
		t.Fatalf("a shared host asked for %d registrations", n)
	}
	// The host is full after two 4-vCPU VMs: the third order is answered with a failed event.
	m.Deliver(start("1002", 8))
	m.Deliver(start("1001", 9))
	waitFor(t, "a failed event for the third", func() bool {
		for _, e := range s.of("event") {
			for _, ev := range e.Events {
				if ev.Kind == "failed" && ev.RunnerID == 9 && ev.Team == "1001" {
					return true
				}
			}
		}
		return false
	})
	if n := len(rt.all()); n != 2 {
		t.Fatalf("started %d VMs, want 2", n)
	}
}

func TestARefusedRestoreIsReportedAndFreesItsRoom(t *testing.T) {
	m, s, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	rt.mu.Lock()
	rt.refuse = errors.New("no room on this host's disk for another VM")
	rt.mu.Unlock()
	m.Deliver(start("1001", 1))
	waitFor(t, "a failed event naming the disk", func() bool {
		for _, e := range s.of("event") {
			for _, ev := range e.Events {
				if ev.Kind == "failed" && ev.RunnerID == 1 && strings.Contains(ev.Detail, "disk") {
					return true
				}
			}
		}
		return false
	})
	rt.mu.Lock()
	rt.refuse = nil
	rt.mu.Unlock()
	// The refused VM's vCPUs, memory and slot are free again: two 4-vCPU VMs still fit.
	m.Deliver(start("1002", 2))
	m.Deliver(start("1001", 3))
	waitFor(t, "two VMs", func() bool { return len(rt.all()) == 2 })
}

func TestASharedHostIgnoresPoolTargetsRegistrationsAndBursts(t *testing.T) {
	m, s, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	key := "acme/app:linux-x64-4cpu"
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{key: {Size: "linux-x64-4cpu", Idle: 1}}})
	m.Deliver(control.Msg{Type: "minted", PoolKey: key, Configs: configs(1, 100)})
	m.Deliver(control.Msg{Type: "spawn", PoolKey: key, Count: 1, Configs: configs(1, 200)})
	time.Sleep(100 * time.Millisecond)
	if n := len(rt.all()); n != 0 {
		t.Fatalf("a shared host started %d VMs outside start orders", n)
	}
	if n := len(s.of("mint")); n != 0 {
		t.Fatalf("a shared host asked for %d registrations", n)
	}
}

func TestASharedHostRefusesATeamThatIsNotAnAccountID(t *testing.T) {
	m, s, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	for i, team := range []string{"acme", "12a", "0042", "-5", ""} {
		m.Deliver(start(team, int64(10+i)))
	}
	waitFor(t, "a failed event for the login", func() bool {
		for _, e := range s.of("event") {
			for _, ev := range e.Events {
				if ev.Kind == "failed" && ev.RunnerID == 10 && strings.Contains(ev.Detail, "account id") {
					return true
				}
			}
		}
		return false
	})
	time.Sleep(50 * time.Millisecond)
	if n := len(rt.all()); n != 0 {
		t.Fatalf("started %d VMs for teams that are not account ids", n)
	}
	if !isAccountID("1001") || isAccountID("0") {
		t.Fatal("isAccountID")
	}
}

func TestRetireTeamDestroysOnlyThatTeamsVMs(t *testing.T) {
	m, _, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	m.Deliver(start("1001", 1))
	waitFor(t, "acme's VM", func() bool { return len(rt.all()) == 1 })
	m.Deliver(start("1002", 2))
	waitFor(t, "beta's VM", func() bool { return len(rt.all()) == 2 })
	m.Deliver(control.Msg{Type: "retire-team", Team: "1001"})
	waitFor(t, "acme's VM destroyed", func() bool {
		select {
		case <-rt.all()[0].destroyed:
			return true
		default:
			return false
		}
	})
	select {
	case <-rt.all()[1].destroyed:
		t.Fatal("beta's VM was destroyed too")
	case <-time.After(30 * time.Millisecond):
	}
}

func TestAStartedVMThatGetsNoJobIsRetiredAfterItsWait(t *testing.T) {
	m, s, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	m.Deliver(start("1001", 5))
	waitFor(t, "one VM", func() bool { return len(rt.all()) == 1 })
	waitFor(t, "a retire request for its registration", func() bool {
		for _, r := range s.of("retire") {
			for _, c := range r.Configs {
				if c.RunnerID == 5 {
					return true
				}
			}
		}
		return false
	})
}

func TestVMsListsRunnerVMsForTheMeterWithTheirTeam(t *testing.T) {
	m, _, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	if vms := m.VMs(); len(vms) != 0 {
		t.Fatalf("no VM yet: %+v", vms)
	}
	// On a shared host the team is the job's GitHub account id.
	m.Deliver(start("12345", 7))
	waitFor(t, "one VM", func() bool { return len(rt.all()) == 1 })
	waitFor(t, "the VM in the meter's list", func() bool { return len(m.VMs()) == 1 })
	v := m.VMs()[0]
	if v.Team != "12345" || v.Kind != "ci" || v.VCPUs != 4 || v.MemMiB != 8192 ||
		v.Cgroup != "/sys/fs/cgroup/odr/d12345/vm1" || v.PID != 4242 || v.Tap != "tap-12345" {
		t.Fatalf("the runner VM as the meter sees it: %+v", v)
	}
}

func TestAVMWhoseVMMEndedIsNotMetered(t *testing.T) {
	m, _, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	m.Deliver(start("12345", 7))
	waitFor(t, "the VM in the meter's list", func() bool { return len(m.VMs()) == 1 })
	// The VMM ends; its events have not stopped yet, so the VM is still on the pool's books.
	g := rt.all()[0]
	g.exitOnce.Do(func() { close(g.exited) })
	m.Deliver(control.Msg{Type: "targets"}) // any message: the loop takes a new snapshot
	waitFor(t, "the VM off the meter's list", func() bool { return len(m.VMs()) == 0 })
}

// fakeFanout records each job VM's lender.
type fakeFanout struct {
	mu      sync.Mutex
	lenders map[string]Lender
}

func (f *fakeFanout) Watch(_ context.Context, _ Guest, id, _ string, l Lender) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lenders == nil {
		f.lenders = map[string]Lender{}
	}
	f.lenders[id] = l
}

func TestFanoutBorrowsSlotsAndCapacityAndChildrenEndWithTheirParent(t *testing.T) {
	s := &sent{}
	rt := &fakeRuntime{}
	slots := make([]*netslot.Slot, 8)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	fan := &fakeFanout{}
	m := New(Config{
		Sizes:    map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs: 16, CapMemMiB: 1 << 20, IdleGrace: time.Minute, StockSpare: 1, Fanout: fan,
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{pk: {Size: "linux-x64-4cpu", Idle: 1}}})
	waitFor(t, "a mint request", func() bool { return len(s.of("mint")) > 0 })
	m.Deliver(control.Msg{Type: "minted", PoolKey: pk, Configs: configs(1, 100)})
	var l Lender
	waitFor(t, "a watched job VM", func() bool {
		fan.mu.Lock()
		defer fan.mu.Unlock()
		for _, x := range fan.lenders {
			l = x
		}
		return l != nil
	})

	// 16 vCPUs, the job VM holds 4: room for 3 children of its size, whatever was asked.
	got, err := l.Grant(ctx, 8)
	if err != nil || len(got) != 3 {
		t.Fatalf("Grant(8) = %d slots, %v; want 3", len(got), err)
	}
	if more, _ := l.Grant(ctx, 8); len(more) != 0 {
		t.Fatalf("a full host lent %d more slots", len(more))
	}
	child := &fakeGuest{events: make(chan protocol.Event, 1), exited: make(chan struct{}), destroyed: make(chan struct{}), team: "acme"}
	l.Child("vm1-f-1-1", child)
	waitFor(t, "the child metered", func() bool {
		for _, v := range m.VMs() {
			if v.ID == "vm1-f-1-1" && v.Team == "acme" && v.VCPUs == 4 {
				return true
			}
		}
		return false
	})
	l.Return(got[:1])
	if again, _ := l.Grant(ctx, 8); len(again) != 1 {
		t.Fatalf("after one slot came back, Grant lent %d, want 1", len(again))
	}
	// The parent's VM exits: its child is destroyed with it.
	parent := rt.all()[0]
	_ = parent.Destroy()
	close(parent.events)
	select {
	case <-child.destroyed:
	case <-time.After(3 * time.Second):
		t.Fatal("the child outlived its parent")
	}
}

// Memory the host holds outside the pool's VMs (a fenced slot's VMM on a shared host) counts as used: a size that fits
// the cap alone does not fit with it.
func TestHeldMemoryIsCountedAsUsed(t *testing.T) {
	slots := []*netslot.Slot{{Index: 1}, {Index: 2}}
	m := New(Config{Sizes: map[string]control.SizeSpec{"s": {VCPUs: 2, MemMiB: 4096}}, CapVCPUs: 8, CapMemMiB: 8192},
		&fakeRuntime{}, &sent{}, slots)
	if !m.fits("s") {
		t.Fatal("a 4 GiB VM does not fit 8 GiB")
	}
	m.HeldMem = func() int { return 6000 }
	if m.fits("s") || m.memUsed() != 6000 {
		t.Fatalf("with 6000 MiB held outside the pool, a 4 GiB VM fits (%d MiB counted)", m.memUsed())
	}
}

// diskEnforcingRuntime mimics vmRuntime.launchShared with real DiskBudget enforcement for untrusted customer VMs:
// every admitted VM takes its full quota and returns it once on Destroy.
type diskEnforcingRuntime struct {
	mu      sync.Mutex
	disk    *DiskBudget
	most    int64
	start   int64
	guests  []*diskEnforcedGuest
	refused int
}

type diskEnforcedGuest struct {
	*fakeGuest
	quota   int64
	release func()
}

func (g *diskEnforcedGuest) Destroy() error {
	err := g.fakeGuest.Destroy()
	if g.release != nil {
		g.release()
	}
	return err
}

func (r *diskEnforcingRuntime) Restore(_ context.Context, _, _, team string, _ *netslot.Slot) (Guest, error) {
	quota, release, err := r.disk.ReserveForVM(false, r.most, r.start)
	if err != nil {
		r.mu.Lock()
		r.refused++
		r.mu.Unlock()
		return nil, err
	}
	g := &diskEnforcedGuest{
		fakeGuest: &fakeGuest{
			events: make(chan protocol.Event, 16), exited: make(chan struct{}), destroyed: make(chan struct{}), team: team,
		},
		quota:   quota,
		release: release,
	}
	r.mu.Lock()
	r.guests = append(r.guests, g)
	r.mu.Unlock()
	return g, nil
}

func (r *diskEnforcingRuntime) all() []*diskEnforcedGuest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*diskEnforcedGuest(nil), r.guests...)
}

func start2CPU(team string, runnerID int64) control.Msg {
	return control.Msg{
		Type: "start", PoolKey: "cust-" + team + "/repo:linux-x64-2cpu", Size: "linux-x64-2cpu",
		Team: team, AccountID: team,
		Configs: []control.JitConfig{{RunnerID: runnerID, RunnerName: "r", Encoded: "cfg"}},
	}
}

func lastState(s *sent) (control.Msg, bool) {
	states := s.of("state")
	if len(states) == 0 {
		return control.Msg{}, false
	}
	return states[len(states)-1], true
}

// An m8i.4xlarge shared host (16 vCPUs minus 2 reserved = 14 usable vCPUs, 60 GiB usable RAM, 596 GiB gp3 data volume
// leaving ~545 GiB free after goldens and XFS metadata -> 535 GiB budget after the 10 GiB reserve) admits 7 concurrent
// 2-vCPU customer VMs at full 74 GiB disk quota, enforces each VM's quota with zero overcommit, refuses an 8th VM when
// cores cap it, and frees quota and cores when a VM ends.
func TestSharedHostM8i4xlargeAdmitsSevenConcurrentCustomerVMsAndRefusesEighthByCores(t *testing.T) {
	const gib = int64(1) << 30
	disk := NewDiskBudget(545 * gib) // 535 GiB after DiskReserveBytes
	rt := &diskEnforcingRuntime{disk: disk, most: 72 * gib, start: 15 * gib}
	s := &sent{}
	slots := make([]*netslot.Slot, 16)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 8192}},
		CapVCPUs:  14,    // m8i.4xlarge: 16 vCPUs minus 1 reserved core (2 vCPUs)
		CapMemMiB: 61440, // 64 GiB minus 4 GiB host reserve
		StartIdle: time.Minute,
		Shared:    true,
	}, rt, s, slots)
	m.FreeDisk = disk.Available
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	for i := 1; i <= 7; i++ {
		acct := "91000" + string(rune('0'+i))
		m.Deliver(start2CPU(acct, int64(100+i)))
	}
	waitFor(t, "7 customer VMs online", func() bool { return len(eventsOf(s, "online")) == 7 })
	if len(rt.all()) != 7 {
		t.Fatalf("started %d customer VMs, want 7", len(rt.all()))
	}
	for i, g := range rt.all() {
		if g.quota != 74*gib {
			t.Fatalf("VM %d quota = %d GiB, want 74 GiB", i+1, g.quota/gib)
		}
	}
	if disk.Taken() != 7*74*gib || disk.Left() != 17*gib {
		t.Fatalf("disk budget after 7 VMs: taken=%d GiB left=%d GiB, want 518 and 17", disk.Taken()/gib, disk.Left()/gib)
	}
	waitFor(t, "host state reports 0 free vCPUs and 17 GiB remaining quota", func() bool {
		st, ok := lastState(s)
		return ok && st.FreeVCPUs == 0 && st.FreeDiskMiB != nil && *st.FreeDiskMiB == (17*gib)>>20
	})

	// An 8th customer VM is refused because all 14 usable vCPUs are occupied.
	m.Deliver(start2CPU("910008", 108))
	waitFor(t, "8th customer VM refused", func() bool {
		for _, e := range eventsOf(s, "failed") {
			if e.RunnerID == 108 {
				return true
			}
		}
		return false
	})
	if len(rt.all()) != 7 || disk.Taken() != 7*74*gib {
		t.Fatalf("8th VM must not start or reserve disk: live=%d taken=%d GiB", len(rt.all()), disk.Taken()/gib)
	}

	// End one VM cleanly: let the VMM exit so the manager itself destroys the guest, returning both its vCPUs and its
	// 74 GiB disk quota, allowing the 8th customer VM in.
	first := rt.all()[0]
	first.events <- protocol.Event{Kind: "done", Job: "ci", Result: "Succeeded"}
	first.events <- protocol.Event{Kind: "exit"}
	close(first.events)
	first.exitOnce.Do(func() { close(first.exited) })
	waitFor(t, "freed vCPUs and disk quota", func() bool {
		st, ok := lastState(s)
		return ok && disk.Taken() == 6*74*gib && st.FreeVCPUs == 2 &&
			st.FreeDiskMiB != nil && *st.FreeDiskMiB == (91*gib)>>20
	})

	m.Deliver(start2CPU("910008", 109))
	waitFor(t, "replacement 8th customer VM online", func() bool { return len(eventsOf(s, "online")) == 8 })
	if disk.Taken() != 7*74*gib || disk.Left() != 17*gib {
		t.Fatalf("after replacement: taken=%d GiB left=%d GiB, want 518 and 17", disk.Taken()/gib, disk.Left()/gib)
	}
}

// Even when cores allow more than 7 VMs, a shared host's DiskBudget strictly refuses the 8th customer VM once less than
// one full quota remains above DiskReserveBytes: zero overcommit.
func TestSharedHostRefusesEighthCustomerVMWhenDiskBudgetCapsIt(t *testing.T) {
	const gib = int64(1) << 30
	disk := NewDiskBudget(545 * gib) // 535 GiB budget: fits 7 x 74 GiB = 518 GiB, leaves 17 GiB
	rt := &diskEnforcingRuntime{disk: disk, most: 72 * gib, start: 15 * gib}
	s := &sent{}
	slots := make([]*netslot.Slot, 16)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 8192}},
		CapVCPUs:  16,    // cores would allow 8, so DiskBudget is the binding limit
		CapMemMiB: 65536, // memory would allow 8
		StartIdle: time.Minute,
		Shared:    true,
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	for i := 1; i <= 7; i++ {
		acct := "92000" + string(rune('0'+i))
		m.Deliver(start2CPU(acct, int64(200+i)))
	}
	waitFor(t, "7 customer VMs online", func() bool { return len(eventsOf(s, "online")) == 7 })

	m.Deliver(start2CPU("920008", 208))
	waitFor(t, "8th customer VM refused by disk budget", func() bool {
		for _, e := range eventsOf(s, "failed") {
			if e.RunnerID == 208 && strings.Contains(e.Detail, "no room on this host's disk") {
				return true
			}
		}
		return false
	})
	if disk.Taken() != 7*74*gib || disk.Taken() > disk.Capacity() || disk.Left() != 17*gib {
		t.Fatalf("disk budget overcommitted or altered: taken=%d GiB left=%d GiB cap=%d GiB",
			disk.Taken()/gib, disk.Left()/gib, disk.Capacity()/gib)
	}
	// The refused 8th VM's vCPUs and memory must also be returned to the manager.
	waitFor(t, "refused 8th VM's vCPUs returned", func() bool {
		st, ok := lastState(s)
		return ok && st.FreeVCPUs == 2
	})
}

func TestStateFreeDiskMiBPointerZeroAndNil(t *testing.T) {
	m := New(Config{CapVCPUs: 4, CapMemMiB: 8192}, nil, &sent{}, nil)
	st := m.State()
	if st.FreeDiskMiB != nil {
		t.Fatalf("without FreeDisk callback, FreeDiskMiB = %v, want nil", *st.FreeDiskMiB)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal nil FreeDiskMiB: %v", err)
	}
	if strings.Contains(string(raw), "freeDiskMiB") {
		t.Fatalf("nil FreeDiskMiB must be omitted from JSON: %s", raw)
	}

	m.FreeDisk = func() int64 { return 0 }
	st = m.State()
	if st.FreeDiskMiB == nil || *st.FreeDiskMiB != 0 {
		t.Fatalf("with 0 free disk, FreeDiskMiB = %v, want *0", st.FreeDiskMiB)
	}
	raw, err = json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal zero FreeDiskMiB: %v", err)
	}
	if !strings.Contains(string(raw), `"freeDiskMiB":0`) {
		t.Fatalf("zero FreeDiskMiB must serialize explicitly: %s", raw)
	}
}

type stubSbxRuntime struct{}

func (stubSbxRuntime) Restore(context.Context, string, string) (sbx.Clone, error) {
	return nil, errors.New("unused")
}
func (stubSbxRuntime) Templates() []string { return nil }

// A job VM passes the sandbox disk door when it starts, refuses past the reserve with disk_full so the controller can
// pick another host, stays owed until its VMM's Gone channel closes, and pauses pool idle refills while full (#585).
func TestJobVMsPassTheDiskDoorAndReleaseWhenGone(t *testing.T) {
	const reserveMiB = 1000
	const jobMiB = 4000
	// Room for exactly one job VM (1000 reserve + 4000 job + 500 slack = 5500 MiB).
	diskFreeMiB := 5500
	sbxMgr := sbx.New(stubSbxRuntime{}, sbx.Options{
		DiskReserveMiB: reserveMiB,
		DiskFree:       func() (int64, error) { return int64(diskFreeMiB) << 20, nil },
	}, "h")

	s := &sent{}
	rt := &fakeRuntime{holdGone: true}
	slots := make([]*netslot.Slot, 4)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	m := New(Config{
		Sizes:      map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:   16,
		CapMemMiB:  1 << 20,
		IdleGrace:  time.Minute,
		StockSpare: 1,
		Trusted:    &Trusted{Accounts: []string{"1001"}, Egress: "open"},
		AdmitDisk:  sbxMgr.AdmitJob,
		DiskMiB:    map[string]int{"linux-x64-4cpu": jobMiB},
		CanFitDisk: sbxMgr.CanAdmitJob,
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	// First start order fits and counts live against sbxMgr's disk owed.
	m.Deliver(control.Msg{
		Type: "start", PoolKey: pk, Size: "linux-x64-4cpu", AccountID: "1001",
		Configs: []control.JitConfig{{RunnerID: 1, RunnerName: "r-1", Encoded: "cfg-1"}},
	})
	waitFor(t, "first job VM admitted and started", func() bool {
		return len(rt.all()) == 1 && sbxMgr.Disk().OwedMiB == jobMiB
	})

	// Second start order does not fit: refused through the door with a failed event, no second Restore, and host
	// capacity is returned.
	m.Deliver(control.Msg{
		Type: "start", PoolKey: pk, Size: "linux-x64-4cpu", AccountID: "1001",
		Configs: []control.JitConfig{{RunnerID: 2, RunnerName: "r-2", Encoded: "cfg-2"}},
	})
	waitFor(t, "second job refused for disk", func() bool {
		for _, msg := range s.of("event") {
			for _, ev := range msg.Events {
				if ev.RunnerID == 2 && ev.Kind == "failed" && strings.Contains(ev.Detail, "disk_full") {
					return true
				}
			}
		}
		return false
	})
	if got := len(rt.all()); got != 1 {
		t.Fatalf("restored %d guests, want 1", got)
	}
	if d := sbxMgr.Disk(); d.OwedMiB != jobMiB || d.Refused != 1 {
		t.Fatalf("after refusal: owed=%d refused=%d, want %d and 1", d.OwedMiB, d.Refused, jobMiB)
	}

	// Pool idle target while the disk is full: CanFitDisk is false, so reconcile asks for 0 mints.
	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{pk: {Size: "linux-x64-4cpu", Idle: 1, AccountID: "1001"}}})
	// Deliver a state-triggering no-op wait via tick; reconcile runs on Deliver and every 250ms.
	time.Sleep(50 * time.Millisecond)
	if len(s.of("mint")) != 0 {
		t.Fatalf("minted while disk is full: %+v", s.of("mint"))
	}

	// First job completes and its Destroy runs, but Gone stays open (lingering VMM cleanup): disk stays owed!
	waitFor(t, "first guest online", func() bool { return len(eventsOf(s, "online")) == 1 })
	first := rt.all()[0]
	first.events <- protocol.Event{Kind: "done", Job: "build", Result: "Succeeded"}
	first.events <- protocol.Event{Kind: "exit"}
	close(first.events)
	_ = first.Destroy()
	waitFor(t, "first guest destroyed", func() bool {
		select {
		case <-first.destroyed:
			return true
		default:
			return false
		}
	})
	time.Sleep(40 * time.Millisecond)
	if owed := sbxMgr.Disk().OwedMiB; owed != jobMiB {
		t.Fatalf("while Gone is still open, owed = %d MiB; want %d", owed, jobMiB)
	}

	// Closing Gone releases the job VM's disk reservation, allowing the idle target to mint and start.
	close(first.gone)
	waitFor(t, "disk released after Gone closes", func() bool { return sbxMgr.Disk().OwedMiB == 0 })
	waitFor(t, "pool mints once disk has room again", func() bool { return len(s.of("mint")) > 0 })
	m.Deliver(control.Msg{Type: "minted", PoolKey: pk, Configs: configs(1, 200)})
	waitFor(t, "next job VM starts and is owed", func() bool {
		return len(rt.all()) == 2 && sbxMgr.Disk().OwedMiB == jobMiB
	})
	close(rt.all()[1].gone)
}

// Regression test: reconcile accounts for in-flight async AdmitDisk reservations so a single tick never pops excess
// stocked JIT registrations past available disk room.
func TestReconcileTracksPendingDiskBeforeAsyncAdmitCompletes(t *testing.T) {
	const jobMiB = 4000
	var availMu sync.Mutex
	avail := 5000 // fits one job VM at a time
	var admitCalls atomic.Int32
	gate := make(chan struct{})
	admitEntered := make(chan struct{}, 4)

	s := &sent{}
	rt := &fakeRuntime{}
	slots := make([]*netslot.Slot, 4)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	m := New(Config{
		Sizes:      map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:   16,
		CapMemMiB:  1 << 20,
		IdleGrace:  time.Minute,
		StockSpare: 1,
		AdmitDisk: func(_ context.Context, diskMiB int) (func(), error) {
			admitCalls.Add(1)
			admitEntered <- struct{}{}
			<-gate
			availMu.Lock()
			defer availMu.Unlock()
			if avail < diskMiB {
				return nil, errors.New("disk_full")
			}
			avail -= diskMiB
			return func() {}, nil
		},
		DiskMiB: map[string]int{"linux-x64-4cpu": jobMiB},
		CanFitDisk: func(diskMiB int) bool {
			availMu.Lock()
			defer availMu.Unlock()
			return diskMiB <= avail
		},
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	m.Deliver(control.Msg{Type: "targets", Targets: map[string]control.Target{pk: {Size: "linux-x64-4cpu", Idle: 3}}})
	m.Deliver(control.Msg{Type: "minted", PoolKey: pk, Configs: configs(3, 300)})
	<-admitEntered
	time.Sleep(50 * time.Millisecond)
	if got := admitCalls.Load(); got != 1 {
		close(gate)
		t.Fatalf("started %d concurrent AdmitDisk calls for room holding 1 VM; want 1", got)
	}
	if failed := eventsOf(s, "failed"); len(failed) != 0 {
		close(gate)
		t.Fatalf("unexpected failed events while stock should stay queued: %+v", failed)
	}

	close(gate)
	waitFor(t, "first stocked VM restored", func() bool { return len(rt.all()) == 1 })
	time.Sleep(50 * time.Millisecond)
	if got := admitCalls.Load(); got != 1 {
		t.Fatalf("popped extra stock after first AdmitDisk charged disk: admitCalls=%d", got)
	}
	// Once room returns, disk-admitted must have cleared pendingDisk so the second stocked VM starts right away.
	availMu.Lock()
	avail = 5000
	availMu.Unlock()
	waitFor(t, "second stocked VM restored after room returned", func() bool { return len(rt.all()) == 2 })
}

func TestStateReportsBusyJobCPUOnly(t *testing.T) {
	rt := &fakeRuntime{}
	s := &sent{}
	slots := []*netslot.Slot{{Index: 1}, {Index: 2}}
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 4096}},
		CapVCPUs:  4,
		CapMemMiB: 8192,
		Shared:    true,
	}, rt, s, slots)
	m.VMCPU = func(id string) (float64, float64, float64, bool) {
		// Overshoot verifies State clamps cumulative CPU time to allocated vCPU time and percent to 100.
		return 125_000, 120_000, 102.4, true
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	m.Deliver(control.Msg{
		Type: "start", PoolKey: "acme/app:linux-x64-2cpu", Team: "70", Size: "linux-x64-2cpu",
		Configs: []control.JitConfig{{RunnerID: 101, RunnerName: "odrf-h1-busy", Encoded: "jit-1"}},
	})
	m.Deliver(control.Msg{
		Type: "start", PoolKey: "beta/app:linux-x64-2cpu", Team: "80", Size: "linux-x64-2cpu",
		Configs: []control.JitConfig{{RunnerID: 102, RunnerName: "odrf-h1-idle", Encoded: "jit-2"}},
	})
	waitFor(t, "both shared VMs online", func() bool { return len(eventsOf(s, "online")) == 2 })

	// Wait until idle state report is recorded: idle VMs must not emit JobCPU.
	latestState := func() (control.Msg, bool) {
		states := s.of("state")
		if len(states) == 0 {
			return control.Msg{}, false
		}
		return states[len(states)-1], true
	}
	waitFor(t, "idle state omits jobCpu", func() bool {
		st, ok := latestState()
		return ok && st.Pools["acme/app:linux-x64-2cpu"].Idle == 1 && st.Pools["beta/app:linux-x64-2cpu"].Idle == 1
	})
	if st, _ := latestState(); len(st.JobCPU) != 0 {
		t.Fatalf("idle VMs must be omitted from jobCpu, got %+v", st.JobCPU)
	}

	// Only the VM that enters the busy state appears in jobCpu.
	var busyGuest *fakeGuest
	for _, g := range rt.all() {
		if g.started.Hostname == "odrf-h1-busy" {
			busyGuest = g
		}
	}
	if busyGuest == nil {
		t.Fatal("missing busy guest")
	}
	busyGuest.events <- protocol.Event{Kind: "job", Job: "build"}
	waitFor(t, "busy VM appears in jobCpu", func() bool {
		st, ok := latestState()
		return ok && len(st.JobCPU) == 1
	})
	st, _ := latestState()
	got := st.JobCPU[0]
	if got.RunnerID != 101 || got.RunnerName != "odrf-h1-busy" || got.PoolKey != "acme/app:linux-x64-2cpu" ||
		got.Team != "70" || got.VCPUs != 2 || got.StartedMs <= 0 ||
		got.CPUUsedMs != 120_000 || got.VCPUAllocatedMs != 120_000 || got.CPUPercent != 100 {
		t.Fatalf("unexpected jobCpu entry: %+v", got)
	}

	// Guest "done" must NOT drop JobCPU or metering while the VMM is still running: JobCPU clears only once the VMM exits.
	statesBeforeDone := len(s.of("state"))
	busyGuest.events <- protocol.Event{Kind: "done", Job: "build", Result: "succeeded"}
	waitFor(t, "done event processed and state reported", func() bool {
		return len(eventsOf(s, "done")) == 1 && len(s.of("state")) > statesBeforeDone
	})
	stAfterDone, _ := latestState()
	if len(stAfterDone.JobCPU) != 1 || stAfterDone.JobCPU[0].RunnerID != 101 || stAfterDone.JobCPU[0].StartedMs != got.StartedMs {
		t.Fatalf("ending VM with live VMM must remain in jobCpu, got %+v", stAfterDone.JobCPU)
	}
	if len(m.VMs()) != 2 {
		t.Fatalf("ending VM with live VMM must remain metered, got %d VMs", len(m.VMs()))
	}

	// Once the VMM actually exits, JobCPU stops reporting it.
	close(busyGuest.events)
	busyGuest.exitOnce.Do(func() { close(busyGuest.exited) })
	waitFor(t, "exited VMM omitted from jobCpu", func() bool {
		st, ok := latestState()
		return ok && len(st.JobCPU) == 0
	})
}

func TestSpoofedDoneKeepsMeteringJobCPURetireTeamKeepAssignedAndMaxLifetime(t *testing.T) {
	t.Run("retireTeam destroys VM after spoofed done while metering and JobCPU continue", func(t *testing.T) {
		rt := &fakeRuntime{}
		s := &sent{}
		slots := []*netslot.Slot{{Index: 1}}
		m := New(Config{
			Sizes:     map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 4096}},
			CapVCPUs:  4,
			CapMemMiB: 8192,
			Shared:    true,
		}, rt, s, slots)
		m.VMCPU = func(id string) (float64, float64, float64, bool) { return 60_000, 60_000, 100, true }
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go m.Run(ctx)

		m.Deliver(control.Msg{
			Type: "start", PoolKey: "acme/app:linux-x64-2cpu", Team: "70", Size: "linux-x64-2cpu",
			Configs: []control.JitConfig{{RunnerID: 101, RunnerName: "odrf-h1-spoof", Encoded: "jit-1"}},
		})
		waitFor(t, "VM online", func() bool { return len(eventsOf(s, "online")) == 1 })
		g := rt.all()[0]
		g.events <- protocol.Event{Kind: "job", Job: "mine"}
		waitFor(t, "jobCpu active", func() bool {
			st, ok := lastState(s)
			return ok && len(st.JobCPU) == 1
		})

		statesBefore := len(s.of("state"))
		g.events <- protocol.Event{Kind: "done", Job: "mine", Result: "Succeeded"}
		waitFor(t, "spoofed done processed", func() bool {
			return len(eventsOf(s, "done")) == 1 && len(s.of("state")) > statesBefore
		})
		if len(m.VMs()) != 1 {
			t.Fatalf("meterSnapshot dropped VM after spoofed done: %+v", m.VMs())
		}
		if st, _ := lastState(s); len(st.JobCPU) != 1 || st.JobCPU[0].RunnerID != 101 {
			t.Fatalf("State dropped JobCPU after spoofed done: %+v", st.JobCPU)
		}

		m.Deliver(control.Msg{Type: "retire-team", Team: "70"})
		select {
		case <-g.destroyed:
		case <-time.After(3 * time.Second):
			t.Fatal("retire-team failed to destroy VM after spoofed done")
		}
		waitFor(t, "destroyed VM removed from meter and jobCpu", func() bool {
			st, ok := lastState(s)
			return ok && len(m.VMs()) == 0 && len(st.JobCPU) == 0
		})
	})

	t.Run("keepAssigned destroys unassigned VM after spoofed done", func(t *testing.T) {
		m, s, rt, cancel := newSharedManager(t, 8)
		defer cancel()
		m.Deliver(start("1001", 201))
		waitFor(t, "VM online", func() bool { return len(eventsOf(s, "online")) == 1 })
		g := rt.all()[0]
		g.events <- protocol.Event{Kind: "job", Job: "mine"}
		g.events <- protocol.Event{Kind: "done", Job: "mine", Result: "Succeeded"}
		waitFor(t, "spoofed done processed", func() bool { return len(eventsOf(s, "done")) == 1 })

		m.Deliver(control.Msg{Type: "assigned", RunnerIDs: []int64{}})
		waitFor(t, "unassigned event emitted", func() bool { return len(eventsOf(s, "unassigned")) == 1 })
		select {
		case <-g.destroyed:
		case <-time.After(3 * time.Second):
			t.Fatal("keepAssigned failed to destroy VM after spoofed done")
		}
	})

	t.Run("max lifetime terminates VM after spoofed done", func(t *testing.T) {
		rt := &fakeRuntime{}
		s := &sent{}
		slots := []*netslot.Slot{{Index: 1}}
		m := New(Config{
			Sizes:           map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 4096}},
			CapVCPUs:        4,
			CapMemMiB:       8192,
			Shared:          true,
			DefaultLifetime: 120 * time.Millisecond,
		}, rt, s, slots)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go m.Run(ctx)

		m.Deliver(control.Msg{
			Type: "start", PoolKey: "acme/app:linux-x64-2cpu", Team: "72", Size: "linux-x64-2cpu",
			Configs: []control.JitConfig{{RunnerID: 301, RunnerName: "odrf-h1-life", Encoded: "jit-1"}},
		})
		waitFor(t, "VM online", func() bool { return len(eventsOf(s, "online")) == 1 })
		g := rt.all()[0]
		g.events <- protocol.Event{Kind: "job", Job: "mine"}
		g.events <- protocol.Event{Kind: "done", Job: "mine", Result: "Succeeded"}
		waitFor(t, "spoofed done processed", func() bool { return len(eventsOf(s, "done")) == 1 })

		select {
		case <-g.destroyed:
		case <-time.After(3 * time.Second):
			t.Fatal("max lifetime failed to destroy VM after spoofed done")
		}
	})
}

func TestSpoofedOnlineAndJobWhileBusyAreIgnored(t *testing.T) {
	rt := &fakeRuntime{}
	s := &sent{}
	slots := []*netslot.Slot{{Index: 1}}
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 4096}},
		CapVCPUs:  4,
		CapMemMiB: 8192,
		Shared:    true,
	}, rt, s, slots)
	m.VMCPU = func(id string) (float64, float64, float64, bool) { return 60_000, 60_000, 100, true }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	const poolKey = "acme/app:linux-x64-2cpu"
	m.Deliver(control.Msg{
		Type: "start", PoolKey: poolKey, Team: "73", Size: "linux-x64-2cpu",
		Configs: []control.JitConfig{{RunnerID: 401, RunnerName: "odrf-h1-busy", Encoded: "jit-1"}},
	})
	waitFor(t, "VM online", func() bool { return len(eventsOf(s, "online")) == 1 })
	g := rt.all()[0]
	g.events <- protocol.Event{Kind: "job", Job: "real-job"}
	waitFor(t, "jobCpu active", func() bool {
		st, ok := lastState(s)
		return ok && len(st.JobCPU) == 1
	})
	stBefore, _ := lastState(s)
	origStartedMs := stBefore.JobCPU[0].StartedMs
	statesBefore := len(s.of("state"))

	time.Sleep(15 * time.Millisecond)
	g.events <- protocol.Event{Kind: "online"}
	g.events <- protocol.Event{Kind: "job", Job: "spoofed-job"}
	waitFor(t, "spoofed events drained", func() bool { return len(g.events) == 0 })
	m.ReportNow()
	waitFor(t, "post-spoof state reported", func() bool { return len(s.of("state")) > statesBefore })

	stAfter, _ := lastState(s)
	if p := stAfter.Pools[poolKey]; p.Busy != 1 || p.Idle != 0 {
		t.Fatalf("spoofed online regressed state: pool=%+v, want busy=1 idle=0", p)
	}
	if len(stAfter.JobCPU) != 1 || stAfter.JobCPU[0].RunnerID != 401 || stAfter.JobCPU[0].StartedMs != origStartedMs {
		t.Fatalf("spoofed online/job altered JobCPU or jobStartedAt: got %+v, want startedMs=%d", stAfter.JobCPU, origStartedMs)
	}
	if n := len(eventsOf(s, "online")); n != 1 {
		t.Fatalf("emitted %d online events, want 1", n)
	}
	if n := len(eventsOf(s, "job")); n != 1 {
		t.Fatalf("emitted %d job events, want 1", n)
	}

	// Crashing now still emits "died" with the original job name, proving state stayed busy and v.job was not overwritten.
	g.crash()
	waitFor(t, "died event emitted", func() bool { return len(eventsOf(s, "died")) == 1 })
	if d := eventsOf(s, "died")[0]; d.Job != "real-job" {
		t.Fatalf("died event job = %q, want %q", d.Job, "real-job")
	}
}

type exitBlockingGuest struct {
	*fakeGuest
	destroyEntered chan struct{}
	releaseDestroy chan struct{}
	enterOnce      sync.Once
	destroyCalls   atomic.Int32
}

func (g *exitBlockingGuest) Destroy() error {
	g.destroyCalls.Add(1)
	g.enterOnce.Do(func() { close(g.destroyEntered) })
	<-g.releaseDestroy
	return g.fakeGuest.Destroy()
}

type exitBlockingRuntime struct {
	mu     sync.Mutex
	guests []*exitBlockingGuest
}

func (r *exitBlockingRuntime) Restore(_ context.Context, _, _, team string, _ *netslot.Slot) (Guest, error) {
	g := &exitBlockingGuest{
		fakeGuest: &fakeGuest{
			events: make(chan protocol.Event, 16), exited: make(chan struct{}), destroyed: make(chan struct{}), team: team,
		},
		destroyEntered: make(chan struct{}),
		releaseDestroy: make(chan struct{}),
	}
	r.mu.Lock()
	r.guests = append(r.guests, g)
	r.mu.Unlock()
	return g, nil
}

func (r *exitBlockingRuntime) all() []*exitBlockingGuest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*exitBlockingGuest(nil), r.guests...)
}

func TestSpoofedExitDestroysVMMBeforeNotifyingController(t *testing.T) {
	rt := &exitBlockingRuntime{}
	s := &sent{}
	slots := []*netslot.Slot{{Index: 1}}
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 4096}},
		CapVCPUs:  4,
		CapMemMiB: 8192,
		Shared:    true,
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	m.Deliver(control.Msg{
		Type: "start", PoolKey: "acme/app:linux-x64-2cpu", Team: "74", Size: "linux-x64-2cpu",
		Configs: []control.JitConfig{{RunnerID: 501, RunnerName: "odrf-h1-exit", Encoded: "jit-1"}},
	})
	waitFor(t, "VM online", func() bool { return len(eventsOf(s, "online")) == 1 })
	g := rt.all()[0]
	g.events <- protocol.Event{Kind: "job", Job: "mine"}
	waitFor(t, "job event emitted", func() bool { return len(eventsOf(s, "job")) == 1 })

	// Guest spoofs "exit" without powering off or closing vsock: host must destroy the VMM immediately and withhold
	// the controller "exit" event until the VMM has actually exited.
	g.events <- protocol.Event{Kind: "exit"}
	select {
	case <-g.destroyEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("spoofed exit did not trigger immediate VMM destruction")
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(eventsOf(s, "exit")); n != 0 {
		t.Fatalf("emitted %d exit events while VMM was still alive, want 0", n)
	}

	close(g.releaseDestroy)
	select {
	case <-g.destroyed:
	case <-time.After(3 * time.Second):
		t.Fatal("guest did not finish destroying")
	}
	waitFor(t, "exit event emitted after VMM exited", func() bool { return len(eventsOf(s, "exit")) == 1 })

	// Closing the event stream afterwards must not emit "died" or invoke Destroy a second time.
	close(g.events)
	time.Sleep(40 * time.Millisecond)
	if n := len(eventsOf(s, "died")); n != 0 {
		t.Fatalf("emitted %d died events after exit teardown, want 0", n)
	}
	if calls := g.destroyCalls.Load(); calls != 1 {
		t.Fatalf("Destroy called %d times, want 1", calls)
	}
}

func TestStateIgnoresInvalidVMCPUReadings(t *testing.T) {
	cases := []struct {
		name            string
		used, alloc, pc float64
	}{
		{"NaN cpuUsedMs", math.NaN(), 10_000, 50},
		{"+Inf cpuUsedMs", math.Inf(1), 10_000, 50},
		{"NaN vcpuAllocatedMs", 5_000, math.NaN(), 50},
		{"+Inf vcpuAllocatedMs", 5_000, math.Inf(1), 50},
		{"NaN cpuPercent", 5_000, 10_000, math.NaN()},
		{"-Inf cpuPercent", 5_000, 10_000, math.Inf(-1)},
		{"sub-millisecond alloc rounds to zero", 0.2, 0.4, 50},
		{"non-positive alloc", 0, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeGuest{events: make(chan protocol.Event, 1), exited: make(chan struct{}), destroyed: make(chan struct{})}
			m := New(Config{
				Sizes:     map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 4096}},
				CapVCPUs:  4,
				CapMemMiB: 8192,
				Shared:    true,
			}, &fakeRuntime{}, &sent{}, []*netslot.Slot{{Index: 1}})
			m.vms["vm1"] = &runnerVM{
				id: "vm1", poolKey: "acme/app:linux-x64-2cpu", size: "linux-x64-2cpu",
				cfg: control.JitConfig{RunnerID: 1, RunnerName: "r1"}, guest: g, st: busy,
				spawnedAt: time.Now(), jobStartedAt: time.Now(), team: "70",
			}
			m.VMCPU = func(string) (float64, float64, float64, bool) {
				return tc.used, tc.alloc, tc.pc, true
			}
			st := m.State()
			if len(st.JobCPU) != 0 {
				t.Fatalf("expected invalid reading to be omitted, got %+v", st.JobCPU)
			}
			if _, err := json.Marshal(st); err != nil {
				t.Fatalf("State JSON marshal failed: %v", err)
			}
		})
	}
}

func TestSpoofedHostInternalGuestEventsAreIgnored(t *testing.T) {
	rt := &fakeRuntime{}
	s := &sent{}
	slots := []*netslot.Slot{{Index: 1}}
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 4096}},
		CapVCPUs:  4,
		CapMemMiB: 8192,
		Shared:    true,
	}, rt, s, slots)
	m.VMCPU = func(id string) (float64, float64, float64, bool) { return 60_000, 60_000, 100, true }
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		m.Run(ctx)
	}()
	defer func() {
		cancel()
		select {
		case <-runDone:
		case <-time.After(3 * time.Second):
			t.Fatal("Manager.Run did not exit cleanly")
		}
	}()

	const poolKey = "acme/app:linux-x64-2cpu"
	m.Deliver(control.Msg{
		Type: "start", PoolKey: poolKey, Team: "75", Size: "linux-x64-2cpu",
		Configs: []control.JitConfig{{RunnerID: 601, RunnerName: "odrf-h1-spoof-internal", Encoded: "jit-1"}},
	})
	waitFor(t, "VM online", func() bool { return len(eventsOf(s, "online")) == 1 })
	g := rt.all()[0]
	g.events <- protocol.Event{Kind: "job", Job: "real-job"}
	waitFor(t, "jobCpu and meter active", func() bool {
		st, ok := lastState(s)
		return ok && len(st.JobCPU) == 1 && len(m.VMs()) == 1
	})
	statesBefore := len(s.of("state"))

	// Send host-internal update kinds over the untrusted guest event stream; every one must be dropped.
	for _, kind := range []string{
		"restored", "gone", "fanout", "child", "emit-exit",
		"failed", "disk-admitted", "slot", "return", "child-gone",
	} {
		g.events <- protocol.Event{Kind: kind}
	}
	g.events <- protocol.Event{Kind: "log", Detail: "after-spoof"}
	waitFor(t, "spoofed events drained", func() bool { return len(g.events) == 0 && len(m.updates) == 0 })

	m.ReportNow()
	waitFor(t, "post-spoof state reported", func() bool { return len(s.of("state")) > statesBefore })

	if n := len(m.VMs()); n != 1 {
		t.Fatalf("meter dropped VM after spoofed host-internal events: len(VMs)=%d, want 1", n)
	}
	st, ok := lastState(s)
	if !ok || len(st.JobCPU) != 1 || st.JobCPU[0].RunnerID != 601 {
		t.Fatalf("JobCPU altered after spoofed host-internal events: got %+v, want runner 601", st.JobCPU)
	}
	if p := st.Pools[poolKey]; p.Busy != 1 || p.Idle != 0 {
		t.Fatalf("pool state altered after spoofed host-internal events: got %+v, want busy=1 idle=0", p)
	}
	if n := len(eventsOf(s, "restored")); n != 1 {
		t.Fatalf("emitted %d restored events, want 1", n)
	}
	for _, unexpected := range []string{"died", "failed", "exit"} {
		if n := len(eventsOf(s, unexpected)); n != 0 {
			t.Fatalf("emitted %d unexpected %q events after spoofed host-internal events", n, unexpected)
		}
	}
	select {
	case <-g.destroyed:
		t.Fatal("VM was destroyed by spoofed host-internal guest events")
	default:
	}

	// retireTeam must still find v.guest non-nil and destroy the VM.
	m.Deliver(control.Msg{Type: "retire-team", Team: "75"})
	select {
	case <-g.destroyed:
	case <-time.After(3 * time.Second):
		t.Fatal("retire-team failed to destroy VM after spoofed host-internal events")
	}
	waitFor(t, "retired VM removed from meter and jobCpu", func() bool {
		st, ok := lastState(s)
		return ok && len(m.VMs()) == 0 && len(st.JobCPU) == 0
	})
}

func TestDiscardUpdateDoesNotDestroyGoneGuest(t *testing.T) {
	newCountingGuest := func() *exitBlockingGuest {
		rel := make(chan struct{})
		close(rel)
		return &exitBlockingGuest{
			fakeGuest: &fakeGuest{
				events: make(chan protocol.Event, 4), exited: make(chan struct{}), destroyed: make(chan struct{}),
			},
			destroyEntered: make(chan struct{}),
			releaseDestroy: rel,
		}
	}

	t.Run("direct discardUpdate skips Destroy for post-handoff updates and destroys pre-handoff release", func(t *testing.T) {
		g := newCountingGuest()
		discardUpdate(update{id: "vm1", kind: "gone", guest: g}, context.Canceled)
		discardUpdate(update{id: "vm1", kind: "failed", guest: g}, context.Canceled)
		if calls := g.destroyCalls.Load(); calls != 0 {
			t.Fatalf("discardUpdate(post-handoff) called Destroy %d times, want 0", calls)
		}
		select {
		case <-g.destroyed:
			t.Fatal("discardUpdate(post-handoff) destroyed guest")
		default:
		}

		// Pre-handoff updates carrying restoreRelease still own the guest and must destroy it.
		discardUpdate(update{id: "vm1", kind: "failed", guest: g, release: &restoreRelease{}}, context.Canceled)
		if calls := g.destroyCalls.Load(); calls != 1 {
			t.Fatalf("discardUpdate(failed with release) called Destroy %d times, want 1", calls)
		}
	})

	t.Run("shutdown drain and post-shutdown sendUpdate skip Destroy for gone", func(t *testing.T) {
		g := newCountingGuest()
		m := New(Config{
			Sizes:     map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 4096}},
			CapVCPUs:  4,
			CapMemMiB: 8192,
			Shared:    true,
		}, &fakeRuntime{}, &sent{}, []*netslot.Slot{{Index: 1}})
		m.updates <- update{id: "vm1", kind: "gone", guest: g}
		m.shutdown(context.Canceled)
		if calls := g.destroyCalls.Load(); calls != 0 {
			t.Fatalf("shutdown drain of gone update called Destroy %d times, want 0", calls)
		}
		if ok := m.sendUpdate(update{id: "vm1", kind: "gone", guest: g}); ok {
			t.Fatal("sendUpdate after shutdown unexpectedly returned true")
		}
		if calls := g.destroyCalls.Load(); calls != 0 {
			t.Fatalf("post-shutdown sendUpdate(gone) called Destroy %d times, want 0", calls)
		}
	})
}
