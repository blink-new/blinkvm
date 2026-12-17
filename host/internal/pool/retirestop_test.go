package pool

import (
	"context"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// newStopManager is a shared host whose start-order VMs retire after 60 ms unused, whose stopped runners get stopWait to
// exit and whose held runners listen for hold; stopExit has every runner exit when told to stop.
func newStopManager(t *testing.T, stopExit bool, stopWait, hold time.Duration) (*Manager, *sent, *fakeRuntime, context.CancelFunc) {
	t.Helper()
	s := &sent{}
	rt := &fakeRuntime{stopExit: stopExit}
	slots := make([]*netslot.Slot, 8)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	m := New(Config{
		Sizes:          map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:       8,
		CapMemMiB:      1 << 20,
		Shared:         true,
		StartIdle:      60 * time.Millisecond,
		StopRunnerWait: stopWait,
		RetireHold:     hold,
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	go m.Run(ctx)
	return m, s, rt, cancel
}

func startStopping(id int64, how string) control.Msg {
	msg := start("1001", id)
	msg.RetireStop = how
	return msg
}

func retiresOf(s *sent, id int64) int {
	n := 0
	for _, r := range s.of("retire") {
		for _, c := range r.Configs {
			if c.RunnerID == id {
				n++
			}
		}
	}
	return n
}

func exitEventOf(s *sent, id int64) bool {
	for _, e := range s.of("event") {
		for _, ev := range e.Events {
			if ev.Kind == "exit" && ev.RunnerID == id {
				return true
			}
		}
	}
	return false
}

// retired is the controller's answer once it has deleted runner id's registration.
func retired(id int64) control.Msg {
	return control.Msg{Type: "retired", Configs: []control.JitConfig{{RunnerID: id, RunnerName: "odrf-x"}}}
}

// stopVM starts one start-order VM with RetireStop how and waits until its unused VM's retire is sent: nothing in
// either order touches the runner before the controller has deleted its registration.
func stopVM(t *testing.T, m *Manager, s *sent, rt *fakeRuntime, how string) *fakeGuest {
	t.Helper()
	m.Deliver(startStopping(5, how))
	waitFor(t, "one VM", func() bool { return len(rt.all()) == 1 })
	g := rt.all()[0]
	waitFor(t, "the retire", func() bool { return retiresOf(s, 5) == 1 })
	if n := g.stops.Load(); n != 0 {
		t.Fatalf("the runner was told to stop %d times before its registration was deleted", n)
	}
	return g
}

// RetireStopAfter: the controller's answer (the registration deleted, so the runner was idle at GitHub) has the runner
// told to stop instead of the VM destroyed, and the runner's exit ends the VM.
func TestRetireStopAfterStopsTheRunnerOnceItsRegistrationIsGone(t *testing.T) {
	m, s, rt, cancel := newStopManager(t, true, time.Minute, time.Minute)
	defer cancel()
	g := stopVM(t, m, s, rt, RetireStopAfter)
	m.Deliver(retired(5))
	waitFor(t, "the stop", func() bool { return g.stops.Load() == 1 })
	waitFor(t, "the VM destroyed on the runner's exit", g.isDestroyed)
	waitFor(t, "the exit event", func() bool { return exitEventOf(s, 5) })
	time.Sleep(100 * time.Millisecond)
	if n := retiresOf(s, 5); n != 1 {
		t.Fatalf("the registration was retired %d times, want once", n)
	}
}

// RetireStopAfter with a runner that never exits: the VM is destroyed at StopRunnerWait.
func TestRetireStopAfterDestroysTheVMWhenTheRunnerDoesNotExit(t *testing.T) {
	m, s, rt, cancel := newStopManager(t, false, 400*time.Millisecond, time.Minute)
	defer cancel()
	g := stopVM(t, m, s, rt, RetireStopAfter)
	m.Deliver(retired(5))
	waitFor(t, "the stop", func() bool { return g.stops.Load() == 1 })
	time.Sleep(150 * time.Millisecond)
	if g.isDestroyed() {
		t.Fatal("the VM was destroyed while its runner still had time to close its session")
	}
	waitFor(t, "the VM destroyed after the wait", g.isDestroyed)
}

// RetireStopAfterHold: after the registration is deleted the runner keeps listening for the hold, untouched; then the
// VM is destroyed as before, with no stop (a job the stop could race is never in play).
func TestRetireStopAfterHoldKeepsTheRunnerListeningThenDestroysTheVM(t *testing.T) {
	m, s, rt, cancel := newStopManager(t, true, time.Minute, 400*time.Millisecond)
	defer cancel()
	g := stopVM(t, m, s, rt, RetireStopAfterHold)
	m.Deliver(retired(5))
	time.Sleep(200 * time.Millisecond)
	if g.stops.Load() != 0 || g.isDestroyed() {
		t.Fatalf("during the hold: stops %d, destroyed %v; want the runner left listening", g.stops.Load(), g.isDestroyed())
	}
	waitFor(t, "the VM destroyed after the hold", g.isDestroyed)
	if n := g.stops.Load(); n != 0 {
		t.Fatalf("the runner was told to stop %d times, want none", n)
	}
}

// The controller forgets a runner once it has deleted its registration, so its "assigned" list (each state report on a
// shared host) leaves out a held or stopping runner: that VM is kept, idle or running a job it took.
func TestRetireStopHeldOrStoppingRunnerSurvivesTheAssignedList(t *testing.T) {
	for _, tc := range []struct {
		how  string
		busy bool
	}{{RetireStopAfterHold, false}, {RetireStopAfterHold, true}, {RetireStopAfter, false}} {
		m, s, rt, cancel := newStopManager(t, false, time.Minute, time.Minute)
		g := stopVM(t, m, s, rt, tc.how)
		m.Deliver(retired(5))
		if tc.how == RetireStopAfter {
			waitFor(t, "the stop", func() bool { return g.stops.Load() == 1 })
		} else {
			time.Sleep(50 * time.Millisecond)
		}
		if tc.busy {
			g.events <- protocol.Event{Kind: "job", Job: "build"}
			time.Sleep(50 * time.Millisecond)
		}
		m.Deliver(control.Msg{Type: "assigned"})
		time.Sleep(150 * time.Millisecond)
		if g.isDestroyed() {
			t.Fatalf("%s (busy %v): the assigned list destroyed a runner whose registration the controller deleted", tc.how, tc.busy)
		}
		for _, e := range s.of("event") {
			for _, ev := range e.Events {
				if ev.Kind == "unassigned" {
					t.Fatalf("%s (busy %v): an unassigned audit event for a retired runner", tc.how, tc.busy)
				}
			}
		}
		cancel()
	}
}

// RetireStopAfterHold: a job GitHub hands the held runner runs to its end; the runner is never told to stop.
func TestRetireStopAfterHoldRunsAJobTheHeldRunnerTakes(t *testing.T) {
	m, s, rt, cancel := newStopManager(t, true, 200*time.Millisecond, 300*time.Millisecond)
	defer cancel()
	g := stopVM(t, m, s, rt, RetireStopAfterHold)
	m.Deliver(retired(5))
	time.Sleep(50 * time.Millisecond)
	g.events <- protocol.Event{Kind: "job", Job: "build"}
	time.Sleep(700 * time.Millisecond) // past the hold and the stop wait
	if g.stops.Load() != 0 || g.isDestroyed() {
		t.Fatalf("with a job running: stops %d, destroyed %v; want the job left to finish", g.stops.Load(), g.isDestroyed())
	}
	g.events <- protocol.Event{Kind: "done", Job: "build", Result: "Succeeded"}
	g.events <- protocol.Event{Kind: "exit"}
	waitFor(t, "the VM destroyed after its job", g.isDestroyed)
	if n := g.stops.Load(); n != 0 {
		t.Fatalf("the runner was told to stop %d times", n)
	}
}

// A VMM that ends with no runner exit while its runner is held or stopping: the VM is destroyed and nothing more goes to
// the controller (its registration is already deleted).
func TestRetireStopVMMEndingWithoutExitDuringTheHoldOrTheStop(t *testing.T) {
	for _, how := range []string{RetireStopAfterHold, RetireStopAfter} {
		m, s, rt, cancel := newStopManager(t, false, time.Minute, time.Minute)
		g := stopVM(t, m, s, rt, how)
		m.Deliver(retired(5))
		if how == RetireStopAfter {
			waitFor(t, "the stop", func() bool { return g.stops.Load() == 1 })
		} else {
			time.Sleep(50 * time.Millisecond)
		}
		g.crash()
		waitFor(t, how+": the VM destroyed", g.isDestroyed)
		time.Sleep(100 * time.Millisecond)
		if n := retiresOf(s, 5); n != 1 {
			t.Fatalf("%s: the registration was retired %d times, want once", how, n)
		}
		cancel()
	}
}

// A start order without RetireStop, with "first" (refused: a stop before the delete could cancel a job GitHub has just
// handed the runner) or with a value this host does not know retires as before: no stop, destroyed on the answer.
func TestRetireStopUnsetFirstOrUnknownRetiresAsBefore(t *testing.T) {
	for _, how := range []string{"", "first", "later"} {
		m, s, rt, cancel := newStopManager(t, true, time.Minute, time.Minute)
		g := stopVM(t, m, s, rt, how)
		m.Deliver(retired(5))
		waitFor(t, "the VM destroyed", g.isDestroyed)
		if n := g.stops.Load(); n != 0 {
			t.Fatalf("RetireStop %q: the runner was told to stop %d times", how, n)
		}
		cancel()
	}
}
