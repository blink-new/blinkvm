package pool

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// lastHeld is the CI VMs held per the newest state report (nil: none held, or no report yet).
func lastHeld(s *sent) (*control.CIHeld, bool) {
	states := s.of("state")
	if len(states) == 0 {
		return nil, false
	}
	return states[len(states)-1].CIHeld, true
}

// A destroyed CI VM whose VMM outlives the kill shows in the state report as tearing down, since when it was
// destroyed, until its VMM is gone; then the report holds none again.
func TestStateReportsATearingDownCIVMUntilItsVMMIsGone(t *testing.T) {
	rt := &capRuntime{}
	var releaseGone func()
	m, s := newCapManagerWith(t, 1, rt, false, func(*Manager) { rt.holdGone, releaseGone = releaser(t) })
	t.Cleanup(releaseGone)
	m.Deliver(start(ownA, 1))
	waitFor(t, "the first runner online", func() bool { return hasEvent(s, "online", 1) })
	if h, _ := lastHeld(s); h != nil {
		t.Fatalf("a report holds %+v with every VM live", *h)
	}
	before := time.Now()
	rt.guest(0).events <- protocol.Event{Kind: "exit"}
	waitFor(t, "a report of one VM tearing down", func() bool {
		h, _ := lastHeld(s)
		return h != nil && h.TearingDown == 1 && h.Lingering == 0 && h.FencedSlots == 0
	})
	h, _ := lastHeld(s)
	if since := time.UnixMilli(h.OldestSinceMs); since.Before(before.Add(-time.Millisecond)) || since.After(time.Now()) {
		t.Fatalf("oldest held since %v, want when it was destroyed (after %v)", since, before)
	}
	releaseGone()
	waitFor(t, "a report holding none once the VMM is gone", func() bool {
		h, ok := lastHeld(s)
		return ok && h == nil
	})
}

// A restore that failed while the VMM it started still shuts down (vm.LingeringError) shows as lingering until that
// VMM is gone.
func TestStateReportsALingeringFailedRestoreUntilItsVMMIsGone(t *testing.T) {
	rt := &capRuntime{}
	var releaseGone func()
	m, s := newCapManagerWith(t, 1, rt, false, func(*Manager) { rt.lingerFirst, releaseGone = releaser(t) })
	t.Cleanup(releaseGone)
	m.Deliver(start(ownA, 1))
	waitFor(t, "a report of one lingering VM", func() bool {
		h, _ := lastHeld(s)
		return h != nil && h.Lingering == 1 && h.TearingDown == 0 && h.OldestSinceMs > 0
	})
	releaseGone()
	waitFor(t, "a report holding none once the VMM is gone", func() bool {
		h, ok := lastHeld(s)
		return ok && h == nil
	})
}

// Fenced slots (HeldVMs) show with the time they were fenced, as the oldest held.
func TestStateReportsFencedSlotsSinceTheyWereFenced(t *testing.T) {
	fencedAt := time.Now().Add(-15 * time.Minute).Truncate(time.Millisecond)
	rt := &capRuntime{}
	m, s := newCapManagerWith(t, 1, rt, false, func(m *Manager) {
		m.HeldVMs = func() (int, time.Time) { return 2, fencedAt }
	})
	m.ReportNow()
	waitFor(t, "a report of two fenced slots", func() bool {
		h, _ := lastHeld(s)
		return h != nil && *h == control.CIHeld{FencedSlots: 2, OldestSinceMs: fencedAt.UnixMilli()}
	})
}

// A host that holds nothing sends no ciHeld at all: its state report is as before.
func TestStateReportHasNoCIHeldWhenNothingIsHeld(t *testing.T) {
	rt := &capRuntime{}
	m, s := newCapManagerWith(t, 0, rt, false, func(m *Manager) {
		m.HeldVMs = func() (int, time.Time) { return 0, time.Time{} }
	})
	m.Deliver(start(ownA, 1))
	waitFor(t, "the first runner online", func() bool { return hasEvent(s, "online", 1) })
	m.ReportNow()
	waitFor(t, "a state report", func() bool { return len(s.of("state")) > 0 })
	for _, st := range s.of("state") {
		b, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "ciHeld") {
			t.Fatalf("a report with nothing held carries ciHeld: %s", b)
		}
	}
}

// A host with no CI cap (MaxVMs 0: a sandbox-only host among them) sends no ciHeld, even with a fenced slot and a VM
// tearing down: nothing there is held against a cap, and the controller must never warn about its CI (review P1).
func TestStateReportHasNoCIHeldOnAHostWithNoCap(t *testing.T) {
	rt := &capRuntime{}
	var releaseGone func()
	m, s := newCapManagerWith(t, 0, rt, false, func(m *Manager) {
		rt.holdGone, releaseGone = releaser(t)
		m.HeldVMs = func() (int, time.Time) { return 1, time.Now().Add(-time.Hour) }
	})
	t.Cleanup(releaseGone)
	m.Deliver(start(ownA, 1))
	waitFor(t, "the first runner online", func() bool { return hasEvent(s, "online", 1) })
	rt.guest(0).events <- protocol.Event{Kind: "exit"}
	waitFor(t, "the first VM's exit reported", func() bool { return hasEvent(s, "exit", 1) })
	m.ReportNow()
	n := len(s.of("state"))
	waitFor(t, "a report after the exit", func() bool { return len(s.of("state")) > n })
	for _, st := range s.of("state") {
		if st.CIHeld != nil {
			t.Fatalf("a host with no CI cap reported %+v held", *st.CIHeld)
		}
	}
}

// A prepared clone canceled mid-restore whose restore then fails with its VMM still shutting down turns from tearing
// down to lingering without a state frame of its own: the next report shows it, and only its release sends one at once
// (review P2: it sent one more frame than before).
func TestALingeringCanceledRestoreSendsNoExtraStateFrame(t *testing.T) {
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
	waitFor(t, "a report of the canceled clone tearing down", func() bool {
		h, _ := lastHeld(s)
		return h != nil && h.TearingDown == 1
	})
	time.Sleep(100 * time.Millisecond) // let any report the cancel caused go out
	before := len(s.of("state"))
	releaseRestore()
	waitFor(t, "the canceled clone's restore failed", func() bool { return rt.restoresReturned() == 1 })
	time.Sleep(200 * time.Millisecond)
	if n := len(s.of("state")) - before; n != 0 {
		t.Fatalf("the failed restore of a canceled clone sent %d state frame(s), want none until the next report", n)
	}
	m.ReportNow()
	waitFor(t, "the next report showing it lingering", func() bool {
		h, _ := lastHeld(s)
		return h != nil && h.Lingering == 1 && h.TearingDown == 0
	})
	releaseGone()
	waitFor(t, "a report holding none once the VMM is gone", func() bool {
		h, ok := lastHeld(s)
		return ok && h == nil
	})
}
