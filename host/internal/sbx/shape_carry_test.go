package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

// A sandbox recovered after a restart from a record written before records kept a shape keeps none, never the size
// the daemon now gives its template: with the template resized from 4 vCPUs to 2, its VM is still the 4-vCPU one its
// checkpoint holds, and a record stamped 2 would have a host of the right shape refuse it. Its next record names no
// shape, so it is checked on its memory alone.
func TestARestartedSandboxOfAnOlderRecordKeepsNoShape(t *testing.T) {
	root := t.TempDir()
	sized := func(vcpus int) Options {
		return Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second,
			Sizes: map[string]Size{"t2": {VCPUs: vcpus, MemMiB: 8}}}
	}
	h := newIdleHarness(t, root, sized(4))
	id, c := h.goLocal()
	rec, err := readRecord(c.LocalDir())
	if err != nil {
		t.Fatal(err)
	}
	if rec.VCPUs != 4 {
		t.Fatalf("the record keeps its VM's shape: %+v", rec)
	}
	// The record as a daemon from before shapes wrote it.
	rec.VCPUs, rec.MemMiB = 0, 0
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.LocalDir(), recordName), b, 0o600); err != nil {
		t.Fatal(err)
	}
	h.m.closeAll()

	h2 := newIdleHarness(t, root, sized(2))
	if n := h2.m.Recover(); n != 1 {
		t.Fatalf("%d sandboxes recovered", n)
	}
	s, err := h2.m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	shape := s.shape
	out := recordOf(s)
	s.mu.Unlock()
	if shape != (Size{}) {
		t.Fatalf("the recovered sandbox took shape %+v, want none", shape)
	}
	var next localRecord
	if err := json.Unmarshal(out, &next); err != nil {
		t.Fatal(err)
	}
	if next.VCPUs != 0 || next.MemMiB != 0 {
		t.Fatalf("its next record names %d vCPUs and %d MiB, want none", next.VCPUs, next.MemMiB)
	}
	if got := recordShape(localRecord{VCPUs: 4, MemMiB: 8}); got != (Size{VCPUs: 4, MemMiB: 8}) {
		t.Fatalf("a record's shape: %+v", got)
	}
}

// A fork's VM is a copy of its parent's: it carries the parent's shape (none when that is unknown), never the size its
// template has now.
func TestAForkCarriesItsParentsShape(t *testing.T) {
	ctx := context.Background()
	rt := newForkTestRuntime(t)
	m := New(rt, Options{Max: 8, Idle: -1, Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}}, "h1")
	parent, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := m.get(me, parent.ID)
	if err != nil {
		t.Fatal(err)
	}
	shapeOf := func(id string) Size {
		t.Helper()
		s, err := m.get(me, id)
		if err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.shape
	}
	if got := shapeOf(parent.ID); got != (Size{VCPUs: 2, MemMiB: 1000}) {
		t.Fatalf("a new sandbox takes its template's size: %+v", got)
	}
	for _, want := range []Size{{VCPUs: 4, MemMiB: 1000}, {}} {
		ps.mu.Lock()
		ps.shape = want
		ps.mu.Unlock()
		child, err := m.Fork(ctx, me, parent.ID, ForkOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got := shapeOf(child.ID); got != want {
			t.Fatalf("a fork of a parent of shape %+v took %+v", want, got)
		}
	}
}

// Memory a stored upload holds (ReserveMem) counts against the cap like a VM's, but a create or a wake always wins over
// it: one that does not fit beside it stops the upload (its cancel runs once), takes the memory at once and is admitted,
// and the upload's later release changes nothing. An upload that does not fit beside the VMs already admitted is
// refused and holds nothing; a resume short of memory takes an upload's too.
func TestACreateOrAWakeTakesAStoredUploadsMemory(t *testing.T) {
	ctx := context.Background()
	rt := newForkTestRuntime(t)
	// One VM takes 1000+26 = 1026 MiB.
	m := New(rt, Options{Max: 4, Idle: -1, Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}, MemCapMiB: 1500}, "h1")
	var stopped atomic.Int32
	release, err := m.ReserveMem(600, func() { stopped.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	// For placement the upload's memory is free: a create that needs it takes it, so the host is not passed over.
	if r := m.Memory(); r.FreeMiB != 1500 {
		t.Fatalf("free reported beside the upload: %d MiB, want 1500 (all of it)", r.FreeMiB)
	}
	if _, err := m.Create(ctx, me, "t2", false); err != nil {
		t.Fatalf("a create beside an upload's memory: %v", err)
	}
	if stopped.Load() != 1 {
		t.Fatalf("the upload was stopped %d times, want once", stopped.Load())
	}
	m.mu.Lock()
	outside, used := m.memOutside, m.memUsed
	m.mu.Unlock()
	if outside != 0 || used != 1026 {
		t.Fatalf("after the create: %d MiB held outside, %d used", outside, used)
	}
	release()
	m.mu.Lock()
	outside, used = m.memOutside, m.memUsed
	m.mu.Unlock()
	if outside != 0 || used != 1026 {
		t.Fatalf("a stopped upload's release changed the count: %d outside, %d used", outside, used)
	}
	if _, err := m.ReserveMem(600, func() {}); !errors.Is(err, ErrHostFull) {
		t.Fatalf("an upload beside a VM that leaves it no room: %v", err)
	}
	// One that fits holds its memory until its release; a create that fits beside it leaves it alone.
	release, err = m.ReserveMem(400, func() { stopped.Add(1) })
	if err != nil {
		t.Fatalf("an upload that fits: %v", err)
	}
	release()
	m.mu.Lock()
	outside = m.memOutside
	m.mu.Unlock()
	if outside != 0 || stopped.Load() != 1 {
		t.Fatalf("after its release: %d MiB held, %d stops", outside, stopped.Load())
	}

	// A resume short of memory takes it too.
	m2 := New(newForkTestRuntime(t), Options{Max: 4, Idle: -1, Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}, MemCapMiB: 1500}, "h2")
	var stopped2 atomic.Int32
	if _, err := m2.ReserveMem(1000, func() { stopped2.Add(1) }); err != nil {
		t.Fatal(err)
	}
	if err := m2.admit(ctx, &sandbox{id: "s"}, 900, false); err != nil || stopped2.Load() != 1 {
		t.Fatalf("a resume beside an upload's memory: %v (stops %d)", err, stopped2.Load())
	}
}

// A template whose base this host does not know (BaseOf answers "", its version file was not fetched): the store
// protects none of its sandboxes. Their checkpoints are not handed to it and they are no upload candidates, so nothing
// of theirs goes up over a base no peer would accept.
func TestATemplateOfUnknownBaseIsNotHandedToTheStore(t *testing.T) {
	st := &fakeStore{}
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st,
		BaseOf: func(string) string { return "" }})
	id, _ := h.goLocal()
	if _, _, n := st.last(); n != 0 {
		t.Fatalf("the store was told of %d checkpoints of a template of unknown base", n)
	}
	if cs := h.m.StoredCandidates(); len(cs) != 0 {
		t.Fatalf("upload candidates: %+v", cs)
	}
	if h.state(id) != StateLocal {
		t.Fatalf("the sandbox still goes local: %s", h.state(id))
	}

	known := &fakeStore{}
	k := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: known,
		BaseOf: func(tpl string) string { return "z1.v1-" + tpl }})
	kid, _ := k.create()
	if err := k.m.Pause(context.Background(), me, kid); err != nil {
		t.Fatal(err)
	}
	k.now = k.now.Add(61 * time.Second)
	k.step()
	if call, _, n := known.last(); n != 1 || call.ref.ID != kid || call.ref.Base != "z1.v1-t2" {
		t.Fatalf("a template of known base: %d calls, %+v", n, call)
	}
}

// The most a stored upload could ever hold is what the sandboxes' memory budget allows on an idle host: their cap, and
// on a host shared with CI the share of its memory CI's floor leaves them.
func TestTheMostAStoredUploadCouldHold(t *testing.T) {
	m := New(newForkTestRuntime(t), Options{Max: 4, Idle: -1, MemCapMiB: 1500}, "h1")
	if got := m.MaxReserveMem(); got != 1500 {
		t.Fatalf("with a cap of 1500 MiB: %d", got)
	}
	shared := capacity.NewBudget(capacity.BudgetConfig{
		Cap:     capacity.Resources{VCPUs: 8, MemMiB: 16384},
		FloorCI: capacity.Resources{VCPUs: 4, MemMiB: 9830},
	})
	m = New(newForkTestRuntime(t), Options{Max: 4, Idle: -1, Budget: shared}, "h2")
	if got := m.MaxReserveMem(); got != 16384-9830 {
		t.Fatalf("a 16 GiB host keeping 9830 MiB for CI: %d, want %d", got, 16384-9830)
	}
	if got := New(newForkTestRuntime(t), Options{Max: 4, Idle: -1}, "h3").MaxReserveMem(); got != 0 {
		t.Fatalf("with nothing bounding it: %d", got)
	}
}

// A host gives a moved sandbox up as never admitted only once it provably holds nothing: its epoch floor is on disk and
// no VMM of it still runs. One whose VMM outlived its kill (issue 486) is not released until that VMM is gone.
func TestAMovedSandboxIsReleasedOnlyOnceItsVMMIsGone(t *testing.T) {
	ctx := context.Background()
	rt := &lingerRuntime{fakeRuntime: fakeRuntime{templates: []string{"t2"}}}
	m := New(rt, Options{Max: 8, Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}}, "h1")
	a, err := m.Create(ctx, me, "t2", true)
	if err != nil {
		t.Fatal(err)
	}
	if m.MovedReleased(ctx, me.Team, a.ID, 1) {
		t.Fatal("released while its VMM still runs")
	}
	if !m.Lingers(a.ID) {
		t.Fatal("the VMM that outlived its kill is not counted as lingering")
	}
	rt.mu.Lock()
	for _, c := range rt.clones {
		select {
		case <-c.gone:
		default:
			close(c.gone)
		}
	}
	rt.mu.Unlock()
	waitFor(t, func() bool { return !m.Lingers(a.ID) })
	if !m.MovedReleased(ctx, me.Team, a.ID, 1) {
		t.Fatal("not released once its VMM is gone and its floor is on disk")
	}
	m.mu.Lock()
	floor := m.epochFloors[a.ID]
	m.mu.Unlock()
	if floor < 2 {
		t.Fatalf("its epoch floor: %d, want 2", floor)
	}
	// One whose VMM ends at the kill is released at once.
	b, err := m.Create(ctx, me, "t2", true)
	if err != nil {
		t.Fatal(err)
	}
	bs, err := m.get(me, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	bs.mu.Lock()
	close(bs.clone.(*lingerClone).gone)
	bs.mu.Unlock()
	if !m.MovedReleased(ctx, me.Team, b.ID, 1) {
		t.Fatal("not released after a clean kill")
	}
}

// A sandbox a concurrent stop has taken out of m.live but is still tearing down (its VMM not destroyed yet: endingID)
// is not certified as released: the controller could otherwise start a second copy while this one still runs.
func TestAReleaseDuringAConcurrentStopsTeardownIsNotCertified(t *testing.T) {
	ctx := context.Background()
	m := New(newForkTestRuntime(t), Options{Max: 8, Idle: -1}, "h1")
	m.mu.Lock()
	if m.endingID == nil {
		m.endingID = map[string]chan struct{}{}
	}
	m.endingID["h1-ending"] = make(chan struct{})
	m.mu.Unlock()
	if m.MovedReleased(ctx, me.Team, "h1-ending", 1) {
		t.Fatal("released while a concurrent stop still tears it down")
	}
	m.mu.Lock()
	delete(m.endingID, "h1-ending")
	m.mu.Unlock()
	if !m.MovedReleased(ctx, me.Team, "h1-ending", 1) {
		t.Fatal("not released once the stop finished")
	}
}

// Released proves the floor a stop set here when it is above the wake's epoch+1, and nothing while a copy a stop took
// out of m.live is still tearing down (endingID): a wake's refusal then never stands in for the stop's proof.
func TestReleasedProvesTheStopsFloorOnlyOnceTheCopyIsGone(t *testing.T) {
	m := New(newForkTestRuntime(t), Options{Max: 8, Idle: -1}, "h1")
	m.mu.Lock()
	if m.endingID == nil {
		m.endingID = map[string]chan struct{}{}
	}
	m.endingID["h1-gone"] = make(chan struct{})
	m.mu.Unlock()
	// A stop at 5 while the copy still ends: the floor is set, and neither the stop nor a refusal is proven.
	if m.StoppedAt("h1-gone", 5) {
		t.Fatal("a stop proven while its copy still tears down")
	}
	if _, ok := m.Released("h1-gone", 2); ok {
		t.Fatal("a refusal proven while the stopped copy still tears down")
	}
	m.mu.Lock()
	delete(m.endingID, "h1-gone")
	m.mu.Unlock()
	if floor, ok := m.Released("h1-gone", 2); !ok || floor != 5 {
		t.Fatalf("Released once the copy is gone = %d, %v; want the stop's floor 5, proven", floor, ok)
	}
	if floor, ok := m.Released("h1-gone", 7); !ok || floor != 8 {
		t.Fatalf("Released above the stop's floor = %d, %v; want 8, proven", floor, ok)
	}
}
