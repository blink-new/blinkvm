package sbx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

// fakeDisk is a local root of capMiB: each checkpoint directory in it takes ckptMiB, and other is what the running
// sandboxes' own writes take.
type fakeDisk struct {
	root           string
	capMiB         int
	ckptMiB, other atomic.Int64
}

func (d *fakeDisk) free() (int64, error) {
	es, err := os.ReadDir(d.root)
	if err != nil {
		return 0, err
	}
	n := int64(0)
	for _, e := range es {
		if e.IsDir() && !strings.Contains(e.Name(), ".") {
			n++
		}
	}
	return (int64(d.capMiB) - n*d.ckptMiB.Load() - d.other.Load()) << 20, nil
}

func newDiskHarness(t *testing.T, capMiB int, o Options) (*idleHarness, *fakeDisk) {
	root := t.TempDir()
	d := &fakeDisk{root: root, capMiB: capMiB}
	d.ckptMiB.Store(1000)
	o.DiskFree = d.free
	if o.Max == 0 {
		o.Max = 30
	}
	o.Sizes = map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}
	return newIdleHarness(t, root, o), d
}

// A host whose disk holds three sandboxes' checkpoints beside its reserve admits three, refuses the fourth with
// disk_full, keeps refusing while one of them is local (its checkpoint holds the disk), and admits again once one is
// deleted. Ready clones owe nothing, and a create from one is admitted like any other.
func TestTheDiskAdmitsWhatItCanHoldRefusesTheNextAndFreesOnADelete(t *testing.T) {
	need := 1000 + diskSlackMiB
	h, _ := newDiskHarness(t, 1000+3*need+100, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second,
		DiskReserveMiB: 1000, Ready: map[string]int{"t2": 2}})
	h.m.refill(context.Background())
	waitFor(t, func() bool { h.m.mu.Lock(); defer h.m.mu.Unlock(); return len(h.m.ready["t2"]) == 2 })
	if d := h.m.Disk(); d.OwedMiB != 0 {
		t.Fatalf("ready clones owe %d MiB of disk", d.OwedMiB)
	}
	var ids []string
	var clones []*idleClone
	for range 3 {
		id, c := h.create()
		c.sid = id
		ids, clones = append(ids, id), append(clones, c)
	}
	if d := h.m.Disk(); d.OwedMiB != 3*need || d.ReserveMiB != 1000 || d.RoomMiB != 100-diskSlackMiB || !d.Checked {
		t.Fatalf("after three creates: %+v", d)
	}
	_, err := h.m.Create(context.Background(), me, "t2", false)
	if !errors.Is(err, ErrDiskFull) || !strings.HasPrefix(err.Error(), "disk_full: ") {
		t.Fatalf("the fourth create: %v", err)
	}
	if _, err := h.m.Create(context.Background(), me, "t2", true); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("the fourth create, fresh: %v", err)
	}
	if d := h.m.Disk(); d.Refused != 2 {
		t.Fatalf("refusals: %+v", d)
	}
	// One goes local (under memory pressure): its checkpoint now holds the disk, so the host is still full, and it stays whole.
	h.warmUp(ids[0], clones[0])
	h.stepMemoryLow()
	if h.state(ids[0]) != StateLocal {
		t.Fatalf("setup: %s", h.state(ids[0]))
	}
	if _, err := h.m.Create(context.Background(), me, "t2", false); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("a create beside a local sandbox: %v", err)
	}
	// Its owner deletes it: its checkpoint goes, and a create fits again.
	if err := h.m.Destroy(me, ids[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
		t.Fatalf("a create after a delete: %v", err)
	}
	// A delete of a sandbox with a VM frees what it owed.
	if err := h.m.Destroy(me, ids[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
		t.Fatalf("a create after deleting a running sandbox: %v", err)
	}
	if d := h.m.Disk(); d.OwedMiB != 3*need {
		t.Fatalf("owed after the deletes: %+v", d)
	}
}

// Concurrent creates never pass the disk: exactly as many as it holds are admitted.
func TestConcurrentCreatesNeverPassTheDisk(t *testing.T) {
	need := 1000 + diskSlackMiB
	h, _ := newDiskHarness(t, 500+5*need+10, Options{Idle: -1, DiskReserveMiB: 500})
	var ok, full atomic.Int64
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := h.m.Create(context.Background(), me, "t2", true)
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrDiskFull):
				full.Add(1)
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 5 || full.Load() != 15 {
		t.Fatalf("admitted %d, refused %d; want 5 and 15", ok.Load(), full.Load())
	}
}

// Issue 534, third round: a move to local does not wait for the reserve, since its VM reserved its checkpoint's room.
// Only a disk that something outside the count filled holds it: held with no backoff, reported as a fault, and moved
// at the next step that finds the room. A wake the disk cannot hold is refused with a retryable disk_full, counted and
// reported; the sandbox stays local and intact, and wakes once there is room.
func TestAMoveIsHeldOnlyByAFaultAndAWakeTheDiskCannotHoldIsRefused(t *testing.T) {
	need := 1000 + diskSlackMiB
	h, d := newDiskHarness(t, 20000, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, DiskReserveMiB: 1000})
	id, c := h.create()
	c.sid = id
	// Inside the reserve the move still goes: its room was reserved at the create.
	d.other.Store(0)
	f, _ := d.free()
	d.other.Store(f>>20 - int64(need+500))
	h.warmUp(id, c)
	h.stepMemoryLow()
	if h.state(id) != StateLocal {
		t.Fatalf("a move inside the reserve: %s", h.state(id))
	}
	// Something outside the count fills the disk: the next move is held, and the fault is reported.
	d.other.Store(0)
	done, _, err := h.m.Use(context.Background(), me, id)
	if err != nil {
		t.Fatalf("a wake with room: %v", err)
	}
	done()
	d.other.Store(0)
	f, _ = d.free()
	d.other.Store(f>>20 - int64(need-1))
	h.warmUp(id, c)
	tries := c.tries.Load()
	h.stepMemoryLow()
	if r := h.m.Disk(); h.state(id) != StateWarm || c.tries.Load() != tries || r.Fault == "" || r.MovesHeld != 1 {
		t.Fatalf("a move on a disk filled from outside: %s, tries %d to %d, %+v", h.state(id), tries, c.tries.Load(), r)
	}
	// The room comes back: the next step moves it, with no backoff, and the fault clears.
	d.other.Store(0)
	h.now = h.now.Add(time.Second)
	h.stepMemoryLow()
	if r := h.m.Disk(); h.state(id) != StateLocal || r.Fault != "" {
		t.Fatalf("once the room is back: %s, %+v", h.state(id), r)
	}
	// A disk with no room for its writes and its checkpoint refuses the wake, retryably; the sandbox stays local.
	d.other.Store(20000)
	if _, _, err := h.m.Use(context.Background(), me, id); !errors.Is(err, ErrDiskFull) || !strings.Contains(err.Error(), "stays local") {
		t.Fatalf("a wake on a full disk: %v", err)
	}
	if r := h.m.Disk(); h.state(id) != StateLocal || r.WakesRefused != 1 || r.CannotWake != 1 {
		t.Fatalf("after a refused wake: %s, %+v", h.state(id), r)
	}
	rr := httptest.NewRecorder()
	dpFail(rr, errWakeDiskFull)
	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" || !strings.Contains(rr.Body.String(), `"disk_full"`) {
		t.Fatalf("the wake's answer: %d %v %s", rr.Code, rr.Header(), rr.Body.String())
	}
	d.other.Store(0)
	done, _, err = h.m.Use(context.Background(), me, id)
	if err != nil {
		t.Fatalf("the wake once the disk has room: %v", err)
	}
	done()
	if r := h.m.Disk(); r.CannotWake != 0 {
		t.Fatalf("after the wake: %+v", r)
	}
}

// A create the disk refuses is answered 503 with its reason, so the SDK and the controller try another host.
func TestADiskRefusalIsA503WithItsReason(t *testing.T) {
	w := httptest.NewRecorder()
	fail(w, ErrDiskFull)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), `"disk_full: `) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

// Issue 534 review P1: a sandbox's own disk is a reflink with holes, so a guest that rewrites it takes the disk's whole
// size; each sandbox with a VM owes that beside its checkpoint. At the admitted count, every sandbox rewrites its
// whole disk and then moves to local: no write finds the disk full, and every move goes through.
func TestEverySandboxRewritingItsDiskAndMovingToLocalFitsAtTheAdmittedCount(t *testing.T) {
	const diskMiB = 2000
	need := diskMiB + 1000 + diskSlackMiB
	h, d := newDiskHarness(t, 1000+4*need+100, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second,
		DiskReserveMiB: 1000, DiskMiB: map[string]int{"t2": diskMiB}})
	var ids []string
	var clones []*idleClone
	for {
		if _, err := h.m.Create(context.Background(), me, "t2", true); errors.Is(err, ErrDiskFull) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		l := h.m.List(me)
		id := l[len(l)-1].ID
		s, _ := h.m.get(me, id)
		s.mu.Lock()
		c := s.clone.(*idleClone)
		s.mu.Unlock()
		h.step()
		if _, err := c.Mux(context.Background()); err != nil {
			t.Fatal(err)
		}
		waitFor(t, func() bool { return c.guest.IdleSubscribers() == 1 })
		c.sid = id
		ids, clones = append(ids, id), append(clones, c)
	}
	if len(ids) != 4 {
		t.Fatalf("admitted %d, want 4", len(ids))
	}
	freeMiB := func() int64 { b, _ := d.free(); return b >> 20 }
	for i := range ids {
		d.other.Add(diskMiB) // the guest rewrites its whole disk
		if f := freeMiB(); f < 0 {
			t.Fatalf("sandbox %d's disk writes found the disk full: %d MiB free", i, f)
		}
	}
	for _, c := range clones {
		h.idle(c, nil)
	}
	h.now = h.now.Add(31 * time.Second)
	h.step()
	h.stepMemoryLow()
	for i, id := range ids {
		if h.state(id) != StateLocal {
			t.Fatalf("sandbox %d after its rewrite: %s (moves held %d)", i, h.state(id), h.m.Disk().MovesHeld)
		}
	}
	if f := freeMiB(); f < 0 {
		t.Fatalf("the moves filled the disk: %d MiB free", f)
	}
}

// Issue 534 review P2: the free space is read in the same locked step that admits (a move finishing between a read
// and the lock would be counted in neither number), and a move counts as writing until it is done, so two moves that
// each fit alone never both start on a disk that holds one.
func TestTheFreeSpaceIsReadUnderTheLockAndMovesWritingCount(t *testing.T) {
	h, d := newDiskHarness(t, 20000, Options{Idle: 30 * time.Second, LocalAfter: time.Hour, DiskReserveMiB: 1000})
	unlocked := atomic.Int64{}
	inner := d.free
	h.m.o.DiskFree = func() (int64, error) {
		if h.m.mu.TryLock() {
			h.m.mu.Unlock()
			unlocked.Add(1)
		}
		return inner()
	}
	a, ca := h.create()
	ca.sid = a
	b, cb := h.create()
	cb.sid = b
	_ = h.m.Disk()
	if n := unlocked.Load(); n != 0 {
		t.Fatalf("the free space was read %d times without the manager's lock", n)
	}
	h.warmUp(a, ca)
	h.warmUp(b, cb)
	// Room for one checkpoint (a move may use the reserve: its room was reserved at the create).
	d.other.Store(0)
	f, _ := d.free()
	d.other.Store(f>>20 - int64(1000+diskSlackMiB+500))
	h.rt.stall = make(chan struct{})
	sa, _ := h.m.get(me, a)
	done := make(chan struct{})
	go func() {
		sa.mu.Lock()
		h.m.toLocal(context.Background(), sa)
		sa.mu.Unlock()
		close(done)
	}()
	waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
	sb, _ := h.m.get(me, b)
	second := make(chan struct{})
	go func() {
		sb.mu.Lock()
		h.m.toLocal(context.Background(), sb)
		sb.mu.Unlock()
		close(second)
	}()
	select {
	case <-second:
	case <-time.After(time.Second): // it started, and waits at the stall as the first does
	}
	tries, held := cb.tries.Load(), h.m.Disk().MovesHeld
	close(h.rt.stall)
	<-done
	<-second
	if tries != 0 || held != 1 {
		t.Fatalf("a second move started beside one writing on a disk that holds one: tries %d, held %d", tries, held)
	}
	if h.state(a) != StateLocal || h.state(b) != StateWarm {
		t.Fatalf("after the first move: %s %s", h.state(a), h.state(b))
	}
}

// Issue 534 review P2: wakes add to what is owed unchecked, so a planned stop can meet a sandbox whose checkpoint does
// not fit. The sandboxes without a checkpoint move first, and one woken from its checkpoint that then does not fit
// goes back to it with a rolled_back event: after the restart its owner has it, never nothing.
func TestAStopWithRoomForOneMovesTheSandboxWithoutACheckpointAndRollsTheWokenOneBack(t *testing.T) {
	o := Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, DiskReserveMiB: 1000}
	h, d := newDiskHarness(t, 20000, o)
	b, cb := h.goLocal()
	if err := os.WriteFile(filepath.Join(cb.LocalDir(), "mark"), []byte("B"), 0o600); err != nil {
		t.Fatal(err)
	}
	done, _, err := h.m.Use(context.Background(), me, b) // woken: its checkpoint stays as its memory source
	if err != nil {
		t.Fatal(err)
	}
	done()
	a, ca := h.create()
	ca.sid = a
	// A's pause takes a while: without the order, B's move would start first and take the only room.
	ca.pauseGate = make(chan struct{})
	time.AfterFunc(300*time.Millisecond, func() { close(ca.pauseGate) })
	d.other.Store(0)
	f, _ := d.free()
	d.other.Store(f>>20 - int64(1000+diskSlackMiB+500)) // room for one checkpoint, inside the reserve
	h.m.closeAll()
	h2 := newIdleHarness(t, d.root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, DiskFree: d.free,
		Max: 30, Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}})
	if n := h2.m.Recover(); n != 2 {
		t.Fatalf("%d sandboxes served after the restart, want both", n)
	}
	events := func(id string) []string {
		for _, i := range h2.m.List(me) {
			if i.ID == id {
				var ts []string
				for _, e := range i.Events {
					ts = append(ts, e.Type)
				}
				return ts
			}
		}
		return nil
	}
	if ev := events(a); !slices.Contains(ev, "stopped_to_local") {
		t.Fatalf("the sandbox without a checkpoint: %v", ev)
	}
	if ev := events(b); !slices.Contains(ev, "rolled_back") {
		t.Fatalf("the woken sandbox: %v", ev)
	}
}

// Issue 534 review P3: a free space that cannot be read admits, as before the guard, and is reported until a read works
// again (the state report carries it, and the controller's deep health shows the host as degraded).
func TestAnUnreadableDiskAdmitsAndIsReported(t *testing.T) {
	h, d := newDiskHarness(t, 20000, Options{Idle: -1, DiskReserveMiB: 1000})
	broken := atomic.Bool{}
	h.m.o.DiskFree = func() (int64, error) {
		if broken.Load() {
			return 0, errors.New("statfs /srv: input/output error")
		}
		return d.free()
	}
	broken.Store(true)
	if _, err := h.m.Create(context.Background(), me, "t2", true); err != nil {
		t.Fatalf("a create on an unreadable disk: %v", err)
	}
	if r := h.m.Disk(); r.Checked || !strings.Contains(r.Problem, "input/output error") {
		t.Fatalf("the report on an unreadable disk: %+v", r)
	}
	broken.Store(false)
	if r := h.m.Disk(); !r.Checked || r.Problem != "" {
		t.Fatalf("the report once the disk reads again: %+v", r)
	}
}

// diskSandbox creates a sandbox through the harness and returns its ID and clone, subscribed to idle reports.
func diskSandbox(t *testing.T, h *idleHarness) (string, *idleClone, error) {
	t.Helper()
	cr, err := h.m.Create(context.Background(), me, "t2", true)
	if err != nil {
		return "", nil, err
	}
	s, _ := h.m.get(me, cr.ID)
	s.mu.Lock()
	c := s.clone.(*idleClone)
	s.mu.Unlock()
	h.step()
	if _, err := c.Mux(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return c.guest.IdleSubscribers() == 1 })
	c.sid = cr.ID
	return cr.ID, c, nil
}

// toLocalNow moves warm-capable sandboxes to local in one memory-pressure idle step.
func toLocalNow(h *idleHarness, clones ...*idleClone) {
	for _, c := range clones {
		h.idle(c, nil)
	}
	h.now = h.now.Add(31 * time.Second)
	h.step()
	h.stepMemoryLow()
}

// Issue 534 review, third round: the independent check's sequence. Four sandboxes go local, two creates are admitted
// and the next refused; the four wakes find no room and are refused, retryably, and stay local; every running guest
// rewrites its whole disk, and the free space stays above the reserve.
func TestWakesTheDiskCannotHoldAreRefusedAndTheDiskStaysAboveItsReserve(t *testing.T) {
	const diskMiB = 2000
	need := diskMiB + 1000 + diskSlackMiB
	h, d := newDiskHarness(t, 1000+4*need+100, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second,
		DiskReserveMiB: 1000, DiskMiB: map[string]int{"t2": diskMiB}})
	var local []string
	var clones []*idleClone
	for range 4 {
		id, c, err := diskSandbox(t, h)
		if err != nil {
			t.Fatal(err)
		}
		local, clones = append(local, id), append(clones, c)
	}
	toLocalNow(h, clones...)
	for _, id := range local {
		if h.state(id) != StateLocal {
			t.Fatalf("setup: %s is %s", id, h.state(id))
		}
	}
	running := 0
	for {
		if _, _, err := diskSandbox(t, h); errors.Is(err, ErrDiskFull) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		running++
	}
	if running != 2 {
		t.Fatalf("admitted %d creates beside four local sandboxes, want 2", running)
	}
	for _, id := range local {
		if _, _, err := h.m.Use(context.Background(), me, id); !errors.Is(err, ErrDiskFull) {
			t.Fatalf("the wake of %s: %v", id, err)
		}
		if h.state(id) != StateLocal {
			t.Fatalf("%s after its refused wake: %s", id, h.state(id))
		}
	}
	if r := h.m.Disk(); r.WakesRefused != 4 || r.CannotWake != 4 {
		t.Fatalf("the report: %+v", r)
	}
	for range running {
		d.other.Add(diskMiB) // every running guest rewrites its whole disk
	}
	if b, _ := d.free(); b>>20 < 1000 {
		t.Fatalf("the disk fell below its reserve: %d MiB free", b>>20)
	}
}

// Issue 534 review, third round: a wake at the memory cap and with no disk room succeeds when moving warm sandboxes to
// local frees both: their VMs owed more than their checkpoints take.
func TestAWakeAtTheCapsMovesWarmSandboxesToMakeRoom(t *testing.T) {
	const diskMiB = 2000
	need := diskMiB + 1000 + diskSlackMiB
	h, _ := newDiskHarness(t, 1000+1000+2*need+100, Options{Idle: 30 * time.Second, LocalAfter: time.Hour,
		DiskReserveMiB: 1000, DiskMiB: map[string]int{"t2": diskMiB}, MemCapMiB: 2*1026 + 10})
	a, ca, err := diskSandbox(t, h)
	if err != nil {
		t.Fatal(err)
	}
	h.idle(ca, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	sa, _ := h.m.get(me, a)
	sa.mu.Lock()
	h.m.toLocal(context.Background(), sa)
	sa.mu.Unlock()
	if h.state(a) != StateLocal {
		t.Fatalf("setup: %s", h.state(a))
	}
	var warm []*idleClone
	for range 2 {
		_, c, err := diskSandbox(t, h)
		if err != nil {
			t.Fatal(err)
		}
		warm = append(warm, c)
	}
	for _, c := range warm {
		h.idle(c, nil)
	}
	h.now = h.now.Add(31 * time.Second)
	h.step()
	done, _, err := h.m.Use(context.Background(), me, a)
	if err != nil {
		t.Fatalf("a wake at both caps with warm sandboxes to move: %v (%+v)", err, h.m.Disk())
	}
	done()
	if h.state(a) != StateActive {
		t.Fatalf("after the wake: %s", h.state(a))
	}
}

// Issue 534 review, third round: a stop orders a busy sandbox without taking its lock. One that never had a
// checkpoint, busy at the stop's start, still moves before a woken one, so on a disk that holds one move it is kept and
// the woken one goes back to its checkpoint.
func TestABusySandboxWithoutACheckpointMovesFirstAtAStop(t *testing.T) {
	o := Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, DiskReserveMiB: 1000}
	h, d := newDiskHarness(t, 20000, o)
	b, _ := h.goLocal()
	done, _, err := h.m.Use(context.Background(), me, b)
	if err != nil {
		t.Fatal(err)
	}
	done()
	a, ca := h.create()
	ca.sid = a
	d.other.Store(0)
	f, _ := d.free()
	d.other.Store(f>>20 - int64(1000+diskSlackMiB+500)) // room for one checkpoint
	sa, _ := h.m.get(me, a)
	sa.mu.Lock() // busy at the stop's start: a call holds its lock
	go func() {
		time.Sleep(300 * time.Millisecond)
		sa.mu.Unlock()
	}()
	h.m.closeAll()
	h2 := newIdleHarness(t, d.root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, DiskFree: d.free,
		Max: 30, Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}})
	if n := h2.m.Recover(); n != 2 {
		t.Fatalf("%d sandboxes served after the restart, want both", n)
	}
}

// Issue 585: runner pool job VMs on the same disk are admitted live through the door and released when gone, so an
// idle host owes nothing for jobs and live job VMs cannot push the disk past its reserve.
func TestJobVMsOnTheSameDiskAreOwed(t *testing.T) {
	need := 1000 + diskSlackMiB
	h, _ := newDiskHarness(t, 1000+4*need+100, Options{Idle: -1, DiskReserveMiB: 1000})
	if r := h.m.Disk(); r.OwedMiB != 0 {
		t.Fatalf("with no job VMs running: %+v", r)
	}
	rel1, err := h.m.AdmitJob(context.Background(), 2*need)
	if err != nil {
		t.Fatalf("admit first job VM: %v", err)
	}
	if r := h.m.Disk(); r.OwedMiB != 2*need {
		t.Fatalf("while job VM runs: %+v", r)
	}
	// Two sandboxes fit beside the job VM; the third is refused.
	for range 2 {
		if _, err := h.m.Create(context.Background(), me, "t2", true); err != nil {
			t.Fatalf("create beside job VM: %v", err)
		}
	}
	if _, err := h.m.Create(context.Background(), me, "t2", true); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("third create beside job VM: %v", err)
	}
	// Another job VM that does not fit is refused like a sandbox create.
	if _, err := h.m.AdmitJob(context.Background(), need); !errors.Is(err, ErrDiskFull) || !strings.Contains(err.Error(), "job VM") {
		t.Fatalf("job VM past reserve: %v", err)
	}
	if h.m.CanAdmitJob(need) {
		t.Fatal("CanAdmitJob reported room on a full disk")
	}
	// Releasing (even twice) returns exact room so sandboxes and jobs fit again.
	rel1()
	rel1()
	if r := h.m.Disk(); r.OwedMiB != 2*need {
		t.Fatalf("after job VM released: %+v", r)
	}
	if !h.m.CanAdmitJob(2 * need) {
		t.Fatal("CanAdmitJob reported no room after job VM released")
	}
	rel2, err := h.m.AdmitJob(context.Background(), 2*need)
	if err != nil {
		t.Fatalf("job VM after release: %v", err)
	}
	rel2()

	// Concurrent job VM admissions and sandbox creates never pass the disk reserve.
	h2, _ := newDiskHarness(t, 500+5*need+10, Options{Idle: -1, DiskReserveMiB: 500})
	var admitted, refused atomic.Int64
	var wg sync.WaitGroup
	var relMu sync.Mutex
	var releases []func()
	for i := range 20 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				rel, err := h2.m.AdmitJob(context.Background(), need)
				switch {
				case err == nil:
					admitted.Add(1)
					relMu.Lock()
					releases = append(releases, rel)
					relMu.Unlock()
				case errors.Is(err, ErrDiskFull):
					refused.Add(1)
				default:
					t.Error(err)
				}
				return
			}
			_, err := h2.m.Create(context.Background(), me, "t2", true)
			switch {
			case err == nil:
				admitted.Add(1)
			case errors.Is(err, ErrDiskFull):
				refused.Add(1)
			default:
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if admitted.Load() != 5 || refused.Load() != 15 {
		t.Fatalf("concurrent jobs + creates: admitted %d, refused %d; want 5 and 15", admitted.Load(), refused.Load())
	}
	for _, rel := range releases {
		rel()
	}
}

// The order itself: a busy sandbox that never had a checkpoint is in the stop's first group, ahead of a woken one, and
// the first group waits only when the disk cannot hold every move.
func TestAStopOrdersABusySandboxByWhatItKnowsWithoutItsLock(t *testing.T) {
	h, _ := newDiskHarness(t, 20000, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, DiskReserveMiB: 1000})
	b, _ := h.goLocal()
	done, _, err := h.m.Use(context.Background(), me, b)
	if err != nil {
		t.Fatal(err)
	}
	done()
	a, _ := h.create()
	sa, _ := h.m.get(me, a)
	sb, _ := h.m.get(me, b)
	sa.mu.Lock()
	first, moveMiB := h.m.stopOrder([]*sandbox{sb, sa})
	live := []*sandbox{sb, sa}
	first2, _ := h.m.stopOrder(live)
	sa.mu.Unlock()
	if first != 1 || first2 != 1 || live[0] != sa || moveMiB != 2*(1000+diskSlackMiB) {
		t.Fatalf("a busy sandbox without a checkpoint: first %d, order %s %s, moves %d MiB", first, live[0].id, live[1].id, moveMiB)
	}
}

// Ready clones, and clones being made ready, owe their disks: the warm command writes to them before a create takes
// one. They owe no checkpoint: they are dropped, never moved.
func TestReadyClonesOweTheirDisks(t *testing.T) {
	h, _ := newDiskHarness(t, 100000, Options{Idle: -1, DiskReserveMiB: 1000, DiskMiB: map[string]int{"t2": 2000},
		Ready: map[string]int{"t2": 2}})
	h.m.refill(context.Background())
	waitFor(t, func() bool { h.m.mu.Lock(); defer h.m.mu.Unlock(); return len(h.m.ready["t2"]) == 2 })
	if r := h.m.Disk(); r.OwedMiB != 2*2000 {
		t.Fatalf("two ready clones of a 2000 MiB disk owe %d MiB", r.OwedMiB)
	}
}

// Issue 534, last round: the count of sandboxes that cannot wake is read from the current state, so it clears when
// room returns (here, running sandboxes are deleted), not only when the refused sandbox's owner calls again; the
// refusals of the last hour stay reported beside it.
func TestTheSandboxesThatCannotWakeClearWhenRoomReturns(t *testing.T) {
	const diskMiB = 2000
	need := diskMiB + 1000 + diskSlackMiB
	h, _ := newDiskHarness(t, 1000+1000+2*need+100, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second,
		DiskReserveMiB: 1000, DiskMiB: map[string]int{"t2": diskMiB}})
	local, lc, err := diskSandbox(t, h)
	if err != nil {
		t.Fatal(err)
	}
	toLocalNow(h, lc)
	var running []string
	for range 2 {
		id, _, err := diskSandbox(t, h)
		if err != nil {
			t.Fatal(err)
		}
		running = append(running, id)
	}
	if _, _, err := h.m.Use(context.Background(), me, local); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("setup: the wake: %v", err)
	}
	if r := h.m.Disk(); r.CannotWake != 1 || r.WakesRefusedHour != 1 {
		t.Fatalf("after the refusal: %+v", r)
	}
	for _, id := range running {
		if err := h.m.Destroy(me, id); err != nil {
			t.Fatal(err)
		}
	}
	if r := h.m.Disk(); r.CannotWake != 0 || r.WakesRefusedHour != 1 {
		t.Fatalf("once room returned: %+v", r)
	}
	h.now = h.now.Add(61 * time.Minute)
	if r := h.m.Disk(); r.WakesRefusedHour != 0 {
		t.Fatalf("an hour later: %+v", r)
	}
}

// Issue 586: a sandbox paused in memory (warm, API-paused, or lease-paused) cannot write to its disk, so it owes only
// its next move to local (moveOf). Its disk growth is re-admitted through the door before it resumes; a resume the
// disk cannot hold is refused retryably (503 disk_full), leaves the sandbox paused and intact, and resumes once room
// returns. Moving a warm sandbox that already released its disk growth frees no worst-case disk room, so a refused
// create moves nothing.
func TestPausedInMemorySandboxesOweOnlyTheirMoveToLocalAndResumeThroughTheDoor(t *testing.T) {
	const diskMiB, memMiB, reserve = 8192, 1000, 1000
	moveNeed := memMiB + diskSlackMiB
	fullNeed := diskMiB + moveNeed
	// Room for 1 active sandbox plus 5 paused-in-memory sandboxes (not 2 active sandboxes!).
	capMiB := reserve + fullNeed + 5*moveNeed + 100
	h, _ := newDiskHarness(t, capMiB, Options{Idle: 30 * time.Second, LocalAfter: time.Hour,
		DiskReserveMiB: reserve, DiskMiB: map[string]int{"t2": diskMiB}})
	ctx := context.Background()

	// 1. Create a sandbox, pause it to warm: its owed disk drops from fullNeed to moveNeed.
	warmID, warmClone, err := diskSandbox(t, h)
	if err != nil {
		t.Fatal(err)
	}
	if r := h.m.Disk(); r.OwedMiB != fullNeed {
		t.Fatalf("active sandbox owes %d MiB, want %d", r.OwedMiB, fullNeed)
	}
	h.idle(warmClone, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if h.state(warmID) != StateWarm {
		t.Fatalf("expected warm, got %s", h.state(warmID))
	}
	if r := h.m.Disk(); r.OwedMiB != moveNeed {
		t.Fatalf("warm sandbox owes %d MiB, want %d (moveOf only)", r.OwedMiB, moveNeed)
	}

	// 2. API-paused sandbox also drops from fullNeed to moveNeed.
	apiID, _, err := diskSandbox(t, h)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.m.Pause(ctx, me, apiID); err != nil {
		t.Fatal(err)
	}
	if r := h.m.Disk(); r.OwedMiB != 2*moveNeed {
		t.Fatalf("warm + API-paused owe %d MiB, want %d", r.OwedMiB, 2*moveNeed)
	}

	// 3. Lease-paused sandbox also drops from fullNeed to moveNeed.
	h.m.EnableLeases()
	leaseID, _, err := diskSandbox(t, h)
	if err != nil {
		t.Fatal(err)
	}
	// Keep warmID and apiID renewed; let leaseID expire.
	h.m.Leases(h.now.Add(10*time.Minute), map[string]int{warmID: 1, apiID: 1})
	h.now = h.now.Add(ProvisionalLease + time.Second)
	h.m.sweep(ctx)
	if r := h.m.Disk(); r.OwedMiB != 3*moveNeed {
		t.Fatalf("warm + API-paused + lease-paused owe %d MiB, want %d", r.OwedMiB, 3*moveNeed)
	}

	// 4. Create an active sandbox beside the three paused ones (impossible before #586, which held 3*fullNeed).
	activeID, _, err := diskSandbox(t, h)
	if err != nil {
		t.Fatalf("create beside three paused sandboxes: %v", err)
	}
	h.m.Leases(h.now.Add(10*time.Minute), map[string]int{warmID: 1, apiID: 1, activeID: 1, leaseID: 1})
	if r := h.m.Disk(); r.OwedMiB != 3*moveNeed+fullNeed {
		t.Fatalf("3 paused + 1 active owe %d MiB, want %d", r.OwedMiB, 3*moveNeed+fullNeed)
	}

	// 5. A create that cannot fit refuses at once without moving warm sandboxes to local.
	if _, err := h.m.Create(ctx, me, "t2", true); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("create past room: %v", err)
	}
	if h.state(warmID) != StateWarm {
		t.Fatalf("warm sandbox moved for a refused create: %s", h.state(warmID))
	}

	// 6. Resuming warm, API-paused, or lease-paused sandboxes fails with retryable disk_full and keeps them paused.
	if _, _, err := h.m.Use(ctx, me, warmID); !errors.Is(err, ErrDiskFull) || !strings.Contains(err.Error(), "stays paused") {
		t.Fatalf("warm resume on full disk: %v", err)
	}
	if h.state(warmID) != StateWarm {
		t.Fatalf("warm sandbox state after refused resume: %s", h.state(warmID))
	}
	if err := h.m.Resume(ctx, me, apiID); !errors.Is(err, ErrDiskFull) || !strings.Contains(err.Error(), "stays paused") {
		t.Fatalf("API resume on full disk: %v", err)
	}
	if err := h.m.Resume(ctx, me, leaseID); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("lease resume on full disk: %v", err)
	}
	rr := httptest.NewRecorder()
	dpFail(rr, errResumeDiskFull)
	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" || !strings.Contains(rr.Body.String(), `"disk_full"`) {
		t.Fatalf("refused resume HTTP answer: %d %v %s", rr.Code, rr.Header(), rr.Body.String())
	}
	if r := h.m.Disk(); r.WakesRefused != 3 || r.CannotWake != 3 {
		t.Fatalf("after 3 refused resumes: %+v", r)
	}

	// 7. Destroying the active sandbox returns disk room: CannotWake clears and a paused sandbox resumes cleanly.
	if err := h.m.Destroy(me, activeID); err != nil {
		t.Fatal(err)
	}
	if r := h.m.Disk(); r.CannotWake != 0 || r.OwedMiB != 3*moveNeed {
		t.Fatalf("after active deleted: %+v", r)
	}
	done, _, err := h.m.Use(ctx, me, warmID)
	if err != nil {
		t.Fatalf("warm resume once room returned: %v", err)
	}
	done()
	if r := h.m.Disk(); r.OwedMiB != fullNeed+2*moveNeed {
		t.Fatalf("after warm resumed: %+v", r)
	}

	// 8. Destroying a paused sandbox and moving one to local leave OwedMiB exact (zero leak).
	if err := h.m.Destroy(me, apiID); err != nil {
		t.Fatal(err)
	}
	if err := h.m.Destroy(me, leaseID); err != nil {
		t.Fatal(err)
	}
	if err := h.m.Destroy(me, warmID); err != nil {
		t.Fatal(err)
	}
	if r := h.m.Disk(); r.OwedMiB != 0 {
		t.Fatalf("after all deleted: %+v", r)
	}
}

// Issue 586: when a paused sandbox's resume passes disk admission and is then refused by the memory guard, its disk
// credit is rolled back cleanly with zero leak.
func TestRefusedMemoryResumeRollsBackDiskCredit(t *testing.T) {
	const diskMiB, memMiB, reserve = 4000, 1000, 1000
	moveNeed := memMiB + diskSlackMiB
	// Cap holds 1 active (1026 MiB) + 1 warm holding 100 MiB (126 MiB), not 2 active (2052 MiB).
	h, _ := newDiskHarness(t, 50000, Options{Idle: 30 * time.Second, LocalAfter: time.Hour,
		DiskReserveMiB: reserve, DiskMiB: map[string]int{"t2": diskMiB}, MemCapMiB: 1500, ResumeWait: 50 * time.Millisecond})
	ctx := context.Background()
	warmID, c, err := diskSandbox(t, h)
	if err != nil {
		t.Fatal(err)
	}
	c.held.Store(100)
	c.noLocal.Store(true)
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if _, _, err := diskSandbox(t, h); err != nil {
		t.Fatal(err)
	}
	before := h.m.Disk().OwedMiB
	if before != (diskMiB+moveNeed)+moveNeed {
		t.Fatalf("before resume: owed %d", before)
	}
	if _, _, err := h.m.Use(ctx, me, warmID); !errors.Is(err, ErrHostFull) {
		t.Fatalf("expected ErrHostFull, got %v", err)
	}
	if after := h.m.Disk().OwedMiB; after != before {
		t.Fatalf("disk credit leaked on refused memory resume: owed %d, want %d", after, before)
	}
}

// Regression test: relieveFor and scanMovable subtract s.diskCredit so moving an already-credited warm sandbox does
// not inflate diskRelieving while keeping diskRelievingWrite equal to moveOf(template).
func TestRelieveForSubtractsPausedDiskCredit(t *testing.T) {
	const diskMiB, memMiB, reserve = 4000, 1000, 1000
	moveNeed := memMiB + diskSlackMiB
	h, _ := newDiskHarness(t, 50000, Options{Idle: 30 * time.Second, LocalAfter: time.Hour,
		DiskReserveMiB: reserve, DiskMiB: map[string]int{"t2": diskMiB}})
	_, cw, err := diskSandbox(t, h)
	if err != nil {
		t.Fatal(err)
	}
	h.idle(cw, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if movMem, movDisk := h.m.movable(nil); movMem != h.m.memOf("t2") || movDisk != 0 {
		t.Fatalf("movable with paused diskCredit = (%d, %d), want (%d, 0)", movMem, movDisk, h.m.memOf("t2"))
	}
	h.rt.stall = make(chan struct{})
	done := make(chan bool, 1)
	go func() { done <- h.m.relieveOne(context.Background(), nil) }()
	waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
	h.m.mu.Lock()
	gotCount, gotRel, gotWrite := h.m.movingCount, h.m.diskRelieving, h.m.diskRelievingWrite
	h.m.mu.Unlock()
	close(h.rt.stall)
	if !<-done {
		t.Fatal("relieveOne returned false")
	}
	if gotCount != 1 || gotRel != 0 || gotWrite != moveNeed {
		t.Fatalf("during relief: movingCount=%d diskRelieving=%d diskRelievingWrite=%d, want 1, 0, %d",
			gotCount, gotRel, gotWrite, moveNeed)
	}
	h.m.mu.Lock()
	leaked := h.m.movingCount != 0 || h.m.diskRelieving != 0 || h.m.diskRelievingWrite != 0
	h.m.mu.Unlock()
	if leaked {
		t.Fatal("relief counters leaked after relieveOne finished")
	}
}

// Regression test: startResume counts and drops ready clones alongside startWake when disk room is short.
func TestStartResumeCountsAndDropsReadyClone(t *testing.T) {
	const diskMiB, memMiB, reserve = 2000, 1000, 1000
	moveNeed := memMiB + diskSlackMiB
	fullNeed := diskMiB + moveNeed
	h, _ := newDiskHarness(t, reserve+fullNeed+100, Options{Idle: 30 * time.Second, LocalAfter: time.Hour,
		DiskReserveMiB: reserve, DiskMiB: map[string]int{"t2": diskMiB}})
	ctx := context.Background()
	warmID, cw, err := diskSandbox(t, h)
	if err != nil {
		t.Fatal(err)
	}
	h.idle(cw, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	rc, err := h.rt.Restore(ctx, "t2", "ready-1")
	if err != nil {
		t.Fatal(err)
	}
	h.m.mu.Lock()
	h.m.addVM("t2", 1)
	h.m.ready["t2"] = append(h.m.ready["t2"], rc)
	rm, rd, rcnt := h.m.readyMemLocked(start{kind: startResume}), h.m.readyDiskLocked(start{kind: startResume}), h.m.readyCountLocked(start{kind: startResume})
	h.m.mu.Unlock()
	if rm != h.m.memOf("t2") || rd != diskMiB || rcnt != 1 {
		t.Fatalf("ready helpers for startResume = (%d, %d, %d), want (%d, %d, 1)", rm, rd, rcnt, h.m.memOf("t2"), diskMiB)
	}
	releaseUse, _, err := h.m.Use(ctx, me, warmID)
	if err != nil {
		t.Fatalf("warm resume should drop ready clone for disk room: %v", err)
	}
	releaseUse()
	h.m.mu.Lock()
	remaining := len(h.m.ready["t2"])
	h.m.mu.Unlock()
	if remaining != 0 || h.m.Disk().OwedMiB != fullNeed {
		t.Fatalf("after resume: ready=%d owed=%d, want 0 and %d", remaining, h.m.Disk().OwedMiB, fullNeed)
	}
}

// Regression test: admitResume checks disk and memory atomically when wait is false, honors m.stopping, and rolls back
// disk credit with wakeFreedLocked (not freedLocked) when wait is true so timer-resume backoff stays intact.
func TestAdmitResumeNoWaitAtomicAndRollbackKeepsFreedGen(t *testing.T) {
	const diskMiB = 4000
	h, _ := newDiskHarness(t, 50000, Options{Idle: 30 * time.Second, LocalAfter: time.Hour,
		DiskReserveMiB: 1000, DiskMiB: map[string]int{"t2": diskMiB}, MemCapMiB: 1500, ResumeWait: 30 * time.Millisecond})
	ctx := context.Background()
	warmID, c, err := diskSandbox(t, h)
	if err != nil {
		t.Fatal(err)
	}
	c.held.Store(100)
	c.noLocal.Store(true)
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if _, _, err := diskSandbox(t, h); err != nil {
		t.Fatal(err)
	}
	s, err := h.m.get(me, warmID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	wantMemCredit := s.credit
	h.m.mu.Lock()
	genBefore := h.m.freedGen
	passesBefore := h.m.doorPasses[startResume]
	pausedBefore := h.m.pausedDiskMiB
	h.m.mu.Unlock()

	if err := h.m.admitResume(ctx, s, false); !errors.Is(err, ErrHostFull) {
		t.Fatalf("wait=false with full memory: got %v, want ErrHostFull", err)
	}
	h.m.mu.Lock()
	if s.diskCredit != diskMiB || s.credit != wantMemCredit || h.m.pausedDiskMiB != pausedBefore ||
		h.m.doorPasses[startResume] != passesBefore || h.m.freedGen != genBefore {
		h.m.mu.Unlock()
		t.Fatalf("wait=false refusal mutated state: diskCredit=%d credit=%d paused=%d passes=%d freedGen=%d",
			s.diskCredit, s.credit, h.m.pausedDiskMiB, h.m.doorPasses[startResume], h.m.freedGen)
	}
	ch := h.m.freedChanLocked()
	h.m.mu.Unlock()

	if err := h.m.admitResume(ctx, s, true); !errors.Is(err, ErrHostFull) {
		t.Fatalf("wait=true with full memory: got %v, want ErrHostFull", err)
	}
	select {
	case <-ch:
	default:
		t.Fatal("wait=true disk rollback did not wake waiters on m.freed")
	}
	h.m.mu.Lock()
	// Expect exactly +1 freedGen from leaveQueueLocked; disk-credit rollback uses wakeFreedLocked and adds 0.
	if s.diskCredit != diskMiB || h.m.pausedDiskMiB != pausedBefore || h.m.freedGen != genBefore+1 {
		gotGen, gotPaused := h.m.freedGen, h.m.pausedDiskMiB
		h.m.mu.Unlock()
		t.Fatalf("wait=true rollback: diskCredit=%d paused=%d freedGen=%d, want %d, %d, %d",
			s.diskCredit, gotPaused, gotGen, diskMiB, pausedBefore, genBefore+1)
	}
	h.m.stopping = true
	h.m.mu.Unlock()
	if err := h.m.admitResume(ctx, s, false); !errors.Is(err, ErrStopping) {
		t.Fatalf("wait=false while stopping: got %v, want ErrStopping", err)
	}
	h.m.mu.Lock()
	h.m.stopping = false
	h.m.mu.Unlock()
}

// Regression test: dropVMLocked clears both in-flight relief accounting and paused disk credit, advancing memFreedSeq
// only when memUsed strictly drops.
func TestDropVMLockedClearsMoveAndDiskCredit(t *testing.T) {
	const diskMiB = 2000
	h, _ := newDiskHarness(t, 50000, Options{Idle: -1, DiskReserveMiB: 1000, DiskMiB: map[string]int{"t2": diskMiB}})
	cr, err := h.m.Create(context.Background(), me, "t2", true)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := h.m.get(me, cr.ID)
	s.mu.Lock()
	defer s.mu.Unlock()
	h.m.mu.Lock()
	defer h.m.mu.Unlock()
	s.moving, s.movingMiB, s.movingDiskMiB, s.movingDiskWrite = true, 100, 50, 200
	h.m.movingCount, h.m.memMoving, h.m.diskRelieving, h.m.diskRelievingWrite = 1, 100, 50, 200
	s.diskCredit = diskMiB
	h.m.pausedDiskMiB = diskMiB
	seqBefore, genBefore := h.m.memFreedSeq, h.m.freedGen
	delete(h.m.live, cr.ID)
	h.m.dropVMLocked(s)
	if s.moving || h.m.movingCount != 0 || h.m.memMoving != 0 || h.m.diskRelieving != 0 || h.m.diskRelievingWrite != 0 {
		t.Fatalf("dropVMLocked left relief counters set: moving=%v count=%d mem=%d disk=%d write=%d",
			s.moving, h.m.movingCount, h.m.memMoving, h.m.diskRelieving, h.m.diskRelievingWrite)
	}
	if s.diskCredit != 0 || h.m.pausedDiskMiB != 0 {
		t.Fatalf("dropVMLocked left disk credit: s=%d paused=%d", s.diskCredit, h.m.pausedDiskMiB)
	}
	if h.m.memFreedSeq != seqBefore+1 || h.m.freedGen != genBefore+1 {
		t.Fatalf("dropVMLocked with memUsed drop: seq=%d gen=%d, want %d and %d",
			h.m.memFreedSeq, h.m.freedGen, seqBefore+1, genBefore+1)
	}

	// Zero-memory template drop still calls freedLocked without advancing memFreedSeq.
	zero := &sandbox{id: "h-0000000000000000", template: "t2", credit: h.m.memOf("t2")}
	h.m.count++
	h.m.vmDiskMiB += h.m.diskOf("t2")
	seqBefore, genBefore = h.m.memFreedSeq, h.m.freedGen
	h.m.dropVMLocked(zero)
	if h.m.memFreedSeq != seqBefore || h.m.freedGen != genBefore+1 {
		t.Fatalf("dropVMLocked without memUsed drop: seq=%d gen=%d, want %d and %d",
			h.m.memFreedSeq, h.m.freedGen, seqBefore, genBefore+1)
	}
}

// On a jailed host, creates drop idle ready clones to reclaim disk room (canDropReady), so Disk().RoomMiB must add
// back readyDiskLocked(startCreate) the same way Memory().FreeMiB adds back teamReadyMemLocked: an idle host holding
// only droppable ready clones must report RoomMiB > 0 instead of starving placement with freeMiB=0.
func TestDiskRoomCountsDroppableReadyClonesOnJailedHost(t *testing.T) {
	ctx := context.Background()
	rt := newJailedFakeRuntime(t.TempDir(), true)
	team := "tq3k2a7bc5de9"
	tmpl := "u" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// 16 GiB free disk, 10 GiB reserve => 6 GiB net free before ready clones; 6 vCPUs cap.
	// Configured default template disk is 2 GiB, 2 vCPUs; each team ready clone owes 2 GiB on disk and 2 vCPUs.
	// With 3 ready clones stocked (6 GiB disk, 6 vCPUs), raw disk avail = 0 MiB and raw budget ClassCI freeVCPUs = 0,
	// whereas dropping them yields 6144 - 2048 - diskSlackMiB = 4032 MiB of disk room and 6 free vCPUs for a create.
	const freeMiB = 16384
	const reserveMiB = 10240
	const diskMiB = 2048
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap: capacity.Resources{VCPUs: 6, MemMiB: 32768, DiskMiB: freeMiB - reserveMiB},
	})
	m := New(rt, Options{
		Ready:               map[string]int{"default": 1},
		Sizes:               map[string]Size{"default": {VCPUs: 2, MemMiB: 2048}},
		DiskMiB:             map[string]int{"default": diskMiB},
		Max:                 16,
		Budget:              budget,
		MemCapMiB:           32768,
		DiskFree:            func() (int64, error) { return int64(freeMiB) << 20, nil },
		DiskReserveMiB:      reserveMiB,
		ReadyRecent:         1,
		ReadyRecentBurst:    3,
		ReadyRecentBurstFor: 5 * time.Minute,
		TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
	}, "h-disk-ready")
	m.tt.mu.Lock()
	m.tt.ready[tmpl] = teamTemplateInfo{
		team:     team,
		size:     Size{VCPUs: 2, MemMiB: 2048},
		diskMiB:  diskMiB,
		lastUsed: time.Now(),
	}
	m.tt.mu.Unlock()

	// The three creates (each destroyed) make the team recent with a burst of 3, before the refill loop runs: a clone
	// being made owes its disk and cannot be dropped, so one filling between two creates would leave the next create
	// (its disk, memory and slack: 4160 MiB) short of the 6 GiB net and refuse it disk_full.
	o := Owner{Team: team, Session: "s1"}
	for i := 0; i < 3; i++ {
		cr, err := m.Create(ctx, o, tmpl, false)
		if err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
		if err := m.Destroy(o, cr.ID); err != nil {
			t.Fatalf("destroy %d: %v", i, err)
		}
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go m.Run(runCtx)
	m.poke()
	waitFor(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[teamTemplate{team: team, template: tmpl}]) == 3 && m.fillingAll() == 0
	})

	d := m.Disk()
	if !d.Checked {
		t.Fatalf("expected Disk().Checked = true, got %+v", d)
	}
	// OwedMiB still reports the true committed disk owed by the 3 ready clones.
	if d.OwedMiB != 3*diskMiB {
		t.Fatalf("OwedMiB = %d, want %d", d.OwedMiB, 3*diskMiB)
	}
	// Without adding back readyDiskLocked(startCreate), RoomMiB would be 0 here.
	wantRoom := (freeMiB - reserveMiB) - diskMiB - diskSlackMiB
	if d.RoomMiB != wantRoom {
		t.Fatalf("RoomMiB = %d, want %d (full report: %+v)", d.RoomMiB, wantRoom, d)
	}
	// Raw budget ClassCI headroom has 0 free vCPUs because the 3 ready clones hold all 6 vCPUs;
	// DroppableReadyCapacity must add them back using signed headroom so host freeVcpus and sandboxRoom stay > 0.
	if rawRoom, _, _ := budget.Snapshot(capacity.ClassCI); rawRoom.VCPUs != 0 {
		t.Fatalf("raw ClassCI freeVCPUs with 3 ready clones filling 6-vCPU cap = %d, want 0", rawRoom.VCPUs)
	}
	rc := m.DroppableReadyCapacity()
	wantReadyMem := 3 * m.memOf(tmpl)
	if !rc.HasVCPUs || rc.ReadyVCPUs != 6 || rc.FreeVCPUs != 6 || !rc.HasMem || rc.ReadyMemMiB != wantReadyMem || rc.FreeMemMiB != 32768 {
		t.Fatalf("DroppableReadyCapacity = %+v, want ready=(6,%d) free=(6,32768)", rc, wantReadyMem)
	}
	// Wake CPU overcommit pushes signed headroom below 0: adding back 6 ready vCPUs to -4 headroom must yield 2, not 6.
	budget.Charge(capacity.ClassSandbox, capacity.Resources{VCPUs: 4})
	over := m.DroppableReadyCapacity()
	budget.Release(capacity.ClassSandbox, capacity.Resources{VCPUs: 4})
	if over.FreeVCPUs != 2 {
		t.Fatalf("DroppableReadyCapacity under 4-vCPU wake overcommit = %+v, want FreeVCPUs=2", over)
	}
	// Another team's create must actually succeed by dropping ready clones, matching RoomMiB > 0.
	other := Owner{Team: "tz7m4p2qx6wa3", Session: "s2"}
	cr, err := m.Create(ctx, other, "default", false)
	if err != nil {
		t.Fatalf("other team create on idle host with ready clones failed: %v", err)
	}
	_ = m.Destroy(other, cr.ID)

	// Unjailed host regression check: unshaped creates on unjailed hosts do not drop other templates' ready clones,
	// so Disk().RoomMiB and DroppableReadyCapacity must NOT add back ready clones there.
	unjailedBudget := capacity.NewBudget(capacity.BudgetConfig{
		Cap: capacity.Resources{VCPUs: 4, MemMiB: 16384},
	})
	unjailed, _ := newDiskHarness(t, 2*diskMiB+reserveMiB, Options{
		Budget:         unjailedBudget,
		Sizes:          map[string]Size{"t2": {VCPUs: 2, MemMiB: 1024}},
		DiskReserveMiB: reserveMiB,
		DiskMiB:        map[string]int{"t2": diskMiB},
		Ready:          map[string]int{"t2": 2},
	})
	unjailed.m.refill(ctx)
	waitFor(t, func() bool {
		unjailed.m.mu.Lock()
		defer unjailed.m.mu.Unlock()
		return len(unjailed.m.ready["t2"]) == 2 && unjailed.m.fillingAll() == 0
	})
	if ud := unjailed.m.Disk(); ud.RoomMiB != 0 {
		t.Fatalf("unjailed RoomMiB with 2 ready clones filling disk = %d, want 0 (report: %+v)", ud.RoomMiB, ud)
	}
	if urc := unjailed.m.DroppableReadyCapacity(); urc != (ReadyCapacity{}) {
		t.Fatalf("unjailed DroppableReadyCapacity = %+v, want zero", urc)
	}
}

// Issue 1390: a host's create room is figured for its smallest template, not cut by its largest one's disk. A host
// with 10,000 MiB free above its reserve and a 50,000 MiB template still has room for a create of its 100 MiB one, and
// reports the disk before any template's (RoomDiskMiB) so the controller holds the larger template to its own disk.
func TestDiskRoomIsFiguredForTheSmallestTemplateNotTheLargest(t *testing.T) {
	h, _ := newDiskHarness(t, 1000+10000, Options{Idle: -1, DiskReserveMiB: 1000,
		DiskMiB: map[string]int{"t2": 100, "big": 50000}})
	d := h.m.Disk()
	if !d.Checked || d.RoomDiskMiB != 10000-diskSlackMiB || d.RoomMiB != 10000-diskSlackMiB-100 {
		t.Fatalf("room %+v, want RoomDiskMiB %d and RoomMiB %d", d, 10000-diskSlackMiB, 10000-diskSlackMiB-100)
	}
	// The smallest template's create fits: 100 MiB of disk and its 1,000 MiB checkpoint.
	if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
		t.Fatalf("a create the reported room holds: %v", err)
	}
	// One template's disk is its room's bound.
	one, _ := newDiskHarness(t, 1000+10000, Options{Idle: -1, DiskReserveMiB: 1000, DiskMiB: map[string]int{"t2": 2000}})
	if d := one.m.Disk(); d.RoomMiB != 10000-diskSlackMiB-2000 || d.RoomDiskMiB != 10000-diskSlackMiB {
		t.Fatalf("one template: %+v", d)
	}
}
