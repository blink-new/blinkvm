package sbx

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Issue 424: a planned stop moves every sandbox it can to local first, active ones included, with an event saying so,
// and the restarted daemon serves them all.
func TestAPlannedStopMovesEveryCheckpointableSandboxToLocal(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 10})
	active, ca := h.create()
	ca.sid = active
	warm, cw := h.create()
	cw.sid = warm
	h.warmUp(warm, cw)
	local, _ := h.goLocalAfter(time.Hour)
	shared, cs := h.create() // a clone that cannot be checkpointed (a shared host's)
	cs.sid = shared
	cs.noLocal.Store(true)

	h.m.closeAll()

	if ca.locals.Load() != 1 || cw.locals.Load() != 1 {
		t.Fatalf("moved to local: active %d, warm %d", ca.locals.Load(), cw.locals.Load())
	}
	if ca.pauses.Load() == 0 {
		t.Fatal("an active sandbox moved to local without being paused first")
	}
	if cs.locals.Load() != 0 {
		t.Fatal("a sandbox that cannot be checkpointed was moved")
	}
	for _, c := range []*idleClone{ca, cw} {
		rec, err := readRecord(c.dir)
		if err != nil || len(rec.Events) == 0 || rec.Events[len(rec.Events)-1].Type != "stopped_to_local" {
			t.Fatalf("%s's record after the stop: %+v %v", c.sid, rec.Events, err)
		}
	}
	if n := recoverOn(t, root); n != 3 {
		t.Fatalf("the restarted daemon serves %d sandboxes, want 3 (active, warm and local)", n)
	}
	_ = local
}

// Calls during and after a stop are refused as retryable, never answered "not found".
func TestCallsDuringAStopAreRefusedAsRetryable(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	h.m.closeAll()
	if _, err := h.m.Create(context.Background(), me, "t2", false); !errors.Is(err, ErrStopping) {
		t.Fatalf("a create during the stop: %v", err)
	}
	if _, _, err := h.m.Use(context.Background(), me, id); !errors.Is(err, ErrStopping) {
		t.Fatalf("a call during the stop: %v", err)
	}
}

// A sandbox the budget leaves no time for has only its VM ended. One woken from a checkpoint goes back to it: its record
// returns beside it with an event saying what was lost, and the restarted daemon serves it.
func TestAStopOutOfTimeRollsAWokenSandboxBackToItsCheckpoint(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: time.Hour, StopBudget: time.Nanosecond})
	id, c := h.goLocalAfter(time.Hour)
	done, _, err := h.m.Use(context.Background(), me, id) // woken: its checkpoint is retired, as its VM's memory
	if err != nil {
		t.Fatal(err)
	}
	done()
	if _, err := os.Stat(filepath.Join(c.dir, retiredName)); err != nil {
		t.Fatalf("the woken sandbox's checkpoint is not retired: %v", err)
	}
	time.Sleep(time.Millisecond)
	h.m.closeAll()
	if c.endVMs.Load() != 1 || c.locals.Load() != 1 {
		t.Fatalf("out of time: %d VMs ended, %d moves to local (want 1 and the first move only)", c.endVMs.Load(), c.locals.Load())
	}
	rec, err := readRecord(c.dir)
	if err != nil || len(rec.Events) == 0 || rec.Events[len(rec.Events)-1].Type != "rolled_back" ||
		!strings.HasPrefix(rec.Events[len(rec.Events)-1].Message, causeStop) {
		t.Fatalf("the record after the stop (its event names the stop): %+v %v", rec.Events, err)
	}
	if _, err := os.Stat(filepath.Join(c.dir, retiredName)); !os.IsNotExist(err) {
		t.Fatalf("the checkpoint is still retired: %v", err)
	}
	if n := recoverOn(t, root); n != 1 {
		t.Fatalf("the restarted daemon serves %d, want the sandbox at its checkpoint", n)
	}
}

// wokenFromLocal makes a sandbox that went local and was woken: its checkpoint is retired, as its VM's memory.
func (h *idleHarness) wokenFromLocal() (string, *idleClone) {
	h.t.Helper()
	id, c := h.goLocalAfter(time.Hour)
	done, _, err := h.m.Use(context.Background(), me, id)
	if err != nil {
		h.t.Fatal(err)
	}
	done()
	return id, c
}

// Review of #480, finding 1: a woken sandbox whose move fails during the stop, or one an earlier failed move left
// unable to move, goes back to its checkpoint with an event, and the restarted daemon serves both.
func TestAStopThatCannotMoveASandboxRollsItBack(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 10})
	_, failing := h.wokenFromLocal()
	failing.failLocal.Store(true)
	_, stuck := h.wokenFromLocal()
	stuck.noLocal.Store(true)
	h.m.closeAll()
	for _, c := range []*idleClone{failing, stuck} {
		rec, err := readRecord(c.dir)
		if err != nil || len(rec.Events) == 0 || rec.Events[len(rec.Events)-1].Type != "rolled_back" {
			t.Fatalf("%s's record after the stop: %+v %v", c.sid, rec.Events, err)
		}
		if c.endVMs.Load() != 1 {
			t.Fatalf("%s: %d VMs ended", c.sid, c.endVMs.Load())
		}
	}
	if n := recoverOn(t, root); n != 2 {
		t.Fatalf("the restarted daemon serves %d, want both at their checkpoints", n)
	}
}

// An active sandbox that never had a checkpoint, which the budget does not reach, ends: it has nothing on disk.
func TestAStopOutOfTimeEndsASandboxThatNeverHadACheckpoint(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: time.Hour, StopBudget: time.Nanosecond})
	id, c := h.create()
	c.sid = id
	time.Sleep(time.Millisecond)
	h.m.closeAll()
	if c.endVMs.Load() != 1 || c.locals.Load() != 0 {
		t.Fatalf("%d VMs ended, %d moves", c.endVMs.Load(), c.locals.Load())
	}
	if n := recoverOn(t, root); n != 0 {
		t.Fatalf("served %d", n)
	}
}

// Review of #480, finding 3: a create that finishes after the stop began is refused (and its VM released), never
// answered 201 and then lost.
func TestACreateRacingTheStopIsRefused(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	c, err := h.rt.Restore(context.Background(), "t2", "x")
	if err != nil {
		t.Fatal(err)
	}
	h.m.mu.Lock()
	h.m.addVM("t2", 1)
	h.m.stopping = true
	h.m.mu.Unlock()
	if _, err := h.m.register(me, "t2", c, "new", ""); !errors.Is(err, ErrStopping) {
		t.Fatalf("register during the stop: %v", err)
	}
	h.m.mu.Lock()
	defer h.m.mu.Unlock()
	if len(h.m.live) != 0 || h.m.count != 0 {
		t.Fatalf("the refused create stayed: %d live, %d counted", len(h.m.live), h.m.count)
	}
}

// Review of #480, note 5: those that never had a checkpoint go first, then the rest smallest first.
func TestAStopMovesTheSandboxesWithMostToLoseFirst(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 10})
	woken, _ := h.wokenFromLocal()
	fresh, cf := h.create()
	cf.sid = fresh
	var live []*sandbox
	for _, id := range []string{woken, fresh} {
		s, _ := h.m.get(me, id)
		live = append(live, s)
	}
	h.m.stopOrder(live)
	if live[0].id != fresh {
		t.Fatalf("order %s, %s: the sandbox with no checkpoint should go first", live[0].id, live[1].id)
	}
	// Within a group, the smallest move first; a local sandbox (nothing to move) after the woken ones.
	local, _ := h.goLocalAfter(time.Hour)
	big, cb := h.create()
	cb.sid = big
	small, cs := h.create()
	cs.sid = small
	cb.held.Store(900)
	cs.held.Store(100)
	live = live[:0]
	for _, id := range []string{local, big, woken, small} {
		s, _ := h.m.get(me, id)
		live = append(live, s)
	}
	h.m.stopOrder(live)
	var got []string
	for _, s := range live {
		got = append(got, s.id)
	}
	if want := []string{small, big, woken, local}; !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v (no checkpoint, smallest first; then woken; then local)", got, want)
	}
}

// Review of #480 (fresh review), finding 1: the stop's clock starts at its top. A sandbox whose lock is held (a
// checkpoint writing, a move, a wake) does not stretch the stop past its budget and grace.
func TestTheStopsClockStartsAtItsTop(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour,
		StopBudget: 100 * time.Millisecond})
	h.m.stopGrace = 100 * time.Millisecond
	id, c := h.create()
	c.sid = id
	s, _ := h.m.get(me, id)
	s.mu.Lock() // held 2 s, as by a large checkpoint writing
	go func() {
		time.Sleep(2 * time.Second)
		s.mu.Unlock()
	}()
	t0 := time.Now()
	h.m.closeAll()
	if d := time.Since(t0); d > 700*time.Millisecond {
		t.Fatalf("the stop took %s against a budget and grace of 200 ms", d)
	}
	h.m.mu.Lock()
	done := h.m.stopFinished
	h.m.mu.Unlock()
	<-done // its worker, once the lock is free, before the test's folders go
}

// Check of #480 at 2b09b85b: a sandbox busy at the stop's start (its lock held) is still handed to a worker, which
// waits for it and moves it.
func TestABusySandboxAtTheStopIsStillMoved(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, StopBudget: 30 * time.Second})
	id, c := h.create()
	c.sid = id
	s, _ := h.m.get(me, id)
	s.mu.Lock()
	go func() {
		time.Sleep(200 * time.Millisecond) // a checkpoint writing, then done
		s.mu.Unlock()
	}()
	h.m.closeAll()
	if c.locals.Load() != 1 {
		t.Fatalf("the busy sandbox was not moved: %d moves", c.locals.Load())
	}
}

// A woken sandbox whose lock is held when closeAll starts skips the upfront prepareRollback pass; stopOne still puts
// its rolled_back checkpoint record in place before the move to local begins.
func TestAStopGivesABusyWokenSandboxItsRecordBeforeItsMove(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, StopBudget: 30 * time.Second})
	id, c := h.goLocal()
	if err := h.m.Resume(ctx, me, id); err != nil && !errors.Is(err, ErrNotPaused) {
		t.Fatal(err)
	}
	if done, _, err := h.m.Use(ctx, me, id); err == nil {
		done()
	}
	if err := h.m.Pause(ctx, me, id); err != nil {
		t.Fatal(err)
	}
	s, err := h.m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	stall := make(chan struct{})
	h.rt.stall = stall
	h.m.minMoveTime = 0
	s.mu.Lock()
	stopped := make(chan struct{})
	go func() { h.m.closeAll(); close(stopped) }()
	pastUpfront := false
	for range 5000 {
		h.m.mu.Lock()
		ready := h.m.stopFinished != nil
		h.m.mu.Unlock()
		if ready {
			pastUpfront = true
			break
		}
		time.Sleep(time.Millisecond)
	}
	s.mu.Unlock()
	for range 5000 {
		if h.rt.stalled.Load() == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	rec, rerr := readRecord(c.dir)
	close(stall)
	<-stopped
	if !pastUpfront {
		t.Fatal("closeAll did not move past its upfront TryLock pass while s.mu was held")
	}
	if h.rt.stalled.Load() != 1 {
		t.Fatal("the stop did not move the busy sandbox")
	}
	if rerr != nil || len(rec.Events) == 0 || rec.Events[len(rec.Events)-1].Type != "rolled_back" {
		t.Fatalf("during the stop's move: %+v %v", rec.Events, rerr)
	}
}

// Check of #480 at 2b09b85b: closeAll moves in stopOrder's order: no checkpoint first, then woken, each smallest
// first (one worker, so the order shows).
func TestTheStopMovesInItsOrder(t *testing.T) {
	prev := stopWorkers
	t.Cleanup(func() { stopWorkers = prev })
	stopWorkers = 1
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 10})
	woken, cw := h.wokenFromLocal()
	big, cb := h.create()
	cb.sid = big
	small, cs := h.create()
	cs.sid = small
	cb.held.Store(900)
	cs.held.Store(100)
	cw.held.Store(50)
	h.rt.mu.Lock()
	h.rt.moveOrder = nil
	h.rt.mu.Unlock()
	h.m.closeAll()
	h.rt.mu.Lock()
	got := append([]string(nil), h.rt.moveOrder...)
	h.rt.mu.Unlock()
	if want := []string{cs.id, cb.id, cw.id}; !slices.Equal(got, want) {
		t.Fatalf("moves in order %v, want %v (no checkpoint smallest first, then the woken one)", got, want)
	}
	_ = woken
}

// Check of #480 at 2b09b85b (P3): once a stop has begun, a call that already passed its lookup wakes nothing; it is
// told to come back (host_stopping).
func TestAWakeOnceTheStopHasBegunIsRefused(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.goLocalAfter(time.Hour)
	h.m.mu.Lock()
	h.m.stopping = true
	h.m.mu.Unlock()
	wakes := c.wakes.Load()
	if _, _, err := h.m.Use(context.Background(), me, id); !errors.Is(err, ErrStopping) {
		t.Fatalf("a wake during the stop: %v", err)
	}
	if c.wakes.Load() != wakes {
		t.Fatal("the sandbox woke during the stop")
	}
}

// Check of #480 at 2b09b85b (P3): the stop's report counts only what this stop moved, never a local sandbox that
// carries an earlier stop's stopped_to_local event.
func TestTheStopReportCountsOnlyThisStopsMoves(t *testing.T) {
	var buf strings.Builder
	var mu sync.Mutex
	out := log.Writer()
	log.SetOutput(writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return buf.Write(p) }))
	t.Cleanup(func() { log.SetOutput(out) })
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, _ := h.goLocalAfter(time.Hour)
	s, _ := h.m.get(me, id)
	s.mu.Lock()
	s.addEvent(Event{At: time.Now(), Type: "stopped_to_local", Message: "an earlier stop"})
	s.mu.Unlock()
	h.m.closeAll()
	mu.Lock()
	got := buf.String()
	mu.Unlock()
	if !strings.Contains(got, "stop_report: 1 sandboxes, 0 moved to local") {
		t.Fatalf("the report: %q", got)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// Once an evacuated paused sandbox is adopted on its target host, the controller sends `stop` at the raised epoch to
// the draining source host: that removes the paused copy from m.live so Busy() reaches 0 and waitNoSandboxes unblocks.
func TestEvacuatedPausedSandboxStopDropsBusyToZero(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, _ := h.goLocal()
	if err := h.m.Pause(ctx, me, id); err != nil {
		t.Fatalf("Pause: %v", err)
	}
	// Enable lease enforcement as odr-hostd does when connected to the controller so Manager.Stop applies.
	h.m.EnableLeases()
	h.m.Leases(time.Now().Add(time.Minute), map[string]int{id: 1})
	h.m.CloseNew()
	if got := h.m.Busy(); got != 1 {
		t.Fatalf("Busy before stop = %d, want 1", got)
	}
	// Controller sends stop at raised epoch 2 after target confirmed woken.
	h.m.Stop([]string{id}, map[string]int{id: 2})
	if got := h.m.Busy(); got != 0 {
		t.Fatalf("Busy after stop = %d, want 0", got)
	}
}
