package sbx

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// finishesWithin fails the test when f has not returned within d.
func finishesWithin(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s still waits after %s", what, d)
	}
}

// staysBlocked fails the test when f returns within d (it must wait for something the test releases), and returns a
// channel closed once f returns.
func staysBlocked(t *testing.T, d time.Duration, what string, f func()) <-chan struct{} {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
		t.Fatalf("%s did not wait", what)
	case <-time.After(d):
	}
	return done
}

// The lock's own rules: a slow operation releases it, Lock waits for the operation's end and its result, TryLock
// fails meanwhile, and LockState gets in at once, saying the operation runs.
func TestASandboxLockWaitsForItsSlowOperation(t *testing.T) {
	var l sandboxLock
	var state int
	l.Lock()
	op := l.beginOp(opToLocal)
	if l.TryLock() {
		t.Fatal("TryLock took the lock while an operation ran")
	}
	if !l.LockState() {
		t.Fatal("LockState did not see the operation")
	}
	l.Unlock()
	got := make(chan int, 1)
	go func() {
		l.Lock()
		v := state
		l.Unlock()
		got <- v
	}()
	select {
	case <-got:
		t.Fatal("Lock did not wait for the operation")
	case <-time.After(50 * time.Millisecond):
	}
	l.endOp(op)
	l.finishOp(op)
	state = 1 // the operation's result, applied before its caller lets go
	l.Unlock()
	if v := <-got; v != 1 {
		t.Fatalf("Lock saw state %d, want the operation's result 1", v)
	}
	if !l.TryLock() {
		t.Fatal("TryLock failed once the operation ended")
	}
	l.Unlock()
}

// Design audit #11: a move to local disk runs its checkpoint and flushes with the sandbox's lock released. Calls that
// only read the sandbox (a list, the host's report, the meter) and a repeated pause answer meanwhile; a resume, which
// needs its VM, waits for the move and then wakes it from local.
func TestAMoveRunsItsDiskIOWithTheSandboxLockReleased(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 30 * time.Second})
	id, c := h.create()
	c.sid = id
	if err := h.m.Pause(ctx, me, id); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(31 * time.Second)
	h.rt.stall = make(chan struct{})
	h.m.idleTick(ctx)
	waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })

	finishesWithin(t, 2*time.Second, "a list during the move", func() {
		if got := h.state(id); got != StatePaused {
			t.Errorf("listed state %s during the move, want %s", got, StatePaused)
		}
	})
	finishesWithin(t, 2*time.Second, "the host's report during the move", func() { _ = h.m.All() })
	finishesWithin(t, 2*time.Second, "the meter during the move", func() {
		for _, v := range h.m.VMs() {
			if v.ID == id && !v.Paused {
				t.Errorf("the meter billed a VM a move owns: %+v", v)
			}
		}
	})
	finishesWithin(t, 2*time.Second, "a second pause during the move", func() {
		if err := h.m.Pause(ctx, me, id); err != nil {
			t.Errorf("a second pause during the move: %v", err)
		}
	})

	var resumeErr error
	resumed := staysBlocked(t, 100*time.Millisecond, "a resume during the move", func() { resumeErr = h.m.Resume(ctx, me, id) })
	close(h.rt.stall)
	<-resumed
	if resumeErr != nil {
		t.Fatalf("resume after the move: %v", resumeErr)
	}
	h.m.idleWork.wait()
	if got := c.locals.Load(); got != 1 {
		t.Fatalf("moves to local %d, want 1", got)
	}
	if got := h.rt.loads.Load(); got != 1 {
		t.Fatalf("wakes from local %d, want 1: the resume waited for the move, then woke it", got)
	}
}

// A setTimeout acknowledges a lifetime the sandbox's record must hold, so during a move it answers only once the
// move has ended and the local record holds it: a daemon that dies right after the answer still serves the lifetime
// asked for.
func TestASetTimeoutDuringAMoveAnswersOnceTheRecordHoldsIt(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 30 * time.Second})
	id, c := h.create()
	c.sid = id
	h.warmUp(id, c)
	h.now = h.now.Add(31 * time.Second)
	var low atomic.Bool
	low.Store(true)
	h.m.o.MemoryLow = low.Load // a warm sandbox moves under memory pressure
	h.rt.stall = make(chan struct{})
	h.m.idleTick(ctx)
	waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
	at := h.now.Add(3 * time.Hour).Truncate(time.Second)
	var setErr error
	set := staysBlocked(t, 100*time.Millisecond, "a setTimeout during the move", func() {
		_, _, _, setErr = h.m.ExpireRev(me, id, at)
	})
	close(h.rt.stall)
	<-set
	if setErr != nil {
		t.Fatal(setErr)
	}
	h.m.idleWork.wait()
	low.Store(false)
	if got := h.state(id); got != StateLocal {
		t.Fatalf("state %s, want %s", got, StateLocal)
	}
	rec, err := readRecord(c.LocalDir())
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Expires.Equal(at) {
		t.Fatalf("local record expires %v, want the %v the setTimeout answered", rec.Expires, at)
	}
}

// A workload timer's wake never queues behind moves: a move holds the disk, and the timer still wakes its sandbox on
// time.
func TestATimerWakeNeverWaitsBehindMoves(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 30 * time.Second, Max: 8})
	tid, tc := h.create()
	tc.sid = tid
	var paused []string
	for range 2 {
		id, c := h.create()
		c.sid = id
		paused = append(paused, id)
	}
	next := h.now.Add(90 * time.Second)
	h.idle(tc, &next)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if got := h.state(tid); got != StateWarm {
		t.Fatalf("timer sandbox %s, want %s", got, StateWarm)
	}
	// Two owners pause theirs now: their moves to local come due with the timer.
	for _, id := range paused {
		if err := h.m.Pause(ctx, me, id); err != nil {
			t.Fatal(err)
		}
	}
	h.rt.stall = make(chan struct{})
	h.now = next.Add(-resumeLead)
	h.m.idleTick(ctx)
	waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
	waitFor(t, func() bool { return h.state(tid) == StateActive })
	if n := h.rt.stalled.Load(); n != 1 {
		t.Fatalf("moves under way %d, want one at a time and still on the disk while the timer woke", n)
	}
	close(h.rt.stall)
	h.m.idleWork.wait()
	for _, id := range paused {
		if got := h.state(id); got != StatePaused {
			t.Fatalf("paused sandbox %s, want %s", got, StatePaused)
		}
	}
}

// A move that waits for its turn yields to a call that comes first: the owner's resume runs at once, and the queued
// move then finds the sandbox running and leaves it.
func TestAQueuedMoveYieldsToTheCallThatCameFirst(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 30 * time.Second, Max: 8})
	var ids []string
	var clones []*idleClone
	for range 2 {
		id, c := h.create()
		c.sid = id
		if err := h.m.Pause(ctx, me, id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		clones = append(clones, c)
		h.now = h.now.Add(time.Second) // paused in order: the first moves first
	}
	h.now = h.now.Add(31 * time.Second)
	h.rt.stall = make(chan struct{})
	h.m.idleTick(ctx)
	waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
	if clones[0].tries.Load() != 1 || clones[1].tries.Load() != 0 {
		t.Fatalf("move tries %d %d, want the oldest moving and the other queued", clones[0].tries.Load(), clones[1].tries.Load())
	}
	finishesWithin(t, 2*time.Second, "the resume of a sandbox whose move is only queued", func() {
		if err := h.m.Resume(ctx, me, ids[1]); err != nil {
			t.Errorf("resume: %v", err)
		}
	})
	close(h.rt.stall)
	h.m.idleWork.wait()
	if got := clones[1].tries.Load(); got != 0 {
		t.Fatalf("the resumed sandbox's queued move ran %d times, want 0", got)
	}
	if got := h.state(ids[1]); got != StateActive {
		t.Fatalf("the resumed sandbox is %s, want %s", got, StateActive)
	}
}

// Moves go one at a time, oldest first, each deciding after the last one's memory is back: once the oldest paused
// sandbox's move restores headroom, a younger one that would move only for lack of it stays in RAM.
func TestMovesRunOneAtATimeAndStopOnceTheHostHasRoomAgain(t *testing.T) {
	ctx := context.Background()
	var oc atomic.Pointer[idleClone]
	h := newIdleHarness(t, t.TempDir(), Options{
		Idle: 30 * time.Second, LocalAfter: 30 * time.Second, LocalAfterHeadroom: 10 * time.Minute, Max: 20,
		MemCapMiB: 16384, MemReserveMiB: 2048,
		MemAvailableMiB: func() int {
			if c := oc.Load(); c != nil && c.locals.Load() > 0 {
				return 12288 // the old one's move gave its memory back
			}
			return 3072 // under the 4096 floor: no headroom
		},
	})
	oid, c := h.create()
	c.sid = oid
	oc.Store(c)
	yid, yc := h.create()
	yc.sid = yid
	if err := h.m.Pause(ctx, me, oid); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(10*time.Minute + 15*time.Second)
	if err := h.m.Pause(ctx, me, yid); err != nil {
		t.Fatal(err)
	}
	// The old one, paused 11 minutes, moves whatever the headroom; the young one, paused 45 s, only for lack of it.
	h.now = h.now.Add(45 * time.Second)
	h.step()
	if got := c.locals.Load(); got != 1 {
		t.Fatalf("old sandbox's moves %d, want 1", got)
	}
	if got := yc.tries.Load(); got != 0 {
		t.Fatalf("young sandbox's moves %d, want 0: the old one's move restored headroom", got)
	}
}

// A slow reclaim before one sandbox's pause holds that sandbox only: another sandbox's timer wake runs meanwhile.
func TestASlowReclaimNeverDelaysAnotherSandboxsTimerWake(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 8})
	aid, ac := h.create()
	ac.sid = aid
	bid, bc := h.create()
	bc.sid = bid
	next := h.now.Add(120 * time.Second)
	h.idle(bc, &next)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if got := h.state(bid); got != StateWarm {
		t.Fatalf("timer sandbox %s, want %s", got, StateWarm)
	}
	h.idle(ac, nil)
	gate := make(chan struct{})
	ac.guest.HoldReclaims(gate)
	h.m.idleTick(ctx) // the idle one's pause: its reclaim holds its lock and a worker
	waitFor(t, func() bool { return len(ac.guest.ReclaimArgs()) == 1 })
	h.advance(next.Add(-resumeLead).Sub(h.now)) // the other's timer comes due while that reclaim still runs
	h.m.idleTick(ctx)
	waitFor(t, func() bool { return bc.resumes.Load() == 1 })
	if got := ac.pauses.Load(); got != 0 {
		t.Fatalf("the timer wake came after the other's pause (pauses %d): it waited for that reclaim", got)
	}
	close(gate)
	h.m.idleWork.wait()
	if got := h.state(aid); got != StateWarm {
		t.Fatalf("reclaimed sandbox %s, want %s", got, StateWarm)
	}
	if got := h.state(bid); got != StateActive {
		t.Fatalf("timer sandbox %s, want %s", got, StateActive)
	}
}

// A workload timer that comes due goes ahead of its sandbox's queued move: memory pressure queued the warm sandbox
// behind another move, and its timer wakes it while that move still runs.
func TestADueTimerGoesAheadOfItsSandboxsQueuedMove(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 8})
	qid, qc := h.create()
	qc.sid = qid
	wid, wc := h.create()
	wc.sid = wid
	if err := h.m.Pause(ctx, me, qid); err != nil { // the oldest: it moves first
		t.Fatal(err)
	}
	next := h.now.Add(120 * time.Second)
	h.idle(wc, &next)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if got := h.state(wid); got != StateWarm {
		t.Fatalf("timer sandbox %s, want %s", got, StateWarm)
	}
	var low atomic.Bool
	low.Store(true)
	h.m.o.MemoryLow = low.Load
	h.rt.stall = make(chan struct{})
	h.m.idleTick(ctx)
	waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
	if qc.tries.Load() != 1 || wc.tries.Load() != 0 {
		t.Fatalf("move tries %d %d, want the paused one moving and the timer one queued", qc.tries.Load(), wc.tries.Load())
	}
	h.advance(next.Add(-resumeLead).Sub(h.now)) // a move is under way: the clock moves under its lock
	h.m.idleTick(ctx)
	waitFor(t, func() bool { return wc.resumes.Load() == 1 })
	low.Store(false)
	close(h.rt.stall)
	h.m.idleWork.wait()
	if got := h.state(wid); got != StateActive {
		t.Fatalf("timer sandbox %s, want %s", got, StateActive)
	}
	if got := wc.tries.Load(); got != 0 {
		t.Fatalf("timer sandbox's queued move ran %d times, want 0", got)
	}
}

// cpuClone is an idleClone that reports its VM's CPU time.
type cpuClone struct {
	*idleClone
	cpu atomic.Int64
}

func (c *cpuClone) CPUTime() (time.Duration, bool) { return time.Duration(c.cpu.Load()), true }

// A pause that waited for a free worker pauses only a VM still idle: one whose CPU picked up since the tick sampled
// it stays running.
func TestAQueuedPauseLeavesAVMWhoseCPUPickedUp(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	s, err := h.m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	cc := &cpuClone{idleClone: c}
	s.mu.Lock()
	s.clone = cc
	s.mu.Unlock()
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step() // the host's first CPU sample opens its window: no pause yet
	h.now = h.now.Add(time.Second)
	for range idleQuickWorkers { // every quick worker busy: the pause waits its turn
		h.m.idleWork.quick <- struct{}{}
	}
	h.m.idleTick(ctx)
	cc.cpu.Add(int64(500 * time.Millisecond)) // its workload starts computing
	h.advance(time.Second)
	for range idleQuickWorkers {
		<-h.m.idleWork.quick
	}
	h.m.idleWork.wait()
	if got := h.state(id); got != StateActive {
		t.Fatalf("state %s, want %s: its CPU picked up after the tick", got, StateActive)
	}
	if got := c.pauses.Load(); got != 0 {
		t.Fatalf("pauses %d, want 0", got)
	}
}

// A timer due between two ticks is served at its own time: the tick before it arms the wake, and the wake starts at
// the timer's resume lead (resumeLead) with no tick in between.
func TestATimerWakeDueBetweenTicksStartsAtItsOwnTime(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	next := h.now.Add(90 * time.Second)
	h.idle(c, &next)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if got := h.state(id); got != StateWarm {
		t.Fatalf("state %s, want %s", got, StateWarm)
	}
	h.m.idleTickEvery.Store(int64(time.Second))
	h.advance(next.Add(-resumeLead).Sub(h.now) - 800*time.Millisecond) // due 800 ms after this tick
	h.m.idleTick(ctx)
	h.advance(800 * time.Millisecond) // the manager's clock reaches the resume time before the armed wake fires
	if got := c.resumes.Load(); got != 0 {
		t.Fatalf("resumes %d right after the tick, want 0: the timer is not due yet", got)
	}
	waitFor(t, func() bool { return c.resumes.Load() == 1 })
	h.m.idleWork.wait()
	if got := h.state(id); got != StateActive {
		t.Fatalf("state %s, want %s", got, StateActive)
	}
}

// infoOfID is the listing of one sandbox.
func infoOfID(t *testing.T, m *Manager, id string) Info {
	t.Helper()
	for _, i := range m.List(me) {
		if i.ID == id {
			return i
		}
	}
	t.Fatalf("sandbox %s not listed", id)
	return Info{}
}

// A host that received a Spot interruption notice stops pausing and waking sandboxes, so its final flush finds each
// as it is: a pause that waited for a worker never runs, and a timer that comes due leaves its sandbox warm.
func TestAHostBeingReclaimedNeverPausesOrWakesASandbox(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 8})
	aid, ac := h.create()
	ac.sid = aid
	bid, bc := h.create()
	bc.sid = bid
	next := h.now.Add(120 * time.Second)
	h.idle(bc, &next)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if got := h.state(bid); got != StateWarm {
		t.Fatalf("timer sandbox %s, want %s", got, StateWarm)
	}
	h.idle(ac, nil)
	for range idleQuickWorkers { // every quick worker busy: the idle one's pause waits its turn
		h.m.idleWork.quick <- struct{}{}
	}
	h.m.idleTick(ctx)
	h.m.StopIdling() // the Spot notice arrives
	for range idleQuickWorkers {
		<-h.m.idleWork.quick
	}
	h.m.idleWork.wait()
	h.advance(next.Add(-resumeLead).Sub(h.now))
	h.step()
	if got := h.state(aid); got != StateActive || ac.pauses.Load() != 0 {
		t.Fatalf("idle sandbox %s with %d pauses, want %s and none", got, ac.pauses.Load(), StateActive)
	}
	if got := h.state(bid); got != StateWarm || bc.resumes.Load() != 0 {
		t.Fatalf("timer sandbox %s with %d resumes, want %s and none", got, bc.resumes.Load(), StateWarm)
	}
}

// A timer due between two ticks goes ahead of its sandbox's queued move too: the tick arms it, and it wakes the
// sandbox at its own time while the move before it still runs.
func TestAnArmedTimerGoesAheadOfItsSandboxsQueuedMove(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 8})
	qid, qc := h.create()
	qc.sid = qid
	wid, wc := h.create()
	wc.sid = wid
	if err := h.m.Pause(ctx, me, qid); err != nil { // the oldest: it moves first
		t.Fatal(err)
	}
	next := h.now.Add(120 * time.Second)
	h.idle(wc, &next)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	var low atomic.Bool
	low.Store(true)
	h.m.o.MemoryLow = low.Load
	h.rt.stall = make(chan struct{})
	h.m.idleTick(ctx)
	waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
	h.m.idleTickEvery.Store(int64(time.Second))
	h.advance(next.Add(-resumeLead).Sub(h.now) - 800*time.Millisecond) // due 800 ms after this tick
	h.m.idleTick(ctx)
	h.advance(800 * time.Millisecond)
	waitFor(t, func() bool { return wc.resumes.Load() == 1 })
	low.Store(false)
	close(h.rt.stall)
	h.m.idleWork.wait()
	if got := wc.tries.Load(); got != 0 {
		t.Fatalf("timer sandbox's queued move ran %d times, want 0", got)
	}
}

// failingCheckpointClone is an idleClone whose durable paused checkpoint fails.
type failingCheckpointClone struct {
	*idleClone
	attempts atomic.Int64
}

func (c *failingCheckpointClone) CheckpointPaused(context.Context, []byte) error {
	c.attempts.Add(1)
	return errors.New("no space left on device")
}

// A paused sandbox whose durable checkpoint fails moves to local as before, in its turn with the other moves.
func TestAFailedPausedCheckpointMovesInItsTurn(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{
		Idle: 30 * time.Second, LocalAfter: 30 * time.Second, LocalAfterHeadroom: 10 * time.Minute, Max: 20,
		MemCapMiB: 16384, MemReserveMiB: 2048, MemAvailableMiB: func() int { return 12288 },
	})
	oid, oc := h.create()
	oc.sid = oid
	fid, fc := h.create()
	fc.sid = fid
	s, err := h.m.get(me, fid)
	if err != nil {
		t.Fatal(err)
	}
	failing := &failingCheckpointClone{idleClone: fc}
	s.mu.Lock()
	s.clone = failing
	s.mu.Unlock()
	if err := h.m.Pause(ctx, me, oid); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(10*time.Minute + 15*time.Second)
	if err := h.m.Pause(ctx, me, fid); err != nil {
		t.Fatal(err)
	}
	// The old one, paused 11 minutes, moves; the young one, paused 45 s with headroom, takes its durable checkpoint,
	// which fails, so it moves too.
	h.now = h.now.Add(45 * time.Second)
	h.step()
	if failing.attempts.Load() != 1 || oc.locals.Load() != 1 || fc.locals.Load() != 1 {
		t.Fatalf("checkpoint attempts %d, moves %d and %d: want 1 attempt and both moved", failing.attempts.Load(),
			oc.locals.Load(), fc.locals.Load())
	}
}

// gatedCheckpointClone is an idleClone whose durable paused checkpoint holds until its gate opens.
type gatedCheckpointClone struct {
	*idleClone
	gate     chan struct{}
	attempts atomic.Int64
}

func (c *gatedCheckpointClone) CheckpointPaused(context.Context, []byte) error {
	c.attempts.Add(1)
	<-c.gate
	return nil
}

// Moves and durable checkpoints write one at a time: two side by side on one disk each took several times as long, and
// a call that needs the sandbox waits for all of it.
func TestACheckpointAndAMoveNeverWriteAtOnce(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{
		Idle: 30 * time.Second, LocalAfter: 30 * time.Second, LocalAfterHeadroom: 10 * time.Minute, Max: 20,
		MemCapMiB: 16384, MemReserveMiB: 2048, MemAvailableMiB: func() int { return 12288 },
	})
	oid, oc := h.create()
	oc.sid = oid
	gid, gc := h.create()
	gc.sid = gid
	s, err := h.m.get(me, gid)
	if err != nil {
		t.Fatal(err)
	}
	gated := &gatedCheckpointClone{idleClone: gc, gate: make(chan struct{})}
	s.mu.Lock()
	s.clone = gated
	s.mu.Unlock()
	if err := h.m.Pause(ctx, me, oid); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(10*time.Minute + 15*time.Second)
	if err := h.m.Pause(ctx, me, gid); err != nil {
		t.Fatal(err)
	}
	// The old one, paused 11 minutes, moves; the young one, paused 45 s with headroom, takes its durable checkpoint.
	h.now = h.now.Add(45 * time.Second)
	h.rt.stall = make(chan struct{})
	h.m.idleTick(ctx)
	waitFor(t, func() bool { return h.rt.stalled.Load() == 1 || gated.attempts.Load() == 1 })
	time.Sleep(100 * time.Millisecond)
	if h.rt.stalled.Load() == 1 && gated.attempts.Load() == 1 {
		t.Fatal("a move and a checkpoint wrote at once")
	}
	close(h.rt.stall)
	close(gated.gate)
	h.m.idleWork.wait()
	if oc.locals.Load() != 1 || gated.attempts.Load() != 1 {
		t.Fatalf("move %d, checkpoint attempts %d: want both done in turn", oc.locals.Load(), gated.attempts.Load())
	}
	if n := cap(h.m.idleWork.turn); n != 1 {
		t.Fatalf("disk turn holds %d, want 1", n)
	}
}

// A disk step stuck far longer than any normal one (a VMM that stopped answering) holds up the next only for the turn's
// wait: a move queued behind it runs beside it after that.
func TestAStuckDiskStepHoldsUpTheNextOnlyForAWhile(t *testing.T) {
	ctx := context.Background()
	var low atomic.Bool // read by the steps' goroutines: set before any runs
	h := newIdleHarness(t, t.TempDir(), Options{
		Idle: 30 * time.Second, LocalAfter: 30 * time.Second, LocalAfterHeadroom: 10 * time.Minute, Max: 20,
		MemCapMiB: 16384, MemReserveMiB: 2048, MemAvailableMiB: func() int { return 12288 }, MemoryLow: low.Load,
	})
	h.m.idleWork.turnWait = 200 * time.Millisecond
	oid, oc := h.create()
	oc.sid = oid
	gid, gc := h.create()
	gc.sid = gid
	s, err := h.m.get(me, gid)
	if err != nil {
		t.Fatal(err)
	}
	stuck := &gatedCheckpointClone{idleClone: gc, gate: make(chan struct{})}
	s.mu.Lock()
	s.clone = stuck
	s.mu.Unlock()
	if err := h.m.Pause(ctx, me, gid); err != nil {
		t.Fatal(err)
	}
	h.advance(31 * time.Second)
	h.m.idleTick(ctx) // its durable checkpoint, the only disk step so far, takes the turn and never ends
	waitFor(t, func() bool { return stuck.attempts.Load() == 1 })
	if err := h.m.Pause(ctx, me, oid); err != nil {
		t.Fatal(err)
	}
	low.Store(true) // the other must move now
	waitFor(t, func() bool {
		h.m.idleTick(ctx)
		return oc.locals.Load() == 1
	})
	if stuck.attempts.Load() != 1 {
		t.Fatalf("checkpoint attempts %d, want the stuck one still running", stuck.attempts.Load())
	}
	low.Store(false)
	close(stuck.gate)
	h.m.idleWork.wait()
}

// A step waits for the disk turn only until its holder has had it for turnWait, and every later step runs at once
// while that holder keeps it; a new holder gets its own turnWait, counted from when it took the turn.
func TestTheDiskTurnWaitsOnlyUntilItsHolderHasHadItTurnWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newIdleWork()
		wait := w.turnWait
		took := func(want bool, after time.Duration) {
			t.Helper()
			start := time.Now()
			res := make(chan bool, 1)
			go func() { res <- w.takeDiskTurn() }()
			select {
			case got := <-res:
				if d := time.Since(start); got != want || d != after {
					t.Fatalf("took the turn %v after %s, want %v after %s", got, d, want, after)
				}
			case <-time.After(10 * wait):
				t.Fatalf("still waiting for the turn after %s, want %v after %s", 10*wait, want, after)
			}
		}
		took(true, 0)     // free
		took(false, wait) // held: waits out the holder's turnWait
		took(false, 0)    // still held past turnWait: no new wait
		w.giveDiskTurn()
		took(true, 0)
		time.Sleep(wait / 3)
		took(false, wait-wait/3) // the new holder's own turnWait, from when it took the turn
		w.giveDiskTurn()
		if n := len(w.turn); n != 0 {
			t.Fatalf("turn tokens held %d, want 0", n)
		}
	})
}

// panickyClone is an idleClone whose durable paused checkpoint fails and whose move to local panics.
type panickyClone struct{ *idleClone }

func (c *panickyClone) CheckpointPaused(context.Context, []byte) error {
	return errors.New("no space left on device")
}
func (c *panickyClone) ToLocal(context.Context, []byte) error { panic("boom") }

// A failed checkpoint's fallback move that panics gives the move turn back: the moves after it still run.
func TestAPanickingFallbackMoveGivesTheMoveTurnBack(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{
		Idle: 30 * time.Second, LocalAfter: 30 * time.Second, LocalAfterHeadroom: 10 * time.Minute, Max: 20,
		MemCapMiB: 16384, MemReserveMiB: 2048, MemAvailableMiB: func() int { return 12288 },
	})
	pid, pc := h.create()
	pc.sid = pid
	qid, qc := h.create()
	qc.sid = qid
	s, err := h.m.get(me, pid)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.clone = &panickyClone{idleClone: pc}
	s.mu.Unlock()
	if err := h.m.Pause(ctx, me, pid); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(31 * time.Second)
	h.step() // its checkpoint fails, and the move after it panics
	if err := h.m.Pause(ctx, me, qid); err != nil {
		t.Fatal(err)
	}
	var low atomic.Bool
	low.Store(true)
	h.m.o.MemoryLow = low.Load
	finishesWithin(t, 5*time.Second, "the next move", func() { h.step() })
	low.Store(false)
	if got := qc.locals.Load(); got != 1 {
		t.Fatalf("the next move ran %d times, want 1", got)
	}
}

// A listing during a move shows the last checkpoint kept: the move's revision and time appear only once it is on
// disk.
func TestAListingDuringAMoveShowsTheLastKeptCheckpoint(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 30 * time.Second})
	id, c := h.create()
	c.sid = id
	if err := h.m.Pause(ctx, me, id); err != nil {
		t.Fatal(err)
	}
	before := infoOfID(t, h.m, id)
	h.now = h.now.Add(31 * time.Second)
	h.rt.stall = make(chan struct{})
	h.m.idleTick(ctx)
	waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
	during := infoOfID(t, h.m, id)
	if during.CheckpointRev != before.CheckpointRev || during.CkGen != before.CkGen {
		t.Fatalf("during the move: revision %d gen %d, want the last kept %d %d", during.CheckpointRev, during.CkGen,
			before.CheckpointRev, before.CkGen)
	}
	close(h.rt.stall)
	h.m.idleWork.wait()
	after := infoOfID(t, h.m, id)
	if after.CheckpointRev != before.CheckpointRev+1 || after.CkGen <= before.CkGen || after.LastCheckpointAt == nil {
		t.Fatalf("after the move: %+v, want the next revision and a checkpoint time", after)
	}
}

// A reclaim that blocks past reclaimTimeout (2 s) aborts idlePause so single-threaded blink-guest is never frozen
// mid-syscall (issue #2008). The sandbox stays active, backs off before retrying so a slow reclaim never spins the
// idle loop, and pauses cleanly once a later tick's reclaim completes.
func TestIdlePauseAbortsWhenReclaimTimesOut(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 8})
	id, c := h.create()
	c.sid = id
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)

	gate := make(chan struct{})
	var closeGate sync.Once
	release := func() { closeGate.Do(func() { close(gate) }) }
	t.Cleanup(release)

	c.guest.HoldReclaims(gate)
	t0 := time.Now()
	h.step()
	elapsed := time.Since(t0)

	if elapsed < reclaimTimeout {
		t.Fatalf("reclaim step returned after %v, want at least %v", elapsed, reclaimTimeout)
	}
	if got := len(c.guest.ReclaimArgs()); got != 1 {
		t.Fatalf("sys.reclaim sent %d times, want 1", got)
	}
	if got := c.pauses.Load(); got != 0 {
		t.Fatalf("pauses = %d after reclaim timeout, want 0 (must not freeze guest mid-syscall)", got)
	}
	if got := h.state(id); got != StateActive {
		t.Fatalf("state = %s after reclaim timeout, want %s", got, StateActive)
	}

	// An immediate next tick before reclaimBackoffMin must NOT retry sys.reclaim or pause.
	c.guest.HoldReclaims(nil)
	release()
	h.now = h.now.Add(reclaimBackoffMin / 2)
	h.step()
	if got := len(c.guest.ReclaimArgs()); got != 1 {
		t.Fatalf("sys.reclaim retried during backoff (%d calls, want 1)", got)
	}
	if got := c.pauses.Load(); got != 0 {
		t.Fatalf("pauses = %d during backoff, want 0", got)
	}

	// Once the backoff elapses, the next idle tick retries and pauses the sandbox cleanly.
	h.now = h.now.Add(reclaimBackoffMin)
	h.step()
	if got := len(c.guest.ReclaimArgs()); got != 2 {
		t.Fatalf("sys.reclaim sent %d times after backoff, want 2", got)
	}
	if got := c.pauses.Load(); got != 1 {
		t.Fatalf("pauses = %d after retry, want 1", got)
	}
	if got := h.state(id); got != StateWarm {
		t.Fatalf("state = %s after retry, want %s", got, StateWarm)
	}
}

// A guest that answers sys.reclaim with an error (e.g. an older agent returning unknown_op) still pauses cleanly:
// only a timeout, cancellation, or transport failure where the guest may still be inside the syscall aborts idlePause.
func TestIdlePauseProceedsWhenReclaimReturnsGuestError(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 8})
	id, c := h.create()
	c.sid = id
	c.guest.FailOp("sys.reclaim", 1)
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if got := len(c.guest.ReclaimArgs()); got != 1 {
		t.Fatalf("sys.reclaim sent %d times, want 1", got)
	}
	if got := c.pauses.Load(); got != 1 {
		t.Fatalf("pauses = %d after guest error reply, want 1", got)
	}
	if got := h.state(id); got != StateWarm {
		t.Fatalf("state = %s after guest error reply, want %s", got, StateWarm)
	}
}

// A disconnected mux (ErrConnectionLost) while sys.reclaim is in flight fails closed, aborts idlePause, and records
// retry backoff instead of pausing without confirmation that the guest exited sys.reclaim.
func TestIdlePauseAbortsWhenReclaimLosesConnection(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 8})
	id, c := h.create()
	c.sid = id
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)

	gate := make(chan struct{})
	var closeGate sync.Once
	release := func() { closeGate.Do(func() { close(gate) }) }
	t.Cleanup(release)

	c.guest.HoldReclaims(gate)
	h.m.idleTick(context.Background())
	waitFor(t, func() bool { return len(c.guest.ReclaimArgs()) == 1 })

	// Drop the mux while sys.reclaim is in flight so reclaimVia deterministically hits ErrConnectionLost.
	if err := c.mc.Close(); err != nil {
		t.Fatal(err)
	}
	h.m.idleWork.wait()

	if got := c.pauses.Load(); got != 0 {
		t.Fatalf("pauses = %d after connection_lost reclaim, want 0", got)
	}
	if got := h.state(id); got != StateActive {
		t.Fatalf("state = %s after connection_lost reclaim, want %s", got, StateActive)
	}
	s, err := h.m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	retryAt := s.idle.reclaimRetry
	s.mu.Unlock()
	if retryAt.IsZero() {
		t.Fatalf("reclaimRetry was not set after connection_lost abort")
	}
}
