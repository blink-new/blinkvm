package sbx

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// leaseBackRig is a host with the store and the headroom policy prod runs (LocalAfter 30 s, LocalAfterHeadroom as
// given, plenty of free memory) and leases on, and one sandbox on it whose upload delay (leaseBackUploadDelay) the test
// chose. Its clock is read under a lock: a move to local reads it on the idle work's goroutine.
type leaseBackRig struct {
	t   *testing.T
	m   *Manager
	st  *fakeStore
	rt  *pausedCheckpointRuntime
	pc  *pausedCheckpointClone
	s   *sandbox
	id  string
	mu  sync.Mutex
	now time.Time
}

func newLeaseBackRig(t *testing.T, headroom time.Duration, delay func(time.Duration) bool) *leaseBackRig {
	t.Helper()
	r := &leaseBackRig{t: t, st: &fakeStore{}, now: time.Unix(1_800_000_000, 0)}
	r.rt = &pausedCheckpointRuntime{idleRuntime: &idleRuntime{t: t, root: t.TempDir()}}
	r.m = New(r.rt, Options{
		Idle:               30 * time.Second,
		LocalAfter:         30 * time.Second,
		LocalAfterHeadroom: headroom,
		Max:                20,
		MemCapMiB:          16384,
		MemReserveMiB:      2048,
		MemAvailableMiB:    func() int { return 12288 },
		Store:              r.st,
	}, "h1")
	r.m.now = r.clock
	r.m.EnableLeases()
	r.id = leaseBackID(t, delay)
	if _, err := r.m.CreateAs(context.Background(), me, "t2", false, r.id); err != nil {
		t.Fatal(err)
	}
	s, err := r.m.get(me, r.id)
	if err != nil {
		t.Fatal(err)
	}
	r.s = s
	s.mu.Lock()
	r.pc = s.clone.(*pausedCheckpointClone)
	s.mu.Unlock()
	return r
}

// leaseBackID is the first of a fixed series of sandbox IDs whose upload delay (a hash of the ID) want accepts: a test
// sets the sandbox's turn in the spread instead of drawing it at random.
func leaseBackID(t *testing.T, want func(time.Duration) bool) string {
	t.Helper()
	for i := range 100_000 {
		if id := fmt.Sprintf("h1-%016x", i); want(leaseBackUploadDelay(id)) {
			return id
		}
	}
	t.Fatal("no sandbox ID in the series has such an upload delay")
	return ""
}

func (r *leaseBackRig) clock() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.now
}

func (r *leaseBackRig) set(at time.Time) {
	r.mu.Lock()
	r.now = at
	r.mu.Unlock()
}

func (r *leaseBackRig) step() { r.m.idleStep(context.Background()) }

func (r *leaseBackRig) stored() int {
	_, _, n := r.st.last()
	return n
}

// renew is the controller's leases message naming the sandbox, its lease running for d from now; it returns now.
func (r *leaseBackRig) renew(d time.Duration) time.Time {
	now := r.clock()
	r.m.Leases(now.Add(d), map[string]int{r.id: 1})
	return now
}

// pauseForLease lets the provisional lease run out, so the sweep pauses the sandbox in RAM, and keeps the lease out for
// a while: nothing is stored and nothing moves meanwhile.
func (r *leaseBackRig) pauseForLease() {
	r.t.Helper()
	r.set(r.clock().Add(ProvisionalLease + time.Second))
	r.m.sweep(context.Background())
	r.s.mu.Lock()
	leasePaused := r.s.paused && r.s.leasePaused
	r.s.mu.Unlock()
	if !leasePaused {
		r.t.Fatal("the sweep did not pause it for its lease")
	}
	r.set(r.clock().Add(20 * time.Minute))
	r.step()
	if n := r.stored(); n != 0 || r.pc.pausedCks.Load() != 0 || r.pc.locals.Load() != 0 {
		r.t.Fatalf("while its lease was out: %d stored, %d paused checkpoints, %d moves", n, r.pc.pausedCks.Load(), r.pc.locals.Load())
	}
}

// A sandbox whose lease came back is stored, not left on one host's disk alone (issue 2059), and its upload is spread
// by its id over leaseBackUploadSpread after the lease's return: never before LocalAfter plus its own delay. With
// headroom it stays in RAM meanwhile and takes a paused checkpoint, as an owner-paused one does.
func TestALeaseBackSandboxIsStoredWithinItsSpreadAfterItsLeaseReturns(t *testing.T) {
	ctx := context.Background()
	// Its turn comes a while before LocalAfterHeadroom (10 minutes after the lease's return).
	r := newLeaseBackRig(t, 10*time.Minute, func(d time.Duration) bool { return d < 9*time.Minute })
	r.pauseForLease()
	back := r.renew(time.Hour)
	due := 30*time.Second + leaseBackUploadDelay(r.id)
	r.set(back.Add(due - time.Second))
	r.step()
	if n := r.stored(); n != 0 || r.pc.pausedCks.Load() != 0 {
		t.Fatalf("a second before its turn (%s): %d stored, %d paused checkpoints", due, n, r.pc.pausedCks.Load())
	}
	r.set(back.Add(due + time.Second))
	r.step()
	if n := r.stored(); n != 1 || r.pc.pausedCks.Load() != 1 {
		t.Fatalf("in its turn (%s after its lease's return): %d stored, %d paused checkpoints; want 1, 1", due, n, r.pc.pausedCks.Load())
	}
	if moved := r.pc.locals.Load(); moved != 0 {
		t.Fatalf("with headroom it went local (%d moves) before LocalAfterHeadroom", moved)
	}
	// Its next call still resumes it, as a lease pause promises.
	if _, _, err := r.m.Use(ctx, me, r.id); err != nil {
		t.Fatalf("the call after its lease came back: %v", err)
	}
}

// A sandbox whose turn falls past LocalAfterHeadroom (its delay past LocalAfterHeadroom - LocalAfter) goes local at
// LocalAfterHeadroom first, and that move stores it: it is stored once, by its move, with no paused checkpoint.
func TestALeaseBackSandboxWhoseTurnFallsPastLocalAfterHeadroomIsStoredByItsMove(t *testing.T) {
	ctx := context.Background()
	r := newLeaseBackRig(t, 10*time.Minute, func(d time.Duration) bool { return d > 10*time.Minute-30*time.Second })
	r.pauseForLease()
	back := r.renew(time.Hour)
	r.set(back.Add(10*time.Minute - time.Second))
	r.step()
	if n := r.stored(); n != 0 || r.pc.pausedCks.Load() != 0 || r.pc.locals.Load() != 0 {
		t.Fatalf("a second before LocalAfterHeadroom: %d stored, %d paused checkpoints, %d moves", n, r.pc.pausedCks.Load(), r.pc.locals.Load())
	}
	r.set(back.Add(10*time.Minute + time.Second))
	r.step()
	if n := r.stored(); n != 1 || r.pc.locals.Load() != 1 || r.pc.pausedCks.Load() != 0 {
		t.Fatalf("at LocalAfterHeadroom: %d stored, %d moves, %d paused checkpoints; want 1, 1, 0", n, r.pc.locals.Load(), r.pc.pausedCks.Load())
	}
	// Its own turn then passes with nothing more to store.
	r.set(back.Add(30*time.Second + leaseBackUploadDelay(r.id) + time.Second))
	r.step()
	if n := r.stored(); n != 1 {
		t.Fatalf("after its turn: %d stored, want 1 (its move's)", n)
	}
	if _, _, err := r.m.Use(ctx, me, r.id); err != nil {
		t.Fatalf("the call after its lease came back: %v", err)
	}
}

// Issue 2076 review: its owner's pause of a sandbox its lease paused takes a paused checkpoint of its own, since the one
// its lease's return took records a sandbox its owner had not paused.
func TestAnOwnersPauseOfALeaseBackSandboxTakesItsOwnPausedCheckpoint(t *testing.T) {
	ctx := context.Background()
	r := newLeaseBackRig(t, 10*time.Minute, func(d time.Duration) bool { return d < 8*time.Minute })
	r.pauseForLease()
	back := r.renew(time.Hour)
	r.set(back.Add(30*time.Second + leaseBackUploadDelay(r.id) + time.Second))
	r.step()
	if n := r.stored(); n != 1 || r.pc.pausedCks.Load() != 1 {
		t.Fatalf("in its turn: %d stored, %d paused checkpoints; want 1, 1", n, r.pc.pausedCks.Load())
	}
	if err := r.m.Pause(ctx, me, r.id); err != nil {
		t.Fatal(err)
	}
	r.step()
	if n := r.stored(); n != 2 || r.pc.pausedCks.Load() != 2 {
		t.Fatalf("after its owner paused it: %d stored, %d paused checkpoints; want 2, 2", n, r.pc.pausedCks.Load())
	}
	_, dir, _ := r.st.last()
	if rec, err := readRecordFile(dir, retiredName); err != nil || !rec.Paused {
		t.Fatalf("the stored checkpoint after its owner's pause: %v, paused %v; want paused", err, rec.Paused)
	}
}

// Without headroom it goes local at LocalAfter, and that move uploads it as an owner-paused sandbox's does.
func TestALeaseBackSandboxThatGoesLocalIsStored(t *testing.T) {
	r := newLeaseBackRig(t, 0, func(time.Duration) bool { return true })
	r.pauseForLease()
	back := r.renew(time.Hour)
	r.set(back.Add(31 * time.Second))
	r.step()
	if r.pc.locals.Load() != 1 {
		t.Fatalf("%d moves to local at LocalAfter without headroom, want 1", r.pc.locals.Load())
	}
	if n := r.stored(); n != 1 {
		t.Fatalf("its move to local stored %d checkpoints, want 1", n)
	}
}

// Issue 2076 review: whether a move stores a lease-back sandbox is settled as the move starts. A lease that runs out
// while the move writes never leaves it local and unstored.
func TestALeaseBackSandboxWhoseLeaseRunsOutDuringItsMoveIsStored(t *testing.T) {
	r := newLeaseBackRig(t, 0, func(time.Duration) bool { return true })
	r.pauseForLease()
	back := r.renew(40 * time.Second)
	r.set(back.Add(31 * time.Second))
	r.rt.stall = make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.step()
	}()
	waitFor(t, func() bool { return r.rt.stalled.Load() == 1 })
	r.set(back.Add(41 * time.Second)) // its lease runs out while the move writes
	close(r.rt.stall)
	<-done
	if r.pc.locals.Load() != 1 {
		t.Fatalf("%d moves to local, want 1", r.pc.locals.Load())
	}
	if n := r.stored(); n != 1 {
		t.Fatalf("a move whose lease ran out while it wrote stored %d checkpoints, want 1", n)
	}
}

// Issue 2076 review: a lease that keeps running out and coming back never puts the sandbox's turn off. Its policy
// counts from the lease's first return after the sweep paused it, once per lease pause, so it is stored in its turn,
// or at the lease's next return when the lease is out just then.
func TestALeaseBackSandboxWhoseLeaseKeepsLapsingIsStoredInItsTurn(t *testing.T) {
	ctx := context.Background()
	// Its turn comes well before LocalAfterHeadroom and after several lapses.
	r := newLeaseBackRig(t, 10*time.Minute, func(d time.Duration) bool { return d >= 2*time.Minute && d < 8*time.Minute })
	r.pauseForLease()
	// The controller renews a 60-second lease every 90 seconds: the lease is out for 30 seconds each time, and never
	// back for as long as the sandbox's turn.
	first := r.renew(time.Minute)
	due := 30*time.Second + leaseBackUploadDelay(r.id)
	storedAt := time.Duration(-1)
	for since := time.Duration(0); since <= due+time.Minute; since += 10 * time.Second {
		r.set(first.Add(since))
		if since > 0 && since%(90*time.Second) == 0 {
			r.renew(time.Minute)
		}
		r.m.sweep(ctx)
		r.step()
		if storedAt < 0 && r.stored() > 0 {
			storedAt = since
		}
	}
	if storedAt < 0 {
		t.Fatalf("not stored in the %s after the lease's first return; its turn is %s after it", due+time.Minute, due)
	}
	if storedAt < due || storedAt > due+40*time.Second {
		t.Fatalf("stored %s after the lease's first return, want within [%s, %s] (its turn, plus the 30 s its lease is out and a step)",
			storedAt, due, due+40*time.Second)
	}
	if n := r.stored(); n != 1 || r.pc.pausedCks.Load() != 1 || r.pc.locals.Load() != 0 {
		t.Fatalf("%d stored, %d paused checkpoints, %d moves; want 1, 1, 0", n, r.pc.pausedCks.Load(), r.pc.locals.Load())
	}
}

// leaseIdleHost is a host with leases on and st as its store, and one idle sandbox on it, warm in RAM, whose
// provisional lease is still running. low is the host's memory-pressure report.
func leaseIdleHost(t *testing.T, st StateStore) (h *idleHarness, id string, c *idleClone, s *sandbox, low *atomic.Bool) {
	t.Helper()
	low = &atomic.Bool{}
	h = newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 30 * time.Second, Store: st,
		MemoryLow: low.Load})
	h.m.EnableLeases()
	id, c = h.create()
	c.sid = id
	var err error
	if s, err = h.m.get(me, id); err != nil {
		t.Fatal(err)
	}
	h.warmUp(id, c)
	return h, id, c, s, low
}

// sweepOutWarm lets the sandbox's lease run out while it is warm in RAM, so the sweep marks it paused for its lease as
// in RAM at the sweep, then has the kernel report memory pressure: the relief moves it to local disk and stores
// nothing, its lease still out.
func sweepOutWarm(t *testing.T, h *idleHarness, s *sandbox, c *idleClone, low *atomic.Bool) {
	t.Helper()
	ctx := context.Background()
	h.advance(ProvisionalLease)
	h.m.sweep(ctx)
	s.mu.Lock()
	marked := s.paused && s.leasePaused && !s.leasePausedLocal && s.idle.state == StateWarm
	s.mu.Unlock()
	if !marked {
		t.Fatal("the sweep did not mark the warm sandbox paused for its lease, in RAM at the sweep")
	}
	low.Store(true)
	h.m.relieve(ctx)
	low.Store(false)
	if c.locals.Load() != 1 {
		t.Fatalf("%d moves to local for memory while its lease was out, want 1", c.locals.Load())
	}
}

// Issue 2076 follow-up: a sandbox that was on local disk already when its lease ran out (an idle one moved there for
// memory, which nothing stores) stays unstored once its lease comes back, as before #2076: its owner sees it running,
// and after a controller outage every such sandbox would otherwise queue a first full upload. Its next call wakes it.
func TestALeaseBackSandboxAlreadyLocalAtTheSweepIsNotStored(t *testing.T) {
	ctx := context.Background()
	st := &fakeStore{}
	h, id, c, s, low := leaseIdleHost(t, st)
	// Short of memory: it goes local within its lease, and nothing goes up.
	low.Store(true)
	h.step()
	low.Store(false)
	if _, _, n := st.last(); c.locals.Load() != 1 || n != 0 {
		t.Fatalf("an idle sandbox moved for memory: %d moves, %d stored; want 1, 0", c.locals.Load(), n)
	}
	// Its lease runs out: the sweep marks it paused, on local disk as it is.
	h.advance(ProvisionalLease)
	h.m.sweep(ctx)
	s.mu.Lock()
	marked := s.paused && s.leasePaused && s.leasePausedLocal && s.idle.state == StateLocal
	s.mu.Unlock()
	if !marked {
		t.Fatal("the sweep did not mark the local sandbox paused for its lease, on local disk at the sweep")
	}
	// The lease comes back after 5 minutes: nothing goes up, in its turn or past the whole spread.
	h.advance(5 * time.Minute)
	h.m.Leases(h.m.clock().Add(time.Hour), map[string]int{id: 1})
	for range 12 {
		h.advance(time.Minute)
		h.step()
	}
	s.mu.Lock()
	noted := s.storeNoted
	s.mu.Unlock()
	if _, _, n := st.last(); n != 0 || noted || c.locals.Load() != 1 {
		t.Fatalf("12 minutes after its lease came back (every turn falls within %s): %d stored, noted %v, %d moves; want 0, false, 1",
			30*time.Second+leaseBackUploadSpread, n, noted, c.locals.Load())
	}
	// Its next call wakes it, as a lease pause promises, and ends the lease pause.
	done, woke, err := h.m.Use(ctx, me, id)
	if err != nil || woke.From != StateLocal {
		t.Fatalf("the call after its lease came back: %v, woke from %q", err, woke.From)
	}
	done()
	s.mu.Lock()
	marked = s.leasePaused || s.leasePausedLocal
	s.mu.Unlock()
	if marked {
		t.Fatal("the call that woke it left it marked paused for its lease")
	}
}

// Issue 2076 follow-up: a sandbox the sweep paused in RAM (warm) and a relief then moved to local disk while its lease
// was out, which stores nothing, is stored once its lease comes back, in its turn of the spread: the checkpoint it has
// goes up as it is, with no new move.
func TestALeaseBackSandboxMovedLocalWhileItsLeaseWasOutIsStoredInItsTurn(t *testing.T) {
	ctx := context.Background()
	st := &fakeStore{}
	h, id, c, s, low := leaseIdleHost(t, st)
	sweepOutWarm(t, h, s, c, low)
	h.advance(5 * time.Minute)
	h.step()
	if _, _, n := st.last(); n != 0 {
		t.Fatalf("while its lease was out: %d stored", n)
	}
	// The lease comes back: it goes up in its turn, and only then.
	h.m.Leases(h.m.clock().Add(time.Hour), map[string]int{id: 1})
	due := 30*time.Second + leaseBackUploadDelay(id)
	h.advance(due - time.Second)
	h.step()
	if _, _, n := st.last(); n != 0 {
		t.Fatalf("a second before its turn (%s): %d stored", due, n)
	}
	h.advance(2 * time.Second)
	h.step()
	h.step()
	got, _, n := st.last()
	s.mu.Lock()
	gen, noted := s.gen, s.storeNoted
	s.mu.Unlock()
	if n != 1 || got.gen != gen || !noted {
		t.Fatalf("in its turn: %d stored (gen %d, its checkpoint's %d), noted %v; want 1 of its own checkpoint", n, got.gen, gen, noted)
	}
	if c.locals.Load() != 1 {
		t.Fatalf("%d moves, want 1: its checkpoint on disk goes up as it is", c.locals.Load())
	}
	// Its next call wakes it, as a lease pause promises.
	done, woke, err := h.m.Use(ctx, me, id)
	if err != nil || woke.From != StateLocal {
		t.Fatalf("the call after its lease came back: %v, woke from %q", err, woke.From)
	}
	done()
}

// refusingStore is a fakeStore that refuses every checkpoint while refuse is set, and counts every offer.
type refusingStore struct {
	*fakeStore
	refuse atomic.Bool
	offers atomic.Int32
}

func (r *refusingStore) Checkpointed(ctx context.Context, ref StoredRef, epoch, gen, n int64, dir string) error {
	r.offers.Add(1)
	if r.refuse.Load() {
		return errors.New("the store is busy")
	}
	return r.fakeStore.Checkpointed(ctx, ref, epoch, gen, n, dir)
}

// Issue 2076 follow-up: a lease-back sandbox's local checkpoint the store refuses is offered again after 1 minute, then
// 2, 4 and so on up to 30 minutes, not every minute for good; once the store takes it, it is offered no more.
func TestALeaseBackLocalCheckpointTheStoreRefusesIsOfferedAgainLessOften(t *testing.T) {
	st := &refusingStore{fakeStore: &fakeStore{}}
	st.refuse.Store(true)
	h, id, c, s, low := leaseIdleHost(t, st)
	sweepOutWarm(t, h, s, c, low)
	h.m.Leases(h.m.clock().Add(24*time.Hour), map[string]int{id: 1})
	h.advance(30*time.Second + leaseBackUploadDelay(id) + time.Second)
	h.step()
	if got := st.offers.Load(); got != 1 {
		t.Fatalf("in its turn: %d offers to the store, want 1", got)
	}
	for i, wait := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
		wait *= time.Minute
		h.advance(wait - time.Second)
		h.step()
		if got := st.offers.Load(); got != int32(i+1) {
			t.Fatalf("a second before the %s wait after refusal %d ends: %d offers, want %d", wait, i+1, got, i+1)
		}
		h.advance(2 * time.Second)
		h.step()
		if got := st.offers.Load(); got != int32(i+2) {
			t.Fatalf("a second after the %s wait after refusal %d: %d offers, want %d", wait, i+1, got, i+2)
		}
	}
	// The store takes it at its next offer, and it is offered no more.
	st.refuse.Store(false)
	h.advance(30*time.Minute + time.Second)
	h.step()
	if _, _, n := st.last(); n != 1 {
		t.Fatalf("once the store takes checkpoints again: %d stored, want 1", n)
	}
	offers := st.offers.Load()
	h.advance(time.Hour)
	h.step()
	if got := st.offers.Load(); got != offers {
		t.Fatalf("after the store took it: %d more offers, want 0", got-offers)
	}
}

// The spread covers the whole window and is fixed per sandbox: a restart finds the same delays.
func TestLeaseBackUploadDelaysSpreadOverTheWindow(t *testing.T) {
	var early, late int
	for i := range 400 {
		d := leaseBackUploadDelay("h-abcdef012345-" + time.Duration(i).String())
		if d < 0 || d >= leaseBackUploadSpread {
			t.Fatalf("delay %s outside [0, %s)", d, leaseBackUploadSpread)
		}
		if d < leaseBackUploadSpread/2 {
			early++
		} else {
			late++
		}
	}
	if early < 100 || late < 100 {
		t.Fatalf("delays bunch up: %d in the first half, %d in the second", early, late)
	}
	if leaseBackUploadDelay("h-1-x") != leaseBackUploadDelay("h-1-x") {
		t.Fatal("a sandbox's delay changed between calls")
	}
}

// A shaped sandbox already on local disk when its lease comes back is offered to the store in its turn, as any other
// is (issue 2059: shaped sandboxes go into stored state).
func TestALocalShapedLeaseBackSandboxIsDueForTheStore(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	m := New(&fakeRuntime{}, Options{Max: 4, Idle: -1, LocalAfter: 30 * time.Second, Store: &fakeStore{}}, "h1")
	m.now = func() time.Time { return now }
	for _, tpl := range []string{"default~2c1024m", "t2"} {
		s := &sandbox{id: "h1-0123456789abcdef", template: tpl, leaseBackAt: now.Add(-time.Hour)}
		if m.storedRef(s).Base == "" {
			t.Fatalf("%s: the test needs a stored base", tpl)
		}
		if !m.leaseBackStoreDue(s, now) {
			t.Errorf("%s: a local lease-back sandbox past its turn is not due for the store", tpl)
		}
		s.storeNoted = true
		if m.leaseBackStoreDue(s, now) {
			t.Errorf("%s: a sandbox already noted is due again", tpl)
		}
	}
}
