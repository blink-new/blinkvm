package sbx

import (
	"context"
	"testing"
	"time"
)

// Issue 1103: a VM restored from a snapshot wakes with the snapshot's wall clock (2,052 s behind on production for a
// clone of the default template's golden, 89 s for a team template's ready clone). Every path that hands a sandbox to
// a caller sets the guest's clock to the host's first, so it reads the host's time within 1 s when the call returns.

// snapshotAge is how far a restored guest's clock starts behind: the age of the golden it came from.
const snapshotAge = 2052 * time.Second

func checkGuestClock(t *testing.T, what string, behind time.Duration) {
	t.Helper()
	if behind < -time.Second || behind > time.Second {
		t.Fatalf("%s: the guest's clock is %v behind the host's, want within 1s", what, behind)
	}
}

func TestACreateFromATemplatesImageSetsTheGuestClock(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{})
	h.rt.clockBehind = snapshotAge
	cr, err := h.m.Create(context.Background(), me, "t2", true)
	if err != nil || cr.From != "new" {
		t.Fatalf("create: %+v %v", cr, err)
	}
	if _, ok := cr.Timings["clock"]; !ok {
		t.Errorf("no clock step in the create's timings: %v", cr.Timings)
	}
	h.rt.mu.Lock()
	c := h.rt.clones[0]
	h.rt.mu.Unlock()
	checkGuestClock(t, "a new clone", c.guest.ClockBehind())
}

func TestACreateFromAReadyCloneSetsTheGuestClock(t *testing.T) {
	rt := &muxRuntime{t: t, clockBehind: 89 * time.Second}
	m := New(rt, Options{Ready: map[string]int{"t2": 1}, Max: 2}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		m.Run(ctx)
	}()
	// The test's temporary directory is made before the cleanup below is registered, so it is removed after the refill
	// stops (cleanups run last-registered first): a refill's Restore makes its clone's directory with t.TempDir.
	_ = t.TempDir()
	t.Cleanup(func() {
		cancel()
		<-runDone
		waitFor(t, func() bool {
			m.mu.Lock()
			defer m.mu.Unlock()
			return m.filling["t2"] == 0
		})
	})
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 1 })
	cr, err := m.Create(ctx, me, "t2", false)
	if err != nil || cr.From != "ready" {
		t.Fatalf("create: %+v %v", cr, err)
	}
	s, err := m.get(me, cr.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	c := s.clone.(*muxClone)
	s.mu.Unlock()
	checkGuestClock(t, "a ready clone", c.guest.ClockBehind())
}

func TestAWarmWakeAndAResumeSetTheGuestClock(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	h.warmUp(id, c)
	// A guest whose clock fell behind while it was paused (or was behind before this host set clocks on wakes).
	c.guest.SetClockBehind(time.Minute)
	done, woke, err := h.m.Use(context.Background(), me, id)
	if err != nil || woke.From != StateWarm {
		t.Fatalf("wake: %v %+v", err, woke)
	}
	done()
	checkGuestClock(t, "a warm wake", c.guest.ClockBehind())
	if _, ok := woke.Steps["clock"]; !ok {
		t.Errorf("no clock step in the warm wake's timings: %v", woke.Steps)
	}

	if err := h.m.Pause(context.Background(), me, id); err != nil {
		t.Fatal(err)
	}
	c.guest.SetClockBehind(time.Minute)
	if err := h.m.Resume(context.Background(), me, id); err != nil {
		t.Fatal(err)
	}
	checkGuestClock(t, "a resume", c.guest.ClockBehind())
}

func TestALocalWakeSetsTheGuestClock(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	if got := h.state(id); got != StateLocal {
		t.Fatalf("expected local, got %s", got)
	}
	c.guest.SetClockBehind(time.Hour) // the time it spent on disk
	done, woke, err := h.m.Use(context.Background(), me, id)
	if err != nil || woke.From != StateLocal {
		t.Fatalf("wake: %v %+v", err, woke)
	}
	done()
	checkGuestClock(t, "a local wake", c.guest.ClockBehind())
}

func TestALeaseResumeSetsTheGuestClock(t *testing.T) {
	ctx := context.Background()
	rt := &muxRuntime{t: t}
	m := New(rt, Options{Max: 4}, "h1")
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	m.EnableLeases()
	cr, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(ProvisionalLease + time.Second)
	m.sweep(ctx)
	if all := m.All(); len(all) != 1 || !all[0].Paused {
		t.Fatalf("an expired lease must pause: %+v", all)
	}
	rt.guest().SetClockBehind(time.Minute)
	m.Leases(now.Add(time.Minute), map[string]int{cr.ID: 1})
	if _, err := m.Exec(ctx, me, cr.ID, "true"); err != nil {
		t.Fatalf("a renewed lease resumes on the next call: %v", err)
	}
	checkGuestClock(t, "a lease resume", rt.guest().ClockBehind())
}

// clockForkClone is a running clone with a data plane that forks into a child restored from its snapshot, whose clock
// is the snapshot's.
type clockForkClone struct {
	muxClone
	rt *muxRuntime
}

func (c *clockForkClone) Fork(context.Context, string, bool, bool, []byte) (Clone, bool, error) {
	child := &clockForkClone{muxClone: muxClone{fakeClone: fakeClone{rt: &c.rt.fakeRuntime}, root: c.rt.t.TempDir(),
		clockBehind: snapshotAge}, rt: c.rt}
	c.rt.t.Cleanup(child.closeMux)
	return child, true, nil
}

type clockForkRuntime struct{ muxRuntime }

func (r *clockForkRuntime) Restore(context.Context, string, string) (Clone, error) {
	c := &clockForkClone{muxClone: muxClone{fakeClone: fakeClone{rt: &r.fakeRuntime}, root: r.t.TempDir()},
		rt: &r.muxRuntime}
	r.t.Cleanup(c.closeMux)
	return c, nil
}

func TestAForkSetsTheChildsClockBeforeItIsHandedOut(t *testing.T) {
	ctx := context.Background()
	rt := &clockForkRuntime{muxRuntime{t: t}}
	m := New(rt, Options{Max: 4, Idle: -1}, "h1")
	parent, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	cr, err := m.Fork(ctx, me, parent.ID, ForkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cr.Timings["clock"]; !ok {
		t.Errorf("no clock step in the fork's timings: %v", cr.Timings)
	}
	s, err := m.get(me, cr.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	c := s.clone.(*clockForkClone)
	s.mu.Unlock()
	checkGuestClock(t, "a fork's child", c.guest.ClockBehind())
}

// Issue 1149: a VM paused in memory kept time, so a resume never moves a correct clock back. It reads the guest's clock
// first and sends a stamp only to a clock that reads behind; a clock that reads right or ahead is never sent one, so a
// stamp that reaches a busy agent late cannot step it back.
func TestAResumeNeverStepsACorrectClockBack(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	for _, lead := range []time.Duration{0, 5 * time.Second} {
		h.warmUp(id, c)
		c.guest.SetClockBehind(-lead) // right, or ahead as a late stamp would find it
		stamps := c.guest.Opened("sys.time")
		done, woke, err := h.m.Use(context.Background(), me, id)
		if err != nil || woke.From != StateWarm {
			t.Fatalf("wake: %v %+v", err, woke)
		}
		done()
		if got := c.guest.Opened("sys.time"); got != stamps {
			t.Fatalf("a warm wake sent a clock %v ahead %d stamps, want none", lead, got-stamps)
		}
		if got := c.guest.ClockBehind(); got > -lead+time.Second || got < -lead-time.Second {
			t.Fatalf("a warm wake moved a clock %v ahead to %v behind", lead, got)
		}
	}

	// The same for an explicit resume and a lease resume of a sandbox paused in memory.
	if err := h.m.Pause(context.Background(), me, id); err != nil {
		t.Fatal(err)
	}
	c.guest.SetClockBehind(-5 * time.Second)
	stamps := c.guest.Opened("sys.time")
	if err := h.m.Resume(context.Background(), me, id); err != nil {
		t.Fatal(err)
	}
	if got := c.guest.Opened("sys.time"); got != stamps || c.guest.ClockBehind() > -4*time.Second {
		t.Fatalf("a resume sent %d stamps and left the clock %v behind, want none and 5s ahead", got-stamps, c.guest.ClockBehind())
	}
}

func TestALeaseResumeNeverStepsACorrectClockBack(t *testing.T) {
	ctx := context.Background()
	rt := &muxRuntime{t: t}
	m := New(rt, Options{Max: 4}, "h1")
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	m.EnableLeases()
	cr, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(ProvisionalLease + time.Second)
	m.sweep(ctx)
	rt.guest().SetClockBehind(-5 * time.Second)
	stamps := rt.guest().Opened("sys.time")
	m.Leases(now.Add(time.Minute), map[string]int{cr.ID: 1})
	if _, err := m.Exec(ctx, me, cr.ID, "true"); err != nil {
		t.Fatalf("a renewed lease resumes on the next call: %v", err)
	}
	if got := rt.guest().Opened("sys.time"); got != stamps || rt.guest().ClockBehind() > -4*time.Second {
		t.Fatalf("a lease resume sent %d stamps and left the clock %v behind", got-stamps, rt.guest().ClockBehind())
	}
}

// An agent whose sys.info does not report its clock is left as it is on a resume: no stamp it cannot be checked
// against.
func TestAResumeLeavesAClockItCannotReadAlone(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	h.warmUp(id, c)
	c.guest.WithoutClockInInfo()
	c.guest.SetClockBehind(time.Minute)
	stamps := c.guest.Opened("sys.time")
	done, _, err := h.m.Use(context.Background(), me, id)
	if err != nil {
		t.Fatal(err)
	}
	done()
	if got := c.guest.Opened("sys.time"); got != stamps {
		t.Fatalf("a resume sent %d stamps to a clock it could not read", got-stamps)
	}
	if h.m.Stats().ClockFailed != 0 {
		t.Fatalf("a clock that is not reported counted as a failure: %+v", h.m.Stats())
	}
}

// A resume steps a clock that reads more than 0.5 s behind and leaves one within it; an agent that answers its clock
// read late is busy, and its clock is left alone (no stamp it could apply late), however it reads.
func TestAResumeStepsOnlyAClockBehindAndLeavesABusyAgentAlone(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	wake := func(behind, delay time.Duration) (stamped bool) {
		t.Helper()
		h.warmUp(id, c)
		c.guest.SetClockBehind(behind)
		c.guest.DelayInfo(delay)
		stamps := c.guest.Opened("sys.time")
		done, woke, err := h.m.Use(context.Background(), me, id)
		if err != nil || woke.From != StateWarm {
			t.Fatalf("wake: %v %+v", err, woke)
		}
		done()
		return c.guest.Opened("sys.time") != stamps
	}
	if wake(400*time.Millisecond, 0) {
		t.Fatal("a resume stepped a clock 0.4 s behind")
	}
	if !wake(700*time.Millisecond, 0) {
		t.Fatal("a resume left a clock 0.7 s behind")
	}
	checkGuestClock(t, "a clock 0.7 s behind after a resume", c.guest.ClockBehind())
	// The agent reads its clock 0.8 s after the host asked: a correct clock looks ahead, and one behind is left too,
	// since a stamp could reach the busy agent late.
	if wake(0, 800*time.Millisecond) {
		t.Fatal("a resume stamped a correct clock whose agent answered late")
	}
	if wake(time.Minute, 800*time.Millisecond) {
		t.Fatal("a resume stamped a busy agent")
	}
}

func TestCreateTimingsIncludeAdmitFillWaitAndRegister(t *testing.T) {
	// Both from: "ready" and from: "new" creates emit admit, fill_wait, and register timings.
	rt := &muxRuntime{t: t, clockBehind: 89 * time.Second}
	m := New(rt, Options{Ready: map[string]int{"t2": 1}, Max: 4}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		m.Run(ctx)
	}()
	// The test's temporary directory is made before the cleanup below is registered, so it is removed after the refill
	// stops (cleanups run last-registered first): a refill's Restore makes its clone's directory with t.TempDir.
	_ = t.TempDir()
	t.Cleanup(func() {
		cancel()
		<-runDone
		waitFor(t, func() bool {
			m.mu.Lock()
			defer m.mu.Unlock()
			return m.filling["t2"] == 0
		})
	})
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 1 })

	crReady, err := m.Create(ctx, me, "t2", false)
	if err != nil || crReady.From != "ready" {
		t.Fatalf("ready create: %+v %v", crReady, err)
	}
	for _, k := range []string{"admit", "fill_wait", "register", "clock"} {
		if _, ok := crReady.Timings[k]; !ok {
			t.Fatalf("ready create missing timing %q: %v", k, crReady.Timings)
		}
	}

	crNew, err := m.Create(ctx, me, "t2", true)
	if err != nil || crNew.From != "new" {
		t.Fatalf("new create: %+v %v", crNew, err)
	}
	for _, k := range []string{"admit", "fill_wait", "register", "activate", "clock"} {
		if _, ok := crNew.Timings[k]; !ok {
			t.Fatalf("new create missing timing %q: %v", k, crNew.Timings)
		}
	}
}

func TestReadyCreateSkipsClockRPCWhenSyncedInRefillWithinTrustWindow(t *testing.T) {
	rt := &muxRuntime{t: t, clockBehind: 89 * time.Second}
	m := New(rt, Options{Ready: map[string]int{"t2": 1}, Max: 4}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		m.Run(ctx)
	}()
	// The test's temporary directory is made before the cleanup below is registered, so it is removed after the refill
	// stops (cleanups run last-registered first): a refill's Restore makes its clone's directory with t.TempDir.
	_ = t.TempDir()
	t.Cleanup(func() {
		cancel()
		<-runDone
		waitFor(t, func() bool {
			m.mu.Lock()
			defer m.mu.Unlock()
			return m.filling["t2"] == 0
		})
	})
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 1 })

	// Grab the pre-warmed clone in the ready pool to check how many sys.time stamps it received during refill.
	m.mu.Lock()
	if len(m.ready["t2"]) != 1 {
		m.mu.Unlock()
		t.Fatalf("expected 1 ready clone, got %d", len(m.ready["t2"]))
	}
	readyClone := m.ready["t2"][0].(*muxClone)
	m.mu.Unlock()

	refillStamps := readyClone.guest.Opened("sys.time")
	if refillStamps == 0 {
		t.Fatalf("expected ready clone refill to sync clock once, got 0 sys.time calls")
	}
	checkGuestClock(t, "ready clone after refill", readyClone.guest.ClockBehind())

	// Create(from: "ready") within trust window skips sending a second sys.time RPC.
	cr, err := m.Create(ctx, me, "t2", false)
	if err != nil || cr.From != "ready" {
		t.Fatalf("create: %+v %v", cr, err)
	}
	if got := readyClone.guest.Opened("sys.time"); got != refillStamps {
		t.Fatalf("ready create sent %d extra sys.time RPCs within trust window, want 0", got-refillStamps)
	}
	checkGuestClock(t, "ready clone after create", readyClone.guest.ClockBehind())

	// Wait for refill of next ready clone, then expire its recorded sync timestamp past readyClockTrustWindow:
	// Create must fall back to resumeGuestClock and stamp a clock that drifted behind.
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 1 })
	m.mu.Lock()
	staleClone := m.ready["t2"][0].(*muxClone)
	m.readyClockSynced[staleClone] = time.Now().Add(-(readyClockTrustWindow + time.Minute))
	m.mu.Unlock()
	staleClone.guest.SetClockBehind(10 * time.Second)
	beforeStale := staleClone.guest.Opened("sys.time")

	cr2, err := m.Create(ctx, me, "t2", false)
	if err != nil || cr2.From != "ready" {
		t.Fatalf("second create: %+v %v", cr2, err)
	}
	if got := staleClone.guest.Opened("sys.time"); got <= beforeStale {
		t.Fatalf("expired ready clone did not fall back to clock sync (before=%d after=%d)", beforeStale, got)
	}
	checkGuestClock(t, "expired ready clone after create", staleClone.guest.ClockBehind())
}
