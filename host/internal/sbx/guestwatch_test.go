package sbx

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/guestmux"
)

// peekMux is the fake's open connection, as vmClone.peekMux is the runtime's.
func (c *muxClone) peekMux() *guestmux.Client {
	mc, err := c.Mux(context.Background())
	if err != nil {
		return nil
	}
	return mc
}

// eventLog keeps the sandbox events a manager reports.
type eventLog struct {
	mu  sync.Mutex
	evs []control.SandboxEvent
}

func (l *eventLog) add(e control.SandboxEvent) {
	l.mu.Lock()
	l.evs = append(l.evs, e)
	l.mu.Unlock()
}

// take returns the events reported since the last take.
func (l *eventLog) take() []control.SandboxEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.evs
	l.evs = nil
	return out
}

// setOOMKills writes the clone's guest's /proc/vmstat with an oom_kill count.
func setOOMKills(t *testing.T, c *idleClone, n int) {
	t.Helper()
	dir := filepath.Join(c.root, "proc")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	b := fmt.Sprintf("nr_free_pages 61440\npgfault 1200\noom_kill %d\nnuma_hit 5\n", n)
	if err := os.WriteFile(filepath.Join(dir, "vmstat"), []byte(b), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestOOMKillsAreReadFromVmstat(t *testing.T) {
	for _, tc := range []struct {
		in   string
		n    int64
		okay bool
	}{
		{"nr_free_pages 1\noom_kill 3\n", 3, true},
		{"oom_kill 0", 0, true},
		{"oom_killer 9\noom_kill 12\n", 12, true},
		{"nr_free_pages 1\n", 0, false}, // a kernel before 4.13
		{"oom_kill -1\n", 0, false},
		{"oom_kill x\n", 0, false},
	} {
		n, ok := oomKillsOf([]byte(tc.in))
		if n != tc.n || ok != tc.okay {
			t.Errorf("%q: %d %t, want %d %t", tc.in, n, ok, tc.n, tc.okay)
		}
	}
}

// The disk thresholds are reported once each on the way up, and again only after the use fell 5 points below.
func TestDiskThresholdsAreReportedOnceOnTheWayUp(t *testing.T) {
	level := 0
	for i, tc := range []struct {
		pct     float64
		crossed int
	}{
		{50, 0}, {89.96, 0}, {89.9, 0}, {90, 90}, {95, 0}, {90.5, 0}, {86, 0}, {84.9, 0}, {91, 90}, {98.5, 98}, {99.9, 0},
		{93.5, 0}, {92.9, 0}, {98, 98}, {40, 0}, {99, 98},
	} {
		var crossed int
		crossed, level = diskStep(level, tc.pct)
		if crossed != tc.crossed {
			t.Fatalf("step %d (%.1f%%): crossed %d, want %d (level %d)", i, tc.pct, crossed, tc.crossed, level)
		}
	}
}

func TestTheGuestWatchReportsGuestOOMKillsAndAFillingDiskOnce(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: time.Hour})
	var log eventLog
	h.m.OnGuestEvent(log.add)
	id, c := h.create()
	c.sid = id
	setOOMKills(t, c, 0)
	h.m.watchGuests(ctx)
	if evs := log.take(); len(evs) != 0 {
		t.Fatalf("a quiet guest reported %+v", evs)
	}
	setOOMKills(t, c, 2)
	c.guest.SetDiskUse(91, 100)
	h.now = h.now.Add(guestWatchEvery)
	h.m.watchGuests(ctx)
	evs := log.take()
	if len(evs) != 2 {
		t.Fatalf("want an OOM and a disk event, got %+v", evs)
	}
	oom, disk := evs[0], evs[1]
	if oom.Kind != control.SandboxEventOOM || oom.ID != id || oom.Team != me.Team || oom.Scope != "guest" ||
		oom.Count != 2 || oom.Total != 2 || oom.UnixMs != h.now.UnixMilli() {
		t.Errorf("oom event %+v", oom)
	}
	if disk.Kind != control.SandboxEventDisk || disk.ID != id || disk.Threshold != 90 || disk.Percent != 91 ||
		disk.UsedBytes != 91 || disk.TotalBytes != 100 {
		t.Errorf("disk event %+v", disk)
	}
	// Nothing new: nothing reported.
	h.now = h.now.Add(guestWatchEvery)
	h.m.watchGuests(ctx)
	if evs := log.take(); len(evs) != 0 {
		t.Fatalf("an unchanged guest reported %+v", evs)
	}
	setOOMKills(t, c, 3)
	c.guest.SetDiskUse(99, 100)
	h.now = h.now.Add(guestWatchEvery)
	h.m.watchGuests(ctx)
	evs = log.take()
	if len(evs) != 2 || evs[0].Count != 1 || evs[0].Total != 3 || evs[1].Threshold != 98 {
		t.Fatalf("one more kill and a full disk: %+v", evs)
	}
	// A rollback to an older checkpoint counts from its own count again.
	setOOMKills(t, c, 1)
	h.now = h.now.Add(guestWatchEvery)
	h.m.watchGuests(ctx)
	setOOMKills(t, c, 2)
	h.now = h.now.Add(guestWatchEvery)
	h.m.watchGuests(ctx)
	if evs := log.take(); len(evs) != 1 || evs[0].Count != 1 || evs[0].Total != 2 {
		t.Fatalf("after a rollback: %+v", evs)
	}
}

// The first count read only sets where a sandbox's count starts: a guest restored from a golden or a checkpoint carries
// that image's kills, and a restarted daemon may have reported the rest. A sandbox is read at most every
// guestWatchEvery, and first at the next tick.
func TestTheFirstReadOnlySetsTheStartAndReadsAreSpaced(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: time.Hour})
	var log eventLog
	h.m.OnGuestEvent(log.add)
	id, c := h.create()
	c.sid = id
	setOOMKills(t, c, 3)
	reads := c.guest.Opened("fs.read")
	for i := 0; i < 4; i++ {
		h.m.watchGuests(ctx)
		h.now = h.now.Add(guestWatchTick)
	}
	if evs := log.take(); len(evs) != 0 {
		t.Fatalf("the first count was reported: %+v", evs)
	}
	if n := c.guest.Opened("fs.read") - reads; n != 2 {
		t.Fatalf("4 ticks over 30 s read the guest %d times, want 2", n)
	}
	setOOMKills(t, c, 4)
	h.now = h.now.Add(guestWatchEvery)
	h.m.watchGuests(ctx)
	if evs := log.take(); len(evs) != 1 || evs[0].Count != 1 || evs[0].Total != 4 {
		t.Fatalf("one kill after the start: %+v", evs)
	}
}

// A sandbox the watch reads every 30 s still goes warm when its idle time ends: the reads are neither a call nor
// activity, and leave its idle clock alone.
func TestAWatchedSandboxStillPausesOnSchedule(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 90 * time.Second, LocalAfter: time.Hour})
	var log eventLog
	h.m.OnGuestEvent(log.add)
	id, c := h.create()
	c.sid = id
	setOOMKills(t, c, 0)
	h.idle(c, nil)
	s, err := h.m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	lastCall := s.idle.lastCall
	s.mu.Unlock()
	start := h.now
	reads, metrics := c.guest.Opened("fs.read"), c.guest.Opened("sys.metrics")
	for _, at := range []time.Duration{0, 30 * time.Second, 60 * time.Second, 89 * time.Second} {
		h.now = start.Add(at)
		h.m.watchGuests(ctx)
		h.step()
		if got := h.state(id); got != StateActive {
			t.Fatalf("%s after the last call: %s", at, got)
		}
	}
	// Only the watch reads files here; the host may read the metrics itself too.
	if c.guest.Opened("fs.read")-reads != 4 || c.guest.Opened("sys.metrics")-metrics < 4 {
		t.Fatalf("the watch read the guest %d and %d times, want 4", c.guest.Opened("fs.read")-reads,
			c.guest.Opened("sys.metrics")-metrics)
	}
	s.mu.Lock()
	same, inflight := s.idle.lastCall.Equal(lastCall), s.idle.inflight
	s.mu.Unlock()
	if !same || inflight != 0 {
		t.Fatalf("the watch moved the idle clock: last call %t, %d in flight", same, inflight)
	}
	h.now = start.Add(91 * time.Second)
	h.step()
	if got := h.state(id); got != StateWarm || c.pauses.Load() != 1 {
		t.Fatalf("91 s after the last call: %s, %d pauses", got, c.pauses.Load())
	}
	if evs := log.take(); len(evs) != 0 {
		t.Fatalf("a quiet guest reported %+v", evs)
	}
}

// The watch never waits on a sandbox: one mid-move (its lock held by a slow operation) and one paused are skipped
// without being read or woken, and the round reads the rest at once.
func TestTheGuestWatchSkipsMovingAndPausedSandboxesWithoutWaiting(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	var log eventLog
	h.m.OnGuestEvent(log.add)
	moving, mc := h.create()
	mc.sid = moving
	warm, wc := h.create()
	wc.sid = warm
	running, rc := h.create()
	rc.sid = running
	for _, c := range []*idleClone{mc, wc, rc} {
		setOOMKills(t, c, 0)
	}
	h.idle(wc, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if h.state(warm) != StateWarm || h.state(moving) != StateActive || h.state(running) != StateActive {
		t.Fatalf("states: %s %s %s", h.state(moving), h.state(warm), h.state(running))
	}
	s, err := h.m.get(me, moving)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	op := s.mu.beginOp(opToLocal) // a move's I/O runs with the lock released; TryLock fails meanwhile
	defer func() {
		s.mu.endOp(op)
		s.mu.finishOp(op)
		s.mu.Unlock()
	}()
	before := map[*idleClone]int{}
	for _, c := range []*idleClone{mc, wc, rc} {
		before[c] = c.guest.Opened("fs.read") + c.guest.Opened("sys.metrics")
	}
	resumes := wc.resumes.Load()
	done := make(chan struct{})
	go func() {
		h.m.watchGuests(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("the watch waited on a moving sandbox")
	}
	if n := mc.guest.Opened("fs.read") + mc.guest.Opened("sys.metrics") - before[mc]; n != 0 {
		t.Errorf("the moving sandbox was read %d times", n)
	}
	if n := wc.guest.Opened("fs.read") + wc.guest.Opened("sys.metrics") - before[wc]; n != 0 {
		t.Errorf("the warm sandbox was read %d times", n)
	}
	if wc.resumes.Load() != resumes || h.state(warm) != StateWarm {
		t.Errorf("the warm sandbox woke: %s, %d resumes", h.state(warm), wc.resumes.Load()-resumes)
	}
	if n := rc.guest.Opened("fs.read") + rc.guest.Opened("sys.metrics") - before[rc]; n != 2 {
		t.Errorf("the running sandbox was read %d times, want 2", n)
	}
}

// A guest too busy to answer holds the watch's read of it for its timeout at most, and nothing else: another
// sandbox's timer wakes it on time meanwhile.
func TestAStalledReadDelaysNoOtherSandboxsTimerWake(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	var log eventLog
	h.m.OnGuestEvent(log.add)
	busy, bc := h.create()
	bc.sid = busy
	timed, tc := h.create()
	tc.sid = timed
	setOOMKills(t, bc, 0)
	next := h.now.Add(75 * time.Second)
	h.idle(tc, &next)
	h.advance(31 * time.Second)
	h.step()
	if h.state(timed) != StateWarm || h.state(busy) != StateActive {
		t.Fatalf("states: %s %s", h.state(busy), h.state(timed))
	}
	gate := make(chan struct{})
	bc.guest.HoldReads(gate)
	reads := bc.guest.Opened("fs.read")
	done := make(chan time.Duration, 1)
	go func() {
		t0 := time.Now()
		h.m.watchGuests(ctx)
		done <- time.Since(t0)
	}()
	waitFor(t, func() bool { return bc.guest.Opened("fs.read") > reads })
	h.advance(next.Sub(h.m.clock()) - resumeLead)
	t0 := time.Now()
	h.step()
	took := time.Since(t0)
	if h.state(timed) != StateActive || tc.resumes.Load() != 1 {
		t.Fatalf("at its timer: %s, %d resumes", h.state(timed), tc.resumes.Load())
	}
	if took > 500*time.Millisecond {
		t.Fatalf("the timer wake took %s beside a stalled read", took)
	}
	select {
	case <-done:
		t.Fatal("the stalled read ended before its guest answered or its timeout")
	default:
	}
	if d := <-done; d > guestWatchTimeout+time.Second {
		t.Fatalf("the round took %s past its read's %s timeout", d, guestWatchTimeout)
	}
	close(gate)
}

// A guest whose connection takes no more requests (the host's writes block) holds only its own read: the round gives
// its place back after guestWatchBound and ends, and later rounds skip that sandbox until its read ends while they read
// the others.
func TestAGuestWhoseConnectionBlocksHoldsUpNoRound(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: time.Hour})
	var log eventLog
	h.m.OnGuestEvent(log.add)
	stuck, sc := h.create()
	sc.sid = stuck
	other, oc := h.create()
	oc.sid = other
	setOOMKills(t, sc, 0)
	setOOMKills(t, oc, 0)
	gate := make(chan struct{})
	sc.guest.StopReading(gate)
	defer close(gate)
	reads := oc.guest.Opened("fs.read")
	t0 := time.Now()
	h.m.watchGuests(ctx)
	if d := time.Since(t0); d > guestWatchBound+time.Second {
		t.Fatalf("the round took %s beside a blocked guest connection", d)
	}
	h.now = h.now.Add(guestWatchEvery)
	t0 = time.Now()
	h.m.watchGuests(ctx)
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("the next round waited %s on the blocked guest", d)
	}
	if n := oc.guest.Opened("fs.read") - reads; n != 2 {
		t.Fatalf("the other sandbox was read %d times in two rounds, want 2", n)
	}
}
