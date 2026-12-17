package sbx

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

// gatedFillRuntime is a jailed fake runtime whose first restore (a ready clone being made) waits for gate, then fails
// with fail when set; every later restore (the create's own) goes through at once.
type gatedFillRuntime struct {
	*jailedFakeRuntime
	gate  chan struct{}
	fail  error
	calls atomic.Int32
}

func (r *gatedFillRuntime) RestoreFor(ctx context.Context, team, t, id string, fresh bool) (Clone, error) {
	if r.calls.Add(1) == 1 {
		select {
		case <-r.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if r.fail != nil {
			return nil, r.fail
		}
	}
	return r.jailedFakeRuntime.RestoreFor(ctx, team, t, id, fresh)
}

const fillTeam = "teama"

// startGatedFill sets up a jailed host whose disk holds netMiB beyond its reserve and starts making one ready clone of
// fillTeam's default template (2 vCPUs, 2 GiB memory and a 2 GiB disk) the way a refill pass does; the fill waits for
// rt.gate. A create of it needs its disk, memory and a checkpoint's slack (4160 MiB). tweak, when given, changes the
// host's options.
func startGatedFill(t *testing.T, netMiB int, fail error, tweak ...func(*Options)) (*Manager, *gatedFillRuntime) {
	t.Helper()
	const reserveMiB = 10240
	rt := &gatedFillRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), gate: make(chan struct{}), fail: fail}
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 6, MemMiB: 32768, DiskMiB: netMiB}})
	o := Options{
		Max: 16, Idle: -1, Budget: budget, MemCapMiB: 32768,
		Sizes:          map[string]Size{"default": {VCPUs: 2, MemMiB: 2048}},
		DiskMiB:        map[string]int{"default": 2048},
		DiskFree:       func() (int64, error) { return int64(netMiB+reserveMiB) << 20, nil },
		DiskReserveMiB: reserveMiB,
	}
	for _, f := range tweak {
		f(&o)
	}
	m := New(rt, o, "h-fill")
	fillCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	m.mu.Lock()
	ok, _, physID := m.refillAdmitLocked("default")
	if !ok {
		m.mu.Unlock()
		t.Fatal("the refill was not admitted")
	}
	m.teamFilling[teamTemplate{team: fillTeam, template: "default"}]++
	m.addVM("default", 1)
	m.mu.Unlock()
	go m.prepareForPhys(fillCtx, fillTeam, "default", physID)
	waitFor(t, func() bool { return rt.calls.Load() == 1 })
	return m, rt
}

type createResult struct {
	cr  Created
	err error
}

func createAsync(ctx context.Context, m *Manager) <-chan createResult {
	out := make(chan createResult, 1)
	go func() {
		cr, err := m.Create(ctx, Owner{Team: fillTeam, Session: "s1"}, "default", false)
		out <- createResult{cr, err}
	}()
	return out
}

// TestACreateShortOfDiskWaitsForAReadyCloneBeingMade: on a jailed host, a create whose disk only the ready clone being
// made would free waits for it to pause, then ends it and is admitted (issue 1400). It was refused disk_full at once.
func TestACreateShortOfDiskWaitsForAReadyCloneBeingMade(t *testing.T) {
	// 6 GiB net: the clone being made owes 2 GiB, leaving 4096 MiB, 64 short of the create's 4160.
	m, rt := startGatedFill(t, 6144, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res := createAsync(ctx, m)
	select {
	case r := <-res:
		t.Fatalf("create while the ready clone it needs is still being made = %v, want it to wait for the clone", r.err)
	case <-time.After(150 * time.Millisecond):
	}
	close(rt.gate)
	r := <-res
	if r.err != nil {
		t.Fatalf("create after the ready clone paused = %v, want admitted", r.err)
	}
	m.mu.Lock()
	ready, filling := len(m.teamReady[teamTemplate{team: fillTeam, template: "default"}]), m.fillingAll()
	m.mu.Unlock()
	if ready != 0 || filling != 0 {
		t.Fatalf("after the create: %d ready, %d filling; want the made clone ended for the create's room", ready, filling)
	}
	if d := m.Disk(); d.Refused != 0 {
		t.Fatalf("disk refusals = %d, want 0", d.Refused)
	}
}

// TestACreateShortOfDiskWaitsForAFailedFill: the clone being made fails instead; its room comes back, and the create
// waiting for it is admitted.
func TestACreateShortOfDiskWaitsForAFailedFill(t *testing.T) {
	m, rt := startGatedFill(t, 6144, errors.New("restore failed"))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res := createAsync(ctx, m)
	select {
	case r := <-res:
		t.Fatalf("create while the clone being made holds its room = %v, want it to wait", r.err)
	case <-time.After(150 * time.Millisecond):
	}
	close(rt.gate)
	if r := <-res; r.err != nil {
		t.Fatalf("create after the fill failed and gave its room back = %v, want admitted", r.err)
	}
}

// TestACreateShortOfDiskBeyondTheFillsIsRefusedAtOnce: a create the clones being made could not cover even once ended
// is refused disk_full at once, and one that waits ends with its context, leaving nothing reserved.
func TestACreateShortOfDiskBeyondTheFillsIsRefusedAtOnce(t *testing.T) {
	// 4 GiB net: even with the clone being made ended, 4096 MiB is 64 short of the create's 4160.
	m, rt := startGatedFill(t, 4096, nil)
	defer close(rt.gate)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if r := <-createAsync(ctx, m); !errors.Is(r.err, ErrDiskFull) {
		t.Fatalf("create beyond what the clone being made frees = %v, want ErrDiskFull", r.err)
	}
	if rt.calls.Load() != 1 {
		t.Fatalf("restores = %d, want only the fill's, still waiting", rt.calls.Load())
	}

	m2, rt2 := startGatedFill(t, 6144, nil)
	defer close(rt2.gate)
	wctx, wcancel := context.WithCancel(context.Background())
	res := createAsync(wctx, m2)
	waitFor(t, func() bool {
		m2.mu.Lock()
		defer m2.mu.Unlock()
		return m2.reserving == 1
	})
	wcancel()
	if r := <-res; !errors.Is(r.err, context.Canceled) {
		t.Fatalf("waiting create whose context ended = %v, want context.Canceled", r.err)
	}
	m2.mu.Lock()
	reserving := m2.reserving
	m2.mu.Unlock()
	if reserving != 0 {
		t.Fatalf("reserving after the create gave up = %d, want 0", reserving)
	}
}

// withFillWaitCap sets readyFillWaitCap to d for the test.
func withFillWaitCap(t *testing.T, d time.Duration) {
	t.Helper()
	prev := readyFillWaitCap
	readyFillWaitCap = d
	t.Cleanup(func() { readyFillWaitCap = prev })
}

// pokeFreed wakes the starts waiting on the freed channel every few milliseconds until the test ends, the way other
// VMs ending or moves stopping do on a busy host: none of it frees the disk a waiter needs.
func pokeFreed(t *testing.T, m *Manager) {
	t.Helper()
	done := make(chan struct{})
	stopped := make(chan struct{})
	t.Cleanup(func() { close(done); <-stopped })
	go func() {
		defer close(stopped)
		for {
			select {
			case <-done:
				return
			case <-time.After(20 * time.Millisecond):
				m.mu.Lock()
				m.wakeFreedLocked()
				m.mu.Unlock()
			}
		}
	}()
}

// refusedAtCap waits for a create waiting on fills alone and checks it is refused disk_full at readyFillWaitCap, not
// held until the fill's readyFillTimeout or the create's own context ends, and that it leaves nothing reserved.
func refusedAtCap(t *testing.T, m *Manager, res <-chan createResult, start time.Time) {
	t.Helper()
	r := <-res
	took := time.Since(start)
	if !errors.Is(r.err, ErrDiskFull) {
		t.Fatalf("create waiting on a fill that never ends = %v after %v, want ErrDiskFull at the %v cap", r.err, took, readyFillWaitCap)
	}
	if took < readyFillWaitCap || took > readyFillWaitCap+time.Second {
		t.Fatalf("create refused after %v, want about the %v cap", took, readyFillWaitCap)
	}
	m.mu.Lock()
	reserving, filling := m.reserving, m.fillingAll()
	m.mu.Unlock()
	if reserving != 0 {
		t.Fatalf("reserving after the capped wait = %d, want 0", reserving)
	}
	if filling != 1 {
		t.Fatalf("fills after the capped wait = %d, want the hung one still going", filling)
	}
	if d := m.Disk(); d.Refused != 1 {
		t.Fatalf("disk refusals = %d, want 1", d.Refused)
	}
}

// TestACreateWaitingOnAFillThatNeverEndsIsRefusedAtTheCap: a create short of disk only by a ready clone whose fill
// never ends (its VMM stopped answering) is refused disk_full once it has waited readyFillWaitCap in all, however often
// other room changes wake it meanwhile; it was held until readyFillTimeout (11 minutes) or its own context ended.
func TestACreateWaitingOnAFillThatNeverEndsIsRefusedAtTheCap(t *testing.T) {
	withFillWaitCap(t, 300*time.Millisecond)
	m, rt := startGatedFill(t, 6144, nil)
	defer close(rt.gate)
	pokeFreed(t, m)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	refusedAtCap(t, m, createAsync(ctx, m), start)
	if rt.calls.Load() != 1 {
		t.Fatalf("restores = %d, want only the hung fill's", rt.calls.Load())
	}
}

// TestACreateWaitingOnAFillThatEndsWithinTheCapIsAdmitted: a fill that pauses its clone within readyFillWaitCap
// still admits the create waiting for it (issue 1400), after spurious wakes of the wait.
func TestACreateWaitingOnAFillThatEndsWithinTheCapIsAdmitted(t *testing.T) {
	withFillWaitCap(t, 2*time.Second)
	m, rt := startGatedFill(t, 6144, nil)
	pokeFreed(t, m)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := createAsync(ctx, m)
	select {
	case r := <-res:
		t.Fatalf("create while the ready clone it needs is still being made = %v, want it to wait for the clone", r.err)
	case <-time.After(300 * time.Millisecond):
	}
	close(rt.gate)
	if r := <-res; r.err != nil {
		t.Fatalf("create after the ready clone paused within the cap = %v, want admitted", r.err)
	}
	if d := m.Disk(); d.Refused != 0 {
		t.Fatalf("disk refusals = %d, want 0", d.Refused)
	}
}

// TestRefillsResumeAfterACappedFillWait: a create waiting on a fill holds every refill on the host (m.reserving); once
// it is refused at readyFillWaitCap the next refill pass makes ready clones again.
func TestRefillsResumeAfterACappedFillWait(t *testing.T) {
	withFillWaitCap(t, 300*time.Millisecond)
	m, rt := startGatedFill(t, 6144, nil, func(o *Options) {
		o.Ready = map[string]int{"default": 2}
		o.ReadyTeams = []string{fillTeam}
	})
	defer close(rt.gate)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	res := createAsync(ctx, m)
	waitFor(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.reserving == 1
	})
	m.refill(ctx)
	m.mu.Lock()
	filling := m.fillingAll()
	m.mu.Unlock()
	if filling != 1 {
		t.Fatalf("fills while the create waits = %d, want the refill held at the hung one", filling)
	}
	refusedAtCap(t, m, res, start)
	m.refill(ctx)
	key := teamTemplate{team: fillTeam, template: "default"}
	waitFor(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[key]) == 1
	})
	if rt.calls.Load() != 2 {
		t.Fatalf("restores = %d, want the hung fill's and the refill's after the capped wait", rt.calls.Load())
	}
}

// TestOnlyTheWaitOnFillsAloneIsCapped: while a move or a drop is on its way the create waits as before, beyond
// readyFillWaitCap; once nothing but the fill is left, it waits at most the cap more and is refused.
func TestOnlyTheWaitOnFillsAloneIsCapped(t *testing.T) {
	withFillWaitCap(t, 300*time.Millisecond)
	m, rt := startGatedFill(t, 6144, nil)
	defer close(rt.gate)
	m.mu.Lock()
	m.movingCount++ // a move to local on its way that frees no disk this create needs
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res := createAsync(ctx, m)
	select {
	case r := <-res:
		t.Fatalf("create while a move is on its way = %v, want it to wait for the move", r.err)
	case <-time.After(3 * readyFillWaitCap):
	}
	m.mu.Lock()
	m.movingCount--
	m.wakeFreedLocked()
	m.mu.Unlock()
	refusedAtCap(t, m, res, time.Now())
}
