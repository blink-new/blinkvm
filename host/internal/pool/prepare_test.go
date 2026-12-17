package pool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

type blockingRuntime struct {
	mu      sync.Mutex
	calls   int
	guests  []*fakeGuest
	started chan struct{}
	release chan struct{}
}

func (r *blockingRuntime) Restore(ctx context.Context, _, _, team string, _ *netslot.Slot) (Guest, error) {
	r.mu.Lock()
	r.calls++
	chStarted := r.started
	chRelease := r.release
	r.mu.Unlock()
	if chStarted != nil {
		select {
		case chStarted <- struct{}{}:
		default:
		}
	}
	if chRelease != nil {
		select {
		case <-chRelease:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	g := &fakeGuest{
		events:    make(chan protocol.Event, 16),
		exited:    make(chan struct{}),
		destroyed: make(chan struct{}),
		team:      team,
	}
	r.mu.Lock()
	r.guests = append(r.guests, g)
	r.mu.Unlock()
	return g, nil
}

func (r *blockingRuntime) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *blockingRuntime) guestAt(i int) *fakeGuest {
	r.mu.Lock()
	defer r.mu.Unlock()
	if i >= len(r.guests) {
		return nil
	}
	return r.guests[i]
}

type timedGuest struct {
	fakeGuest
	startCalled atomic.Bool
	sinceStart  int64
}

func (g *timedGuest) Start(req protocol.Request) (<-chan protocol.Event, error) {
	g.started = req
	g.startCalled.Store(true)
	go func() {
		g.events <- protocol.Event{Kind: "started", SinceStartMs: g.sinceStart}
		time.Sleep(20 * time.Millisecond)
		g.events <- protocol.Event{Kind: "online", SinceStartMs: g.sinceStart + 20}
	}()
	return g.events, nil
}

type timedRuntime struct {
	mu         sync.Mutex
	guests     []*timedGuest
	sinceStart int64
}

func (r *timedRuntime) Restore(_ context.Context, _, _, team string, _ *netslot.Slot) (Guest, error) {
	g := &timedGuest{
		fakeGuest: fakeGuest{
			events:    make(chan protocol.Event, 16),
			exited:    make(chan struct{}),
			destroyed: make(chan struct{}),
			team:      team,
		},
		sinceStart: r.sinceStart,
	}
	r.mu.Lock()
	r.guests = append(r.guests, g)
	r.mu.Unlock()
	return g, nil
}

func (r *timedRuntime) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.guests)
}

func newPrepareSharedManager(t *testing.T, rt Runtime, prepareIdle time.Duration) (*Manager, *sent, context.CancelFunc) {
	t.Helper()
	s := &sent{}
	slots := make([]*netslot.Slot, 4)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	m := New(Config{
		Sizes:       map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:    8,
		CapMemMiB:   16384,
		Shared:      true,
		PrepareIdle: prepareIdle,
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return m, s, cancel
}

func allEvents(s *sent) []control.RunnerEvent {
	var out []control.RunnerEvent
	for _, m := range s.of("event") {
		out = append(out, m.Events...)
	}
	return out
}

func findEvent(s *sent, kind string) (control.RunnerEvent, bool) {
	for _, ev := range allEvents(s) {
		if ev.Kind == kind {
			return ev, true
		}
	}
	return control.RunnerEvent{}, false
}

func TestPrepareAndStartReusesReadyCloneWithStageTimings(t *testing.T) {
	rt := &timedRuntime{sinceStart: 12}
	m, s, _ := newPrepareSharedManager(t, rt, 5*time.Second)

	m.Deliver(control.Msg{
		Type:    "prepare",
		ReqID:   "p-ready",
		PoolKey: "acme/app:linux-x64-4cpu",
		Team:    "1001",
		Size:    "linux-x64-4cpu",
	})
	waitFor(t, "prepared clone restored", func() bool { return rt.count() == 1 })
	time.Sleep(25 * time.Millisecond)

	// Unassigned prepared clone must never launch a runner or emit a fake runner event before start arrives.
	if rt.guests[0].startCalled.Load() {
		t.Fatal("prepared clone invoked guest.Start before matching start order")
	}
	if evs := allEvents(s); len(evs) != 0 {
		t.Fatalf("unexpected events emitted before start: %+v", evs)
	}

	// Shared-host assigned sweep must leave an unassigned prepared clone intact while it waits inside PrepareIdle.
	m.Deliver(control.Msg{Type: "assigned", RunnerIDs: nil})
	secretJit := "SUPER_SECRET_JIT_CONFIG_VALUE"
	m.Deliver(control.Msg{
		Type:    "start",
		ReqID:   "p-ready",
		PoolKey: "acme/app:linux-x64-4cpu",
		Team:    "1001",
		Size:    "linux-x64-4cpu",
		Configs: []control.JitConfig{{RunnerID: 77, RunnerName: "odrf-h1-aaaa", Encoded: secretJit}},
	})
	waitFor(t, "online event", func() bool {
		_, ok := findEvent(s, "online")
		return ok
	})
	if rt.count() != 1 {
		t.Fatalf("expected exactly 1 Restore for matched prepare+start, got %d", rt.count())
	}
	if rt.guests[0].started.JitConfig != secretJit {
		t.Fatalf("guest did not receive expected JIT config")
	}

	rt.guests[0].events <- protocol.Event{Kind: "job", Job: "build"}
	waitFor(t, "job event", func() bool {
		_, ok := findEvent(s, "job")
		return ok
	})

	restored, ok := findEvent(s, "restored")
	if !ok {
		t.Fatal("missing restored event")
	}
	if !restored.PrepareHit {
		t.Fatal("expected restored.PrepareHit=true")
	}
	if restored.HostAssignToResumeMs == nil || *restored.HostAssignToResumeMs != 0 {
		t.Fatalf("expected restored.HostAssignToResumeMs=0 for ready prepare hit, got %v", restored.HostAssignToResumeMs)
	}
	if restored.PrepareMs <= 0 {
		t.Fatalf("expected restored.PrepareMs > 0, got %d", restored.PrepareMs)
	}

	online, _ := findEvent(s, "online")
	if !online.PrepareHit {
		t.Fatal("expected online.PrepareHit=true")
	}
	if online.GuestStartMs == nil || *online.GuestStartMs != 12 {
		t.Fatalf("expected online.GuestStartMs=12, got %v", online.GuestStartMs)
	}
	if online.RunnerLaunchToOnlineMs == nil || *online.RunnerLaunchToOnlineMs < 10 {
		var got int64 = -1
		if online.RunnerLaunchToOnlineMs != nil {
			got = *online.RunnerLaunchToOnlineMs
		}
		t.Fatalf("expected online.RunnerLaunchToOnlineMs >= 10, got ptr=%v val=%d", online.RunnerLaunchToOnlineMs, got)
	}

	jobEv, _ := findEvent(s, "job")
	if jobEv.OnlineToJobMs == nil || *jobEv.OnlineToJobMs < 0 {
		t.Fatalf("expected non-negative job.OnlineToJobMs, got %v", jobEv.OnlineToJobMs)
	}

	raw, _ := json.Marshal(allEvents(s))
	if strings.Contains(string(raw), secretJit) {
		t.Fatal("runner telemetry event leaked JIT config secret")
	}
}

func TestPrepareAndStartOverlapsInFlightRestore(t *testing.T) {
	rt := &blockingRuntime{started: make(chan struct{}, 2), release: make(chan struct{})}
	m, s, _ := newPrepareSharedManager(t, rt, 5*time.Second)

	m.Deliver(control.Msg{
		Type:    "prepare",
		ReqID:   "p-flight",
		PoolKey: "acme/app:linux-x64-4cpu",
		Team:    "1001",
		Size:    "linux-x64-4cpu",
	})
	<-rt.started
	time.Sleep(20 * time.Millisecond)

	// Start arrives before Restore finishes; must bind to the in-flight restore without starting a second clone.
	m.Deliver(control.Msg{
		Type:    "start",
		ReqID:   "p-flight",
		PoolKey: "acme/app:linux-x64-4cpu",
		Team:    "1001",
		Size:    "linux-x64-4cpu",
		Configs: []control.JitConfig{{RunnerID: 88, RunnerName: "odrf-h1-bbbb", Encoded: "jit-88"}},
	})
	time.Sleep(15 * time.Millisecond)
	close(rt.release)

	waitFor(t, "online after overlapped restore", func() bool {
		_, ok := findEvent(s, "online")
		return ok
	})
	if rt.count() != 1 {
		t.Fatalf("expected 1 Restore while overlapping in-flight prepare, got %d", rt.count())
	}
	restored, ok := findEvent(s, "restored")
	if !ok || !restored.PrepareHit || restored.HostAssignToResumeMs == nil {
		t.Fatalf("expected restored PrepareHit with HostAssignToResumeMs, got %+v", restored)
	}
	if restored.RestoreMs < *restored.HostAssignToResumeMs {
		t.Fatalf("expected RestoreMs (%d) >= HostAssignToResumeMs (%d)", restored.RestoreMs, *restored.HostAssignToResumeMs)
	}
}

func TestPrepareRejectsCrossTeamMismatchAndCredentials(t *testing.T) {
	rt := &blockingRuntime{}
	m, s, _ := newPrepareSharedManager(t, rt, 5*time.Second)

	// A prepare frame carrying credentials must be rejected outright.
	m.Deliver(control.Msg{
		Type:    "prepare",
		ReqID:   "p-bad",
		PoolKey: "acme/app:linux-x64-4cpu",
		Team:    "1001",
		Size:    "linux-x64-4cpu",
		Configs: []control.JitConfig{{RunnerID: 1, RunnerName: "x", Encoded: "never"}},
	})
	m.Deliver(control.Msg{
		Type:    "prepare",
		ReqID:   "p-team-a",
		PoolKey: "acme/app:linux-x64-4cpu",
		Team:    "1001",
		Size:    "linux-x64-4cpu",
	})
	waitFor(t, "team A prepare restored", func() bool { return rt.count() == 1 })
	g := rt.guestAt(0)

	// Team B trying to claim Team A's reqId must fail and destroy the prepared clone untouched.
	m.Deliver(control.Msg{
		Type:    "start",
		ReqID:   "p-team-a",
		PoolKey: "beta/app:linux-x64-4cpu",
		Team:    "1002",
		Size:    "linux-x64-4cpu",
		Configs: []control.JitConfig{{RunnerID: 99, RunnerName: "odrf-h1-cccc", Encoded: "jit-99"}},
	})
	waitFor(t, "failed mismatch event", func() bool {
		ev, ok := findEvent(s, "failed")
		return ok && strings.Contains(ev.Detail, "mismatch")
	})
	waitFor(t, "mismatched clone destroyed", func() bool {
		select {
		case <-g.destroyed:
			return true
		default:
			return false
		}
	})
	if g.started.JitConfig != "" {
		t.Fatal("mismatched start must never deliver credentials to prepared clone")
	}
	if rt.count() != 1 {
		t.Fatalf("expected only the single valid prepare restore, got %d", rt.count())
	}
}

func TestPrepareCancelExpiryAndRetireTeamReleaseCapacity(t *testing.T) {
	rt := &blockingRuntime{}
	m, s, _ := newPrepareSharedManager(t, rt, 120*time.Millisecond)

	m.Deliver(control.Msg{
		Type:    "prepare",
		ReqID:   "p-cancel",
		PoolKey: "acme/app:linux-x64-4cpu",
		Team:    "1001",
		Size:    "linux-x64-4cpu",
	})
	waitFor(t, "first prepared clone", func() bool { return rt.count() == 1 })
	g1 := rt.guestAt(0)

	// Wrong-team cancel-prepare must be ignored.
	m.Deliver(control.Msg{Type: "cancel-prepare", ReqID: "p-cancel", Team: "1002"})
	time.Sleep(20 * time.Millisecond)
	select {
	case <-g1.destroyed:
		t.Fatal("wrong-team cancel-prepare destroyed team 1001's clone")
	default:
	}

	m.Deliver(control.Msg{Type: "cancel-prepare", ReqID: "p-cancel", Team: "1001"})
	waitFor(t, "canceled prepared clone destroyed", func() bool {
		select {
		case <-g1.destroyed:
			return true
		default:
			return false
		}
	})

	// Second prepared clone expires automatically after PrepareIdle.
	m.Deliver(control.Msg{
		Type:    "prepare",
		ReqID:   "p-expire",
		PoolKey: "acme/app:linux-x64-4cpu",
		Team:    "1001",
		Size:    "linux-x64-4cpu",
	})
	waitFor(t, "second prepared clone", func() bool { return rt.count() == 2 })
	g2 := rt.guestAt(1)
	waitFor(t, "expired prepared clone destroyed", func() bool {
		select {
		case <-g2.destroyed:
			return true
		default:
			return false
		}
	})

	// retire-team tears down only the retired team's prepared clone.
	m.Deliver(control.Msg{
		Type:    "prepare",
		ReqID:   "p-retire",
		PoolKey: "beta/app:linux-x64-4cpu",
		Team:    "1002",
		Size:    "linux-x64-4cpu",
	})
	waitFor(t, "third prepared clone", func() bool { return rt.count() == 3 })
	g3 := rt.guestAt(2)
	m.Deliver(control.Msg{Type: "retire-team", Team: "1002"})
	waitFor(t, "retired team clone destroyed", func() bool {
		select {
		case <-g3.destroyed:
			return true
		default:
			return false
		}
	})

	// Full host capacity is available again after all three teardowns.
	waitFor(t, "capacity restored", func() bool {
		st, ok := lastState(s)
		return ok && st.FreeVCPUs == 8
	})
}

type singleDestroyGuest struct {
	t            *testing.T
	events       chan protocol.Event
	exited       chan struct{}
	destroyed    chan struct{}
	closeOnce    sync.Once
	destroyCount atomic.Int32
	startCount   atomic.Int32
	startStarted chan struct{}
	startRelease chan struct{}
	startErr     error
}

func newSingleDestroyGuest(t *testing.T, startErr error, blockStart bool) *singleDestroyGuest {
	g := &singleDestroyGuest{
		t:         t,
		events:    make(chan protocol.Event, 8),
		exited:    make(chan struct{}),
		destroyed: make(chan struct{}),
		startErr:  startErr,
	}
	if blockStart {
		g.startStarted = make(chan struct{}, 1)
		g.startRelease = make(chan struct{})
	}
	return g
}

func (g *singleDestroyGuest) Start(_ protocol.Request) (<-chan protocol.Event, error) {
	g.startCount.Add(1)
	if g.startStarted != nil {
		select {
		case g.startStarted <- struct{}{}:
		default:
		}
	}
	if g.startRelease != nil {
		<-g.startRelease
	}
	if g.startErr != nil {
		return nil, g.startErr
	}
	g.events <- protocol.Event{Kind: "started"}
	g.events <- protocol.Event{Kind: "online"}
	return g.events, nil
}

func (g *singleDestroyGuest) Destroy() error {
	if n := g.destroyCount.Add(1); n > 1 {
		g.t.Errorf("guest.Destroy called %d times, want at most 1", n)
	}
	g.closeOnce.Do(func() {
		close(g.destroyed)
		close(g.exited)
	})
	return nil
}

func (g *singleDestroyGuest) Exited() <-chan struct{} { return g.exited }

func (g *singleDestroyGuest) MeterTarget() (string, int, string) {
	return "/sys/fs/cgroup/test", 123, "tap0"
}

type singleDestroyRuntime struct {
	t            *testing.T
	mu           sync.Mutex
	guests       []*singleDestroyGuest
	started      chan struct{}
	release      chan struct{}
	ignoreCancel bool
	startErr     error
	blockStart   bool
}

func (r *singleDestroyRuntime) Restore(ctx context.Context, _, _, _ string, _ *netslot.Slot) (Guest, error) {
	r.mu.Lock()
	started, release, ignoreCancel, startErr, blockStart := r.started, r.release, r.ignoreCancel, r.startErr, r.blockStart
	r.mu.Unlock()
	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if release != nil {
		if ignoreCancel {
			<-release
		} else {
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	g := newSingleDestroyGuest(r.t, startErr, blockStart)
	r.mu.Lock()
	r.guests = append(r.guests, g)
	r.mu.Unlock()
	return g, nil
}

func (r *singleDestroyRuntime) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.guests)
}

func (r *singleDestroyRuntime) guestAt(i int) *singleDestroyGuest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.guests[i]
}

func TestPrepareCancelDoesNotDoubleDestroyGuest(t *testing.T) {
	// Cancel ready prepared clones repeatedly while Destroy synchronously closes Exited().
	t.Run("cancel-prepare after restore", func(t *testing.T) {
		rt := &singleDestroyRuntime{t: t}
		m, s, cancel := newPrepareSharedManager(t, rt, 5*time.Second)
		for i := range 10 {
			reqID := fmt.Sprintf("p-once-%d", i)
			m.Deliver(control.Msg{
				Type: "prepare", ReqID: reqID, PoolKey: "acme/app:linux-x64-4cpu", Team: "1001", Size: "linux-x64-4cpu",
			})
			waitFor(t, "clone restored", func() bool { return rt.count() == i+1 })
			g := rt.guestAt(i)
			runtime.Gosched()
			m.Deliver(control.Msg{Type: "cancel-prepare", ReqID: reqID, Team: "1001"})
			waitFor(t, "clone destroyed", func() bool {
				select {
				case <-g.destroyed:
					return true
				default:
					return false
				}
			})
			waitFor(t, "capacity restored", func() bool {
				st, ok := lastState(s)
				return ok && st.FreeVCPUs == 8
			})
		}
		cancel()
		time.Sleep(5 * time.Millisecond)
		for i := range rt.count() {
			if got := rt.guestAt(i).destroyCount.Load(); got != 1 {
				t.Fatalf("guest %d destroy count = %d, want 1", i, got)
			}
		}
	})

	// A post-handoff failed update arriving after retire-team removed the VM must not destroy guest again.
	t.Run("failed start after retire-team", func(t *testing.T) {
		rt := &singleDestroyRuntime{t: t, startErr: errors.New("start aborted"), blockStart: true}
		m, s, cancel := newPrepareSharedManager(t, rt, 5*time.Second)
		m.Deliver(control.Msg{
			Type: "prepare", ReqID: "p-fail", PoolKey: "acme/app:linux-x64-4cpu", Team: "1001", Size: "linux-x64-4cpu",
		})
		waitFor(t, "clone restored", func() bool { return rt.count() == 1 })
		g := rt.guestAt(0)
		m.Deliver(control.Msg{
			Type: "start", ReqID: "p-fail", PoolKey: "acme/app:linux-x64-4cpu", Team: "1001", Size: "linux-x64-4cpu",
			Configs: []control.JitConfig{{RunnerID: 101, RunnerName: "odrf-h1-fail", Encoded: "jit-101"}},
		})
		<-g.startStarted
		m.Deliver(control.Msg{Type: "retire-team", Team: "1001"})
		waitFor(t, "clone destroyed", func() bool {
			select {
			case <-g.destroyed:
				return true
			default:
				return false
			}
		})
		waitFor(t, "capacity restored", func() bool {
			st, ok := lastState(s)
			return ok && st.FreeVCPUs == 8
		})
		close(g.startRelease)
		time.Sleep(10 * time.Millisecond)
		cancel()
		if got := g.destroyCount.Load(); got != 1 {
			t.Fatalf("guest destroy count = %d, want 1", got)
		}
	})

	// Updates without restoreRelease no longer own u.guest in apply(!ok) or discardUpdate.
	t.Run("post-handoff updates without release do not destroy", func(t *testing.T) {
		g := newSingleDestroyGuest(t, nil, false)
		m := New(Config{Sizes: map[string]control.SizeSpec{"s": {VCPUs: 2, MemMiB: 4096}}, Shared: true}, &singleDestroyRuntime{t: t}, &sent{}, nil)
		m.apply(context.Background(), update{id: "missing", kind: "gone", guest: g})
		m.apply(context.Background(), update{id: "missing", kind: "failed", guest: g})
		discardUpdate(update{id: "missing", kind: "gone", guest: g}, context.Canceled)
		if got := g.destroyCount.Load(); got != 0 {
			t.Fatalf("post-handoff update destroyed guest %d times, want 0", got)
		}
	})

	// Manager shutdown tears down a restored prepared clone exactly once.
	t.Run("shutdown after restore", func(t *testing.T) {
		rt := &singleDestroyRuntime{t: t}
		m, _, cancel := newPrepareSharedManager(t, rt, 5*time.Second)
		m.Deliver(control.Msg{
			Type: "prepare", ReqID: "p-stop", PoolKey: "acme/app:linux-x64-4cpu", Team: "1001", Size: "linux-x64-4cpu",
		})
		waitFor(t, "clone restored", func() bool { return rt.count() == 1 })
		g := rt.guestAt(0)
		runtime.Gosched()
		cancel()
		waitFor(t, "clone destroyed on shutdown", func() bool {
			select {
			case <-g.destroyed:
				return true
			default:
				return false
			}
		})
		time.Sleep(5 * time.Millisecond)
		if got := g.destroyCount.Load(); got != 1 {
			t.Fatalf("guest destroy count = %d, want 1", got)
		}
	})
}

func TestPrepareCancelPrioritizedOverBufferedStart(t *testing.T) {
	for i := range 20 {
		rt := &singleDestroyRuntime{t: t, started: make(chan struct{}, 1), release: make(chan struct{}), ignoreCancel: true}
		s := &sent{}
		m := New(Config{
			Sizes:       map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
			CapVCPUs:    8,
			CapMemMiB:   16384,
			Shared:      true,
			PrepareIdle: 5 * time.Second,
		}, rt, s, []*netslot.Slot{{Index: 1}})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			m.Run(ctx)
		}()

		reqID := fmt.Sprintf("p-race-%d", i)
		m.Deliver(control.Msg{
			Type: "prepare", ReqID: reqID, PoolKey: "acme/app:linux-x64-4cpu", Team: "1001", Size: "linux-x64-4cpu",
		})
		<-rt.started
		waitFor(t, "prepare reserved vcpus", func() bool {
			st, ok := lastState(s)
			return ok && st.FreeVCPUs == 4
		})

		// Buffer startCh and close cancelCh before Restore completes so both cases are simultaneously ready.
		m.Deliver(control.Msg{
			Type: "start", ReqID: reqID, PoolKey: "acme/app:linux-x64-4cpu", Team: "1001", Size: "linux-x64-4cpu",
			Configs: []control.JitConfig{{RunnerID: int64(200 + i), RunnerName: "odrf-h1-race", Encoded: "secret-jit"}},
		})
		m.Deliver(control.Msg{Type: "retire-team", Team: "1001"})
		waitFor(t, "retire processed before release", func() bool {
			st, ok := lastState(s)
			return ok && st.FreeVCPUs == 8
		})

		close(rt.release)
		waitFor(t, "guest constructed", func() bool { return rt.count() == 1 })
		g := rt.guestAt(0)
		waitFor(t, "canceled guest destroyed", func() bool {
			select {
			case <-g.destroyed:
				return true
			default:
				return false
			}
		})
		runtime.Gosched()
		time.Sleep(2 * time.Millisecond)
		cancel()
		<-done

		if got := g.startCount.Load(); got != 0 {
			t.Fatalf("iteration %d: canceled prepared clone called guest.Start %d times", i, got)
		}
		if got := g.destroyCount.Load(); got != 1 {
			t.Fatalf("iteration %d: guest.Destroy called %d times, want 1", i, got)
		}
	}
}

func TestPrepareSkipsMeterRejectsNonPositiveRunnerIDAndUsesAccountIDOnCancel(t *testing.T) {
	rt := &singleDestroyRuntime{t: t}
	m, s, _ := newPrepareSharedManager(t, rt, 5*time.Second)

	m.Deliver(control.Msg{
		Type: "prepare", ReqID: "p-meter", PoolKey: "acme/app:linux-x64-4cpu", AccountID: "1001", Size: "linux-x64-4cpu",
	})
	waitFor(t, "first prepared clone restored", func() bool { return rt.count() == 1 })
	g1 := rt.guestAt(0)

	// Invalid runner IDs (0 and negative) are rejected without claiming the prepared clone or restoring a new VM.
	for _, badID := range []int64{0, -5} {
		m.Deliver(control.Msg{
			Type: "start", ReqID: "p-meter", PoolKey: "acme/app:linux-x64-4cpu", AccountID: "1001", Size: "linux-x64-4cpu",
			Configs: []control.JitConfig{{RunnerID: badID, RunnerName: "odrf-bad", Encoded: "jit-bad"}},
		})
	}
	time.Sleep(20 * time.Millisecond)
	if g1.startCount.Load() != 0 {
		t.Fatal("start with non-positive RunnerID launched prepared clone")
	}
	if rt.count() != 1 {
		t.Fatalf("start with non-positive RunnerID restored extra clone: got %d", rt.count())
	}
	if got := m.VMs(); len(got) != 0 {
		t.Fatalf("unassigned prepared clone appeared in meterSnapshot: %+v", got)
	}

	// Matching start with a positive RunnerID promotes the clone into metering.
	m.Deliver(control.Msg{
		Type: "start", ReqID: "p-meter", PoolKey: "acme/app:linux-x64-4cpu", AccountID: "1001", Size: "linux-x64-4cpu",
		Configs: []control.JitConfig{{RunnerID: 301, RunnerName: "odrf-ok", Encoded: "jit-ok"}},
	})
	waitFor(t, "assigned clone online", func() bool {
		_, ok := findEvent(s, "online")
		return ok
	})
	waitFor(t, "assigned clone metered", func() bool { return len(m.VMs()) == 1 })

	// cancel-prepare falls back to AccountID matching prepareOne/startOne.
	m.Deliver(control.Msg{
		Type: "prepare", ReqID: "p-acct", PoolKey: "acme/app:linux-x64-4cpu", AccountID: "1001", Size: "linux-x64-4cpu",
	})
	waitFor(t, "second prepared clone restored", func() bool { return rt.count() == 2 })
	g2 := rt.guestAt(1)
	m.Deliver(control.Msg{Type: "cancel-prepare", ReqID: "p-acct", AccountID: "1002"})
	time.Sleep(20 * time.Millisecond)
	select {
	case <-g2.destroyed:
		t.Fatal("wrong AccountID cancel-prepare destroyed team 1001's clone")
	default:
	}
	m.Deliver(control.Msg{Type: "cancel-prepare", ReqID: "p-acct", AccountID: "1001"})
	waitFor(t, "matching AccountID cancel-prepare destroyed clone", func() bool {
		select {
		case <-g2.destroyed:
			return true
		default:
			return false
		}
	})
	if got := g2.destroyCount.Load(); got != 1 {
		t.Fatalf("second clone destroy count = %d, want 1", got)
	}
}

func TestPreparedCloneJobCPUAndStartedAllowlist(t *testing.T) {
	rt := &timedRuntime{sinceStart: 15}
	s := &sent{}
	slots := []*netslot.Slot{{Index: 1}, {Index: 2}}
	m := New(Config{
		Sizes:       map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:    8,
		CapMemMiB:   16384,
		Shared:      true,
		PrepareIdle: 5 * time.Second,
	}, rt, s, slots)
	m.VMCPU = func(string) (float64, float64, float64, bool) { return 60_000, 60_000, 100, true }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	m.Deliver(control.Msg{
		Type: "prepare", ReqID: "p-cpu", PoolKey: "acme/app:linux-x64-4cpu", AccountID: "1001", Size: "linux-x64-4cpu",
	})
	waitFor(t, "prepared clone restored", func() bool { return rt.count() == 1 })
	time.Sleep(25 * time.Millisecond)
	statesBefore := len(s.of("state"))
	m.ReportNow()
	waitFor(t, "state reported for unassigned prepare", func() bool { return len(s.of("state")) > statesBefore })
	if st, ok := lastState(s); !ok || len(st.JobCPU) != 0 {
		t.Fatalf("unassigned prepared clone must be omitted from JobCPU, got %+v", st.JobCPU)
	}
	if len(m.VMs()) != 0 {
		t.Fatalf("unassigned prepared clone must be omitted from meterSnapshot, got %+v", m.VMs())
	}

	m.Deliver(control.Msg{
		Type: "start", ReqID: "p-cpu", PoolKey: "acme/app:linux-x64-4cpu", AccountID: "1001", Size: "linux-x64-4cpu",
		Configs: []control.JitConfig{{RunnerID: 401, RunnerName: "odrf-cpu", Encoded: "jit-401"}},
	})
	waitFor(t, "assigned clone online", func() bool {
		_, ok := findEvent(s, "online")
		return ok
	})
	online, _ := findEvent(s, "online")
	if online.GuestStartMs == nil || *online.GuestStartMs != 15 {
		t.Fatalf("expected guest started event to flow through allowlist with GuestStartMs=15, got %v", online.GuestStartMs)
	}

	g := rt.guests[0]
	g.events <- protocol.Event{Kind: "job", Job: "build"}
	waitFor(t, "busy prepared clone reported in JobCPU", func() bool {
		st, ok := lastState(s)
		return ok && len(st.JobCPU) == 1 && st.JobCPU[0].RunnerID == 401
	})

	// Late spoofed started and done while VMM stays alive must preserve JobCPU and metering.
	statesBefore = len(s.of("state"))
	g.events <- protocol.Event{Kind: "started", SinceStartMs: 9999}
	g.events <- protocol.Event{Kind: "done", Job: "build", Result: "succeeded"}
	waitFor(t, "done processed", func() bool {
		_, ok := findEvent(s, "done")
		return ok && len(s.of("state")) > statesBefore
	})
	if st, ok := lastState(s); !ok || len(st.JobCPU) != 1 || st.JobCPU[0].RunnerID != 401 {
		t.Fatalf("ending prepared clone with live VMM must remain in JobCPU, got %+v", st.JobCPU)
	}
	if len(m.VMs()) != 1 {
		t.Fatalf("ending prepared clone with live VMM must remain metered, got %d", len(m.VMs()))
	}
}
