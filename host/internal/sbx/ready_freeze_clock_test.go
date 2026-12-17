package sbx

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// Engine VMM patch 0010: a team-template ready clone waits in the pool with its guest clock standing still, so the
// timers that came due while it waited (a warm browser's, a dev server's) do not all run at once on the create's first
// command (on lab-1, a 20 s wait made Chrome's first open 703 ms against 288 ms after 1 s). Its claim then sets the
// guest's wall clock, which reads behind by the time it waited.

// teamReadyTmpl is named like a team template, so the manager treats its ready clones as team-template ones.
const teamReadyTmpl = "u44444444444444444444444444444444"

// poolWait is how far behind a frozen clone's wall clock reads when it is claimed: its time in the pool.
const poolWait = 45 * time.Second

// freezeClone is a muxClone whose VMM can pause with the guest's clock standing still.
type freezeClone struct {
	*muxClone
	frozen    atomic.Bool
	freezes   atomic.Int32
	plain     atomic.Int32
	activated atomic.Int64 // unix ns of its last Activate
	pausedAt  atomic.Int64 // unix ns of its last pause
}

func (c *freezeClone) Activate(ctx context.Context) error {
	c.activated.Store(time.Now().UnixNano())
	return c.muxClone.Activate(ctx)
}

func (c *freezeClone) PauseFreezingClock(ctx context.Context) (bool, error) {
	c.pausedAt.Store(time.Now().UnixNano())
	c.freezes.Add(1)
	c.frozen.Store(true)
	return true, c.muxClone.Pause(ctx)
}

func (c *freezeClone) Pause(ctx context.Context) error {
	c.plain.Add(1)
	c.frozen.Store(false)
	return c.muxClone.Pause(ctx)
}

// Resume after a frozen pause leaves the guest's wall clock where it stood: behind by the time paused.
func (c *freezeClone) Resume(ctx context.Context) error {
	if c.frozen.Swap(false) && c.guest != nil {
		c.guest.SetClockBehind(poolWait)
	}
	return c.muxClone.Resume(ctx)
}

type freezeRuntime struct {
	muxRuntime
	fmu     sync.Mutex
	clones  []*freezeClone
	e2bMeta map[string]*protocol.E2bMeta
}

func (r *freezeRuntime) E2bMetaOf(_, template string) *protocol.E2bMeta {
	if r.e2bMeta == nil {
		return nil
	}
	return r.e2bMeta[template]
}

func (r *freezeRuntime) Restore(ctx context.Context, t, id string) (Clone, error) {
	c, err := r.muxRuntime.Restore(ctx, t, id)
	if err != nil {
		return nil, err
	}
	fc := &freezeClone{muxClone: c.(*muxClone)}
	r.fmu.Lock()
	r.clones = append(r.clones, fc)
	r.fmu.Unlock()
	return fc, nil
}

func (r *freezeRuntime) Templates() []string {
	return []string{"t2", "code-interpreter-v1", teamReadyTmpl}
}

func runFreezeManager(t *testing.T, o Options) (*Manager, *freezeRuntime, context.Context) {
	t.Helper()
	rt := &freezeRuntime{muxRuntime: muxRuntime{t: t}}
	m := New(rt, o, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		m.Run(ctx)
	}()
	// Made before the cleanup below is registered, so it is removed after the refill stops (cleanups run last first).
	_ = t.TempDir()
	t.Cleanup(func() {
		cancel()
		<-runDone
		waitFor(t, func() bool {
			m.mu.Lock()
			defer m.mu.Unlock()
			for _, n := range m.filling {
				if n != 0 {
					return false
				}
			}
			return true
		})
	})
	return m, rt, ctx
}

func readyFreezeClone(t *testing.T, m *Manager, tmpl string) *freezeClone {
	t.Helper()
	waitFor(t, func() bool { return m.Stats().Ready[tmpl] == 1 })
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.ready[tmpl]) != 1 {
		t.Fatalf("%d ready clones of %s, want 1", len(m.ready[tmpl]), tmpl)
	}
	return m.ready[tmpl][0].(*freezeClone)
}

func TestATeamReadyCloneWaitsWithItsClockFrozenAndItsClaimSetsTheWallClock(t *testing.T) {
	m, _, ctx := runFreezeManager(t, Options{Ready: map[string]int{teamReadyTmpl: 1}, Max: 4})
	c := readyFreezeClone(t, m, teamReadyTmpl)
	if c.freezes.Load() != 1 || c.plain.Load() != 0 {
		t.Fatalf("ready clone paused %d times frozen and %d plain, want 1 and 0", c.freezes.Load(), c.plain.Load())
	}
	stamps := c.guest.Opened("sys.time")
	// Claimed at once, well inside readyClockTrustWindow: its refill's clock sync is no use to a frozen clock.
	cr, err := m.Create(ctx, me, teamReadyTmpl, false)
	if err != nil || cr.From != "ready" {
		t.Fatalf("create: %+v %v", cr, err)
	}
	if got := c.guest.Opened("sys.time"); got <= stamps {
		t.Fatalf("the claim of a frozen clone did not set its clock (sys.time %d before, %d after)", stamps, got)
	}
	checkGuestClock(t, "a frozen ready clone after its claim", c.guest.ClockBehind())
}

func TestKeepReadyClockPausesTeamReadyClonesWithTheirClocksRunning(t *testing.T) {
	m, _, ctx := runFreezeManager(t, Options{Ready: map[string]int{teamReadyTmpl: 1}, Max: 4, KeepReadyClock: true})
	c := readyFreezeClone(t, m, teamReadyTmpl)
	if c.freezes.Load() != 0 || c.plain.Load() != 1 {
		t.Fatalf("ready clone paused %d times frozen and %d plain, want 0 and 1", c.freezes.Load(), c.plain.Load())
	}
	stamps := c.guest.Opened("sys.time")
	cr, err := m.Create(ctx, me, teamReadyTmpl, false)
	if err != nil || cr.From != "ready" {
		t.Fatalf("create: %+v %v", cr, err)
	}
	// Its clock kept time in the pool: a claim inside the trust window sends no second stamp, as before.
	if got := c.guest.Opened("sys.time"); got != stamps {
		t.Fatalf("a running-clock ready clone's claim sent %d sys.time stamps, want 0", got-stamps)
	}
	checkGuestClock(t, "a running-clock ready clone after its claim", c.guest.ClockBehind())
}

func TestAReadyCloneOfATemplateThatIsNotATeamsKeepsItsClockRunning(t *testing.T) {
	m, _, _ := runFreezeManager(t, Options{Ready: map[string]int{"t2": 1}, Max: 4})
	c := readyFreezeClone(t, m, "t2")
	if c.freezes.Load() != 0 || c.plain.Load() != 1 {
		t.Fatalf("t2 ready clone paused %d times frozen and %d plain, want 0 and 1", c.freezes.Load(), c.plain.Load())
	}
}

func TestABuiltinStartHookReadyCloneWaitsWithItsClockFrozenAndItsClaimSetsTheWallClock(t *testing.T) {
	rt := &freezeRuntime{
		muxRuntime: muxRuntime{t: t},
		e2bMeta: map[string]*protocol.E2bMeta{
			"code-interpreter-v1": {HasStartHook: true, StartReady: true},
		},
	}
	m := New(rt, Options{Ready: map[string]int{"code-interpreter-v1": 1}, Max: 4}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		m.Run(ctx)
	}()
	_ = t.TempDir()
	t.Cleanup(func() {
		cancel()
		<-runDone
		waitFor(t, func() bool {
			m.mu.Lock()
			defer m.mu.Unlock()
			for _, n := range m.filling {
				if n != 0 {
					return false
				}
			}
			return true
		})
	})

	c := readyFreezeClone(t, m, "code-interpreter-v1")
	if c.freezes.Load() != 1 || c.plain.Load() != 0 {
		t.Fatalf("code-interpreter-v1 ready clone paused %d times frozen and %d plain, want 1 and 0", c.freezes.Load(), c.plain.Load())
	}
	stamps := c.guest.Opened("sys.time")
	cr, err := m.Create(ctx, me, "code-interpreter-v1", false)
	if err != nil || cr.From != "ready" {
		t.Fatalf("create: %+v %v", cr, err)
	}
	if got := c.guest.Opened("sys.time"); got <= stamps {
		t.Fatalf("the claim of a frozen built-in start-hook clone did not set its clock (sys.time %d before, %d after)", stamps, got)
	}
	checkGuestClock(t, "a frozen built-in start-hook ready clone after its claim", c.guest.ClockBehind())
}

func TestAFrozenReadyCloneWhoseClockCannotBeSetIsNotHandedOut(t *testing.T) {
	m, _, ctx := runFreezeManager(t, Options{Ready: map[string]int{teamReadyTmpl: 1}, Max: 4})
	c := readyFreezeClone(t, m, teamReadyTmpl)
	c.guest.FailOp("sys.time", -1)
	cr, err := m.Create(ctx, me, teamReadyTmpl, false)
	if err == nil && cr.From == "ready" {
		t.Fatalf("a frozen ready clone whose clock could not be set was handed out: %+v", cr)
	}
	if !c.gone.Load() {
		t.Fatalf("the frozen ready clone whose clock could not be set was not destroyed")
	}
}

func TestAFrozenReadyCloneRetriesItsClockOnceAtTheClaim(t *testing.T) {
	m, _, ctx := runFreezeManager(t, Options{Ready: map[string]int{teamReadyTmpl: 1}, Max: 4})
	c := readyFreezeClone(t, m, teamReadyTmpl)
	c.guest.FailOp("sys.time", 1) // the claim's first stamp is refused, its second lands
	cr, err := m.Create(ctx, me, teamReadyTmpl, false)
	if err != nil || cr.From != "ready" {
		t.Fatalf("create: %+v %v", cr, err)
	}
	checkGuestClock(t, "a frozen ready clone set on the second attempt", c.guest.ClockBehind())
}

func TestAFrozenReadyCloneWhoseStampDidNotTakeIsNotHandedOut(t *testing.T) {
	m, _, ctx := runFreezeManager(t, Options{Ready: map[string]int{teamReadyTmpl: 1}, Max: 4})
	c := readyFreezeClone(t, m, teamReadyTmpl)
	// The agent answers every stamp but its clock stays where the pool left it: the read back catches it.
	c.guest.FailOp("sys.time:late", -1)
	cr, err := m.Create(ctx, me, teamReadyTmpl, false)
	if err == nil && cr.From == "ready" {
		t.Fatalf("a frozen ready clone whose clock still read %v behind was handed out: %+v", c.guest.ClockBehind(), cr)
	}
	if !c.gone.Load() {
		t.Fatalf("the frozen ready clone whose clock could not be set was not destroyed")
	}
}

func TestAFrozenReadyCloneSettlesBeforeItsPause(t *testing.T) {
	const settle = 300 * time.Millisecond
	m, _, _ := runFreezeManager(t, Options{Ready: map[string]int{teamReadyTmpl: 1}, Max: 4, ReadySettle: settle})
	c := readyFreezeClone(t, m, teamReadyTmpl)
	ran := time.Duration(c.pausedAt.Load() - c.activated.Load())
	if ran < settle {
		t.Fatalf("the ready clone ran %v between its activation and its frozen pause, want at least %v", ran, settle)
	}
}

func TestAReadyCloneThatKeepsItsClockDoesNotSettle(t *testing.T) {
	m, _, _ := runFreezeManager(t, Options{Ready: map[string]int{teamReadyTmpl: 1}, Max: 4, KeepReadyClock: true, ReadySettle: time.Hour})
	c := readyFreezeClone(t, m, teamReadyTmpl)
	if c.plain.Load() != 1 {
		t.Fatalf("ready clone paused %d times plain, want 1", c.plain.Load())
	}
}

// A create that starts waiting on a settling fill ends the settle at once, so the fill pauses and hands it the clone.
func TestASettleGivesWayToAWaitingCreate(t *testing.T) {
	m := &Manager{o: Options{ReadySettle: time.Hour}}
	k := teamTemplate{team: "blink", template: "vite"}
	ended := make(chan error, 1)
	go func() { ended <- m.settleReadyClone(context.Background(), k) }()
	deadline := time.Now().Add(5 * time.Second)
	var yielded time.Time
	for {
		m.mu.Lock()
		registered := len(m.readyWarms[k]) > 0
		if registered {
			m.yieldReadyWarmsLocked(k)
			yielded = time.Now()
		}
		m.mu.Unlock()
		if registered {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the settle never registered")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case err := <-ended:
		if err != nil {
			t.Fatalf("settleReadyClone = %v, want nil", err)
		}
		// The create waits at most fillWaitCap for this fill: the settle must end well inside it.
		if d := time.Since(yielded); d >= fillWaitCap {
			t.Fatalf("the settle ended %v after the create began waiting, past fillWaitCap (%v)", d, fillWaitCap)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the settle kept going after a create began waiting on its fill")
	}
}

// A fill a create already waits on, or one while a start reserves room, does not settle at all.
func TestASettleIsSkippedWhileACreateWaitsOrAStartReserves(t *testing.T) {
	k := teamTemplate{team: "blink", template: "vite"}
	for _, m := range []*Manager{
		{o: Options{ReadySettle: time.Hour}, fillWaiting: map[teamTemplate]int{k: 1}},
		{o: Options{ReadySettle: time.Hour}, reserving: 1},
	} {
		// Bounded: a settle that wrongly ran would end with this context, not after its hour.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		start := time.Now()
		err := m.settleReadyClone(ctx, k)
		cancel()
		if err != nil {
			t.Fatalf("settled until %v while a create waited or a start reserved", err)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("settled %v while a create waited or a start reserved", d)
		}
	}
}

// A settle ends with its fill's own context, and says so.
func TestASettleEndsWithItsFill(t *testing.T) {
	m := &Manager{o: Options{ReadySettle: time.Hour}}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- m.settleReadyClone(ctx, teamTemplate{team: "blink", template: "vite"}) }()
	cancel()
	select {
	case err := <-ended:
		if err != context.Canceled {
			t.Fatalf("settleReadyClone = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the settle kept going after its fill ended")
	}
}
