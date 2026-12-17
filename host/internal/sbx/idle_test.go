package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

// idleClone is a template clone that runs the data-plane agent and can go local: a fake guest over a pipe, and a
// checkpoint that is a directory with a marker.
type idleClone struct {
	muxClone
	rt        *idleRuntime
	id        string
	pauses    atomic.Int64
	resumes   atomic.Int64
	locals    atomic.Int64
	tries     atomic.Int64
	aborts    atomic.Int64
	endVMs    atomic.Int64
	wakeTries atomic.Int64
	wakes     atomic.Int64
	pauseGate chan struct{} // when set, Pause waits on it (to hold a transition open)
	inLocal   bool
	dir       string
	failLocal atomic.Bool // ToLocal fails before the VM ends
	failWake  atomic.Bool // FromLocal fails
	failRun   atomic.Bool // Activate fails (a woken VM that does not start)
	noLocal   atomic.Bool // CanGoLocal is false (a failed move left it warm for good)
	// runErr is what Activate returns after the VM ran (ErrRanPausedAgain, ErrRunsUnconnected); pid names its VMM.
	runErr error
	pid    int
	// onLoad and onRun run inside FromLocal and Activate: a test's crash point.
	onLoad, onRun func()
	// held is what the paused VM holds (MemHolder), in MiB; 0 says nothing.
	held atomic.Int64
	// runs counts its running checkpoints.
	runs atomic.Int64
	// shared is the golden image the VM maps; a wake from local maps its own checkpoint instead ("").
	shared string
	mu2    sync.Mutex
	sid    string // the sandbox's id, for the test's own lookups
	exited chan struct{}
	// exits is every exit channel the clone handed out, one per VM, for the end of its test (idleHarness.end). exitMu
	// guards it and every close of an exit channel, apart from mu2: a move a failed test left stalled holds mu2 for
	// good, and the end must not wait for it.
	exitMu sync.Mutex
	exits  []chan struct{}
	oom    atomic.Int64
	// ofRecord is the newest checkpoint written while running (CheckpointRunning).
	ofRecord string
	// kills counts KillVMM calls; unkillable makes a kill leave the VMM running.
	kills      atomic.Int64
	unkillable atomic.Bool
	// failLate fails a running checkpoint after its record is durable (the agent's reconnect failed).
	failLate atomic.Bool
	// invalid holds the VM paused: a failed move's copy keeps its record (step 6), as the runtime's c.invalid.
	invalid atomic.Bool
	// failStep fails the next move's flush at that step (1 to 4; ToLocal).
	failStep int
}

func (c *idleClone) SetOOMScore(adj int) { c.oom.Store(int64(adj)) }
func (c *idleClone) Exited() <-chan struct{} {
	c.mu2.Lock()
	defer c.mu2.Unlock()
	if c.inLocal {
		return nil
	}
	if c.exited == nil {
		c.exited = c.newExit()
	}
	return c.exited
}

// newExit is a new VM's exit channel, kept for the end of the clone's test.
func (c *idleClone) newExit() chan struct{} {
	ch := make(chan struct{})
	c.exitMu.Lock()
	c.exits = append(c.exits, ch)
	c.exitMu.Unlock()
	return ch
}

// closeExit ends a VM: its exit channel closes once, whoever ends it first.
func (c *idleClone) closeExit(ch chan struct{}) {
	c.exitMu.Lock()
	defer c.exitMu.Unlock()
	select {
	case <-ch:
	default:
		close(ch)
	}
}
func (c *idleClone) ExitReason() string { return "signal: killed" }

// kill ends the clone's VM as the kernel's OOM killer would.
func (c *idleClone) kill() {
	c.mu2.Lock()
	defer c.mu2.Unlock()
	if c.exited == nil {
		c.exited = c.newExit() // a VM nobody watched yet: it is seen ended once someone does
	}
	c.closeExit(c.exited)
}

func (c *idleClone) Pause(ctx context.Context) error {
	if c.pauseGate != nil {
		<-c.pauseGate
	}
	c.pauses.Add(1)
	return c.fakeClone.Pause(ctx)
}
func (c *idleClone) Resume(ctx context.Context) error {
	if c.invalid.Load() {
		return errors.New("the VM stays paused: its copy could not be marked scratch")
	}
	c.resumes.Add(1)
	return c.fakeClone.Resume(ctx)
}
func (c *idleClone) ToLocal(_ context.Context, record []byte) error {
	c.mu2.Lock()
	defer c.mu2.Unlock()
	c.tries.Add(1)
	if c.failLocal.Load() {
		return errors.New("no space left on device")
	}
	// As the runtime does: the new checkpoint and its record are written beside the old one, the old one moves aside,
	// the new one takes the name, and only then is the old one deleted, as superseded. failStep fails a flush at that
	// step: before the rename the copy is marked scratch and the VM stays warm for good; after it the move stands and
	// the old one stays for the restart.
	if c.rt.stall != nil {
		c.rt.stalled.Add(1)
		<-c.rt.stall
	}
	if d := c.rt.moveDelay.Load(); d > 0 {
		time.Sleep(time.Duration(d))
	}
	c.rt.mu.Lock()
	c.rt.moveOrder = append(c.rt.moveOrder, c.id)
	c.rt.mu.Unlock()
	step := c.failStep
	c.failStep = 0
	base := filepath.Join(c.rt.root, c.id)
	tmp, old := base+".new", base+".old"
	failed := func(undo []byte) error {
		if step == 6 && undo != nil {
			// Marking the copy scratch fails too (markScratch's flush): as the runtime does, the copy keeps its
			// record, a whole checkpoint of the paused VM, and the VM stays paused until a restart (invalid).
			c.invalid.Store(true)
			c.noLocal.Store(true)
			return errors.New("a flush failed, and the copy could not be marked scratch")
		}
		if undo != nil {
			c.rt.undo(undo)
			// markScratch's first flush: a crash here leaves the marker beside the record.
			_ = writeSynced(filepath.Join(tmp, scratchName), nil)
			c.rt.at()
		}
		_ = markScratch(tmp)
		c.noLocal.Store(true)
		return errors.New("a flush failed")
	}
	if err := deleteScratch(tmp); err != nil { // as the runtime: a leftover copy with a record is never written over
		return err
	}
	if err := os.MkdirAll(tmp, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "local.json"), []byte("{}"), 0o640); err != nil {
		return err
	}
	c.rt.at()
	if step == 1 {
		return failed(nil)
	}
	if err := os.WriteFile(filepath.Join(tmp, recordName), record, 0o640); err != nil {
		return err
	}
	c.rt.durable(record)
	c.rt.at()
	if step == 2 {
		return failed(record)
	}
	// As the runtime: a copy an earlier move set aside goes first, as superseded by this one (durable with its
	// record); a failure there, or of the renames, keeps this copy as scratch.
	if _, err := os.Lstat(old); err == nil {
		if err := deleteSuperseded(old, tmp); err != nil {
			return failed(record)
		}
	}
	had := false
	if _, err := os.Lstat(base); err == nil {
		had = true
		if err := os.Rename(base, old); err != nil {
			return failed(record)
		}
		c.rt.at()
	}
	if step == 3 || step == 5 { // the rename into place failed: the old one goes back (step 5: that fails too)
		if had && step == 3 {
			_ = os.Rename(old, base)
		}
		return failed(record)
	}
	if err := os.Rename(tmp, base); err != nil {
		if had {
			_ = os.Rename(old, base)
		}
		return failed(record)
	}
	c.rt.at()
	if had && step != 4 { // step 4: the root's flush failed, and the old one stays for the restart
		_ = deleteSuperseded(old, base)
		c.rt.at()
	}
	if c.ofRecord != "" {
		_ = deleteSuperseded(c.ofRecord, base)
		c.ofRecord = ""
		c.rt.at()
	}
	c.dir = base
	c.inLocal = true
	c.locals.Add(1)
	if c.exited != nil {
		c.closeExit(c.exited) // the VM ended on purpose (or had died already): the watch must see the sandbox local
		c.exited = nil
	}
	return nil
}
func (c *idleClone) CanGoLocal() bool { return !c.noLocal.Load() }
func (c *idleClone) HeldMiB() (int, string, bool) {
	c.mu2.Lock()
	defer c.mu2.Unlock()
	return int(c.held.Load()), c.shared, c.held.Load() > 0
}
func (c *idleClone) FromLocal(context.Context) error {
	c.rt.loads.Add(1)
	if c.onLoad != nil {
		c.onLoad()
	}
	c.mu2.Lock()
	defer c.mu2.Unlock()
	if c.failWake.Load() {
		c.wakeTries.Add(1)
		return errors.New("wake failed")
	}
	c.inLocal = false
	c.exited = nil // a new VM
	if c.rt.pids != nil {
		c.pid = c.rt.pids()
	}
	c.shared = "" // woken from its own checkpoint: its file pages are its own now
	c.wakes.Add(1)
	c.paused.Store(false)
	return nil
}
func (c *idleClone) Destroy() error {
	if c.rt.waking.Load() > 0 {
		c.rt.destroyedWaking.Add(1)
	}
	return c.muxClone.Destroy()
}

func (c *idleClone) LocalDir() string {
	c.mu2.Lock()
	defer c.mu2.Unlock()
	if !c.inLocal {
		return ""
	}
	return c.dir
}

type idleRuntime struct {
	fakeRuntime
	t      *testing.T
	root   string
	mu     sync.Mutex
	clones []*idleClone
	gate   chan struct{}
	// waking counts open wake gates; destroyedWaking counts clones destroyed while one was open.
	waking          atomic.Int64
	destroyedWaking atomic.Int64
	// The invariant test's hooks: point is a moment a crash may hit, onRecord sees each record made durable, pids
	// names each new VM's process.
	point    func()
	onRecord func([]byte)
	onUndo   func([]byte)
	pids     func() int
	// stall, when set, holds every move to local until it is closed (a stop whose moves outlast its budget).
	stall   chan struct{}
	stalled atomic.Int32
	// moveDelay is how long each move to local takes (ns), as a real move writing its memory does.
	moveDelay atomic.Int64
	// starts and loads count the VMs started: restores (a create or a refill) and wakes from local.
	starts, loads atomic.Int64
	// moveOrder is the order clones began their moves to local.
	moveOrder []string
	// clockBehind starts each restored clone's guest clock that far behind the host's (clock_test.go).
	clockBehind time.Duration
}

func (r *idleRuntime) undo(record []byte) {
	if r.onUndo != nil {
		r.onUndo(record)
	}
}

func (r *idleRuntime) at() {
	if r.point != nil {
		r.point()
	}
}

func (r *idleRuntime) durable(record []byte) {
	if r.onRecord != nil {
		r.onRecord(record)
	}
}

func (r *idleRuntime) BeginWake() func() {
	r.waking.Add(1)
	return func() { r.waking.Add(-1) }
}

func (r *idleRuntime) Restore(_ context.Context, _ string, id string) (Clone, error) {
	r.starts.Add(1)
	c := &idleClone{muxClone: muxClone{fakeClone: fakeClone{rt: &r.fakeRuntime}, root: r.t.TempDir(), clockBehind: r.clockBehind},
		rt: r, id: id, pauseGate: r.gate}
	r.t.Cleanup(c.closeMux)
	if r.pids != nil {
		c.pid = r.pids()
	}
	if r.point != nil {
		c.onLoad, c.onRun = r.point, r.point
	}
	r.mu.Lock()
	r.clones = append(r.clones, c)
	r.mu.Unlock()
	return c, nil
}
func (r *idleRuntime) LocalRoot() string { return r.root }
func (r *idleRuntime) Recover(dir string) (Clone, error) {
	c := &idleClone{muxClone: muxClone{fakeClone: fakeClone{rt: &r.fakeRuntime}, root: r.t.TempDir()}, rt: r,
		id: filepath.Base(dir), inLocal: true, dir: dir}
	r.t.Cleanup(c.closeMux)
	if r.point != nil {
		c.onLoad, c.onRun = r.point, r.point
	}
	c.running.Store(true)
	r.mu.Lock()
	r.clones = append(r.clones, c)
	r.mu.Unlock()
	return c, nil
}

// idleHarness drives a manager by hand: its clock and its policy steps.
type idleHarness struct {
	t  *testing.T
	m  *Manager
	rt *idleRuntime
	// now is the manager's clock. A test that runs the manager's own loop beside its steps moves it with advance.
	nowMu sync.Mutex
	now   time.Time
}

func newIdleHarness(t *testing.T, root string, o Options) *idleHarness {
	rt := &idleRuntime{t: t, root: root}
	if o.Max == 0 {
		o.Max = 4
	}
	h := &idleHarness{t: t, rt: rt, now: time.Unix(1_800_000_000, 0)}
	h.m = New(rt, o, "h1")
	h.m.now = func() time.Time {
		h.nowMu.Lock()
		defer h.nowMu.Unlock()
		return h.now
	}
	t.Cleanup(h.end)
	return h
}

// end ends the daemon's process with its test, as a crash or a stop ends a real one: its sandboxes are gone and its
// fake VMs exit, so the manager's VM watchers (watchVM) return without acting. A fake VM's exit is otherwise only a
// test's kill, where a real VM's process exits whenever it ends; so every watcher, and through it the manager, its
// sandboxes, clones and guest connections, outlived the test. The invariant test leaves a daemon at every restart:
// the nightly run's 10,000 histories grew by about 1 MB each until the runner killed the run.
func (h *idleHarness) end() {
	h.m.mu.Lock()
	live := make([]*sandbox, 0, len(h.m.live))
	for _, s := range h.m.live {
		live = append(live, s)
	}
	h.m.mu.Unlock()
	for _, s := range live {
		s.mu.LockState() // a move a test left stalled must not hold the end up
		s.gone = true
		s.mu.Unlock()
	}
	h.rt.mu.Lock()
	clones := append([]*idleClone(nil), h.rt.clones...)
	h.rt.mu.Unlock()
	for _, c := range clones {
		c.endAllVMs()
	}
}

// endAllVMs ends every VM the clone ran: each exit channel it handed out is closed, as each VM's process has exited
// by a daemon's end, including a VM a wake gave up on (AbortWake) whose channel the clone no longer holds.
func (c *idleClone) endAllVMs() {
	c.exitMu.Lock()
	exits := append([]chan struct{}(nil), c.exits...)
	c.exitMu.Unlock()
	for _, ch := range exits {
		c.closeExit(ch)
	}
}

// advance moves the clock under the lock the manager reads it with, for a test that runs the manager's loop.
func (h *idleHarness) advance(d time.Duration) {
	h.nowMu.Lock()
	h.now = h.now.Add(d)
	h.nowMu.Unlock()
}

func (h *idleHarness) step() { h.m.idleStep(context.Background()) }

func (h *idleHarness) state(id string) string {
	for _, i := range h.m.List(me) {
		if i.ID == id {
			return i.State
		}
	}
	return "gone"
}

// create makes a sandbox and waits until the host subscribes to its guest's idle reports.
func (h *idleHarness) create() (string, *idleClone) {
	c, err := h.m.Create(context.Background(), me, "t2", false)
	if err != nil {
		h.t.Fatal(err)
	}
	// The sandbox's own clone: the last one restored is the refill's when the manager's loop runs beside the test.
	s, err := h.m.get(me, c.ID)
	if err != nil {
		h.t.Fatal(err)
	}
	s.mu.Lock()
	clone := s.clone.(*idleClone)
	s.mu.Unlock()
	h.step() // subscribes
	// Mux's Once orders the fake guest's creation before this test reads it.
	if _, err := clone.Mux(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	waitFor(h.t, func() bool { return clone.guest.IdleSubscribers() == 1 })
	return c.ID, clone
}

func (h *idleHarness) idle(c *idleClone, next *time.Time) {
	c.guest.ReportIdle(next)
	waitFor(h.t, func() bool {
		s, _ := h.m.get(me, c.id0())
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.idle.guestIdle
	})
}

func (c *idleClone) id0() string { return c.sid }

func TestAnIdleSandboxGoesWarmThenLocalAndACallWakesIt(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.create()
	c.sid = id
	// The guest is idle, but the last call was just now: it stays active until idleSeconds pass.
	h.idle(c, nil)
	h.step()
	if got := h.state(id); got != StateActive {
		t.Fatalf("state %s right after the last call", got)
	}
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if got := h.state(id); got != StateWarm || c.pauses.Load() != 1 {
		t.Fatalf("after idleSeconds: %s, %d pauses", got, c.pauses.Load())
	}
	// A call resumes it and says from which state.
	done, woke, err := h.m.Use(context.Background(), me, id)
	if err != nil || woke.From != StateWarm || h.state(id) != StateActive || c.resumes.Load() != 1 {
		t.Fatalf("call on warm: %v %+v %s", err, woke, h.state(id))
	}
	done()
	// Idle again, warm; stays warm in RAM past LocalAfter without memory pressure, then spills to local under pressure.
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	h.now = h.now.Add(61 * time.Second)
	h.step()
	if got := h.state(id); got != StateWarm || c.locals.Load() != 0 {
		t.Fatalf("after LocalAfter without memory pressure: %s (%d locals)", got, c.locals.Load())
	}
	h.stepMemoryLow()
	if got := h.state(id); got != StateLocal || c.locals.Load() != 1 {
		t.Fatalf("after memory pressure: %s", got)
	}
	b, err := os.ReadFile(filepath.Join(c.LocalDir(), recordName))
	var rec localRecord
	if err != nil || json.Unmarshal(b, &rec) != nil || rec.ID != id || rec.Team != me.Team {
		t.Fatalf("local record: %v %s", err, b)
	}
	if h.m.Stats().Live != 1 {
		t.Fatalf("a local sandbox is still listed: %+v", h.m.Stats())
	}
	done, woke, err = h.m.Use(context.Background(), me, id)
	if err != nil || woke.From != StateLocal || c.wakes.Load() != 1 || h.state(id) != StateActive {
		t.Fatalf("call on local: %v %+v %s", err, woke, h.state(id))
	}
	if woke.Header() == "" {
		t.Error("no woke header")
	}
	done()
}

func TestTheWorkloadsNextTimerWakesAWarmSandbox(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	// A timer further off than the idle time: the sandbox pauses meanwhile (a nearer one keeps it active).
	next := h.now.Add(75 * time.Second)
	h.idle(c, &next)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if h.state(id) != StateWarm {
		t.Fatal("not warm")
	}
	h.now = next.Add(-resumeLead - time.Millisecond)
	h.step()
	if h.state(id) != StateWarm {
		t.Fatal("woke before its timer")
	}
	h.now = next.Add(-resumeLead)
	h.step()
	if h.state(id) != StateActive || c.resumes.Load() != 1 {
		t.Fatalf("at its timer: %s, %d resumes", h.state(id), c.resumes.Load())
	}
}

// A call that arrives while the sandbox is going warm waits for the transition and then wakes it: never lost.
func TestACallDuringTheIdleTransitionWaitsAndWakes(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)
	gate := make(chan struct{})
	c.pauseGate = gate
	stepped := make(chan struct{})
	go func() { h.step(); close(stepped) }()
	// The step holds the sandbox while its pause is held open; the call queues behind it.
	time.Sleep(20 * time.Millisecond)
	type res struct {
		woke Woke
		err  error
	}
	got := make(chan res, 1)
	go func() {
		done, woke, err := h.m.Use(context.Background(), me, id)
		if done != nil {
			done()
		}
		got <- res{woke, err}
	}()
	time.Sleep(20 * time.Millisecond)
	close(gate)
	<-stepped
	r := <-got
	if r.err != nil || r.woke.From != StateWarm || h.state(id) != StateActive {
		t.Fatalf("the call during the transition: %v %+v %s", r.err, r.woke, h.state(id))
	}
}

// A timer wake and a call at the same moment resume the sandbox once; neither fails.
func TestATimerWakeAndACallResumeOnce(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	next := h.now.Add(70 * time.Second)
	h.idle(c, &next)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	h.now = next
	var wg sync.WaitGroup
	var errs atomic.Int64
	wg.Add(2)
	go func() { defer wg.Done(); h.step() }()
	go func() {
		defer wg.Done()
		done, _, err := h.m.Use(context.Background(), me, id)
		if err != nil {
			errs.Add(1)
			return
		}
		done()
	}()
	wg.Wait()
	if errs.Load() != 0 || c.resumes.Load() != 1 || h.state(id) != StateActive {
		t.Fatalf("%d errors, %d resumes, %s", errs.Load(), c.resumes.Load(), h.state(id))
	}
}

func TestAPausedSandboxGoesLocalWhenMemoryBindsAndOnlyResumeWakesIt(t *testing.T) {
	var low atomic.Bool
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, MemoryLow: low.Load})
	id, c := h.create()
	c.sid = id
	if err := h.m.Pause(context.Background(), me, id); err != nil {
		t.Fatal(err)
	}
	h.step()
	if h.state(id) != StatePaused || c.locals.Load() != 0 {
		t.Fatal("went local without pressure")
	}
	low.Store(true)
	h.step()
	if c.locals.Load() != 1 || h.state(id) != StatePaused {
		t.Fatalf("under pressure: %d locals, %s", c.locals.Load(), h.state(id))
	}
	// A call does not wake an API-paused sandbox; resume does.
	if _, _, err := h.m.Use(context.Background(), me, id); err != ErrPaused {
		t.Fatalf("a call on a paused sandbox: %v", err)
	}
	if err := h.m.Resume(context.Background(), me, id); err != nil || c.wakes.Load() != 1 || h.state(id) != StateActive {
		t.Fatalf("resume from local: %v %d %s", err, c.wakes.Load(), h.state(id))
	}
}

func TestLocalSandboxesSurviveARestart(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.create()
	c.sid = id
	_ = h.m.Expire(me, id, h.now.Add(time.Hour))
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	h.stepMemoryLow()
	if h.state(id) != StateLocal {
		t.Fatal("not local")
	}
	// The daemon stops: the local sandbox keeps its checkpoint.
	h.m.closeAll()
	if _, err := os.Stat(c.LocalDir()); err != nil {
		t.Fatalf("stopping the daemon removed the local checkpoint: %v", err)
	}
	// A checkpoint cut short (no record) is removed at start.
	_ = os.MkdirAll(filepath.Join(root, "h1-cut-short"), 0o750)

	// A new daemon on the same disk.
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	if n := h2.m.Recover(); n != 1 {
		t.Fatalf("%d sandboxes recovered", n)
	}
	if _, err := os.Stat(filepath.Join(root, "h1-cut-short")); !os.IsNotExist(err) {
		t.Error("a checkpoint without a record was kept")
	}
	if h2.state(id) != StateLocal {
		t.Fatalf("after the restart: %s", h2.state(id))
	}
	if _, err := h2.m.get(other, id); err == nil {
		t.Fatal("another team reaches the recovered sandbox")
	}
	done, woke, err := h2.m.Use(context.Background(), me, id)
	if err != nil || woke.From != StateLocal {
		t.Fatalf("first call after the restart: %v %+v", err, woke)
	}
	done()
	if all := h2.m.All(); len(all) != 1 || all[0].Expires == nil {
		t.Fatalf("the lifetime was not kept: %+v", all)
	}
}

func TestNearTheVMLimitWarmSandboxesGoLocalAtOnce(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 4,
		Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 4096}}, VMVCPULimit: 4})
	id, c := h.create()
	c.sid = id
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step() // warm: 2 of 4 VM vCPUs held, under 90%
	if h.state(id) != StateWarm || c.locals.Load() != 0 {
		t.Fatalf("under the limit: %s", h.state(id))
	}
	id2, c2 := h.create() // 4 of 4: at the limit
	c2.sid = id2
	h.step()
	if h.state(id) != StateLocal {
		t.Fatalf("near the VM limit the warm sandbox stayed %s", h.state(id))
	}
}

// warmUp makes a sandbox's guest idle and moves it to warm.
func (h *idleHarness) warmUp(id string, c *idleClone) {
	h.t.Helper()
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if got := h.state(id); got != StateWarm {
		h.t.Fatalf("expected warm, got %s", got)
	}
}

// Review finding 2: the agent reports only changes, so after a warm wake that carries no command (a file read), the
// guest still believes itself idle and says nothing. The host subscribes again on every wake, and the new subscription
// starts with the current state, so the sandbox goes warm again.
func TestAWarmWakeWithoutACommandGoesWarmAgain(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	h.warmUp(id, c)
	done, woke, err := h.m.Use(context.Background(), me, id) // a file read: no exec, no output
	if err != nil || woke.From != StateWarm {
		t.Fatalf("wake: %v %+v", err, woke)
	}
	done()
	// No new report from the guest: it never stopped being idle.
	waitFor(t, func() bool {
		s, _ := h.m.get(me, id)
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.idle.guestIdle
	})
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if got := h.state(id); got != StateWarm {
		t.Fatalf("after a warm wake without a command, idle again: %s", got)
	}
}

// Review finding 1: a workload timer under the floor is not reported, only flagged (shortTimers). Such a sandbox stays
// active: paused or local, it would miss the timer.
func TestAShortWorkloadTimerKeepsTheSandboxActive(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.create()
	c.sid = id
	c.guest.ReportIdleShort(nil, true)
	waitFor(t, func() bool {
		s, _ := h.m.get(me, id)
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.idle.guestIdle && s.idle.shortTimers
	})
	for range 3 {
		h.now = h.now.Add(61 * time.Second)
		h.step()
	}
	if got := h.state(id); got != StateActive || c.pauses.Load() != 0 {
		t.Fatalf("a sandbox with a short workload timer: %s, %d pauses", got, c.pauses.Load())
	}
}

// Review finding 4: a sandbox woken from local loses its record, so a daemon that crashes later (no orderly stop)
// does not bring it back from the checkpoint it woke from.
func TestAWokenSandboxIsNotRecoveredFromItsOldCheckpoint(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, _ := h.goLocal()
	if got := h.state(id); got != StateLocal {
		t.Fatalf("expected local: %s", got)
	}
	done, woke, err := h.m.Use(context.Background(), me, id)
	if err != nil || woke.From != StateLocal {
		t.Fatalf("wake: %v %+v", err, woke)
	}
	done()
	// The daemon crashes: no closeAll. A new one starts on the same disk.
	if n := recoverOn(t, root); n != 0 {
		t.Fatalf("%d sandboxes came back from a checkpoint their sandbox had woken from", n)
	}
}

// Review finding 3: a warm sandbox is metered as paused, so its idle time is not billed as running vCPU time.
func TestAWarmSandboxIsMeteredAsPaused(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	h.warmUp(id, c)
	vms := h.m.VMs()
	if len(vms) != 1 || !vms[0].Paused {
		t.Fatalf("a warm sandbox in the meter: %+v", vms)
	}
}

// Review findings 6 and 7: a move to local that fails leaves the sandbox warm with its VM and its place counted, and
// the next try waits a backoff instead of every tick.
func TestAFailedMoveToLocalKeepsTheSandboxWarmAndBacksOff(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.create()
	c.sid = id
	h.warmUp(id, c)
	c.failLocal.Store(true)
	live := h.m.Stats().Live
	h.stepMemoryLow()
	for range 20 { // five seconds of ticks
		h.now = h.now.Add(250 * time.Millisecond)
		h.stepMemoryLow()
	}
	if c.tries.Load() != 1 {
		t.Fatalf("%d tries within the backoff", c.tries.Load())
	}
	if got := h.state(id); got != StateWarm || h.m.Stats().Live != live {
		t.Fatalf("after a failed move: %s, %+v", got, h.m.Stats())
	}
	// A call still resumes it.
	done, woke, err := h.m.Use(context.Background(), me, id)
	if err != nil || woke.From != StateWarm {
		t.Fatalf("a call after a failed move: %v %+v", err, woke)
	}
	done()
	c.failLocal.Store(false)
	h.warmUp(id, c)
	h.now = h.now.Add(61 * time.Second)
	h.stepMemoryLow() // the backoff has passed: it goes local
	if got := h.state(id); got != StateLocal || c.tries.Load() != 2 {
		t.Fatalf("after the backoff: %s, %d tries", got, c.tries.Load())
	}
}

// A wake from local on a full host gives a ready clone's place up instead of answering host full.
func TestAWakeOnAFullHostTakesAReadyClonesPlace(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 2,
		Ready: map[string]int{"t2": 1}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, _ := h.goLocal()
	if got := h.state(id); got != StateLocal {
		t.Fatalf("expected local: %s", got)
	}
	// The other place goes to a sandbox, and the refill fills the one the local sandbox left with a ready clone.
	if _, err := h.m.Create(ctx, me, "t2", false); err != nil {
		t.Fatal(err)
	}
	h.m.refill(ctx)
	waitFor(t, func() bool { return h.m.Stats().Ready["t2"] == 1 })
	done, woke, err := h.m.Use(ctx, me, id)
	if err != nil || woke.From != StateLocal {
		t.Fatalf("a wake on a full host with a ready clone: %v %+v", err, woke)
	}
	done()
	if r := h.m.Stats().Ready["t2"]; r != 0 {
		t.Fatalf("the ready clone kept its place: %d", r)
	}
}

// Releasing a stay-awake hold does not wake a local sandbox.
func TestReleasingAHoldDoesNotWakeALocalSandbox(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	if _, err := h.m.Awake(context.Background(), me, id, 0); err != nil {
		t.Fatal(err)
	}
	if got := h.state(id); got != StateLocal || c.wakes.Load() != 0 {
		t.Fatalf("after releasing a hold: %s, %d wakes", got, c.wakes.Load())
	}
}

func (c *idleClone) MeterTarget() (string, int, string) { return "", 1, "" }

// A local sandbox runs nothing: the meter is told it is paused, so a wake never bills its local period.
func TestALocalSandboxIsMeteredAsPaused(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, _ := h.goLocal()
	if got := h.state(id); got != StateLocal {
		t.Fatalf("expected local: %s", got)
	}
	vms := h.m.VMs()
	if len(vms) != 1 || !vms[0].Paused {
		t.Fatalf("a local sandbox in the meter: %+v", vms)
	}
}

// The agent looks at its timers only as it goes idle. A "timer under the floor" report, or a timer that has passed,
// is stale: the host asks again instead of staying active for good or pausing a sandbox about to run.
func TestAStaleTimerReportIsAskedAgain(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	c.guest.ReportIdleShort(nil, true) // sleep 1.5, then sleep 3600: short at the scan
	waitFor(t, func() bool {
		s, _ := h.m.get(me, id)
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.idle.shortTimers
	})
	c.guest.ReportIdleShort(nil, false) // the short timer is gone; the agent, still idle, says nothing
	h.now = h.now.Add(31 * time.Second)
	h.step() // asks again
	waitFor(t, func() bool {
		s, _ := h.m.get(me, id)
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.idle.guestIdle && !s.idle.shortTimers
	})
	h.now = h.now.Add(time.Second)
	h.step()
	if got := h.state(id); got != StateWarm {
		t.Fatalf("after asking again: %s", got)
	}

	// A reported timer that passes while the sandbox is active: asked again, never paused on the stale report.
	id2, c2 := h.create()
	c2.sid = id2
	next := h.now.Add(10 * time.Second)
	h.idle(c2, &next)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if got := h.state(id2); got != StateActive || c2.pauses.Load() != 0 {
		t.Fatalf("with its reported timer passed: %s, %d pauses", got, c2.pauses.Load())
	}
}

// A wake that drops a ready clone holds the wake gate while it does, so the runtime keeps the freed slot for the wake
// instead of starting a VMM ahead in it.
func TestAWakeHoldsTheWakeGateWhileItDropsAReadyClone(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 2,
		Ready: map[string]int{"t2": 1}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, _ := h.goLocal()
	if _, err := h.m.Create(ctx, me, "t2", false); err != nil {
		t.Fatal(err)
	}
	h.m.refill(ctx)
	waitFor(t, func() bool { return h.m.Stats().Ready["t2"] == 1 })
	done, woke, err := h.m.Use(ctx, me, id)
	if err != nil || woke.From != StateLocal {
		t.Fatalf("wake: %v %+v", err, woke)
	}
	done()
	if h.rt.destroyedWaking.Load() != 1 || h.rt.waking.Load() != 0 {
		t.Fatalf("ready clones dropped inside the gate: %d, gates open: %d", h.rt.destroyedWaking.Load(), h.rt.waking.Load())
	}
}

// Each VM counts at its memory plus the VMM's own (memOf): 1,000 MiB is 1,026, so 3,078 holds three.
func TestTheMemoryGuardRefusesWhatTheHostCannotHoldAndNeverKills(t *testing.T) {
	var low atomic.Bool
	pressure := make(chan struct{}, 1)
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 10,
		Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}, MemCapMiB: 3078, MemoryLow: low.Load, Pressure: pressure})
	var ids []string
	var clones []*idleClone
	for i := 0; i < 3; i++ {
		id, c := h.create()
		c.sid = id
		ids, clones = append(ids, id), append(clones, c)
		if c.oom.Load() != oomActive {
			t.Fatalf("an active sandbox's kill preference is %d", c.oom.Load())
		}
	}
	// Full, and nothing warm: the fourth is refused, not started.
	if _, err := h.m.Create(context.Background(), me, "t2", false); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a create past the memory: %v", err)
	}
	// Two go warm, the first earlier: a new create moves the longest-warm one to local and is admitted.
	h.idle(clones[0], nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	h.idle(clones[1], nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if h.state(ids[0]) != StateWarm || h.state(ids[1]) != StateWarm || clones[0].oom.Load() != oomWarm {
		t.Fatalf("states %s %s", h.state(ids[0]), h.state(ids[1]))
	}
	if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
		t.Fatalf("a create once a warm sandbox can go local: %v", err)
	}
	if h.state(ids[0]) != StateLocal || h.state(ids[1]) != StateWarm {
		t.Fatalf("longest warm first: %s %s", h.state(ids[0]), h.state(ids[1]))
	}
	// Waking the local one needs room too: the other warm one makes it.
	done, woke, err := h.m.Use(context.Background(), me, ids[0])
	if err != nil || woke.From != StateLocal || h.state(ids[1]) != StateLocal {
		t.Fatalf("a wake on a full host: %v %+v, the other %s", err, woke, h.state(ids[1]))
	}
	done()
	// Nothing left to move: a wake of the second is refused with the cause, and nothing was killed.
	if _, _, err := h.m.Use(context.Background(), me, ids[1]); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a wake with no room: %v", err)
	}
	if mem := h.m.Memory(); mem.CommittedMiB != 3078 || mem.Local != 1 || mem.Kills != 0 {
		t.Fatalf("memory report %+v", mem)
	}
	// The kernel's pressure signal moves warm sandboxes to local at once.
	h.idle(clones[2], nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	low.Store(true)
	pressure <- struct{}{}
	go h.m.idleLoop(context.Background(), time.Hour)
	// One relief skips a sandbox whose lock is held at that moment (relieveOne never waits on a lock), and this wait
	// itself takes it to read the state. In the daemon the low-memory sweep on every 250 ms idle tick and the kernel's
	// next pressure signal retry it; with the tick at an hour here, the test signals again, as the kernel does while
	// the pressure lasts.
	waitFor(t, func() bool {
		if h.state(ids[2]) == StateLocal {
			return true
		}
		select {
		case pressure <- struct{}{}:
		default:
		}
		return false
	})
	low.Store(false)
	// A VM that dies while its sandbox should run is reported with its id; one woken from a checkpoint goes back to
	// it (only its owner deletes a checkpoint).
	_, _, _ = h.m.Use(context.Background(), me, ids[0])
	clones[0].kill()
	waitFor(t, func() bool { return len(h.m.Kills()) == 1 && h.state(ids[0]) == StateLocal })
	if k := h.m.Kills()[0]; k.ID != ids[0] {
		t.Fatalf("kill report %+v", k)
	}
}

// Two wakes on a full host, each holding its own sandbox, both make room by moving a warm sandbox to local: neither
// waits on the other's lock, and both finish (PR 300 review: relieveOne took every sandbox's lock).
func TestConcurrentWakesOnAFullHostFinish(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 10,
		Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}, MemCapMiB: 3078})
	mk := func() (string, *idleClone) {
		id, c := h.create()
		c.sid = id
		return id, c
	}
	a, ca := mk()
	b, cb := mk()
	h.idle(ca, nil)
	h.idle(cb, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	h.stepMemoryLow()
	if h.state(a) != StateLocal || h.state(b) != StateLocal {
		t.Fatalf("setup: %s %s", h.state(a), h.state(b))
	}
	// The host fills: three active sandboxes, which then go warm.
	var warm []*idleClone
	for range 3 {
		_, c := mk()
		warm = append(warm, c)
	}
	for _, c := range warm {
		h.idle(c, nil)
	}
	h.now = h.now.Add(31 * time.Second)
	h.step()
	errs := make(chan error, 2)
	for _, id := range []string{a, b} {
		go func() {
			done, _, err := h.m.Use(context.Background(), me, id)
			if err == nil {
				done()
			}
			errs <- err
		}()
	}
	for range 2 {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatalf("a wake on a full host: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("two wakes on a full host did not finish: deadlock")
		}
	}
	if mem := h.m.Memory(); mem.CommittedMiB > 3078 {
		t.Fatalf("committed %d MiB of 3078", mem.CommittedMiB)
	}
}

// Concurrent creates and the refill never commit more memory than the cap (PR 300 review: admit reserved nothing,
// and usage skipped clones being filled).
func TestConcurrentCreatesAndTheRefillNeverPassTheMemoryCap(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 10,
		Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}, MemCapMiB: 3078, Ready: map[string]int{"t2": 5}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.m.refill(ctx) // asks for 5 ready clones: only 3 fit
	waitFor(t, func() bool { return h.m.Stats().Ready["t2"] == 3 })
	if mem := h.m.Memory(); mem.CommittedMiB != 3078 {
		t.Fatalf("after the refill: %d MiB committed of 3078", mem.CommittedMiB)
	}
	var wg sync.WaitGroup
	var ok, full atomic.Int64
	create := func(fresh bool) {
		defer wg.Done()
		_, err := h.m.Create(ctx, me, "t2", fresh)
		switch {
		case err == nil:
			ok.Add(1)
		case errors.Is(err, ErrHostFull), errors.Is(err, ErrFull):
			full.Add(1)
		default:
			t.Errorf("create: %v", err)
		}
		if mem := h.m.Memory(); mem.CommittedMiB > 3078 {
			t.Errorf("committed %d MiB of 3078", mem.CommittedMiB)
		}
	}
	// Eight creates that each restore a clone of their own: the host is full, so all are refused.
	for range 8 {
		wg.Add(1)
		go create(true)
	}
	wg.Wait()
	if ok.Load() != 0 || full.Load() != 8 {
		t.Fatalf("fresh creates on a full host: %d created, %d refused", ok.Load(), full.Load())
	}
	ok.Store(0)
	full.Store(0)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := h.m.Create(ctx, me, "t2", false) // takes a ready clone while there is one
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrHostFull), errors.Is(err, ErrFull):
				full.Add(1)
			default:
				t.Errorf("create: %v", err)
			}
			if mem := h.m.Memory(); mem.CommittedMiB > 3078 {
				t.Errorf("committed %d MiB of 3078", mem.CommittedMiB)
			}
		}()
	}
	wg.Wait()
	// The three ready clones serve three; the rest would need clones of their own and are refused.
	if ok.Load() != 3 || full.Load() != 5 {
		t.Fatalf("%d created, %d refused; want 3 and 5", ok.Load(), full.Load())
	}
	if mem := h.m.Memory(); mem.CommittedMiB != 3078 {
		t.Fatalf("at the end: %d MiB committed of 3078", mem.CommittedMiB)
	}
}

// The refill never takes memory a create or wake has just freed by moving a warm sandbox to local: it waits while a
// request makes room (PR 300 review: a refill in between left the request refused although a sandbox moved for it).
func TestTheRefillDoesNotTakeMemoryFreedForARequest(t *testing.T) {
	for i := range 3 {
		h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 10,
			Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}, MemCapMiB: 3078, Ready: map[string]int{"t2": 3}})
		ctx, cancel := context.WithCancel(context.Background())
		var clones []*idleClone
		for range 3 {
			id, c := h.create()
			c.sid = id
			clones = append(clones, c)
		}
		for _, c := range clones {
			h.idle(c, nil)
		}
		h.now = h.now.Add(31 * time.Second)
		h.step()
		// The move to local pokes the refill; here it runs in the worst place, before the request reserves again.
		h.m.madeRoom = func() { h.m.refill(ctx) }
		_, err := h.m.Create(ctx, me, "t2", true)
		cancel()
		if err != nil {
			t.Fatalf("round %d: a create that a move to local made room for: %v", i, err)
		}
		// Counted by each sandbox's state, read under its lock: the memory report skips a sandbox whose lock is held
		// (it never waits), and the one just moved to local is briefly held by its own watchers as its VM ends.
		local := 0
		for _, c := range clones {
			if h.state(c.sid) == StateLocal {
				local++
			}
		}
		if mem := h.m.Memory(); mem.CommittedMiB > 3078 || local != 1 {
			t.Fatalf("round %d: committed %d MiB of 3078, %d moved to local for one create", i, mem.CommittedMiB, local)
		}
	}
}

// A workload timer due within the idle time keeps the sandbox active: no pause and no reclaim only to resume it.
func TestATimerDueWithinTheIdleTimeKeepsTheSandboxActive(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	next := h.now.Add(45 * time.Second) // 14 s off when the idle time has passed
	h.idle(c, &next)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if got := h.state(id); got != StateActive || c.pauses.Load() != 0 {
		t.Fatalf("with a timer 14 s off: %s, %d pauses", got, c.pauses.Load())
	}
}

// A wake that fails puts the sandbox's record back, so a restart still serves it; one that works leaves none.
func TestAFailedWakeKeepsTheLocalRecord(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	c.failWake.Store(true)
	if _, _, err := h.m.Use(context.Background(), me, id); err == nil {
		t.Fatal("a wake that fails succeeded")
	}
	if h.state(id) != StateLocal {
		t.Fatalf("after a failed wake: %s", h.state(id))
	}
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	if n := h2.m.Recover(); n != 1 {
		t.Fatalf("after a failed wake, %d sandboxes recovered", n)
	}
}

// Changes to a local sandbox's lifetime, idle time and pause are written to its record, so a restart keeps them.
func TestALocalSandboxsSettingsSurviveARestart(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, _ := h.goLocal()
	recovered := func() *sandbox {
		h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
		if n := h2.m.Recover(); n != 1 {
			t.Fatalf("%d recovered", n)
		}
		h2.m.rootLock()
		s, err := h2.m.get(me, id)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	expires := h.now.Add(3 * time.Hour).Truncate(time.Second)
	if err := h.m.Expire(me, id, expires); err != nil {
		t.Fatal(err)
	}
	if s := recovered(); !s.expires.Equal(expires) {
		t.Fatalf("lifetime after a restart: %v", s.expires)
	}
	if err := h.m.SetIdle(me, id, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if s := recovered(); s.idle.idleAfter != 5*time.Minute {
		t.Fatalf("idle time after a restart: %v", s.idle.idleAfter)
	}
	if err := h.m.Pause(context.Background(), me, id); err != nil {
		t.Fatal(err)
	}
	if s := recovered(); !s.paused {
		t.Fatal("not paused after a restart")
	}
}

// A sandbox with a workload timer pending stays warm after LocalAfter (a local guest's clock stands still, so its
// timers would fire late), and goes local only under memory pressure.
func TestAPendingWorkloadTimerKeepsTheSandboxWarm(t *testing.T) {
	var low atomic.Bool
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, MemoryLow: low.Load})
	id, c := h.create()
	c.sid = id
	next := h.now.Add(time.Hour)
	h.idle(c, &next)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if got := h.state(id); got != StateWarm {
		t.Fatalf("expected warm: %s", got)
	}
	h.now = h.now.Add(10 * time.Minute)
	h.step()
	if got := h.state(id); got != StateWarm || c.locals.Load() != 0 {
		t.Fatalf("with a timer pending, after LocalAfter: %s, %d moves to local", got, c.locals.Load())
	}
	low.Store(true)
	h.step()
	if got := h.state(id); got != StateLocal {
		t.Fatalf("under memory pressure: %s", got)
	}
}

// The host announces each new sandbox at once (OnAdded), and its memory report carries the guard's own free figure,
// which the controller places by without recomputing it.
func TestOnAddedAndTheFreeFigure(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 10,
		Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}, MemCapMiB: 3078})
	var added []string
	h.m.OnAdded(func(id string) { added = append(added, id) })
	if f := h.m.Memory().FreeMiB; f != 3078 {
		t.Fatalf("empty host free %d", f)
	}
	id, _ := h.create()
	if len(added) != 1 || added[0] != id {
		t.Fatalf("added %v, want [%s]", added, id)
	}
	mem := h.m.Memory()
	if mem.FreeMiB != mem.CapMiB-mem.CommittedMiB+mem.WarmMiB || mem.FreeMiB != 3078-1026 {
		t.Fatalf("free %d from %+v", mem.FreeMiB, mem)
	}
}

// The controller chooses a sandbox's ID before it asks, so a create whose answer is lost can be ended by that ID.
func TestCreateAsTakesTheCallersIDOnce(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 10,
		Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}, MemCapMiB: 8000})
	id := h.m.prefix + "-0123456789abcdef"
	c, err := h.m.CreateAs(context.Background(), me, "t2", false, id)
	if err != nil || c.ID != id {
		t.Fatalf("CreateAs: %+v %v", c, err)
	}
	if _, err := h.m.CreateAs(context.Background(), me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("a second create of the same id: %v", err)
	}
	for _, bad := range []string{"other-0123456789abcdef", h.m.prefix + "-0123", h.m.prefix + "-0123456789ABCDEF"} {
		if _, err := h.m.CreateAs(context.Background(), me, "t2", false, bad); !errors.Is(err, ErrBadID) {
			t.Fatalf("%s: %v", bad, err)
		}
	}
	if err := h.m.Destroy(me, id); err != nil {
		t.Fatal(err)
	}
	// Taken once: the ID stays refused after its sandbox ended.
	if _, err := h.m.CreateAs(context.Background(), me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("a create of an ended sandbox's id: %v", err)
	}
}

func (c *idleClone) AbortWake() {
	c.mu2.Lock()
	defer c.mu2.Unlock()
	c.inLocal = true
	c.exited = nil
	c.aborts.Add(1)
}

func (c *idleClone) Activate(ctx context.Context) error {
	if c.onRun != nil {
		c.onRun()
	}
	if c.failRun.Load() {
		return errors.New("the woken VM did not start")
	}
	if c.runErr != nil {
		return c.runErr
	}
	return c.fakeClone.Activate(ctx)
}

func (c *idleClone) VMMProcess() (int, bool) { return c.pid, c.pid > 0 }

// KillVMM ends the fake VM at once, as a kill its VMM obeys.
func (c *idleClone) KillVMM() error {
	c.kills.Add(1)
	if !c.unkillable.Load() {
		c.kill()
	}
	return nil
}
func (c *idleClone) CheckpointName() string { return c.id }

func (c *idleClone) CheckpointDir() string {
	c.mu2.Lock()
	defer c.mu2.Unlock()
	if c.ofRecord != "" {
		return c.ofRecord
	}
	return c.dir
}

func (c *idleClone) CheckpointDirs() []string {
	c.mu2.Lock()
	defer c.mu2.Unlock()
	var dirs []string
	for _, d := range []string{c.dir, c.ofRecord} {
		if d != "" {
			dirs = append(dirs, d)
		}
	}
	if c.dir != "" {
		if _, err := os.Lstat(c.dir + ".old"); err == nil {
			dirs = append(dirs, c.dir+".old")
		}
	}
	return dirs
}

// CheckpointRunning writes a checkpoint of record while the VM runs, as the runtime does: its files, its process
// note, then its record (retired); the one before it is deleted as superseded.
// runNames numbers the running checkpoints of every fake runtime in the process.
var runNames atomic.Int64

func (c *idleClone) CheckpointRunning(_ context.Context, record []byte) error {
	c.runs.Add(1)
	c.mu2.Lock()
	defer c.mu2.Unlock()
	if c.inLocal {
		return errors.New("no VM")
	}
	if c.exited != nil {
		select {
		case <-c.exited:
			return errors.New("the VM has ended")
		default:
		}
	}
	// Named as the runtime names it, unique across daemons (it uses the time in nanoseconds), and created only new, as
	// the engine creates it (os.Mkdir): never inside a directory an earlier daemon left (issue 573).
	dir := filepath.Join(c.rt.root, fmt.Sprintf("%s.run-%d", c.id, runNames.Add(1)))
	if err := os.Mkdir(dir, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "local.json"), []byte("{}"), 0o640); err != nil {
		return err
	}
	c.rt.at()
	if err := writeWake(dir, c); err != nil {
		return err
	}
	c.rt.at()
	if err := os.WriteFile(filepath.Join(dir, retiredName), record, 0o640); err != nil {
		return err
	}
	c.rt.durable(record)
	c.rt.at()
	prev := c.ofRecord
	c.ofRecord = dir
	if prev != "" {
		_ = deleteSuperseded(prev, dir)
		c.rt.at()
	}
	if c.failLate.Load() {
		// As the runtime when the agent does not reconnect: the checkpoint and its record are durable, and it fails.
		return errors.New("the agent did not reconnect after the checkpoint")
	}
	return nil
}

// PromoteRunning makes the newest checkpoint written while running the one the clone holds, once its VM ended.
func (c *idleClone) PromoteRunning() error {
	c.mu2.Lock()
	defer c.mu2.Unlock()
	if c.ofRecord == "" {
		return nil
	}
	base := filepath.Join(c.rt.root, c.id)
	dst := base
	if _, err := os.Lstat(base); err == nil {
		if err := deleteSuperseded(base, c.ofRecord); err != nil {
			if _, serr := os.Lstat(base); serr == nil {
				dst = c.ofRecord // held where it is, as the runtime does
			}
		}
	}
	if dst == base {
		if err := os.Rename(c.ofRecord, base); err != nil {
			dst = c.ofRecord
		}
	}
	c.dir, c.ofRecord = dst, ""
	return nil
}

func (c *idleClone) EndVM() { c.endVMs.Add(1) }

// goLocalAfter makes a new sandbox local with the harness's LocalAfter (after warm) and returns it.
func (h *idleHarness) goLocalAfter(after time.Duration) (string, *idleClone) {
	h.t.Helper()
	id, c := h.create()
	c.sid = id
	h.warmUp(id, c)
	s, _ := h.m.get(me, id)
	s.mu.Lock()
	h.m.toLocal(context.Background(), s)
	s.mu.Unlock()
	if got := h.state(id); got != StateLocal {
		h.t.Fatalf("expected local: %s", got)
	}
	return id, c
}

// stepMemoryLow runs one idleStep with MemoryLow reporting true, then restores the previous MemoryLow callback.
func (h *idleHarness) stepMemoryLow() {
	prev := h.m.o.MemoryLow
	h.m.o.MemoryLow = func() bool { return true }
	defer func() { h.m.o.MemoryLow = prev }()
	h.step()
}

// goLocal makes a new sandbox local (as on a memory-pressure spill, staying unpaused so callers can wake it with Use)
// and returns it.
func (h *idleHarness) goLocal() (string, *idleClone) {
	h.t.Helper()
	id, c := h.create()
	c.sid = id
	h.warmUp(id, c)
	s, err := h.m.get(me, id)
	if err != nil {
		h.t.Fatalf("get(%s): %v", id, err)
	}
	s.mu.Lock()
	h.m.toLocal(context.Background(), s)
	s.mu.Unlock()
	if got := h.state(id); got != StateLocal {
		h.t.Fatalf("expected local: %s", got)
	}
	return id, c
}

// recoverOn is a daemon that starts on root after a crash: it returns how many sandboxes it serves, and releases
// the root's lock (as its stop would) so the next one can scan.
func recoverOn(t *testing.T, root string) int {
	t.Helper()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	n := h.m.Recover()
	if h.m.rootLock != nil {
		h.m.rootLock()
	}
	return n
}

// snapshot copies a local root as a crash at this moment leaves it.
func snapshot(t *testing.T, root string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o750)
		}
		if d.Name() == ".daemon.lock" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o640)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// fakeProcs stands in for the host's processes: pid to start time, one boot, and kills that end them.
type fakeProcs struct {
	mu     sync.Mutex
	starts map[int]uint64
	killed []int
}

func newFakeProcs(t *testing.T) *fakeProcs {
	p := &fakeProcs{starts: map[int]uint64{}}
	b, s, k := bootID, procStart, killProc
	t.Cleanup(func() { bootID, procStart, killProc = b, s, k })
	bootID = func() string { return "boot-1" }
	procStart = func(pid int) (uint64, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		st, ok := p.starts[pid]
		if !ok {
			return 0, fs.ErrNotExist
		}
		return st, nil
	}
	killProc = func(pid int, _ uint64) error {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.starts, pid)
		p.killed = append(p.killed, pid)
		return nil
	}
	return p
}

func (p *fakeProcs) set(pid int, start uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.starts[pid] = start
}

func (p *fakeProcs) drop(pid int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.starts, pid)
}

func (p *fakeProcs) kills() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.killed)
}

// Issue 418 items 3 and 4: the record is retired after the woken VM is loaded and before it runs. A daemon that
// crashes while the VM loads still serves the sandbox (the checkpoint is its newest state); one that crashes once it
// runs never serves the checkpoint it woke from.
func TestAWakeRetiresTheRecordOnlyOnceTheVMIsAboutToRun(t *testing.T) {
	procs := newFakeProcs(t)
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	c.pid = 4242
	procs.set(4242, 7)
	var atLoad, atRunGone, atRunAlive, atRunUnknown string
	c.onLoad = func() { atLoad = snapshot(t, root) }
	c.onRun = func() {
		atRunGone, atRunAlive, atRunUnknown = snapshot(t, root), snapshot(t, root), snapshot(t, root)
	}
	done, woke, err := h.m.Use(context.Background(), me, id)
	if err != nil || woke.From != StateLocal {
		t.Fatalf("wake: %v %+v", err, woke)
	}
	done()
	after := snapshot(t, root)
	// While the VM loads, the record is the newest state: served.
	if n := recoverOn(t, atLoad); n != 1 {
		t.Fatalf("a restart while the VM loads served %d, want 1", n)
	}
	// During the run with the VM gone (a host crash): rolled back to local and served.
	procs.drop(4242)
	if n := recoverOn(t, atRunGone); n != 1 {
		t.Fatalf("a restart during the run with the VM gone served %d, want 1 (rolled back)", n)
	}
	// Its owner sees why work is missing, and a later restart keeps the event.
	if rec, err := readRecord(filepath.Join(atRunGone, filepath.Base(c.dir))); err != nil || len(rec.Events) != 1 ||
		rec.Events[0].Type != "rolled_back" || !strings.Contains(rec.Events[0].Message, "is lost") {
		t.Fatalf("the rollback event: %+v %v", rec.Events, err)
	}
	h3 := newIdleHarness(t, atRunGone, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	if n := h3.m.Recover(); n != 1 {
		t.Fatalf("%d on the next restart", n)
	}
	h3.m.rootLock()
	if l := h3.m.List(me); len(l) != 1 || len(l[0].Events) != 1 || l[0].Events[0].Type != "rolled_back" {
		t.Fatalf("the sandbox's events after another restart: %+v", l)
	}
	// With the VM still running (it outlived the daemon): stopped, then rolled back.
	procs.set(4242, 7)
	if n := recoverOn(t, atRunAlive); n != 1 || procs.kills() != 1 {
		t.Fatalf("a restart during the run with the VM alive: %d served (want 1), %d kills (want 1)", n, procs.kills())
	}
	// When the VM cannot be told alive or gone: quarantined, not served, not deleted.
	if err := os.Remove(filepath.Join(atRunUnknown, filepath.Base(c.dir), wakeName)); err != nil {
		t.Fatal(err)
	}
	if n := recoverOn(t, atRunUnknown); n != 0 {
		t.Fatalf("a restart that cannot tell served %d", n)
	}
	if items, _ := quarantine.List(atRunUnknown); len(items) != 1 {
		t.Fatalf("quarantined: %+v", items)
	}
	// Once it ran, the record is retired, and a restart that finds its VM ended with the daemon serves the
	// checkpoint again with a rollback event: a restart never deletes a checkpoint nothing superseded.
	if n := recoverOn(t, after); n != 1 {
		t.Fatalf("a restart after the wake served %d, want 1 (rolled back)", n)
	}
	if rec, err := readRecord(filepath.Join(after, filepath.Base(c.dir))); err != nil || len(rec.Events) != 1 ||
		rec.Events[0].Type != "rolled_back" {
		t.Fatalf("the rollback after the wake ran: %+v %v", rec.Events, err)
	}
}

// Review of #420: a woken VM whose agent does not answer has run, so its checkpoint is retired; it is warm, and its
// next resume reconnects.
func TestAWokenVMWhoseAgentDoesNotAnswerIsWarm(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	c.runErr = ErrRanPausedAgain
	if _, _, err := h.m.Use(context.Background(), me, id); !errors.Is(err, ErrRanPausedAgain) {
		t.Fatalf("wake: %v", err)
	}
	if got := h.state(id); got != StateWarm {
		t.Fatalf("after a wake whose agent did not answer: %s", got)
	}
	if n := recoverOn(t, snapshot(t, root)); n != 0 {
		t.Fatalf("a restart served the checkpoint of a VM that ran: %d", n)
	}
}

// A woken VM that does not start puts the record back and ends the loaded VM: the sandbox stays local and served.
func TestAWokenVMThatDoesNotStartLeavesTheSandboxLocal(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	live := h.m.Stats().Live
	c.failRun.Store(true)
	if _, _, err := h.m.Use(context.Background(), me, id); err == nil {
		t.Fatal("a wake whose VM did not start succeeded")
	}
	if h.state(id) != StateLocal || c.aborts.Load() != 1 || h.m.Stats().Live != live {
		t.Fatalf("after a failed start: %s, %d aborts, %+v", h.state(id), c.aborts.Load(), h.m.Stats())
	}
	if n := recoverOn(t, root); n != 1 {
		t.Fatalf("after a failed start, %d recovered", n)
	}
}

// Issue 418 item 4: a lease pause is not written as a user pause, so a restart does not leave the sandbox paused.
func TestALeasePauseIsNotSavedAsAUserPause(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, _ := h.goLocal()
	s, _ := h.m.get(me, id)
	s.mu.Lock()
	s.paused, s.leasePaused = true, true
	s.mu.Unlock()
	if err := h.m.Expire(me, id, h.now.Add(time.Hour)); err != nil { // rewrites the record
		t.Fatal(err)
	}
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	if n := h2.m.Recover(); n != 1 {
		t.Fatalf("%d recovered", n)
	}
	s2, _ := h2.m.get(me, id)
	if s2.paused {
		t.Fatal("a lease pause came back as a user pause after a restart")
	}
}

// Issue 418 items 1 and 2: the restart scan never serves a stale checkpoint and never deletes a sandbox's only copy.
func TestTheRestartScanNeverServesStaleStateNorDeletesTheOnlyCopy(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	dir := c.dir
	rec, err := os.ReadFile(filepath.Join(dir, recordName))
	if err != nil {
		t.Fatal(err)
	}
	mk := func(name string, files map[string]string) string {
		d := filepath.Join(root, name)
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
		for f, v := range files {
			if err := os.WriteFile(filepath.Join(d, f), []byte(v), 0o640); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	// A move to local that wrote its record and crashed before the rename: the newest state, finished and served.
	newer := strings.Replace(string(rec), id, "sb-moved", 1)
	mk("c-moved.new", map[string]string{recordName: newer, "mem": "m"})
	// Deleted: scratch marked at its creation with no record (a failed move's copy, a running checkpoint), an
	// owner's delete under way, and a tombstone.
	mk("c-kept.new", map[string]string{"mem": "m", scratchName: ""})
	mk("c-run.run-2", map[string]string{"mem": "m", scratchName: ""})
	mk("c-owned", map[string]string{"mem": "m", recordName: strings.Replace(string(rec), id, "sb-owned", 1),
		deletedName: ""})
	mk("c-gone"+quarantine.Tombstone, map[string]string{"mem": "m"})
	// Nothing accounts for these: quarantined, never deleted, never served. A retired checkpoint whose VM cannot be
	// told gone, and scratch beside a record, are among them.
	mk("c-retired", map[string]string{"mem": "m", retiredName: ""})
	mk("c-mixed", map[string]string{"mem": "m", scratchName: "", recordName: strings.Replace(string(rec), id, "sb-mixed", 1)})
	mk("c-half.new", map[string]string{"mem": "m"})
	mk("c-run.run-1", map[string]string{"mem": "m"})
	mk("c-woken", map[string]string{"mem": "m", wakingName: "x"})
	mk("c-torn", map[string]string{recordName: "", "mem": "m"})
	mk("c-none", map[string]string{"mem": "m"})

	if n := recoverOn(t, root); n != 2 {
		t.Fatalf("%d recovered, want 2 (the local sandbox and the finished move)", n)
	}
	ents, _ := os.ReadDir(root)
	var left []string
	for _, e := range ents {
		if e.IsDir() && e.Name() != endedDir && e.Name() != liveDir { // the restart's own records
			left = append(left, e.Name())
		}
	}
	if want := []string{quarantine.Folder, filepath.Base(dir), "c-moved"}; !sameSet(left, want) {
		t.Fatalf("left in the local root: %v, want %v", left, want)
	}
	items, err := quarantine.List(root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, it := range items {
		names = append(names, it.Name)
		if it.Layer != layer || it.Reason == "" || it.Bytes <= 0 {
			t.Errorf("item %+v", it)
		}
		if _, err := os.Stat(filepath.Join(it.Path(), "mem")); err != nil {
			t.Errorf("%s lost its data: %v", it.Name, err)
		}
	}
	if want := []string{"c-half.new", "c-run.run-1", "c-woken", "c-torn", "c-none", "c-retired", "c-mixed"}; !sameSet(names, want) {
		t.Fatalf("quarantined %v, want %v", names, want)
	}
	// A second start lists them, and quarantines nothing new.
	if n := recoverOn(t, root); n != 2 {
		t.Fatalf("%d recovered on the second start", n)
	}
	if again, _ := quarantine.List(root); len(again) != len(items) {
		t.Fatalf("a second start changed the quarantine: %d items, was %d", len(again), len(items))
	}
}

// A daemon never scans a root another one serves: it would see that one's wakes and moves as crashes.
func TestARestartScansOnlyARootNoDaemonServes(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	if n := h.m.Recover(); n != 0 {
		t.Fatal(n)
	}
	if err := os.MkdirAll(filepath.Join(root, "c-none"), 0o750); err != nil {
		t.Fatal(err)
	}
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	if n := h2.m.Recover(); n != 0 {
		t.Fatal(n)
	}
	if _, err := os.Stat(filepath.Join(root, "c-none")); err != nil {
		t.Fatalf("a second daemon scanned a root the first holds: %v", err)
	}
	h.m.closeAll()
	if n := recoverOn(t, root); n != 0 {
		t.Fatal(n)
	}
	if items, _ := quarantine.List(root); len(items) != 1 {
		t.Fatalf("after the first daemon stopped: %+v", items)
	}
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, x := range a {
		seen[x]++
	}
	for _, x := range b {
		seen[x]--
	}
	for _, v := range seen {
		if v != 0 {
			return false
		}
	}
	return true
}

// Issue 418 item 7: a clone that can no longer go local is not counted as memory a move can free, and is not tried.
func TestASandboxThatCannotGoLocalIsNotMoved(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.create()
	c.sid = id
	h.warmUp(id, c)
	c.noLocal.Store(true)
	h.now = h.now.Add(61 * time.Second)
	h.step()
	if h.state(id) != StateWarm || c.tries.Load() != 0 {
		t.Fatalf("a sandbox that cannot go local: %s, %d tries", h.state(id), c.tries.Load())
	}
	if w := h.m.Memory().WarmMiB; w != 0 {
		t.Fatalf("counted as freeable: %d MiB", w)
	}
}

// Issue 418 item 10: a timer wake that fails backs off instead of trying every tick.
func TestAFailedTimerWakeBacksOff(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.create()
	c.sid = id
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	h.stepMemoryLow()
	s, _ := h.m.get(me, id)
	s.mu.Lock()
	s.idle.nextTimer = h.now.Add(time.Second)
	s.mu.Unlock()
	c.failWake.Store(true)
	for range 40 { // ten seconds of ticks
		h.now = h.now.Add(250 * time.Millisecond)
		h.step()
	}
	// 5 s, then 10 s: at most 3 tries in 10 s of ticks, not 40.
	if n := c.wakeTries.Load(); n == 0 || n > 3 {
		t.Fatalf("%d timer wakes tried in 10 s", n)
	}
	// A call that wakes it clears the backoff: a later timer is not held back by the failures before.
	c.failWake.Store(false)
	done, _, err := h.m.Use(context.Background(), me, id)
	if err != nil {
		t.Fatal(err)
	}
	done()
	s.mu.Lock()
	retry, backoff := s.idle.wakeRetry, s.idle.wakeBackoff
	s.mu.Unlock()
	if !retry.IsZero() || backoff != 0 {
		t.Fatalf("after a successful wake, the timer wake still waits until %v (backoff %v)", retry, backoff)
	}
}

// Issue 418 item 8: the near-timer rule covers timers up to 30 s away, not up to the idle time: a sandbox with a long
// idle time and a 5-minute cron still pauses between runs.
func TestANearTimerMeansWithin30Seconds(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 10 * time.Minute, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	next := h.now.Add(15 * time.Minute)
	h.idle(c, &next)
	h.now = h.now.Add(11 * time.Minute) // the timer is 4 minutes off
	h.step()
	if got := h.state(id); got != StateWarm {
		t.Fatalf("with a timer 4 minutes off and a 10-minute idle time: %s", got)
	}
}

// Review of #420: an owner's delete marks the sandbox's ID, flushed, before it is answered; when that fails the
// sandbox stays and the delete can be retried, and a deleted sandbox never comes back after a restart, even one that
// crashed between the mark and the removal.
func TestADeletedLocalSandboxNeverComesBack(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	if os.Geteuid() != 0 {
		if err := os.Chmod(root, 0o500); err != nil {
			t.Fatal(err)
		}
		if err := h.m.Destroy(me, id); err == nil {
			t.Fatal("a delete whose mark could not be written succeeded")
		}
		if h.state(id) != StateLocal {
			t.Fatalf("after a failed delete: %s", h.state(id))
		}
		if err := os.Chmod(root, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	// A crash right after the mark, before anything was removed: the restart finishes the delete.
	if err := markIDDeleted(root, id); err != nil {
		t.Fatal(err)
	}
	crash := snapshot(t, root)
	if n := recoverOn(t, crash); n != 0 {
		t.Fatalf("a deleted sandbox came back after a restart: %d", n)
	}
	if left := dirsNaming(crash, id); len(left) != 0 || idsDeleted(crash)[id] {
		t.Fatalf("after the restart: %v left, mark %v", left, idsDeleted(crash)[id])
	}
	if err := h.m.Destroy(me, id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(c.dir); !os.IsNotExist(err) {
		t.Fatalf("the checkpoint outlived the delete: %v", err)
	}
	if idsDeleted(root)[id] {
		t.Fatal("the mark stays after every copy is gone")
	}
}

// A daemon that took the root's lock itself (serve does, before anything shared) still scans it.
func TestARecoverUnderTheCallersLockScans(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	h.goLocal()
	release, err := quarantine.Lock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, LocalRootLocked: true})
	if n := h2.m.Recover(); n != 1 {
		t.Fatalf("%d recovered under the caller's lock", n)
	}
}

// Third review of #420: a failed resume counts as "it ran" only while its VMM lives. A VMM that died (seen within
// exitWait, before or after the pause is tried) gives the plain error, so the wake puts its record back and the
// sandbox stays local, never with its only checkpoint retired.
func TestAFailedResumeOfADeadVMMNeverCountsAsRun(t *testing.T) {
	w := exitWait
	exitWait = 50 * time.Millisecond
	t.Cleanup(func() { exitWait = w })
	cause := errors.New("PATCH /vm: EOF")
	dead := make(chan struct{})
	close(dead)
	if err := afterRunError(cause, dead, func() error { return nil }); err != cause {
		t.Fatalf("dead before the pause: %v", err)
	}
	dying := make(chan struct{})
	if err := afterRunError(cause, dying, func() error { close(dying); return errors.New("pause: EOF") }); err != cause {
		t.Fatalf("died at the pause: %v", err)
	}
	alive := make(chan struct{})
	if err := afterRunError(cause, alive, func() error { return nil }); !errors.Is(err, ErrRanPausedAgain) {
		t.Fatalf("alive and paused again: %v", err)
	}
	if err := afterRunError(cause, alive, func() error { return errors.New("pause: timeout") }); !errors.Is(err, ErrRunsUnconnected) {
		t.Fatalf("alive and not paused: %v", err)
	}
}

// Fourth review of #420: a failed resume never counts as "it ran". With its VMM stopped, the record comes back at once;
// when the VMM cannot be stopped, the checkpoint stays (record aside, wake note kept), and the VMM's later end rolls
// the sandbox back instead of deleting its last state.
func TestAFailedResumeNeverRetiresTheOnlyCheckpoint(t *testing.T) {
	procs := newFakeProcs(t)
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	c.pid = 4242
	procs.set(4242, 7)
	c.runErr = fmt.Errorf("%w: PATCH /vm: timeout", ErrWakeUncertain)
	if _, _, err := h.m.Use(context.Background(), me, id); !errors.Is(err, ErrWakeUncertain) {
		t.Fatalf("wake: %v", err)
	}
	dir := c.dir
	for _, f := range []string{wakingName, wakeName} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("%s is gone after an uncertain wake: %v", f, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, retiredName)); !os.IsNotExist(err) {
		t.Fatal("an uncertain wake retired the only checkpoint")
	}
	// Calls on the pending wake are told to come back (503 wake_pending), not served by a VM that may not run.
	if _, _, err := h.m.Use(context.Background(), me, id); !errors.Is(err, ErrWakePending) {
		t.Fatalf("a call on the pending wake: %v", err)
	}
	if _, err := h.m.Exec(context.Background(), me, id, "true"); !errors.Is(err, ErrWakePending) {
		t.Fatalf("an exec on the pending wake: %v", err)
	}
	if err := h.m.Pause(context.Background(), me, id); !errors.Is(err, ErrWakePending) {
		t.Fatalf("a pause on the pending wake: %v", err)
	}
	rr := httptest.NewRecorder()
	fail(rr, fmt.Errorf("exec: %w", ErrWakePending))
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "wake_pending") {
		t.Fatalf("the answer to a pending wake: %d %s", rr.Code, rr.Body.String())
	}
	// A restart now (the VMM still alive): stopped, then rolled back, and served.
	if n := recoverOn(t, snapshot(t, root)); n != 1 || procs.kills() != 1 {
		t.Fatalf("a restart during the pending wake: %d served, %d kills", n, procs.kills())
	}
	// The VMM is killed later (the OOM killer, an operator): the sandbox is rolled back, not ended.
	procs.drop(4242)
	c.kill()
	waitFor(t, func() bool { return h.state(id) == StateLocal })
	rec, err := readRecord(dir)
	if err != nil || len(rec.Events) == 0 || rec.Events[len(rec.Events)-1].Type != "rolled_back" {
		t.Fatalf("the record after the VMM ended: %+v %v", rec.Events, err)
	}
	if n := recoverOn(t, snapshot(t, root)); n != 1 {
		t.Fatalf("a restart after the VMM ended served %d", n)
	}
	if k := h.m.Memory().Kills; k != 1 {
		t.Fatalf("the VMM's kill was not counted: %d kills", k)
	}
}

// A failed resume whose VMM was stopped puts the record back at once, with the same event a restart writes.
func TestAFailedResumeWithItsVMMStoppedIsRolledBack(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	c.runErr = errors.New("PATCH /vm: EOF")
	if _, _, err := h.m.Use(context.Background(), me, id); err == nil {
		t.Fatal("a wake whose resume failed succeeded")
	}
	if h.state(id) != StateLocal {
		t.Fatalf("after the failed resume: %s", h.state(id))
	}
	rec, err := readRecord(c.dir)
	if err != nil || len(rec.Events) == 0 || rec.Events[len(rec.Events)-1].Type != "rolled_back" {
		t.Fatalf("no rollback event: %+v %v", rec.Events, err)
	}
	if n := recoverOn(t, root); n != 1 {
		t.Fatalf("%d served after the rollback", n)
	}
}

func TestAfterResumeError(t *testing.T) {
	w := killWait
	killWait = 50 * time.Millisecond
	t.Cleanup(func() { killWait = w })
	cause := errors.New("PATCH /vm: timeout")
	gone := make(chan struct{})
	close(gone)
	if err := afterResumeError(cause, gone, func() error { return nil }); err != cause {
		t.Fatalf("already gone: %v", err)
	}
	stoppable := make(chan struct{})
	if err := afterResumeError(cause, stoppable, func() error { close(stoppable); return nil }); err != cause {
		t.Fatalf("stopped by the kill: %v", err)
	}
	if err := afterResumeError(cause, make(chan struct{}), func() error { return nil }); !errors.Is(err, ErrWakeUncertain) {
		t.Fatalf("would not stop: %v", err)
	}
}

// Fourth and fifth reviews of #420: two checkpoints with one sandbox ID serve the newer, by the generation and time
// each recorded about itself (never the directory's order or mtime), and set the other aside.
func TestTwoCheckpointsOfOneSandboxServeOneAndQuarantineTheOther(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	copyDir := filepath.Join(root, filepath.Base(c.dir)+"x")
	if err := os.MkdirAll(copyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(c.dir, recordName))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copyDir, recordName), b, 0o640); err != nil {
		t.Fatal(err)
	}
	if n := recoverOn(t, root); n != 1 {
		t.Fatalf("%d served, want 1", n)
	}
	items, _ := quarantine.List(root)
	if len(items) != 1 || items[0].Name != filepath.Base(copyDir) || !strings.Contains(items[0].Reason, "a newer checkpoint holds sandbox "+id) {
		t.Fatalf("quarantine: %+v", items)
	}

	// A newer copy that sorts last wins over the older one that sorts first.
	root2 := t.TempDir()
	older, newer := filepath.Join(root2, "a-older"), filepath.Join(root2, "z-newer")
	var rec localRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	for i, d := range []string{older, newer} {
		rec.Gen, rec.CheckpointN = int64(3+i), int64(1000-i) // the generation decides before the time
		rb, _ := json.Marshal(rec)
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, recordName), rb, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	h2 := newIdleHarness(t, root2, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	if n := h2.m.Recover(); n != 1 {
		t.Fatalf("%d served, want 1", n)
	}
	s, err := h2.m.get(me, id)
	if err != nil || s.gen != 4 {
		t.Fatalf("served %+v %v, want the newer (gen 4)", s, err)
	}
	if items, _ := quarantine.List(root2); len(items) != 1 || items[0].Name != "a-older" {
		t.Fatalf("quarantine: %+v", items)
	}
}

// pendingWake makes a paused local sandbox whose resume failed and whose VMM would not stop: its wake is pending,
// state active, still paused (Resume never cleared it). The reviewer's probe from the sixth review of #420.
func pendingWake(t *testing.T, h *idleHarness, procs *fakeProcs) (string, *idleClone) {
	t.Helper()
	ctx := context.Background()
	id, c := h.goLocal()
	c.pid = 4242
	procs.set(4242, 7)
	if err := h.m.Pause(ctx, me, id); err != nil {
		t.Fatal(err)
	}
	c.runErr = fmt.Errorf("%w: probe", ErrWakeUncertain)
	if err := h.m.Resume(ctx, me, id); !errors.Is(err, ErrWakeUncertain) {
		t.Fatalf("resume: %v", err)
	}
	c.runErr = nil
	s, _ := h.m.get(me, id)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.idle.wakePending == "" || !s.paused || s.idle.state != StateActive {
		t.Fatalf("not pending: %q paused %v state %s", s.idle.wakePending, s.paused, s.idle.state)
	}
	return id, c
}

// Sixth review of #420, finding 1: the memory guard never moves a pending wake to local (toLocal refuses it for any
// caller), and once its VMM ends the sandbox is back at its checkpoint: a call an hour later wakes it, not 503.
func TestTheMemoryGuardLeavesAPendingWakeWhereItIs(t *testing.T) {
	procs := newFakeProcs(t)
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := pendingWake(t, h, procs)
	locals := c.locals.Load()
	s, _ := h.m.get(me, id)
	s.mu.Lock()
	mv := movable(s, h.m.clock())
	h.m.toLocal(ctx, s)
	st := s.idle.state
	s.mu.Unlock()
	if mv || c.locals.Load() != locals || st != StateActive {
		t.Fatalf("movable %v, moves %d (was %d), state %s", mv, c.locals.Load(), locals, st)
	}
	h.m.o.MemoryLow = func() bool { return true }
	h.m.relieve(ctx)
	h.now = h.now.Add(2 * time.Minute)
	h.step()
	h.m.o.MemoryLow = nil
	if c.locals.Load() != locals {
		t.Fatalf("the memory guard moved a pending wake to local: %d moves (was %d)", c.locals.Load(), locals)
	}
	if _, err := os.Lstat(filepath.Join(c.dir, wakingName)); err != nil {
		t.Fatalf("the pending wake's record left its place: %v", err)
	}
	// Its VMM ends: rolled back, and an hour later its owner's resume wakes it.
	procs.drop(4242)
	c.kill()
	waitFor(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.idle.state == StateLocal && s.idle.wakePending == ""
	})
	h.now = h.now.Add(time.Hour)
	if err := h.m.Resume(ctx, me, id); err != nil {
		t.Fatalf("a resume an hour after the VMM ended: %v", err)
	}
	if _, _, err := h.m.Use(ctx, me, id); errors.Is(err, ErrWakePending) {
		t.Fatalf("a call an hour later: %v", err)
	}
}

// Sixth review of #420, finding 1: a planned stop ends only a pending wake's VM (its slot is released only once that
// VMM is seen gone) and never moves it; the restart rolls it back to its checkpoint.
func TestAPlannedStopEndsOnlyAPendingWakesVM(t *testing.T) {
	procs := newFakeProcs(t)
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	_, c := pendingWake(t, h, procs)
	locals := c.locals.Load()
	h.m.closeAll()
	if c.locals.Load() != locals || c.kills.Load() != 1 {
		t.Fatalf("the stop: %d moves (was %d), %d kills", c.locals.Load(), locals, c.kills.Load())
	}
	// Its VMM was seen gone, so the stop rolled it back at once: its record is back, with the event.
	if rec, err := readRecord(c.dir); err != nil || len(rec.Events) == 0 || rec.Events[len(rec.Events)-1].Type != "rolled_back" {
		t.Fatalf("after the stop: %+v %v", rec.Events, err)
	}
	procs.drop(4242)
	if n := recoverOn(t, root); n != 1 {
		t.Fatalf("the restart served %d, want 1 (rolled back)", n)
	}
	if rec, err := readRecord(c.dir); err != nil || len(rec.Events) == 0 || rec.Events[len(rec.Events)-1].Type != "rolled_back" {
		t.Fatalf("after the restart: %+v %v", rec.Events, err)
	}
}

// A stop meets a pending wake whose VMM does not end when killed (issue 486): the stop leaves that VM alone and its
// record aside, never beside a VMM that may still run; the restart stops the VMM and rolls the sandbox back.
func TestAStopLeavesAPendingWakeWhoseVMMWillNotEndAside(t *testing.T) {
	w := killWait
	killWait = 20 * time.Millisecond
	t.Cleanup(func() { killWait = w })
	procs := newFakeProcs(t)
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	_, c := pendingWake(t, h, procs)
	c.unkillable.Store(true)
	h.m.closeAll()
	if c.kills.Load() != 1 || c.endVMs.Load() != 0 {
		t.Fatalf("the stop: %d kills and %d ends of the VM, want 1 kill and the VM left alone", c.kills.Load(), c.endVMs.Load())
	}
	if rec, err := readRecord(c.dir); err == nil {
		t.Fatalf("the stop put the record back beside a VMM that did not end: %+v", rec.Events)
	}
	procs.drop(4242)
	if n := recoverOn(t, root); n != 1 {
		t.Fatalf("the restart served %d, want 1 (rolled back)", n)
	}
}

// A stop gives a sandbox whose VM runs past its checkpoint (woken from it) that checkpoint's record back, with its
// rolled_back event, before its move to local starts: a stop cut off during the move leaves a record the restart
// serves whatever it can tell of the VMM.
func TestAStopGivesAWokenSandboxItsRecordBeforeItsMove(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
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
	if _, err := readRecord(c.dir); err == nil {
		t.Fatal("the woken sandbox's record is in place before the stop")
	}
	stall := make(chan struct{})
	h.rt.stall = stall
	h.m.minMoveTime = 0
	stopped := make(chan struct{})
	go func() { h.m.closeAll(); close(stopped) }()
	for i := 0; i < 5000 && h.rt.stalled.Load() == 0; i++ {
		time.Sleep(time.Millisecond)
	}
	rec, err := readRecord(c.dir) // as a crash during the move would leave it
	close(stall)
	<-stopped
	if h.rt.stalled.Load() == 0 {
		t.Fatal("the stop did not move the sandbox")
	}
	if err != nil || len(rec.Events) == 0 || rec.Events[len(rec.Events)-1].Type != "rolled_back" {
		t.Fatalf("during the stop's move: %+v %v", rec.Events, err)
	}
}

// Re-check of the sixth review of #420: a move kept <id>.new with its record written and no scratch marker (marking
// it failed). deleteScratch refuses it, so an owner's delete takes it as one of the sandbox's checkpoints of record,
// and the restart never serves the deleted sandbox. A kept directory with another sandbox's record, or none, stays.
func TestAnOwnersDeleteTakesAKeptCopyThatHoldsItsRecord(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	tmp := c.dir + ".new"
	if err := os.MkdirAll(tmp, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{recordName, "local.json"} {
		b, _ := os.ReadFile(filepath.Join(c.dir, f))
		if err := os.WriteFile(filepath.Join(tmp, f), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	// Two more kept directories that are not this sandbox's checkpoints: another's record, and none.
	other, bare := filepath.Join(root, "other.new"), filepath.Join(root, "bare.run-1")
	for _, d := range []string{other, bare} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(c.dir, recordName))
	if err := os.WriteFile(filepath.Join(other, recordName), []byte(strings.Replace(string(b), id, "h1-other", 1)), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := deleteScratch(tmp); !errors.Is(err, errNotScratch) {
		t.Fatalf("deleteScratch of a copy with a record: %v", err)
	}
	if err := h.m.Destroy(me, id); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{c.dir, tmp} {
		if _, err := os.Lstat(d); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s outlived its owner's delete: %v", filepath.Base(d), err)
		}
	}
	for _, d := range []string{other, bare} {
		if _, err := os.Lstat(d); err != nil {
			t.Fatalf("%s, not this sandbox's checkpoint, went with it: %v", filepath.Base(d), err)
		}
	}
	if n := recoverOn(t, snapshot(t, root)); n != 1 { // h1-other only, never the deleted sandbox
		t.Fatalf("the restart served %d, want 1 (the other sandbox's copy)", n)
	}
}

// copiesOf puts the sandbox's record, under the given record name, into a new directory of each name under root.
func copiesOf(t *testing.T, root, from string, names map[string]string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(from, recordName))
	if err != nil {
		t.Fatal(err)
	}
	for dir, rec := range names {
		d := filepath.Join(root, dir)
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
		for f, v := range map[string][]byte{rec: b, "local.json": []byte("{}"), "mem": []byte("m")} {
			if err := os.WriteFile(filepath.Join(d, f), v, 0o640); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Check of #420 at de531544: a woken sandbox went local again, its new <id> was marked scratch after the root's flush
// failed, and <id>.old kept the retired record. An owner's delete takes <id>.old too, and the restart serves nothing.
func TestAnOwnersDeleteTakesTheCopyAMoveSetAside(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	copiesOf(t, root, c.dir, map[string]string{filepath.Base(c.dir) + ".old": retiredName})
	if err := markScratch(c.dir); err != nil { // the new <id>, marked scratch
		t.Fatal(err)
	}
	if err := h.m.Destroy(me, id); err != nil {
		t.Fatal(err)
	}
	if left := dirsNaming(root, id); len(left) != 0 {
		t.Fatalf("copies outlived the owner's delete: %v", left)
	}
	if n := recoverOn(t, snapshot(t, root)); n != 0 {
		t.Fatalf("the restart served %d, want 0", n)
	}
	// Deleting a sandbox whose directory is already gone does not fail.
	id2, c2 := h.goLocal()
	if err := os.RemoveAll(c2.dir); err != nil {
		t.Fatal(err)
	}
	if err := h.m.Destroy(me, id2); err != nil {
		t.Fatalf("a delete with its directory already gone: %v", err)
	}
}

// The rule needs no names: the sandbox's record in directories of any name, under any of its record names, all go
// with its owner's delete. A directory with another sandbox's record, or a torn one, stays.
func TestAnOwnersDeleteTakesEveryCopyWhateverItsName(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	base := filepath.Base(c.dir)
	copiesOf(t, root, c.dir, map[string]string{base + ".new": recordName, base + ".old": retiredName,
		base + ".run-7": retiredName, "copy-from-an-operator": recordName, "x.y.z": wakingName})
	other := filepath.Join(root, "other")
	torn := filepath.Join(root, "torn")
	for _, d := range []string{other, torn} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(c.dir, recordName))
	_ = os.WriteFile(filepath.Join(other, recordName), []byte(strings.Replace(string(b), id, "h1-other", 1)), 0o640)
	_ = os.WriteFile(filepath.Join(torn, recordName), b[:len(b)/2], 0o640)
	if err := h.m.Destroy(me, id); err != nil {
		t.Fatal(err)
	}
	// Checked by listing the root, not with dirsNaming (the function under test): only the other sandbox's copy,
	// the torn one and the root's own folders remain.
	ents, _ := os.ReadDir(root)
	var left []string
	for _, e := range ents {
		if e.Name() != liveDir { // the folder of create markers
			left = append(left, e.Name())
		}
	}
	if want := []string{deletedIDs, "other", "torn"}; !sameSet(left, want) && !sameSet(left, []string{"other", "torn"}) {
		t.Fatalf("left in the root: %v, want %v", left, want)
	}
	for _, d := range []string{other, torn} {
		if _, err := os.Lstat(d); err != nil {
			t.Fatalf("%s, not this sandbox's, went with it: %v", filepath.Base(d), err)
		}
	}
	if n := recoverOn(t, snapshot(t, root)); n != 1 { // the other sandbox only
		t.Fatalf("the restart served %d, want 1 (the other sandbox)", n)
	}
}

// The lease sweep takes the same set into the quarantine: every directory whose record names the sandbox, and the
// restart serves none of them.
func TestTheLeaseSweepQuarantinesEveryCopy(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	base := filepath.Base(c.dir)
	copiesOf(t, root, c.dir, map[string]string{base + ".old": retiredName, base + ".run-3": retiredName,
		"elsewhere": recordName})
	s, _ := h.m.get(me, id)
	if !h.m.takeAndEnd(s, endNoLease) {
		t.Fatal("take")
	}
	if left := dirsNaming(root, id); len(left) != 0 {
		t.Fatalf("copies the sweep left in place: %v", left)
	}
	items, _ := quarantine.List(root)
	if len(items) != 4 {
		t.Fatalf("quarantined %d items, want 4", len(items))
	}
	for _, it := range items {
		if !strings.HasPrefix(it.Reason, "no_lease") {
			t.Fatalf("item %s: %s", it.Name, it.Reason)
		}
	}
	if n := recoverOn(t, snapshot(t, root)); n != 0 {
		t.Fatalf("the restart served %d, want 0", n)
	}
}

// Check of #420 at a7c7744e: a create that names an ID whose owner's delete is not finished (its mark stands) is
// refused, so no new sandbox's checkpoint is deleted with the old one's at the next start.
func TestACreateUnderAnIDStillMarkedDeletedIsRefused(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id := "h1-00000000000000aa"
	if err := markIDDeleted(root, id); err != nil {
		t.Fatal(err)
	}
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second}) // a restarted daemon
	if _, err := h2.m.CreateAs(context.Background(), me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("a create under a marked ID: %v", err)
	}
	if _, err := h.m.CreateAs(context.Background(), me, "t2", false, "h1-00000000000000bb"); err != nil {
		t.Fatalf("a create under a free ID: %v", err)
	}
}

// Check of #420 at a7c7744e, finding 1: a restart whose finishing of an owner's delete fails serves nothing; the copy
// it could not delete is set aside, and the mark stands while it is.
func TestARestartWhoseDeleteCannotFinishServesNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes what the test makes unremovable")
	}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	if err := markIDDeleted(root, id); err != nil { // the daemon crashed right after the mark
		t.Fatal(err)
	}
	// A leftover tombstone that cannot be removed makes the delete of the copy fail.
	stuck := filepath.Join(c.dir+quarantine.Tombstone, "x")
	if err := os.MkdirAll(stuck, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stuck, "f"), nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stuck, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // wherever the restart moved it
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o750)
			}
			return nil
		})
	})
	if n := recoverOn(t, root); n != 0 {
		t.Fatalf("the restart served %d of a deleted sandbox", n)
	}
	if !idMarkedDeleted(root, id) {
		t.Fatal("the mark went while a copy remains")
	}
	if !quarantineNaming(root, id) {
		t.Fatal("the copy that could not be deleted is not in the quarantine")
	}
}

// Check of #420 at a7c7744e, finding 2: a copy the restart quarantines during a delete (its VM cannot be stopped)
// keeps the mark; a restore of it is refused, and removing it from the quarantine clears the mark.
func TestAQuarantinedCopyOfADeletedSandboxKeepsItsMark(t *testing.T) {
	procs := newFakeProcs(t)
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	c.pid = 4242
	procs.set(4242, 7)
	if err := writeWake(c.dir, c); err != nil { // a VM that outlived the daemon still runs from it
		t.Fatal(err)
	}
	prev := killProc
	t.Cleanup(func() { killProc = prev })
	killProc = func(int, uint64) error { return errors.New("operation not permitted") }
	if err := markIDDeleted(root, id); err != nil {
		t.Fatal(err)
	}
	if n := recoverOn(t, root); n != 0 {
		t.Fatalf("the restart served %d of a deleted sandbox", n)
	}
	items, _ := quarantine.List(root)
	if len(items) != 1 || !idMarkedDeleted(root, id) {
		t.Fatalf("quarantine %+v, mark %v: want the copy set aside and the mark standing", items, idMarkedDeleted(root, id))
	}
	if err := PrepareRestore(items[0].Path(), RestoreOptions{Root: root}); err == nil ||
		!strings.Contains(err.Error(), "deleted by its owner") {
		t.Fatalf("a restore of a deleted sandbox's copy: %v", err)
	}
	if err := RemoveQuarantined(items[0], "test"); err != nil {
		t.Fatal(err)
	}
	if idMarkedDeleted(root, id) {
		t.Fatal("the mark stands after the last copy was removed")
	}
}

// Check of #420 at 73061f0f, P1: a delete whose tombstone cannot be removed keeps the mark (the tombstone still holds
// the record), and the restart never adopts a tombstone: nothing is served.
func TestADeleteWhoseTombstoneStaysServesNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes what the test makes unremovable")
	}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	if err := os.Chmod(c.dir, 0o500); err != nil { // renamed to its tombstone, then its files cannot be removed
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o750)
			}
			return nil
		})
	})
	if err := h.m.Destroy(me, id); err != nil {
		t.Fatal(err)
	}
	if !idMarkedDeleted(root, id) {
		t.Fatal("the mark went while the tombstone still holds the record")
	}
	if n := recoverOn(t, root); n != 0 {
		t.Fatalf("the restart served %d of a deleted sandbox", n)
	}
	if !idMarkedDeleted(root, id) {
		t.Fatal("the mark went at the restart while the tombstone remains")
	}
}

// Rule 1 of the check of #420 at 73061f0f: a copy that cannot be read (a torn record) keeps every mark.
func TestAnUnreadableCopyKeepsTheMark(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	torn := filepath.Join(root, quarantine.Folder, "torn-1")
	if err := os.MkdirAll(torn, 0o750); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(c.dir, recordName))
	if err := os.WriteFile(filepath.Join(torn, recordName), b[:len(b)/2], 0o640); err != nil {
		t.Fatal(err)
	}
	if err := h.m.Destroy(me, id); err != nil {
		t.Fatal(err)
	}
	if !idMarkedDeleted(root, id) {
		t.Fatal("the mark went while a copy that cannot be read remains")
	}
	_ = os.RemoveAll(torn)
	dropMarkIfUnused(root, id)
	if idMarkedDeleted(root, id) {
		t.Fatal("the mark stays once nothing could be a copy")
	}
}

// Check of #420 at 73061f0f: an owner's delete racing a running checkpoint, a pause and a call leaves no copy, and a
// restart serves nothing of it (end holds the sandbox's lock through the mark, the deletes and the mark's drop).
func TestADeleteRacingCheckpointPauseAndUseLeavesNoCopy(t *testing.T) {
	for i := 0; i < 30; i++ {
		root := t.TempDir()
		h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
		id, c := h.create()
		c.sid = id
		ctx := context.Background()
		var wg sync.WaitGroup
		start := make(chan struct{})
		for _, f := range []func(){
			func() { _, _ = h.m.Checkpoint(ctx, me, id) },
			func() { _ = h.m.Pause(ctx, me, id) },
			func() {
				if done, _, err := h.m.Use(ctx, me, id); err == nil {
					done()
				}
			},
			func() { _, _ = h.m.Checkpoint(ctx, me, id) },
		} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				f()
			}()
		}
		var derr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			derr = h.m.Destroy(me, id)
		}()
		close(start)
		wg.Wait()
		if derr != nil {
			t.Fatalf("round %d: the delete: %v", i, derr)
		}
		if left := dirsNaming(root, id); len(left) != 0 {
			t.Fatalf("round %d: copies outlived the delete: %v", i, left)
		}
		if n := recoverOn(t, snapshot(t, root)); n != 0 {
			t.Fatalf("round %d: the restart served %d", i, n)
		}
	}
}

// newerCopy writes <id>.new beside a local sandbox's checkpoint: the same sandbox one generation on, as a move that
// crashed before its rename leaves it.
func newerCopy(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, recordName))
	if err != nil {
		t.Fatal(err)
	}
	var rec localRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	rec.Gen++
	nb, _ := json.Marshal(rec)
	tmp := dir + ".new"
	if err := os.MkdirAll(tmp, 0o750); err != nil {
		t.Fatal(err)
	}
	for f, v := range map[string][]byte{recordName: nb, "local.json": []byte("{}"), "mem": []byte("m")} {
		if err := os.WriteFile(filepath.Join(tmp, f), v, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	return tmp
}

func failOn(t *testing.T, fail map[string]bool) {
	t.Helper()
	f := func(op, path string) error {
		if fail[op+":"+filepath.Base(path)] {
			return errors.New("injected: input/output error")
		}
		return nil
	}
	prev := quarantine.FailHook.Swap(&f)
	t.Cleanup(func() { quarantine.FailHook.Store(prev) })
}

// Check of #420 at 76ba2009, fault 1: an older checkpoint the restart can neither delete nor set aside, for a newer
// one, is not served in its place; the newer one goes to the quarantine.
func TestAnOlderCheckpointThatCannotBeClearedIsNotServed(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	newerCopy(t, c.dir)
	base := filepath.Base(c.dir)
	failOn(t, map[string]bool{"rename:" + base: true, "move:" + base: true})
	if n := recoverOn(t, root); n != 0 {
		t.Fatalf("the restart served %d: the older checkpoint in the newer one's place", n)
	}
	items, _ := quarantine.List(root)
	var gens []int64
	for _, it := range items {
		if rec, ok := anyRecord(it.Path()); ok && rec.ID == id {
			gens = append(gens, rec.Gen)
		}
	}
	if len(gens) != 1 || gens[0] != 2 {
		t.Fatalf("quarantined generations %v, want the newer one (2)", gens)
	}
}

// Check of #420 at 76ba2009, fault 2: an older checkpoint whose delete renamed it to its tombstone and then failed to
// remove it has freed its name: the newer one takes it and is served.
func TestAnOlderCheckpointGoneToItsTombstoneFreesTheName(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	newerCopy(t, c.dir)
	failOn(t, map[string]bool{"remove:" + filepath.Base(c.dir) + quarantine.Tombstone: true})
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	if n := h2.m.Recover(); n != 1 {
		t.Fatalf("the restart served %d, want the newer checkpoint", n)
	}
	s, err := h2.m.get(me, id)
	if err != nil || s.gen != 2 {
		t.Fatalf("served %v (generation %d), want generation 2", err, s.gen)
	}
	if items, _ := quarantine.List(root); len(items) != 0 {
		t.Fatalf("quarantined %+v, want nothing", items)
	}
}

// Check of #480 at 2b09b85b, P1 (the reviewer's probe): a running checkpoint held as the sandbox's checkpoint (its
// promotion's rename failed once), then a wake left pending and the host crashing. The restart never serves the older
// <id>: the newer copy is served, or both wait in the quarantine.
func TestReviewProbeHeldRunCheckpointThenWakeCrash(t *testing.T) {
	procs := newFakeProcs(t)
	ctx := context.Background()
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 10})
	id, c := h.goLocalAfter(time.Hour)
	c.pid = 100
	procs.set(100, 1)
	done, _, _ := h.m.Use(ctx, me, id)
	done()
	_, _ = h.m.Checkpoint(ctx, me, id) // <id>.run-1, generation 2
	failures := 0
	fh := func(op, p string) error {
		if filepath.Base(p) == c.id && failures == 0 {
			failures++
			return errors.New("injected: input/output error")
		}
		return nil
	}
	prev := quarantine.FailHook.Swap(&fh)
	t.Cleanup(func() { quarantine.FailHook.Store(prev) })
	procs.drop(100)
	c.kill()
	waitFor(t, func() bool { return h.state(id) == StateLocal }) // held as <id>.run-1
	c.pid = 200
	procs.set(200, 2)
	c.runErr = fmt.Errorf("%w: probe", ErrWakeUncertain)
	_, _, _ = h.m.Use(ctx, me, id) // its record goes aside in <id>.run-1
	c.runErr = nil
	snap := snapshot(t, root) // the host crashes here
	procs.drop(200)
	h2 := newIdleHarness(t, snap, Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	h2.m.Recover()
	s, err := h2.m.get(me, id)
	if err == nil && s.gen < 2 {
		t.Fatalf("served at generation %d; its newest checkpoint is generation 2", s.gen)
	}
	if err != nil {
		items, _ := quarantine.List(snap)
		held := false
		for _, it := range items {
			if rec, ok := anyRecord(it.Path()); ok && rec.ID == id && rec.Gen == 2 {
				held = true
			}
		}
		if !held {
			t.Fatal("neither served nor in the quarantine at generation 2")
		}
	}
}

// A local (paged-out) sandbox keeps its room for its wake: a create may not take its place or its memory, so its
// wake always finds room (issue 746: on a full host, local sandboxes could not wake, host_full, once creates took the
// room their moves freed). A wake of the one local sandbox then needs nothing to end.
func TestALocalSandboxsWakeAlwaysFindsItsRoom(t *testing.T) {
	for _, limit := range []string{"places", "memory"} {
		t.Run(limit, func(t *testing.T) {
			o := Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, KeepLocalRoom: true}
			if limit == "places" {
				o.Max = 2
			}
			h := newIdleHarness(t, t.TempDir(), o)
			if limit == "memory" {
				h.m.o.Max = 8
				h.m.o.MemCapMiB = 2*h.m.memOf("t2") + 1 // two sandboxes' VMs, not three
			}
			ctx := context.Background()
			id, _ := h.goLocal()
			if got := h.state(id); got != StateLocal {
				t.Fatalf("expected local: %s", got)
			}
			// One more sandbox fits beside the local one's room; a second would take it.
			if _, err := h.m.Create(ctx, me, "t2", false); err != nil {
				t.Fatalf("a create beside the local sandbox's room: %v", err)
			}
			if _, err := h.m.Create(ctx, me, "t2", false); err == nil {
				t.Fatalf("a create took the local sandbox's %s", limit)
			}
			done, woke, err := h.m.Use(ctx, me, id)
			if err != nil || woke.From != StateLocal {
				t.Fatalf("the local sandbox's wake on a host its creates filled: %v %+v", err, woke)
			}
			done()
			// Woken, its room is its VM's: nothing is kept for it any more, and a delete gives it back to creates.
			h.m.mu.Lock()
			places, _, mem := h.m.localReserveLocked()
			h.m.mu.Unlock()
			if places != 0 || mem != 0 {
				t.Fatalf("a woken sandbox still keeps %d places, %d MiB", places, mem)
			}
		})
	}
}

// A refill keeps a local sandbox's room too: a ready clone in that room would hand it to the next create, which takes
// a ready clone with no room of its own, and the local sandbox's wake would find none (review of #1213, issue 746).
func TestARefillNeverTakesALocalSandboxsRoom(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 2,
		Ready: map[string]int{"t2": 1}, KeepLocalRoom: true})
	ctx := context.Background()
	id, _ := h.goLocal()
	if got := h.state(id); got != StateLocal {
		t.Fatalf("expected local: %s", got)
	}
	if _, err := h.m.Create(ctx, me, "t2", false); err != nil {
		t.Fatalf("a create beside the local sandbox's room: %v", err)
	}
	h.m.refill(ctx)
	time.Sleep(50 * time.Millisecond)
	if r := h.m.Stats().Ready["t2"]; r != 0 {
		t.Fatalf("the refill made %d ready clones in the local sandbox's place", r)
	}
	if _, err := h.m.Create(ctx, me, "t2", false); err == nil {
		t.Fatal("a create took the local sandbox's place")
	}
	done, woke, err := h.m.Use(ctx, me, id)
	if err != nil || woke.From != StateLocal {
		t.Fatalf("the local sandbox's wake: %v %+v", err, woke)
	}
	done()
}

// A create short only of a place pages no warm sandbox out: a move frees no place for a create while local sandboxes
// keep theirs (review of #1213).
func TestACreateShortOfAPlaceMovesNoWarmSandbox(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 2,
		KeepLocalRoom: true})
	ctx := context.Background()
	id1, c1 := h.create()
	c1.sid = id1
	id2, c2 := h.create()
	c2.sid = id2
	h.warmUp(id1, c1)
	h.warmUp(id2, c2)
	if _, err := h.m.Create(ctx, me, "t2", false); err == nil {
		t.Fatal("a third create on a two-place host")
	}
	if s1, s2 := h.state(id1), h.state(id2); s1 != StateWarm || s2 != StateWarm {
		t.Fatalf("a refused create paged warm sandboxes out: %s, %s", s1, s2)
	}
}

// A paused sandbox's credit (the memory it no longer counts while paused) is kept for its resume, as a local
// sandbox's room is kept for its wake: creates never fill it, so every paused sandbox resumes, and wakes, on a full
// host (issue 1241, from #1213's review).
func TestAPausedSandboxsCreditIsKeptForItsResume(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour, Max: 8,
		KeepLocalRoom: true, Sizes: map[string]Size{"t2": {VCPUs: 1, MemMiB: 1024}}})
	h.m.o.MemCapMiB = 3 * h.m.memOf("t2")
	ctx := context.Background()
	ids := make([]string, 2)
	for i := range ids {
		id, c := h.create()
		c.sid = id
		c.held.Store(100) // a paused VM holding 100 MiB: the rest of its size is its credit
		h.warmUp(id, c)
		ids[i] = id
	}
	h.m.mu.Lock()
	credit := h.m.creditKept
	h.m.mu.Unlock()
	if credit <= 0 {
		t.Fatalf("the paused sandboxes hold no credit (%d MiB): the test needs some", credit)
	}
	// Two paused sandboxes keep their full size between them: one more create fits, a second would take their credit.
	if _, err := h.m.Create(ctx, me, "t2", false); err != nil {
		t.Fatalf("a create beside the paused sandboxes' kept memory: %v", err)
	}
	if _, err := h.m.Create(ctx, me, "t2", false); err == nil {
		t.Fatal("a create took a paused sandbox's credit")
	}
	for _, id := range ids {
		done, _, err := h.m.Use(ctx, me, id)
		if err != nil {
			t.Fatalf("paused sandbox %s on a host its creates filled: %v", id, err)
		}
		done()
	}
	h.m.mu.Lock()
	defer h.m.mu.Unlock()
	if h.m.creditKept != 0 {
		t.Fatalf("resumed sandboxes still keep %d MiB of credit", h.m.creditKept)
	}
}

// A sandbox paused through the API keeps its room on the host only for PausedRoomFor once it is local, and only while
// its sole whole copy is this host's: past the window, with the store holding it as it is, creates may take the room,
// and its resume answers a full host (which the controller turns into a move from the store) rather than wait for it
// (issue 1352: six paused sandboxes held an m8i.2xlarge's every vCPU, and creates spilled to the relay).
func TestAPausedSandboxsRoomIsGivenBackPastItsWindowWhenTheStoreHoldsIt(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 2,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute, ResumeWait: 50 * time.Millisecond})
	ctx := context.Background()
	id, c := h.create()
	c.sid = id
	if err := h.m.Pause(ctx, me, id); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(61 * time.Second)
	h.step()
	if c.locals.Load() != 1 {
		t.Fatalf("a paused sandbox past LocalAfter went local %d times, want once", c.locals.Load())
	}
	// Its room is kept: one create fits beside it, a second does not.
	if _, err := h.m.Create(ctx, me, "t2", false); err != nil {
		t.Fatalf("a create beside the paused sandbox's room: %v", err)
	}
	if _, err := h.m.Create(ctx, me, "t2", false); err == nil {
		t.Fatal("a create took the paused sandbox's room within its window")
	}
	held := func() bool { return true }
	var asked []Info
	current := func(i Info) bool { asked = append(asked, i); return held() }
	if n := h.m.ReleasePausedRoom(current); n != 0 {
		t.Fatalf("released %d within the window", n)
	}
	h.now = h.now.Add(10 * time.Minute)
	held = func() bool { return false }
	if n := h.m.ReleasePausedRoom(current); n != 0 {
		t.Fatalf("released %d whose stored copy is not current", n)
	}
	if len(asked) != 1 || asked[0].ID != id || !asked[0].Paused || !asked[0].OnDisk {
		t.Fatalf("the store was asked about %+v, want the paused, local %s", asked, id)
	}
	held = func() bool { return true }
	if n := h.m.ReleasePausedRoom(current); n != 1 {
		t.Fatalf("released %d past the window with the store holding it, want 1", n)
	}
	if n := h.m.ReleasePausedRoom(current); n != 0 {
		t.Fatalf("released %d again", n)
	}
	// The room is the creates' now, and the paused sandbox's resume finds none: a full host, the sandbox intact.
	other, err := h.m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatalf("a create in the released room: %v", err)
	}
	if err := h.m.Resume(ctx, me, id); !errors.Is(err, ErrFull) && !errors.Is(err, ErrHostFull) {
		t.Fatalf("a resume with its room given back on a full host = %v, want a full host", err)
	}
	if got := h.state(id); got != StatePaused || c.wakes.Load() != 0 {
		t.Fatalf("a refused resume left the sandbox %s after %d wakes, want paused and local", got, c.wakes.Load())
	}
	// With room again it resumes here, and going local again keeps its room afresh.
	if err := h.m.Destroy(me, other.ID); err != nil {
		t.Fatal(err)
	}
	if err := h.m.Resume(ctx, me, id); err != nil {
		t.Fatalf("a resume with room free: %v", err)
	}
	if err := h.m.Pause(ctx, me, id); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(61 * time.Second)
	h.step()
	h.m.mu.Lock()
	places, _, _ := h.m.localReserveLocked()
	h.m.mu.Unlock()
	if c.locals.Load() != 2 || places != 1 {
		t.Fatalf("paused and local again (%d moves): %d places kept, want its room kept afresh", c.locals.Load(), places)
	}
}

// pausedLocal makes a sandbox, pauses it through the API and pages it out.
func (h *idleHarness) pausedLocal() (string, *idleClone) {
	h.t.Helper()
	id, c := h.create()
	c.sid = id
	if err := h.m.Pause(context.Background(), me, id); err != nil {
		h.t.Fatal(err)
	}
	h.now = h.now.Add(61 * time.Second)
	h.step()
	if c.locals.Load() == 0 {
		h.t.Fatalf("%s did not go local", id)
	}
	return id, c
}

// A sandbox whose room was given back takes room as a create does when it resumes: it never takes the room another
// paused sandbox still holds, whose resume must find it (review of #1356).
func TestAReleasedResumeLeavesOtherPausedSandboxesTheirRoom(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 3,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute, ResumeWait: 50 * time.Millisecond})
	ctx := context.Background()
	a, _ := h.pausedLocal()
	b, _ := h.pausedLocal()
	if _, err := h.m.Create(ctx, me, "t2", false); err != nil {
		t.Fatalf("a create beside two paused sandboxes' room: %v", err)
	}
	h.now = h.now.Add(10 * time.Minute)
	if n := h.m.ReleasePausedRoom(func(i Info) bool { return i.ID == a }); n != 1 {
		t.Fatalf("released %d, want a's room only", n)
	}
	if _, err := h.m.Create(ctx, me, "t2", false); err != nil {
		t.Fatalf("a create in a's released room: %v", err)
	}
	if err := h.m.Resume(ctx, me, a); !errors.Is(err, ErrFull) && !errors.Is(err, ErrHostFull) {
		t.Fatalf("a's resume took b's kept room: %v, want a full host", err)
	}
	if err := h.m.Resume(ctx, me, b); err != nil {
		t.Fatalf("b's resume in its kept room: %v", err)
	}
}

// A sandbox paused by its lease keeps its room whatever its pause's age (a lease resume never moves), and a release is
// made only for the paged-out state the store was asked about (review of #1356).
func TestALeasePausedOrChangedSandboxKeepsItsRoom(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute})
	id, _ := h.pausedLocal()
	s, _ := h.m.get(me, id)
	h.now = h.now.Add(10 * time.Minute)
	s.mu.Lock()
	s.leasePaused = true
	s.mu.Unlock()
	if n := h.m.ReleasePausedRoom(func(Info) bool { return true }); n != 0 {
		t.Fatalf("released %d lease-paused", n)
	}
	s.mu.Lock()
	s.leasePaused = false
	s.mu.Unlock()
	// A newer checkpoint between the store's answer and the release: the answer was about another state.
	changed := func(Info) bool {
		s.mu.Lock()
		s.checkpointN++
		s.mu.Unlock()
		return true
	}
	if n := h.m.ReleasePausedRoom(changed); n != 0 {
		t.Fatalf("released %d whose state changed after the store was asked", n)
	}
	if n := h.m.ReleasePausedRoom(func(Info) bool { return true }); n != 1 {
		t.Fatalf("released %d, want 1", n)
	}
}

// A released wake's admission reads whether it keeps the others' room under the manager's lock: moves to local and
// releases write the holds meanwhile (review of #1356: read after the admission's unlock, it raced them, which -race
// reports and Go may end the daemon for).
func TestAReleasedWakesAdmissionReadsTheHoldsUnderTheLock(t *testing.T) {
	// Memory binds, not places: the admission then makes room, past the lock's release, where it read the holds.
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 8,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute, ResumeWait: time.Millisecond})
	h.m.o.MemCapMiB = 3*h.m.memOf("t2") + 1
	ctx := context.Background()
	a, _ := h.pausedLocal()
	h.pausedLocal()
	h.now = h.now.Add(10 * time.Minute)
	if n := h.m.ReleasePausedRoom(func(i Info) bool { return i.ID == a }); n != 1 {
		t.Fatalf("released %d, want 1", n)
	}
	for range 2 {
		if _, err := h.m.Create(ctx, me, "t2", false); err != nil {
			t.Fatal(err)
		}
	}
	// Holds written under the lock while the resume's admission makes room, as moves to local write them.
	stop := make(chan struct{})
	done := make(chan struct{})
	other := &sandbox{id: "h1-other"}
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			h.m.mu.Lock()
			h.m.localHeld[other] = localHold{vcpus: 1}
			delete(h.m.localHeld, other)
			h.m.mu.Unlock()
		}
	}()
	// Each refused resume crosses the admission's unlocked stretch once: many of them meet the writer there.
	for range 2000 {
		if err := h.m.Resume(ctx, me, a); !errors.Is(err, ErrFull) && !errors.Is(err, ErrHostFull) {
			close(stop)
			<-done
			t.Fatalf("a's resume on a host its creates filled: %v, want a full host", err)
		}
	}
	close(stop)
	<-done
}

// A warm pause keeps the guest's page cache (design audit #2, Dec 15 2026): the host asks for no cache drop and no
// compaction, only the free 2 MiB blocks back (order 9), so the first call after an idle period does not re-read the
// app's working set from disk.
func TestAWarmPauseKeepsTheGuestsPageCache(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if got := h.state(id); got != StateWarm {
		t.Fatalf("after idleSeconds: %s", got)
	}
	got := c.guest.ReclaimArgs()
	if len(got) != 1 {
		t.Fatalf("sys.reclaim sent %d times, want 1: %q", len(got), got)
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(got[0]), &args); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"dropCaches": "none", "compact": false, "reportOrder": float64(9), "pauseDeadlines": true}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("sys.reclaim args %v, want %v", args, want)
	}
}

// A host that never idles (the daemon's default, design audit #1) keeps an idle sandbox running until its timeout or
// an explicit pause: it watches the guest's reports only for the workload's timers and never pauses it on its own.
func TestAHostThatNeverIdlesKeepsAnIdleSandboxRunning(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: -1, LocalAfter: 30 * time.Second})
	id, c := h.create() // the host still subscribes to the guest's idle reports, for its timers
	c.sid = id
	h.idle(c, nil)
	for range 5 {
		h.now = h.now.Add(10 * time.Minute)
		h.step()
	}
	if got := h.state(id); got != StateActive || c.pauses.Load() != 0 {
		t.Fatalf("after 50 idle minutes: %s, %d pauses", got, c.pauses.Load())
	}
	if n := len(c.guest.ReclaimArgs()); n != 0 {
		t.Fatalf("sys.reclaim sent %d times", n)
	}
	// An explicit pause still pauses it, and a resume runs it again.
	if err := h.m.Pause(context.Background(), me, id); err != nil {
		t.Fatal(err)
	}
	if got := h.state(id); got != StatePaused {
		t.Fatalf("after an explicit pause: %s", got)
	}
	if err := h.m.Resume(context.Background(), me, id); err != nil {
		t.Fatal(err)
	}
	if got := h.state(id); got != StateActive {
		t.Fatalf("after resume: %s", got)
	}
}

// A host restart takes running sandboxes off their VMs (closeAll). A sandbox on a host that never idles still has its
// workload's next timer saved (the host watches the guest's reports for it), so after the restart it wakes at that
// timer without a call, as an idling host's sandboxes do (review P1 on #2013). An owner-paused one stays paused.
func TestARestartWakesANeverIdleSandboxAtItsWorkloadsTimer(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: -1, LocalAfter: 30 * time.Second})
	running, c := h.create()
	c.sid = running
	paused, p := h.create()
	p.sid = paused
	_ = h.m.Expire(me, running, h.now.Add(time.Hour))
	_ = h.m.Expire(me, paused, h.now.Add(time.Hour))
	next := h.now.Add(120 * time.Second)
	h.idle(c, &next)
	if err := h.m.Pause(context.Background(), me, paused); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(10 * time.Second)
	// The daemon stops: both go to disk.
	h.m.closeAll()

	h2 := newIdleHarness(t, root, Options{Idle: -1, LocalAfter: 30 * time.Second})
	h2.now = h.now
	if n := h2.m.Recover(); n != 2 {
		t.Fatalf("%d sandboxes recovered", n)
	}
	h2.now = h.now.Add(50 * time.Second)
	h2.step()
	if got := h2.state(running); got != StateLocal {
		t.Fatalf("before its timer: %s", got)
	}
	// No call: its workload's timer wakes it.
	h2.now = next
	h2.step()
	if got := h2.state(running); got != StateActive {
		t.Fatalf("at its timer: %s", got)
	}
	if got := h2.state(paused); got != StatePaused {
		t.Fatalf("paused sandbox after the restart: %s", got)
	}
}
