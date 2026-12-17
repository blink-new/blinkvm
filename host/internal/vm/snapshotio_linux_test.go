//go:build linux

package vm

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/jail"
)

// A guest that makes the host checkpoint or wake it in a loop gets no more raised time than its budgets: 60 s per VM
// and 300 s per owner in any rolling hour, and at most 2 raised at once on the host. Past any of them, take is false
// (the snapshot I/O runs under the guest's cap), and the time comes back as the hour rolls on.
func TestRaiseBudgets(t *testing.T) {
	a, err := LoadRaiseBudgets("", 2)
	if err != nil {
		t.Fatal(err)
	}
	vm := func(id, owner string) *RaiseBudget {
		return &RaiseBudget{VM: id, Owner: owner, PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	}
	t0 := time.Unix(1_800_000_000, 0)
	b := vm("sb-1", "owner:1")
	for i := 0; i < 59; i++ {
		at := t0.Add(time.Duration(i) * time.Second)
		if !b.take(at) {
			t.Fatalf("refused at %d s used", i)
		}
		b.give(at, time.Second)
	}
	if !b.take(t0.Add(59 * time.Second)) {
		t.Fatal("refused with 1 s left")
	}
	b.give(t0.Add(59*time.Second), 2*time.Second)
	if b.take(t0.Add(70 * time.Second)) {
		t.Fatal("allowed past the VM's budget")
	}
	// Rolling, not a fixed window: 30 minutes on, the first 30 s of raises are still within the hour.
	if b.take(t0.Add(30 * time.Minute)) {
		t.Fatal("a fixed window refilled the budget")
	}
	if !b.take(t0.Add(time.Hour + 30*time.Second)) {
		t.Fatal("the raises older than an hour still count")
	}
	b.give(t0.Add(time.Hour+30*time.Second), 0)

	// The owner's budget: five more VMs of owner 2 take 60 s each; a sixth is refused though its own budget is full.
	for i := 0; i < 5; i++ {
		v := vm("o2-"+string(rune('a'+i)), "owner:2")
		if !v.take(t0) {
			t.Fatalf("owner 2's VM %d refused", i)
		}
		v.give(t0, time.Minute)
	}
	if vm("o2-f", "owner:2").take(t0.Add(5 * time.Minute)) {
		t.Fatal("allowed past the owner's budget")
	}
	if !vm("o3-a", "owner:3").take(t0.Add(5 * time.Minute)) {
		t.Fatal("another owner was refused")
	}

	// At most 2 at once on the host, across owners; one ending frees a place.
	x, y := vm("o4-a", "owner:4"), vm("o5-a", "owner:5")
	if !x.take(t0) { // o3-a holds the first place
		t.Fatal("the second raise at once refused")
	}
	if y.take(t0) {
		t.Fatal("a third raise at once allowed")
	}
	x.give(t0, time.Second)
	if !y.take(t0) {
		t.Fatal("an ended raise did not free its place")
	}

	var none *RaiseBudget
	if !none.take(t0) {
		t.Fatal("no budget refuses")
	}
}

// The counts outlive the daemon: a restart reads them back and does not refill a budget; counts it cannot read leave
// every budget spent for an hour, never full.
func TestRaiseBudgetsSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, raiseBudgetsFile)
	a, err := LoadRaiseBudgets(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	b := &RaiseBudget{VM: "sb-1", Owner: "owner:1", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	if !b.take(now) {
		t.Fatal("refused")
	}
	b.give(now, 61*time.Second)
	a.flush() // take and give save beside the caller; this waits for them
	a2, err := LoadRaiseBudgets(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	b.all = a2
	if b.take(now.Add(time.Second)) {
		t.Fatal("a restart refilled the VM's budget")
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	a3, err := LoadRaiseBudgets(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	c := &RaiseBudget{VM: "sb-new", Owner: "owner:9", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a3}
	if c.take(time.Now()) {
		t.Fatal("unreadable counts refilled a budget")
	}
}

// One owner holds at most one of the host's raised places, so it cannot make every other owner's checkpoints and
// wakes run under the guest's cap.
func TestOneRaisedPlacePerOwner(t *testing.T) {
	a, _ := LoadRaiseBudgets("", 2)
	vm := func(id, owner string) *RaiseBudget {
		return &RaiseBudget{VM: owner + "/" + id, Owner: owner, PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	}
	now := time.Now()
	if !vm("a", "owner:1").take(now) {
		t.Fatal("the first raise refused")
	}
	if vm("b", "owner:1").take(now) {
		t.Fatal("one owner took both places")
	}
	if !vm("c", "owner:2").take(now) {
		t.Fatal("another owner was refused the second place")
	}
}

// A raise is charged provisionally when it starts (persisted asynchronously via saveSoonLocked); its end replaces
// that charge with its real length, and flush persists both durably.
func TestARaiseIsChargedAtItsStartAndSavedAtItsEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), raiseBudgetsFile)
	a, _ := LoadRaiseBudgets(path, 2)
	b := &RaiseBudget{VM: "owner:1/sb", Owner: "owner:1", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	at := time.Now()
	if !b.take(at) {
		t.Fatal("refused")
	}
	a.flush()
	crashed, _ := LoadRaiseBudgets(path, 2)
	if got := crashed.used(b.VM, at.Add(time.Millisecond), time.Hour); got < provisional-time.Millisecond {
		t.Fatalf("a raise under way counts %s after a crash, want its provisional %s", got, provisional)
	}
	b.give(at, 42*time.Second)
	a.flush()
	after, _ := LoadRaiseBudgets(path, 2)
	if got := after.used(b.VM, at.Add(42*time.Second), time.Hour); got != 42*time.Second {
		t.Fatalf("an ended raise counts %s after a restart, want 42s", got)
	}
	if got := after.used(b.Owner, at.Add(42*time.Second), time.Hour); got != 42*time.Second {
		t.Fatalf("the owner counts %s, want 42s", got)
	}
}

// testRaiser is a jailed VM with caps whose cgroup is a plain folder, for raiseIO without root.
func testRaiser(t *testing.T, cgroup string, b *RaiseBudget) *Instance {
	t.Helper()
	return &Instance{ID: "vm", Jail: &jail.Jail{Cgroup: cgroup}, iso: &Isolation{IODev: "8:0",
		SnapshotIO: jail.IOLimit{RBps: 4 << 30, WBps: 4 << 30, RIOps: 200000, WIOps: 200000}, GuestIO: jail.GP3, Raise: b}}
}

// A raise happens only while the VMM reports its vCPUs paused; while it runs, the cap stays the guest's.
func TestARaiseNeedsTheVMMPaused(t *testing.T) {
	a, _ := LoadRaiseBudgets("", 2)
	cg := t.TempDir()
	// A cgroup's io.max exists; a plain folder's must be made, readable, since the write creates it with no mode bits.
	if err := os.WriteFile(filepath.Join(cg, "io.max"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	in := testRaiser(t, cg, &RaiseBudget{VM: "o/vm", Owner: "o", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a})
	state := "Running"
	prev := vmmState
	vmmState = func(*Instance) (string, error) { return state, nil }
	defer func() { vmmState = prev }()
	if in.raiseIO() {
		t.Fatal("raised while the VMM reports its vCPUs running")
	}
	if b, _ := os.ReadFile(filepath.Join(cg, "io.max")); len(b) != 0 {
		t.Fatalf("io.max written while running: %q", b)
	}
	state = "Paused"
	if !in.raiseIO() {
		t.Fatal("not raised while paused")
	}
	if b, _ := os.ReadFile(filepath.Join(cg, "io.max")); string(b) != in.iso.SnapshotIO.Line("8:0") {
		t.Fatalf("io.max %q", b)
	}
}

// A raise whose cap cannot be written gives its place, and its owner's, back at once.
func TestAFailedRaiseGivesItsPlaceBack(t *testing.T) {
	a, _ := LoadRaiseBudgets("", 2)
	b := &RaiseBudget{VM: "o/vm", Owner: "o", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	prev := vmmState
	vmmState = func(*Instance) (string, error) { return "Paused", nil }
	defer func() { vmmState = prev }()
	if testRaiser(t, filepath.Join(t.TempDir(), "gone"), b).raiseIO() {
		t.Fatal("raised with a cap that cannot be written")
	}
	other := &RaiseBudget{VM: "o/vm2", Owner: "o", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	if !other.take(time.Now()) {
		t.Fatal("the failed raise kept its owner's place")
	}
}

// The owner's ceiling is written under the lock that counts its VMs.
func TestTheCeilingIsWrittenUnderTheLock(t *testing.T) {
	h := &SharedHost{running: map[int]int{}}
	outside := false
	prev := domainIOMax
	domainIOMax = func(jail.Config, int, string, jail.IOLimit) error {
		if h.mu.TryLock() {
			h.mu.Unlock()
			outside = true
		}
		return nil
	}
	defer func() { domainIOMax = prev }()
	if err := h.ceiling(7, "8:0", +1); err != nil {
		t.Fatal(err)
	}
	h.leave(7, "8:0")
	if outside || h.running[7] != 0 {
		t.Fatalf("written outside the lock %v, count %d", outside, h.running[7])
	}
}

// A cap that cannot be put back holds the VM frozen through its cgroup, whether the kernel finished the freeze in time
// or not, and keeps its raised place. Once the cap is the guest's again the VM is thawed, its place is free, and the
// time it was held is charged to it and to its owner.
func TestACapThatCannotBePutBackHoldsTheVMFrozenUntilItIs(t *testing.T) {
	for _, tc := range []struct{ name, events string }{
		{"frozen in time", "populated 1\nfrozen 1\n"},
		{"freeze not finished", "populated 1\nfrozen 0\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, _ := LoadRaiseBudgets("", 1)
			budget := func(vm, owner string) *RaiseBudget {
				return &RaiseBudget{VM: owner + "/" + vm, Owner: owner, PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
			}
			cg := t.TempDir()
			// A cgroup's control files exist already; a plain folder's are made here, readable.
			for name, content := range map[string]string{"cgroup.freeze": "0", "cgroup.events": tc.events} {
				if err := os.WriteFile(filepath.Join(cg, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			state := func() string {
				b, _ := os.ReadFile(filepath.Join(cg, "cgroup.freeze"))
				return string(b)
			}
			// The guest's cap cannot be written while io.max is a folder.
			if err := os.Mkdir(filepath.Join(cg, "io.max"), 0o700); err != nil {
				t.Fatal(err)
			}
			in := testRaiser(t, cg, budget("vm", "o"))
			told := make(chan bool, 2)
			in.iso.OnRaisedPast = func(_ string, raised bool) { told <- raised }
			in.capStuck.Store(true) // as restoreIO leaves it
			in.lowerLater(errors.New("io.max refused"), true)
			if !<-told || state() != "1" {
				t.Fatalf("not held frozen: cgroup.freeze %q", state())
			}
			if budget("vm2", "p").take(time.Now()) {
				t.Fatal("the held VM's raised place was given to another owner")
			}
			if err := os.Remove(filepath.Join(cg, "io.max")); err != nil {
				t.Fatal(err)
			}
			select {
			case raised := <-told:
				if raised {
					t.Fatal("told raised twice")
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the cap was never put back")
			}
			if fi, err := os.Stat(filepath.Join(cg, "io.max")); err != nil || !fi.Mode().IsRegular() {
				t.Fatalf("the guest's cap was not written: %v", err)
			}
			if state() != "0" {
				t.Fatalf("not thawed once the cap was the guest's: cgroup.freeze %q", state())
			}
			if in.capStuck.Load() {
				t.Fatal("still marked stuck")
			}
			now := time.Now()
			if vm, owner := a.used("o/vm", now, time.Hour), a.used("o", now, time.Hour); vm <= 0 || owner <= 0 {
				t.Fatalf("the held time was not charged: VM %s, owner %s", vm, owner)
			}
			if !budget("vm2", "p").take(now) {
				t.Fatal("the place was not freed")
			}
		})
	}
}

// lateVMM is a VMM API whose first resume waits for release, as a slow one does.
type lateVMM struct {
	mu      sync.Mutex
	state   string
	resumes int
	started chan struct{}
	release chan struct{}
}

func (f *lateVMM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == "PATCH" && r.URL.Path == "/vm":
		var body struct {
			State string `json:"state"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		f.mu.Lock()
		first := false
		if body.State == "Resumed" {
			f.resumes++
			first = f.resumes == 1
		}
		f.mu.Unlock()
		if first {
			close(f.started)
			<-f.release
		}
		f.mu.Lock()
		f.state = body.State
		f.mu.Unlock()
		w.WriteHeader(204)
	case r.Method == "GET" && r.URL.Path == "/":
		f.mu.Lock()
		defer f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"state": f.state})
	default:
		http.Error(w, "no", 404)
	}
}

// A pause that comes while a late cap-lower resumes the VM it held waits for that resume, and the VM ends paused: the
// late resume never undoes it (issue 572).
func TestALateResumeNeverUndoesAPause(t *testing.T) {
	dir, err := os.MkdirTemp("", "vmm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "api.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &lateVMM{state: "Running", started: make(chan struct{}), release: make(chan struct{})}
	srv := &http.Server{Handler: f}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	a, _ := LoadRaiseBudgets("", 1)
	cg := t.TempDir()
	// The cgroup cannot be frozen here (cgroup.freeze is a folder), so the VM is held by its VMM's pause; the guest's
	// cap cannot be written while io.max is a folder.
	for _, d := range []string{"cgroup.freeze", "io.max"} {
		if err := os.Mkdir(filepath.Join(cg, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	in := testRaiser(t, cg, &RaiseBudget{VM: "o/vm", Owner: "o", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a})
	in.Proc = fc.Attach(sock)
	told := make(chan bool, 2)
	in.iso.OnRaisedPast = func(_ string, raised bool) { told <- raised }
	in.capStuck.Store(true)
	in.lowerLater(errors.New("io.max refused"), true)
	if !<-told {
		t.Fatal("not told raised")
	}
	if err := os.Remove(filepath.Join(cg, "io.max")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.started:
	case <-time.After(20 * time.Second):
		t.Fatal("the late lower never resumed the VM it held")
	}
	paused := make(chan error, 1)
	go func() { paused <- in.Pause(context.Background()) }()
	time.Sleep(300 * time.Millisecond) // time for a pause that does not wait to reach the VMM
	close(f.release)
	if err := <-paused; err != nil {
		t.Fatal(err)
	}
	if raised := <-told; raised {
		t.Fatal("told raised twice")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.state != "Paused" {
		t.Fatalf("the VM is %s after its owner's pause; the late resume undid the pause", f.state)
	}
}

func TestTakeWaitRespectsStrictCapsAndWakesOnGive(t *testing.T) {
	a, err := LoadRaiseBudgets("", 2)
	if err != nil {
		t.Fatal(err)
	}
	vmA := &RaiseBudget{VM: "owner:1/a", Owner: "owner:1", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	vmB := &RaiseBudget{VM: "owner:1/b", Owner: "owner:1", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}

	okA, atA := vmA.takeWait(context.Background(), 50*time.Millisecond)
	if !okA {
		t.Fatal("vmA failed to claim raise slot")
	}

	type res struct {
		ok bool
		at time.Time
	}
	ch := make(chan res, 1)
	go func() {
		okB, atB := vmB.takeWait(context.Background(), 300*time.Millisecond)
		ch <- res{ok: okB, at: atB}
	}()

	// While vmA holds the slot, vmB must wait (strict 1-per-owner cap).
	select {
	case r := <-ch:
		t.Fatalf("vmB returned early while vmA held owner slot: %+v", r)
	case <-time.After(25 * time.Millisecond):
	}
	a.mu.Lock()
	oCount, rCount := a.owners["owner:1"], a.running
	a.mu.Unlock()
	if oCount != 1 || rCount != 1 {
		t.Fatalf("unexpected concurrency counts: owners=%d running=%d", oCount, rCount)
	}

	// Releasing vmA wakes vmB immediately and replaces vmA's provisional 1 s charge with its real 40 ms duration.
	vmA.give(atA, 40*time.Millisecond)
	got := <-ch
	if !got.ok {
		t.Fatal("vmB did not acquire slot after vmA gave it back")
	}
	vmB.give(got.at, 30*time.Millisecond)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.running != 0 || a.owners["owner:1"] != 0 {
		t.Fatalf("expected 0 active raises, got running=%d owners=%d", a.running, a.owners["owner:1"])
	}
	if used := a.used("owner:1", time.Now().Add(time.Second), time.Hour); used != 70*time.Millisecond {
		t.Fatalf("owner used = %s, want 70ms (no provisional double-charge)", used)
	}
}

func TestTakeWaitFailsImmediatelyWhenHourlyBudgetSpent(t *testing.T) {
	a, err := LoadRaiseBudgets("", 2)
	if err != nil {
		t.Fatal(err)
	}
	b := &RaiseBudget{VM: "owner:1/spent", Owner: "owner:1", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	now := time.Now()
	if !b.take(now) {
		t.Fatal("initial take failed")
	}
	b.give(now, time.Minute)

	t0 := time.Now()
	if ok, _ := b.takeWait(context.Background(), 500*time.Millisecond); ok {
		t.Fatal("takeWait allowed past spent PerVM budget")
	}
	if d := time.Since(t0); d > 50*time.Millisecond {
		t.Fatalf("takeWait waited %s on exhausted hourly budget; want immediate false", d)
	}
}

func TestSaveSoonCoalescesAndFlushesLatestState(t *testing.T) {
	path := filepath.Join(t.TempDir(), raiseBudgetsFile)
	a, err := LoadRaiseBudgets(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	b := &RaiseBudget{VM: "owner:1/burst", Owner: "owner:1", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	t0 := time.Now()
	for i := 0; i < 20; i++ {
		at := t0.Add(time.Duration(i) * time.Millisecond)
		if !b.take(at) {
			t.Fatalf("burst take %d refused", i)
		}
		b.give(at, 50*time.Millisecond)
	}
	a.flush()
	reloaded, err := LoadRaiseBudgets(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	if used := reloaded.used(b.VM, t0.Add(time.Second), time.Hour); used != time.Second {
		t.Fatalf("reloaded used = %s, want 1s (20 x 50ms)", used)
	}
}

func TestTakeWaitHostCapTimeoutCancelAndZeroWait(t *testing.T) {
	a, err := LoadRaiseBudgets("", 2)
	if err != nil {
		t.Fatal(err)
	}
	o1 := &RaiseBudget{VM: "o1/a", Owner: "o1", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	o2 := &RaiseBudget{VM: "o2/a", Owner: "o2", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	o3 := &RaiseBudget{VM: "o3/a", Owner: "o3", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}

	ok1, at1 := o1.takeWait(context.Background(), 50*time.Millisecond)
	ok2, at2 := o2.takeWait(context.Background(), 50*time.Millisecond)
	if !ok1 || !ok2 {
		t.Fatal("initial host slots failed")
	}

	// Negative/zero wait fails immediately without blocking.
	t0 := time.Now()
	if ok, _ := o3.takeWait(context.Background(), -1); ok {
		t.Fatal("negative wait allowed 3rd concurrent raise")
	}
	if time.Since(t0) > 20*time.Millisecond {
		t.Fatalf("negative wait blocked for %s", time.Since(t0))
	}

	// Canceled context fails immediately even when a slot would become free.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ok, _ := o3.takeWait(cctx, 200*time.Millisecond); ok {
		t.Fatal("canceled ctx claimed a raise slot")
	}

	// Timeout returns false when both host slots stay busy.
	if ok, _ := o3.takeWait(context.Background(), 30*time.Millisecond); ok {
		t.Fatal("takeWait succeeded despite full host cap")
	}

	// Waiting across distinct owners wakes as soon as one of the two host slots frees.
	done := make(chan bool, 1)
	go func() {
		ok, at := o3.takeWait(context.Background(), 300*time.Millisecond)
		if ok {
			o3.give(at, 10*time.Millisecond)
		}
		done <- ok
	}()
	time.Sleep(20 * time.Millisecond)
	o1.give(at1, 20*time.Millisecond)
	if !<-done {
		t.Fatal("o3 did not wake after host slot freed")
	}
	o2.give(at2, 20*time.Millisecond)
}

func TestEndWindowBeforeOpenWindowNeverDoubleGives(t *testing.T) {
	a, err := LoadRaiseBudgets("", 2)
	if err != nil {
		t.Fatal(err)
	}
	b := &RaiseBudget{VM: "o1/vm", Owner: "o1", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	other := &RaiseBudget{VM: "o2/vm", Owner: "o2", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	ok, at := b.takeWait(context.Background(), 50*time.Millisecond)
	if !ok {
		t.Fatal("takeWait failed")
	}
	okOther, atOther := other.takeWait(context.Background(), 50*time.Millisecond)
	if !okOther {
		t.Fatal("other takeWait failed")
	}
	cg := t.TempDir()
	in := testRaiser(t, cg, b)
	in.raisedAt = at
	in.winOpen = true
	in.pendingWindow = 50 * time.Millisecond

	// Closing the window before openWindow/resumeVM runs must clear pendingWindow and keep openWindow a no-op.
	in.EndWakeWindow()
	in.openWindow(50 * time.Millisecond)
	in.EndWakeWindow()
	time.Sleep(80 * time.Millisecond)

	a.mu.Lock()
	running, o1Count, o2Count := a.running, a.owners["o1"], a.owners["o2"]
	a.mu.Unlock()
	if running != 1 || o1Count != 0 || o2Count != 1 {
		t.Fatalf("double give corrupted counts: running=%d o1=%d o2=%d", running, o1Count, o2Count)
	}
	other.give(atOther, 10*time.Millisecond)
}

func TestRestoreIOFailureKeepsSlotHeldAtomically(t *testing.T) {
	a, err := LoadRaiseBudgets("", 1)
	if err != nil {
		t.Fatal(err)
	}
	b := &RaiseBudget{VM: "o1/vm", Owner: "o1", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	other := &RaiseBudget{VM: "o2/vm", Owner: "o2", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a}
	ok, at := b.takeWait(context.Background(), 50*time.Millisecond)
	if !ok {
		t.Fatal("takeWait failed")
	}
	cg := t.TempDir()
	// Make io.max a directory so SetIOMax fails cleanly.
	if err := os.Mkdir(filepath.Join(cg, "io.max"), 0o700); err != nil {
		t.Fatal(err)
	}
	in := testRaiser(t, cg, b)
	in.raisedAt = at

	// Start a waiter on the single host slot; restoreIO failure must NEVER wake it or drop running below 1.
	waitRes := make(chan bool, 1)
	go func() {
		got, gotAt := other.takeWait(context.Background(), 80*time.Millisecond)
		if got {
			other.give(gotAt, 0)
		}
		waitRes <- got
	}()
	time.Sleep(15 * time.Millisecond)
	if _, err := in.restoreIO(); err == nil {
		t.Fatal("expected restoreIO to fail when io.max is a directory")
	}
	if <-waitRes {
		t.Fatal("waiter slipped into slot gap after restoreIO failure")
	}
	a.mu.Lock()
	running, o1Count := a.running, a.owners["o1"]
	a.mu.Unlock()
	if running != 1 || o1Count != 1 {
		t.Fatalf("expected slot held after restoreIO failure, got running=%d o1=%d", running, o1Count)
	}
	// Handing off to unhold releases the single held slot cleanly.
	b.unhold(time.Now(), 10*time.Millisecond)
	a.mu.Lock()
	running, o1Count = a.running, a.owners["o1"]
	a.mu.Unlock()
	if running != 0 || o1Count != 0 {
		t.Fatalf("expected slot freed after unhold, got running=%d o1=%d", running, o1Count)
	}
}

func TestEnsureDriveLimitCachesConfirmationPerLimit(t *testing.T) {
	dir, err := os.MkdirTemp("", "vmm-dl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "api.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var gets, patches int
	var curRL json.RawMessage
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == "GET" && r.URL.Path == "/vm/config":
			gets++
			drive := map[string]any{"drive_id": "rootfs"}
			if len(curRL) > 0 {
				drive["rate_limiter"] = curRL
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"drives": []map[string]any{drive},
			})
		case r.Method == "PATCH" && r.URL.Path == "/drives/rootfs":
			patches++
			var body struct {
				RateLimiter json.RawMessage `json:"rate_limiter"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			curRL = append([]byte(nil), body.RateLimiter...)
			w.WriteHeader(204)
		default:
			http.Error(w, "not found", 404)
		}
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })

	lim1 := fc.DriveLimit{Bps: 125 << 20, IOps: 3000}
	in := &Instance{
		ID:   "vm-dl",
		Proc: fc.Attach(sock),
		iso:  &Isolation{DriveLimit: lim1},
	}
	ctx := context.Background()
	if err := in.ensureDriveLimit(ctx); err != nil {
		t.Fatalf("first ensureDriveLimit: %v", err)
	}
	mu.Lock()
	g1, p1 := gets, patches
	mu.Unlock()
	if g1 != 2 || p1 != 1 {
		t.Fatalf("first call: gets=%d patches=%d, want 2/1 (initial GET + PATCH + readback GET)", g1, p1)
	}

	// Repeated resumes on the same Instance and DriveLimit skip GET /vm/config entirely.
	for i := 0; i < 3; i++ {
		if err := in.ensureDriveLimit(ctx); err != nil {
			t.Fatalf("cached ensureDriveLimit %d: %v", i, err)
		}
	}
	mu.Lock()
	g2, p2 := gets, patches
	mu.Unlock()
	if g2 != 2 || p2 != 1 {
		t.Fatalf("cached calls issued unexpected RPCs: gets=%d patches=%d, want 2/1", g2, p2)
	}

	// Changing DriveLimit invalidates the cache and re-verifies with the VMM.
	in.iso.DriveLimit = fc.DriveLimit{Bps: 64 << 20, IOps: 1500}
	if err := in.ensureDriveLimit(ctx); err != nil {
		t.Fatalf("updated ensureDriveLimit: %v", err)
	}
	mu.Lock()
	g3, p3 := gets, patches
	mu.Unlock()
	if g3 != 4 || p3 != 2 {
		t.Fatalf("updated limit: gets=%d patches=%d, want 4/2", g3, p3)
	}
}
