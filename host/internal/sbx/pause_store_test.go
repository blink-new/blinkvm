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

// committingStore is a store whose StoreNow commits the checkpoint the manager gave it (Checkpointed) as the bucket's
// head would, once gate lets it (nil: at once). head is what a host that took over the sandbox would wake: the newest
// committed checkpoint, nothing given but not committed.
type committingStore struct {
	*fakeStore
	gate  chan struct{}
	calls atomic.Int32
	// failCopies makes that many next Checkpointed calls fail (a copy that failed); fenced makes StoreNow answer that
	// a newer epoch owns the sandbox.
	failCopies atomic.Int32
	copies     atomic.Int32
	fenced     atomic.Bool
	mu         sync.Mutex
	head       map[string][2]int64
}

func (c *committingStore) Checkpointed(ctx context.Context, ref StoredRef, epoch, gen, n int64, dir string) error {
	c.copies.Add(1)
	if c.failCopies.Load() > 0 {
		c.failCopies.Add(-1)
		return errors.New("copy: no space left on device")
	}
	return c.fakeStore.Checkpointed(ctx, ref, epoch, gen, n, dir)
}

func (c *committingStore) Knows(id string, gen, n int64) bool {
	c.fakeStore.mu.Lock()
	defer c.fakeStore.mu.Unlock()
	for _, g := range c.fakeStore.got {
		if g.ref.ID == id && (g.gen > gen || (g.gen == gen && g.n >= n)) {
			return true
		}
	}
	return false
}

func newCommittingStore() *committingStore {
	return &committingStore{fakeStore: &fakeStore{}, head: map[string][2]int64{}}
}

func (c *committingStore) StoreNow(ctx context.Context, id string, gen, n int64) (PausedCommit, error) {
	c.calls.Add(1)
	if c.fenced.Load() {
		return PausedCommit{}, fmt.Errorf("%w: the head is at epoch 2", ErrPauseFenced)
	}
	if c.gate != nil {
		select {
		case <-c.gate:
		case <-ctx.Done():
			return PausedCommit{}, ctx.Err()
		}
	}
	c.fakeStore.mu.Lock()
	var given *storedCall
	for i := range c.fakeStore.got {
		if g := c.fakeStore.got[i]; g.ref.ID == id && g.gen == gen && g.n == n {
			given = &g
		}
	}
	c.fakeStore.mu.Unlock()
	if given == nil {
		return PausedCommit{}, fmt.Errorf("checkpoint %d-%d of %s was never given", gen, n, id)
	}
	c.mu.Lock()
	c.head[id] = [2]int64{gen, n}
	c.mu.Unlock()
	return PausedCommit{Epoch: given.epoch, Base: given.ref.Base, Bytes: 42,
		Chain: []PausedDelta{{Seq: 1, Key: "state/k", Digest: "d", Bytes: 42, CkGen: gen, CkN: n}}}, nil
}

// headOf is what the bucket holds of id: the checkpoint a host that took over after this host's death would wake.
func (c *committingStore) headOf(id string) ([2]int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, ok := c.head[id]
	return h, ok
}

// pauseRig is a host with the store and prod's idle policy (LocalAfter 30 s, LocalAfterHeadroom 10 min, plenty of
// memory), so an owner-paused sandbox stays in RAM: without the pause's own wait, nothing would reach the bucket before
// LocalAfter.
type pauseRig struct {
	t  *testing.T
	m  *Manager
	st *committingStore
	pc *pausedCheckpointClone
	s  *sandbox
	id string
}

func newPauseRig(t *testing.T, o Options) *pauseRig {
	t.Helper()
	r := &pauseRig{t: t, st: newCommittingStore()}
	rt := &pausedCheckpointRuntime{idleRuntime: &idleRuntime{t: t, root: t.TempDir()}}
	o.Idle, o.LocalAfter, o.LocalAfterHeadroom = 30*time.Second, 30*time.Second, 10*time.Minute
	o.Max, o.MemCapMiB, o.MemReserveMiB = 20, 16384, 2048
	o.MemAvailableMiB = func() int { return 12288 }
	o.Store = r.st
	r.m = New(rt, o, "h1")
	r.id = "h1-00000000000000a1"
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

func (r *pauseRig) state() string {
	for _, i := range r.m.List(me) {
		if i.ID == r.id {
			return i.State
		}
	}
	return "gone"
}

// newest is the sandbox's newest checkpoint (gen, n): the state its pause left.
func (r *pauseRig) newest() [2]int64 {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	return [2]int64{r.s.gen, r.s.checkpointN}
}

// The bucket holds the paused sandbox once its owner's pause is answered: a host that dies right after the answer takes
// nothing with it. On main the pause was answered with nothing on disk and nothing in the bucket (the paused checkpoint
// waited for LocalAfter, 30 s, then an upload round).
func TestAnOwnersPauseIsAnsweredOnlyOnceTheBucketHoldsIt(t *testing.T) {
	ctx := context.Background()
	r := newPauseRig(t, Options{})
	r.st.gate = make(chan struct{})
	var p PausedAnswer
	var perr error
	answered := staysBlocked(t, 100*time.Millisecond, "the pause before the bucket holds it", func() {
		p, perr = r.m.PauseStored(ctx, me, r.id)
	})
	close(r.st.gate)
	<-answered
	if perr != nil {
		t.Fatal(perr)
	}
	head, ok := r.st.headOf(r.id)
	if !ok {
		t.Fatal("the pause was answered while the bucket held nothing of the sandbox")
	}
	if want := r.newest(); head != want {
		t.Fatalf("the bucket holds checkpoint %v when the pause is answered, want the paused one %v", head, want)
	}
	if p.Stored == nil || len(p.Stored.Chain) != 1 || p.Stored.Chain[0].CkN != head[1] {
		t.Fatalf("the answer names chain %+v, want the one the bucket holds", p.Stored)
	}
	if got := r.pc.pausedCks.Load(); got != 1 {
		t.Fatalf("%d paused checkpoints, want 1 (taken at the pause, not at LocalAfter)", got)
	}
}

// Finding 4 (silent rollback): a sandbox paused, resumed, changed and paused again had its second pause answered while
// the bucket still held the first. Its host's death then woke it elsewhere from the first pause, its newer work gone with
// no error. Each pause's answer now comes once the bucket holds that pause.
func TestARepausedSandboxsBucketHoldsItsNewestPauseWhenTheRepauseIsAnswered(t *testing.T) {
	ctx := context.Background()
	r := newPauseRig(t, Options{})
	if err := r.m.Pause(ctx, me, r.id); err != nil {
		t.Fatal(err)
	}
	first, ok := r.st.headOf(r.id)
	if !ok {
		t.Fatal("the bucket holds nothing after the first pause's answer")
	}
	if err := r.m.Resume(ctx, me, r.id); err != nil {
		t.Fatal(err)
	}
	if err := r.m.Pause(ctx, me, r.id); err != nil {
		t.Fatal(err)
	}
	second, _ := r.st.headOf(r.id)
	want := r.newest()
	if second != want || second == first {
		t.Fatalf("after the second pause's answer the bucket holds %v (first pause %v), want the second pause %v: "+
			"a host death now would wake the sandbox as it was at its first pause", second, first, want)
	}
}

// A pause repeated while the first waits for the bucket (a client that timed out and retried) waits for the same upload
// and answers the same chain; a pause repeated after that is answered at once, without another checkpoint or upload.
func TestARepeatedPauseWaitsForTheSameUploadAndAnswersItsChain(t *testing.T) {
	ctx := context.Background()
	r := newPauseRig(t, Options{})
	r.st.gate = make(chan struct{})
	var first PausedAnswer
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		first, _ = r.m.PauseStored(ctx, me, r.id)
	}()
	waitFor(t, func() bool { return r.st.calls.Load() == 1 })
	var second PausedAnswer
	retried := staysBlocked(t, 100*time.Millisecond, "a repeated pause while the upload runs", func() {
		second, _ = r.m.PauseStored(ctx, me, r.id)
	})
	close(r.st.gate)
	<-firstDone
	<-retried
	if first.Stored == nil || second.Stored == nil || first.Stored.Chain[0] != second.Stored.Chain[0] {
		t.Fatalf("the pauses answered chains %+v and %+v, want the same one", first.Stored, second.Stored)
	}
	finishesWithin(t, time.Second, "a third pause", func() {
		third, err := r.m.PauseStored(ctx, me, r.id)
		if err != nil || third.Stored == nil || third.StoreWait != 0 {
			t.Errorf("third pause: %+v, %v; want the held chain at once", third, err)
		}
	})
	if got := r.pc.pausedCks.Load(); got != 1 {
		t.Fatalf("%d paused checkpoints for one pause, want 1", got)
	}
}

// A client that stops waiting (its request ends) leaves no half-paused sandbox: it is paused, its upload goes on, and the
// pause it repeats is answered with the chain once the bucket holds it.
func TestAPauseWhoseClientLeavesStillReachesTheBucket(t *testing.T) {
	r := newPauseRig(t, Options{})
	r.st.gate = make(chan struct{})
	cctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		p, err := r.m.PauseStored(cctx, me, r.id)
		if p.Stored != nil {
			t.Errorf("answered %+v to a client that left before the bucket held it", p.Stored)
		}
		done <- err
	}()
	waitFor(t, func() bool { return r.st.calls.Load() == 1 })
	cancel()
	if err := <-done; !errors.Is(err, ErrPauseNotStored) {
		t.Fatalf("the pause whose client left answered %v, want %v", err, ErrPauseNotStored)
	}
	if got := r.state(); got != StatePaused {
		t.Fatalf("state %s after the client left, want %s", got, StatePaused)
	}
	close(r.st.gate)
	waitFor(t, func() bool { _, ok := r.st.headOf(r.id); return ok })
	again, err := r.m.PauseStored(context.Background(), me, r.id)
	if err != nil || again.Stored == nil {
		t.Fatalf("the repeated pause: %+v, %v; want the chain the bucket holds", again, err)
	}
}

// Review P1: a store that does not hold the pause within PauseStoreWait is never a success. The pause answers
// pause_not_stored (retryable; under the controller's 60 s wait for the host), the sandbox stays paused, its save goes
// on to the bucket, and the repeated pause answers the chain.
func TestAPauseOutlastingItsWaitAnswersNotStoredAndItsSaveGoesOn(t *testing.T) {
	r := newPauseRig(t, Options{PauseStoreWait: 50 * time.Millisecond})
	r.st.gate = make(chan struct{})
	finishesWithin(t, 2*time.Second, "the pause past its wait", func() {
		p, err := r.m.PauseStored(context.Background(), me, r.id)
		if !errors.Is(err, ErrPauseNotStored) || p.Stored != nil {
			t.Errorf("pause past its wait: %+v, %v; want %v", p, err, ErrPauseNotStored)
		}
	})
	if got := r.state(); got != StatePaused {
		t.Fatalf("state %s, want %s", got, StatePaused)
	}
	close(r.st.gate)
	waitFor(t, func() bool { _, ok := r.st.headOf(r.id); return ok })
	if head, _ := r.st.headOf(r.id); head != r.newest() {
		t.Fatalf("the bucket holds %v, want the paused checkpoint %v", head, r.newest())
	}
	again, err := r.m.PauseStored(context.Background(), me, r.id)
	if err != nil || again.Stored == nil {
		t.Fatalf("the repeated pause: %+v, %v; want the chain", again, err)
	}
	if n := r.st.calls.Load(); n != 1 {
		t.Fatalf("%d saves, want the one the first pause started", n)
	}
}

// Review P2: a repeated pause joins the running save and waits at most PauseStoreWait from its own call, never a second
// full wait behind the first one's operation, and never a second save.
func TestARepeatedPauseJoinsTheSaveWithinItsOwnDeadline(t *testing.T) {
	const wait = 300 * time.Millisecond
	r := newPauseRig(t, Options{PauseStoreWait: wait})
	r.st.gate = make(chan struct{})
	defer close(r.st.gate)
	go func() { _, _ = r.m.PauseStored(context.Background(), me, r.id) }()
	waitFor(t, func() bool { return r.st.calls.Load() == 1 })
	t0 := time.Now()
	_, err := r.m.PauseStored(context.Background(), me, r.id)
	took := time.Since(t0)
	if !errors.Is(err, ErrPauseNotStored) || took > wait+150*time.Millisecond {
		t.Fatalf("the repeated pause answered %v after %s, want %v within %s", err, took, ErrPauseNotStored, wait)
	}
	if n := r.st.calls.Load(); n != 1 {
		t.Fatalf("%d saves, want 1", n)
	}
}

// Review P1: a resume whose vCPUs ran but whose agent did not answer leaves the sandbox paused, and what was saved of
// its pause is behind it: the next pause takes and stores a checkpoint of its own, never the old chain.
func TestAPauseAfterAResumeThatRanTakesItsOwnCheckpoint(t *testing.T) {
	ctx := context.Background()
	r := newPauseRig(t, Options{})
	first, err := r.m.PauseStored(ctx, me, r.id)
	if err != nil || first.Stored == nil {
		t.Fatalf("first pause: %+v, %v", first, err)
	}
	ranAgainOnce.Store(r.pc, true)
	if err := r.m.Resume(ctx, me, r.id); !errors.Is(err, ErrRanPausedAgain) {
		t.Fatalf("resume: %v, want %v", err, ErrRanPausedAgain)
	}
	second, err := r.m.PauseStored(ctx, me, r.id)
	if err != nil || second.Stored == nil {
		t.Fatalf("pause after the failed resume: %+v, %v", second, err)
	}
	if got := r.pc.pausedCks.Load(); got != 2 {
		t.Fatalf("%d paused checkpoints, want 2: the VM ran after the first", got)
	}
	if second.Stored.Chain[0].CkN == first.Stored.Chain[0].CkN {
		t.Fatalf("the pause after the failed resume answered the first pause's chain %+v", second.Stored)
	}
	if head, _ := r.st.headOf(r.id); head != r.newest() {
		t.Fatalf("the bucket holds %v, want the newest checkpoint %v", head, r.newest())
	}
}

// ranAgainOnce makes the next Resume of a pausedCheckpointClone run its vCPUs and fail as the runtime does when the
// guest's agent does not answer (ErrRanPausedAgain); resumeLostOnce fails it with a plain error, as a resume whose
// answer the VMM's socket lost (its vCPUs may have run).
var ranAgainOnce, resumeLostOnce sync.Map

// checkpointGate holds a pausedCheckpointClone's paused checkpoints until it closes.
var checkpointGate sync.Map

// pausedCheckpointFail makes a pausedCheckpointClone's paused checkpoints fail with the error it holds.
var pausedCheckpointFail sync.Map

func (c *pausedCheckpointClone) Resume(ctx context.Context) error {
	if v, ok := ranAgainOnce.LoadAndDelete(c); ok && v.(bool) {
		c.resumes.Add(1)
		return fmt.Errorf("%w: agent: connection refused", ErrRanPausedAgain)
	}
	if v, ok := resumeLostOnce.LoadAndDelete(c); ok && v.(bool) {
		c.resumes.Add(1)
		return errors.New("PATCH /vm: EOF")
	}
	return c.idleClone.Resume(ctx)
}

// Review P2: a paused checkpoint the store's copy failed to take is given again by the next pause, for a VM kept in RAM
// too, and only then saved.
func TestAPauseGivesAgainACheckpointWhoseCopyFailed(t *testing.T) {
	ctx := context.Background()
	r := newPauseRig(t, Options{})
	r.st.failCopies.Store(1)
	if _, err := r.m.PauseStored(ctx, me, r.id); !errors.Is(err, ErrPauseNotStored) {
		t.Fatalf("pause with a failed copy: %v, want %v", err, ErrPauseNotStored)
	}
	p, err := r.m.PauseStored(ctx, me, r.id)
	if err != nil || p.Stored == nil {
		t.Fatalf("the repeated pause: %+v, %v; want the chain", p, err)
	}
	if c, s := r.st.copies.Load(), r.st.calls.Load(); c != 2 || s != 1 {
		t.Fatalf("%d copies and %d saves, want 2 and 1", c, s)
	}
	if got := r.pc.pausedCks.Load(); got != 1 {
		t.Fatalf("%d paused checkpoints, want 1", got)
	}
}

// Review P1: a save that finds a newer epoch owning the sandbox answers at once (never waiting on its own operation),
// and the stale copy is never resumed here.
func TestAFencedPauseAnswersAtOnceAndItsStaleCopyNeverResumes(t *testing.T) {
	ctx := context.Background()
	r := newPauseRig(t, Options{})
	r.st.fenced.Store(true)
	finishesWithin(t, 2*time.Second, "a fenced pause", func() {
		if _, err := r.m.PauseStored(ctx, me, r.id); !errors.Is(err, ErrPauseFenced) {
			t.Errorf("fenced pause: %v, want %v", err, ErrPauseFenced)
		}
	})
	if err := r.m.Resume(ctx, me, r.id); !errors.Is(err, ErrPauseFenced) {
		t.Fatalf("resume of the stale copy: %v, want %v", err, ErrPauseFenced)
	}
}

// A sandbox its lifetime pauses (onTimeout "pause") has no caller to wait: its paused checkpoint is written at once and
// given to the store, not at LocalAfter.
func TestALifetimePauseGivesTheStoreItsCheckpointAtOnce(t *testing.T) {
	r := newPauseRig(t, Options{})
	r.s.mu.Lock()
	r.s.pauseOnTimeout = true
	r.s.expires = r.m.clock().Add(-time.Second)
	r.s.mu.Unlock()
	r.m.expire()
	waitFor(t, func() bool { return r.pc.pausedCks.Load() == 1 })
	waitFor(t, func() bool {
		c, _, n := r.st.last()
		return n == 1 && c.ref.ID == r.id
	})
}

// No store, or the wait turned off: the pause is answered at once, as before.
func TestAPauseWithoutAStoreIsAnsweredAtOnce(t *testing.T) {
	r := newPauseRig(t, Options{PauseStoreWait: -1})
	p, err := r.m.PauseStored(context.Background(), me, r.id)
	if err != nil || p.Stored != nil || p.StoreWait != 0 {
		t.Fatalf("pause: %+v, %v; want an answer without the store", p, err)
	}
	if r.st.calls.Load() != 0 || r.pc.pausedCks.Load() != 0 {
		t.Fatalf("%d store waits, %d paused checkpoints with the wait off", r.st.calls.Load(), r.pc.pausedCks.Load())
	}
}

// Round 2 P1: a resume whose answer is lost (a plain error: its vCPUs may have run) leaves what was saved of the pause
// behind: the next pause takes and stores a checkpoint of its own.
func TestAPauseAfterAResumeWhoseAnswerWasLostTakesItsOwnCheckpoint(t *testing.T) {
	ctx := context.Background()
	r := newPauseRig(t, Options{})
	first, err := r.m.PauseStored(ctx, me, r.id)
	if err != nil || first.Stored == nil {
		t.Fatalf("first pause: %+v, %v", first, err)
	}
	resumeLostOnce.Store(r.pc, true)
	if err := r.m.Resume(ctx, me, r.id); err == nil {
		t.Fatal("the resume whose answer was lost succeeded")
	}
	second, err := r.m.PauseStored(ctx, me, r.id)
	if err != nil || second.Stored == nil {
		t.Fatalf("pause after the lost resume: %+v, %v", second, err)
	}
	if got := r.pc.pausedCks.Load(); got != 2 {
		t.Fatalf("%d paused checkpoints, want 2", got)
	}
	if second.Stored.Chain[0].CkN == first.Stored.Chain[0].CkN {
		t.Fatalf("answered the first pause's chain again: %+v", second.Stored)
	}
}

// Round 2 P1: a host that keeps the store but names no base for the template (its version file is missing) never
// answers its owner's pause as a success: no chain of it could be woken elsewhere.
func TestAPauseOfATemplateWithoutAStoredBaseIsNotASuccess(t *testing.T) {
	r := newPauseRig(t, Options{BaseOf: func(string) string { return "" }})
	if _, err := r.m.PauseStored(context.Background(), me, r.id); !errors.Is(err, ErrPauseNotStored) {
		t.Fatalf("pause: %v, want %v", err, ErrPauseNotStored)
	}
	if got := r.state(); got != StatePaused {
		t.Fatalf("state %s, want %s", got, StatePaused)
	}
}

// Round 2 P2: the pause's save is published before its checkpoint, so a repeated pause joins it at once and answers
// by its own deadline even while the first one's checkpoint is held up.
func TestARepeatedPauseIsBoundedWhileTheFirstOnesCheckpointIsHeld(t *testing.T) {
	const wait = 200 * time.Millisecond
	r := newPauseRig(t, Options{PauseStoreWait: wait})
	gate := make(chan struct{})
	checkpointGate.Store(r.pc, gate)
	first := make(chan struct{})
	defer func() {
		close(gate)
		<-first // its checkpoint writes under the test's directory: done before the test ends
		checkpointGate.Delete(r.pc)
	}()
	go func() {
		defer close(first)
		_, _ = r.m.PauseStored(context.Background(), me, r.id)
	}()
	waitFor(t, func() bool {
		r.s.mu.LockState()
		defer r.s.mu.Unlock()
		return r.s.pauseSave != nil
	})
	t0 := time.Now()
	_, err := r.m.PauseStored(context.Background(), me, r.id)
	if took := time.Since(t0); !errors.Is(err, ErrPauseNotStored) || took > wait+150*time.Millisecond {
		t.Fatalf("the repeated pause answered %v after %s, want %v within %s", err, took, ErrPauseNotStored, wait)
	}
}
