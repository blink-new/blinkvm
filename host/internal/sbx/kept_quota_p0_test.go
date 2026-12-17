package sbx

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type keptQuotaClone struct {
	muxClone
	mu           sync.Mutex
	canGoLocal   bool
	quotaFull    *atomic.Bool
	toLocalCalls atomic.Int32
	localDir     string
	onEDQUOT     func()
	onDestroy    func()
}

func (c *keptQuotaClone) Activate(context.Context) error  { return nil }
func (c *keptQuotaClone) Pause(context.Context) error     { return nil }
func (c *keptQuotaClone) Resume(context.Context) error    { return nil }
func (c *keptQuotaClone) FromLocal(context.Context) error { return nil }

func (c *keptQuotaClone) Destroy() error {
	if c.onDestroy != nil {
		c.onDestroy()
	}
	if c.mc != nil {
		_ = c.mc.Close()
	}
	return nil
}

func (c *keptQuotaClone) CanGoLocal() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.canGoLocal
}

func (c *keptQuotaClone) LocalDir() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.localDir
}

func (c *keptQuotaClone) CheckpointDir() string { return c.LocalDir() }

func (c *keptQuotaClone) ToLocal(_ context.Context, _ []byte) error {
	c.toLocalCalls.Add(1)
	if c.quotaFull != nil && c.quotaFull.Load() {
		if c.onEDQUOT != nil {
			c.onEDQUOT()
		}
		return fmt.Errorf("%w: %w", ErrKeptQuotaExceeded, syscall.EDQUOT)
	}
	c.mu.Lock()
	c.localDir = "/tmp/fake-local"
	c.mu.Unlock()
	return nil
}

func newKeptQuotaClone(t *testing.T, canGoLocal bool, quotaFull *atomic.Bool) *keptQuotaClone {
	t.Helper()
	c := &keptQuotaClone{
		muxClone:   muxClone{root: t.TempDir()},
		canGoLocal: canGoLocal,
		quotaFull:  quotaFull,
	}
	t.Cleanup(c.closeMux)
	return c
}

type keptQuotaRuntime struct {
	root   string
	clones []*keptQuotaClone
	idx    int
}

func (r *keptQuotaRuntime) Restore(context.Context, string, string) (Clone, error) {
	c := r.clones[r.idx]
	r.idx++
	return c, nil
}
func (r *keptQuotaRuntime) Templates() []string { return []string{"default"} }
func (r *keptQuotaRuntime) LocalRoot() string   { return r.root }

type keptQuotaStore struct {
	mu      sync.Mutex
	checked map[string]bool
	forgot  []string
}

func (s *keptQuotaStore) Checkpointed(_ context.Context, ref StoredRef, _, _, _ int64, _ string) error {
	s.mu.Lock()
	if s.checked == nil {
		s.checked = map[string]bool{}
	}
	s.checked[ref.ID] = true
	s.mu.Unlock()
	return nil
}
func (s *keptQuotaStore) Delete(context.Context, StoredRef, int64) error { return nil }
func (s *keptQuotaStore) Forget(_ context.Context, ref StoredRef, _ int64) error {
	s.mu.Lock()
	s.forgot = append(s.forgot, ref.ID)
	s.mu.Unlock()
	return nil
}

func TestToLocalEDQUOTTriggersEvictionAndRetriesWithoutPoisoning(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var quotaFull atomic.Bool
	c1 := newKeptQuotaClone(t, true, &quotaFull)
	c2 := newKeptQuotaClone(t, true, &quotaFull)
	rt := &keptQuotaRuntime{root: root, clones: []*keptQuotaClone{c1, c2}}
	st := &keptQuotaStore{}

	var notifiedTeam atomic.Value
	m := New(rt, Options{
		Max:             4,
		LocalRootLocked: true,
		Idle:            30 * time.Second,
		LocalAfter:      30 * time.Second,
		Store:           st,
		BaseOf:          func(string) string { return "z1.default.1.1" },
		OnKeptQuotaFull: func(team string) { notifiedTeam.Store(team) },
	}, "h1")
	m.now = clock

	ctx := context.Background()
	owner := Owner{Team: "team-a", Session: "s1"}
	const id1 = "h1-0000000000000001"
	const id2 = "h1-0000000000000002"

	if _, err := m.CreateAs(ctx, owner, "default", false, id1); err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, owner, id1); err != nil {
		t.Fatal(err)
	}
	advance(35 * time.Second)
	m.idleStep(ctx)

	// id1 is now StateLocal and storedCurrent; now simulate domain kept quota full before id2 pauses.
	quotaFull.Store(true)
	if _, err := m.CreateAs(ctx, owner, "default", false, id2); err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, owner, id2); err != nil {
		t.Fatal(err)
	}
	advance(35 * time.Second)
	m.idleStep(ctx)

	if got, _ := notifiedTeam.Load().(string); got != "team-a" {
		t.Fatalf("OnKeptQuotaFull team = %q, want team-a", got)
	}
	if !c2.CanGoLocal() {
		t.Fatal("c2 became non-checkpointable on EDQUOT; want CanGoLocal() == true")
	}
	if mem := m.Memory(); mem.UnmovablePaused != 1 {
		t.Fatalf("UnmovablePaused during EDQUOT backoff = %d, want 1", mem.UnmovablePaused)
	}
	if !m.HasKeptQuotaWaiter("team-a") {
		t.Fatal("HasKeptQuotaWaiter(team-a) = false during EDQUOT backoff, want true")
	}

	// EvictPausedForTeam evicts id1 (storedCurrent), frees domain quota, and clears id2's localRetry immediately.
	evicted := m.EvictPausedForTeam("team-a", 2, func(i Info) (*EvictedStoredMeta, bool) {
		st.mu.Lock()
		ok := st.checked[i.ID]
		st.mu.Unlock()
		if !ok {
			return nil, false
		}
		return &EvictedStoredMeta{Base: "z1.default.1.1", Bytes: 123}, true
	})
	if len(evicted) != 1 || evicted[0].ID != id1 {
		t.Fatalf("EvictPausedForTeam = %+v, want [%s]", evicted, id1)
	}
	if m.HasKeptQuotaWaiter("team-a") {
		t.Fatal("HasKeptQuotaWaiter(team-a) = true after EvictPausedForTeam cleared localRetry, want false")
	}
	quotaFull.Store(false)

	// Without advancing clock past backoff, idleStep retries immediately because EvictPausedForTeam cleared localRetry.
	m.idleStep(ctx)
	if mem := m.Memory(); mem.UnmovablePaused != 0 || mem.Local != 1 {
		t.Fatalf("after eviction + retry: UnmovablePaused=%d Local=%d, want 0 and 1", mem.UnmovablePaused, mem.Local)
	}
	st.mu.Lock()
	ok2 := st.checked[id2]
	st.mu.Unlock()
	if !ok2 {
		t.Fatalf("expected %s checkpoint to reach store after retry", id2)
	}
}

func TestMoveIdleToLocalReportsUncheckpointableAndEvictsOnEDQUOT(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	var quotaFull atomic.Bool
	cStored := newKeptQuotaClone(t, true, &quotaFull)
	cQuota := newKeptQuotaClone(t, true, &quotaFull)
	cDead := newKeptQuotaClone(t, false, nil)
	rt := &keptQuotaRuntime{root: root, clones: []*keptQuotaClone{cStored, cQuota, cDead}}
	st := &keptQuotaStore{}

	m := New(rt, Options{
		Max:             6,
		LocalRootLocked: true,
		Idle:            30 * time.Second,
		LocalAfter:      30 * time.Second,
		Store:           st,
		BaseOf:          func(string) string { return "z1.default.1.1" },
	}, "h1")
	m.now = func() time.Time { return now }
	m.SetKeptEvictor(nil, func(_ context.Context, team string) int {
		ev := m.EvictPausedForTeam(team, 4, func(i Info) (*EvictedStoredMeta, bool) {
			st.mu.Lock()
			ok := st.checked[i.ID]
			st.mu.Unlock()
			return &EvictedStoredMeta{Base: "z1.default.1.1"}, ok
		})
		if len(ev) > 0 {
			quotaFull.Store(false)
		}
		return len(ev)
	})

	ctx := context.Background()
	owner := Owner{Team: "team-a", Session: "s1"}
	const idStored = "h1-0000000000000011"
	const idQuota = "h1-0000000000000012"
	const idDead = "h1-0000000000000013"

	if _, err := m.CreateAs(ctx, owner, "default", false, idStored); err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, owner, idStored); err != nil {
		t.Fatal(err)
	}
	now = now.Add(35 * time.Second)
	m.idleStep(ctx)

	quotaFull.Store(true)
	if _, err := m.CreateAs(ctx, owner, "default", false, idQuota); err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, owner, idQuota); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateAs(ctx, owner, "default", false, idDead); err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, owner, idDead); err != nil {
		t.Fatal(err)
	}

	if mem := m.Memory(); mem.UnmovablePaused != 1 {
		t.Fatalf("UnmovablePaused = %d, want 1 (only cDead before cQuota tries)", mem.UnmovablePaused)
	}

	// IdleLocalPending must include both idQuota and uncheckpointable idDead.
	pend := m.IdleLocalPending()
	pendIDs := map[string]bool{}
	for _, p := range pend {
		pendIDs[p.ID] = true
	}
	if !pendIDs[idQuota] || !pendIDs[idDead] {
		t.Fatalf("IdleLocalPending = %+v, want both %s and %s", pend, idQuota, idDead)
	}

	// MoveIdleToLocal evicts idStored on EDQUOT -> idQuota succeeds; idDead is reported as incomplete (never skipped!).
	failed := m.MoveIdleToLocal(ctx)
	if len(failed) != 1 || failed[0].ID != idDead {
		t.Fatalf("MoveIdleToLocal failed = %+v, want [%s]", failed, idDead)
	}
	st.mu.Lock()
	okQuota := st.checked[idQuota]
	st.mu.Unlock()
	if !okQuota {
		t.Fatalf("expected %s to succeed via synchronous EDQUOT eviction during MoveIdleToLocal", idQuota)
	}
}

func TestKeptQuotaFullAllUnsavedEvictsNothingAndReportsUnmovable(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	var quotaFull atomic.Bool
	c1 := newKeptQuotaClone(t, true, &quotaFull)
	c2 := newKeptQuotaClone(t, true, &quotaFull)
	c3 := newKeptQuotaClone(t, true, &quotaFull)
	rt := &keptQuotaRuntime{root: root, clones: []*keptQuotaClone{c1, c2, c3}}
	st := &keptQuotaStore{}

	m := New(rt, Options{
		Max:             6,
		LocalRootLocked: true,
		Idle:            30 * time.Second,
		LocalAfter:      30 * time.Second,
		Store:           st,
		BaseOf:          func(string) string { return "z1.default.1.1" },
	}, "h1")
	m.now = func() time.Time { return now }
	// Simulate all existing local checkpoints having NO verified S3 copy (current always returns false).
	neverVerified := func(Info) (*EvictedStoredMeta, bool) { return nil, false }
	m.SetKeptEvictor(nil, func(_ context.Context, team string) int {
		return len(m.EvictPausedForTeam(team, 4, neverVerified))
	})

	ctx := context.Background()
	owner := Owner{Team: "team-a", Session: "s1"}
	const id1 = "h1-0000000000000021"
	const id2 = "h1-0000000000000022"
	const id3 = "h1-0000000000000023"

	for _, id := range []string{id1, id2} {
		if _, err := m.CreateAs(ctx, owner, "default", false, id); err != nil {
			t.Fatal(err)
		}
		if err := m.Pause(ctx, owner, id); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(35 * time.Second)
	m.idleStep(ctx)

	// Quota is now full, and neither id1 nor id2 has a verified S3 copy.
	quotaFull.Store(true)
	if _, err := m.CreateAs(ctx, owner, "default", false, id3); err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, owner, id3); err != nil {
		t.Fatal(err)
	}
	now = now.Add(35 * time.Second)
	m.idleStep(ctx)

	// Eviction refuses to touch unsaved local checkpoints (0 evicted), id3 stays checkpointable and reports unmovablePaused.
	if ev := m.EvictPausedForTeam("team-a", 4, neverVerified); len(ev) != 0 {
		t.Fatalf("EvictPausedForTeam(all unsaved) evicted %+v, want 0", ev)
	}
	if !c3.CanGoLocal() {
		t.Fatal("c3 was poisoned on EDQUOT; want CanGoLocal() == true")
	}
	if mem := m.Memory(); mem.UnmovablePaused != 1 || mem.Local != 2 {
		t.Fatalf("Memory = %+v, want UnmovablePaused=1 and Local=2 (zero evicted)", mem)
	}

	// Spot flush (MoveIdleToLocal) also evicts nothing and reports id3 loudly in incomplete.
	failed := m.MoveIdleToLocal(ctx)
	if len(failed) != 1 || failed[0].ID != id3 {
		t.Fatalf("MoveIdleToLocal(all unsaved) failed = %+v, want [%s]", failed, id3)
	}
	if mem := m.Memory(); mem.Local != 2 {
		t.Fatalf("after MoveIdleToLocal with all unsaved: Local = %d, want 2 (never evict only copy)", mem.Local)
	}
}

func TestMoveIdleToLocalRetriesBothWorkersWhenOneEvictionFreesQuota(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	var quotaFull atomic.Bool
	cStored := newKeptQuotaClone(t, true, &quotaFull)
	cQuotaA := newKeptQuotaClone(t, true, &quotaFull)
	cQuotaB := newKeptQuotaClone(t, true, &quotaFull)
	rt := &keptQuotaRuntime{root: root, clones: []*keptQuotaClone{cStored, cQuotaA, cQuotaB}}
	st := &keptQuotaStore{}

	m := New(rt, Options{
		Max:             6,
		LocalRootLocked: true,
		Idle:            30 * time.Second,
		LocalAfter:      30 * time.Second,
		Store:           st,
		BaseOf:          func(string) string { return "z1.default.1.1" },
	}, "h1")
	m.now = func() time.Time { return now }
	m.SetKeptEvictor(nil, func(_ context.Context, team string) int {
		ev := m.EvictPausedForTeam(team, 4, func(i Info) (*EvictedStoredMeta, bool) {
			st.mu.Lock()
			ok := st.checked[i.ID]
			st.mu.Unlock()
			return &EvictedStoredMeta{Base: "z1.default.1.1"}, ok
		})
		if len(ev) > 0 {
			quotaFull.Store(false)
		}
		return len(ev)
	})

	ctx := context.Background()
	owner := Owner{Team: "team-a", Session: "s1"}
	const idStored = "h1-0000000000000031"
	const idQuotaA = "h1-0000000000000032"
	const idQuotaB = "h1-0000000000000033"

	if _, err := m.CreateAs(ctx, owner, "default", false, idStored); err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, owner, idStored); err != nil {
		t.Fatal(err)
	}
	now = now.Add(35 * time.Second)
	m.idleStep(ctx)

	quotaFull.Store(true)
	for _, id := range []string{idQuotaA, idQuotaB} {
		if _, err := m.CreateAs(ctx, owner, "default", false, id); err != nil {
			t.Fatal(err)
		}
		if err := m.Pause(ctx, owner, id); err != nil {
			t.Fatal(err)
		}
	}

	// Only 1 stored box exists; worker 1 evicts it (n=1), worker 2 gets n=0, yet BOTH must retry and succeed.
	failed := m.MoveIdleToLocal(ctx)
	if len(failed) != 0 {
		t.Fatalf("MoveIdleToLocal failed = %+v, want empty (both workers should recover after single eviction)", failed)
	}
	st.mu.Lock()
	okA, okB := st.checked[idQuotaA], st.checked[idQuotaB]
	st.mu.Unlock()
	if !okA || !okB {
		t.Fatalf("expected both %s (%v) and %s (%v) checkpointed after coordinated EDQUOT relief", idQuotaA, okA, idQuotaB, okB)
	}
}

func TestMoveIdleToLocalWaitsForInFlightAsyncEvictionBeforeRetry(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	var quotaFull atomic.Bool
	inDestroy := make(chan struct{})
	releaseDestroy := make(chan struct{})
	edquotHit := make(chan struct{})
	var edquotOnce sync.Once
	cStored := newKeptQuotaClone(t, true, &quotaFull)
	cQuota := newKeptQuotaClone(t, true, &quotaFull)
	cQuota.onEDQUOT = func() { edquotOnce.Do(func() { close(edquotHit) }) }
	rt := &keptQuotaRuntime{root: root, clones: []*keptQuotaClone{cStored, cQuota}}
	st := &keptQuotaStore{}

	m := New(rt, Options{
		Max:             6,
		LocalRootLocked: true,
		Idle:            30 * time.Second,
		LocalAfter:      30 * time.Second,
		Store:           st,
		BaseOf:          func(string) string { return "z1.default.1.1" },
	}, "h1")
	m.now = func() time.Time { return now }
	currentFn := func(i Info) (*EvictedStoredMeta, bool) {
		st.mu.Lock()
		ok := st.checked[i.ID]
		st.mu.Unlock()
		return &EvictedStoredMeta{Base: "z1.default.1.1"}, ok
	}
	m.SetKeptEvictor(nil, func(ctx context.Context, team string) int {
		return len(m.EvictPausedForTeamCtx(ctx, team, 4, currentFn))
	})

	ctx := context.Background()
	owner := Owner{Team: "team-a", Session: "s1"}
	const idStored = "h1-0000000000000041"
	const idQuota = "h1-0000000000000042"

	if _, err := m.CreateAs(ctx, owner, "default", false, idStored); err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, owner, idStored); err != nil {
		t.Fatal(err)
	}
	now = now.Add(35 * time.Second)
	m.idleStep(ctx)

	quotaFull.Store(true)
	if _, err := m.CreateAs(ctx, owner, "default", false, idQuota); err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, owner, idQuota); err != nil {
		t.Fatal(err)
	}

	// Arm cStored.onDestroy only after create/pause so eviction blocks inside endMoved after takeForEviction.
	cStored.onDestroy = func() {
		close(inDestroy)
		<-releaseDestroy
		// Quota is only freed once endMoved finishes removing the checkpoint.
		quotaFull.Store(false)
	}

	// Start async eviction and pause it AFTER takeForEviction removes idStored from m.live, BEFORE Destroy frees quota.
	asyncDone := make(chan []EvictedSandbox, 1)
	go func() {
		asyncDone <- m.EvictPausedForTeamCtx(ctx, "team-a", 2, currentFn)
	}()
	select {
	case <-inDestroy:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async eviction to reach Destroy")
	}

	// Start MoveIdleToLocal while async eviction is mid-Destroy: wait for its first EDQUOT, then verify it waits
	// for Destroy/endMoved instead of failing early.
	flushDone := make(chan []StoredRef, 1)
	go func() {
		flushDone <- m.MoveIdleToLocal(ctx)
	}()
	select {
	case <-edquotHit:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for MoveIdleToLocal worker to hit EDQUOT")
	}
	select {
	case failed := <-flushDone:
		t.Fatalf("MoveIdleToLocal returned early (%+v) before in-flight async eviction finished freeing quota", failed)
	case <-time.After(100 * time.Millisecond):
	}

	// Release Destroy so endMoved removes the checkpoint and frees quota; MoveIdleToLocal must retry and succeed.
	close(releaseDestroy)
	ev := <-asyncDone
	if len(ev) != 1 || ev[0].ID != idStored {
		t.Fatalf("async EvictPausedForTeamCtx = %+v, want [%s]", ev, idStored)
	}
	select {
	case failed := <-flushDone:
		if len(failed) != 0 {
			t.Fatalf("MoveIdleToLocal failed = %+v, want empty after waiting for async eviction", failed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for MoveIdleToLocal after releasing async eviction")
	}
	st.mu.Lock()
	okQuota := st.checked[idQuota]
	st.mu.Unlock()
	if !okQuota {
		t.Fatalf("expected %s checkpointed after waiting for in-flight async eviction", idQuota)
	}
}
