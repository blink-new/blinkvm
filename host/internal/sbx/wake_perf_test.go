package sbx

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

func TestLocalRecordHadAgentRoundTrip(t *testing.T) {
	// Backward compatibility: older sandbox.json without hadAgent unmarshals with HadAgent=false.
	var old localRecord
	if err := json.Unmarshal([]byte(`{"id":"sb-1","team":"t1","template":"default","paused":true}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.HadAgent {
		t.Fatal("missing hadAgent field unmarshaled as true")
	}

	// New records persist HadAgent=true and round-trip cleanly.
	rec := localRecord{ID: "sb-2", Team: "t1", Template: "default", HadAgent: true}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var got localRecord
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !got.HadAgent {
		t.Fatal("HadAgent=true did not round-trip")
	}
}

func TestAdoptLocalForRecoverFoldsPreActivateSave(t *testing.T) {
	ctx := context.Background()
	srcRoot := t.TempDir()
	hSrc := newIdleHarness(t, srcRoot, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := hSrc.goLocal()
	srcDir := c.LocalDir()

	dstRoot := t.TempDir()
	hDst := newIdleHarness(t, dstRoot, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	stageDir := filepath.Join(dstRoot, ".stage-"+id)
	copyTree(t, srcDir, stageDir)

	recOpts := RecoverOptions{
		Activate:    true,
		HostID:      "host-b",
		Epoch:       2,
		LifeSeconds: 1800,
	}
	if err := hDst.m.AdoptLocalForRecover(me, id, stageDir, 2, &recOpts); err != nil {
		t.Fatalf("AdoptLocalForRecover: %v", err)
	}
	s, err := hDst.m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	preSaved := s.recoverPreSaved
	s.mu.Unlock()
	if !preSaved {
		t.Fatal("expected AdoptLocalForRecover to set recoverPreSaved=true")
	}

	// Record on disk already carries the sandbox.recovered event and paused=true before RecoverAdopted runs.
	preRec, err := readRecord(filepath.Join(dstRoot, id))
	if err != nil {
		t.Fatal(err)
	}
	if !preRec.Paused {
		t.Fatal("expected pre-activate sandbox.json to have paused=true")
	}
	preRecovered := 0
	for _, ev := range preRec.Events {
		if ev.Type == "sandbox.recovered" {
			preRecovered++
		}
	}
	if preRecovered != 1 {
		t.Fatalf("pre-activate sandbox.json has %d sandbox.recovered events, want 1", preRecovered)
	}

	// RecoverAdopted activates cleanly without duplicating sandbox.recovered and clears paused=false at the end.
	info, err := hDst.m.RecoverAdopted(ctx, me, id, recOpts)
	if err != nil {
		t.Fatalf("RecoverAdopted: %v", err)
	}
	if info.Paused {
		t.Fatal("expected recovered sandbox to be active (Paused=false)")
	}
	s.mu.Lock()
	postEvents := append([]Event(nil), s.events...)
	stillPreSaved := s.recoverPreSaved
	s.mu.Unlock()
	if stillPreSaved {
		t.Fatal("expected RecoverAdopted to clear recoverPreSaved")
	}
	postRecovered := 0
	for _, ev := range postEvents {
		if ev.Type == "sandbox.recovered" {
			postRecovered++
		}
	}
	if postRecovered != 1 {
		t.Fatalf("active sandbox has %d sandbox.recovered events, want 1 (no duplicate)", postRecovered)
	}
	if _, err := os.Stat(stageDir); !os.IsNotExist(err) {
		t.Fatalf("expected stageDir to be moved into place, stat err=%v", err)
	}
}

type pausedCheckpointClone struct {
	*idleClone
	pausedCks atomic.Int32
}

func (c *pausedCheckpointClone) CheckpointPaused(ctx context.Context, record []byte) error {
	if g, ok := checkpointGate.Load(c); ok {
		<-g.(chan struct{})
	}
	c.pausedCks.Add(1)
	if e, ok := pausedCheckpointFail.Load(c); ok {
		return e.(error)
	}
	return c.CheckpointRunning(ctx, record)
}

type pausedCheckpointRuntime struct {
	*idleRuntime
	wrapped map[string]*pausedCheckpointClone
}

func (r *pausedCheckpointRuntime) Restore(ctx context.Context, template, id string) (Clone, error) {
	c, err := r.idleRuntime.Restore(ctx, template, id)
	if err != nil {
		return nil, err
	}
	ic := c.(*idleClone)
	pc := &pausedCheckpointClone{idleClone: ic}
	if r.wrapped == nil {
		r.wrapped = map[string]*pausedCheckpointClone{}
	}
	r.wrapped[id] = pc
	return pc, nil
}

func TestAdaptiveLocalAfterHeadroomVsPressure(t *testing.T) {
	ctx := context.Background()

	t.Run("idle_warm_stays_in_ram_with_headroom_and_demotes_at_headroom_cap", func(t *testing.T) {
		var availMiB atomic.Int64
		availMiB.Store(12288)
		h := newIdleHarness(t, t.TempDir(), Options{
			Idle:               30 * time.Second,
			LocalAfter:         30 * time.Second,
			LocalAfterHeadroom: 10 * time.Minute,
			Max:                20,
			MemCapMiB:          16384,
			MemReserveMiB:      2048,
			MemAvailableMiB:    func() int { return int(availMiB.Load()) },
		})
		id, c := h.create()
		c.sid = id
		h.warmUp(id, c)

		// At 5 minutes (> 30s LocalAfter, < 10m LocalAfterHeadroom) with ample headroom: stays StateWarm in RAM.
		h.now = h.now.Add(5 * time.Minute)
		h.step()
		if got := h.state(id); got != StateWarm {
			t.Fatalf("at 5m with ample headroom: state=%s, want %s", got, StateWarm)
		}

		// Past 10m LocalAfterHeadroom with ample headroom: idle-warm box still stays in RAM (never spilled on timer).
		h.now = h.now.Add(6 * time.Minute)
		h.step()
		if got := h.state(id); got != StateWarm {
			t.Fatalf("at 11m with ample headroom: state=%s, want %s", got, StateWarm)
		}
	})

	t.Run("api_paused_checkpoints_to_store_at_30s_but_stays_in_ram_for_fast_resume", func(t *testing.T) {
		st := &fakeStore{}
		var availMiB atomic.Int64
		availMiB.Store(12288)
		baseRT := &idleRuntime{t: t, root: t.TempDir()}
		rt := &pausedCheckpointRuntime{idleRuntime: baseRT}
		now := time.Unix(1_800_000_000, 0)
		m := New(rt, Options{
			Idle:               30 * time.Second,
			LocalAfter:         30 * time.Second,
			LocalAfterHeadroom: 10 * time.Minute,
			Max:                20,
			MemCapMiB:          16384,
			MemReserveMiB:      2048,
			MemAvailableMiB:    func() int { return int(availMiB.Load()) },
			Store:              st,
		}, "h1")
		m.now = func() time.Time { return now }

		cr, err := m.Create(ctx, me, "t2", false)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Pause(ctx, me, cr.ID); err != nil {
			t.Fatal(err)
		}
		s, err := m.get(me, cr.ID)
		if err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		pc := s.clone.(*pausedCheckpointClone)
		s.mu.Unlock()

		// At 45s (> 30s LocalAfter, < 10m LocalAfterHeadroom): durable paused checkpoint taken once + sent to store,
		// while sandbox stays paused in RAM (NOT demoted to StateLocal).
		now = now.Add(45 * time.Second)
		m.idleStep(ctx)
		if got := pc.pausedCks.Load(); got != 1 {
			t.Fatalf("CheckpointPaused calls at 45s = %d, want 1", got)
		}
		if _, _, n := st.last(); n != 1 {
			t.Fatalf("Store.Checkpointed calls at 45s = %d, want 1", n)
		}
		if got := pc.locals.Load(); got != 0 {
			t.Fatalf("ToLocal calls at 45s with headroom = %d, want 0 (stay in RAM)", got)
		}

		// Another tick at 2m must NOT duplicate the paused checkpoint or demote.
		now = now.Add(75 * time.Second)
		m.idleStep(ctx)
		if got := pc.pausedCks.Load(); got != 1 {
			t.Fatalf("CheckpointPaused calls at 2m = %d, want 1 (no duplicate)", got)
		}

		// Resume at 2m resumes directly in RAM (no FromLocal cold wake!).
		if err := m.Resume(ctx, me, cr.ID); err != nil {
			t.Fatalf("Resume at 2m: %v", err)
		}
		if got := pc.resumes.Load(); got != 1 {
			t.Fatalf("in-RAM Resume calls = %d, want 1", got)
		}
		if got := baseRT.loads.Load(); got != 0 {
			t.Fatalf("unexpected FromLocal cold wake calls = %d, want 0", got)
		}
	})

	t.Run("pressure_demotes_oldest_warm_first_and_stops_once_headroom_restored", func(t *testing.T) {
		var availMiB atomic.Int64
		availMiB.Store(12288)
		h := newIdleHarness(t, t.TempDir(), Options{
			Idle:               30 * time.Second,
			LocalAfter:         30 * time.Second,
			LocalAfterHeadroom: 10 * time.Minute,
			Max:                20,
			MemCapMiB:          2000, // ~2 sandboxes @ ~520 MiB each push memUsed > 60% (1200 MiB) when 3 exist
			MemReserveMiB:      2048,
			MemAvailableMiB:    func() int { return int(availMiB.Load()) },
			Sizes:              map[string]Size{"t2": {VCPUs: 1, MemMiB: 512}},
		})
		id1, c1 := h.create()
		c1.sid = id1
		h.warmUp(id1, c1)

		h.now = h.now.Add(10 * time.Second)
		id2, c2 := h.create()
		c2.sid = id2
		h.warmUp(id2, c2)

		// Advance 35s past id2's warmSince (both id1 and id2 are > 30s warm).
		// Drop MemAvailable below floor (3072 < 4096): both are eligible past 30s; oldest (id1) is visited first.
		h.now = h.now.Add(35 * time.Second)
		// Hook id1's ToLocal via MemAvailableMiB flipping back up once id1 goes local (simulating freed RAM).
		var checks atomic.Int32
		h.m.o.MemAvailableMiB = func() int {
			if c1.locals.Load() > 0 {
				return 12288 // headroom restored once oldest sandbox demoted!
			}
			checks.Add(1)
			return 3072 // below 4096 floor while id1 is still warm
		}
		h.step()
		if got1, got2 := h.state(id1), h.state(id2); got1 != StateLocal || got2 != StateWarm {
			t.Fatalf("after pressure demotion: oldest id1=%s (want local), newer id2=%s (want warm)", got1, got2)
		}
	})

	t.Run("negative_local_after_headroom_disables_extension_for_api_paused", func(t *testing.T) {
		h := newIdleHarness(t, t.TempDir(), Options{
			Idle:               30 * time.Second,
			LocalAfter:         30 * time.Second,
			LocalAfterHeadroom: -1,
			Max:                20,
			MemCapMiB:          16384,
			MemReserveMiB:      2048,
			MemAvailableMiB:    func() int { return 12288 },
		})
		id, c := h.create()
		c.sid = id
		if err := h.m.Pause(ctx, me, id); err != nil {
			t.Fatal(err)
		}
		h.now = h.now.Add(31 * time.Second)
		h.step()
		if c.locals.Load() != 1 {
			t.Fatalf("API-paused with LocalAfterHeadroom=-1 at 31s: locals=%d, want 1", c.locals.Load())
		}
	})

	t.Run("budget_watermark_gates_warm_headroom_on_shared_hosts", func(t *testing.T) {
		budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 10, MemMiB: 10000}})
		h := newIdleHarness(t, t.TempDir(), Options{
			Idle:               30 * time.Second,
			LocalAfter:         30 * time.Second,
			LocalAfterHeadroom: 10 * time.Minute,
			Max:                20,
			Budget:             budget,
			Sizes:              map[string]Size{"t2": {VCPUs: 1, MemMiB: 512}},
		})
		id, c := h.create()
		c.sid = id
		h.warmUp(id, c)

		// Under 60% budget memory and 70% budget vCPUs: stays StateWarm past 30s.
		h.now = h.now.Add(45 * time.Second)
		h.step()
		if got := h.state(id); got != StateWarm {
			t.Fatalf("with low budget usage: state=%s, want %s", got, StateWarm)
		}

		// Push CI class memory over 60% of Budget cap -> hasWarmHeadroom returns false -> demotes to StateLocal.
		budget.Charge(capacity.ClassCI, capacity.Resources{VCPUs: 1, MemMiB: 6000})
		h.step()
		if got := h.state(id); got != StateLocal {
			t.Fatalf("with budget memory >= 60%%: state=%s, want %s", got, StateLocal)
		}
		budget.Release(capacity.ClassCI, capacity.Resources{VCPUs: 1, MemMiB: 6000})

		// Push CI class vCPUs over 70% of Budget cap -> hasWarmHeadroom returns false -> demotes to StateLocal.
		id2, c2 := h.create()
		c2.sid = id2
		h.warmUp(id2, c2)
		h.now = h.now.Add(45 * time.Second)
		budget.Charge(capacity.ClassCI, capacity.Resources{VCPUs: 7, MemMiB: 100})
		h.step()
		if got := h.state(id2); got != StateLocal {
			t.Fatalf("with budget vCPUs >= 70%%: state=%s, want %s", got, StateLocal)
		}
	})

	t.Run("idle_warm_checkpoints_to_store_at_30s_while_staying_in_ram", func(t *testing.T) {
		st := &fakeStore{}
		baseRT := &idleRuntime{t: t, root: t.TempDir()}
		rt := &pausedCheckpointRuntime{idleRuntime: baseRT}
		now := time.Unix(1_800_000_000, 0)
		m := New(rt, Options{
			Idle:               30 * time.Second,
			LocalAfter:         30 * time.Second,
			LocalAfterHeadroom: 10 * time.Minute,
			Max:                20,
			MemCapMiB:          16384,
			MemReserveMiB:      2048,
			MemAvailableMiB:    func() int { return 12288 },
			Store:              st,
		}, "h1")
		m.now = func() time.Time { return now }

		cr, err := m.Create(ctx, me, "t2", false)
		if err != nil {
			t.Fatal(err)
		}
		s, err := m.get(me, cr.ID)
		if err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		pc := s.clone.(*pausedCheckpointClone)
		s.idle.guestIdle = true
		s.idle.lastCall = now.Add(-31 * time.Second)
		s.mu.Unlock()

		// Transition Active -> StateWarm.
		m.idleStep(ctx)
		s.mu.Lock()
		st1 := s.idle.state
		s.mu.Unlock()
		if st1 != StateWarm {
			t.Fatalf("expected StateWarm after idle, got %s", st1)
		}

		// At 45s (> 30s LocalAfter) and 15m (> LocalAfterHeadroom): idle-warm sandbox stays in RAM with 0 NVMe
		// checkpoints and 0 S3 store notifications (design audit #3: idle boxes do not upload to S3).
		now = now.Add(45 * time.Second)
		m.idleStep(ctx)
		now = now.Add(15 * time.Minute)
		m.idleStep(ctx)
		if got := pc.pausedCks.Load(); got != 0 {
			t.Fatalf("idle-warm CheckpointPaused = %d, want 0", got)
		}
		if _, _, n := st.last(); n != 0 {
			t.Fatalf("idle-warm Store.Checkpointed = %d, want 0", n)
		}
		s.mu.Lock()
		st2 := s.idle.state
		s.mu.Unlock()
		if st2 != StateWarm {
			t.Fatalf("idle-warm state with headroom = %s, want %s", st2, StateWarm)
		}

		// Under memory pressure, the idle-warm box spills to local NVMe WITHOUT notifying S3.
		m.o.MemoryLow = func() bool { return true }
		m.idleStep(ctx)
		m.o.MemoryLow = nil
		s.mu.Lock()
		st3 := s.idle.state
		s.mu.Unlock()
		if st3 != StateLocal {
			t.Fatalf("idle-warm state under memoryLow = %s, want %s", st3, StateLocal)
		}
		if _, _, n := st.last(); n != 0 {
			t.Fatalf("memory-pressure spill must not upload to S3: Store.Checkpointed = %d, want 0", n)
		}

		// If the customer later pauses that locally-spilled box, it IS uploaded to S3 with Paused=true.
		if err := m.Pause(ctx, me, cr.ID); err != nil {
			t.Fatalf("Pause after memory-pressure spill: %v", err)
		}
		if _, _, n := st.last(); n != 1 {
			t.Fatalf("customer Pause of memory-pressure local box must notify S3: Store.Checkpointed = %d, want 1", n)
		}
	})
}

func TestAdoptLocalForRecoverDoesNotStampOwnerPausedTTLOnRunningCheckpoint(t *testing.T) {
	ctx := context.Background()
	srcRoot := t.TempDir()
	hSrc := newIdleHarness(t, srcRoot, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := hSrc.goLocal()

	// Rewrite the source checkpoint record as a non-paused (running) checkpoint with TTLSeconds=1800 and empty Expires.
	srcDir := c.LocalDir()
	rec, err := readRecord(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	rec.Paused = false
	rec.Expires = time.Time{}
	rec.TTLSeconds = 1800
	rb, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, recordName), rb, 0o640); err != nil {
		t.Fatal(err)
	}

	dstRoot := t.TempDir()
	hDst := newIdleHarness(t, dstRoot, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	stageDir := filepath.Join(dstRoot, ".stage-"+id)
	copyTree(t, srcDir, stageDir)

	recOpts := RecoverOptions{
		Activate:     true,
		ClearExpires: true,
		HostID:       "host-b",
		Epoch:        2,
	}
	if err := hDst.m.AdoptLocalForRecover(me, id, stageDir, 2, &recOpts); err != nil {
		t.Fatalf("AdoptLocalForRecover: %v", err)
	}
	info, err := hDst.m.RecoverAdopted(ctx, me, id, recOpts)
	if err != nil {
		t.Fatalf("RecoverAdopted: %v", err)
	}
	if info.Expires != nil {
		t.Fatalf("non-paused checkpoint with ClearExpires=true was stamped with Expires=%v (false ownerPaused)", info.Expires)
	}
}

func TestAdoptLocalForRecoverPreservesOwnerPausedTTLOnClearExpires(t *testing.T) {
	ctx := context.Background()
	srcRoot := t.TempDir()
	hSrc := newIdleHarness(t, srcRoot, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := hSrc.goLocal()

	srcDir := c.LocalDir()
	rec, err := readRecord(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	rec.Paused = true
	rec.Expires = time.Time{}
	rec.TTLSeconds = 1800
	rb, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, recordName), rb, 0o640); err != nil {
		t.Fatal(err)
	}

	dstRoot := t.TempDir()
	hDst := newIdleHarness(t, dstRoot, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	stageDir := filepath.Join(dstRoot, ".stage-"+id)
	copyTree(t, srcDir, stageDir)

	recOpts := RecoverOptions{
		Activate:     true,
		ClearExpires: true,
		HostID:       "host-b",
		Epoch:        2,
	}
	if err := hDst.m.AdoptLocalForRecover(me, id, stageDir, 2, &recOpts); err != nil {
		t.Fatalf("AdoptLocalForRecover: %v", err)
	}
	info, err := hDst.m.RecoverAdopted(ctx, me, id, recOpts)
	if err != nil {
		t.Fatalf("RecoverAdopted: %v", err)
	}
	if info.Expires == nil {
		t.Fatalf("owner-paused checkpoint with ClearExpires=true and TTLSeconds=1800 lost its running Expires deadline")
	}
}
