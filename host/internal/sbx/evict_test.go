package sbx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEvictPausedLocal_NeverEvictsNotStoredCurrentOrIneligible(t *testing.T) {
	store := &fakeStore{}
	diskPct := 90
	h := newIdleHarness(t, t.TempDir(), Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 8,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
		DiskStats: func() (int64, int64, error) {
			return int64(100 - diskPct), 100, nil
		},
		EvictPaused: &EvictPausedOptions{},
	})
	h.m.SetStore(store, nil)
	ctx := context.Background()

	// 1. Paused + StateLocal sandbox, but current() reports false (not storedCurrent): never evicted.
	notCurID, _ := h.pausedLocal()
	// 2. Running sandbox: never evicted.
	runID, _ := h.create()
	// 3. Paused sandbox still warm (not yet StateLocal — created after h.pausedLocal so h.step didn't page it out).
	warmID, _ := h.create()
	if err := h.m.Pause(ctx, me, warmID); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(72 * time.Hour)

	if ev := h.m.EvictPausedLocal(func(i Info) bool { return i.ID != notCurID }); len(ev) != 0 {
		t.Fatalf("evicted %+v, want none (running, warm, and non-storedCurrent must stay)", ev)
	}
	if _, err := h.m.get(me, runID); err != nil {
		t.Fatalf("running sandbox missing: %v", err)
	}
	if _, err := h.m.get(me, warmID); err != nil {
		t.Fatalf("warm paused sandbox missing: %v", err)
	}
	if _, err := h.m.get(me, notCurID); err != nil {
		t.Fatalf("non-storedCurrent paused sandbox missing: %v", err)
	}
	if len(store.deleted) != 0 || len(store.forgot) != 0 {
		t.Fatalf("store touched unexpectedly: forgot=%v deleted=%v", store.forgot, store.deleted)
	}
}

func TestEvictPausedLocal_ThreeTierWatermarksAndHysteresis(t *testing.T) {
	store := &fakeStore{}
	diskPct := 49
	h := newIdleHarness(t, t.TempDir(), Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 16,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
		DiskStats: func() (int64, int64, error) {
			return int64(100 - diskPct), 100, nil
		},
		EvictPaused: &EvictPausedOptions{MaxPerTick: 1},
	})
	h.m.SetStore(store, nil)
	alwaysCurrent := func(Info) bool { return true }

	// Create 4 paused local sandboxes at distinct ages.
	idOld50h, _ := h.pausedLocal() // paused at T=0
	h.now = h.now.Add(22 * time.Hour)
	idMid28h, _ := h.pausedLocal() // paused at T=22h
	h.now = h.now.Add(2 * time.Hour)
	idMid26h, _ := h.pausedLocal() // paused at T=24h
	h.now = h.now.Add(25*time.Hour + 40*time.Minute)
	idFresh20m, _ := h.pausedLocal() // paused at T=49h40m
	h.now = h.now.Add(15 * time.Minute)
	idTooNew5m, _ := h.pausedLocal()   // paused at T=49h55m
	h.now = h.now.Add(5 * time.Minute) // now T=50h (ages: 50h, 28h, 26h, 20m, 5m)

	// Below 50%: keep everything hot.
	if ev := h.m.EvictPausedLocal(alwaysCurrent); len(ev) != 0 {
		t.Fatalf("at 49%% disk, evicted %+v, want 0", ev)
	}

	// 50%..70% (maxWindow=48h): evicts 50h box, leaves 28h box.
	diskPct = 55
	ev := h.m.EvictPausedLocal(alwaysCurrent)
	if len(ev) != 1 || ev[0].ID != idOld50h {
		t.Fatalf("at 55%% disk, evicted %+v, want [%s]", ev, idOld50h)
	}
	if ev2 := h.m.EvictPausedLocal(alwaysCurrent); len(ev2) != 0 {
		t.Fatalf("at 55%% disk second pass, evicted %+v, want 0 (28h < 48h)", ev2)
	}

	// Cross 70% high watermark: evicts 28h box (MaxPerTick=1), enters high hysteresis tier.
	diskPct = 72
	ev = h.m.EvictPausedLocal(alwaysCurrent)
	if len(ev) != 1 || ev[0].ID != idMid28h {
		t.Fatalf("at 72%% disk, evicted %+v, want [%s]", ev, idMid28h)
	}
	// Multi-tick hysteresis: at 65% (>= 60% low watermark), high tier stays active and evicts 26h box.
	diskPct = 65
	ev = h.m.EvictPausedLocal(alwaysCurrent)
	if len(ev) != 1 || ev[0].ID != idMid26h {
		t.Fatalf("at 65%% disk (hysteresis >= 60%%), evicted %+v, want [%s]", ev, idMid26h)
	}
	// Still at 65%, 20m box is inside 24h hotWindow so stays hot.
	if ev = h.m.EvictPausedLocal(alwaysCurrent); len(ev) != 0 {
		t.Fatalf("at 65%% disk, evicted %+v, want 0 (20m < 24h)", ev)
	}

	// Emergency >= 85%: evicts 20m box (> 10m PausedRoomFor), spares 5m box (< 10m PausedRoomFor).
	diskPct = 88
	ev = h.m.EvictPausedLocal(alwaysCurrent)
	if len(ev) != 1 || ev[0].ID != idFresh20m {
		t.Fatalf("at 88%% disk (emergency), evicted %+v, want [%s]", ev, idFresh20m)
	}
	// Even at 80% (emergency hysteresis >= 75%), 5m box is inside PausedRoomFor so stays.
	diskPct = 80
	if ev = h.m.EvictPausedLocal(alwaysCurrent); len(ev) != 0 {
		t.Fatalf("at 80%% disk (emergency hysteresis), evicted %+v, want 0 (5m < PausedRoomFor)", ev)
	}
	if _, err := h.m.get(me, idTooNew5m); err != nil {
		t.Fatalf("5m sandbox should still be present: %v", err)
	}
	if len(store.deleted) != 0 {
		t.Fatalf("eviction must NEVER call Store.Delete, got %v", store.deleted)
	}
}

func TestEvictPausedLocal_LRUOrderMaxPerTickForgetAndErrEvicted(t *testing.T) {
	store := &fakeStore{}
	diskPct := 75
	h := newIdleHarness(t, t.TempDir(), Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 8,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
		DiskStats: func() (int64, int64, error) {
			return int64(100 - diskPct), 100, nil
		},
		EvictPaused: &EvictPausedOptions{MaxPerTick: 2},
	})
	h.m.SetStore(store, nil)

	id1, _ := h.pausedLocal()
	h.now = h.now.Add(1 * time.Hour)
	id2, _ := h.pausedLocal()
	h.now = h.now.Add(1 * time.Hour)
	id3, _ := h.pausedLocal()
	h.now = h.now.Add(30 * time.Hour) // ages: id1=32h, id2=31h, id3=30h

	ev := h.m.EvictPausedLocal(func(Info) bool { return true })
	if len(ev) != 2 || ev[0].ID != id1 || ev[1].ID != id2 {
		t.Fatalf("evicted %+v, want LRU [%s, %s]", ev, id1, id2)
	}
	if ev[0].Team != me.Team || ev[0].Epoch != 1 {
		t.Fatalf("evicted metadata = %+v, want team=%s epoch=1", ev[0], me.Team)
	}
	// id3 stays alive.
	if _, err := h.m.get(me, id3); err != nil {
		t.Fatalf("newest paused sandbox %s should remain: %v", id3, err)
	}
	// Floor raised to epoch+1 (=2) and Store.Forget called, never Store.Delete.
	if !h.m.StoppedAt(id1, 2) || !h.m.StoppedAt(id2, 2) {
		t.Fatalf("evicted sandboxes should satisfy StoppedAt(id, 2)")
	}
	if len(store.deleted) != 0 {
		t.Fatalf("Store.Delete called on eviction: %v", store.deleted)
	}
	if len(store.forgot) != 2 {
		t.Fatalf("Store.Forget called %d times, want 2", len(store.forgot))
	}

	// Racing POST /resume on the evicting host returns ErrEvicted (HTTP 503 host_evicted).
	if err := h.m.Resume(context.Background(), me, id1); !errors.Is(err, ErrEvicted) {
		t.Fatalf("Resume(%s) = %v, want ErrEvicted", id1, err)
	}
	// Verify HTTP status mapping is 503 with host_evicted error prefix.
	rec := httptest.NewRecorder()
	fail(rec, ErrEvicted)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("HTTP status for ErrEvicted = %d, want 503", rec.Code)
	}

	// Wrong team gets ErrNotFound, not ErrEvicted.
	if err := h.m.Resume(context.Background(), Owner{Team: "other"}, id1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other team Resume(%s) = %v, want ErrNotFound", id1, err)
	}

	// Explicit Stop clears evictedLocal memory so later Resume returns ErrNotFound.
	h.m.EnableLeases()
	h.m.Stop([]string{id1}, map[string]int{id1: 2})
	if err := h.m.Resume(context.Background(), me, id1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Resume(%s) after Stop = %v, want ErrNotFound", id1, err)
	}
}

func TestEvictPausedLocal_TOCTOUResumeRaceAbortsEviction(t *testing.T) {
	store := &fakeStore{}
	h := newIdleHarness(t, t.TempDir(), Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
		DiskStats: func() (int64, int64, error) {
			return 20, 100, nil // 80% used
		},
		EvictPaused: &EvictPausedOptions{},
	})
	h.m.SetStore(store, nil)
	id, _ := h.pausedLocal()
	h.now = h.now.Add(30 * time.Hour)

	// Simulate a racing customer resume completing while current(info) is checking S3 state.
	ev := h.m.EvictPausedLocal(func(i Info) bool {
		if i.ID == id {
			if err := h.m.Resume(context.Background(), me, id); err != nil {
				t.Errorf("concurrent Resume failed: %v", err)
			}
		}
		return true
	})
	if len(ev) != 0 {
		t.Fatalf("evicted %+v despite concurrent resume, want 0", ev)
	}
	s, err := h.m.get(me, id)
	if err != nil {
		t.Fatalf("resumed sandbox should remain live: %v", err)
	}
	s.mu.Lock()
	paused := s.paused
	s.mu.Unlock()
	if paused {
		t.Fatalf("resumed sandbox should be running, not paused")
	}
}

func TestEvictPausedLocal_DurableMarkerSurvivesRestartAndPauseRevReturnsErrEvicted(t *testing.T) {
	store := &fakeStore{}
	root := t.TempDir()
	goneCalls := 0
	h := newIdleHarness(t, root, Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
		DiskStats: func() (int64, int64, error) {
			return 20, 100, nil // 80% used
		},
		EvictPaused: &EvictPausedOptions{},
	})
	h.m.SetStore(store, nil)
	h.m.OnGone(func(string) { goneCalls++ })

	id, _ := h.pausedLocal()
	h.now = h.now.Add(30 * time.Hour)
	ev := h.m.EvictPausedLocalWithMeta(func(Info) (*EvictedStoredMeta, bool) {
		return &EvictedStoredMeta{Base: "z1", Bytes: 1234}, true
	})
	if len(ev) != 1 || ev[0].ID != id || ev[0].Base != "z1" || ev[0].Bytes != 1234 {
		t.Fatalf("evicted = %+v, want [%s with base z1]", ev, id)
	}
	// P1 #1 guard: eviction suppresses OnGone so a report cannot race ahead of the evicted frame.
	if goneCalls != 0 {
		t.Fatalf("OnGone fired %d times during eviction, want 0", goneCalls)
	}
	// P1 #4 guard: racing PauseRev on evicted sandbox returns ErrEvicted instead of ErrNotFound.
	if _, err := h.m.PauseRev(context.Background(), me, id); !errors.Is(err, ErrEvicted) {
		t.Fatalf("PauseRev(%s) = %v, want ErrEvicted", id, err)
	}
	// P1 #2 guard: simulate daemon restart before evicted frame landed.
	h2 := newIdleHarness(t, root, Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
	})
	h2.m.Recover()
	pending := h2.m.PendingEvictions()
	if len(pending) != 1 || pending[0].ID != id || pending[0].Base != "z1" {
		t.Fatalf("after restart PendingEvictions = %+v, want [%s]", pending, id)
	}
	if err := h2.m.Resume(context.Background(), me, id); !errors.Is(err, ErrEvicted) {
		t.Fatalf("after restart Resume(%s) = %v, want ErrEvicted", id, err)
	}
	if _, err := h2.m.PauseRev(context.Background(), me, id); !errors.Is(err, ErrEvicted) {
		t.Fatalf("after restart PauseRev(%s) = %v, want ErrEvicted", id, err)
	}
	// Leases frame dropping id prunes the durable .evicted/<id> marker.
	h2.m.EnableLeases()
	h2.m.Leases(h2.now.Add(time.Minute), map[string]int{})
	if got := h2.m.PendingEvictions(); len(got) != 0 {
		t.Fatalf("after leases dropped id, PendingEvictions = %+v, want empty", got)
	}
}

func TestEvictPausedLocal_NeverEvictsRecoverOnlyTeamTemplate(t *testing.T) {
	store := &fakeStore{}
	h := newIdleHarness(t, t.TempDir(), Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
		TeamTemplates: &TeamTemplatesConfig{Size: Size{VCPUs: 4, MemMiB: 4096}},
		DiskStats: func() (int64, int64, error) {
			return 10, 100, nil // 90% used (emergency tier)
		},
		EvictPaused: &EvictPausedOptions{},
	})
	h.m.SetStore(store, nil)
	tpl := "u00000000000000000000000000000001"
	id, _ := h.pausedLocal()
	// Mark sandbox as an old-shape team template whose golden is recoverOnly after a host resize.
	s, err := h.m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.template = tpl
	s.shape = Size{VCPUs: 2, MemMiB: 2048}
	s.mu.Unlock()
	h.m.tt.mu.Lock()
	h.m.tt.ready[tpl] = teamTemplateInfo{
		team: me.Team, size: Size{VCPUs: 2, MemMiB: 2048}, recoverOnly: true,
	}
	h.m.tt.mu.Unlock()

	h.now = h.now.Add(72 * time.Hour)
	if ev := h.m.EvictPausedLocal(func(Info) bool { return true }); len(ev) != 0 {
		t.Fatalf("evicted recoverOnly team-template sandbox %+v, want 0", ev)
	}
}

func TestEvictPausedLocal_StaleMarkerWithoutCommittedFloorDiscardedOnRecover(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
	})
	id, _ := h.pausedLocal()
	// Simulate an incomplete crash marker at epoch 1 while the live checkpoint is still on disk and no floor >= 2 exists.
	if err := writeEvictedMarker(root, EvictedSandbox{Team: me.Team, ID: id, Epoch: 1, Base: "z1"}); err != nil {
		t.Fatal(err)
	}
	h2 := newIdleHarness(t, root, Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
	})
	h2.m.Recover()
	if got := h2.m.PendingEvictions(); len(got) != 0 {
		t.Fatalf("stale marker without floor >= 2 should be discarded, got %+v", got)
	}
	if _, err := h2.m.get(me, id); err != nil {
		t.Fatalf("live checkpoint %s should remain served after discarding stale marker: %v", id, err)
	}
}

func TestEvictPausedLocal_FloorWriteFailureLeavesLiveCheckpointIntactAcrossRestart(t *testing.T) {
	store := &fakeStore{}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
		DiskStats: func() (int64, int64, error) {
			return 20, 100, nil // 80% used
		},
		EvictPaused: &EvictPausedOptions{},
	})
	h.m.SetStore(store, nil)
	id, _ := h.pausedLocal()
	h.now = h.now.Add(30 * time.Hour)

	// Force raiseFloor to fail before writing .epochs/<id> (read-only .epochs dir: epochFloor returns 0/ENOENT,
	// while replaceSynced fails to create the temp file).
	epochsPath := filepath.Join(root, epochsDir)
	if err := os.MkdirAll(epochsPath, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(epochsPath, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(epochsPath, 0o750) }()
	ev := h.m.EvictPausedLocal(func(Info) bool { return true })
	if len(ev) != 0 {
		t.Fatalf("evicted %+v despite floor-write failure, want 0", ev)
	}
	// Sandbox must stay live, unquarantined, and marker cleaned up since diskFloor is provably 0 (<= ep).
	if _, err := h.m.get(me, id); err != nil {
		t.Fatalf("sandbox %s lost after floor-write failure: %v", id, err)
	}
	if _, err := os.Stat(filepath.Join(root, evictedDir, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".evicted/%s should be removed after pre-write floor failure, stat err=%v", id, err)
	}
	// Restore permissions and simulate daemon restart: Recover still serves the live checkpoint cleanly.
	_ = os.Chmod(epochsPath, 0o750)
	h2 := newIdleHarness(t, root, Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
	})
	h2.m.Recover()
	if _, err := h2.m.get(me, id); err != nil {
		t.Fatalf("after restart, live checkpoint %s missing: %v", id, err)
	}
	if got := h2.m.PendingEvictions(); len(got) != 0 {
		t.Fatalf("after restart, PendingEvictions = %+v, want empty", got)
	}
}

func TestEvictPausedLocal_CommittedFloorKeepsMarkerOnShutdownOrLateSyncError(t *testing.T) {
	store := &fakeStore{}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
		DiskStats: func() (int64, int64, error) {
			return 20, 100, nil // 80% used
		},
		EvictPaused: &EvictPausedOptions{},
	})
	h.m.SetStore(store, nil)
	id, _ := h.pausedLocal()
	h.now = h.now.Add(30 * time.Hour)

	// 1. Concurrent shutdown right after floor write: mark m.stopping inside current() so takeForEviction fails after
	//    raiseFloor commits ep+1; marker MUST stay on disk so restart replays eviction cleanly.
	ev := h.m.EvictPausedLocalWithMeta(func(i Info) (*EvictedStoredMeta, bool) {
		h.m.mu.Lock()
		h.m.stopping = true
		h.m.mu.Unlock()
		return &EvictedStoredMeta{Base: "z1", Bytes: 512}, true
	})
	if len(ev) != 0 {
		t.Fatalf("evicted %+v during concurrent shutdown, want 0", ev)
	}
	if _, err := os.Stat(filepath.Join(root, evictedDir, id)); err != nil {
		t.Fatalf(".evicted/%s must be retained when floor >= ep+1 committed before !taken: %v", id, err)
	}
	h2 := newIdleHarness(t, root, Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
	})
	h2.m.Recover()
	pending := h2.m.PendingEvictions()
	if len(pending) != 1 || pending[0].ID != id || pending[0].Base != "z1" {
		t.Fatalf("after shutdown+restart with committed floor, PendingEvictions = %+v, want [%s]", pending, id)
	}

	// 2. Floor already on disk (>= ep+1) when raiseFloor returns an error (e.g. post-replace syncDir failure on a
	//    read-only directory): marker MUST stay on disk and replay on restart.
	root2 := t.TempDir()
	h3 := newIdleHarness(t, root2, Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
		DiskStats: func() (int64, int64, error) {
			return 20, 100, nil
		},
		EvictPaused: &EvictPausedOptions{},
	})
	h3.m.SetStore(store, nil)
	id2, _ := h3.pausedLocal()
	h3.now = h3.now.Add(30 * time.Hour)
	// Pre-write floor=2 (as if replaceSynced succeeded) and remove read permission on .epochs dir so syncDir fails.
	epDir := filepath.Join(root2, epochsDir)
	if err := os.MkdirAll(epDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(epDir, id2), []byte("2"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Make .epochs unreadable-to-open-for-sync (0o111 lets stat/read of known child file succeed, while os.Open(dir) fails).
	if err := os.Chmod(epDir, 0o111); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(epDir, 0o750) }()
	if got := h3.m.EvictPausedLocalWithMeta(func(Info) (*EvictedStoredMeta, bool) {
		return &EvictedStoredMeta{Base: "z1", Bytes: 256}, true
	}); len(got) != 0 {
		t.Fatalf("evicted %+v despite syncDir failure, want 0", got)
	}
	_ = os.Chmod(epDir, 0o750)
	if _, err := os.Stat(filepath.Join(root2, evictedDir, id2)); err != nil {
		t.Fatalf(".evicted/%s must be retained when floor=2 already exists on disk: %v", id2, err)
	}
	h4 := newIdleHarness(t, root2, Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
	})
	h4.m.Recover()
	pending2 := h4.m.PendingEvictions()
	if len(pending2) != 1 || pending2[0].ID != id2 || pending2[0].Base != "z1" {
		t.Fatalf("after post-replace floor sync failure + restart, PendingEvictions = %+v, want [%s]", pending2, id2)
	}
}

func TestEvictPausedByID_EvictsOnlyNamedStoredCurrentAndRefusesOthers(t *testing.T) {
	root := t.TempDir()
	store := &fakeStore{}
	// EvictPaused is nil (watermark eviction disabled): explicit operator by-ID eviction still works when stored-current.
	h := newIdleHarness(t, root, Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 6,
		KeepLocalRoom: true, PausedRoomFor: 10 * time.Minute,
	})
	h.m.SetStore(store, nil)

	evictID, _ := h.pausedLocal()
	keepID, _ := h.pausedLocal()
	notCurID, _ := h.pausedLocal()
	runID, _ := h.create()
	metaFn := func(i Info) (*EvictedStoredMeta, bool) {
		if i.ID == notCurID {
			return nil, false
		}
		return &EvictedStoredMeta{Base: "z1.default", Bytes: 512}, true
	}

	// Refuses running, not_stored_current, wrong team, and missing ID without touching anything.
	if _, reason, ok := h.m.EvictPausedByID(me.Team, runID, metaFn); ok || reason != "not_paused" {
		t.Fatalf("running: got ok=%v reason=%q, want false/not_paused", ok, reason)
	}
	if _, reason, ok := h.m.EvictPausedByID(me.Team, notCurID, metaFn); ok || reason != "not_stored_current" {
		t.Fatalf("not_stored_current: got ok=%v reason=%q, want false/not_stored_current", ok, reason)
	}
	if _, reason, ok := h.m.EvictPausedByID("other-team", evictID, metaFn); ok || reason != "team_mismatch" {
		t.Fatalf("team_mismatch: got ok=%v reason=%q, want false/team_mismatch", ok, reason)
	}
	if _, reason, ok := h.m.EvictPausedByID(me.Team, "missing-id", metaFn); ok || reason != "not_found" {
		t.Fatalf("not_found: got ok=%v reason=%q, want false/not_found", ok, reason)
	}

	// Evicts ONLY evictID; keepID, notCurID, and runID stay intact in local NVMe.
	ev, reason, ok := h.m.EvictPausedByID(me.Team, evictID, metaFn)
	if !ok || reason != "" || ev.ID != evictID || ev.Base != "z1.default" || ev.Bytes != 512 {
		t.Fatalf("EvictPausedByID(%s) = (%+v, %q, %v)", evictID, ev, reason, ok)
	}
	if _, err := h.m.get(me, evictID); err == nil {
		t.Fatalf("%s still exists locally after EvictPausedByID", evictID)
	}
	if _, err := h.m.get(me, keepID); err != nil {
		t.Fatalf("sibling keepID disturbed: %v", err)
	}
	if _, err := h.m.get(me, notCurID); err != nil {
		t.Fatalf("sibling notCurID disturbed: %v", err)
	}
	if _, err := h.m.get(me, runID); err != nil {
		t.Fatalf("sibling runID disturbed: %v", err)
	}
	// Durable marker and raised epoch floor are persisted.
	if _, err := os.Stat(filepath.Join(root, evictedDir, evictID)); err != nil {
		t.Fatalf("missing durable marker for %s: %v", evictID, err)
	}
	if floor, unread := epochFloor(root, evictID); unread || floor < ev.Epoch+1 {
		t.Fatalf("epochFloor(%s) = (%d, %v), want >= %d", evictID, floor, unread, ev.Epoch+1)
	}
	// Resume on the evicted box returns ErrEvicted (never 404).
	if _, _, _, _, _, _, _, err := h.m.ResumeForTimed(context.Background(), me, evictID, 0, false); !errors.Is(err, ErrEvicted) {
		t.Fatalf("ResumeForTimed after EvictPausedByID: got %v, want ErrEvicted", err)
	}
}

func TestDiskHeadroomBytesExcludesReserveOwedAndPausedCreditsAndSignalsPressure(t *testing.T) {
	ctx := context.Background()
	const (
		totalBytes = int64(100) << 30
		reserveMiB = 10 << 10 // 10 GiB reserve
		diskMiB    = 8 << 10  // 8 GiB VM disk obligation
	)
	freeBytes := int64(40) << 30 // 40 GiB free
	pressureCalls := 0
	h := newIdleHarness(t, t.TempDir(), Options{
		Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 8,
		DiskReserveMiB: reserveMiB,
		DiskMiB:        map[string]int{"t2": diskMiB},
		DiskFree:       func() (int64, error) { return freeBytes, nil },
		DiskStats:      func() (int64, int64, error) { return freeBytes, totalBytes, nil },
		EvictPaused:    &EvictPausedOptions{},
	})
	h.m.SetOnDiskPressure(func() bool { pressureCalls++; return false })

	// With no VMs: headroom = 40 GiB - 10 GiB reserve = 30 GiB.
	f, tot, head, ok := h.m.DiskHeadroomBytes()
	if !ok || f != freeBytes || tot != totalBytes || head != int64(30)<<30 {
		t.Fatalf("DiskHeadroomBytes (idle) = (%d, %d, %d, %v), want headroom %d", f, tot, head, ok, int64(30)<<30)
	}

	// Create and pause a sandbox in memory: its 8 GiB pausedDiskMiB credit is STILL excluded from staging headroom
	// so staging can never crowd out its future resume!
	id, _ := h.create()
	if err := h.m.Pause(ctx, me, id); err != nil {
		t.Fatalf("pause: %v", err)
	}
	_, _, headPaused, ok := h.m.DiskHeadroomBytes()
	if !ok || headPaused > int64(22)<<30 {
		t.Fatalf("DiskHeadroomBytes (with 8 GiB paused sandbox) = %d, want <= 22 GiB (must exclude pausedDiskMiB)", headPaused)
	}

	// When disk is tight on Resume, OnDiskPressure fires non-blockingly and admission returns immediately (no stall).
	freeBytes = int64(12) << 30 // only 2 GiB above 10 GiB reserve, < 8 GiB needed
	if err := h.m.Resume(ctx, me, id); err == nil {
		t.Fatalf("expected ErrDiskFull when disk is genuinely short")
	}
	if pressureCalls == 0 {
		t.Fatalf("expected OnDiskPressure to be signaled on tight disk")
	}
}
