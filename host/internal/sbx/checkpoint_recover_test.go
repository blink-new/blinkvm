package sbx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func testAuthServer(t *testing.T, m *Manager, o Owner) (http.Handler, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	tok := signToken(priv, Claims{Team: o.Team, Session: o.Session, Scope: "sandbox", Exp: time.Now().Unix() + 300})
	return (&Server{M: m, Tokens: v}).Handler(), tok
}

func mustFindInfo(t *testing.T, m *Manager, o Owner, id string) Info {
	t.Helper()
	for _, info := range m.List(o) {
		if info.ID == id {
			return info
		}
	}
	t.Fatalf("sandbox %s not found in List", id)
	return Info{}
}

func TestCheckpointOptionsValidationAndCadence(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})

	// 1. Default create -> 60s checkpointSeconds, autoRecover=false.
	defCr, _, err := h.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{})
	if err != nil {
		t.Fatalf("Create default: %v", err)
	}
	info := mustFindInfo(t, h.m, me, defCr.ID)
	if info.CheckpointSeconds != DefaultCheckpointSeconds {
		t.Fatalf("default checkpointSeconds = %d, want %d", info.CheckpointSeconds, DefaultCheckpointSeconds)
	}
	if info.AutoRecover {
		t.Fatalf("default autoRecover = true, want false")
	}

	// 2. Explicit checkpointSeconds=0 (disabled) and autoRecover=true.
	zero := 0
	offCr, _, err := h.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{
		CheckpointSeconds: &zero,
		AutoRecover:       true,
	})
	if err != nil {
		t.Fatalf("Create off: %v", err)
	}
	offInfo := mustFindInfo(t, h.m, me, offCr.ID)
	if offInfo.CheckpointSeconds != 0 || !offInfo.AutoRecover {
		t.Fatalf("offInfo = %+v, want checkpointSeconds=0 autoRecover=true", offInfo)
	}

	// 3. Explicit custom interval (15s).
	fifteen := 15
	fastCr, _, err := h.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{
		CheckpointSeconds: &fifteen,
	})
	if err != nil {
		t.Fatalf("Create 15s: %v", err)
	}

	// Verify StoredCandidates disables periodic checkpoints for every sandbox regardless of requested cadence.
	byID := map[string]StoredCandidate{}
	for _, c := range h.m.StoredCandidates() {
		byID[c.Ref.ID] = c
	}
	if byID[defCr.ID].CheckpointEvery >= 0 {
		t.Fatalf("default candidate CheckpointEvery = %v, want < 0 (periodic disabled)", byID[defCr.ID].CheckpointEvery)
	}
	if byID[offCr.ID].CheckpointEvery >= 0 {
		t.Fatalf("disabled candidate CheckpointEvery = %v, want < 0", byID[offCr.ID].CheckpointEvery)
	}
	if byID[fastCr.ID].CheckpointEvery >= 0 {
		t.Fatalf("15s candidate CheckpointEvery = %v, want < 0 (periodic disabled)", byID[fastCr.ID].CheckpointEvery)
	}

	// 4. HTTP validation bounds: reject -1, 5, 90000; accept 0 and 15.
	srv, tok := testAuthServer(t, h.m, me)
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}
	for _, bad := range []string{
		`{"template":"t2","checkpointSeconds":-1}`,
		`{"template":"t2","checkpointSeconds":5}`,
		`{"template":"t2","checkpointSeconds":90000}`,
	} {
		w := post(bad)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("POST %s -> %d (%s), want 400", bad, w.Code, w.Body.String())
		}
	}
	w := post(`{"template":"t2","checkpointSeconds":15,"autoRecover":true}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("POST valid -> %d (%s), want 201", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if resp["checkpointSeconds"] != float64(0) || resp["autoRecover"] != true {
		t.Fatalf("unexpected create response fields: %+v", resp)
	}
}

func TestRunningCheckpointAdvancesMetadataWithoutInterruptingWorkload(t *testing.T) {
	st := &fakeStore{}
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	cr, _, err := h.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	id := cr.ID
	// Run two periodic checkpoints while the sandbox stays active.
	for wantRev := int64(1); wantRev <= 2; wantRev++ {
		if _, err := h.m.Checkpoint(context.Background(), me, id); err != nil {
			t.Fatalf("Checkpoint #%d: %v", wantRev, err)
		}
		info := mustFindInfo(t, h.m, me, id)
		if info.State != StateActive {
			t.Fatalf("state after running checkpoint #%d = %q, want active", wantRev, info.State)
		}
		if info.CheckpointRev != wantRev {
			t.Fatalf("checkpointRev = %d, want %d", info.CheckpointRev, wantRev)
		}
		if info.LastCheckpointAt == nil || info.LastCheckpointAt.IsZero() {
			t.Fatalf("lastCheckpointAt was nil/zero after checkpoint #%d", wantRev)
		}
		// Workload continues serving without error.
		done, _, err := h.m.Use(context.Background(), me, id)
		if err != nil {
			t.Fatalf("Use after checkpoint #%d: %v", wantRev, err)
		}
		done()
	}
	_, _, calls := st.last()
	if calls != 2 {
		t.Fatalf("store.Checkpointed called %d times, want 2", calls)
	}
}

func TestMarkInterruptedAndRecoverAdoptedCrossHost(t *testing.T) {
	st := &fakeStore{}
	h1 := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	fifteen := 15
	cr, _, err := h1.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{
		CheckpointSeconds: &fifteen,
		AutoRecover:       true,
	})
	if err != nil {
		t.Fatalf("Create on host A: %v", err)
	}
	id := cr.ID
	// Save a running checkpoint (as on periodic tick or Spot final flush).
	if _, err := h1.m.Checkpoint(context.Background(), me, id); err != nil {
		t.Fatalf("Checkpoint on host A: %v", err)
	}
	_, ckptDir, calls := st.last()
	if calls != 1 {
		t.Fatalf("store calls = %d, want 1", calls)
	}

	// Spot 2-minute notice marks active sandboxes interrupted.
	notice := time.Now().UTC().Add(2 * time.Minute)
	affected := h1.m.MarkInterrupted("spot_interruption", notice)
	if len(affected) != 1 || affected[0] != id {
		t.Fatalf("MarkInterrupted affected = %v, want [%s]", affected, id)
	}
	info1 := mustFindInfo(t, h1.m, me, id)
	if info1.State != StateInterrupted {
		t.Fatalf("state after MarkInterrupted = %q, want interrupted", info1.State)
	}
	if _, _, err := h1.m.Use(context.Background(), me, id); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("Use interrupted sandbox = %v, want ErrInterrupted", err)
	}
	// HTTP route surfaces 409 sandbox_interrupted.
	srv, tok := testAuthServer(t, h1.m, me)
	req := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/"+id+"/processes", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("HTTP call on interrupted sandbox = %d (%s), want 409", w.Code, w.Body.String())
	}

	// Host B adopts the checkpoint from S3 and recovers it live.
	h2 := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	stage := filepath.Join(h2.m.LocalRoot(), ".stage-"+id)
	copyTree(t, ckptDir, stage)
	if err := h2.m.AdoptLocal(me, id, stage, 2); err != nil {
		t.Fatalf("AdoptLocal on host B: %v", err)
	}
	wantExpires := h2.m.clock().Add(20 * time.Minute).Truncate(time.Second)
	recovered, err := h2.m.RecoverAdopted(context.Background(), me, id, RecoverOptions{
		HostID:   "host-b",
		Epoch:    2,
		Expires:  wantExpires,
		Activate: true,
	})
	if err != nil {
		t.Fatalf("RecoverAdopted on host B: %v", err)
	}
	if !recovered.Expires.Equal(wantExpires) {
		t.Fatalf("recovered expires = %v, want %v", recovered.Expires, wantExpires)
	}
	if recovered.State != StateActive {
		t.Fatalf("recovered state = %q, want active", recovered.State)
	}
	if recovered.CheckpointSeconds != 0 || !recovered.AutoRecover {
		t.Fatalf("recovered config unexpected: %+v", recovered)
	}
	if recovered.CheckpointRev < 1 || recovered.LastCheckpointAt == nil || recovered.LastCheckpointAt.IsZero() {
		t.Fatalf("checkpoint metadata not preserved across recovery: %+v", recovered)
	}
	var sawRecovered bool
	for _, ev := range recovered.Events {
		if ev.Type == "sandbox.recovered" {
			sawRecovered = true
			break
		}
	}
	if !sawRecovered {
		t.Fatalf("missing sandbox.recovered event on host B: %+v", recovered.Events)
	}
	// Recovered sandbox serves requests immediately.
	done, _, err := h2.m.Use(context.Background(), me, id)
	if err != nil {
		t.Fatalf("Use after recovery on host B: %v", err)
	}
	done()
}

func TestInterruptedCheckedBeforeLeaseSortedIDsAndFailedCheckpointMonotonic(t *testing.T) {
	st := &fakeStore{}
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	h.m.EnableLeases()

	cr1, _, err := h.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{})
	if err != nil {
		t.Fatalf("Create 1: %v", err)
	}
	cr2, _, err := h.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{})
	if err != nil {
		t.Fatalf("Create 2: %v", err)
	}

	// Expire leases so leaseCheck would return ErrLeaseExpired if invoked first.
	h.m.mu.Lock()
	s1 := h.m.live[cr1.ID]
	h.m.mu.Unlock()
	s1.mu.Lock()
	s1.leaseUntil = h.m.clock().Add(-time.Minute)
	s1.mu.Unlock()

	ids := h.m.MarkInterrupted("spot_interruption", h.m.clock().Add(2*time.Minute))
	if !slices.IsSorted(ids) || len(ids) != 2 {
		t.Fatalf("MarkInterrupted ids = %v, want 2 sorted ids", ids)
	}
	if _, _, err := h.m.Use(context.Background(), me, cr1.ID); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("Use err = %v, want ErrInterrupted", err)
	}
	if _, err := h.m.Exec(context.Background(), me, cr1.ID, "echo hi"); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("Exec err = %v, want ErrInterrupted", err)
	}
	if err := h.m.Resume(context.Background(), me, cr1.ID); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("Resume err = %v, want ErrInterrupted", err)
	}
	s1.mu.Lock()
	_, forkErr := h.m.validateParentForForkLocked(s1, me.Team)
	s1.mu.Unlock()
	if !errors.Is(forkErr, ErrInterrupted) {
		t.Fatalf("validateParentForForkLocked err = %v, want ErrInterrupted", forkErr)
	}
	_ = cr2

	// Failed running checkpoint keeps checkpointRev monotonic and advances LastCheckpoint attempt timestamp.
	h2 := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	cr3, _, err := h2.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{})
	if err != nil {
		t.Fatalf("Create 3: %v", err)
	}
	if _, err := h2.m.Checkpoint(context.Background(), me, cr3.ID); err != nil {
		t.Fatalf("Checkpoint 1: %v", err)
	}
	h2.nowMu.Lock()
	h2.now = h2.now.Add(20 * time.Second)
	attemptAt := h2.now
	h2.nowMu.Unlock()
	h2.m.mu.Lock()
	s3 := h2.m.live[cr3.ID]
	h2.m.mu.Unlock()
	ic := s3.clone.(*idleClone)
	ic.mu2.Lock()
	ic.inLocal = true // forces CheckpointRunning to return an error
	ic.mu2.Unlock()
	if _, err := h2.m.Checkpoint(context.Background(), me, cr3.ID); err == nil {
		t.Fatal("expected Checkpoint 2 to fail")
	}
	ic.mu2.Lock()
	ic.inLocal = false
	ic.mu2.Unlock()
	if info := mustFindInfo(t, h2.m, me, cr3.ID); info.CheckpointRev != 2 {
		t.Fatalf("checkpointRev after failed attempt = %d, want monotonic 2", info.CheckpointRev)
	}
	var found bool
	for _, c := range h2.m.StoredCandidates() {
		if c.Ref.ID == cr3.ID {
			found = true
			if !c.LastCheckpoint.Equal(attemptAt) {
				t.Fatalf("LastCheckpoint = %v, want attempt time %v", c.LastCheckpoint, attemptAt)
			}
		}
	}
	if !found {
		t.Fatalf("sandbox %s missing from StoredCandidates", cr3.ID)
	}
}

func TestRecoverAdoptedFailClosedSecretPolicyPausedOnActivateFailAndRetiredEvent(t *testing.T) {
	st := &fakeStore{}
	h1 := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	cr, _, err := h1.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := h1.m.Checkpoint(context.Background(), me, cr.ID); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	_, ckptDir, _ := st.last()

	h2 := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	stage := filepath.Join(h2.m.LocalRoot(), ".stage-"+cr.ID)
	copyTree(t, ckptDir, stage)
	// Ensure sandbox.json.retired is the only record file present to exercise crash-consistent retired checkpoint promotion.
	if _, err := os.Stat(filepath.Join(stage, retiredName)); errors.Is(err, os.ErrNotExist) {
		if err := os.Rename(filepath.Join(stage, recordName), filepath.Join(stage, retiredName)); err != nil {
			t.Fatalf("rename retired record: %v", err)
		}
	} else if err != nil {
		t.Fatalf("stat retired record: %v", err)
	} else {
		_ = os.Remove(filepath.Join(stage, recordName))
	}
	if err := h2.m.AdoptLocal(me, cr.ID, stage, 2); err != nil {
		t.Fatalf("AdoptLocal from retired: %v", err)
	}
	adopted := mustFindInfo(t, h2.m, me, cr.ID)
	var sawRolledBack bool
	for _, ev := range adopted.Events {
		if ev.Type == "rolled_back" {
			sawRolledBack = true
			break
		}
	}
	if !sawRolledBack {
		t.Fatalf("expected rolled_back event on retired adoption, got %+v", adopted.Events)
	}

	// Missing required secret policy fails closed without activating the sandbox.
	if _, err := h2.m.RecoverAdopted(context.Background(), me, cr.ID, RecoverOptions{
		HostID:              "host-b",
		Epoch:               2,
		Activate:            true,
		RequireSecretPolicy: true,
	}); !errors.Is(err, ErrSecretPolicyRequired) {
		t.Fatalf("RecoverAdopted without required secret policy err = %v, want ErrSecretPolicyRequired", err)
	}
	if info := mustFindInfo(t, h2.m, me, cr.ID); info.State == StateActive {
		t.Fatalf("sandbox activated despite missing required secret policy: %+v", info)
	}

	// Failed activation preserves paused=true in memory and in record.
	h2.m.mu.Lock()
	s2 := h2.m.live[cr.ID]
	h2.m.mu.Unlock()
	s2.clone.(*idleClone).failRun.Store(true)
	if _, err := h2.m.RecoverAdopted(context.Background(), me, cr.ID, RecoverOptions{
		HostID:   "host-b",
		Epoch:    2,
		Activate: true,
	}); err == nil {
		t.Fatal("expected RecoverAdopted to fail when Activate fails")
	}
	s2.mu.Lock()
	paused := s2.paused
	s2.mu.Unlock()
	if !paused {
		t.Fatal("expected sandbox to remain paused=true after failed Activate")
	}
}

func TestSecretPolicyRequiredPersistsInLocalRecordAndFailsClosedOnWakeAndRecover(t *testing.T) {
	st := &fakeStore{}
	h1 := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	cr, _, err := h1.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	h1.m.mu.Lock()
	s1 := h1.m.live[cr.ID]
	h1.m.mu.Unlock()
	s1.mu.Lock()
	s1.secretPolicyRequired = true
	s1.mu.Unlock()

	if _, err := h1.m.Checkpoint(context.Background(), me, cr.ID); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	_, ckptDir, _ := st.last()

	rawRec, err := os.ReadFile(filepath.Join(ckptDir, retiredName))
	if errors.Is(err, os.ErrNotExist) {
		rawRec, err = os.ReadFile(filepath.Join(ckptDir, recordName))
	}
	if err != nil {
		t.Fatalf("read checkpoint record: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawRec, &parsed); err != nil {
		t.Fatalf("unmarshal record: %v", err)
	}
	if parsed["secretPolicyRequired"] != true {
		t.Fatalf("expected secretPolicyRequired=true in localRecord, got %+v", parsed)
	}

	// Host B has no secret proxy configured and adopts the checkpoint: both Use (bindSecretProxyForWakeLocked)
	// and RecoverAdopted (even when opts.RequireSecretPolicy is false) must refuse activation fail-closed.
	h2 := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	stage := filepath.Join(h2.m.LocalRoot(), ".stage-"+cr.ID)
	copyTree(t, ckptDir, stage)
	if err := h2.m.AdoptLocal(me, cr.ID, stage, 2); err != nil {
		t.Fatalf("AdoptLocal on host B: %v", err)
	}
	if _, _, err := h2.m.Use(context.Background(), me, cr.ID); !errors.Is(err, ErrSecretPolicyRequired) {
		t.Fatalf("Use on adopted secret-policy sandbox without proxy err = %v, want ErrSecretPolicyRequired", err)
	}
	if _, err := h2.m.RecoverAdopted(context.Background(), me, cr.ID, RecoverOptions{
		HostID:              "host-b",
		Epoch:               2,
		Activate:            true,
		RequireSecretPolicy: false,
	}); !errors.Is(err, ErrSecretPolicyRequired) {
		t.Fatalf("RecoverAdopted without secret policy err = %v, want ErrSecretPolicyRequired", err)
	}
	if info := mustFindInfo(t, h2.m, me, cr.ID); info.State == StateActive {
		t.Fatalf("secret-policy sandbox activated without policy: %+v", info)
	}
}

func TestUnsetCheckpointCadenceDelegationPreservedAcrossRestartAndRecovery(t *testing.T) {
	st := &fakeStore{}
	h1 := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	defCr, _, err := h1.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{})
	if err != nil {
		t.Fatalf("Create default: %v", err)
	}
	zero := 0
	offCr, _, err := h1.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{CheckpointSeconds: &zero})
	if err != nil {
		t.Fatalf("Create disabled: %v", err)
	}
	fifteen := 15
	fastCr, _, err := h1.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{CheckpointSeconds: &fifteen})
	if err != nil {
		t.Fatalf("Create 15s: %v", err)
	}

	h2 := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	for _, tc := range []struct {
		id string
	}{
		{id: defCr.ID},
		{id: offCr.ID},
		{id: fastCr.ID},
	} {
		if _, err := h1.m.Checkpoint(context.Background(), me, tc.id); err != nil {
			t.Fatalf("Checkpoint %s: %v", tc.id, err)
		}
		_, ckptDir, _ := st.last()
		rawRec, err := os.ReadFile(filepath.Join(ckptDir, retiredName))
		if errors.Is(err, os.ErrNotExist) {
			rawRec, err = os.ReadFile(filepath.Join(ckptDir, recordName))
		}
		if err != nil {
			t.Fatalf("read record %s: %v", tc.id, err)
		}
		var rec localRecord
		if err := json.Unmarshal(rawRec, &rec); err != nil {
			t.Fatalf("unmarshal record %s: %v", tc.id, err)
		}
		if rec.CheckpointSeconds == nil || *rec.CheckpointSeconds != 0 {
			t.Fatalf("%s: record CheckpointSeconds = %v, want 0", tc.id, rec.CheckpointSeconds)
		}
		// Simulate a pre-removal record.json that still carries checkpointSeconds: 60 on disk.
		sixty := 60
		rec.CheckpointSeconds = &sixty
		patched, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal legacy record %s: %v", tc.id, err)
		}
		targetName := recordName
		if _, statErr := os.Stat(filepath.Join(ckptDir, retiredName)); statErr == nil {
			targetName = retiredName
		}
		if err := os.WriteFile(filepath.Join(ckptDir, targetName), patched, 0o600); err != nil {
			t.Fatalf("write legacy record %s: %v", tc.id, err)
		}
		stage := filepath.Join(h2.m.LocalRoot(), ".stage-"+tc.id)
		copyTree(t, ckptDir, stage)
		if err := h2.m.AdoptLocal(me, tc.id, stage, 2); err != nil {
			t.Fatalf("AdoptLocal %s: %v", tc.id, err)
		}
		info := mustFindInfo(t, h2.m, me, tc.id)
		if info.CheckpointSeconds != 0 {
			t.Fatalf("%s: adopted legacy 60s record Info.CheckpointSeconds = %d, want 0", tc.id, info.CheckpointSeconds)
		}
	}
	byID := map[string]StoredCandidate{}
	for _, c := range h2.m.StoredCandidates() {
		byID[c.Ref.ID] = c
	}
	for _, id := range []string{defCr.ID, offCr.ID, fastCr.ID} {
		if byID[id].CheckpointEvery >= 0 {
			t.Fatalf("%s: adopted legacy 60s CheckpointEvery = %v, want < 0 (periodic disabled)", id, byID[id].CheckpointEvery)
		}
	}
}

// A host that keeps local sandboxes' room adopts a sandbox from the store only when its wake fits beside what it keeps,
// counting as free what a wake takes back (a ready clone); else ErrHostFull, and another host adopts it (issue 1290).
func TestAnAdoptionFitsItsWakeBesideTheKeptRoom(t *testing.T) {
	st := &fakeStore{}
	h1 := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	fifteen := 15
	cr, _, err := h1.m.CreateWithOptions(context.Background(), me, "t2", false, CreateOptions{CheckpointSeconds: &fifteen})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h1.m.Checkpoint(context.Background(), me, cr.ID); err != nil {
		t.Fatal(err)
	}
	_, ckptDir, _ := st.last()
	ctx := context.Background()
	h2 := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 2,
		Ready: map[string]int{"t2": 1}, KeepLocalRoom: true})
	// A local sandbox keeps one place, a running one holds the other: no room for another wake.
	id, _ := h2.goLocal()
	if got := h2.state(id); got != StateLocal {
		t.Fatalf("expected local: %s", got)
	}
	busy, _ := h2.create()
	stage := filepath.Join(h2.m.LocalRoot(), ".stage-"+cr.ID)
	copyTree(t, ckptDir, stage)
	if h2.m.RoomForWake(cr.ID, "t2") {
		t.Fatal("room for a wake where a local sandbox keeps the last place")
	}
	// A sandbox with a copy here is left to AdoptLocal's own check, made after that copy ends (issue 1305).
	if !h2.m.RoomForWake(busy, "t2") {
		t.Fatal("a sandbox with a copy here was checked before the copy ended")
	}
	if err := h2.m.AdoptLocal(me, cr.ID, stage, 2); !errors.Is(err, ErrHostFull) {
		t.Fatalf("an adoption with no room for its wake = %v, want ErrHostFull", err)
	}
	// With the running sandbox gone the refill puts a ready clone there: a wake ends it, so the room is there.
	if err := h2.m.Destroy(me, busy); err != nil {
		t.Fatal(err)
	}
	h2.m.mu.Lock()
	h2.m.o.KeepLocalRoom = false // let the refill fill the place (a refill keeps local room)
	h2.m.mu.Unlock()
	h2.m.refill(ctx)
	waitFor(t, func() bool { return h2.m.Stats().Ready["t2"] == 1 })
	h2.m.mu.Lock()
	h2.m.o.KeepLocalRoom = true
	h2.m.mu.Unlock()
	if err := h2.m.AdoptLocal(me, cr.ID, stage, 2); err != nil {
		t.Fatalf("an adoption whose wake may end a ready clone: %v", err)
	}
}
