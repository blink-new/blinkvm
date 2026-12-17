package sbx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

type errBodyReader struct{ reads atomic.Int32 }

func (r *errBodyReader) Read(p []byte) (int, error) {
	r.reads.Add(1)
	return 0, io.EOF
}

type hardeningClone struct {
	team       string
	id         string
	setIDTo    atomic.Value
	root       string
	dir        string
	toLocalErr error
	toLocalN   atomic.Int32
	removeErr  error
	destroyHit chan struct{}
	destroyRel chan struct{}
	gone       chan struct{}
}

func (c *hardeningClone) Team() string                   { return c.team }
func (c *hardeningClone) SetID(id string)                { c.setIDTo.Store(id); c.id = id }
func (c *hardeningClone) Activate(context.Context) error { return nil }
func (c *hardeningClone) Pause(context.Context) error    { return nil }
func (c *hardeningClone) Resume(context.Context) error   { return nil }
func (c *hardeningClone) Exec(context.Context, string) (Result, error) {
	return Result{Code: 0}, nil
}
func (c *hardeningClone) Destroy() error {
	if c.destroyHit != nil {
		select {
		case <-c.destroyHit:
		default:
			close(c.destroyHit)
		}
	}
	if c.destroyRel != nil {
		<-c.destroyRel
	}
	return nil
}
func (c *hardeningClone) Gone() <-chan struct{} { return c.gone }
func (c *hardeningClone) CanGoLocal() bool      { return true }
func (c *hardeningClone) LocalDir() string      { return c.dir }
func (c *hardeningClone) CheckpointDir() string { return c.dir }
func (c *hardeningClone) ToLocal(_ context.Context, record []byte) error {
	c.toLocalN.Add(1)
	if c.toLocalErr != nil {
		return c.toLocalErr
	}
	dir := filepath.Join(c.root, c.id)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	lb, _ := json.Marshal(JailedMeta{Jailed: true, Team: c.team, VM: c.id, Name: "c-1", Entry: "k1", VCPUs: 1, MemMiB: 256})
	_ = os.WriteFile(filepath.Join(dir, "local.json"), lb, 0o640)
	_ = os.WriteFile(filepath.Join(dir, recordName), record, 0o640)
	c.dir = dir
	return nil
}
func (c *hardeningClone) FromLocal(context.Context) error { return nil }
func (c *hardeningClone) RemoveCheckpoint() error         { return c.removeErr }

type hardeningRuntime struct {
	mu          sync.Mutex
	root        string
	shared      bool
	nextClone   func(team, template, id string) *hardeningClone
	cleaned     []string
	cleanErr    error
	swept       []string
	adoptedKept []struct{ team, vm, name, entry string }
}

func (r *hardeningRuntime) Templates() []string { return []string{"default"} }
func (r *hardeningRuntime) Shared() bool        { return r.shared }
func (r *hardeningRuntime) LocalRoot() string   { return r.root }
func (r *hardeningRuntime) Restore(ctx context.Context, t, id string) (Clone, error) {
	return r.RestoreFor(ctx, "", t, id, false)
}
func (r *hardeningRuntime) RestoreFor(_ context.Context, team, t, id string, _ bool) (Clone, error) {
	r.mu.Lock()
	fn := r.nextClone
	r.mu.Unlock()
	if fn != nil {
		return fn(team, t, id), nil
	}
	return &hardeningClone{team: team, id: id, root: r.root}, nil
}
func (r *hardeningRuntime) Recover(dir string) (Clone, error) {
	return r.RecoverFor("", dir)
}
func (r *hardeningRuntime) RecoverFor(team, dir string) (Clone, error) {
	return &hardeningClone{team: team, id: filepath.Base(dir), root: r.root, dir: dir}, nil
}
func (r *hardeningRuntime) RemoveJailedCheckpoints(team, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cleaned = append(r.cleaned, team+"/"+id)
	return r.cleanErr
}
func (r *hardeningRuntime) SweepOrphanedJailedCheckpoints(referenced func(team, vm, name, entry string) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range r.adoptedKept {
		if !referenced(k.team, k.vm, k.name, k.entry) {
			r.swept = append(r.swept, k.entry)
		}
	}
}

func signHardeningToken(t *testing.T, priv ed25519.PrivateKey, team, session string) string {
	t.Helper()
	body, _ := json.Marshal(Claims{Team: team, Session: session, Scope: "sandbox", Exp: time.Now().Add(time.Minute).Unix()})
	unsigned := "v1." + base64.RawURLEncoding.EncodeToString(body)
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(unsigned)))
	return unsigned + "." + sig
}

func TestAllowedTeamsEnforcedOnRecoverGetAndActivate(t *testing.T) {
	root := t.TempDir()
	rt := &hardeningRuntime{root: root, shared: true}
	m := New(rt, Options{
		Max:          4,
		Idle:         -1,
		AllowedTeams: []string{"100001"},
		Sizes:        map[string]Size{"default": {VCPUs: 1, MemMiB: 256}},
	}, "h1")
	dir := filepath.Join(root, "h1-0000000000000001")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(localRecord{ID: "h1-0000000000000001", Team: "100002", Session: "s", Template: "default"})
	lb, _ := json.Marshal(JailedMeta{Jailed: true, Team: "100002", VM: "h1-0000000000000001", Name: "c-1", Entry: "k-disallowed", VCPUs: 1, MemMiB: 256})
	_ = os.WriteFile(filepath.Join(dir, recordName), rec, 0o640)
	_ = os.WriteFile(filepath.Join(dir, "local.json"), lb, 0o640)
	rt.adoptedKept = []struct{ team, vm, name, entry string }{
		{"100002", "h1-0000000000000001", "c-1", "k-disallowed"},
		{"100001", "h1-0000000000000099", "c-old", "k-orphan"},
	}
	if n := m.Recover(); n != 0 {
		t.Fatalf("Recover loaded %d sandboxes for disallowed team, want 0", n)
	}
	items, _ := quarantine.List(root)
	if len(items) != 1 {
		t.Fatalf("expected disallowed team's checkpoint to be quarantined, got %d items", len(items))
	}
	// Quarantined copy stays protected from orphan sweep; unreferenced checkpoint is swept.
	if len(rt.swept) != 1 || rt.swept[0] != "k-orphan" {
		t.Fatalf("swept entries = %v, want [k-orphan]", rt.swept)
	}

	// get/Owns and activate also reject a sandbox whose team is no longer in AllowedTeams.
	s := &sandbox{
		id:       "h1-0000000000000002",
		owner:    Owner{Team: "100002", Session: "s"},
		template: "default",
		clone:    &hardeningClone{team: "100002", id: "h1-0000000000000002", root: root, dir: dir},
		idle:     idleState{state: StateLocal},
	}
	m.live[s.id] = s
	if err := m.Owns(s.owner, s.id); !errors.Is(err, ErrTeamNotAllowed) {
		t.Fatalf("Owns disallowed team = %v, want ErrTeamNotAllowed", err)
	}
	s.mu.Lock()
	_, actErr := m.activate(context.Background(), s, "call")
	s.mu.Unlock()
	if !errors.Is(actErr, ErrTeamNotAllowed) {
		t.Fatalf("activate disallowed team = %v, want ErrTeamNotAllowed", actErr)
	}
}

func TestDeleteMarkRetainedWhenJailedCheckpointRemoveFailsAndFinishDeletesCleans(t *testing.T) {
	root := t.TempDir()
	clone := &hardeningClone{team: "100001", root: root, removeErr: errors.New("busy")}
	rt := &hardeningRuntime{
		root:      root,
		shared:    true,
		nextClone: func(team, template, id string) *hardeningClone { clone.id = id; return clone },
	}
	m := New(rt, Options{Max: 2, Idle: -1, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 256}}}, "h1")
	o := Owner{Team: "100001", Session: "s"}
	cr, err := m.Create(context.Background(), o, "default", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Destroy(o, cr.ID); err != nil {
		t.Fatal(err)
	}
	if !idMarkedDeleted(root, cr.ID) {
		t.Fatal("delete mark dropped despite RemoveCheckpoint returning an error")
	}
	// A subsequent restart runs finishDeletesWith, calls RemoveJailedCheckpoints, and clears the mark once it succeeds.
	rt.cleaned = nil
	m2 := New(rt, Options{Max: 2, Idle: -1, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 256}}}, "h1")
	m2.Recover()
	if idMarkedDeleted(root, cr.ID) {
		t.Fatal("delete mark remained after restart cleaned jailed checkpoints")
	}
	if len(rt.cleaned) != 1 || rt.cleaned[0] != "/"+cr.ID {
		t.Fatalf("cleaned jailed checkpoints = %v, want [/%s]", rt.cleaned, cr.ID)
	}
}

func TestTeamReadyHandoffSetsCloneID(t *testing.T) {
	readyClone := &hardeningClone{team: "100001", id: "h1-0000000000000000", root: t.TempDir()}
	rt := &hardeningRuntime{root: readyClone.root, shared: true}
	m := New(rt, Options{
		Max:        4,
		Idle:       -1,
		Ready:      map[string]int{"default": 1},
		ReadyTeams: []string{"100001"},
		Sizes:      map[string]Size{"default": {VCPUs: 1, MemMiB: 256}},
	}, "h1")
	m.mu.Lock()
	m.teamReady[teamTemplate{team: "100001", template: "default"}] = []Clone{readyClone}
	m.addVM("default", 1)
	m.mu.Unlock()
	wantID := "h1-abcdef0123456789"
	cr, err := m.CreateAs(context.Background(), Owner{Team: "100001", Session: "s"}, "default", false, wantID)
	if err != nil {
		t.Fatal(err)
	}
	if cr.From != "ready" {
		t.Fatalf("cr.From = %q, want ready", cr.From)
	}
	if got, _ := readyClone.setIDTo.Load().(string); got != wantID {
		t.Fatalf("SetID got %q, want %q", got, wantID)
	}
}

func TestDropVMGuardReleaseOutsideLockAndBudgetAdaptsWithoutMemCap(t *testing.T) {
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap:          capacity.Resources{VCPUs: 4, MemMiB: 2000},
		FloorCI:      capacity.Resources{VCPUs: 2, MemMiB: 1000},
		FloorSandbox: capacity.Resources{VCPUs: 1, MemMiB: 500},
	})
	rt := &hardeningRuntime{root: t.TempDir()}
	m := New(rt, Options{
		Max:    4,
		Idle:   -1,
		Budget: budget,
		Sizes:  map[string]Size{"default": {VCPUs: 1, MemMiB: 400}},
	}, "h1")
	// Verify Budget.Release never executes while Manager.mu is held (Stats locks Manager.mu).
	var onFreeRan atomic.Int32
	budget.OnFree(capacity.ClassSandbox, func() {
		_ = m.Stats()
		onFreeRan.Add(1)
	})
	o := Owner{Team: "100001", Session: "s"}
	cr, err := m.Create(context.Background(), o, "default", true)
	if err != nil {
		t.Fatal(err)
	}
	s := m.live[cr.ID]
	// Concurrent/duplicate dropVM calls only release once.
	s.mu.Lock()
	m.dropVM(s)
	m.dropVM(s)
	s.mu.Unlock()
	if got := budget.Used(capacity.ClassSandbox); got != (capacity.Resources{}) {
		t.Fatalf("budget used after dropVM = %+v, want zero", got)
	}
	if onFreeRan.Load() != 1 {
		t.Fatalf("OnFree count = %d, want 1", onFreeRan.Load())
	}

	// notifyBudgetFreed advances memFreedSeq so waiting resumes extend their progress window.
	beforeSeq := m.memFreedSeq
	m.notifyBudgetFreed()
	if m.memFreedSeq != beforeSeq+1 {
		t.Fatalf("memFreedSeq = %d, want %d", m.memFreedSeq, beforeSeq+1)
	}
	// With MemCapMiB == 0 and Budget set, roomPossible uses the shared budget headroom (1000 MiB available for sandboxes).
	if !m.roomPossible(nil, 900) {
		t.Fatal("roomPossible(900) = false with 1000 MiB shared budget room and MemCapMiB == 0")
	}
	if m.roomPossible(nil, 1100) {
		t.Fatal("roomPossible(1100) = true with 1000 MiB shared budget room and MemCapMiB == 0")
	}
}

func TestNegativeHeadroomAvoidsNeedlessEvictionAndFailedMoveClearsMovableMem(t *testing.T) {
	var held atomic.Int64
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap:     capacity.Resources{VCPUs: 4, MemMiB: 1000},
		HeldMem: func() int { return int(held.Load()) },
	})
	warmClone := &hardeningClone{root: t.TempDir()}
	rt := &hardeningRuntime{
		root:      warmClone.root,
		nextClone: func(team, template, id string) *hardeningClone { warmClone.id = id; return warmClone },
	}
	m := New(rt, Options{
		Max:    4,
		Idle:   -1,
		Budget: budget,
		Sizes:  map[string]Size{"default": {VCPUs: 1, MemMiB: 300}}, // memOf = 325
	}, "h1")
	o := Owner{Team: "100001", Session: "s"}
	cr, err := m.Create(context.Background(), o, "default", true)
	if err != nil {
		t.Fatal(err)
	}
	s := m.live[cr.ID]
	s.mu.Lock()
	s.idle.state = StateWarm
	m.syncMovable(s)
	s.mu.Unlock()
	// Push signed headroom to -100 (1000 - 775 - 325): moving warmClone (+325) yields only 225 < 325, so it must NOT move.
	held.Store(775)
	if _, err := m.Create(context.Background(), o, "default", true); !errors.Is(err, ErrHostFull) {
		t.Fatalf("create under negative headroom got %v, want ErrHostFull", err)
	}
	if warmClone.toLocalN.Load() != 0 {
		t.Fatalf("warm sandbox was needlessly evicted %d time(s) under negative headroom", warmClone.toLocalN.Load())
	}

	// Failed toLocal must update localRetry before syncMovable, leaving movableMem == 0 during backoff.
	warmClone.toLocalErr = errors.New("disk hiccup")
	s.mu.Lock()
	m.toLocal(context.Background(), s)
	gotMovable := s.movableMem.Load()
	s.mu.Unlock()
	if gotMovable != 0 {
		t.Fatalf("movableMem after failed toLocal = %d, want 0", gotMovable)
	}
}

func TestDropReadyHoldsBudgetUntilDestroyAndPrepareForHonorsStopping(t *testing.T) {
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 4, MemMiB: 2000}})
	hit, rel := make(chan struct{}), make(chan struct{})
	gone := make(chan struct{})
	rc := &hardeningClone{id: "r1", destroyHit: hit, destroyRel: rel, gone: gone}
	m := New(&hardeningRuntime{root: t.TempDir()}, Options{
		Max: 4, Idle: -1, Budget: budget, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 400}},
	}, "h1")
	budget.TryReserve(capacity.ClassSandbox, m.readyRes("default"))
	m.mu.Lock()
	m.ready["default"] = []Clone{rc}
	m.addVM("default", 1)
	m.mu.Unlock()

	done := make(chan bool, 1)
	go func() { done <- m.dropReady() }()
	<-hit
	if got := budget.Used(capacity.ClassSandbox).VCPUs; got != 1 {
		t.Fatalf("dropReady released budget before Destroy returned: vcpus=%d", got)
	}
	close(rel)
	if !<-done {
		t.Fatal("dropReady returned false")
	}
	if got := budget.Used(capacity.ClassSandbox).VCPUs; got != 1 {
		t.Fatalf("dropReady released budget before lingering Gone closed: vcpus=%d", got)
	}
	close(gone)
	deadline := time.Now().Add(2 * time.Second)
	for budget.Used(capacity.ClassSandbox).VCPUs != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := budget.Used(capacity.ClassSandbox).VCPUs; got != 0 {
		t.Fatalf("budget remained held after Gone closed: vcpus=%d", got)
	}

	// prepareFor discards and uncounts a clone if stopping became true mid-restore.
	prepDestroyed := make(chan struct{})
	rt := &hardeningRuntime{
		root: t.TempDir(),
		nextClone: func(_, _, id string) *hardeningClone {
			return &hardeningClone{id: id, destroyHit: prepDestroyed}
		},
	}
	m2 := New(rt, Options{
		Max: 4, Idle: -1, Budget: budget, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 400}},
	}, "h2")
	budget.TryReserve(capacity.ClassSandbox, m2.readyRes("default"))
	m2.mu.Lock()
	m2.filling["default"] = 1
	m2.addVM("default", 1)
	m2.stopping = true
	m2.mu.Unlock()
	m2.prepareFor(context.Background(), "", "default")
	select {
	case <-prepDestroyed:
	default:
		t.Fatal("prepareFor did not destroy ready clone restored after stopping=true")
	}
	if got := budget.Used(capacity.ClassSandbox); got != (capacity.Resources{}) {
		t.Fatalf("prepareFor leaked budget when stopping: %+v", got)
	}
}

func TestDiskReportCannotWakeNoDoubleCountAndStandaloneHeldMem(t *testing.T) {
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap:          capacity.Resources{VCPUs: 8, MemMiB: 8000, DiskMiB: 1000},
		FloorCI:      capacity.Resources{VCPUs: 4, MemMiB: 4000, DiskMiB: 600},
		FloorSandbox: capacity.Resources{VCPUs: 2, MemMiB: 2000, DiskMiB: 250},
	})
	budget.TryReserve(capacity.ClassCI, capacity.Resources{DiskMiB: 200})
	m := New(&hardeningRuntime{root: t.TempDir()}, Options{
		Max:            4,
		Idle:           -1,
		Budget:         budget,
		DiskFree:       func() (int64, error) { return int64(50000) << 20, nil },
		DiskReserveMiB: 1000,
		Sizes:          map[string]Size{"default": {VCPUs: 1, MemMiB: 500}},
		DiskMiB:        map[string]int{"default": 500},
	}, "h1")
	relJob, err := m.AdmitJob(context.Background(), 300)
	if err != nil {
		t.Fatalf("AdmitJob(300): %v", err)
	}
	defer relJob()
	m.live["h1-1"] = &sandbox{id: "h1-1", template: "default", idle: idleState{state: StateLocal}}
	m.cannotWake = map[string]int{"h1-1": m.diskOf("default")}
	rep := m.Disk()
	if rep.OwedMiB != 300 {
		t.Fatalf("Disk().OwedMiB = %d, want 300 (must not double-count live jobDiskMiB and ClassCI disk)", rep.OwedMiB)
	}
	if rep.CannotWake != 1 {
		t.Fatalf("Disk().CannotWake = %d, want 1 (must reflect shared budget disk headroom)", rep.CannotWake)
	}

	// Standalone jailed host (Budget == nil) still respects HeldMem for fenced slots.
	standalone := New(&hardeningRuntime{root: t.TempDir(), shared: true}, Options{
		Max:       4,
		Idle:      -1,
		MemCapMiB: 1000,
		HeldMem:   func() int { return 800 },
		Sizes:     map[string]Size{"default": {VCPUs: 1, MemMiB: 300}},
	}, "hs")
	if _, err := standalone.Create(context.Background(), Owner{Team: "100001", Session: "s"}, "default", true); !errors.Is(err, ErrHostFull) {
		t.Fatalf("standalone create ignoring HeldMem returned %v, want ErrHostFull", err)
	}
	if free := standalone.Memory().FreeMiB; free != 200 {
		t.Fatalf("standalone Memory().FreeMiB = %d, want 200", free)
	}
}

func TestSharedHostMetricsForbiddenAndProcStdinAuthorizesBeforeReadingBody(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	rt := &hardeningRuntime{root: t.TempDir(), shared: true}
	m := New(rt, Options{Max: 4, Idle: -1, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 256}}}, "h1")
	srv := &Server{M: m, Tokens: verifier}
	h := srv.Handler()
	tokA := signHardeningToken(t, priv, "100001", "sa")
	tokB := signHardeningToken(t, priv, "100002", "sb")

	for _, path := range []string{"/v1/stats", "/v1/memory", "/v1/disk"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+tokA)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("GET %s on shared host = %d (%s), want 403", path, w.Code, w.Body.String())
		}
	}

	cr, err := m.Create(context.Background(), Owner{Team: "100001", Session: "sa"}, "default", true)
	if err != nil {
		t.Fatal(err)
	}
	srv.procs.put(cr.ID, 42, procMeta{session: "ps-1", cmd: "cat"})
	body := &errBodyReader{}
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/"+cr.ID+"/processes/42/stdin", body)
	req.Header.Set("Authorization", "Bearer "+tokB)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant procStdin = %d (%s), want 404", w.Code, w.Body.String())
	}
	if body.reads.Load() != 0 {
		t.Fatalf("procStdin read %d times from unauthorized request body, want 0", body.reads.Load())
	}
}

type panicToLocalClone struct{ hardeningClone }

func (c *panicToLocalClone) ToLocal(context.Context, []byte) error { panic("boom") }

func TestDestroyTeamCheckDPFailPanicMoveAndLiveQuarantineFinishDeletes(t *testing.T) {
	root := t.TempDir()
	rt := &hardeningRuntime{root: root, shared: true}
	m := New(rt, Options{
		Max:          2,
		Idle:         -1,
		MemCapMiB:    1024,
		AllowedTeams: []string{"100001"},
		Sizes:        map[string]Size{"default": {VCPUs: 1, MemMiB: 256}},
	}, "h1")
	if err := m.Destroy(Owner{Team: "100002", Session: "s"}, "h1-00000000000000aa"); !errors.Is(err, ErrTeamNotAllowed) {
		t.Fatalf("Destroy disallowed team = %v, want ErrTeamNotAllowed", err)
	}
	if err := m.Destroy(Owner{Team: "Acme/../x", Session: "s"}, "h1-00000000000000aa"); !errors.Is(err, ErrBadTeam) {
		t.Fatalf("Destroy bad team = %v, want ErrBadTeam", err)
	}

	for _, tc := range []struct {
		err        error
		wantStatus int
		wantCode   string
	}{
		{ErrBadTeam, http.StatusBadRequest, "bad_team"},
		{ErrTeamNotAllowed, http.StatusForbidden, "team_not_allowed"},
	} {
		w := httptest.NewRecorder()
		dpFail(w, tc.err)
		if w.Code != tc.wantStatus {
			t.Fatalf("dpFail(%v) status = %d, want %d", tc.err, w.Code, tc.wantStatus)
		}
		var body struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Error.Code != tc.wantCode {
			t.Fatalf("dpFail(%v) body = %s, want code %q", tc.err, w.Body.String(), tc.wantCode)
		}
	}

	s := &sandbox{
		id:       "h1-00000000000000ab",
		owner:    Owner{Team: "100001", Session: "s"},
		template: "default",
		clone:    &panicToLocalClone{hardeningClone: hardeningClone{team: "100001", id: "h1-00000000000000ab", root: root}},
	}
	s.mu.Lock()
	func() {
		defer func() { _ = recover() }()
		m.toLocalWithDisk(context.Background(), s, 0, false)
	}()
	s.mu.Unlock()
	if s.moving || m.memMoving != 0 {
		t.Fatalf("panic in ToLocal left move tracking stuck: moving=%v memMoving=%d", s.moving, m.memMoving)
	}

	procs := newFakeProcs(t)
	procs.set(4245, 11)
	prevKill := killProc
	t.Cleanup(func() { killProc = prevKill })
	killProc = func(int, uint64) error { return errors.New("operation not permitted") }
	qRoot := t.TempDir()
	const liveID = "h1-00000000000000ac"
	liveDir := filepath.Join(qRoot, liveID)
	if err := os.MkdirAll(liveDir, 0o750); err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(localRecord{ID: liveID, Team: "100001", Session: "s", Template: "default"})
	jb, _ := json.Marshal(JailedMeta{Jailed: true, Team: "100001", VM: liveID, Name: "c-1", Entry: "k-live", VCPUs: 1, MemMiB: 256})
	_ = os.WriteFile(filepath.Join(liveDir, recordName), rec, 0o640)
	_ = os.WriteFile(filepath.Join(liveDir, "local.json"), jb, 0o640)
	wb, _ := json.Marshal(wakeInfo{PID: 4245, Start: 11, Boot: bootID()})
	if err := os.WriteFile(filepath.Join(liveDir, wakeName), wb, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := markIDDeleted(qRoot, liveID); err != nil {
		t.Fatal(err)
	}
	cleanCalled := false
	finishDeletesWith(qRoot, func(team, id string) error {
		cleanCalled = true
		return nil
	})
	if cleanCalled {
		t.Fatal("finishDeletesWith called cleanJailed despite moving an unstoppable live VM to quarantine")
	}
	if !idMarkedDeleted(qRoot, liveID) {
		t.Fatal("finishDeletesWith cleared delete mark despite quarantined unstoppable live VM")
	}
}
