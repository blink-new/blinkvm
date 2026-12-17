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
	"sync/atomic"
	"testing"
	"time"
)

type noopStateStore struct{}

func (noopStateStore) Checkpointed(context.Context, StoredRef, int64, int64, int64, string) error {
	return nil
}
func (noopStateStore) Forget(context.Context, StoredRef, int64) error { return nil }
func (noopStateStore) Delete(context.Context, StoredRef, int64) error { return nil }

type localWireRuntime struct{ root string }

func (r *localWireRuntime) Restore(context.Context, string, string) (Clone, error) {
	return &localWireClone{}, nil
}
func (r *localWireRuntime) Templates() []string               { return []string{"default"} }
func (r *localWireRuntime) LocalRoot() string                 { return r.root }
func (r *localWireRuntime) Recover(dir string) (Clone, error) { return &localWireClone{dir: dir}, nil }

type localWireClone struct{ dir string }

func (c *localWireClone) Activate(context.Context) error               { return nil }
func (c *localWireClone) Exec(context.Context, string) (Result, error) { return Result{}, nil }
func (c *localWireClone) Pause(context.Context) error                  { return nil }
func (c *localWireClone) Resume(context.Context) error                 { return nil }
func (c *localWireClone) Destroy() error                               { return nil }
func (c *localWireClone) LocalDir() string                             { return c.dir }
func (c *localWireClone) ToLocal(context.Context, []byte) error        { return nil }
func (c *localWireClone) FromLocal(context.Context) error              { return nil }

func TestDirectDeleteRefusedWhenStateStoreEnabled(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Unix() + 300
	directTok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp})
	carriedTok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp, Carried: true})

	doReq := func(srv *httptest.Server, method, path, tok string, body any) int {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, err := http.NewRequest(method, srv.URL+path, &buf)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		return res.StatusCode
	}

	// With StateStore attached: un-carried direct DELETE is refused with 409; carried DELETE succeeds.
	mWith := New(&fakeRuntime{}, Options{Max: 4}, "h1")
	mWith.SetStore(noopStateStore{}, nil)
	srvWith := httptest.NewServer((&Server{M: mWith, Tokens: v}).Handler())
	defer srvWith.Close()
	id1 := "h1-0123456789abcdef"
	if code := doReq(srvWith, "POST", "/v1/sandboxes", carriedTok, map[string]string{"template": "t2", "id": id1}); code != http.StatusCreated {
		t.Fatalf("create with store: got %d", code)
	}
	if code := doReq(srvWith, "DELETE", "/v1/sandboxes/"+id1, directTok, nil); code != http.StatusConflict {
		t.Fatalf("direct DELETE with store: got %d, want 409", code)
	}
	if !mWith.HasLive("acme", id1) {
		t.Fatal("sandbox disappeared after refused direct DELETE")
	}
	if code := doReq(srvWith, "DELETE", "/v1/sandboxes/"+id1, carriedTok, nil); code != http.StatusNoContent {
		t.Fatalf("carried DELETE with store: got %d, want 204", code)
	}

	// Without StateStore: existing direct DELETE remains allowed.
	mWithout := New(&fakeRuntime{}, Options{Max: 4}, "h1")
	srvWithout := httptest.NewServer((&Server{M: mWithout, Tokens: v}).Handler())
	defer srvWithout.Close()
	id2 := "h1-fedcba9876543210"
	if code := doReq(srvWithout, "POST", "/v1/sandboxes", carriedTok, map[string]string{"template": "t2", "id": id2}); code != http.StatusCreated {
		t.Fatalf("create without store: got %d", code)
	}
	if code := doReq(srvWithout, "DELETE", "/v1/sandboxes/"+id2, directTok, nil); code != http.StatusNoContent {
		t.Fatalf("direct DELETE without store: got %d, want 204", code)
	}
}

func TestDeleteLocalMarksAbsentIDDeletedAndRespectsTeam(t *testing.T) {
	root := t.TempDir()
	m := New(&localWireRuntime{root: root}, Options{Max: 4, LocalRootLocked: true}, "h1")

	if err := m.DeleteLocal("acme", "h1-absent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteLocal absent: got %v, want ErrNotFound", err)
	}
	if !idMarkedDeleted(root, "h1-absent") {
		t.Fatal("expected durable .deleted mark for absent sandbox")
	}
	stage := filepath.Join(root, ".stage-absent")
	if err := os.MkdirAll(stage, 0o750); err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(localRecord{ID: "h1-absent", Team: "acme", Session: "s1", Template: "default", Created: time.Now().UTC(), Epoch: 2})
	if err := os.WriteFile(filepath.Join(stage, recordName), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.AdoptLocal(Owner{Team: "acme", Session: "s1"}, "h1-absent", stage, 2); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("AdoptLocal after absent DeleteLocal: got %v, want ErrAdoptRefused", err)
	}

	// Live sandbox of another team must not be deleted or marked deleted.
	otherStage := filepath.Join(root, ".stage-other")
	if err := os.MkdirAll(otherStage, 0o750); err != nil {
		t.Fatal(err)
	}
	otherRec, _ := json.Marshal(localRecord{ID: "h1-other", Team: "acme", Session: "s1", Template: "default", Created: time.Now().UTC(), Epoch: 1})
	if err := os.WriteFile(filepath.Join(otherStage, recordName), otherRec, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.AdoptLocal(Owner{Team: "acme", Session: "s1"}, "h1-other", otherStage, 1); err != nil {
		t.Fatalf("AdoptLocal other: %v", err)
	}
	if err := m.DeleteLocal("evil", "h1-other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-team DeleteLocal: got %v, want ErrNotFound", err)
	}
	if !m.HasLive("acme", "h1-other") || idMarkedDeleted(root, "h1-other") {
		t.Fatal("cross-team DeleteLocal affected acme sandbox")
	}
}

func TestReserveDiskSubtractedFromDiskRoomAndMoves(t *testing.T) {
	freeBytes := int64(1000 << 20)
	m := New(&fakeRuntime{}, Options{
		Max:            4,
		DiskReserveMiB: 100,
		DiskFree:       func() (int64, error) { return freeBytes, nil },
		DiskMiB:        map[string]int{"small": 200},
		Sizes:          map[string]Size{"small": {VCPUs: 1, MemMiB: 236}}, // moveOf = 300, diskOf = 500
	}, "h1")
	s := &sandbox{id: "h1-mv", template: "small"}

	m.mu.Lock()
	if !m.diskRoomLocked("small") {
		m.mu.Unlock()
		t.Fatal("expected diskRoomLocked true before reservation")
	}
	m.mu.Unlock()

	release, err := m.ReserveDisk(450 << 20)
	if err != nil {
		t.Fatalf("ReserveDisk(450 MiB): %v", err)
	}
	m.mu.Lock()
	roomDuring := m.diskRoomLocked("small") // 1000 - 100 - 450 = 450 < 500
	_, _, fitsDisk := m.fitsLocked(start{kind: startCreate, t: "small"})
	m.mu.Unlock()
	if roomDuring || fitsDisk {
		t.Fatalf("expected reservation to reduce disk room: room=%v fits=%v", roomDuring, fitsDisk)
	}

	// Second reservation pushing past remaining room must fail.
	if _, err := m.ReserveDisk(460 << 20); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("over-reserving disk: got %v, want ErrDiskFull", err)
	}
	// diskTakesMoveLocked must also subtract reserved download bytes (1000 - 450 - 300 = 250 < 300 when diskMoving=300).
	m.mu.Lock()
	m.diskMoving = 300
	_, moveOK := m.diskTakesMoveLocked(s)
	m.diskMoving = 0
	m.mu.Unlock()
	if moveOK {
		t.Fatal("expected diskTakesMoveLocked false beside reserved download bytes")
	}

	release()
	release() // idempotent
	m.mu.Lock()
	roomAfter := m.diskRoomLocked("small")
	reservedAfter := m.diskReserved
	m.mu.Unlock()
	if !roomAfter || reservedAfter != 0 {
		t.Fatalf("after release: room=%v reserved=%d", roomAfter, reservedAfter)
	}
}

func TestStoredCandidatesIncludesLockedSandbox(t *testing.T) {
	root := t.TempDir()
	m := New(&localWireRuntime{root: root}, Options{Max: 4, LocalRootLocked: true}, "h1")
	stage := filepath.Join(root, ".stage-locked")
	if err := os.MkdirAll(stage, 0o750); err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(localRecord{ID: "h1-locked", Team: "acme", Session: "s1", Template: "default", Created: time.Now().UTC(), Epoch: 1})
	if err := os.WriteFile(filepath.Join(stage, recordName), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.AdoptLocal(Owner{Team: "acme", Session: "s1"}, "h1-locked", stage, 1); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	s := m.live["h1-locked"]
	m.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	cs := m.StoredCandidates()
	if len(cs) != 1 || cs[0].Ref.ID != "h1-locked" || !cs[0].Active {
		t.Fatalf("expected locked sandbox to stay in StoredCandidates as active, got %+v", cs)
	}
}

func TestDeleteLocalReturnsErrStoppingAndPersistsMarkDuringCloseAll(t *testing.T) {
	root := t.TempDir()
	m := New(&localWireRuntime{root: root}, Options{Max: 4, LocalRootLocked: true}, "h1")
	stage := filepath.Join(root, ".stage-stop")
	if err := os.MkdirAll(stage, 0o750); err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(localRecord{ID: "h1-stop", Team: "acme", Session: "s1", Template: "default", Created: time.Now().UTC(), Epoch: 1})
	if err := os.WriteFile(filepath.Join(stage, recordName), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.AdoptLocal(Owner{Team: "acme", Session: "s1"}, "h1-stop", stage, 1); err != nil {
		t.Fatal(err)
	}
	// Simulate closeAll in progress: m.stopping is true while s remains in m.live with s.gone = true.
	m.mu.Lock()
	s := m.live["h1-stop"]
	m.stopping = true
	m.mu.Unlock()
	s.mu.Lock()
	s.gone = true
	s.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		done <- m.DeleteLocal("acme", "h1-stop")
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrStopping) {
			t.Fatalf("DeleteLocal during closeAll: got %v, want ErrStopping", err)
		}
	case <-time.After(time.Second):
		t.Fatal("DeleteLocal busy-spun while manager was stopping")
	}
	if !idMarkedDeleted(root, "h1-stop") {
		t.Fatal("expected durable .deleted mark during stopping DeleteLocal")
	}
	m.mu.Lock()
	ownerDel := m.ownerDeleted["h1-stop"]
	spent := m.spent["h1-stop"]
	m.mu.Unlock()
	if !ownerDel || !spent {
		t.Fatalf("expected ownerDeleted and spent marks set: ownerDeleted=%v spent=%v", ownerDel, spent)
	}
}

type idleFailClone struct {
	localWireClone
	toLocalErr   error
	runningCalls atomic.Int32
	toLocalCalls atomic.Int32
}

func (c *idleFailClone) ToLocal(_ context.Context, _ []byte) error {
	c.toLocalCalls.Add(1)
	return c.toLocalErr
}

func (c *idleFailClone) CheckpointRunning(_ context.Context, _ []byte) error {
	c.runningCalls.Add(1)
	return nil
}

type idleFailRuntime struct {
	root   string
	clones map[string]*idleFailClone
	order  []string
	idx    int
}

func (r *idleFailRuntime) Restore(context.Context, string, string) (Clone, error) {
	name := r.order[r.idx]
	r.idx++
	return r.clones[name], nil
}
func (r *idleFailRuntime) Templates() []string { return []string{"default"} }
func (r *idleFailRuntime) LocalRoot() string   { return r.root }

func TestMoveIdleToLocalSkipsActiveAndReturnsFailedWarmMoves(t *testing.T) {
	root := t.TempDir()
	activeClone := &idleFailClone{}
	pausedFailClone := &idleFailClone{toLocalErr: errors.New("disk write failed")}
	rt := &idleFailRuntime{
		root:   root,
		clones: map[string]*idleFailClone{"active": activeClone, "paused": pausedFailClone},
		order:  []string{"active", "paused"},
	}
	m := New(rt, Options{Max: 4, LocalRootLocked: true}, "h1")
	ctx := context.Background()
	owner := Owner{Team: "acme", Session: "s1"}
	const actID = "h1-0000000000000001"
	const failID = "h1-0000000000000002"
	if _, err := m.CreateAs(ctx, owner, "default", false, actID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateAs(ctx, owner, "default", false, failID); err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, owner, failID); err != nil {
		t.Fatal(err)
	}

	failed := m.MoveIdleToLocal(ctx)
	if activeClone.runningCalls.Load() != 0 || activeClone.toLocalCalls.Load() != 0 {
		t.Fatalf("MoveIdleToLocal touched active sandbox: running=%d toLocal=%d", activeClone.runningCalls.Load(), activeClone.toLocalCalls.Load())
	}
	if pausedFailClone.toLocalCalls.Load() != 1 {
		t.Fatalf("expected 1 ToLocal attempt on paused sandbox, got %d", pausedFailClone.toLocalCalls.Load())
	}
	if len(failed) != 1 || failed[0].ID != failID {
		t.Fatalf("expected failed warm/paused move [%s], got %+v", failID, failed)
	}
}
