package sbx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/pool"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

type noopPoolSender struct {
	mu     sync.Mutex
	failed []int64
}

func (s *noopPoolSender) Send(_ context.Context, m control.Msg) error {
	if m.Type != "event" {
		return nil
	}
	s.mu.Lock()
	for _, ev := range m.Events {
		if ev.Kind == "failed" {
			s.failed = append(s.failed, ev.RunnerID)
		}
	}
	s.mu.Unlock()
	return nil
}

type noopPoolGuest struct {
	events chan protocol.Event
	exited chan struct{}
	once   sync.Once
}

func (g *noopPoolGuest) Start(protocol.Request) (<-chan protocol.Event, error) { return g.events, nil }
func (g *noopPoolGuest) Destroy() error {
	g.once.Do(func() { close(g.events); close(g.exited) })
	return nil
}
func (g *noopPoolGuest) Exited() <-chan struct{} { return g.exited }

type noopPoolRuntime struct {
	started atomic.Int32
}

func (r *noopPoolRuntime) Restore(_ context.Context, _, _, _ string, _ *netslot.Slot) (pool.Guest, error) {
	r.started.Add(1)
	return &noopPoolGuest{events: make(chan protocol.Event), exited: make(chan struct{})}, nil
}

// TestSharedBudgetProtectsCIFloorDuringSandboxBurst proves pool.Manager and sbx.Manager share one host-wide vCPU,
// memory and disk budget without oversubscribing, and CI retains its full 60% reserved floor under a sandbox burst.
func TestSharedBudgetProtectsCIFloorDuringSandboxBurst(t *testing.T) {
	// sbx.memOf(1000) = 1000 + 10 + 16 = 1026; diskOf = 2000 + 1000 + 64 = 3064.
	capRes := capacity.Resources{VCPUs: 20, MemMiB: 20000, DiskMiB: 100000}
	ciFloor, sbxFloor := capacity.DefaultFloors(capRes) // CI: 12 vCPU, 12000 MiB, 60000 MiB; sandbox: 5, 5000, 25000
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap:          capRes,
		FloorCI:      ciFloor,
		FloorSandbox: sbxFloor,
	})
	var sbxFreed atomic.Int32
	budget.OnFree(capacity.ClassSandbox, func() { sbxFreed.Add(1) })

	sbxMgr := New(&fakeRuntime{templates: []string{"default"}}, Options{
		Max:     32,
		Idle:    -1,
		Sizes:   map[string]Size{"default": {VCPUs: 2, MemMiB: 1000}},
		DiskMiB: map[string]int{"default": 2000},
		Budget:  budget,
	}, "h1")
	slots := make([]*netslot.Slot, 20)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	poolRT := &noopPoolRuntime{}
	poolSend := &noopPoolSender{}
	poolMgr := pool.New(pool.Config{
		Sizes:     map[string]control.SizeSpec{"ci2": {VCPUs: 2, MemMiB: 2000}},
		DiskMiB:   map[string]int{"ci2": 10000},
		CapVCPUs:  capRes.VCPUs,
		CapMemMiB: capRes.MemMiB,
		Shared:    true,
		Budget:    budget,
	}, poolRT, poolSend, slots)

	ctx, cancel := context.WithCancel(context.Background())
	poolDone := make(chan struct{})
	go func() {
		poolMgr.Run(ctx)
		close(poolDone)
	}()
	defer func() {
		cancel()
		<-poolDone
	}()

	// Burst 16 concurrent sandbox creates; sandboxes may use at most 8 vCPUs (4 sandboxes, 40% of 20 vCPUs),
	// leaving CI's 12 vCPUs / 12000 MiB / 60000 MiB untouched.
	var mu sync.Mutex
	var created []string
	var refused int
	var wg sync.WaitGroup
	owner := Owner{Team: "100001", Session: "burst"}
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cr, err := sbxMgr.Create(ctx, owner, "default", true)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				created = append(created, cr.ID)
			} else if errors.Is(err, ErrHostFull) || errors.Is(err, ErrDiskFull) {
				refused++
			} else {
				t.Errorf("unexpected sandbox create error: %v", err)
			}
			totCI := budget.Used(capacity.ClassCI)
			totSbx := budget.Used(capacity.ClassSandbox)
			if totCI.VCPUs+totSbx.VCPUs > capRes.VCPUs ||
				totCI.MemMiB+totSbx.MemMiB > capRes.MemMiB ||
				totCI.DiskMiB+totSbx.DiskMiB > capRes.DiskMiB {
				t.Errorf("budget oversubscribed: ci=%+v sbx=%+v cap=%+v", totCI, totSbx, capRes)
			}
		}()
	}
	wg.Wait()
	if len(created) != 4 || refused != 12 {
		t.Fatalf("burst admitted %d and refused %d, want 4 admitted (40%% cap) and 12 refused", len(created), refused)
	}

	// All 6 CI jobs filling the 60% CI floor (12 vCPUs, 12000 MiB, 60000 MiB) must start without refusal.
	for i := int64(1); i <= 6; i++ {
		poolMgr.Deliver(control.Msg{
			Type:      "start",
			PoolKey:   "org/*:ci2",
			Size:      "ci2",
			AccountID: "100001",
			Configs:   []control.JitConfig{{RunnerID: i, RunnerName: fmt.Sprintf("ci-%d", i)}},
		})
	}
	waitFor(t, func() bool { return poolRT.started.Load() == 6 })

	// A 7th CI job must be refused because CI (60%) + sandboxes (40%) fills the host.
	poolMgr.Deliver(control.Msg{
		Type:      "start",
		PoolKey:   "org/*:ci2",
		Size:      "ci2",
		AccountID: "100001",
		Configs:   []control.JitConfig{{RunnerID: 7, RunnerName: "ci-7"}},
	})
	waitFor(t, func() bool {
		poolSend.mu.Lock()
		defer poolSend.mu.Unlock()
		return len(poolSend.failed) == 1 && poolSend.failed[0] == 7
	})

	// Destroying every sandbox releases all sandbox vCPU, memory and disk reservations back to the shared budget.
	for _, id := range created {
		if err := sbxMgr.Destroy(owner, id); err != nil {
			t.Fatalf("destroy %s: %v", id, err)
		}
	}
	if got := budget.Used(capacity.ClassSandbox); got != (capacity.Resources{}) {
		t.Fatalf("sandbox budget leaked: %+v", got)
	}
	if sbxFreed.Load() == 0 {
		t.Fatal("expected ClassSandbox OnFree callback to fire after destroying sandboxes")
	}
}

// TestSharedBudgetDiskAndMemoryPreventOversubscription proves disk-only and memory-only host ceilings block sandboxes
// before intruding on CI's floor.
func TestSharedBudgetDiskAndMemoryPreventOversubscription(t *testing.T) {
	ctx := context.Background()
	owner := Owner{Team: "100001", Session: "s"}
	// Memory-constrained: cap 5000 MiB, CI floor 3000 MiB (60%), leaving 2000 MiB for sandboxes (memOf(900) = 925 => 2 fit).
	memBudget := capacity.NewBudget(capacity.BudgetConfig{
		Cap:          capacity.Resources{VCPUs: 64, MemMiB: 5000, DiskMiB: 100000},
		FloorCI:      capacity.Resources{VCPUs: 10, MemMiB: 3000, DiskMiB: 10000},
		FloorSandbox: capacity.Resources{VCPUs: 4, MemMiB: 1250, DiskMiB: 5000},
	})
	mm := New(&fakeRuntime{templates: []string{"t"}}, Options{
		Max: 10, Idle: -1, Sizes: map[string]Size{"t": {VCPUs: 1, MemMiB: 900}}, DiskMiB: map[string]int{"t": 500}, Budget: memBudget,
	}, "hm")
	for i := range 2 {
		if _, err := mm.Create(ctx, owner, "t", true); err != nil {
			t.Fatalf("mem create %d: %v", i, err)
		}
	}
	if _, err := mm.Create(ctx, owner, "t", true); !errors.Is(err, ErrHostFull) {
		t.Fatalf("3rd mem create got %v, want ErrHostFull", err)
	}
	if room := memBudget.Room(capacity.ClassCI).MemMiB; room < 3000 {
		t.Fatalf("CI memory room dropped below floor: %d < 3000", room)
	}

	// Disk-constrained: cap 10000 MiB, CI floor 6000 MiB, leaving 4000 MiB (diskOf = 2500 + 500 + 64 = 3064 => 1 fits).
	diskBudget := capacity.NewBudget(capacity.BudgetConfig{
		Cap:          capacity.Resources{VCPUs: 64, MemMiB: 64000, DiskMiB: 10000},
		FloorCI:      capacity.Resources{VCPUs: 10, MemMiB: 10000, DiskMiB: 6000},
		FloorSandbox: capacity.Resources{VCPUs: 4, MemMiB: 5000, DiskMiB: 2500},
	})
	dm := New(&fakeRuntime{templates: []string{"t"}}, Options{
		Max: 10, Idle: -1, Sizes: map[string]Size{"t": {VCPUs: 1, MemMiB: 500}}, DiskMiB: map[string]int{"t": 2500}, Budget: diskBudget,
	}, "hd")
	if _, err := dm.Create(ctx, owner, "t", true); err != nil {
		t.Fatalf("disk create 1: %v", err)
	}
	if _, err := dm.Create(ctx, owner, "t", true); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("disk create 2 got %v, want ErrDiskFull", err)
	}
	if room := diskBudget.Room(capacity.ClassCI).DiskMiB; room < 6000 {
		t.Fatalf("CI disk room dropped below floor: %d < 6000", room)
	}
}

type blockingLocalClone struct {
	mu          sync.Mutex
	team        string
	id          string
	root        string
	dir         string
	checkpoint  bool
	onToLocal   func()
	removedCkpt atomic.Int32
	wakes       atomic.Int32
	execs       atomic.Int32
	store       *jailedFakeRuntime
}

func (c *blockingLocalClone) Team() string                   { return c.team }
func (c *blockingLocalClone) Activate(context.Context) error { return nil }
func (c *blockingLocalClone) Pause(context.Context) error    { return nil }
func (c *blockingLocalClone) Resume(context.Context) error   { return nil }
func (c *blockingLocalClone) Destroy() error                 { return nil }
func (c *blockingLocalClone) CanGoLocal() bool               { return c.checkpoint }
func (c *blockingLocalClone) Exec(_ context.Context, cmd string) (Result, error) {
	c.execs.Add(1)
	return Result{Code: 0, Output: c.team + ":" + cmd}, nil
}
func (c *blockingLocalClone) CheckpointRunning(_ context.Context, record []byte) error {
	dir := filepath.Join(c.root, fmt.Sprintf("%s.run-%d", c.id, time.Now().UnixNano()))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	lb, _ := json.Marshal(JailedMeta{Jailed: true, Team: c.team, VM: c.id, Name: filepath.Base(dir), VCPUs: 1, MemMiB: 1000})
	if err := os.WriteFile(filepath.Join(dir, "local.json"), lb, 0o640); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, retiredName), record, 0o640)
}
func (c *blockingLocalClone) ToLocal(_ context.Context, record []byte) error {
	if c.onToLocal != nil {
		c.onToLocal()
	}
	dir := filepath.Join(c.root, c.id)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	lb, _ := json.Marshal(JailedMeta{Jailed: true, Team: c.team, VM: c.id, Name: c.id, VCPUs: 1, MemMiB: 1000})
	if err := os.WriteFile(filepath.Join(dir, "local.json"), lb, 0o640); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, recordName), record, 0o640); err != nil {
		return err
	}
	c.mu.Lock()
	c.dir = dir
	c.mu.Unlock()
	if c.store != nil {
		c.store.recordKept(c.id, c.team)
	}
	return nil
}
func (c *blockingLocalClone) FromLocal(context.Context) error {
	if c.store != nil {
		if owner := c.store.keptOwner(c.id); owner != c.team {
			return fmt.Errorf("team %s cannot wake checkpoint owned by %s", c.team, owner)
		}
	}
	c.wakes.Add(1)
	c.mu.Lock()
	c.dir = ""
	c.mu.Unlock()
	return nil
}
func (c *blockingLocalClone) LocalDir() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dir
}
func (c *blockingLocalClone) CheckpointDir() string { return c.LocalDir() }
func (c *blockingLocalClone) RemoveCheckpoint() error {
	c.removedCkpt.Add(1)
	if c.store != nil {
		c.store.deleteKept(c.id)
	}
	return nil
}

type jailedFakeRuntime struct {
	root        string
	shared      bool
	mu          sync.Mutex
	unjailed    int
	launches    map[string][]string // team -> sandbox ids
	clones      map[string]*blockingLocalClone
	keptByID    map[string]string // vm id -> authoritative trust-domain team
	onNextLocal func()
}

func newJailedFakeRuntime(root string, shared bool) *jailedFakeRuntime {
	return &jailedFakeRuntime{
		root:     root,
		shared:   shared,
		launches: map[string][]string{},
		clones:   map[string]*blockingLocalClone{},
		keptByID: map[string]string{},
	}
}

func (r *jailedFakeRuntime) Templates() []string { return []string{"default"} }
func (r *jailedFakeRuntime) Shared() bool        { return r.shared }
func (r *jailedFakeRuntime) LocalRoot() string   { return r.root }
func (r *jailedFakeRuntime) Restore(_ context.Context, _, id string) (Clone, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.shared {
		r.unjailed++
		return nil, ErrBadTeam
	}
	c := &blockingLocalClone{id: id, root: r.root, checkpoint: true, onToLocal: r.onNextLocal}
	r.onNextLocal = nil
	r.clones[id] = c
	return c, nil
}
func (r *jailedFakeRuntime) RestoreFor(_ context.Context, team, _, id string, _ bool) (Clone, error) {
	if !isSandboxTeam(team) {
		return nil, ErrBadTeam
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c := &blockingLocalClone{team: team, id: id, root: r.root, checkpoint: true, onToLocal: r.onNextLocal, store: r}
	r.onNextLocal = nil
	r.launches[team] = append(r.launches[team], id)
	r.clones[id] = c
	return c, nil
}
func (r *jailedFakeRuntime) Recover(dir string) (Clone, error) {
	if r.shared {
		return nil, ErrBadTeam
	}
	return &blockingLocalClone{id: filepath.Base(dir), root: r.root, dir: dir, checkpoint: true}, nil
}
func (r *jailedFakeRuntime) RecoverFor(team, dir string) (Clone, error) {
	b, err := os.ReadFile(filepath.Join(dir, "local.json"))
	if err != nil {
		return nil, err
	}
	var meta JailedMeta
	if err := json.Unmarshal(b, &meta); err != nil {
		return nil, err
	}
	if !meta.Jailed || meta.Team != team {
		return nil, fmt.Errorf("checkpoint metadata belongs to %q, not %q", meta.Team, team)
	}
	if owner := r.keptOwner(meta.VM); owner != team {
		return nil, fmt.Errorf("kept checkpoint %s belongs to trust domain %q, not %q", meta.VM, owner, team)
	}
	return &blockingLocalClone{team: team, id: meta.VM, root: r.root, dir: dir, checkpoint: true, store: r}, nil
}
func (r *jailedFakeRuntime) recordKept(id, team string) {
	r.mu.Lock()
	r.keptByID[id] = team
	r.mu.Unlock()
}
func (r *jailedFakeRuntime) keptOwner(id string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.keptByID[id]
}
func (r *jailedFakeRuntime) deleteKept(id string) {
	r.mu.Lock()
	delete(r.keptByID, id)
	r.mu.Unlock()
}

// TestBusyWarmSandboxMemoryGuard covers issue #395 item 1:
//   - a warm sandbox actively mid-move to local counts as freeable so a concurrent create waits and succeeds;
//   - a warm sandbox briefly locked by a reader is retried once unlocked and relieved;
//   - a warm sandbox with an in-flight call, or a stuck non-moving lock past busyLockTimeout, is treated as unfreeable.
func TestBusyWarmSandboxMemoryGuard(t *testing.T) {
	ctx := context.Background()
	owner := Owner{Team: "100001", Session: "s"}

	t.Run("mid-move to local succeeds instead of false host_full", func(t *testing.T) {
		rt := newJailedFakeRuntime(t.TempDir(), false)
		started := make(chan struct{})
		release := make(chan struct{})
		rt.onNextLocal = func() {
			close(started)
			<-release
		}
		m := New(rt, Options{Max: 4, Idle: -1, MemCapMiB: 1026, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 1000}}}, "h")
		cr, err := m.Create(ctx, owner, "default", true)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Pause(ctx, owner, cr.ID); err != nil {
			t.Fatal(err)
		}
		s := m.live[cr.ID]
		moveDone := make(chan struct{})
		go func() {
			s.mu.Lock()
			m.toLocal(ctx, s)
			s.mu.Unlock()
			close(moveDone)
		}()
		<-started
		// Create arrives while s.mu is held mid-ToLocal; release shortly after and confirm Create admits cleanly.
		go func() {
			time.Sleep(30 * time.Millisecond)
			close(release)
		}()
		if _, err := m.Create(ctx, owner, "default", true); err != nil {
			t.Fatalf("create refused while warm sandbox was moving to local: %v", err)
		}
		<-moveDone
	})

	t.Run("briefly locked warm sandbox is retried and relieved", func(t *testing.T) {
		rt := newJailedFakeRuntime(t.TempDir(), false)
		m := New(rt, Options{Max: 4, Idle: -1, MemCapMiB: 1026, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 1000}}}, "h")
		cr, err := m.Create(ctx, owner, "default", true)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Pause(ctx, owner, cr.ID); err != nil {
			t.Fatal(err)
		}
		s := m.live[cr.ID]
		s.mu.Lock()
		go func() {
			time.Sleep(25 * time.Millisecond)
			s.mu.Unlock()
		}()
		if _, err := m.Create(ctx, owner, "default", true); err != nil {
			t.Fatalf("create refused while warm sandbox lock was transiently held: %v", err)
		}
	})

	t.Run("inflight warm sandbox and stuck lock remain unfreeable", func(t *testing.T) {
		rt := newJailedFakeRuntime(t.TempDir(), false)
		m := New(rt, Options{Max: 4, Idle: -1, MemCapMiB: 1026, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 1000}}}, "h")
		m.busyLockTimeout = 30 * time.Millisecond
		cr, err := m.Create(ctx, owner, "default", true)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Pause(ctx, owner, cr.ID); err != nil {
			t.Fatal(err)
		}
		s := m.live[cr.ID]
		s.mu.Lock()
		s.idle.inflight = 1
		m.syncMovable(s)
		s.mu.Unlock()
		if _, err := m.Create(ctx, owner, "default", true); !errors.Is(err, ErrHostFull) {
			t.Fatalf("expected ErrHostFull while warm sandbox has inflight call, got %v", err)
		}

		// Clear inflight, hold s.mu beyond busyLockTimeout without moving: Create returns ErrHostFull without hanging.
		s.mu.Lock()
		s.idle.inflight = 0
		m.syncMovable(s)
		defer s.mu.Unlock()
		if _, err := m.Create(ctx, owner, "default", true); !errors.Is(err, ErrHostFull) {
			t.Fatalf("expected ErrHostFull after busyLockTimeout, got %v", err)
		}
	})
}

func signTestToken(t *testing.T, priv ed25519.PrivateKey, c Claims) string {
	t.Helper()
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	payload := "v1." + base64.RawURLEncoding.EncodeToString(body)
	sig := ed25519.Sign(priv, []byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// TestJailedHostSandboxAPICrossTeamIsolation proves issue #456: every ready clone and sandbox launches inside its
// team's trust domain (an account id or a team name), per-team ready clones are never shared across teams, no other
// team (account id or name) can reach team A's
// sandbox or recover team A's checkpoint even with tampered metadata, and owner delete removes the kept checkpoint
// only after flushing its delete mark.
func TestJailedHostSandboxAPICrossTeamIsolation(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	rt := newJailedFakeRuntime(root, true)
	m := New(rt, Options{
		Max:        8,
		Idle:       -1,
		Ready:      map[string]int{"default": 1},
		ReadyTeams: []string{"100001"},
		Sizes:      map[string]Size{"default": {VCPUs: 1, MemMiB: 512}},
	}, "jh")

	// Fill one isolated ready clone for team 100001; team 100002 must never consume it.
	m.refill(ctx)
	waitFor(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[teamTemplate{team: "100001", template: "default"}]) == 1
	})

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := (&Server{M: m, Tokens: verifier, DebugRoutes: true}).Handler()
	exp := time.Now().Add(2 * time.Minute).Unix()
	tokA := signTestToken(t, priv, Claims{Team: "100001", Session: "sess", Scope: "sandbox", Exp: exp})
	tokB := signTestToken(t, priv, Claims{Team: "100002", Session: "sess", Scope: "sandbox", Exp: exp})
	tokBad := signTestToken(t, priv, Claims{Team: "Acme_1", Session: "sess", Scope: "sandbox", Exp: exp})
	tokNamed := signTestToken(t, priv, Claims{Team: "tq3k2a7bc5de9", Session: "sess", Scope: "sandbox", Exp: exp})

	do := func(tok, method, path, body string) *httptest.ResponseRecorder {
		var r *bytes.Reader
		if body != "" {
			r = bytes.NewReader([]byte(body))
		} else {
			r = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, r)
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	// A team name the controller could not have issued is refused on a jailed host.
	if w := do(tokBad, http.MethodPost, "/v1/sandboxes", `{"template":"default"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("malformed team create status = %d (%s), want 400", w.Code, w.Body.String())
	}
	// A named team (a hosted team id) gets a fresh clone in its own domain, never team 100001's ready clone.
	wn := do(tokNamed, http.MethodPost, "/v1/sandboxes", `{"template":"default"}`)
	if wn.Code != http.StatusCreated {
		t.Fatalf("named team create status = %d (%s), want 201", wn.Code, wn.Body.String())
	}
	var crN struct {
		From string `json:"from"`
	}
	_ = json.Unmarshal(wn.Body.Bytes(), &crN)
	if crN.From != "new" {
		t.Fatalf("named team consumed another team's ready clone: from=%q", crN.From)
	}

	// Team B creates first and must get a fresh clone in domain 100002, leaving team 100001's ready clone untouched.
	wb := do(tokB, http.MethodPost, "/v1/sandboxes", `{"template":"default"}`)
	if wb.Code != http.StatusCreated {
		t.Fatalf("team B create status = %d (%s)", wb.Code, wb.Body.String())
	}
	var crB struct {
		ID   string `json:"id"`
		From string `json:"from"`
	}
	_ = json.Unmarshal(wb.Body.Bytes(), &crB)
	if crB.From != "new" {
		t.Fatalf("team B consumed another team's ready clone: from=%q", crB.From)
	}

	// Team A gets its own domain's ready clone.
	wa := do(tokA, http.MethodPost, "/v1/sandboxes", `{"template":"default"}`)
	if wa.Code != http.StatusCreated {
		t.Fatalf("team A create status = %d (%s)", wa.Code, wa.Body.String())
	}
	var crA struct {
		ID   string `json:"id"`
		From string `json:"from"`
	}
	_ = json.Unmarshal(wa.Body.Bytes(), &crA)
	if crA.From != "ready" {
		t.Fatalf("team A from = %q, want ready", crA.From)
	}
	if rt.unjailed != 0 {
		t.Fatalf("unjailed Restore was called %d times on a jailed runtime", rt.unjailed)
	}

	// Exec and running checkpoint work for team A inside trust domain 100001.
	wExec := do(tokA, http.MethodPost, "/v1/sandboxes/"+crA.ID+"/exec", `{"cmd":"id"}`)
	if wExec.Code != http.StatusOK {
		t.Fatalf("team A exec status = %d (%s)", wExec.Code, wExec.Body.String())
	}
	var ex execReply
	_ = json.Unmarshal(wExec.Body.Bytes(), &ex)
	if ex.Output != "100001:id" {
		t.Fatalf("team A exec ran in wrong domain: %q", ex.Output)
	}
	if w := do(tokA, http.MethodPost, "/v1/sandboxes/"+crA.ID+"/checkpoint", ""); w.Code != http.StatusOK {
		t.Fatalf("team A checkpoint status = %d (%s)", w.Code, w.Body.String())
	}

	// Team B is refused with 404 on every endpoint targeting team A's sandbox (even sharing the same session name).
	for _, call := range []struct{ method, path, body string }{
		{http.MethodPost, "/v1/sandboxes/" + crA.ID + "/exec", `{"cmd":"id"}`},
		{http.MethodPost, "/v1/sandboxes/" + crA.ID + "/pause", ""},
		{http.MethodPost, "/v1/sandboxes/" + crA.ID + "/resume", ""},
		{http.MethodPost, "/v1/sandboxes/" + crA.ID + "/checkpoint", ""},
		{http.MethodPost, "/v1/sandboxes/" + crA.ID + "/awake", `{"seconds":10}`},
		{http.MethodDelete, "/v1/sandboxes/" + crA.ID, ""},
	} {
		for _, other := range []string{tokB, tokNamed} {
			if w := do(other, call.method, call.path, call.body); w.Code != http.StatusNotFound {
				t.Fatalf("another team's %s %s status = %d (%s), want 404", call.method, call.path, w.Code, w.Body.String())
			}
		}
	}

	// Move team A's sandbox to local disk, verify team B still gets 404, and verify team A wakes it back in 100001.
	if w := do(tokA, http.MethodPost, "/v1/sandboxes/"+crA.ID+"/pause", ""); w.Code != http.StatusOK {
		t.Fatalf("team A pause: %d", w.Code)
	}
	sa := m.live[crA.ID]
	cloneA := sa.clone.(*blockingLocalClone)
	sa.mu.Lock()
	m.toLocal(ctx, sa)
	sa.mu.Unlock()
	if w := do(tokB, http.MethodPost, "/v1/sandboxes/"+crA.ID+"/resume", ""); w.Code != http.StatusNotFound {
		t.Fatalf("team B resume local sandbox of team A = %d, want 404", w.Code)
	}

	// Simulate a restart where sandbox.json and local.json are tampered to reassign team A's checkpoint to team B:
	// Recover must reject and quarantine it because the trust domain's authoritative kept store still names 100001.
	tamperRoot := t.TempDir()
	tamperRT := newJailedFakeRuntime(tamperRoot, true)
	tamperDir := filepath.Join(tamperRoot, cloneA.id)
	if err := os.MkdirAll(tamperDir, 0o750); err != nil {
		t.Fatal(err)
	}
	tamperRT.recordKept(cloneA.id, "100001")
	metaB, _ := json.Marshal(JailedMeta{Jailed: true, Team: "100002", VM: cloneA.id, Name: cloneA.id, VCPUs: 1, MemMiB: 512})
	recB, _ := json.Marshal(localRecord{ID: crA.ID, Team: "100002", Session: "sess", Template: "default", Created: time.Now()})
	_ = os.WriteFile(filepath.Join(tamperDir, "local.json"), metaB, 0o640)
	_ = os.WriteFile(filepath.Join(tamperDir, recordName), recB, 0o640)
	restarted := New(tamperRT, Options{Max: 4, Idle: -1, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 512}}}, "jh")
	if n := restarted.Recover(); n != 0 {
		t.Fatalf("restarted manager recovered %d tampered cross-team checkpoints, want 0", n)
	}
	if _, err := restarted.Exec(ctx, Owner{Team: "100002", Session: "sess"}, crA.ID, "id"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("team B accessed quarantined checkpoint: %v", err)
	}

	// Team A wakes its own local sandbox and then deletes it, releasing its domain kept checkpoint.
	if w := do(tokA, http.MethodPost, "/v1/sandboxes/"+crA.ID+"/resume", ""); w.Code != http.StatusOK {
		t.Fatalf("team A resume status = %d (%s)", w.Code, w.Body.String())
	}
	if cloneA.wakes.Load() != 1 {
		t.Fatalf("team A wake count = %d, want 1", cloneA.wakes.Load())
	}
	if w := do(tokA, http.MethodDelete, "/v1/sandboxes/"+crA.ID, ""); w.Code != http.StatusNoContent {
		t.Fatalf("team A delete status = %d (%s)", w.Code, w.Body.String())
	}
	if cloneA.removedCkpt.Load() != 1 {
		t.Fatalf("owner delete called RemoveCheckpoint %d times, want 1", cloneA.removedCkpt.Load())
	}

	// A trusted-only jailed host refuses creates for accounts outside AllowedTeams with 403.
	trustedMgr := New(newJailedFakeRuntime(t.TempDir(), true), Options{
		Max:          4,
		Idle:         -1,
		AllowedTeams: []string{"100001"},
		Sizes:        map[string]Size{"default": {VCPUs: 1, MemMiB: 512}},
	}, "th")
	trustedHandler := (&Server{M: trustedMgr, Tokens: verifier}).Handler()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", bytes.NewReader([]byte(`{"template":"default"}`)))
	req.Header.Set("Authorization", "Bearer "+tokB)
	wForbidden := httptest.NewRecorder()
	trustedHandler.ServeHTTP(wForbidden, req)
	if wForbidden.Code != http.StatusForbidden {
		t.Fatalf("untrusted account on trusted host status = %d (%s), want 403", wForbidden.Code, wForbidden.Body.String())
	}
}

// TestJailedHostKeepsReadyClonesForRecentTeams: on a jailed host a team that creates gets a ready clone of that
// template in its own trust domain for ReadyRecentFor, at most ReadyRecentTeams teams hold them (the most recent
// first), another team never takes one, and a team that went quiet gives its clone back.
func TestJailedHostKeepsReadyClonesForRecentTeams(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	rt := newJailedFakeRuntime(root, true)
	now := time.Unix(1_800_000_000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	m := New(rt, Options{
		Max:              12,
		Idle:             -1,
		Ready:            map[string]int{"default": 1},
		ReadyRecent:      1,
		ReadyRecentFor:   5 * time.Minute,
		ReadyRecentTeams: 2,
		Sizes:            map[string]Size{"default": {VCPUs: 1, MemMiB: 256}},
	}, "jh")
	m.now = clock
	readyOf := func(team string) int {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[teamTemplate{team: team, template: "default"}])
	}
	// No team is listed, so a jailed host keeps no clone until a team creates.
	m.refill(ctx)
	if n := readyOf("tq3k2a7bc5de9"); n != 0 {
		t.Fatalf("ready clones before any create = %d, want 0", n)
	}
	create := func(team string) Created {
		t.Helper()
		cr, err := m.Create(ctx, Owner{Team: team, Session: "s"}, "default", false)
		if err != nil {
			t.Fatalf("create for %s: %v", team, err)
		}
		return cr
	}
	if cr := create("tq3k2a7bc5de9"); cr.From != "new" {
		t.Fatalf("first create from = %q, want new", cr.From)
	}
	m.refill(ctx)
	waitFor(t, func() bool { return readyOf("tq3k2a7bc5de9") == 1 })
	// Another team never takes it: its own first create is fresh.
	advance(time.Second)
	if cr := create("tz7m4p2qx6wa3"); cr.From != "new" {
		t.Fatalf("other team's create from = %q, want new (never another team's ready clone)", cr.From)
	}
	// The first team's next create takes its own warm clone.
	advance(time.Second)
	if cr := create("tq3k2a7bc5de9"); cr.From != "ready" {
		t.Fatalf("recent team's second create from = %q, want ready", cr.From)
	}
	m.refill(ctx)
	waitFor(t, func() bool { return readyOf("tq3k2a7bc5de9") == 1 && readyOf("tz7m4p2qx6wa3") == 1 })
	// A third team pushes out the least recent one: at most ReadyRecentTeams hold clones.
	advance(time.Second)
	create("ta2b3c4d5e6f7")
	m.refill(ctx)
	waitFor(t, func() bool {
		return readyOf("ta2b3c4d5e6f7") == 1 && readyOf("tq3k2a7bc5de9") == 1 && readyOf("tz7m4p2qx6wa3") == 0
	})
	// Quiet past the window: every recent team's clone goes back.
	advance(6 * time.Minute)
	m.refill(ctx)
	waitFor(t, func() bool { return readyOf("ta2b3c4d5e6f7") == 0 && readyOf("tq3k2a7bc5de9") == 0 })
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for team, ids := range rt.launches {
		for _, id := range ids {
			c := rt.clones[id]
			if c != nil && c.team != team {
				t.Fatalf("clone %s launched for %s holds team %s", id, team, c.team)
			}
		}
	}
}

// TestJailedHostCreateDropsOtherTeamsReadyClones: warm clones kept for recently active teams never starve a create.
// They fill the host's memory, and a new team's create (which none of them can serve) ends one to make room.
func TestJailedHostCreateDropsOtherTeamsReadyClones(t *testing.T) {
	ctx := context.Background()
	rt := newJailedFakeRuntime(t.TempDir(), true)
	m := New(rt, Options{
		Max:         12,
		Idle:        -1,
		MemCapMiB:   900, // three VMs of 274 MiB counted each
		Ready:       map[string]int{"default": 1},
		ReadyRecent: 1,
		Sizes:       map[string]Size{"default": {VCPUs: 1, MemMiB: 256}},
	}, "jh")
	readyAll := func() int {
		m.mu.Lock()
		defer m.mu.Unlock()
		n := 0
		for _, l := range m.teamReady {
			n += len(l)
		}
		return n
	}
	for _, team := range []string{"ta0000000000a", "tb0000000000b", "tc0000000000c"} {
		cr, err := m.Create(ctx, Owner{Team: team, Session: "s"}, "default", false)
		if err != nil {
			t.Fatalf("create for %s: %v", team, err)
		}
		if err := m.Destroy(Owner{Team: team, Session: "s"}, cr.ID); err != nil {
			t.Fatalf("destroy for %s: %v", team, err)
		}
		m.refill(ctx)
	}
	waitFor(t, func() bool { m.refill(ctx); return readyAll() == 3 })
	cr, err := m.Create(ctx, Owner{Team: "td0000000000d", Session: "s"}, "default", false)
	if err != nil {
		t.Fatalf("a new team's create with the host's memory held by other teams' warm clones = %v, want it to end one", err)
	}
	if cr.From != "new" {
		t.Fatalf("new team's create from = %q, want new", cr.From)
	}
	if n := readyAll(); n > 2 {
		t.Fatalf("other teams' warm clones after the create = %d, want at most 2 (one ended for room)", n)
	}
}

// TestJailedHostWarmClonesGoToTheMostRecentTeams: with room for two warm clones, the two teams that created last hold
// them; the least recent team's clone is ended to make room for the newest team's.
func TestJailedHostWarmClonesGoToTheMostRecentTeams(t *testing.T) {
	ctx := context.Background()
	rt := newJailedFakeRuntime(t.TempDir(), true)
	now := time.Unix(1_800_000_000, 0)
	var mu sync.Mutex
	m := New(rt, Options{
		Max:         12,
		Idle:        -1,
		MemCapMiB:   600, // two VMs of 274 MiB counted each
		Ready:       map[string]int{"default": 1},
		ReadyRecent: 1,
		Sizes:       map[string]Size{"default": {VCPUs: 1, MemMiB: 256}},
	}, "jh")
	m.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	readyOf := func(team string) int {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[teamTemplate{team: team, template: "default"}])
	}
	for _, team := range []string{"ta0000000000a", "tb0000000000b", "tc0000000000c"} {
		mu.Lock()
		now = now.Add(time.Second)
		mu.Unlock()
		cr, err := m.Create(ctx, Owner{Team: team, Session: "s"}, "default", false)
		if err != nil {
			t.Fatalf("create for %s: %v", team, err)
		}
		if err := m.Destroy(Owner{Team: team, Session: "s"}, cr.ID); err != nil {
			t.Fatalf("destroy for %s: %v", team, err)
		}
	}
	waitFor(t, func() bool {
		m.refill(ctx)
		return readyOf("tc0000000000c") == 1 && readyOf("tb0000000000b") == 1 && readyOf("ta0000000000a") == 0
	})
}

// TestJailedHostReportsWarmClonesAsFree: a create ends other teams' warm clones, so the memory they hold is free for
// the controller's placement; a host holding only warm clones is not reported full.
func TestJailedHostReportsWarmClonesAsFree(t *testing.T) {
	ctx := context.Background()
	rt := newJailedFakeRuntime(t.TempDir(), true)
	m := New(rt, Options{
		Max:         12,
		Idle:        -1,
		MemCapMiB:   600,
		Ready:       map[string]int{"default": 1},
		ReadyRecent: 1,
		Sizes:       map[string]Size{"default": {VCPUs: 1, MemMiB: 256}},
	}, "jh")
	cr, err := m.Create(ctx, Owner{Team: "ta0000000000a", Session: "s"}, "default", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Destroy(Owner{Team: "ta0000000000a", Session: "s"}, cr.ID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		m.refill(ctx)
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[teamTemplate{team: "ta0000000000a", template: "default"}]) == 1
	})
	if r := m.Memory(); r.FreeMiB != 600 || r.CommittedMiB != 274 {
		t.Fatalf("memory report with one warm clone = free %d committed %d, want free 600 committed 274", r.FreeMiB, r.CommittedMiB)
	}
}

// TestDrainingHostTakesNoNewSandbox: once draining (CloseNew), a host refuses creates with ErrHostDraining, keeps the
// sandboxes it holds, and Busy counts them until they end.
func TestDrainingHostTakesNoNewSandbox(t *testing.T) {
	ctx := context.Background()
	rt := newJailedFakeRuntime(t.TempDir(), true)
	m := New(rt, Options{Max: 4, Idle: -1, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 256}}}, "jh")
	cr, err := m.Create(ctx, Owner{Team: "ta0000000000a", Session: "s"}, "default", false)
	if err != nil {
		t.Fatal(err)
	}
	m.CloseNew()
	if _, err := m.Create(ctx, Owner{Team: "ta0000000000a", Session: "s"}, "default", false); !errors.Is(err, ErrHostDraining) {
		t.Fatalf("create on a draining host = %v, want ErrHostDraining", err)
	}
	if n := m.Busy(); n != 1 {
		t.Fatalf("busy with one sandbox = %d, want 1", n)
	}
	if err := m.Destroy(Owner{Team: "ta0000000000a", Session: "s"}, cr.ID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return m.Busy() == 0 })
}

// TestAdmittedSandboxHoldsTheDrain: a sandbox admitted before the drain (a create, fork or recovery still on its way to
// being published) counts in Busy from admission, so a drain that closes admission in between still waits for it; after
// CloseNew nothing more is admitted.
func TestAdmittedSandboxHoldsTheDrain(t *testing.T) {
	rt := newJailedFakeRuntime(t.TempDir(), true)
	m := New(rt, Options{Max: 4, Idle: -1, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 256}}}, "jh")
	done, ok := m.AdmitNew()
	if !ok {
		t.Fatal("an open host refused a new sandbox")
	}
	m.CloseNew()
	if n := m.Busy(); n != 1 {
		t.Fatalf("busy with one admitted sandbox = %d, want 1", n)
	}
	if _, ok := m.AdmitNew(); ok {
		t.Fatal("a draining host admitted a new sandbox")
	}
	done()
	if n := m.Busy(); n != 0 {
		t.Fatalf("busy after the admitted sandbox gave up = %d, want 0", n)
	}
}

// TestJailedHostFreshCreateEndsItsOwnTeamsUnusedClone: a create that cannot take a ready clone (fresh) on a host whose
// memory holds its own team's warm clone ends that clone for room rather than being refused.
func TestJailedHostFreshCreateEndsItsOwnTeamsUnusedClone(t *testing.T) {
	ctx := context.Background()
	rt := newJailedFakeRuntime(t.TempDir(), true)
	m := New(rt, Options{
		Max:         12,
		Idle:        -1,
		MemCapMiB:   600, // two VMs of 274 MiB counted each
		Ready:       map[string]int{"default": 1},
		ReadyRecent: 1,
		Sizes:       map[string]Size{"default": {VCPUs: 1, MemMiB: 256}},
	}, "jh")
	owner := Owner{Team: "ta0000000000a", Session: "s"}
	if _, err := m.Create(ctx, owner, "default", false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		m.refill(ctx)
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[teamTemplate{team: owner.Team, template: "default"}]) == 1
	})
	cr, err := m.Create(ctx, owner, "default", true)
	if err != nil {
		t.Fatalf("a fresh create with the memory held by its own team's warm clone = %v, want it to end that clone", err)
	}
	if cr.From != "new" {
		t.Fatalf("fresh create from = %q, want new", cr.From)
	}
}

// TestSharedBudgetLocalWakeReservedProtectsSandboxFromCI proves that when a sandbox on a mixed host is paged to a
// local checkpoint (releasing its live VM budget allocation while holding localHeld wake room), CI admission respects
// WakeReservedMemMiB so a concurrent CI job cannot consume the memory needed for that sandbox to wake.
func TestSharedBudgetLocalWakeReservedProtectsSandboxFromCI(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Host memory = 16000 MiB, ReserveForSandbox = 2000 MiB, sandbox floor = 50% (8000 MiB).
	// Create 2 sandboxes of 4000 MiB each (memOf(4000)=4056 MiB): 8112 MiB live.
	// Page 1 sandbox to local checkpoint -> 4056 MiB live + 4056 MiB localHeld wake reserve + 2000 MiB fresh reserve
	// = 10112 MiB protected, leaving 5888 MiB for CI. An 8000 MiB CI job MUST be refused, while the paged sandbox wakes.
	capRes := capacity.Resources{VCPUs: 16, MemMiB: 16000}
	ciFloor, sbxFloor := capacity.SplitFloors(capRes, 0, 50)
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap:                 capRes,
		FloorCI:             ciFloor,
		FloorSandbox:        sbxFloor,
		DiskFloorSandboxPct: 50,
		ReserveForSandbox:   capacity.Resources{VCPUs: 2, MemMiB: 2000},
	})
	rt := newJailedFakeRuntime(t.TempDir(), true)
	sbxMgr := New(rt, Options{
		Max:           16,
		Idle:          -1,
		KeepLocalRoom: true,
		Sizes:         map[string]Size{"default": {VCPUs: 2, MemMiB: 4000}},
		Budget:        budget,
	}, "h1")
	budget.SetSandboxWakeMem(sbxMgr.WakeReservedMemMiB)
	budget.SetSandboxWakeVCPUs(sbxMgr.WakeReservedVCPUs)

	owner := Owner{Team: "t1", Session: "s1"}
	sb1, err := sbxMgr.Create(ctx, owner, "default", false)
	if err != nil {
		t.Fatalf("create sb1: %v", err)
	}
	if _, err := sbxMgr.Create(ctx, owner, "default", false); err != nil {
		t.Fatalf("create sb2: %v", err)
	}
	// Pause sb1 and move it to local checkpoint (releasing its live VM budget while holding localHeld wake memory).
	if err := sbxMgr.Pause(ctx, owner, sb1.ID); err != nil {
		t.Fatalf("pause sb1: %v", err)
	}
	sbxMgr.mu.Lock()
	s1 := sbxMgr.live[sb1.ID]
	sbxMgr.mu.Unlock()
	s1.mu.Lock()
	err = sbxMgr.toLocal(ctx, s1)
	s1.mu.Unlock()
	if err != nil {
		t.Fatalf("toLocal sb1: %v", err)
	}
	if got := sbxMgr.WakeReservedMemMiB(); got < 4000 {
		t.Fatalf("WakeReservedMemMiB after moveToLocal = %d, want >= 4000", got)
	}
	if got := sbxMgr.WakeReservedVCPUs(); got != 2 {
		t.Fatalf("WakeReservedVCPUs after moveToLocal = %d, want 2", got)
	}

	// Start a pool.Manager sharing the same Budget and attempt an 8000 MiB CI job: must be refused by memory because
	// sb1's local wake reservation + sb2's live memory + 2000 MiB sandbox reserve leaves < 6000 MiB for CI.
	slots := []*netslot.Slot{{Index: 1}, {Index: 2}}
	poolRT := &noopPoolRuntime{}
	poolSend := &noopPoolSender{}
	poolMgr := pool.New(pool.Config{
		Sizes:     map[string]control.SizeSpec{"ci4": {VCPUs: 4, MemMiB: 8000}},
		CapVCPUs:  capRes.VCPUs,
		CapMemMiB: capRes.MemMiB,
		Shared:    true,
		Budget:    budget,
	}, poolRT, poolSend, slots)
	go poolMgr.Run(ctx)
	poolMgr.Deliver(control.Msg{
		Type: "start", PoolKey: "org/repo:ci4", Size: "ci4", AccountID: "1001",
		Configs: []control.JitConfig{{RunnerID: 99, RunnerName: "odrf-99"}},
	})
	waitFor(t, func() bool {
		poolSend.mu.Lock()
		defer poolSend.mu.Unlock()
		return len(poolSend.failed) == 1 && poolSend.failed[0] == 99
	})
	if poolRT.started.Load() != 0 {
		t.Fatalf("CI job should have been refused while local sandbox wake memory was reserved, started=%d", poolRT.started.Load())
	}

	// Verify the local sandbox wakes cleanly into its reserved memory.
	if err := sbxMgr.Resume(ctx, owner, sb1.ID); err != nil {
		t.Fatalf("resume sb1 after refused CI job: %v", err)
	}
}
