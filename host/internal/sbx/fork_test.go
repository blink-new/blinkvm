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
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/secretproxy"
)

type forkTestRuntime struct {
	root      string
	templates []string

	mu            sync.Mutex
	canFork       bool
	forkErr       error
	forkCheckpt   bool
	activateErr   error
	forkCalls     []forkCallRecord
	createdClones []*forkTestClone
	nextSlotIP    atomic.Uint32
	// onActivate runs as a clone's VM starts (after it is marked running).
	onActivate func(*forkTestClone)
}

type forkCallRecord struct {
	parentID       string
	childID        string
	pausedInMemory bool
	local          bool
	hasRecord      bool
}

func newForkTestRuntime(t *testing.T) *forkTestRuntime {
	t.Helper()
	return &forkTestRuntime{
		root:      t.TempDir(),
		templates: []string{"t2"},
		canFork:   true,
	}
}

func (r *forkTestRuntime) Templates() []string { return r.templates }
func (r *forkTestRuntime) LocalRoot() string   { return r.root }
func (r *forkTestRuntime) nextAddr() netip.Addr {
	n := r.nextSlotIP.Add(1)
	return netip.AddrFrom4([4]byte{10, 200, byte((n >> 8) & 0xff), byte(n & 0xff)})
}

func (r *forkTestRuntime) Restore(_ context.Context, _ string, id string) (Clone, error) {
	c := &forkTestClone{
		rt:    r,
		id:    id,
		slot:  r.nextAddr(),
		files: map[string]string{},
	}
	r.mu.Lock()
	r.createdClones = append(r.createdClones, c)
	r.mu.Unlock()
	return c, nil
}
func (r *forkTestRuntime) Recover(dir string) (Clone, error) {
	return &forkTestClone{
		rt:    r,
		dir:   dir,
		local: true,
		files: map[string]string{"recovered": "yes"},
	}, nil
}

type forkTestClone struct {
	rt *forkTestRuntime

	mu        sync.Mutex
	id        string
	slot      netip.Addr
	dir       string
	running   bool
	paused    bool
	local     bool
	gone      bool
	files     map[string]string
	lastRec   []byte
	destroyed atomic.Bool
}

func (c *forkTestClone) SlotAddr() netip.Addr                                { return c.slot }
func (c *forkTestClone) SetProxy(netip.AddrPort, netip.AddrPort, bool) error { return nil }
func (c *forkTestClone) SetDNS(netip.AddrPort) error                         { return nil }

func (c *forkTestClone) SetID(id string) {
	c.mu.Lock()
	c.id = id
	c.mu.Unlock()
}

func (c *forkTestClone) Activate(context.Context) error {
	c.rt.mu.Lock()
	err := c.rt.activateErr
	c.rt.mu.Unlock()
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.running = true
	c.paused = false
	c.local = false
	c.mu.Unlock()
	if f := c.rt.onActivate; f != nil {
		f(c)
	}
	return nil
}

// SetIPRules takes a sandbox's IP rules, as a clone on a host network slot does.
func (c *forkTestClone) SetIPRules([]netip.Prefix, []netip.Prefix, bool) error { return nil }

func (c *forkTestClone) Exec(_ context.Context, cmd string) (Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gone || !c.running || c.paused || c.local {
		return Result{}, errors.New("not running")
	}
	if strings.HasPrefix(cmd, "write ") {
		parts := strings.SplitN(strings.TrimPrefix(cmd, "write "), "=", 2)
		if len(parts) == 2 {
			c.files[parts[0]] = parts[1]
			return Result{Code: 0, Output: "ok"}, nil
		}
	}
	if strings.HasPrefix(cmd, "read ") {
		k := strings.TrimPrefix(cmd, "read ")
		return Result{Code: 0, Output: c.files[k]}, nil
	}
	return Result{Code: 0, Output: "ran " + cmd}, nil
}

func (c *forkTestClone) Pause(context.Context) error {
	c.mu.Lock()
	c.paused = true
	c.mu.Unlock()
	return nil
}

func (c *forkTestClone) Resume(context.Context) error {
	c.mu.Lock()
	c.paused = false
	c.mu.Unlock()
	return nil
}

func (c *forkTestClone) Destroy() error {
	c.destroyed.Store(true)
	c.mu.Lock()
	c.gone = true
	c.running = false
	c.mu.Unlock()
	return nil
}

func (c *forkTestClone) LocalDir() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dir
}

func (c *forkTestClone) CheckpointDir() string { return c.LocalDir() }

func (c *forkTestClone) ToLocal(_ context.Context, record []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	dir := filepath.Join(c.rt.root, fmt.Sprintf("%s.local-%d", c.id, time.Now().UnixNano()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if len(record) > 0 {
		_ = os.WriteFile(filepath.Join(dir, "local.json"), record, 0o600)
	}
	c.dir = dir
	c.lastRec = append([]byte(nil), record...)
	c.local = true
	c.running = false
	c.paused = false
	return nil
}

func (c *forkTestClone) FromLocal(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.local = false
	c.running = true
	c.paused = false
	return nil
}

func (c *forkTestClone) CheckpointRunning(_ context.Context, record []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	dir := filepath.Join(c.rt.root, fmt.Sprintf("%s.ckpt-%d", c.id, time.Now().UnixNano()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if len(record) > 0 {
		_ = os.WriteFile(filepath.Join(dir, "local.json"), record, 0o600)
	}
	c.dir = dir
	c.lastRec = append([]byte(nil), record...)
	return nil
}

func (c *forkTestClone) CanFork() bool {
	c.rt.mu.Lock()
	defer c.rt.mu.Unlock()
	return c.rt.canFork
}

func (c *forkTestClone) Fork(_ context.Context, childID string, pausedInMemory, local bool, record []byte) (Clone, bool, error) {
	c.rt.mu.Lock()
	forkErr := c.rt.forkErr
	forkCheckpt := c.rt.forkCheckpt
	c.rt.forkCalls = append(c.rt.forkCalls, forkCallRecord{
		parentID:       c.id,
		childID:        childID,
		pausedInMemory: pausedInMemory,
		local:          local,
		hasRecord:      len(record) > 0,
	})
	c.rt.mu.Unlock()

	c.mu.Lock()
	filesCopy := make(map[string]string, len(c.files))
	for k, v := range c.files {
		filesCopy[k] = v
	}
	parentDir := c.dir
	if !local && (forkErr == nil || forkCheckpt) {
		dir := filepath.Join(c.rt.root, fmt.Sprintf("%s.ckpt-%d", c.id, time.Now().UnixNano()))
		_ = os.MkdirAll(dir, 0o700)
		if len(record) > 0 {
			_ = os.WriteFile(filepath.Join(dir, "local.json"), record, 0o600)
		}
		c.dir = dir
		c.lastRec = append([]byte(nil), record...)
		parentDir = dir
	}
	c.mu.Unlock()

	if forkErr != nil {
		return nil, !local && forkCheckpt, forkErr
	}
	if local && parentDir == "" {
		return nil, false, errors.New("missing local checkpoint")
	}
	child := &forkTestClone{
		rt:     c.rt,
		id:     childID,
		slot:   c.rt.nextAddr(),
		paused: true, // Forker returns a paused clone; Manager calls Activate.
		files:  filesCopy,
	}
	c.rt.mu.Lock()
	c.rt.createdClones = append(c.rt.createdClones, child)
	c.rt.mu.Unlock()
	return child, !local, nil
}

type recordingStateStore struct {
	mu          sync.Mutex
	checkpoints []recordedCheckpoint
}

type recordedCheckpoint struct {
	ref   StoredRef
	epoch int64
	gen   int64
	dir   string
}

func (s *recordingStateStore) Checkpointed(_ context.Context, ref StoredRef, epoch, gen, _ int64, dir string) error {
	s.mu.Lock()
	s.checkpoints = append(s.checkpoints, recordedCheckpoint{ref: ref, epoch: epoch, gen: gen, dir: dir})
	s.mu.Unlock()
	return nil
}
func (s *recordingStateStore) Forget(context.Context, StoredRef, int64) error { return nil }
func (s *recordingStateStore) Delete(context.Context, StoredRef, int64) error { return nil }

func findInfo(t *testing.T, m *Manager, o Owner, id string) Info {
	t.Helper()
	for _, info := range m.List(o) {
		if info.ID == id {
			return info
		}
	}
	t.Fatalf("sandbox %s not found in List(%+v)", id, o)
	return Info{}
}

func moveSandboxToLocal(t *testing.T, ctx context.Context, m *Manager, o Owner, id string) {
	t.Helper()
	s, err := m.get(o, id)
	if err != nil {
		t.Fatalf("get(%s): %v", id, err)
	}
	s.mu.Lock() // as the manager calls it: its I/O runs with the lock released (sandboxlock.go)
	m.toLocal(ctx, s)
	s.mu.Unlock()
}

func TestManagerForkRunningPausedWarmLocalAndIsolation(t *testing.T) {
	rt := newForkTestRuntime(t)
	m := New(rt, Options{Max: 8, Idle: -1}, "h1")
	ctx := context.Background()

	parent, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatalf("create parent: %v", err)
	}
	if _, err := m.Exec(ctx, me, parent.ID, "write state=from-parent"); err != nil {
		t.Fatalf("write parent state: %v", err)
	}

	// 1. Fork running parent: parent keeps running intact and child starts independent.
	child1, err := m.Fork(ctx, me, parent.ID, ForkOptions{TTLSeconds: 600})
	if err != nil {
		t.Fatalf("fork running parent: %v", err)
	}
	if child1.ID == parent.ID || !strings.HasPrefix(child1.ID, "h1-") {
		t.Fatalf("unexpected child ID: %q (parent %q)", child1.ID, parent.ID)
	}
	if child1.From != "fork" || child1.ForkedFrom != parent.ID || child1.Template != "t2" {
		t.Fatalf("unexpected child Created: %+v", child1)
	}
	if child1.ExpiresAt == nil {
		t.Fatal("expected ExpiresAt when TTLSeconds > 0")
	}
	if info := findInfo(t, m, me, child1.ID); info.ForkedFrom != parent.ID {
		t.Fatalf("child Info: %+v", info)
	}
	if res, err := m.Exec(ctx, me, child1.ID, "read state"); err != nil || res.Output != "from-parent" {
		t.Fatalf("child did not inherit parent state: %+v %v", res, err)
	}
	// Mutating child and parent independently must not cross-contaminate.
	if _, err := m.Exec(ctx, me, child1.ID, "write state=child1"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Exec(ctx, me, parent.ID, "write state=parent-v2"); err != nil {
		t.Fatal(err)
	}
	if res, err := m.Exec(ctx, me, child1.ID, "read state"); err != nil || res.Output != "child1" {
		t.Fatalf("child mutated unexpectedly: %+v %v", res, err)
	}
	if res, err := m.Exec(ctx, me, parent.ID, "read state"); err != nil || res.Output != "parent-v2" {
		t.Fatalf("parent mutated unexpectedly: %+v %v", res, err)
	}

	// 2. Fork API-paused parent: parent stays paused, child runs with latest state.
	if err := m.Pause(ctx, me, parent.ID); err != nil {
		t.Fatalf("pause parent: %v", err)
	}
	child2, err := m.Fork(ctx, me, parent.ID, ForkOptions{})
	if err != nil {
		t.Fatalf("fork paused parent: %v", err)
	}
	if res, err := m.Exec(ctx, me, child2.ID, "read state"); err != nil || res.Output != "parent-v2" {
		t.Fatalf("paused fork state: %+v %v", res, err)
	}
	if _, err := m.Exec(ctx, me, parent.ID, "read state"); !errors.Is(err, ErrPaused) {
		t.Fatalf("parent should stay paused after fork, got %v", err)
	}

	// 3. Fork local parent: parent stays local without waking, child starts running.
	if err := m.Resume(ctx, me, parent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Exec(ctx, me, parent.ID, "write state=parent-local"); err != nil {
		t.Fatal(err)
	}
	moveSandboxToLocal(t, ctx, m, me, parent.ID)
	child3, err := m.Fork(ctx, me, parent.ID, ForkOptions{})
	if err != nil {
		t.Fatalf("fork local parent: %v", err)
	}
	if res, err := m.Exec(ctx, me, child3.ID, "read state"); err != nil || res.Output != "parent-local" {
		t.Fatalf("local fork state: %+v %v", res, err)
	}
	parentInfo := findInfo(t, m, me, parent.ID)
	if parentInfo.State != StateLocal {
		t.Fatalf("parent should remain local after fork, got %+v", parentInfo)
	}

	// Verify Forker saw exact flags for running, paused, and local calls.
	rt.mu.Lock()
	calls := append([]forkCallRecord(nil), rt.forkCalls...)
	rt.mu.Unlock()
	if len(calls) != 3 {
		t.Fatalf("expected 3 fork calls, got %d: %+v", len(calls), calls)
	}
	if calls[0].pausedInMemory || calls[0].local || !calls[0].hasRecord {
		t.Fatalf("call 0 (running): %+v", calls[0])
	}
	if !calls[1].pausedInMemory || calls[1].local || !calls[1].hasRecord {
		t.Fatalf("call 1 (paused): %+v", calls[1])
	}
	if calls[2].pausedInMemory || !calls[2].local || calls[2].hasRecord {
		t.Fatalf("call 2 (local): %+v", calls[2])
	}

	// 4. Owner/session isolation: another team or sibling session is refused with ErrNotFound.
	if _, err := m.Fork(ctx, other, parent.ID, ForkOptions{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other team fork: want ErrNotFound, got %v", err)
	}
	if _, err := m.Fork(ctx, sibling, parent.ID, ForkOptions{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("sibling session fork: want ErrNotFound, got %v", err)
	}

	// 5. Deleting parent must not break children; deleting a child must not affect siblings.
	if err := m.Destroy(me, parent.ID); err != nil {
		t.Fatalf("destroy parent: %v", err)
	}
	if res, err := m.Exec(ctx, me, child1.ID, "read state"); err != nil || res.Output != "child1" {
		t.Fatalf("child1 broken after parent delete: %+v %v", res, err)
	}
	if res, err := m.Exec(ctx, me, child3.ID, "read state"); err != nil || res.Output != "parent-local" {
		t.Fatalf("child3 broken after parent delete: %+v %v", res, err)
	}
	if err := m.Destroy(me, child2.ID); err != nil {
		t.Fatal(err)
	}
	if res, err := m.Exec(ctx, me, child1.ID, "read state"); err != nil || res.Output != "child1" {
		t.Fatalf("child1 broken after child2 delete: %+v %v", res, err)
	}
}

func TestManagerForkAdmissionSlotMemoryDiskAndBudget(t *testing.T) {
	ctx := context.Background()

	t.Run("max_slots", func(t *testing.T) {
		rt := newForkTestRuntime(t)
		m := New(rt, Options{Max: 1, Idle: -1}, "h1")
		parent, err := m.Create(ctx, me, "t2", false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Fork(ctx, me, parent.ID, ForkOptions{}); !errors.Is(err, ErrFull) {
			t.Fatalf("want ErrFull when Max=1, got %v", err)
		}
		// Parent must remain completely intact and counters balanced.
		if res, err := m.Exec(ctx, me, parent.ID, "echo ok"); err != nil || res.Output != "ran echo ok" {
			t.Fatalf("parent damaged after ErrFull: %+v %v", res, err)
		}
		if st := m.Stats(); st.Live != 1 {
			t.Fatalf("count leaked after ErrFull: %+v", st)
		}
	})

	t.Run("memory_cap", func(t *testing.T) {
		rt := newForkTestRuntime(t)
		// 1 VM takes 1000+26=1026 MiB; cap at 1500 so parent fits and fork is refused with ErrHostFull.
		m := New(rt, Options{
			Max:       4,
			Idle:      -1,
			Sizes:     map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}},
			MemCapMiB: 1500,
		}, "h1")
		parent, err := m.Create(ctx, me, "t2", false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Fork(ctx, me, parent.ID, ForkOptions{}); !errors.Is(err, ErrHostFull) {
			t.Fatalf("want ErrHostFull when memory cap exceeded, got %v", err)
		}
		if res, err := m.Exec(ctx, me, parent.ID, "echo alive"); err != nil || res.Output != "ran echo alive" {
			t.Fatalf("parent damaged after ErrHostFull: %+v %v", res, err)
		}
		m.mu.Lock()
		creating, count, memUsed := m.creating, m.count, m.memUsed
		m.mu.Unlock()
		if creating != 0 || count != 1 || memUsed != 1026 {
			t.Fatalf("counters leaked: creating=%d count=%d memUsed=%d", creating, count, memUsed)
		}
	})

	t.Run("disk_reserve", func(t *testing.T) {
		rt := newForkTestRuntime(t)
		freeBytes := int64(2500) << 20
		m := New(rt, Options{
			Max:            4,
			Idle:           -1,
			Sizes:          map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}},
			DiskFree:       func() (int64, error) { return freeBytes, nil },
			DiskReserveMiB: 1000,
		}, "h1")
		parent, err := m.Create(ctx, me, "t2", false)
		if err != nil {
			t.Fatal(err)
		}
		// Drop free disk below DiskReserveMiB + VM disk so fork is refused by admission before touching parent.
		freeBytes = int64(900) << 20
		if _, err := m.Fork(ctx, me, parent.ID, ForkOptions{}); !errors.Is(err, ErrDiskFull) {
			t.Fatalf("want ErrDiskFull when disk low, got %v", err)
		}
		if res, err := m.Exec(ctx, me, parent.ID, "echo alive"); err != nil || res.Output != "ran echo alive" {
			t.Fatalf("parent damaged after ErrDiskFull: %+v %v", res, err)
		}
		m.mu.Lock()
		creating, diskMoving, count := m.creating, m.diskMoving, m.count
		m.mu.Unlock()
		if creating != 0 || diskMoving != 0 || count != 1 {
			t.Fatalf("disk counters leaked: creating=%d diskMoving=%d count=%d", creating, diskMoving, count)
		}
	})

	t.Run("shared_budget", func(t *testing.T) {
		rt := newForkTestRuntime(t)
		budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 2, MemMiB: 2048}})
		m := New(rt, Options{
			Max:    4,
			Idle:   -1,
			Sizes:  map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}},
			Budget: budget,
		}, "h1")
		parent, err := m.Create(ctx, me, "t2", false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Fork(ctx, me, parent.ID, ForkOptions{}); !errors.Is(err, ErrHostFull) {
			t.Fatalf("want ErrHostFull when Budget VCPUs full, got %v", err)
		}
		if used := budget.Used(capacity.ClassSandbox); used.VCPUs != 2 {
			t.Fatalf("budget leaked: used=%+v", used)
		}
	})
}

func TestManagerForkPartialFailureRollbackAndStoredKeyIsolation(t *testing.T) {
	ctx := context.Background()

	t.Run("fork_error_releases_counters", func(t *testing.T) {
		rt := newForkTestRuntime(t)
		m := New(rt, Options{
			Max:       4,
			Idle:      -1,
			Sizes:     map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}},
			MemCapMiB: 4000,
		}, "h1")
		parent, err := m.Create(ctx, me, "t2", false)
		if err != nil {
			t.Fatal(err)
		}
		rt.mu.Lock()
		rt.forkErr = errors.New("clone failed")
		rt.mu.Unlock()
		if _, err := m.Fork(ctx, me, parent.ID, ForkOptions{}); err == nil {
			t.Fatal("expected fork error")
		}
		m.mu.Lock()
		creating, count, memUsed, diskMoving, claimed := m.creating, m.count, m.memUsed, m.diskMoving, len(m.claimed)
		m.mu.Unlock()
		if creating != 0 || count != 1 || memUsed != 1026 || diskMoving != 0 || claimed != 0 {
			t.Fatalf("state leaked after fork error: creating=%d count=%d memUsed=%d diskMoving=%d claimed=%d",
				creating, count, memUsed, diskMoving, claimed)
		}
	})

	t.Run("activate_error_destroys_child_and_releases_counters", func(t *testing.T) {
		rt := newForkTestRuntime(t)
		m := New(rt, Options{
			Max:       4,
			Idle:      -1,
			Sizes:     map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}},
			MemCapMiB: 4000,
		}, "h1")
		parent, err := m.Create(ctx, me, "t2", false)
		if err != nil {
			t.Fatal(err)
		}
		rt.mu.Lock()
		rt.activateErr = errors.New("activate failed")
		rt.mu.Unlock()
		if _, err := m.Fork(ctx, me, parent.ID, ForkOptions{}); err == nil {
			t.Fatal("expected activate error")
		}
		rt.mu.Lock()
		last := rt.createdClones[len(rt.createdClones)-1]
		rt.mu.Unlock()
		if !last.destroyed.Load() {
			t.Fatal("failed child clone was not destroyed on Activate error")
		}
		m.mu.Lock()
		creating, count, memUsed := m.creating, m.count, m.memUsed
		m.mu.Unlock()
		if creating != 0 || count != 1 || memUsed != 1026 {
			t.Fatalf("counters leaked after Activate error: creating=%d count=%d memUsed=%d", creating, count, memUsed)
		}
	})

	t.Run("child_starts_epoch_1_and_checkpoints_under_child_id", func(t *testing.T) {
		rt := newForkTestRuntime(t)
		store := &recordingStateStore{}
		m := New(rt, Options{Max: 4, Idle: -1, Store: store}, "h1")
		parent, err := m.Create(ctx, me, "t2", false)
		if err != nil {
			t.Fatal(err)
		}
		child, err := m.Fork(ctx, me, parent.ID, ForkOptions{})
		if err != nil {
			t.Fatalf("fork: %v", err)
		}
		// Forking a running parent records a checkpoint for parent, never child yet.
		// Pausing child and moving it to local checkpoints under child.ID at epoch 1 (isolated from parent's key).
		if err := m.Pause(ctx, me, child.ID); err != nil {
			t.Fatalf("pause child: %v", err)
		}
		moveSandboxToLocal(t, ctx, m, me, child.ID)
		store.mu.Lock()
		cps := append([]recordedCheckpoint(nil), store.checkpoints...)
		store.mu.Unlock()
		var sawParent, sawChild bool
		for _, cp := range cps {
			if cp.ref.ID == parent.ID {
				sawParent = true
			}
			if cp.ref.ID == child.ID {
				sawChild = true
				if cp.epoch != 1 {
					t.Fatalf("child checkpoint epoch = %d, want 1", cp.epoch)
				}
			}
		}
		if !sawParent || !sawChild {
			t.Fatalf("expected checkpoints for both parent (%v) and child (%v); got %+v", sawParent, sawChild, cps)
		}
	})
}

func TestServerForkScopesCarrySecretsAndUnsupported(t *testing.T) {
	rt := newForkTestRuntime(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	proxy := secretproxy.NewManager(secretproxy.Options{})
	m := New(rt, Options{
		Max:  8,
		Idle: -1,
	}, "h1")
	m.SetSecretProxy(proxy, SecretProxyConfig{
		HTTPAddr:  netip.MustParseAddrPort("127.0.0.1:18080"),
		HTTPSAddr: netip.MustParseAddrPort("127.0.0.1:18443"),
	})
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		m.Run(ctx)
	}()
	defer func() {
		cancel()
		<-runDone
	}()
	s := &Server{M: m, Tokens: v}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	exp := time.Now().Add(5 * time.Minute).Unix()
	postFork := func(tok, parentID string, body any) *http.Response {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/sandboxes/"+parentID+"/fork", &buf)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	fullTok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp})
	parent, _, err := m.CreateWithOptions(ctx, Owner{Team: "acme", Session: "s1"}, "t2", false, CreateOptions{
		Env: map[string]string{"PARENT_SECRET_PLACEHOLDER": "blink_sec_parent"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Missing "fork" scope -> 403 scope_required.
	noForkTok := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
		Scopes: withoutScope("fork"), Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k1",
	})
	res := postFork(noForkTok, parent.ID, map[string]any{})
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("missing fork scope: status %d, want 403", res.StatusCode)
	}

	// Missing "create" scope -> 403 scope_required.
	noCreateTok := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
		Scopes: withoutScope("create"), Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k2",
	})
	res = postFork(noCreateTok, parent.ID, map[string]any{})
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("missing create scope: status %d, want 403", res.StatusCode)
	}

	// Explicit sandbox ID list token -> 403 forbidden even when parent ID is listed.
	listTok := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
		Scopes: allScopes(), Sandboxes: &SandboxScope{Kind: "list", IDs: []string{parent.ID}}, TokenKid: "k3",
	})
	res = postFork(listTok, parent.ID, map[string]any{})
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("list-restricted token: status %d, want 403", res.StatusCode)
	}

	// Direct caller naming id -> 400 id_not_allowed.
	res = postFork(fullTok, parent.ID, map[string]any{"id": "h1-0123456789abcdef"})
	var errBody map[string]any
	_ = json.NewDecoder(res.Body).Decode(&errBody)
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest || errBody["code"] != "id_not_allowed" {
		t.Fatalf("direct id: status=%d body=%+v", res.StatusCode, errBody)
	}

	// Direct caller requesting copySecrets: true -> 400 copy_secrets_via_controller.
	res = postFork(fullTok, parent.ID, map[string]any{"copySecrets": true})
	errBody = nil
	_ = json.NewDecoder(res.Body).Decode(&errBody)
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest || errBody["code"] != "copy_secrets_via_controller" {
		t.Fatalf("direct copySecrets: status=%d body=%+v", res.StatusCode, errBody)
	}

	// Direct caller sending secretPolicy -> 403 secret_policy_controller_only.
	res = postFork(fullTok, parent.ID, map[string]any{
		"secretPolicy": map[string]any{"aiEnabled": false, "rules": []any{}},
	})
	errBody = nil
	_ = json.NewDecoder(res.Body).Decode(&errBody)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden || errBody["code"] != "secret_policy_controller_only" {
		t.Fatalf("direct secretPolicy: status=%d body=%+v", res.StatusCode, errBody)
	}

	// Direct fork succeeds, does NOT copy parent's defaultEnv, and applies fork env + ttlSeconds.
	res = postFork(fullTok, parent.ID, map[string]any{
		"ttlSeconds": 300,
		"env":        map[string]string{"CHILD_ONLY": "yes"},
	})
	var created map[string]any
	_ = json.NewDecoder(res.Body).Decode(&created)
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("direct fork: status=%d body=%+v", res.StatusCode, created)
	}
	childID, _ := created["id"].(string)
	if !strings.HasPrefix(childID, "h1-") || created["forkedFrom"] != parent.ID || created["from"] != "fork" {
		t.Fatalf("unexpected fork response: %+v", created)
	}
	mergedEnv, err := s.mergeSandboxEnv(Owner{Team: "acme", Session: "s1"}, childID, nil)
	if err != nil {
		t.Fatalf("mergeSandboxEnv: %v", err)
	}
	if mergedEnv["CHILD_ONLY"] != "yes" || mergedEnv["PARENT_SECRET_PLACEHOLDER"] != "" {
		t.Fatalf("unexpected child default env: %+v", mergedEnv)
	}

	// Carried fork accepts explicit host-prefixed ID once and rejects replay with 409 id_taken.
	carriedTok := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp, Carried: true,
		Scopes: []string{"create", "fork", "read"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k4",
	})
	chosenID := "h1-0123456789abcdef"
	res = postFork(carriedTok, parent.ID, map[string]any{"id": chosenID})
	created = nil
	_ = json.NewDecoder(res.Body).Decode(&created)
	res.Body.Close()
	if res.StatusCode != http.StatusCreated || created["id"] != chosenID {
		t.Fatalf("carried fork: status=%d body=%+v", res.StatusCode, created)
	}
	res = postFork(carriedTok, parent.ID, map[string]any{"id": chosenID})
	res.Body.Close()
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("replayed carried ID: status=%d, want 409", res.StatusCode)
	}

	// Carried fork with zero-rule secretPolicy (aiEnabled: false) succeeds without "secrets" scope;
	// non-empty rules require "secrets" scope.
	res = postFork(carriedTok, parent.ID, map[string]any{
		"id":           "h1-fedcba9876543210",
		"secretPolicy": map[string]any{"sandboxId": "h1-fedcba9876543210", "aiEnabled": false, "rules": []any{}},
	})
	created = nil
	_ = json.NewDecoder(res.Body).Decode(&created)
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("carried zero-rule secretPolicy: status=%d body=%+v", res.StatusCode, created)
	}
	res = postFork(carriedTok, parent.ID, map[string]any{
		"id": "h1-1122334455667788",
		"secretPolicy": map[string]any{
			"sandboxId": "h1-1122334455667788",
			"aiEnabled": true,
			"rules": []map[string]any{{
				"name":        "API_KEY",
				"placeholder": "blink_sec_0123456789abcdef",
				"value":       "sk-secret-value-123456",
				"hosts":       []string{"api.example.com"},
				"header":      "Authorization",
				"prefix":      "Bearer ",
				"kind":        "header",
			}},
		},
	})
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("carried non-empty secretPolicy without secrets scope: status=%d, want 403", res.StatusCode)
	}

	// Carried "created"-scoped token can fork its own parent, child inherits createdByToken, and another token is denied.
	createdTokA := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp, Carried: true,
		Scopes: []string{"create", "fork", "read"}, Sandboxes: &SandboxScope{Kind: "created"}, TokenKid: "ownerA",
	})
	createdTokB := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp, Carried: true,
		Scopes: []string{"create", "fork", "read"}, Sandboxes: &SandboxScope{Kind: "created"}, TokenKid: "ownerB",
	})
	ownedParent, _, err := m.CreateWithOptions(ctx, Owner{Team: "acme", Session: "s1"}, "t2", false, CreateOptions{
		CreatedByToken: "ownerA",
	})
	if err != nil {
		t.Fatal(err)
	}
	// ownerB cannot fork ownerA's sandbox.
	res = postFork(createdTokB, ownedParent.ID, map[string]any{})
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("ownerB fork of ownerA parent: status=%d, want 403", res.StatusCode)
	}
	// ownerA can fork its own sandbox, and child inherits ownerA.
	res = postFork(createdTokA, ownedParent.ID, map[string]any{})
	created = nil
	_ = json.NewDecoder(res.Body).Decode(&created)
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("ownerA fork: status=%d body=%+v", res.StatusCode, created)
	}
	childA, _ := created["id"].(string)
	infoA := findInfo(t, m, Owner{Team: "acme", Session: "s1"}, childA)
	if infoA.CreatedByToken != "ownerA" {
		t.Fatalf("child createdByToken = %q, want ownerA", infoA.CreatedByToken)
	}

	// Unsupported clone (CanFork == false, e.g. jailed host with checkpoints disabled) -> 501 fork_unsupported.
	rt.mu.Lock()
	rt.canFork = false
	rt.mu.Unlock()
	res = postFork(fullTok, parent.ID, map[string]any{})
	errBody = nil
	_ = json.NewDecoder(res.Body).Decode(&errBody)
	res.Body.Close()
	if res.StatusCode != http.StatusNotImplemented {
		t.Fatalf("unsupported fork: status=%d body=%+v, want 501", res.StatusCode, errBody)
	}
}

func TestManagerForkRejectsExpiredLeaseAndExpiredTTLBeforeSweep(t *testing.T) {
	rt := newForkTestRuntime(t)
	var mu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	// Do NOT start m.Run() so neither m.sweep nor m.expire runs: Fork must reject expired lease and TTL live.
	m := New(rt, Options{Max: 4, Idle: -1}, "h1")
	m.now = clock
	m.EnableLeases()
	ctx := context.Background()

	parent, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Expire(me, parent.ID, now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// 1. Advance clock past ProvisionalLease (before m.sweep pauses parent): Fork refuses with ErrLeaseExpired.
	mu.Lock()
	now = now.Add(ProvisionalLease + time.Second)
	mu.Unlock()
	if _, err := m.Fork(ctx, me, parent.ID, ForkOptions{}); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("lease-expired fork before sweep: got %v, want ErrLeaseExpired", err)
	}
	rt.mu.Lock()
	callsAfterLeaseFail := len(rt.forkCalls)
	rt.mu.Unlock()
	if callsAfterLeaseFail != 0 {
		t.Fatalf("Forker should not be invoked when lease expired; got %d calls", callsAfterLeaseFail)
	}

	// Renew lease -> fork succeeds and SandboxReport preserves ForkedFrom JSON wire shape.
	m.Leases(clock().Add(10*time.Minute), map[string]int{parent.ID: 1})
	child, err := m.Fork(ctx, me, parent.ID, ForkOptions{})
	if err != nil {
		t.Fatalf("fork after lease renewal: %v", err)
	}
	rep := control.SandboxReport{ID: child.ID, Team: me.Team, Session: me.Session, Template: "t2", ForkedFrom: child.ForkedFrom}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var decoded control.SandboxReport
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded.ForkedFrom != parent.ID {
		t.Fatalf("SandboxReport round-trip ForkedFrom: got %+v err=%v", decoded, err)
	}

	// 2. Advance clock to parent's TTL expiry (before m.expire runs) while lease is still valid: Fork refuses with ErrParentExpired (409 parent_deleted).
	mu.Lock()
	now = time.Unix(1_800_000_000, 0).Add(5 * time.Minute)
	mu.Unlock()
	if _, err := m.Fork(ctx, me, parent.ID, ForkOptions{}); !errors.Is(err, ErrParentExpired) {
		t.Fatalf("TTL-expired fork before expire sweep: got %v, want ErrParentExpired", err)
	}

	// HTTP endpoint maps ErrParentExpired to 409 parent_deleted.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), clock)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer((&Server{M: m, Tokens: v}).Handler())
	defer srv.Close()
	tok := signToken(priv, Claims{Team: me.Team, Session: me.Session, Scope: "sandbox", Exp: clock().Add(5 * time.Minute).Unix()})
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/sandboxes/"+parent.ID+"/fork", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var errBody map[string]any
	_ = json.NewDecoder(res.Body).Decode(&errBody)
	res.Body.Close()
	if res.StatusCode != http.StatusConflict || errBody["code"] != "parent_deleted" {
		t.Fatalf("HTTP TTL-expired fork: status=%d body=%+v, want 409 parent_deleted", res.StatusCode, errBody)
	}
}

// A sandbox ever given a value from `secrets` may hold it in memory, which a fork copies: it forks only with the
// caller's leave (copySecrets through the controller), even after the secret left its default environment.
func TestAForkOfASandboxGivenSecretsNeedsLeaveToCopyThem(t *testing.T) {
	rt := newForkTestRuntime(t)
	m := New(rt, Options{Max: 8, Idle: -1}, "h1")
	ctx := context.Background()
	parent, _, err := m.CreateWithOptions(ctx, me, "t2", false, CreateOptions{Env: map[string]string{"K": "v"}, SecretNames: []string{"K"}})
	if err != nil {
		t.Fatalf("create parent: %v", err)
	}
	if _, err := m.SetEnv(me, parent.ID, nil, []string{"K"}, nil, true); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Fork(ctx, me, parent.ID, ForkOptions{}); !errors.Is(err, ErrForkSecrets) {
		t.Fatalf("a fork without leave: %v", err)
	}
	child, err := m.Fork(ctx, me, parent.ID, ForkOptions{WithSecrets: true})
	if err != nil {
		t.Fatalf("a fork with leave: %v", err)
	}
	// The child's memory is its parent's: it carries the mark on.
	if _, err := m.Fork(ctx, me, child.ID, ForkOptions{}); !errors.Is(err, ErrForkSecrets) {
		t.Fatalf("a fork of the fork without leave: %v", err)
	}
}

// A secret set after a fork's first check, before its memory is copied, marks the child: a fork of the child needs
// leave too.
func TestAForkTakesTheSecretsMarkAsItIsAtTheCopy(t *testing.T) {
	rt := newForkTestRuntime(t)
	m := New(rt, Options{Max: 8, Idle: -1}, "h1")
	ctx := context.Background()
	parent, _, err := m.CreateWithOptions(ctx, me, "t2", false, CreateOptions{})
	if err != nil {
		t.Fatalf("create parent: %v", err)
	}
	if _, err := m.SetEnv(me, parent.ID, map[string]string{"K": "v"}, nil, []string{"K"}, true); err != nil {
		t.Fatal(err)
	}
	child, err := m.Fork(ctx, me, parent.ID, ForkOptions{WithSecrets: true})
	if err != nil {
		t.Fatalf("a fork with leave: %v", err)
	}
	if _, err := m.Fork(ctx, me, child.ID, ForkOptions{}); !errors.Is(err, ErrForkSecrets) {
		t.Fatalf("a fork of a child of a parent with secrets, without leave: %v", err)
	}
}

// A direct fork of a sandbox with IP rules (issue 968) is refused: the controller records only the forks it carries,
// so a later wake would otherwise start the child without its parent's rules. A carried fork takes them, and its
// egress proxy holds them before the child (a running copy of its parent) runs, so its proxied HTTP and HTTPS never
// reach a denied block, even before the child is registered; they go with the child.
func TestADirectForkOfASandboxWithIPRulesGoesThroughTheController(t *testing.T) {
	rt := newForkTestRuntime(t)
	m := New(rt, Options{Max: 8, Idle: -1}, "h1")
	proxy := secretproxy.NewManager(secretproxy.Options{})
	m.SetSecretProxy(proxy, SecretProxyConfig{
		HTTPAddr:  netip.MustParseAddrPort("127.0.0.1:18080"),
		HTTPSAddr: netip.MustParseAddrPort("127.0.0.1:18443"),
	})
	ctx := context.Background()
	parent, _, err := m.CreateWithOptions(ctx, me, "t2", false, CreateOptions{})
	if err != nil {
		t.Fatalf("create parent: %v", err)
	}
	s, err := m.getByID(parent.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.ipRules = IPRules{Deny: []string{"93.184.216.0/24"}}
	s.mu.Unlock()
	if _, err := m.Fork(ctx, me, parent.ID, ForkOptions{Direct: true}); !errors.Is(err, ErrForkThroughController) {
		t.Fatalf("a direct fork: %v", err)
	}
	denied, open := netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("8.8.8.8")
	var asItStarts []bool
	rt.onActivate = func(*forkTestClone) {
		rt.mu.Lock()
		calls := rt.forkCalls
		rt.mu.Unlock()
		if len(calls) == 0 {
			return
		}
		id := calls[len(calls)-1].childID
		asItStarts = append(asItStarts, proxy.AdmitsDial(id, denied), proxy.AdmitsDial(id, open))
	}
	child, err := m.Fork(ctx, me, parent.ID, ForkOptions{})
	if err != nil {
		t.Fatalf("a carried fork: %v", err)
	}
	if fmt.Sprint(asItStarts) != "[false true]" {
		t.Fatalf("as the child started, its proxy admitted the denied block and the open one: %v", asItStarts)
	}
	if ip, err := m.IPRulesOf(me, child.ID); err != nil || len(ip.Deny) != 1 {
		t.Fatalf("the child's rules: %+v %v", ip, err)
	}
	if err := m.Destroy(me, child.ID); err != nil {
		t.Fatal(err)
	}
	// An ended child's rules went with it, and so does every dial for it: the proxy holds it no longer.
	if proxy.AdmitsDial(child.ID, denied) || proxy.AdmitsDial(child.ID, open) {
		t.Fatal("the proxy dials for an ended child")
	}
}
