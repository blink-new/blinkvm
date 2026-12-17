package sbx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

const testKeptID = "h1-k0000000000000001"

type keptTestRuntime struct {
	*forkTestRuntime
	jailed      bool
	importError error
	restoreErr  error
	copyStarted chan struct{}
	copyProceed chan struct{}
	// disk is the host's shared disk budget a jailed host's kept copies book (nil: none).
	disk *testKeptBudget
}

// testKeptBudget is a shared disk budget: left is what it has, taken what kept copies hold of it.
type testKeptBudget struct {
	mu    sync.Mutex
	left  int64
	taken int64
}

func (b *testKeptBudget) state() (left, taken int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.left, b.taken
}

func (r *keptTestRuntime) bookKeptDisk(n int64) (int64, bool) {
	if r.disk == nil {
		return 0, true
	}
	r.disk.mu.Lock()
	defer r.disk.mu.Unlock()
	if n > r.disk.left {
		return 0, false
	}
	r.disk.left -= n
	r.disk.taken += n
	return n, true
}

func (r *keptTestRuntime) giveKeptDisk(n int64) {
	if r.disk == nil {
		return
	}
	r.disk.mu.Lock()
	defer r.disk.mu.Unlock()
	r.disk.left += n
	r.disk.taken -= n
}

type keptTestClone struct {
	*forkTestClone
	team string
	none bool
	vpc  bool
	disk string
}

func (c *keptTestClone) Exec(ctx context.Context, cmd string) (Result, error) {
	res, err := c.forkTestClone.Exec(ctx, cmd)
	if err != nil || c.disk == "" || !strings.HasPrefix(cmd, "write ") {
		return res, err
	}
	body, err := json.Marshal(c.files)
	if err != nil {
		return res, err
	}
	return res, os.WriteFile(c.disk, body, 0o600)
}

func (c *keptTestClone) Team() string { return c.team }

func (c *keptTestClone) SetNetPolicy(none, vpc bool) error {
	c.none, c.vpc = none, vpc
	return nil
}

func (r *keptTestRuntime) Shared() bool { return r.jailed }

func (r *keptTestRuntime) Restore(ctx context.Context, template, id string) (Clone, error) {
	return r.RestoreFor(ctx, "", template, id, false)
}

func (r *keptTestRuntime) RestoreFor(ctx context.Context, team, template, id string, _ bool) (Clone, error) {
	c, err := r.forkTestRuntime.Restore(ctx, template, id)
	if err != nil {
		return nil, err
	}
	if !r.jailed {
		team = ""
	}
	return &keptTestClone{forkTestClone: c.(*forkTestClone), team: team}, nil
}

func (r *keptTestRuntime) RestoreCheckpoint(ctx context.Context, id string, src CheckpointSource) (Clone, error) {
	if r.restoreErr != nil {
		return nil, r.restoreErr
	}
	if r.copyStarted != nil {
		close(r.copyStarted)
		<-r.copyProceed
	}
	dir := filepath.Join(r.root, ".restored-"+id)
	if err := cloneCheckpointForFork(src.path(), dir); err != nil {
		return nil, err
	}
	body, err := os.ReadFile(filepath.Join(dir, "rootfs.ext4"))
	if err != nil {
		return nil, err
	}
	c, err := r.RestoreFor(ctx, src.Metadata.Team, src.Metadata.Template, id, true)
	if err != nil {
		return nil, err
	}
	clone := c.(*keptTestClone)
	clone.disk = filepath.Join(dir, "rootfs.ext4")
	err = json.Unmarshal(body, &clone.files)
	return c, err
}

func (r *keptTestRuntime) importNamedCheckpoint(_, id string, src vm.Local) (vm.Local, error) {
	if r.importError != nil {
		return vm.Local{}, r.importError
	}
	dir := filepath.Join(r.root, ".test-domain")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return vm.Local{}, err
	}
	srcDir := src.Dir
	src.Dir = filepath.Join(dir, id)
	return src, cloneCheckpointForFork(srcDir, src.Dir)
}

func (r *keptTestRuntime) importFetchedCheckpoint(_, id, dir string, vcpus, memMiB int) (vm.Local, error) {
	if r.importError != nil {
		return vm.Local{}, r.importError
	}
	domain := filepath.Join(r.root, ".test-domain")
	if err := os.MkdirAll(domain, 0o700); err != nil {
		return vm.Local{}, err
	}
	loc := vm.Local{Dir: filepath.Join(domain, id), VCPUs: vcpus, MemMiB: memMiB, Team: 10000}
	return loc, cloneCheckpointForFork(dir, loc.Dir)
}

func (r *keptTestRuntime) findNamedCheckpoint(_, id string) (vm.Local, bool) {
	loc := vm.Local{Dir: filepath.Join(r.root, ".test-domain", id), VCPUs: 1, MemMiB: 1, Team: 10000}
	_, err := os.Stat(loc.Dir)
	return loc, err == nil
}

func (r *keptTestRuntime) RemoveJailedCheckpoints(_, id string) error {
	return os.RemoveAll(filepath.Join(r.root, ".test-domain", id))
}

func (r *keptTestRuntime) SweepOrphanedJailedCheckpoints(referenced func(team, vmID, name, entry string) bool) {
	dir := filepath.Join(r.root, ".test-domain")
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !referenced(me.Team, e.Name(), namedCheckpointName, "") {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
}

func (c *keptTestClone) ToLocal(ctx context.Context, record []byte) error {
	if err := c.forkTestClone.ToLocal(ctx, record); err != nil {
		return err
	}
	return writeFakeKeptCore(c.dir, c.files)
}

func (c *keptTestClone) checkpointForCopy(_ context.Context, paused, local bool, record []byte) (vm.Local, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if (c.local != local) || (!local && (c.paused != paused || !c.running)) || (local == (len(record) > 0)) {
		return vm.Local{}, false, errors.New("checkpoint called in the wrong lifecycle state")
	}
	dir := c.dir
	if !local {
		var err error
		dir, err = os.MkdirTemp(c.rt.root, ".test-checkpoint-")
		if err != nil {
			return vm.Local{}, false, err
		}
		if err := writeFakeKeptCore(dir, c.files); err != nil {
			return vm.Local{}, false, err
		}
		c.dir = dir
	}
	loc := vm.Local{Dir: dir, VCPUs: 1, MemMiB: 1}
	if c.team != "" {
		loc.Team = 10000
	}
	return loc, !local, nil
}

func writeFakeKeptCore(dir string, state map[string]string) error {
	mem, err := os.Create(filepath.Join(dir, "mem"))
	if err != nil {
		return err
	}
	err = mem.Truncate(1 << 20)
	if err = errors.Join(err, mem.Close()); err != nil {
		return err
	}
	body, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "rootfs.ext4"), body, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "vmstate"), []byte("state"), 0o600)
}

func newKeptTest(t *testing.T, jailed bool) (*Manager, *keptTestRuntime, Options) {
	t.Helper()
	// The test filesystem need not support reflinks. Copy real checkpoint files into each child's own directory.
	original := cloneFileForFork
	cloneFileForFork = func(src, dst string) error { return copyRegularFile(src, dst, false) }
	t.Cleanup(func() { cloneFileForFork = original })
	rt := &keptTestRuntime{forkTestRuntime: newForkTestRuntime(t), jailed: jailed}
	opts := Options{Max: 8, Idle: -1, LocalRootLocked: true, Sizes: map[string]Size{"t2": {VCPUs: 1, MemMiB: 1}},
		BaseOf: func(string) string { return "z1.t2-v1" }, CheckpointVMM: "vmm-v1/guest-v1",
		CheckpointArch: "x64", CheckpointFormat: 1,
	}
	return New(rt, opts, "h1"), rt, opts
}

func keptParent(t *testing.T, m *Manager, opts CreateOptions) Created {
	t.Helper()
	c, _, err := m.CreateWithOptions(context.Background(), me, "t2", true, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Exec(context.Background(), me, c.ID, "write value=original"); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestKeepPreservesSourceLifecycle(t *testing.T) {
	for _, state := range []string{StateActive, StateWarm, StateLocal, StatePaused} {
		t.Run(state, func(t *testing.T) {
			m, _, _ := newKeptTest(t, false)
			ctx := context.Background()
			c := keptParent(t, m, CreateOptions{})
			switch state {
			case StatePaused:
				if err := m.Pause(ctx, me, c.ID); err != nil {
					t.Fatal(err)
				}
			case StateWarm:
				s, err := m.get(me, c.ID)
				if err != nil {
					t.Fatal(err)
				}
				s.mu.Lock()
				if err := s.clone.Pause(ctx); err != nil {
					t.Fatal(err)
				}
				s.idle.state = StateWarm
				s.mu.Unlock()
			case StateLocal:
				moveSandboxToLocal(t, ctx, m, me, c.ID)
			}
			before := findInfo(t, m, me, c.ID)
			stats := m.Stats()
			if _, _, err := m.Keep(ctx, me, c.ID, testKeptID, "named", false, 0); err != nil {
				t.Fatal(err)
			}
			after := findInfo(t, m, me, c.ID)
			if after.State != before.State || after.Paused != before.Paused || after.OnDisk != before.OnDisk ||
				m.Stats().Live != stats.Live || len(m.All()) != 1 {
				t.Fatalf("source before %+v, after %+v, stats %+v", before, after, m.Stats())
			}
		})
	}
}

func TestKeptCreatesIndependentSandboxes(t *testing.T) {
	m, rt, _ := newKeptTest(t, false)
	ctx := context.Background()
	parent := keptParent(t, m, CreateOptions{Workdir: "/workspace", NetNone: true, Env: map[string]string{"SECRET": "source-value"}, SecretNames: []string{"SECRET"}})
	meta, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", true, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !meta.HadSecrets || !meta.NetNone || meta.Workdir != "/workspace" {
		t.Fatalf("metadata: %+v", meta)
	}
	artifact := filepath.Join(rt.root, keptDirName, meta.ID, "rootfs.ext4")
	read := func() []byte {
		b, err := os.ReadFile(artifact)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	before := read()
	opts := CheckpointCreateOptions{CreateOptions: CreateOptions{PauseOnTimeout: true, Env: map[string]string{"KEY": "child"}}, TTLSeconds: 20}
	owner := Owner{Team: me.Team, Session: "different-session"}
	first, _, err := m.createFromKept(ctx, owner, meta.ID, opts)
	if err != nil {
		t.Fatal(err)
	}
	if first.From != "kept" || first.KeptFrom != meta.ID || first.ExpiresAt == nil {
		t.Fatalf("create response: %+v", first)
	}
	s, err := m.get(owner, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	child := s.clone.(*keptTestClone)
	if !child.none || s.epoch.Load() != 1 || !s.pauseOnTimeout || !s.hadSecrets || s.workdir != meta.Workdir ||
		s.shape != (Size{VCPUs: 1, MemMiB: 1}) || !reflect.DeepEqual(s.env, opts.Env) {
		t.Fatalf("child state or policy did not match checkpoint and create options")
	}
	if _, err := m.Exec(ctx, owner, first.ID, "write value=first"); err != nil {
		t.Fatal(err)
	}
	second, _, err := m.CreateFromCheckpoint(ctx, owner, CheckpointSource{Metadata: meta, Dir: filepath.Dir(artifact)}, opts)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{first.ID: "first", second.ID: "original"} {
		res, err := m.Exec(ctx, owner, id, "read value")
		if err != nil || res.Output != want {
			t.Fatalf("%s read value = %+v, %v, want %q", id, res, err, want)
		}
	}
	if !bytes.Equal(before, read()) {
		t.Fatal("restored sandboxes changed the kept disk")
	}
}

func TestRecoverKeptMetadataAndCleanOrphans(t *testing.T) {
	for _, jailed := range []bool{false, true} {
		t.Run(map[bool]string{false: "unjailed", true: "jailed"}[jailed], func(t *testing.T) {
			m, rt, opts := newKeptTest(t, jailed)
			ctx := context.Background()
			parent := keptParent(t, m, CreateOptions{Workdir: "/work"})
			meta, count, err := m.Keep(ctx, me, parent.ID, testKeptID, "../my name", false, 0)
			if err != nil {
				t.Fatal(err)
			}
			missingID := "h1-k0000000000000002"
			if _, _, err := m.Keep(ctx, me, parent.ID, missingID, "missing", false, 0); err != nil {
				t.Fatal(err)
			}
			entry := m.findKept(missingID)
			if jailed {
				if err := entry.src.Jailed.Remove(); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Remove(filepath.Join(entry.src.Dir, keptMetaName)); err != nil {
				t.Fatal(err)
			}
			orphanID := "h1-k0000000000000003"
			if jailed {
				if _, _, err := m.Keep(ctx, me, parent.ID, orphanID, "orphan", false, 0); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(rt.root, keptMetaDir, orphanID+".json")); err != nil {
					t.Fatal(err)
				}
			}
			rt2 := New(rt, opts, "h1")
			if n := rt2.Recover(); n != 0 {
				t.Fatalf("recovered %d live sandboxes", n)
			}
			e := rt2.findKept(meta.ID)
			if e == nil || !reflect.DeepEqual(e.src.Metadata, meta) || e.bytes != count || rt2.findKept(missingID) != nil {
				t.Fatalf("kept round trip: %+v, inventory %+v", e, rt2.ListKept(""))
			}
			missingPath := filepath.Join(rt.root, keptDirName, missingID)
			if jailed {
				missingPath = filepath.Join(rt.root, keptMetaDir, missingID+".json")
			}
			if _, err := os.Stat(missingPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("orphan survived: %v", err)
			}
			if jailed {
				if _, ok := rt.findNamedCheckpoint(me.Team, orphanID); ok {
					t.Fatal("jailed artifact without metadata survived")
				}
			}
			wire, err := json.Marshal(control.Msg{Type: "state", KeptInventory: rt2.KeptInventory()})
			if err != nil || count <= 0 || !bytes.Contains(wire, []byte(`"kept":[{"id":"`+testKeptID+`","team":"`+me.Team+`","name":"../my name","bytes":`)) ||
				!bytes.Contains(wire, []byte(`"stored":false`)) ||
				bytes.Contains(wire, []byte(`"sandboxList"`)) {
				t.Fatalf("report: %s, %v", wire, err)
			}
			for range 2 {
				if err := rt2.DeleteKept(me.Team, meta.ID); err != nil {
					t.Fatal(err)
				}
			}
			wire, err = json.Marshal(control.Msg{Type: "state", KeptInventory: rt2.KeptInventory()})
			if err != nil || !bytes.Contains(wire, []byte(`"kept":[]`)) {
				t.Fatalf("empty report: %s, %v", wire, err)
			}
		})
	}
}

func TestKeptRefusesQuotaAndIncompatibleRestores(t *testing.T) {
	ctx := context.Background()
	m, rt, opts := newKeptTest(t, true)
	parent := keptParent(t, m, CreateOptions{Env: map[string]string{"SECRET": "value"}, SecretNames: []string{"SECRET"}})
	if _, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", false, 0); !errors.Is(err, ErrKeepSecrets) {
		t.Fatalf("keep without secrets permission: %v", err)
	}
	rt.importError = unix.EDQUOT
	if _, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", true, 0); !errors.Is(err, ErrKeptFull) {
		t.Fatalf("keep over quota: %v", err)
	}
	rt.importError = nil
	if _, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", true, 0); err != nil {
		t.Fatal(err)
	}
	if len(m.ListKept("other")) != 0 {
		t.Fatal("listed a checkpoint belonging to another team")
	}
	if err := m.DeleteKept("other", testKeptID); err != nil || len(m.ListKept(me.Team)) != 1 {
		t.Fatalf("foreign checkpoint delete: %v", err)
	}
	if _, _, err := m.createFromKept(ctx, Owner{Team: "other", Session: "new"}, testKeptID, CheckpointCreateOptions{}); !errors.Is(err, ErrKeptNotFound) {
		t.Fatalf("foreign checkpoint restore: %v", err)
	}
	for _, change := range []string{"base", "arch", "format", "shape"} {
		t.Run(change, func(t *testing.T) {
			otherOpts := opts
			switch change {
			case "base":
				otherOpts.BaseOf = func(string) string { return "z1.t2-v2" }
			case "arch":
				otherOpts.CheckpointArch = "arm64"
			case "format":
				otherOpts.CheckpointFormat = 0 // a host that reads no stored format the copy was kept in
			case "shape":
				otherOpts.Sizes = map[string]Size{"t2": {VCPUs: 2, MemMiB: 1}}
			}
			other := New(rt, otherOpts, "h1")
			other.Recover()
			if _, _, err := other.createFromKept(ctx, me, testKeptID, CheckpointCreateOptions{}); !errors.Is(err, ErrKeptIncompatible) {
				t.Fatalf("incompatible restore: %v", err)
			}
			if len(other.All()) != 0 || other.Stats().Arriving != 0 || other.Memory().CommittedMiB != 0 {
				t.Fatalf("refusal leaked VM accounting: %+v %+v", other.Stats(), other.Memory())
			}
		})
	}
}

func TestDeleteKeptWaitsForRestoreCopy(t *testing.T) {
	m, rt, _ := newKeptTest(t, false)
	ctx := context.Background()
	parent := keptParent(t, m, CreateOptions{})
	if _, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", false, 0); err != nil {
		t.Fatal(err)
	}
	rt.copyStarted, rt.copyProceed = make(chan struct{}), make(chan struct{})
	created := make(chan error, 1)
	go func() {
		_, _, err := m.createFromKept(ctx, me, testKeptID, CheckpointCreateOptions{})
		created <- err
	}()
	<-rt.copyStarted
	deleted := make(chan error, 1)
	go func() { deleted <- m.DeleteKept(me.Team, testKeptID) }()
	select {
	case err := <-deleted:
		close(rt.copyProceed)
		t.Fatalf("checkpoint was removed during restore: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(rt.copyProceed)
	if err := <-created; err != nil {
		t.Fatal(err)
	}
	if err := <-deleted; err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.createFromKept(ctx, me, testKeptID, CheckpointCreateOptions{}); !errors.Is(err, ErrKeptNotFound) {
		t.Fatalf("restore after delete: %v", err)
	}
}

func TestKeptRoutesRequireCarriedGrants(t *testing.T) {
	m, _, _ := newKeptTest(t, false)
	parent := keptParent(t, m, CreateOptions{Env: map[string]string{"SECRET": "value"}, SecretNames: []string{"SECRET"}})
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := (&Server{M: m, Tokens: v}).Handler()
	call := func(method, path, body string, carried bool, scopes []string, want int, code string) string {
		t.Helper()
		grant := signToken(priv, Claims{Team: me.Team, Session: me.Session, Scope: "sandbox:v2", Exp: time.Now().Add(time.Minute).Unix(),
			Carried: carried, Scopes: scopes, TokenKid: "k1", Sandboxes: &SandboxScope{Kind: "*"}})
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+grant)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		got := rec.Body.String()
		if rec.Code != want || (code != "" && !strings.Contains(got, code)) {
			t.Fatalf("%s %s: %d %s, want %d %q", method, path, rec.Code, got, want, code)
		}
		return got
	}
	keepPath := "/v1/sandboxes/" + parent.ID + "/keep"
	keepBody := `{"id":"` + testKeptID + `","name":"named","withSecrets":true}`
	createBody := `{"fromKept":"` + testKeptID + `","id":"h1-0000000000000100","ttlSeconds":60,"idleSeconds":0,"onTimeout":"pause"}`
	keptPath := "/v1/kept/" + testKeptID
	call("POST", keepPath, keepBody, false, []string{"fork", "secrets"}, 403, "kept_controller_only")
	call("POST", keepPath, keepBody, true, []string{"create"}, 403, "scope_required")
	call("POST", keepPath, keepBody, true, []string{"fork"}, 409, "keep_copies_secrets")
	got := call("POST", keepPath, keepBody, true, []string{"fork", "secrets"}, 202, testKeptID)
	for _, field := range []string{`"name":"named"`, `"bytes":`, `"vcpus":1`, `"memMiB":1`, `"template":"t2"`, `"arch":"x64"`, `"base":"z1.t2-v1"`, `"vmm":"vmm-v1/guest-v1"`, `"storedFormat":1`} {
		if !strings.Contains(got, field) {
			t.Fatalf("keep answer %s lacks %s", got, field)
		}
	}
	call("GET", "/v1/kept", "", false, []string{"read"}, 403, "kept_controller_only")
	call("GET", "/v1/kept", "", true, []string{"read"}, 200, testKeptID)
	call("POST", "/v1/sandboxes", createBody, false, []string{"create"}, 403, "kept_controller_only")
	call("POST", "/v1/sandboxes", createBody, true, []string{"fork"}, 403, "scope_required")
	m.o.Max = 1
	call("POST", "/v1/sandboxes", strings.Replace(createBody, "0100", "0101", 1), true, []string{"create"}, 503, "host_full")
	m.o.Max = 8
	got = call("POST", "/v1/sandboxes", createBody, true, []string{"create"}, 201, testKeptID)
	if !strings.Contains(got, `"from":"kept"`) || !strings.Contains(got, `"onTimeout":"pause"`) {
		t.Fatalf("create response: %s", got)
	}
	call("DELETE", keptPath, "", false, []string{"lifecycle"}, 403, "kept_controller_only")
	call("DELETE", keptPath, "", true, []string{"lifecycle"}, 204, "")
	call("DELETE", keptPath, "", true, []string{"lifecycle"}, 204, "")
	call("POST", "/v1/sandboxes", createBody, true, []string{"create"}, 404, "kept_not_found")
}
