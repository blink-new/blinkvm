package sbx

import (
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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

func TestShapedTemplateNames(t *testing.T) {
	for _, tc := range []struct {
		name string
		base string
		size Size
	}{
		{"default~4c16384m", "default", Size{4, 16384}},
		{"node-lts~1c512m", "node-lts", Size{1, 512}},
		{"0~8c768m", "0", Size{8, 768}},
		{"u0123456789abcdef0123456789abcdef~2c4096m", "u0123456789abcdef0123456789abcdef", Size{2, 4096}},
	} {
		base, size, ok := ParseShapedTemplate(tc.name)
		if !ok || base != tc.base || size != tc.size {
			t.Errorf("parse %q: %q %+v %t", tc.name, base, size, ok)
		}
		if name, err := FormatShapedTemplate(tc.base, tc.size); err != nil || name != tc.name {
			t.Errorf("format %q: %q %v", tc.name, name, err)
		}
	}
	for _, name := range []string{
		"default", "default~0c512m", "default~3c512m", "default~02c512m", "default~1c0512m",
		"default~1c256m", "default~1c513m", "default~1c16640m", "default~1c999999999999m", "default~1c+512m",
		"../default~1c512m", "/default~1c512m", "a/b~1c512m", `a\b~1c512m`, ".~1c512m",
		"a..b~1c512m", "a%2fb~1c512m", "default~1c512m/..", "default~1c512m\x00", "default~1c512m\n",
		"default~~1c512m", strings.Repeat("a", 65) + "~1c512m",
	} {
		if _, _, ok := ParseShapedTemplate(name); ok {
			t.Errorf("accepted %q", name)
		}
	}
	if _, err := FormatShapedTemplate("../default", Size{2, 512}); err == nil {
		t.Fatal("formatted a path")
	}
}

type shapedTestGoldens struct {
	mu      sync.Mutex
	kept    []LoadedTeamTemplate
	calls   atomic.Int32
	diskMiB int
	boot    func(context.Context, string, string, Size) error
}

func (r *shapedTestGoldens) MakeShapedTemplate(ctx context.Context, team, name, rootfs string, size Size, baseVersion string) (int, error) {
	r.calls.Add(1)
	if _, err := os.Stat(rootfs); err != nil {
		return 0, err
	}
	if r.boot != nil {
		if err := r.boot(ctx, team, rootfs, size); err != nil {
			return 0, err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	disk := r.diskMiB
	if disk == 0 {
		disk = 1024
	}
	golden := LoadedTeamTemplate{Team: team, Name: name, Size: size, DiskMiB: disk, BaseVersion: baseVersion}
	for i, old := range r.kept {
		if old.Name == name {
			r.kept[i] = golden
			return disk, nil
		}
	}
	r.kept = append(r.kept, golden)
	return disk, nil
}

func (r *shapedTestGoldens) LoadShapedTemplates() []LoadedTeamTemplate {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]LoadedTeamTemplate(nil), r.kept...)
}

func (r *shapedTestGoldens) keptNames() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var names []string
	for _, g := range r.kept {
		names = append(names, g.Name)
	}
	return names
}

type shapedTestRuntime struct {
	*idleRuntime
	*shapedTestGoldens
}

func newShapedTestManager(t *testing.T, cfg Options) (*Manager, *shapedTestRuntime) {
	t.Helper()
	rootfs := filepath.Join(t.TempDir(), "configured.ext4")
	if err := os.WriteFile(rootfs, []byte("configured rootfs"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg.Shapes == nil {
		cfg.Shapes = &ShapesConfig{Max: Size{8, 16384}}
	}
	cfg.Shapes.Rootfs = map[string]string{"default": rootfs}
	cfg.Shapes.BaseVersions = map[string]string{"default": "v1"}
	cfg.Max = 8
	cfg.Sizes = map[string]Size{"default": {1, 512}}
	rt := &shapedTestRuntime{
		idleRuntime:       &idleRuntime{t: t, root: t.TempDir(), fakeRuntime: fakeRuntime{templates: []string{"default"}}},
		shapedTestGoldens: &shapedTestGoldens{},
	}
	return New(rt, cfg, "h1"), rt
}

func TestShapedTemplatePreparationDedupesAndReservesCapacity(t *testing.T) {
	ctx := context.Background()
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap: capacity.Resources{VCPUs: 8, MemMiB: 8192}, FloorCI: capacity.Resources{VCPUs: 3},
	})
	m, rt := newShapedTestManager(t, Options{Budget: budget, Shapes: &ShapesConfig{
		Max: Size{8, 4096}, MaxGoldens: 1, Wait: 10 * time.Millisecond,
	}})
	started, release := make(chan struct{}), make(chan struct{})
	rt.boot = func(ctx context.Context, team, rootfs string, size Size) error {
		if team != "" || rootfs != m.o.Shapes.Rootfs["default"] || size != (Size{4, 2048}) {
			t.Errorf("configured golden input: %q %q %+v", team, rootfs, size)
		}
		close(started)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	name := "default~4c2048m"
	for _, bad := range []string{"missing~1c512m", "default~4c8192m", "../default~1c512m"} {
		if err := m.EnsureShapedTemplate(ctx, me.Team, bad, nil); !errors.Is(err, ErrUnknownTemplate) {
			t.Fatalf("invalid create %q: %v", bad, err)
		}
	}
	if m.knows(name) || rt.calls.Load() != 0 {
		t.Fatal("a shaped golden was prepared before its first request")
	}
	first := make(chan error, 1)
	go func() { first <- m.EnsureShapedTemplate(ctx, me.Team, name, nil) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("the golden boot did not start")
	}
	mem := m.Memory()
	if used := budget.Used(capacity.ClassSandbox); used.VCPUs != 4 || used.MemMiB != 2084 || mem.FreeVCPUs != 1 {
		t.Fatalf("reservation at the shaped size: used %+v, report %+v", used, mem)
	}
	if err := m.EnsureShapedTemplate(ctx, other.Team, name, nil); !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("joining an in-flight boot: %v", err)
	}
	if err := <-first; !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("first create should time out while preparing: %v", err)
	}
	if err := m.EnsureShapedTemplate(ctx, me.Team, "default~2c512m", nil); !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("an in-flight golden must count toward capacity: %v", err)
	}
	close(release)
	waitFor(t, func() bool { return m.EnsureShapedTemplate(ctx, other.Team, name, nil) == nil })
	if rt.calls.Load() != 1 || m.SizeOf(name) != (Size{4, 2048}) || m.diskMiBOf(name) != 1024 || m.readyOf(name) != 1 {
		t.Fatalf("prepared golden: boots %d, size %+v, disk %d, ready %d", rt.calls.Load(), m.SizeOf(name), m.diskMiBOf(name), m.readyOf(name))
	}
	if err := m.EnsureShapedTemplate(ctx, me.Team, "default~2c512m", nil); !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("a prepared golden must count toward capacity: %v", err)
	}
	a, err := m.Create(ctx, other, name, true)
	if err != nil {
		t.Fatal(err)
	}
	if used := budget.Used(capacity.ClassSandbox); used.VCPUs != 4 || used.MemMiB != 2084 {
		t.Fatalf("sandbox admission at the shaped size: %+v", used)
	}
	if _, err := m.Create(ctx, me, name, true); err == nil || rt.starts.Load() != 1 {
		t.Fatalf("second 4-vCPU create should exceed the CPU floor: %v", err)
	}
	if err := m.Destroy(other, a.ID); err != nil {
		t.Fatal(err)
	}
	if got := m.Memory().FreeVCPUs; got != 5 {
		t.Fatalf("free vCPUs after destroy = %d, want 5", got)
	}
}

func TestShapedTemplateRetriesAfterFailureTTL(t *testing.T) {
	ctx := context.Background()
	m, rt := newShapedTestManager(t, Options{})
	rt.boot = func(context.Context, string, string, Size) error {
		if rt.calls.Load() == 1 {
			return errors.New("boot failed")
		}
		return nil
	}
	name := "default~2c1024m"
	first := m.EnsureShapedTemplate(ctx, me.Team, name, nil)
	if first == nil || !strings.HasPrefix(first.Error(), "template_failed:") {
		t.Fatalf("first boot: %v", first)
	}
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != first || rt.calls.Load() != 1 {
		t.Fatalf("cached failure: %v, boots %d", err, rt.calls.Load())
	}
	m.tt.mu.Lock()
	m.tt.failed[name] = ttFailure{at: time.Now().Add(-2 * teamTemplateFailureTTL), err: first}
	m.tt.mu.Unlock()
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil || rt.calls.Load() != 2 {
		t.Fatalf("retry after TTL: %v, boots %d", err, rt.calls.Load())
	}
}

// shapedCreates posts create bodies to m's API as me.
func shapedCreates(t *testing.T, m *Manager) func(body string) *httptest.ResponseRecorder {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := (&Server{M: m, Tokens: v}).Handler()
	token := signToken(priv, Claims{Team: me.Team, Session: me.Session, Scope: "sandbox", Exp: time.Now().Add(time.Minute).Unix()})
	return func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
}

func TestShapedTemplateSizeMismatchBeforeBoot(t *testing.T) {
	m, rt := newShapedTestManager(t, Options{})
	request := shapedCreates(t, m)
	for _, body := range []string{
		`{"template":"default~4c2048m","expectVcpus":2,"expectMemMiB":2048}`,
		`{"template":"default~4c2048m","expectMemMiB":1024}`,
	} {
		w := request(body)
		var out map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusConflict ||
			out["code"] != "template_size_changed" || rt.calls.Load() != 0 || rt.starts.Load() != 0 {
			t.Fatalf("mismatch response: %d %s (decode %v)", w.Code, w.Body, err)
		}
	}
	w := request(`{"template":"default~4c2048m","autoRecover":true}`)
	var rejected map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &rejected); err != nil || w.Code != http.StatusBadRequest ||
		rejected["code"] != "shaped_auto_recover_unsupported" || rejected["fix"] == "" || rt.calls.Load() != 0 {
		t.Fatalf("auto-recovery should be rejected before boot: %d %s", w.Code, w.Body)
	}
	w = request(`{"template":"default~4c2048m","expectVcpus":4,"expectMemMiB":2048}`)
	if w.Code != http.StatusCreated || rt.calls.Load() != 1 || rt.starts.Load() != 1 {
		t.Fatalf("matching create: %d %s", w.Code, w.Body)
	}
}

func TestShapedTeamTemplateUsesTheTeamsRootfsAndDomain(t *testing.T) {
	srv, src, _ := templateServer(t)
	team, other := "zt4k6n3p2r8xq", "zq8w2e4r6t9yu"
	teamRT := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	shapedRT := &shapedTestGoldens{}
	rt := struct {
		*teamTemplateRuntime
		*shapedTestGoldens
	}{teamRT, shapedRT}
	m := newTeamTemplateManager(t, teamRT, srv, 1)
	m.rt, m.o.Shapes = rt, &ShapesConfig{Max: Size{8, 16384}, MaxGoldensPerTeam: 1}
	ctx := context.Background()
	name := TeamTemplateName(team, src.SHA256) + "~2c1024m"
	if err := m.EnsureShapedTemplate(ctx, other, name, &src); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("another team supplied the same source: %v", err)
	}
	if err := m.EnsureShapedTemplate(ctx, team, name, nil); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("a cold team golden needs a source: %v", err)
	}
	oldInstall := installAgentsFn
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	t.Cleanup(func() { installAgentsFn = oldInstall })
	shapedRT.boot = func(_ context.Context, gotTeam, rootfs string, size Size) error {
		data, err := os.ReadFile(rootfs)
		if err != nil || string(data) != "not really an ext4" || (gotTeam != team && gotTeam != other) || size != (Size{2, 1024}) {
			t.Errorf("team golden input: %q %q %+v %v", gotTeam, data, size, err)
		}
		return nil
	}
	if err := m.EnsureShapedTemplate(ctx, team, name, &src); err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureShapedTemplate(ctx, other, name, nil); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("another team reached the golden: %v", err)
	}
	if err := m.EnsureShapedTemplate(ctx, team, name, nil); err != nil || shapedRT.calls.Load() != 1 {
		t.Fatalf("prepared create without a source: %v", err)
	}
	if err := m.templateFor(other, name); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("templateFor crossed team boundaries: %v", err)
	}
	if err := m.EnsureTeamTemplate(ctx, team, TeamTemplateName(team, src.SHA256), src); err != nil {
		t.Fatalf("a shaped golden should not consume the ordinary team-template cap: %v", err)
	}
	// The ready team templates a host reports are its team templates and their goldens at a shape, each with its team,
	// so the controller sends a shaped create where its golden is.
	got := map[ReadyTeamTemplate]bool{}
	for _, r := range m.ReadyTeamTemplates() {
		got[r] = true
	}
	if len(got) != 2 || !got[ReadyTeamTemplate{Name: TeamTemplateName(team, src.SHA256), Team: team}] || !got[ReadyTeamTemplate{Name: name, Team: team}] {
		t.Fatalf("ready team templates: %+v", got)
	}
	// One kept only for recovery serves no new sandbox, and is not reported.
	m.tt.mu.Lock()
	info := m.tt.ready[name]
	info.recoverOnly = true
	m.tt.ready[name] = info
	m.tt.mu.Unlock()
	if r := m.ReadyTeamTemplates(); len(r) != 1 || r[0] != (ReadyTeamTemplate{Name: TeamTemplateName(team, src.SHA256), Team: team}) {
		t.Fatalf("a recovery-only shaped golden was reported: %+v", r)
	}
	info.recoverOnly = false
	m.tt.mu.Lock()
	m.tt.ready[name] = info
	m.tt.mu.Unlock()
	restarted := New(rt, m.o, "jh")
	restarted.reloadShapedTemplates()
	if err := restarted.EnsureShapedTemplate(ctx, team, TeamTemplateName(team, src.SHA256)+"~1c512m", &src); !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("reloaded private golden should consume the team's shape quota: %v", err)
	}
	if err := restarted.EnsureShapedTemplate(ctx, other, TeamTemplateName(other, src.SHA256)+"~2c1024m", &src); err != nil {
		t.Fatalf("another team should still have a slot: %v", err)
	}
}

func TestShapedSandboxResumesLocallyAfterDaemonRestart(t *testing.T) {
	m, rt := newShapedTestManager(t, Options{})
	ctx := context.Background()
	name := "default~2c2048m"
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatal(err)
	}
	c, err := m.Create(ctx, me, name, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, me, c.ID); err != nil {
		t.Fatal(err)
	}
	s, err := m.get(me, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	m.toLocal(ctx, s)
	s.mu.Unlock()
	m.closeAll()

	cfg := m.o
	cfg.Shapes = nil
	restarted := New(rt, cfg, "h1")
	if n := restarted.Recover(); n != 1 {
		t.Fatalf("recovered %d shaped sandboxes", n)
	}
	if restarted.SizeOf(name) != (Size{2, 2048}) || restarted.diskMiBOf(name) != 1024 {
		t.Fatalf("reloaded wrong golden: %+v", restarted.SizeOf(name))
	}
	if err := restarted.Resume(ctx, me, c.ID); err != nil || rt.loads.Load() != 1 {
		t.Fatalf("resume from local after restart: %v, restores %d", err, rt.loads.Load())
	}
	if _, err := restarted.Create(ctx, me, name, true); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("a recovery-only golden accepted a new sandbox: %v", err)
	}
	if err := restarted.Destroy(me, c.ID); err != nil {
		t.Fatal(err)
	}
}

// Issue 2059: a shaped sandbox goes into stored state as any other does. It is an upload candidate, the store may ask for
// its checkpoint, a pause's move to local is noted to the store, and its end tells the store. Before, its only copy was
// its host's disk, so nothing could move it off a host. Shaped creates still refuse automatic recovery.
func TestShapedSandboxesGoIntoStoredState(t *testing.T) {
	store := &fakeStore{}
	m, rt := newShapedTestManager(t, Options{Store: store})
	ctx := context.Background()
	name := "default~2c1024m"
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.CreateWithOptions(ctx, me, name, true, CreateOptions{AutoRecover: true}); !errors.Is(err, ErrShapedAutoRecover) {
		t.Fatalf("manager accepted auto-recovery: %v", err)
	}
	c, err := m.Create(ctx, me, name, true)
	if err != nil {
		t.Fatal(err)
	}
	if cs := m.StoredCandidates(); len(cs) != 1 || cs[0].Ref.Template != name {
		t.Fatalf("shaped upload candidates: %+v, want the shaped sandbox", cs)
	}
	if err := m.CheckpointByTeam(ctx, me.Team, c.ID); err != nil {
		t.Fatalf("the store's checkpoint request: %v", err)
	}
	if err := m.Pause(ctx, me, c.ID); err != nil {
		t.Fatal(err)
	}
	before := len(store.got)
	if failed := m.MoveIdleToLocal(ctx); len(failed) != 0 || m.All()[0].State != StatePaused {
		t.Fatalf("stored flush of the paused shaped sandbox: failed %v, state %s", failed, m.All()[0].State)
	}
	s, err := m.get(me, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	local, noted := s.idle.state == StateLocal, s.storeNoted
	s.mu.Unlock()
	if !local || !noted || len(store.got) <= before {
		t.Fatalf("after the flush: local %v, noted %v, %d checkpoints stored (want local, noted, more than %d)", local, noted, len(store.got), before)
	}
	m.closeAll()

	restarted := New(rt, m.o, "h1")
	if n := restarted.Recover(); n != 1 {
		t.Fatalf("recovered %d sandboxes", n)
	}
	if all := restarted.All(); len(all) != 1 || all[0].AutoRecover || all[0].State != StatePaused {
		t.Fatalf("recovered shaped sandbox: %+v", all)
	}
	if err := restarted.Destroy(me, c.ID); err != nil {
		t.Fatal(err)
	}
	if len(store.forgot)+len(store.deleted) == 0 {
		t.Fatal("the store was not told of the shaped sandbox's end")
	}

	// A shaped sandbox that moves on (another host took it: endMoved) has this host's stored state forgotten, so its
	// stored base copy does not stay on the disk for the host's life.
	moved, err := m2Create(t, ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	forgot := len(store.forgot)
	if !moved.m.takeAndEndMoved(moved.s, 5, true) {
		t.Fatal("the moved shaped sandbox was not ended")
	}
	if len(store.forgot) <= forgot {
		t.Fatal("a moved shaped sandbox's stored state was not forgotten here")
	}
}

type shapedMoved struct {
	m *Manager
	s *sandbox
}

// m2Create makes a paused, local shaped sandbox on a new shaped host that tells store of its checkpoints.
func m2Create(t *testing.T, ctx context.Context, store *fakeStore) (shapedMoved, error) {
	t.Helper()
	m, _ := newShapedTestManager(t, Options{Store: store})
	name := "default~2c1024m"
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		return shapedMoved{}, err
	}
	c, err := m.Create(ctx, me, name, true)
	if err != nil {
		return shapedMoved{}, err
	}
	if err := m.Pause(ctx, me, c.ID); err != nil {
		return shapedMoved{}, err
	}
	s, err := m.get(me, c.ID)
	if err != nil {
		return shapedMoved{}, err
	}
	s.mu.Lock()
	m.toLocal(ctx, s)
	s.mu.Unlock()
	return shapedMoved{m: m, s: s}, nil
}

// A shaped sandbox's fetched checkpoint is adopted on a host serving its base at that shape (without the shaped
// golden), and refused, so the recovery tries another host, where the host serves no shapes or a smaller largest shape.
func TestAShapedCheckpointIsAdoptedOnlyWhereItsShapeIsServed(t *testing.T) {
	ctx := context.Background()
	src, _ := newShapedTestManager(t, Options{})
	name := "default~2c1024m"
	if err := src.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatal(err)
	}
	c, err := src.Create(ctx, me, name, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Pause(ctx, me, c.ID); err != nil {
		t.Fatal(err)
	}
	s, err := src.get(me, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	src.toLocal(ctx, s)
	dir := checkpointDirOf(s)
	s.mu.Unlock()
	fetch := func(t *testing.T, m *Manager) string {
		t.Helper()
		r := m.rt.(Recoverer)
		to := filepath.Join(r.LocalRoot(), ".fetch-"+c.ID)
		copyTree(t, dir, to)
		mem := filepath.Join(to, "mem")
		if err := os.WriteFile(mem, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(mem, 1024<<20); err != nil {
			t.Fatal(err)
		}
		return to
	}
	serving, _ := newShapedTestManager(t, Options{})
	if err := serving.AdoptLocal(me, c.ID, fetch(t, serving), 2); err != nil {
		t.Fatalf("a host serving default up to 8c16384m: %v", err)
	}
	if all := serving.All(); len(all) != 1 || all[0].Template != name {
		t.Fatalf("adopted: %+v", all)
	}
	if got := serving.SizeOf(name); got != (Size{2, 1024}) {
		t.Fatalf("the adopted sandbox runs at %+v, want 2c1024m", got)
	}
	small, _ := newShapedTestManager(t, Options{Shapes: &ShapesConfig{Max: Size{1, 512}}})
	if err := small.AdoptLocal(me, c.ID, fetch(t, small), 2); !errors.Is(err, ErrAdoptRefused) || !strings.Contains(err.Error(), "past this host's shapes") {
		t.Fatalf("a host whose largest shape is 1c512m: %v", err)
	}
	none := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	if err := none.m.AdoptLocal(me, c.ID, fetch(t, none.m), 2); !errors.Is(err, ErrAdoptRefused) || !strings.Contains(err.Error(), "serves no shapes") {
		t.Fatalf("a host serving no shapes: %v", err)
	}
}

func TestUnjailedShapedStartsReclaimIdleReadyClones(t *testing.T) {
	for _, tc := range []struct {
		name   string
		budget capacity.Resources
	}{
		{"cpu", capacity.Resources{VCPUs: 4, MemMiB: 8192}},
		{"memory", capacity.Resources{VCPUs: 8, MemMiB: 2304}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			budget := capacity.NewBudget(capacity.BudgetConfig{Cap: tc.budget})
			m, rt := newShapedTestManager(t, Options{Ready: map[string]int{"default": 1}, Budget: budget})
			m.o.Sizes["default"] = Size{2, 1024}
			fill := func() {
				m.refill(ctx)
				waitFor(t, func() bool { return m.Stats().Ready["default"] == 1 })
			}
			fill()
			name := "default~4c2048m"
			if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
				t.Fatalf("first boot should reclaim ready stock: %v", err)
			}
			if rt.destroyed.Load() != 1 {
				t.Fatal("first boot did not reclaim the ready clone")
			}
			fill()
			c, err := m.Create(ctx, me, name, true)
			if err != nil {
				t.Fatalf("shaped create should reclaim ready stock: %v", err)
			}
			if rt.destroyed.Load() != 2 || m.Stats().Ready["default"] != 0 {
				t.Fatal("shaped create did not reclaim the ready clone")
			}
			if err := m.Destroy(me, c.ID); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStaleShapedGoldenRebuildsAndOldSandboxKeepsItsDisk(t *testing.T) {
	ctx := context.Background()
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 8, MemMiB: 8192, DiskMiB: 16384}})
	m, rt := newShapedTestManager(t, Options{Budget: budget, Shapes: &ShapesConfig{Max: Size{4, 4096}, MaxGoldens: 1}})
	name := "default~2c1024m"
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatal(err)
	}
	old, err := m.Create(ctx, me, name, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, me, old.ID); err != nil {
		t.Fatal(err)
	}
	m.closeAll()

	cfg := m.o
	shapes := *cfg.Shapes
	shapes.BaseVersions = map[string]string{"default": "v2"}
	cfg.Shapes = &shapes
	restarted := New(rt, cfg, "h1")
	if n := restarted.Recover(); n != 1 || restarted.diskMiBOf(name) != 1024 {
		t.Fatalf("old sandbox and its golden should recover: %d, disk %d", n, restarted.diskMiBOf(name))
	}
	if err := restarted.templateFor(me.Team, name); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("stale golden served a new create: %v", err)
	}
	if err := restarted.Resume(ctx, me, old.ID); err != nil {
		t.Fatalf("old sandbox should wake even before rebuilding: %v", err)
	}
	rt.diskMiB = 512
	if err := restarted.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatalf("replace stale golden in its existing slot: %v", err)
	}
	fresh, err := restarted.Create(ctx, me, name, true)
	if err != nil {
		t.Fatal(err)
	}
	if rt.calls.Load() != 2 || restarted.diskMiBOf(name) != 512 || rt.LoadShapedTemplates()[0].BaseVersion != "v2" {
		t.Fatal("fresh create did not use the rebuilt golden")
	}
	overhead := restarted.moveOf(name)
	if got := budget.Used(capacity.ClassSandbox).DiskMiB; got != 1024+512+2*overhead {
		t.Fatalf("the older sandbox should still reserve its original disk: %d", got)
	}
	if err := restarted.Destroy(me, old.ID); err != nil {
		t.Fatal(err)
	}
	if got := budget.Used(capacity.ClassSandbox).DiskMiB; got != 512+overhead {
		t.Fatalf("destroy released the wrong generation's disk: %d", got)
	}
	if err := restarted.Destroy(me, fresh.ID); err != nil {
		t.Fatal(err)
	}
	if got := budget.Used(capacity.ClassSandbox); got != (capacity.Resources{}) {
		t.Fatalf("leaked reservations: %+v", got)
	}
}

func TestShapedSandboxRefusesPeriodicCheckpointsAndKeepsItsLocalOnes(t *testing.T) {
	m, rt := newShapedTestManager(t, Options{Store: &fakeStore{}, Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	var clockMu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}
	ctx := context.Background()
	name := "default~2c1024m"
	request := shapedCreates(t, m)

	w := request(`{"template":"default~2c1024m","checkpointSeconds":10}`)
	var refused map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &refused); err != nil || w.Code != http.StatusBadRequest ||
		refused["code"] != "shaped_checkpoints_unsupported" || !strings.Contains(refused["fix"], "send 0") ||
		rt.calls.Load() != 0 || rt.starts.Load() != 0 {
		t.Fatalf("a periodic interval should be refused before boot: %d %s", w.Code, w.Body)
	}
	var ids []string
	for _, body := range []string{`{"template":"default~2c1024m"}`, `{"template":"default~2c1024m","checkpointSeconds":0}`} {
		w := request(body)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusCreated || out["checkpointSeconds"] != float64(0) {
			t.Fatalf("create %s should report periodic checkpoints off: %d %s", body, w.Code, w.Body)
		}
		ids = append(ids, out["id"].(string))
	}
	ten := 10
	for _, opts := range []CreateOptions{{CheckpointSeconds: &ten}, {CheckpointInterval: time.Second}} {
		if _, _, err := m.CreateWithOptions(ctx, me, name, true, opts); !errors.Is(err, ErrShapedCheckpoints) {
			t.Fatalf("manager accepted a periodic interval %+v: %v", opts, err)
		}
	}
	for _, info := range m.All() {
		s, err := m.get(me, info.ID)
		if err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		every := checkpointEveryOf(s)
		s.mu.Unlock()
		if info.CheckpointSeconds != 0 || every >= 0 {
			t.Fatalf("sandbox %s reports %d s, cadence %s", info.ID, info.CheckpointSeconds, every)
		}
	}

	// Idle checkpoints still run: the sandbox goes warm, then local, and a call wakes it.
	s, err := m.get(me, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	clone := s.clone.(*idleClone)
	s.mu.Unlock()
	m.idleStep(ctx) // subscribes to the guest's idle reports
	if _, err := clone.Mux(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return clone.guest.IdleSubscribers() == 1 })
	clone.guest.ReportIdle(nil)
	waitFor(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.idle.guestIdle
	})
	state := func(id string) string {
		for _, i := range m.List(me) {
			if i.ID == id {
				return i.State
			}
		}
		return "gone"
	}
	advance(31 * time.Second)
	m.idleStep(ctx)
	if got := state(ids[0]); got != StateWarm || clone.pauses.Load() != 1 {
		t.Fatalf("after idleSeconds: %s, %d pauses", got, clone.pauses.Load())
	}
	// Without memory pressure an idle-warm shaped box stays warm in RAM; under memory pressure it spills to local NVMe.
	advance(61 * time.Second)
	m.idleStep(ctx)
	if got := state(ids[0]); got != StateWarm || clone.locals.Load() != 0 {
		t.Fatalf("after localAfter without memory pressure: %s (%d locals)", got, clone.locals.Load())
	}
	s.mu.Lock()
	_ = m.toLocal(ctx, s)
	s.mu.Unlock()
	if got := state(ids[0]); got != StateLocal || clone.locals.Load() != 1 {
		t.Fatalf("after memory-pressure spill: %s", got)
	}
	rec, err := readRecord(clone.LocalDir())
	if err != nil || rec.CheckpointSeconds == nil || *rec.CheckpointSeconds != 0 {
		t.Fatalf("local record should save periodic checkpoints as off: %+v %v", rec.CheckpointSeconds, err)
	}
	done, woke, err := m.Use(ctx, me, ids[0])
	if err != nil || woke.From != StateLocal || state(ids[0]) != StateActive {
		t.Fatalf("wake from local: %v %+v", err, woke)
	}
	done()

	// Pause and resume, and a manual checkpoint, still work.
	if err := m.Pause(ctx, me, ids[1]); err != nil {
		t.Fatal(err)
	}
	if err := m.Resume(ctx, me, ids[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Checkpoint(ctx, me, ids[1]); err != nil {
		t.Fatalf("manual local checkpoint: %v", err)
	}

	// A record an earlier daemon saved with an interval recovers with periodic checkpoints off.
	for _, id := range ids {
		if err := m.Pause(ctx, me, id); err != nil {
			t.Fatal(err)
		}
	}
	old, err := m.get(me, ids[1])
	if err != nil {
		t.Fatal(err)
	}
	old.mu.Lock()
	old.checkpointDisabled, old.checkpointInterval = false, 30*time.Second
	m.toLocal(ctx, old)
	old.mu.Unlock()
	m.closeAll()
	restarted := New(rt, m.o, "h1")
	if n := restarted.Recover(); n != 2 {
		t.Fatalf("recovered %d sandboxes", n)
	}
	for _, info := range restarted.All() {
		if info.CheckpointSeconds != 0 {
			t.Fatalf("recovered sandbox %s reports %d s", info.ID, info.CheckpointSeconds)
		}
	}
}

func TestShapedPlacementCountsVCPUsAdmissionCanReclaim(t *testing.T) {
	ctx := context.Background()
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 4, MemMiB: 8192}})
	m, _ := newShapedTestManager(t, Options{Ready: map[string]int{"default": 1}, Budget: budget})
	m.o.Sizes["default"] = Size{2, 1024}
	fill := func() {
		m.refill(ctx)
		waitFor(t, func() bool { return m.Stats().Ready["default"] == 1 })
	}
	fill()
	if got := m.Memory().FreeVCPUs; got != 4 {
		t.Fatalf("an idle 2-vCPU ready clone should count: free vCPUs %d, want 4", got)
	}
	name := "default~4c2048m"
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatal(err)
	}
	fill()
	shaped, err := m.Create(ctx, me, name, true)
	if err != nil {
		t.Fatalf("the reported vCPUs should admit a shaped create: %v", err)
	}
	if got := m.Memory().FreeVCPUs; got != 0 {
		t.Fatalf("free vCPUs with the budget in use: %d", got)
	}
	if err := m.Destroy(me, shaped.ID); err != nil {
		t.Fatal(err)
	}
	fill()
	paused, err := m.Create(ctx, me, "default", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, me, paused.ID); err != nil {
		t.Fatal(err)
	}
	if got := m.Memory().FreeVCPUs; got != 4 {
		t.Fatalf("a paused sandbox that can go local and a ready clone should count: free vCPUs %d, want 4", got)
	}
	shaped, err = m.Create(ctx, me, name, true)
	if err != nil {
		t.Fatalf("admission should reclaim what the report counted: %v", err)
	}
	if got := m.All(); len(got) != 2 || m.Stats().Ready["default"] != 0 {
		t.Fatalf("shaped create should end the ready clone and move the paused sandbox: %+v", got)
	}
	s, err := m.get(me, paused.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	moved := s.idle.state == StateLocal
	s.mu.Unlock()
	if !moved {
		t.Fatal("the paused sandbox should have moved to local")
	}
}

// restartShaped stops m and starts a manager on the same runtime that gives shapes up to max.
func restartShaped(t *testing.T, m *Manager, rt *shapedTestRuntime, max Size, recovered int) *Manager {
	t.Helper()
	m.closeAll()
	cfg := m.o
	shapes := *cfg.Shapes
	shapes.Max = max
	cfg.Shapes = &shapes
	restarted := New(rt, cfg, "h1")
	if n := restarted.Recover(); n != recovered {
		t.Fatalf("recovered %d sandboxes, want %d", n, recovered)
	}
	return restarted
}

func hasGolden(rt *shapedTestRuntime, name string) bool {
	for _, n := range rt.keptNames() {
		if n == name {
			return true
		}
	}
	return false
}

func TestRetiredShapedGoldenFreesItsPlaceAndStaysOnDisk(t *testing.T) {
	ctx := context.Background()
	retired, smaller := "default~4c2048m", "default~2c1024m"

	// The second review's case: no sandbox uses the golden of a shape the host no longer gives.
	m, rt := newShapedTestManager(t, Options{Shapes: &ShapesConfig{Max: Size{4, 4096}, MaxGoldens: 1}})
	if err := m.EnsureShapedTemplate(ctx, me.Team, retired, nil); err != nil {
		t.Fatal(err)
	}
	c, err := m.Create(ctx, me, retired, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Destroy(me, c.ID); err != nil {
		t.Fatal(err)
	}
	if !m.knows(retired) || m.templateFor(me.Team, retired) != nil {
		t.Fatal("a served golden must stay when its last sandbox ends")
	}
	restarted := restartShaped(t, m, rt, Size{2, 4096}, 0)
	if !restarted.knows(retired) || !hasGolden(rt, retired) {
		t.Fatalf("the host deleted a golden on its own: %v", rt.keptNames())
	}
	if err := restarted.EnsureShapedTemplate(ctx, me.Team, smaller, nil); err != nil {
		t.Fatalf("a supported shape should get the freed place: %v", err)
	}
	restarted = restartShaped(t, restarted, rt, Size{2, 4096}, 0)
	if err := restarted.EnsureShapedTemplate(ctx, me.Team, smaller, nil); err != nil || !hasGolden(rt, smaller) {
		t.Fatalf("the supported golden should survive another restart: %v %v", err, rt.keptNames())
	}
	restarted.closeAll()

	// A golden a sandbox still uses holds its place; once none does, its place is free, and its files stay.
	m, rt = newShapedTestManager(t, Options{Shapes: &ShapesConfig{Max: Size{4, 4096}, MaxGoldens: 1}})
	if err := m.EnsureShapedTemplate(ctx, me.Team, retired, nil); err != nil {
		t.Fatal(err)
	}
	kept, err := m.Create(ctx, me, retired, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, me, kept.ID); err != nil {
		t.Fatal(err)
	}
	restarted = restartShaped(t, m, rt, Size{2, 4096}, 1)
	if !restarted.knows(retired) || restarted.SizeOf(retired) != (Size{4, 2048}) {
		t.Fatal("a retired golden a checkpoint names was removed")
	}
	if err := restarted.EnsureShapedTemplate(ctx, me.Team, smaller, nil); !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("the used golden should keep its place: %v", err)
	}
	if err := restarted.Resume(ctx, me, kept.ID); err != nil {
		t.Fatalf("its sandbox should still wake: %v", err)
	}
	if err := restarted.Destroy(me, kept.ID); err != nil {
		t.Fatal(err)
	}
	if !hasGolden(rt, retired) {
		t.Fatal("a golden was deleted while the daemon serves")
	}
	if err := restarted.EnsureShapedTemplate(ctx, me.Team, smaller, nil); err != nil {
		t.Fatalf("an unused retired golden should not hold the place: %v", err)
	}
	restarted = restartShaped(t, restarted, rt, Size{2, 4096}, 0)
	if !hasGolden(rt, retired) || !hasGolden(rt, smaller) {
		t.Fatalf("a start deleted a golden: %v", rt.keptNames())
	}
	restarted.closeAll()
}

func TestRetiredShapedGoldenSurvivesADeleteDuringShutdown(t *testing.T) {
	ctx := context.Background()
	retired := "default~4c2048m"
	m, rt := newShapedTestManager(t, Options{Shapes: &ShapesConfig{Max: Size{4, 4096}, MaxGoldens: 1}})
	if err := m.EnsureShapedTemplate(ctx, me.Team, retired, nil); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for range 2 {
		c, err := m.Create(ctx, me, retired, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Pause(ctx, me, c.ID); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.ID)
	}
	restarted := restartShaped(t, m, rt, Size{2, 4096}, 2)
	// One sandbox's delete finishes after the stop emptied the live list (closeAll clears it before it waits for
	// deletes in flight), so nothing live names the golden the other, local sandbox needs.
	a, err := restarted.get(me, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	ch, taken := restarted.takeFor(a, endOwner, true)
	a.gone = taken
	a.mu.Unlock()
	if !taken {
		t.Fatal("the delete did not take the sandbox")
	}
	restarted.mu.Lock()
	restarted.live = map[string]*sandbox{}
	restarted.mu.Unlock()
	restarted.end(a, endOwner)
	restarted.finishEnding(a.id, ch, true)
	if !hasGolden(rt, retired) {
		t.Fatal("a delete during the stop removed the golden the other sandbox needs")
	}
	restarted.closeAll()
	cfg := restarted.o
	again := New(rt, cfg, "h1")
	if n := again.Recover(); n != 1 {
		t.Fatalf("the surviving sandbox was not recovered: %d", n)
	}
	if err := again.Resume(ctx, me, ids[1]); err != nil {
		t.Fatalf("the surviving sandbox should wake: %v", err)
	}
	again.closeAll()
}

func TestFailedRebuildOfAnUnusedStaleGoldenFreesItsPlace(t *testing.T) {
	ctx := context.Background()
	name, other := "default~2c1024m", "default~4c2048m"
	m, rt := newShapedTestManager(t, Options{Shapes: &ShapesConfig{Max: Size{4, 4096}, MaxGoldens: 1, Wait: 10 * time.Millisecond}})
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatal(err)
	}
	old, err := m.Create(ctx, me, name, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, me, old.ID); err != nil {
		t.Fatal(err)
	}
	m.closeAll()
	cfg := m.o
	shapes := *cfg.Shapes
	shapes.BaseVersions = map[string]string{"default": "v2"}
	cfg.Shapes = &shapes
	restarted := New(rt, cfg, "h1")
	if n := restarted.Recover(); n != 1 {
		t.Fatalf("recovered %d sandboxes", n)
	}
	started, release := make(chan struct{}), make(chan struct{})
	rt.boot = func(_ context.Context, _, _ string, size Size) error {
		if size != (Size{2, 1024}) {
			return nil
		}
		close(started)
		<-release
		return errors.New("boot failed")
	}
	if err := restarted.EnsureShapedTemplate(ctx, me.Team, name, nil); !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("rebuild of the stale golden: %v", err)
	}
	<-started
	// The last sandbox of the stale golden ends while its rebuild runs, then the rebuild fails.
	if err := restarted.Destroy(me, old.ID); err != nil {
		t.Fatal(err)
	}
	close(release)
	waitFor(t, func() bool {
		restarted.tt.mu.Lock()
		defer restarted.tt.mu.Unlock()
		_, preparing := restarted.tt.inflight[name]
		return !preparing
	})
	if err := restarted.EnsureShapedTemplate(ctx, me.Team, other, nil); err != nil {
		t.Fatalf("a failed rebuild of an unused golden should not hold the place: %v", err)
	}
	restarted.closeAll()
}

func TestRetiredShapedGoldenStaysForAQuarantinedCheckpoint(t *testing.T) {
	ctx := context.Background()
	retired := "default~4c2048m"
	m, rt := newShapedTestManager(t, Options{Shapes: &ShapesConfig{Max: Size{4, 4096}, MaxGoldens: 1}})
	if err := m.EnsureShapedTemplate(ctx, me.Team, retired, nil); err != nil {
		t.Fatal(err)
	}
	c, err := m.Create(ctx, me, retired, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, me, c.ID); err != nil {
		t.Fatal(err)
	}
	s, err := m.get(me, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	m.toLocal(ctx, s)
	dir := checkpointDirOf(s)
	s.mu.Unlock()
	m.closeAll()
	root := rt.LocalRoot()
	item, err := quarantine.Move(root, filepath.Base(dir), "sbx", "test: set aside for an operator")
	if err != nil {
		t.Fatal(err)
	}
	restarted := restartShaped(t, m, rt, Size{2, 4096}, 0)
	if !hasGolden(rt, retired) {
		t.Fatal("start deleted the golden a quarantined checkpoint names")
	}
	restarted.closeAll()
	if err := quarantine.Restore(item, "test", RestoreTarget(filepath.Base(dir)), func(d string) error {
		return PrepareRestore(d, RestoreOptions{Root: root})
	}); err != nil {
		t.Fatal(err)
	}
	again := New(rt, restarted.o, "h1")
	if n := again.Recover(); n != 1 {
		t.Fatalf("the restored sandbox was not recovered: %d", n)
	}
	if err := again.Resume(ctx, me, c.ID); err != nil {
		t.Fatalf("the restored sandbox should wake: %v", err)
	}
	again.closeAll()
}

func TestShapedPlacementNeverCountsAFinishingMoveTwice(t *testing.T) {
	ctx := context.Background()
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 4, MemMiB: 8192}})
	m, _ := newShapedTestManager(t, Options{Budget: budget})
	m.o.Sizes["default"] = Size{2, 1024}
	var ids []string
	for range 2 {
		c, err := m.Create(ctx, me, "default", true)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Pause(ctx, me, c.ID); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.ID)
	}
	before := m.Memory()
	if before.FreeVCPUs != 4 || before.ShapeFreeMiB == nil || *before.ShapeFreeMiB != 8096 {
		t.Fatalf("two paused 2-vCPU sandboxes: %+v, want 4 vCPUs and an 8096 MiB guest for a shape", before)
	}
	// A move to local that has released its vCPUs and memory to the budget but not yet ended.
	s, err := m.get(me, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	m.mu.Lock()
	m.beginMoveLocked(s, m.vcpuOf(s.template), m.countedOf(s), 0, 0)
	rel, memDropped := m.dropVMStartLocked(s)
	m.mu.Unlock()
	m.releaseBudget(rel)
	got := m.Memory()
	m.finishDropVM(s, capacity.Resources{}, memDropped)
	m.mu.Lock()
	m.clearMemMoveLocked(s)
	m.mu.Unlock()
	s.mu.Unlock()
	if got.FreeVCPUs != 4 || *got.ShapeFreeMiB != *before.ShapeFreeMiB {
		t.Fatalf("a finishing move counted twice: %d vCPUs %d MiB free, want 4 and %d", got.FreeVCPUs, *got.ShapeFreeMiB, *before.ShapeFreeMiB)
	}
}

func TestShapeFreeMiBCountsIdleReadyClonesAndFreeMiBDoesNot(t *testing.T) {
	ctx := context.Background()
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 8, MemMiB: 2304}})
	m, _ := newShapedTestManager(t, Options{Ready: map[string]int{"default": 1}, Budget: budget})
	m.o.Sizes["default"] = Size{2, 1024}
	fill := func() {
		m.refill(ctx)
		waitFor(t, func() bool { return m.Stats().Ready["default"] == 1 })
	}
	fill()
	if m.isShared() {
		t.Fatal("the test needs a host without jails")
	}
	// An unshaped create of another template may not end the clone (canDropReady), so freeMiB leaves it out.
	mem := m.Memory()
	// 2,304 MiB holds a 2,266 MiB guest with its VMM's 1% and 16 MiB.
	if mem.FreeMiB != 1254 || mem.ShapeFreeMiB == nil || *mem.ShapeFreeMiB != 2266 {
		t.Fatalf("free %d MiB, for a shape %v: want 1254 and a 2266 MiB guest", mem.FreeMiB, mem.ShapeFreeMiB)
	}
	name := "default~4c2048m"
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatal(err)
	}
	fill()
	if got := *m.Memory().ShapeFreeMiB; got < 2048 {
		t.Fatalf("shaped placement would skip this host for %s: %d MiB", name, got)
	}
	c, err := m.Create(ctx, me, name, true)
	if err != nil {
		t.Fatalf("admission should end the ready clone the report counted: %v", err)
	}
	if err := m.Destroy(me, c.ID); err != nil {
		t.Fatal(err)
	}
	m.o.Shapes = nil
	if got := m.Memory().ShapeFreeMiB; got != nil {
		t.Fatalf("a host without shapes reported shapeFreeMiB %d", *got)
	}
}

func TestRebuildOfAnUnusedStaleGoldenChecksTheLimit(t *testing.T) {
	ctx := context.Background()
	name, other := "default~2c1024m", "default~4c2048m"
	m, rt := newShapedTestManager(t, Options{Shapes: &ShapesConfig{Max: Size{4, 4096}, MaxGoldens: 1}})
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatal(err)
	}
	old, err := m.Create(ctx, me, name, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, me, old.ID); err != nil {
		t.Fatal(err)
	}
	m.closeAll()
	cfg := m.o
	shapes := *cfg.Shapes
	shapes.BaseVersions = map[string]string{"default": "v2"}
	cfg.Shapes = &shapes
	restarted := New(rt, cfg, "h1")
	if n := restarted.Recover(); n != 1 {
		t.Fatalf("recovered %d sandboxes", n)
	}
	if err := restarted.Destroy(me, old.ID); err != nil {
		t.Fatal(err)
	}
	if err := restarted.EnsureShapedTemplate(ctx, me.Team, other, nil); err != nil {
		t.Fatalf("the unused stale golden should free its place: %v", err)
	}
	boots := rt.calls.Load()
	if err := restarted.EnsureShapedTemplate(ctx, me.Team, name, nil); !errors.Is(err, ErrTemplateCapacity) || rt.calls.Load() != boots {
		t.Fatalf("rebuilding the stale golden would pass maxGoldens: %v, boots %d then %d", err, boots, rt.calls.Load())
	}
	restarted.closeAll()
}

func TestRetiredShapedGoldenServesARestoredCheckpointWhoseRecordWasLost(t *testing.T) {
	for _, tc := range []struct {
		name   string
		record func(dir string) error
	}{
		{"missing", func(dir string) error { return os.Remove(filepath.Join(dir, recordName)) }},
		{"incomplete", func(dir string) error { return os.WriteFile(filepath.Join(dir, recordName), []byte("{}"), 0o600) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			retired := "default~4c2048m"
			m, rt := newShapedTestManager(t, Options{Shapes: &ShapesConfig{Max: Size{4, 4096}, MaxGoldens: 1}})
			if err := m.EnsureShapedTemplate(ctx, me.Team, retired, nil); err != nil {
				t.Fatal(err)
			}
			c, err := m.Create(ctx, me, retired, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.Pause(ctx, me, c.ID); err != nil {
				t.Fatal(err)
			}
			s, err := m.get(me, c.ID)
			if err != nil {
				t.Fatal(err)
			}
			s.mu.Lock()
			m.toLocal(ctx, s)
			dir := checkpointDirOf(s)
			s.mu.Unlock()
			m.closeAll()
			if err := tc.record(dir); err != nil {
				t.Fatal(err)
			}
			// The start sets the checkpoint aside: nothing on disk names its template now.
			restarted := restartShaped(t, m, rt, Size{2, 4096}, 0)
			restarted.closeAll()
			if !hasGolden(rt, retired) {
				t.Fatal("a start deleted the golden of a checkpoint it could not read")
			}
			root := rt.LocalRoot()
			items, err := quarantine.List(root)
			if err != nil || len(items) != 1 {
				t.Fatalf("quarantined items: %+v %v", items, err)
			}
			if err := quarantine.Restore(items[0], "test", RestoreTarget(filepath.Base(dir)), func(d string) error {
				return PrepareRestore(d, RestoreOptions{Owner: me.Team + "/" + me.Session, Template: retired, ID: c.ID, Root: root})
			}); err != nil {
				t.Fatal(err)
			}
			again := New(rt, restarted.o, "h1")
			if n := again.Recover(); n != 1 {
				t.Fatalf("the restored checkpoint was not recovered: %d", n)
			}
			done, woke, err := again.Use(ctx, me, c.ID)
			if err != nil || woke.From != StateLocal {
				t.Fatalf("the restored sandbox should wake: %v %+v", err, woke)
			}
			done()
			again.closeAll()
		})
	}
}

func TestRetiredShapedGoldenServesCheckpointsUnderASymlinkedLocalRoot(t *testing.T) {
	ctx := context.Background()
	retired := "default~4c2048m"
	m, rt := newShapedTestManager(t, Options{Shapes: &ShapesConfig{Max: Size{4, 4096}, MaxGoldens: 1}})
	// <work>/sbx/local on another disk, reached through a symlink.
	link := filepath.Join(t.TempDir(), "local")
	if err := os.Symlink(rt.root, link); err != nil {
		t.Fatal(err)
	}
	rt.root = link
	if err := m.EnsureShapedTemplate(ctx, me.Team, retired, nil); err != nil {
		t.Fatal(err)
	}
	c, err := m.Create(ctx, me, retired, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, me, c.ID); err != nil {
		t.Fatal(err)
	}
	restarted := restartShaped(t, m, rt, Size{2, 4096}, 1)
	if !hasGolden(rt, retired) {
		t.Fatal("a start deleted the golden a checkpoint under the symlinked root needs")
	}
	if err := restarted.Resume(ctx, me, c.ID); err != nil {
		t.Fatalf("the checkpoint should wake: %v", err)
	}
	restarted.closeAll()
}

func TestShapedRoomIsNoneWithoutAFreeOrReclaimablePlace(t *testing.T) {
	ctx := context.Background()
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 8, MemMiB: 8192}})
	m, _ := newShapedTestManager(t, Options{Budget: budget})
	name := "default~2c1024m"
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatal(err)
	}
	m.o.Max = 1
	c, err := m.Create(ctx, me, "default", true)
	if err != nil {
		t.Fatal(err)
	}
	// The only place holds an active sandbox, and no ready clone or movable sandbox can give one up.
	if mem := m.Memory(); mem.FreeVCPUs != 0 || *mem.ShapeFreeMiB != 0 {
		t.Fatalf("a host with no place advertised %d vCPUs and %d MiB", mem.FreeVCPUs, *mem.ShapeFreeMiB)
	}
	if _, err := m.Create(ctx, me, name, true); !errors.Is(err, ErrFull) {
		t.Fatalf("a shaped create with no place: %v", err)
	}
	// Paused, the sandbox can go local and give its place up: the room is back, and admission takes it.
	if err := m.Pause(ctx, me, c.ID); err != nil {
		t.Fatal(err)
	}
	if mem := m.Memory(); mem.FreeVCPUs < 2 || *mem.ShapeFreeMiB < 1024 {
		t.Fatalf("a movable sandbox's place should count: %d vCPUs, %d MiB", mem.FreeVCPUs, *mem.ShapeFreeMiB)
	}
	if _, err := m.Create(ctx, me, name, true); err != nil {
		t.Fatalf("admission should move the paused sandbox for its place: %v", err)
	}
}

func TestShapeFreeMiBIsTheGuestMemoryAdmissionAccepts(t *testing.T) {
	ctx := context.Background()
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 8}})
	m, _ := newShapedTestManager(t, Options{Budget: budget, MemCapMiB: 2074})
	m.o.Sizes["default"] = Size{1, 1024}
	if _, err := m.Create(ctx, me, "default", true); err != nil {
		t.Fatal(err)
	}
	// 1,024 MiB is left under the cap, but a 1,024 MiB guest's VM takes 1,050: the largest guest that fits is 999.
	if got := *m.Memory().ShapeFreeMiB; got != 999 {
		t.Fatalf("shaped guest memory %d MiB, want 999", got)
	}
	if _, err := m.Create(ctx, me, "default", true); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a 1,024 MiB guest should not fit: %v", err)
	}
	// What queued resumes hold back is not there either.
	m.mu.Lock()
	m.waitNeed = 100
	m.mu.Unlock()
	got := *m.Memory().ShapeFreeMiB
	m.mu.Lock()
	m.waitNeed = 0
	m.mu.Unlock()
	if got != 899 {
		t.Fatalf("shaped guest memory with 100 MiB held for resumes: %d MiB, want 899", got)
	}
}

func TestShapeDiskMiBCountsTheDiskAShapedCreateMayReclaim(t *testing.T) {
	ctx := context.Background()
	var freeMiB atomic.Int64
	freeMiB.Store(1 << 20)
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 8}})
	m, _ := newShapedTestManager(t, Options{Budget: budget, MemCapMiB: 8192, Ready: map[string]int{"default": 1},
		DiskMiB: map[string]int{"default": 1024}, DiskReserveMiB: -1,
		DiskFree: func() (int64, error) { return freeMiB.Load() << 20, nil }})
	name := "default~2c2048m"
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatal(err)
	}
	m.refill(ctx)
	waitFor(t, func() bool { return m.Stats().Ready["default"] == 1 })
	// The review's host: sandboxApi.max 1 taken by one unshaped ready clone that owes 1,024 MiB of disk, and 3,500 MiB
	// free above the reserve.
	m.o.Max = 1
	freeMiB.Store(3500)
	if room := m.Disk().RoomMiB; room != 1388 {
		t.Fatalf("unshaped room %d MiB, want 3500-1024-1024-64 = 1388", room)
	}
	// A shaped create may end the clone: its place, memory and disk come back, so a 2,048 MiB guest (3,136 MiB of disk
	// with its 1,024 MiB root disk) fits. 3500-1024+1024-64 = 3436 >= 1024+2048.
	mem := m.Memory()
	base := m.ShapeBaseDiskMiB()["default"]
	if mem.ShapeDiskMiB == nil || *mem.ShapeDiskMiB != 3436 || *mem.ShapeDiskMiB < base+2048 || mem.FreeVCPUs < 2 ||
		*mem.ShapeFreeMiB < 2048 {
		t.Fatalf("shaped disk %v MiB for a %d MiB base, memory %d MiB, %d vCPUs: want 3436 MiB of disk",
			mem.ShapeDiskMiB, base, *mem.ShapeFreeMiB, mem.FreeVCPUs)
	}
	if _, err := m.Create(ctx, me, name, true); err != nil {
		t.Fatalf("admission should end the clone and fit the shape: %v", err)
	}
	// With the clone gone and the place taken by a running sandbox, nothing is left to reclaim.
	if mem := m.Memory(); *mem.ShapeFreeMiB != 0 || *mem.ShapeDiskMiB != 0 || mem.FreeVCPUs != 0 {
		t.Fatalf("a full host advertised %d MiB, %d MiB of disk and %d vCPUs", *mem.ShapeFreeMiB, *mem.ShapeDiskMiB, mem.FreeVCPUs)
	}
}

func TestALargeTeamGoldenHidesNoShapeRoomFromOtherBases(t *testing.T) {
	ctx := context.Background()
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 8}})
	m, _ := newShapedTestManager(t, Options{Budget: budget, MemCapMiB: 8192, DiskReserveMiB: -1,
		DiskMiB:  map[string]int{"default": 1024},
		DiskFree: func() (int64, error) { return 6000 << 20, nil }})
	name := "default~2c2048m"
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatal(err)
	}
	// The review's host: one team's cached 16 GiB private golden beside the prepared 2 GiB default.
	private := "u0123456789abcdef0123456789abcdef~2c4096m"
	m.tt.mu.Lock()
	m.tt.ready[private] = teamTemplateInfo{team: me.Team, size: Size{2, 4096}, diskMiB: 16384}
	m.tt.mu.Unlock()
	mem := m.Memory()
	if mem.ShapeFreeMiB == nil || *mem.ShapeFreeMiB < 2048 {
		t.Fatalf("shaped memory %v MiB: the large golden must not hide it", mem.ShapeFreeMiB)
	}
	disk, base := *mem.ShapeDiskMiB, m.ShapeBaseDiskMiB()["default"]
	if disk != 6000-64 || disk < base+2048 || disk >= 16384+4096 {
		t.Fatalf("shaped disk %d MiB: want 5936, enough for default (%d+2048) and not for the 16 GiB golden", disk, base)
	}
	if _, err := m.Create(ctx, me, name, true); err != nil {
		t.Fatalf("the prepared default shape should be admitted: %v", err)
	}
}

func TestShapedRoomLeavesOutASandboxMidPause(t *testing.T) {
	ctx := context.Background()
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 8}})
	m, _ := newShapedTestManager(t, Options{Budget: budget, MemCapMiB: 8192, DiskReserveMiB: -1,
		DiskMiB:  map[string]int{"default": 1024},
		DiskFree: func() (int64, error) { return 3000 << 20, nil }})
	c, err := m.Create(ctx, me, "default", true)
	if err != nil {
		t.Fatal(err)
	}
	s, err := m.get(me, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The idle loop's pause, held at its worst moment: warm, its memory counted as paused, its disk growth credited
	// back to the room, and the movable figures it cached before that credit not yet refreshed.
	s.mu.Lock()
	s.idle.state, s.idle.warmSince = StateWarm, m.clock()
	m.countPaused(s)
	m.syncMovable(s) // what countPaused publishes for a VM that reports what it holds: disk growth not yet credited
	if s.movableDisk.Load() != 1024 {
		t.Fatalf("cached movable disk %d, want the 1,024 MiB root", s.movableDisk.Load())
	}
	m.pauseDisk(s)
	during := *m.Memory().ShapeDiskMiB
	m.syncMovable(s)
	s.mu.Unlock()
	after := *m.Memory().ShapeDiskMiB
	if during > after {
		t.Fatalf("a report mid-pause counted the credited disk twice: %d MiB, then %d once settled", during, after)
	}
}

// quotaShapedRuntime is the shaped test runtime on a jailed host whose quota leaves room for B+M MiB of a shape.
type quotaShapedRuntime struct {
	*shapedTestRuntime
	quotaMiB int
}

func (r *quotaShapedRuntime) ShapeQuotaMiB() (int, bool) { return r.quotaMiB, true }

func TestShapeDiskMiBIsBoundedByAJailsQuota(t *testing.T) {
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 8}})
	m, rt := newShapedTestManager(t, Options{Budget: budget, MemCapMiB: 8192, DiskReserveMiB: -1,
		DiskMiB:  map[string]int{"default": 1024},
		DiskFree: func() (int64, error) { return 6000 << 20, nil }})
	if got := *m.Memory().ShapeDiskMiB; got != 6000-64 {
		t.Fatalf("local disk figure %d MiB, want 5936", got)
	}
	// The review's jailed host: 6,000 MiB of quota left, so a checkpointable 1,024 MiB root and 2,048 MiB guest
	// (3*(1024+2048) + 2048 headroom MiB of quota) does not fit: (6000-2048-64)/3 = 1296.
	m.rt = &quotaShapedRuntime{shapedTestRuntime: rt, quotaMiB: (6000 - 2048 - 64) / 3}
	got := *m.Memory().ShapeDiskMiB
	if got != 1296 || m.ShapeBaseDiskMiB()["default"]+2048 <= got {
		t.Fatalf("jailed disk figure %d MiB: want 1296, below default's 1024+2048", got)
	}
	// With no local disk check, the quota alone bounds it.
	m.o.DiskFree = nil
	if mem := m.Memory(); mem.ShapeDiskMiB == nil || *mem.ShapeDiskMiB != 1296 {
		t.Fatalf("quota-only disk figure %v", mem.ShapeDiskMiB)
	}
}

func TestShapeDiskMiBLeavesOutReadyClonesAShapedCreateProtects(t *testing.T) {
	ctx := context.Background()
	var freeMiB atomic.Int64
	freeMiB.Store(1 << 20)
	name := "default~2c1024m"
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 8}})
	m, _ := newShapedTestManager(t, Options{Budget: budget, MemCapMiB: 8192, Ready: map[string]int{name: 2},
		DiskMiB: map[string]int{"default": 1024}, DiskReserveMiB: -1,
		DiskFree: func() (int64, error) { return freeMiB.Load() << 20, nil }})
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatal(err)
	}
	m.refill(ctx)
	waitFor(t, func() bool { return m.Stats().Ready[name] == 2 })
	// Two ready clones of the shape, each owing its 1,024 MiB root, and 2,500 MiB free:
	// startReady keeps 1 clone to pop and can drop the spare 2nd clone, so diskRoom (452) + 1024 >= moveOf (1088).
	// ShapeDiskMiB = 452 + 2048 - 64 = 2436 >= 1024 + 1024 (2048), matching admission cleanly.
	freeMiB.Store(2500)
	if got := *m.Memory().ShapeDiskMiB; got != 2500-64 {
		t.Fatalf("shaped disk %d MiB, want %d: shaped ready clones are reclaimable", got, 2500-64)
	}
	if mem := m.Memory(); mem.FreeVCPUs != 8 {
		t.Fatalf("FreeVCPUs = %d, want 8 (shaped ready clones must not hide host vCPUs)", mem.FreeVCPUs)
	}
	a, err := m.Create(ctx, me, name, false)
	if err != nil {
		t.Fatalf("create with spare shaped ready clone should drop spare and succeed, got %v", err)
	}
	if a.From != "ready" {
		t.Fatalf("create from = %q, want ready", a.From)
	}
	// With only 1 ready clone left (0 spares), freeMiB=1500 leaves diskRoom=476 < moveOf(1088):
	// ShapeDiskMiB = 476 + 1024 - 64 = 1436 < 2048 (disk+mem), and Create refuses with ErrDiskFull.
	_ = m.Destroy(me, a.ID)
	m.o.Ready[name] = 1
	m.refill(ctx)
	waitFor(t, func() bool { return m.Stats().Ready[name] == 1 })
	freeMiB.Store(1500)
	if got := *m.Memory().ShapeDiskMiB; got != 1500-64 {
		t.Fatalf("shaped disk with 1 clone = %d MiB, want %d", got, 1500-64)
	}
	if _, err := m.Create(ctx, me, name, false); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("create with 1 clone and insufficient disk should fail ErrDiskFull, got %v", err)
	}
}

func TestAStandaloneShapeBudgetAdmitsUnshapedCreatesAsMainDoes(t *testing.T) {
	ctx := context.Background()
	// A standalone host's 4-vCPU budget, there only to admit shapes (serve.go's ShapeBudget).
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 4}})
	m, _ := newShapedTestManager(t, Options{Budget: budget, ShapeBudget: true})
	name := "default~2c1024m"
	if err := m.EnsureShapedTemplate(ctx, me.Team, name, nil); err != nil {
		t.Fatal(err)
	}
	// Four active 1-vCPU unshaped sandboxes fill the budget; a fifth is admitted as on a host without one.
	for i := range 5 {
		if _, err := m.Create(ctx, me, "default", true); err != nil {
			t.Fatalf("unshaped create %d: %v", i+1, err)
		}
	}
	// Every live VM's vCPUs count toward what a shaped create sees: none are left.
	if got := m.Memory().FreeVCPUs; got != 0 {
		t.Fatalf("free vCPUs %d with 5 of 4 in use", got)
	}
	if _, err := m.Create(ctx, me, name, true); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a shaped create past the vCPUs left: %v", err)
	}
	if used := budget.Used(capacity.ClassSandbox).VCPUs; used != 5 {
		t.Fatalf("budget counts %d vCPUs, want the 5 live", used)
	}
}

// An unshaped sandbox's wake on a ShapeBudget host is not checked against the Budget, so the check before a stored
// wake's fetch is not either: unshaped sandboxes past the cap do not refuse every stored wake (issue 1305).
func TestAStoredWakeOfAnUnshapedTemplateIsNotCheckedAgainstAShapeBudget(t *testing.T) {
	ctx := context.Background()
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 4}})
	m, _ := newShapedTestManager(t, Options{Budget: budget, ShapeBudget: true, KeepLocalRoom: true, WakeCPUOvercommit: 1})
	for i := range 5 {
		if _, err := m.Create(ctx, me, "default", true); err != nil {
			t.Fatalf("unshaped create %d: %v", i+1, err)
		}
	}
	if head, _ := budget.Headroom(capacity.ClassSandbox); head.VCPUs >= 0 {
		t.Fatalf("the budget has %d vCPUs left, want it past its cap", head.VCPUs)
	}
	if !m.RoomForWake("h1-stored", "default") {
		t.Fatal("an unshaped stored wake was refused on a Budget its wake is not checked against")
	}
}

func TestAShapedPreparationNeverHoldsATeamTemplatesFirstCreate(t *testing.T) {
	srv, src, _ := templateServer(t)
	teamA, teamB := "zt4k6n3p2r8xq", "zq8w2e4r6t9yu"
	teamRT := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	shapedRT := &shapedTestGoldens{}
	rt := struct {
		*teamTemplateRuntime
		*shapedTestGoldens
	}{teamRT, shapedRT}
	m := newTeamTemplateManager(t, teamRT, srv, 0)
	m.rt, m.o.Shapes = rt, &ShapesConfig{Max: Size{8, 16384}, Wait: 10 * time.Millisecond}
	oldInstall := installAgentsFn
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	t.Cleanup(func() { installAgentsFn = oldInstall })
	started, release := make(chan struct{}), make(chan struct{})
	shapedRT.boot = func(context.Context, string, string, Size) error {
		close(started)
		<-release
		return nil
	}
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	ctx := context.Background()
	shaped := TeamTemplateName(teamA, src.SHA256) + "~2c1024m"
	if err := m.EnsureShapedTemplate(ctx, teamA, shaped, &src); !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("shaped preparation: %v", err)
	}
	<-started
	// Another team's cold team template starts at once and is ready while the shaped boot still runs.
	if err := m.EnsureTeamTemplate(ctx, teamB, TeamTemplateName(teamB, src.SHA256), src); err != nil {
		t.Fatalf("the team template waited for the shaped preparation: %v", err)
	}
	// The shaped preparation's own team is not held back from its team template either.
	if err := m.EnsureTeamTemplate(ctx, teamA, TeamTemplateName(teamA, src.SHA256), src); err != nil {
		t.Fatalf("its team's team template waited for the shaped preparation: %v", err)
	}
	close(release)
	waitFor(t, func() bool { return m.EnsureShapedTemplate(ctx, teamA, shaped, nil) == nil })
}

func TestAShapedBuildReleasesItsReservationWhenItFinishesOrFails(t *testing.T) {
	ctx := context.Background()
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 8, MemMiB: 8192}})
	m, rt := newShapedTestManager(t, Options{Budget: budget, Shapes: &ShapesConfig{Max: Size{4, 4096}, Wait: 10 * time.Millisecond}})
	held := func() (int, capacity.Resources) {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.count, budget.Used(capacity.ClassSandbox)
	}
	started, release := make(chan struct{}), make(chan struct{})
	rt.boot = func(_ context.Context, _, _ string, size Size) error {
		started <- struct{}{}
		<-release
		if size.MemMiB == 2048 {
			return errors.New("boot failed")
		}
		return nil
	}
	for _, tc := range []struct {
		name string
		ok   bool
	}{{"default~2c1024m", true}, {"default~2c2048m", false}} {
		if err := m.EnsureShapedTemplate(ctx, me.Team, tc.name, nil); !errors.Is(err, ErrTemplatePreparing) {
			t.Fatalf("%s: %v", tc.name, err)
		}
		<-started
		// While it builds it holds a place and its boot's vCPUs, memory and disk, as a team template's build does.
		if places, used := held(); places != 1 || used.VCPUs != 2 {
			t.Fatalf("%s while building: %d places, %+v", tc.name, places, used)
		}
		release <- struct{}{}
		waitFor(t, func() bool {
			m.tt.mu.Lock()
			defer m.tt.mu.Unlock()
			_, running := m.tt.inflight[tc.name]
			return !running
		})
		if places, used := held(); places != 0 || used != (capacity.Resources{}) {
			t.Fatalf("%s after it %s: %d places, %+v held", tc.name, map[bool]string{true: "finished", false: "failed"}[tc.ok],
				places, used)
		}
		if m.knows(tc.name) != tc.ok {
			t.Fatalf("%s: golden prepared %t, want %t", tc.name, m.knows(tc.name), tc.ok)
		}
	}
}

func TestAHungShapedBuildEndsAtItsDeadlineAndTheDrainCompletes(t *testing.T) {
	old := templatePrepareTimeout
	templatePrepareTimeout = 100 * time.Millisecond
	t.Cleanup(func() { templatePrepareTimeout = old })
	ctx := context.Background()
	m, rt := newShapedTestManager(t, Options{Shapes: &ShapesConfig{Max: Size{4, 4096}, Wait: 10 * time.Millisecond}})
	started := make(chan struct{})
	rt.boot = func(ctx context.Context, _, _ string, _ Size) error {
		close(started)
		<-ctx.Done() // a warm or working-set command that never answers
		return ctx.Err()
	}
	if err := m.EnsureShapedTemplate(ctx, me.Team, "default~2c1024m", nil); !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("shaped build: %v", err)
	}
	<-started
	m.CloseNew()
	if m.Busy() == 0 {
		t.Fatal("the drain should wait for the build")
	}
	waitFor(t, func() bool { return m.Busy() == 0 })
	if used := func() int { m.mu.Lock(); defer m.mu.Unlock(); return m.count }(); used != 0 {
		t.Fatalf("the ended build still holds %d places", used)
	}
}

func TestAShapedCreateOnAHostWithoutShapesSaysSo(t *testing.T) {
	m, rt := newShapedTestManager(t, Options{})
	m.o.Shapes = nil // as on a jailed host that keeps no local checkpoints
	w := shapedCreates(t, m)(`{"template":"default~2c1024m"}`)
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "this host serves no sandbox shapes") || rt.calls.Load() != 0 {
		t.Fatalf("shaped create on a host without shapes: %d %s", w.Code, w.Body)
	}
}

// A team template built with a size of its own is prepared at its shape before any create names it (the controller's
// prepare after the build): ready, preparing or skipped, as one at the host's size, by the shapes' own limits.
func TestPrewarmShapedTemplatePreparesATeamGoldenAtItsShape(t *testing.T) {
	srv, src, srcB := templateServer(t)
	const team = "zt4k6n3p2r8xq"
	teamRT := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	shapedRT := &shapedTestGoldens{}
	rt := struct {
		*teamTemplateRuntime
		*shapedTestGoldens
	}{teamRT, shapedRT}
	m := newTeamTemplateManager(t, teamRT, srv, 4)
	m.rt, m.o.Shapes = rt, &ShapesConfig{Max: Size{8, 16384}, MaxGoldens: 8, MaxGoldensPerTeam: 4}
	oldInstall := installAgentsFn
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	t.Cleanup(func() { installAgentsFn = oldInstall })
	shapedRT.boot = func(_ context.Context, gotTeam, _ string, size Size) error {
		if gotTeam != team || size != (Size{4, 4096}) {
			t.Errorf("shaped prepare: team %q size %+v", gotTeam, size)
		}
		return nil
	}
	name := TeamTemplateName(team, src.SHA256) + "~4c4096m"
	// Another team's name for the same source is refused, as on a create.
	if _, err := m.PrewarmShapedTemplate("zq8w2e4r6t9yu", name, src); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("another team's prepare: %v, want ErrUnknownTemplate", err)
	}
	state, err := m.PrewarmShapedTemplate(team, name, src)
	if err != nil || (state != PrewarmPreparing && state != PrewarmReady) {
		t.Fatalf("prepare = %q, %v; want preparing or ready", state, err)
	}
	waitFor(t, func() bool {
		s, err := m.PrewarmShapedTemplate(team, name, src)
		return err == nil && s == PrewarmReady
	})
	if shapedRT.calls.Load() != 1 {
		t.Fatalf("shaped boots = %d, want 1", shapedRT.calls.Load())
	}
	// A create then finds it ready, without its source.
	if err := m.EnsureShapedTemplate(context.Background(), team, name, nil); err != nil {
		t.Fatalf("create after the prepare: %v", err)
	}
	// Shaped goldens are never evicted, so prepares take a quarter of the team's shaped places (issue 1005): with 4,
	// the one above was the last.
	nameB := TeamTemplateName(team, srcB.SHA256) + "~4c4096m"
	if s, err := m.PrewarmShapedTemplate(team, nameB, srcB); err != nil || s != PrewarmSkipped {
		t.Fatalf("a prepare past a quarter of the team's shaped places = %q, %v; want skipped", s, err)
	}
	// And none once half the host's shaped places are taken: 1 of 2, whatever the team's own room.
	m.o.Shapes.MaxGoldensPerTeam, m.o.Shapes.MaxGoldens = 16, 2
	if s, err := m.PrewarmShapedTemplate(team, nameB, srcB); err != nil || s != PrewarmSkipped {
		t.Fatalf("a prepare past half the host's shaped places = %q, %v; want skipped", s, err)
	}
	// Room again on a bigger host: it prepares.
	m.o.Shapes.MaxGoldens = 8
	if s, err := m.PrewarmShapedTemplate(team, nameB, srcB); err != nil || s == PrewarmSkipped {
		t.Fatalf("a prepare with room = %q, %v; want preparing or ready", s, err)
	}
}

// A shaped golden's build reserves its base disk's apparent size twice, not what the disk holds: the golden's warm-up
// may fill the disk's holes before its rewrite makes the second copy. A sparse 20 GiB base whose two copies the disk
// cannot hold is refused before it boots, even though what it holds would fit.
func TestAShapedBuildReservesItsBaseDiskAtItsApparentSize(t *testing.T) {
	ctx := context.Background()
	m, rt := newShapedTestManager(t, Options{DiskReserveMiB: 1000, DiskFree: func() (int64, error) {
		return (1000 + 10<<10) << 20, nil // 10 GiB beyond the reserve: room for what it holds, not two 20 GiB copies
	}, Shapes: &ShapesConfig{Max: Size{8, 4096}, Wait: 10 * time.Millisecond}})
	sparse := m.o.Shapes.Rootfs["default"]
	if err := os.Remove(sparse); err != nil { // made anew: a file that had inline data may allocate what it grows to
		t.Fatal(err)
	}
	f, err := os.Create(sparse)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(20 << 30); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if held := allocatedMiB(sparse); held > 8 {
		t.Fatalf("setup: the sparse base holds %d MiB", held)
	}
	if err := m.EnsureShapedTemplate(ctx, me.Team, "default~2c1024m", nil); !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("a shaped build whose two 20 GiB copies do not fit: %v", err)
	}
	if rt.calls.Load() != 0 {
		t.Fatal("a shaped golden that does not fit was booted")
	}
}

// Two of a team's creates of templates at a shape of their own boot their goldens at once on a host, and a third is
// answered at once (the controller tries another host) rather than wait for a slot; a prepare of the team's boots on
// the host's other slot, never holding a create back.
func TestTwoOfATeamsShapedCreatesPrepareAtOnce(t *testing.T) {
	srv, src, srcB := templateServer(t)
	const team = "zt4k6n3p2r8xq"
	teamRT := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	shapedRT := &shapedTestGoldens{}
	rt := struct {
		*teamTemplateRuntime
		*shapedTestGoldens
	}{teamRT, shapedRT}
	m := newTeamTemplateManager(t, teamRT, srv, 4)
	m.rt, m.o.Shapes = rt, &ShapesConfig{Max: Size{8, 16384}, MaxGoldens: 32, MaxGoldensPerTeam: 16}
	oldInstall := installAgentsFn
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	t.Cleanup(func() { installAgentsFn = oldInstall })
	var gate atomic.Value // chan struct{}: closed to let the boots under way finish
	release := make(chan struct{})
	gate.Store(release)
	var booting, most atomic.Int32
	shapedRT.boot = func(ctx context.Context, _, _ string, _ Size) error {
		release := gate.Load().(chan struct{})
		n := booting.Add(1)
		defer booting.Add(-1)
		for {
			if old := most.Load(); n <= old || most.CompareAndSwap(old, n) {
				break
			}
		}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	a, b := TeamTemplateName(team, src.SHA256), TeamTemplateName(team, srcB.SHA256)
	names := []string{a + "~4c4096m", a + "~2c2048m", b + "~4c4096m"}
	srcs := []TemplateSource{src, src, srcB}
	ensure := func(i int) (error, time.Duration) {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		t0 := time.Now()
		err := m.EnsureShapedTemplate(cctx, team, names[i], &srcs[i])
		return err, time.Since(t0)
	}
	m.o.Shapes.Wait = 20 * time.Millisecond
	for i := range 2 {
		if err, _ := ensure(i); !errors.Is(err, ErrTemplatePreparing) {
			t.Fatalf("create %d = %v, want ErrTemplatePreparing (its golden booting)", i+1, err)
		}
	}
	waitFor(t, func() bool { return booting.Load() == 2 })
	// A create's wait is now longer than "at once": a third create that waited for a slot would take 3 s.
	m.o.Shapes.Wait = 3 * time.Second
	if err, took := ensure(2); !errors.Is(err, ErrTemplatePreparing) || took > time.Second {
		t.Fatalf("a third create = %v after %s, want ErrTemplatePreparing at once", err, took)
	}
	m.o.Shapes.Wait = 20 * time.Millisecond
	close(release)
	for i := range 2 {
		waitFor(t, func() bool { err, _ := ensure(i); return err == nil })
	}
	if most.Load() != 2 {
		t.Fatalf("at most %d shaped goldens booted at once, want 2", most.Load())
	}
	// A prepare of the team's boots on one slot, and a create of the team's boots beside it on the other.
	release = make(chan struct{})
	gate.Store(release)
	if s, err := m.PrewarmShapedTemplate(team, names[2], srcs[2]); err != nil || s != PrewarmPreparing {
		t.Fatalf("prepare = %q, %v; want preparing", s, err)
	}
	waitFor(t, func() bool { return booting.Load() == 1 })
	other := a + "~1c1024m"
	cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	err := m.EnsureShapedTemplate(cctx, team, other, &src)
	cancel()
	if !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("create beside the prepare = %v, want ErrTemplatePreparing (its own golden booting)", err)
	}
	waitFor(t, func() bool { return booting.Load() == 2 })
	close(release)
}

// prepTestManager is a host taking team templates at shapes of their own whose golden boots wait for release; booting
// counts those under way.
func prepTestManager(t *testing.T) (m *Manager, src, srcB TemplateSource, booting *atomic.Int32, release func()) {
	t.Helper()
	srv, src, srcB := templateServer(t)
	teamRT := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	shapedRT := &shapedTestGoldens{}
	rt := struct {
		*teamTemplateRuntime
		*shapedTestGoldens
	}{teamRT, shapedRT}
	m = newTeamTemplateManager(t, teamRT, srv, 4)
	m.rt, m.o.Shapes = rt, &ShapesConfig{Max: Size{8, 16384}, MaxGoldens: 32, MaxGoldensPerTeam: 16,
		Wait: 20 * time.Millisecond}
	oldInstall := installAgentsFn
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	gate := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-gate:
		default:
			close(gate)
		}
		installAgentsFn = oldInstall
	})
	booting = &atomic.Int32{}
	shapedRT.boot = func(ctx context.Context, _, _ string, _ Size) error {
		booting.Add(1)
		defer booting.Add(-1)
		select {
		case <-gate:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	// release lets the boots end and waits for every preparation to finish, so none writes after the test's end.
	return m, src, srcB, booting, func() {
		close(gate)
		waitFor(t, func() bool {
			m.tt.mu.Lock()
			defer m.tt.mu.Unlock()
			return len(m.tt.inflight) == 0
		})
	}
}

// Prepares (after builds) of two teams boot one at a time, on one of the host's two slots, and a third team's create
// boots beside them on the other: a prepare never holds a create back (issue 1144).
func TestPreparesBootOneAtATimeBesideACreate(t *testing.T) {
	m, src, srcB, booting, release := prepTestManager(t)
	m.tt.shapedSlot = make(chan struct{}, 2)
	m.tt.shapedPrepareSlot = make(chan struct{}, 1)
	const teamA, teamB, teamC = "tq3k2a7bc5de9", "tz7m4p2qx6wa3", "ta2b3c4d5e6f7"
	for _, p := range []struct {
		team string
		src  TemplateSource
	}{{teamA, src}, {teamB, srcB}} {
		if s, err := m.PrewarmShapedTemplate(p.team, TeamTemplateName(p.team, p.src.SHA256)+"~4c4096m", p.src); err != nil ||
			s != PrewarmPreparing {
			t.Fatalf("prepare for %s = %q, %v; want preparing", p.team, s, err)
		}
	}
	waitFor(t, func() bool { return booting.Load() == 1 })
	time.Sleep(50 * time.Millisecond)
	if n := booting.Load(); n != 1 {
		t.Fatalf("%d prepares boot at once, want 1", n)
	}
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.EnsureShapedTemplate(cctx, teamC, TeamTemplateName(teamC, src.SHA256)+"~2c2048m", &src); !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("create beside the prepares = %v, want ErrTemplatePreparing (its golden booting)", err)
	}
	waitFor(t, func() bool { return booting.Load() == 2 })
	// Both slots are taken now (A's prepare, C's create). A create of team A's, whose prepare runs, would only wait for
	// a slot: it is answered at once, though a create's wait is 3 s, so the controller tries another host.
	m.o.Shapes.Wait = 3 * time.Second
	t0 := time.Now()
	err := m.EnsureShapedTemplate(cctx, teamA, TeamTemplateName(teamA, srcB.SHA256)+"~2c2048m", &srcB)
	if took := time.Since(t0); !errors.Is(err, ErrTemplatePreparing) || took > time.Second {
		t.Fatalf("a create of a team preparing one, with no slot free = %v after %s, want ErrTemplatePreparing at once", err, took)
	}
	m.o.Shapes.Wait = 20 * time.Millisecond
	release()
}

// A create of a template its team's prepare is still queued to prepare (behind another team's prepare) makes it a
// create's: it boots at once on the host's free slot rather than wait behind the other prepare (issue 1144).
func TestACreateJoiningItsTeamsQueuedPrepareBootsAtOnce(t *testing.T) {
	m, src, srcB, booting, release := prepTestManager(t)
	m.tt.shapedSlot = make(chan struct{}, 2)
	m.tt.shapedPrepareSlot = make(chan struct{}, 1)
	const teamA, teamB = "tq3k2a7bc5de9", "tz7m4p2qx6wa3"
	if s, err := m.PrewarmShapedTemplate(teamA, TeamTemplateName(teamA, src.SHA256)+"~4c4096m", src); err != nil || s != PrewarmPreparing {
		t.Fatalf("prepare for A = %q, %v", s, err)
	}
	waitFor(t, func() bool { return booting.Load() == 1 })
	y := TeamTemplateName(teamB, srcB.SHA256) + "~4c4096m"
	if s, err := m.PrewarmShapedTemplate(teamB, y, srcB); err != nil || s != PrewarmPreparing {
		t.Fatalf("prepare for B = %q, %v", s, err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := booting.Load(); n != 1 {
		t.Fatalf("B's prepare boots beside A's (%d boots); it should queue for the prepare slot", n)
	}
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.EnsureShapedTemplate(cctx, teamB, y, &srcB); !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("B's create of y = %v, want ErrTemplatePreparing (its golden booting)", err)
	}
	waitFor(t, func() bool { return booting.Load() == 2 })
	release()
}
