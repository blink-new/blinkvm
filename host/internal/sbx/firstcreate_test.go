package sbx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// The teams of the first-create tests: a public template's owner, and two teams that create from it.
const fcOwner, fcOne, fcTwo = "tops7k2m4q9xa", "tq3k2a7bc5de9", "tz7m4p2qx6wa3"

// fcInstalled records what each golden's disk got (installAgentsFn), by golden name.
type fcInstalled struct {
	mu  sync.Mutex
	got map[string]map[string]bool
}

func (i *fcInstalled) of(name string) map[string]bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.got[name]
}

// firstCreateHost is a jailed host that takes team templates, whose templates read as facts (or factsErr) and whose
// agent installs are recorded, keeping at most max goldens (0: the default).
func firstCreateHost(t *testing.T, rt *teamTemplateRuntime, max int, facts templateFacts, factsErr error) (*Manager, TemplateSource, TemplateSource, *fcInstalled) {
	t.Helper()
	srv, src, srcB := templateServer(t)
	m := newTeamTemplateManager(t, rt, srv, max)
	inst := &fcInstalled{got: map[string]map[string]bool{}}
	oldInstall, oldInspect := installAgentsFn, inspectTemplateFn
	installAgentsFn = func(_ context.Context, rootfs string, agents map[string]string) error {
		inst.mu.Lock()
		defer inst.mu.Unlock()
		keys := map[string]bool{}
		for k := range agents {
			keys[k] = true
		}
		inst.got[filepath.Base(filepath.Dir(rootfs))] = keys
		return nil
	}
	inspectTemplateFn = func(context.Context, string) (templateFacts, error) { return facts, factsErr }
	t.Cleanup(func() { installAgentsFn, inspectTemplateFn = oldInstall, oldInspect })
	return m, src, srcB, inst
}

func newFirstCreateRuntime(t *testing.T) *teamTemplateRuntime {
	return &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
}

// carriedCreate sends a carried POST /v1/sandboxes as team and returns its status and answer.
func carriedCreate(t *testing.T, m *Manager, team string, body map[string]any) (int, map[string]any) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	tok := signToken(priv, Claims{Team: team, Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300, Carried: true})
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	(&Server{M: m, Tokens: v}).Handler().ServeHTTP(rec, req)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// prepareFirst has the owner prepare the first-create golden of src until it is ready.
func prepareFirst(t *testing.T, m *Manager, src TemplateSource) string {
	t.Helper()
	f := FirstCreateTemplateName(src.SHA256)
	waitFor(t, func() bool {
		state, err := m.PrewarmFirstCreateTemplate(fcOwner, f, src)
		return err == nil && state == PrewarmReady
	})
	return f
}

// Issue 1250: a public template with a start command gets a first-create golden whose disk has the host's marker
// (/etc/odr/no-golden-start), so an init that honours it starts no service in it (TestTheInitSkipsTheGoldenStartOnTheHostsMarker:
// no /run/e2b-golden-started); it is the owner's, booted in the owner's trust domain, and reported as the owner's. The
// owner's own golden of the template is made as on main: no marker, its golden start runs.
func TestAFirstCreateGoldenOfATemplateWithAStartCommandBootsWithTheStartHeldBack(t *testing.T) {
	rt := newFirstCreateRuntime(t)
	m, src, _, inst := firstCreateHost(t, rt, 0, templateFacts{initSkipsGoldenStart: true}, nil)
	f := prepareFirst(t, m, src)
	if !inst.of(f)[goldenStartMarker] {
		t.Fatalf("the first-create golden's disk got %v; want the marker %s", inst.of(f), goldenStartMarker)
	}
	rt.mu.Lock()
	builder := rt.made[f]
	rt.mu.Unlock()
	if builder != fcOwner {
		t.Fatalf("the first-create golden booted for %q, want the owner", builder)
	}
	own := TeamTemplateName(fcOwner, src.SHA256)
	waitFor(t, func() bool { return m.EnsureTeamTemplate(context.Background(), fcOwner, own, src) == nil })
	if inst.of(own)[goldenStartMarker] {
		t.Fatal("the owner's own golden got the marker: its golden start would not run, unlike main")
	}
	// Reported as the owner's, with its start held back (only a create that runs the start command is sent to it);
	// the owner's own golden is reported as on main.
	hook := map[string]bool{}
	for _, r := range m.ReadyTeamTemplates() {
		if r.Team == fcOwner {
			hook[r.Name] = r.StartHook
		}
	}
	if held, ok := hook[f]; !ok || !held || hook[own] {
		t.Fatalf("ready team templates %+v; want the first-create golden as the owner's with startHook, its own golden without", m.ReadyTeamTemplates())
	}
}

// Issue 1250: installAgents runs debugfs as uid 65534 via setpriv and passes each host file as /proc/self/fd/N.
// On Linux, reopening /proc/self/fd/N checks the inode's DAC permissions, so no-golden-start must be world-readable
// (0644 inside the 0700 work dir) or every start-hook first-create golden fails with EACCES on root hosts.
func TestFirstCreateGoldenStartMarkerIsReadableByUnprivilegedDebugfs(t *testing.T) {
	rt := newFirstCreateRuntime(t)
	m, src, _, _ := firstCreateHost(t, rt, 0, templateFacts{initSkipsGoldenStart: true}, nil)
	var markerPerm os.FileMode
	installAgentsFn = func(_ context.Context, _ string, agents map[string]string) error {
		p, ok := agents[goldenStartMarker]
		if !ok {
			return errors.New("missing golden start marker")
		}
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		markerPerm = st.Mode().Perm()
		return nil
	}
	prepareFirst(t, m, src)
	if markerPerm&0o444 != 0o444 {
		t.Fatalf("golden start marker mode = %04o; want world-readable (0644) for setpriv uid 65534 debugfs", markerPerm)
	}
}

// Issue 1250: a template with a start command and an init from before the marker, or a disk that leaves either in
// doubt, gets no first-create golden (the prepare answers unsupported, and the template is not fetched for one again);
// a team's create of it that names one goes on as on main, preparing the team's own golden.
func TestATemplateWithAnOlderInitOrInDoubtGetsNoFirstCreateGoldenAndCreatesAsOnMain(t *testing.T) {
	for _, c := range []struct {
		name  string
		facts templateFacts
		err   error
	}{
		{"an older init", templateFacts{}, nil},
		{"in doubt", templateFacts{noStartHook: true}, errors.New("debugfs ls -p /etc: Too many symbolic links encountered")},
	} {
		t.Run(c.name, func(t *testing.T) {
			rt := newFirstCreateRuntime(t)
			m, src, _, _ := firstCreateHost(t, rt, 0, c.facts, c.err)
			f := FirstCreateTemplateName(src.SHA256)
			waitFor(t, func() bool {
				state, err := m.PrewarmFirstCreateTemplate(fcOwner, f, src)
				return err == nil && state == PrewarmUnsupported
			})
			if m.knows(f) {
				t.Fatal("a first-create golden was made")
			}
			own := TeamTemplateName(fcOne, src.SHA256)
			body := map[string]any{"template": own, "templateSource": src, "firstGolden": f}
			var out map[string]any
			waitFor(t, func() bool {
				code, o := carriedCreate(t, m, fcOne, body)
				out = o
				return code == http.StatusCreated
			})
			if out["template"] != own {
				t.Fatalf("the create ran from %v, want the team's own golden %s, as on main", out["template"], own)
			}
		})
	}
}

// Issue 1250: a team with no golden of its own of a public template starts its first create on a host from the
// template's first-create golden, when the controller names it: in the team's own trust domain, as the team's sandbox,
// with no preparation of the team's own golden started (the controller's one-minute prepare makes that). The golden
// stays charged to its owner, keeps no ready clone for the team, and is never imported from stored checkpoints.
func TestAFreshTeamsFirstCreateStartsFromTheFirstCreateGoldenAndIsTheTeamsOwn(t *testing.T) {
	rt := newFirstCreateRuntime(t)
	m, src, srcB, _ := firstCreateHost(t, rt, 0, templateFacts{noStartHook: true}, nil)
	f := prepareFirst(t, m, src)
	own := TeamTemplateName(fcOne, src.SHA256)
	// Another template's first-create golden is not this one's: such a create goes on as any other.
	if m.firstCreateReady(fcOne, FirstCreateTemplateName(srcB.SHA256), src) || !m.firstCreateReady(fcOne, f, src) {
		t.Fatal("firstCreateReady takes a first-create golden by the source it is named for only")
	}
	code, out := carriedCreate(t, m, fcOne, map[string]any{"template": own, "templateSource": src, "firstGolden": f})
	if code != http.StatusCreated || out["template"] != f {
		t.Fatalf("the team's first create = %d %v; want 201 from the first-create golden %s", code, out, f)
	}
	rt.jailedFakeRuntime.mu.Lock()
	one, owner := len(rt.launches[fcOne]), len(rt.launches[fcOwner])
	rt.jailedFakeRuntime.mu.Unlock()
	if one != 1 || owner != 0 {
		t.Fatalf("launches: team %d, owner %d; want the create in the team's own domain", one, owner)
	}
	m.tt.mu.Lock()
	_, preparing := m.tt.inflight[own]
	_, ownTotal := m.templateCountsLocked(false, fcOne, nil)
	_, ownerTotal := m.templateCountsLocked(false, fcOwner, nil)
	m.tt.mu.Unlock()
	if preparing || m.knows(own) {
		t.Fatal("the create started the team's own golden: the controller's prepare makes it")
	}
	if ownTotal != 0 || ownerTotal != 1 {
		t.Fatalf("places: team %d, owner %d; want the golden charged to the owner only", ownTotal, ownerTotal)
	}
	m.mu.Lock()
	_, clones := m.recent[teamTemplate{team: fcOne, template: f}]
	m.mu.Unlock()
	if clones {
		t.Fatal("the first-create golden keeps ready clones for the team")
	}
	if err := storedImportRefused(f, false); !errors.Is(err, ErrTeamTemplateNotImported) {
		t.Fatalf("a stored checkpoint of a first-create golden's sandbox = %v, want it refused", err)
	}
	// Once the team's own golden is ready, its creates start from it, first-create golden named or not.
	waitFor(t, func() bool { return m.EnsureTeamTemplate(context.Background(), fcOne, own, src) == nil })
	code, out = carriedCreate(t, m, fcOne, map[string]any{"template": own, "templateSource": src, "firstGolden": f})
	if code != http.StatusCreated || out["template"] != own {
		t.Fatalf("a create with the team's own golden ready = %d %v; want it from that golden", code, out)
	}
	// A create that names the first-create golden itself starts nothing: it is used only beside a team's own golden.
	if code, out := carriedCreate(t, m, fcTwo, map[string]any{"template": f}); code != http.StatusNotFound {
		t.Fatalf("a create naming the first-create golden alone = %d %v; want 404", code, out)
	}
}

// Issue 1250 (review 1): a first-create golden is charged to its owner only, and a team's sandbox from it never pins
// it (each runs on its own reflinked copy of the golden's memory and disk): on a full host it is evicted as any idle
// golden of its owner's, by another team's create too, and the team's sandbox from it keeps running.
func TestAConsumersSandboxNeverPinsTheFirstCreateGolden(t *testing.T) {
	srv, src, srcB := templateServer(t)
	ert := &evictingTeamTemplateRuntime{teamTemplateRuntime: newFirstCreateRuntime(t)}
	m := newTeamTemplateManager(t, ert.teamTemplateRuntime, srv, 2)
	m.rt = ert
	oldInstall, oldInspect, prevIdle := installAgentsFn, inspectTemplateFn, goldenEvictIdle
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	inspectTemplateFn = func(context.Context, string) (templateFacts, error) { return templateFacts{noStartHook: true}, nil }
	goldenEvictIdle = 0
	t.Cleanup(func() { installAgentsFn, inspectTemplateFn, goldenEvictIdle = oldInstall, oldInspect, prevIdle })
	ctx := context.Background()
	f := prepareFirst(t, m, src)
	own := TeamTemplateName(fcOne, src.SHA256)
	code, out := carriedCreate(t, m, fcOne, map[string]any{"template": own, "templateSource": src, "firstGolden": f})
	if code != http.StatusCreated || out["template"] != f {
		t.Fatalf("the team's first create = %d %v; want 201 from %s", code, out, f)
	}
	id, _ := out["id"].(string)
	m.tt.mu.Lock()
	_, ownerPlaces := m.templateCountsLocked(false, fcOwner, nil)
	_, teamPlaces := m.templateCountsLocked(false, fcOne, nil)
	m.tt.mu.Unlock()
	if ownerPlaces != 1 || teamPlaces != 0 {
		t.Fatalf("places: owner %d, team %d; want the golden charged to its owner only", ownerPlaces, teamPlaces)
	}
	if m.teamTemplatesInUse()[f] {
		t.Fatal("the team's sandbox pins the first-create golden")
	}
	// The host's two places: the first-create golden and the owner's own golden; another team's create takes the
	// place of the least recently used idle one, the first-create golden, as main takes any idle golden's.
	waitFor(t, func() bool {
		return m.EnsureTeamTemplate(ctx, fcOwner, TeamTemplateName(fcOwner, srcB.SHA256), srcB) == nil
	})
	waitFor(t, func() bool {
		return m.EnsureTeamTemplate(ctx, fcTwo, TeamTemplateName(fcTwo, srcB.SHA256), srcB) == nil
	})
	if got := ert.deletedNames(); len(got) == 0 || got[0] != f || m.knows(f) {
		t.Fatalf("evicted %v, first-create golden known %v; want it evicted", got, m.knows(f))
	}
	m.mu.Lock()
	_, running := m.live[id]
	m.mu.Unlock()
	if !running {
		t.Fatal("the team's sandbox from the first-create golden ended with its eviction")
	}
}

// Issue 1250 (review 1, round 2): a sandbox restored from a first-create golden never needs it again. It checkpoints,
// wakes and forks from its own state (its jail's private copy of the golden's memory and disk, and its own checkpoints),
// so once the golden is evicted it still wakes, at its size, and forks.
func TestAConsumersSandboxWakesAndForksAfterItsFirstCreateGoldenIsEvicted(t *testing.T) {
	ert := &evictingTeamTemplateRuntime{teamTemplateRuntime: newFirstCreateRuntime(t)}
	m, src, _, _ := firstCreateHost(t, ert.teamTemplateRuntime, 0, templateFacts{noStartHook: true}, nil)
	m.rt = forkingRuntime{ert}
	f := prepareFirst(t, m, src)
	size := m.sizeOf(f)
	own := TeamTemplateName(fcOne, src.SHA256)
	code, out := carriedCreate(t, m, fcOne, map[string]any{"template": own, "templateSource": src, "firstGolden": f})
	if code != http.StatusCreated || out["template"] != f {
		t.Fatalf("the team's first create = %d %v; want 201 from %s", code, out, f)
	}
	id, _ := out["id"].(string)
	o := Owner{Team: fcOne, Session: "s1"}
	ctx := context.Background()
	if err := m.Pause(ctx, o, id); err != nil {
		t.Fatalf("pause: %v", err)
	}
	// The golden is evicted (as the owner's least recently used idle golden would be).
	m.tt.mu.Lock()
	info := m.tt.ready[f]
	info.evicting = true
	m.tt.ready[f] = info
	m.tt.mu.Unlock()
	m.evictTeamTemplate(fcOwner, f)
	if m.knows(f) || len(ert.deletedNames()) != 1 {
		t.Fatalf("the first-create golden was not evicted (known %v, deleted %v)", m.knows(f), ert.deletedNames())
	}
	if got := m.sizeOf(f); got != size {
		t.Fatalf("the evicted golden's sandboxes are counted at %+v, want %+v", got, size)
	}
	if err := m.Resume(ctx, o, id); err != nil {
		t.Fatalf("waking the sandbox after its first-create golden went: %v", err)
	}
	child, err := m.Fork(ctx, o, id, ForkOptions{})
	if err != nil || child.Template != f {
		t.Fatalf("forking the sandbox after its first-create golden went = %+v, %v; want a child of %s", child, err, f)
	}
}

// forkingRuntime is an evicting team-template runtime whose sandboxes fork (each child a copy of its parent's state).
type forkingRuntime struct{ *evictingTeamTemplateRuntime }

func (r forkingRuntime) RestoreFor(ctx context.Context, team, template, id string, fresh bool) (Clone, error) {
	c, err := r.evictingTeamTemplateRuntime.RestoreFor(ctx, team, template, id, fresh)
	if err != nil {
		return nil, err
	}
	return &forkingClone{c.(*blockingLocalClone)}, nil
}

type forkingClone struct{ *blockingLocalClone }

func (c *forkingClone) Fork(_ context.Context, childID string, _, _ bool, _ []byte) (Clone, bool, error) {
	return &forkingClone{&blockingLocalClone{team: c.team, id: childID, root: c.root, checkpoint: true, store: c.store}}, false, nil
}

// Issue 1250 (review 2): a first-create golden evicted after the server chose it leaves the create to go on from the
// team's own golden on that host, under the controller's ID: when it goes before the create looks it up, and when it
// goes while the restore places its files (a missing file).
func TestAFirstCreateGoldenEvictedMidCreateFallsBackUnderTheControllersID(t *testing.T) {
	for _, when := range []string{"before the lookup", "before the restore's files"} {
		t.Run(when, func(t *testing.T) {
			ert := &evictingTeamTemplateRuntime{teamTemplateRuntime: newFirstCreateRuntime(t)}
			m, src, _, _ := firstCreateHost(t, ert.teamTemplateRuntime, 0, templateFacts{noStartHook: true}, nil)
			m.rt = ert
			m.o.TeamTemplates.Wait = 10 * time.Second
			f := prepareFirst(t, m, src)
			evict := func() {
				m.tt.mu.Lock()
				info := m.tt.ready[f]
				info.evicting = true
				m.tt.ready[f] = info
				m.tt.mu.Unlock()
				m.evictTeamTemplate(fcOwner, f)
			}
			if when == "before the lookup" {
				firstCreateHook = evict
				t.Cleanup(func() { firstCreateHook = nil })
			} else {
				// Still listed when the create looks it up; its files gone when the restore places them.
				m.rt = vanishingFirstRuntime{ert}
			}
			own := TeamTemplateName(fcOne, src.SHA256)
			const id = "jh-0123456789abcdef"
			code, out := carriedCreate(t, m, fcOne, map[string]any{"id": id, "template": own, "templateSource": src, "firstGolden": f})
			if code != http.StatusCreated || out["id"] != id || out["template"] != own {
				t.Fatalf("the create = %d %v; want 201 as %s from the team's own golden %s", code, out, id, own)
			}
		})
	}
}

// vanishingFirstRuntime fails every restore from a first-create golden as a file of it gone while the restore placed
// it (evicted after the create looked it up).
type vanishingFirstRuntime struct{ *evictingTeamTemplateRuntime }

func (r vanishingFirstRuntime) RestoreFor(ctx context.Context, team, template, id string, fresh bool) (Clone, error) {
	if isFirstCreateGolden(template) {
		return nil, fmt.Errorf("place the image: %w", &fs.PathError{Op: "reflink", Path: template + "/mem", Err: fs.ErrNotExist})
	}
	return r.evictingTeamTemplateRuntime.RestoreFor(ctx, team, template, id, fresh)
}

// Issue 1250 (review 2): a sandbox made from a first-create golden gives back, when it ends, exactly the disk its
// admission took, though the golden was evicted meanwhile.
func TestAFirstCreateSandboxGivesBackItsDiskAfterTheGoldenIsEvicted(t *testing.T) {
	ert := &evictingTeamTemplateRuntime{teamTemplateRuntime: newFirstCreateRuntime(t)}
	m, src, _, _ := firstCreateHost(t, ert.teamTemplateRuntime, 0, templateFacts{noStartHook: true}, nil)
	m.rt = ert
	f := prepareFirst(t, m, src)
	m.mu.Lock()
	before := m.vmDiskMiB
	m.mu.Unlock()
	own := TeamTemplateName(fcOne, src.SHA256)
	code, out := carriedCreate(t, m, fcOne, map[string]any{"template": own, "templateSource": src, "firstGolden": f})
	if code != http.StatusCreated || out["template"] != f {
		t.Fatalf("the team's first create = %d %v; want 201 from %s", code, out, f)
	}
	id, _ := out["id"].(string)
	m.tt.mu.Lock()
	info := m.tt.ready[f]
	info.evicting = true
	m.tt.ready[f] = info
	m.tt.mu.Unlock()
	m.evictTeamTemplate(fcOwner, f)
	if err := m.Destroy(Owner{Team: fcOne, Session: "s1"}, id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.vmDiskMiB == before
	})
}

// Issue 1250: a public template whose create runs at a shape on a host gets its first-create golden at that shape
// (f…~2c4096m, a shaped golden of the owner's, counted to the owner's shaped places), and a team's create at that
// shape starts from it, in the team's own trust domain.
func TestAFirstCreateGoldenAtACreatesShapeServesThatCreate(t *testing.T) {
	teamRT := newFirstCreateRuntime(t)
	shapedRT := &shapedTestGoldens{}
	var bootedFor []string
	var mu sync.Mutex
	shapedRT.boot = func(_ context.Context, team, _ string, _ Size) error {
		mu.Lock()
		bootedFor = append(bootedFor, team)
		mu.Unlock()
		return nil
	}
	m, src, _, _ := firstCreateHost(t, teamRT, 0, templateFacts{noStartHook: true}, nil)
	m.rt = struct {
		*teamTemplateRuntime
		*shapedTestGoldens
	}{teamRT, shapedRT}
	m.o.Shapes = &ShapesConfig{Max: Size{8, 16384}, MaxGoldens: 8, MaxGoldensPerTeam: 4}
	first := FirstCreateTemplateName(src.SHA256) + "~2c4096m"
	waitFor(t, func() bool {
		state, err := m.PrewarmFirstCreateTemplate(fcOwner, first, src)
		return err == nil && state == PrewarmReady
	})
	mu.Lock()
	booted := append([]string(nil), bootedFor...)
	mu.Unlock()
	if len(booted) != 1 || booted[0] != fcOwner {
		t.Fatalf("shaped boots for %v; want one, the owner's", booted)
	}
	m.tt.mu.Lock()
	_, owner := m.templateCountsLocked(true, fcOwner, nil)
	_, one := m.templateCountsLocked(true, fcOne, nil)
	m.tt.mu.Unlock()
	if owner != 1 || one != 0 {
		t.Fatalf("shaped places: owner %d, team %d; want the owner's one", owner, one)
	}
	// The team's create at that shape is served from it, as the team's; its own shaped golden is not started.
	own := TeamTemplateName(fcOne, src.SHA256) + "~2c4096m"
	if !firstCreateFor(fcOne, own, first, src) || firstCreateFor(fcOne, own, FirstCreateTemplateName(src.SHA256), src) {
		t.Fatal("a first-create golden serves a create only at the create's own shape")
	}
	if err := m.templateFor(fcOne, first); err != nil {
		t.Fatalf("the team on the shaped first-create golden: %v", err)
	}
	code, out := carriedCreate(t, m, fcOne, map[string]any{"template": own, "templateSource": src, "firstGolden": first})
	if code != http.StatusCreated || out["template"] != first {
		t.Fatalf("the team's shaped first create = %d %v; want 201 from %s", code, out, first)
	}
	if m.knows(own) {
		t.Fatal("the create started the team's own shaped golden")
	}
}

// Issue 1250: with no first-create golden ready on the host, a create that names one is exactly main's: it prepares the
// team's own golden and starts from it.
func TestWithNoFirstCreateGoldenReadyACreateIsAsOnMain(t *testing.T) {
	rt := newFirstCreateRuntime(t)
	m, src, _, _ := firstCreateHost(t, rt, 0, templateFacts{noStartHook: true}, nil)
	f := FirstCreateTemplateName(src.SHA256)
	own := TeamTemplateName(fcOne, src.SHA256)
	code, out := carriedCreate(t, m, fcOne, map[string]any{"template": own, "templateSource": src, "firstGolden": f})
	if code == http.StatusCreated && out["template"] != own {
		t.Fatalf("a create with no first-create golden ready ran from %v", out["template"])
	}
	var last map[string]any
	waitFor(t, func() bool {
		code, o := carriedCreate(t, m, fcOne, map[string]any{"template": own, "templateSource": src, "firstGolden": f})
		last = o
		return code == http.StatusCreated
	})
	if last["template"] != own || m.knows(f) {
		t.Fatalf("the create ran from %v (first-create golden known %v); want the team's own %s, as on main", last["template"], m.knows(f), own)
	}
}

// inspectTemplate says a template certainly has no start command only when a real ext4's listings show it absent,
// and, for one with a start command, whether its /sbin/odr-init carries the marker's feature line; a link on either
// path, an init that is not a regular file, or a disk debugfs cannot read (it says so on stderr and exits 0) is in doubt.
func TestInspectTemplateReadsTheStartCommandAndTheInitFailingClosed(t *testing.T) {
	for _, tool := range []string{"mkfs.ext4", "debugfs"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	newInit := "#!/bin/sh\n" + initFeatureGoldenStartMarker + "\nexec sleep 1\n"
	oldInit := "#!/bin/sh\nexec sleep 1\n"
	type entry struct{ path, body, link string }
	start := entry{path: "etc/e2b/start", body: "#!/bin/sh\n"}
	for _, c := range []struct {
		name    string
		tree    []entry
		facts   templateFacts
		inDoubt bool
	}{
		{"no /etc", []entry{{path: "sbin/odr-init", body: oldInit}}, templateFacts{noStartHook: true}, false},
		{"no start command", []entry{{path: "etc/e2b/user", body: "root"}}, templateFacts{noStartHook: true}, false},
		{"a start command and this release's init", []entry{start, {path: "sbin/odr-init", body: newInit}}, templateFacts{initSkipsGoldenStart: true}, false},
		{"merged-/usr relative /sbin -> usr/sbin with marker", []entry{start, {path: "sbin", link: "usr/sbin"}, {path: "usr/sbin/odr-init", body: newInit}}, templateFacts{initSkipsGoldenStart: true}, false},
		{"merged-/usr absolute /sbin -> /usr/sbin with marker", []entry{start, {path: "sbin", link: "/usr/sbin"}, {path: "usr/sbin/odr-init", body: newInit}}, templateFacts{initSkipsGoldenStart: true}, false},
		{"merged-/usr relative /sbin -> usr/sbin with older init", []entry{start, {path: "sbin", link: "usr/sbin"}, {path: "usr/sbin/odr-init", body: oldInit}}, templateFacts{}, false},
		{"/sbin symlink with .. traversal refused", []entry{start, {path: "sbin", link: "../usr/sbin"}, {path: "usr/sbin/odr-init", body: newInit}}, templateFacts{}, true},
		{"/sbin symlink outside image refused", []entry{start, {path: "sbin", link: "/etc"}, {path: "etc/odr-init", body: newInit}}, templateFacts{}, true},
		{"/sbin symlink with /usr symlink refused", []entry{start, {path: "sbin", link: "usr/sbin"}, {path: "usr", link: "opt"}, {path: "opt/sbin/odr-init", body: newInit}}, templateFacts{}, true},
		{"/sbin symlink with /usr/sbin symlink refused", []entry{start, {path: "sbin", link: "usr/sbin"}, {path: "usr/sbin", link: "/opt/sbin"}, {path: "opt/sbin/odr-init", body: newInit}}, templateFacts{}, true},
		{"/sbin symlink with /usr/sbin/odr-init symlink refused", []entry{start, {path: "sbin", link: "usr/sbin"}, {path: "usr/sbin/odr-init", link: "/bin/true"}}, templateFacts{}, true},
		{"a start command and an older init", []entry{start, {path: "sbin/odr-init", body: oldInit}}, templateFacts{}, false},
		{"a start command and no init", []entry{start, {path: "sbin/other", body: "x"}}, templateFacts{}, true},
		{"a start command and an init that is a link", []entry{start, {path: "sbin/odr-init", link: "/bin/true"}}, templateFacts{}, true},
		{"a link on the start command's path", []entry{{path: "etc/e2b", link: "/opt/e2b"}}, templateFacts{}, true},
		{"a file where a directory would be", []entry{{path: "etc/e2b", body: "x"}}, templateFacts{}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			tree := t.TempDir()
			for _, e := range c.tree {
				p := filepath.Join(tree, e.path)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				var err error
				if e.link != "" {
					err = os.Symlink(e.link, p)
				} else {
					err = os.WriteFile(p, []byte(e.body), 0o755)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			img := filepath.Join(t.TempDir(), "rootfs.ext4")
			if out, err := exec.Command("mkfs.ext4", "-q", "-F", "-d", tree, img, "16M").CombinedOutput(); err != nil {
				t.Fatalf("mkfs: %v %s", err, out)
			}
			got, err := inspectTemplate(context.Background(), img)
			if (err != nil) != c.inDoubt || (err == nil && got != c.facts) {
				t.Fatalf("inspectTemplate = %+v, %v; want %+v, in doubt %v", got, err, c.facts, c.inDoubt)
			}
		})
	}
	bad := filepath.Join(t.TempDir(), "rootfs.ext4")
	if err := os.WriteFile(bad, bytes.Repeat([]byte{0xa5}, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := inspectTemplate(context.Background(), bad); err == nil {
		t.Fatalf("an unreadable disk = %+v, %v; want in doubt", got, err)
	}
}

// TestFirstCreateGoldenOnMergedUsrRootfs exercises PrewarmFirstCreateTemplate through the real inspectTemplate on a
// real ext4 image with Debian trixie's merged-/usr layout (/sbin -> usr/sbin) and verifies that a symlink pointing
// outside /usr/sbin is refused as unsupported.
func TestFirstCreateGoldenOnMergedUsrRootfs(t *testing.T) {
	for _, tool := range []string{"mkfs.ext4", "debugfs"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	makeImage := func(sbinTarget string) (raw, compressed []byte) {
		tree := t.TempDir()
		for _, d := range []string{"etc/e2b", "usr/sbin"} {
			if err := os.MkdirAll(filepath.Join(tree, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(tree, "etc/e2b/start"), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, "usr/sbin/odr-init"), []byte("#!/bin/sh\n"+initFeatureGoldenStartMarker+"\nexec sleep 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(sbinTarget, filepath.Join(tree, "sbin")); err != nil {
			t.Fatal(err)
		}
		img := filepath.Join(t.TempDir(), "rootfs.ext4")
		if out, err := exec.Command("mkfs.ext4", "-q", "-F", "-d", tree, img, "16M").CombinedOutput(); err != nil {
			t.Fatalf("mkfs: %v %s", err, out)
		}
		b, err := os.ReadFile(img)
		if err != nil {
			t.Fatal(err)
		}
		enc, err := zstd.NewWriter(nil)
		if err != nil {
			t.Fatal(err)
		}
		defer enc.Close()
		return b, enc.EncodeAll(b, nil)
	}

	goodRaw, goodZst := makeImage("usr/sbin")
	badRaw, badZst := makeImage("/outside/sbin")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good":
			_, _ = w.Write(goodZst)
		case "/bad":
			_, _ = w.Write(badZst)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	srcFor := func(path string, raw, zst []byte) TemplateSource {
		sum := sha256.Sum256(zst)
		return TemplateSource{
			URL:    srv.URL + path,
			SHA256: hex.EncodeToString(sum[:]),
			Size:   int64(len(zst)),
			Bytes:  int64(len(raw)),
		}
	}
	goodSrc := srcFor("/good", goodRaw, goodZst)
	badSrc := srcFor("/bad", badRaw, badZst)

	rt := newFirstCreateRuntime(t)
	m := newTeamTemplateManager(t, rt, srv, 0)
	inst := &fcInstalled{got: map[string]map[string]bool{}}
	oldInstall := installAgentsFn
	installAgentsFn = func(_ context.Context, rootfs string, agents map[string]string) error {
		inst.mu.Lock()
		defer inst.mu.Unlock()
		keys := map[string]bool{}
		for k := range agents {
			keys[k] = true
		}
		inst.got[filepath.Base(filepath.Dir(rootfs))] = keys
		return nil
	}
	t.Cleanup(func() { installAgentsFn = oldInstall })

	fGood := prepareFirst(t, m, goodSrc)
	if !inst.of(fGood)[goldenStartMarker] {
		t.Fatalf("merged-/usr first-create golden got agents %v, want %s", inst.of(fGood), goldenStartMarker)
	}
	fBad := FirstCreateTemplateName(badSrc.SHA256)
	waitFor(t, func() bool {
		state, err := m.PrewarmFirstCreateTemplate(fcOwner, fBad, badSrc)
		return err == nil && state == PrewarmUnsupported
	})
	if m.knows(fBad) {
		t.Fatal("symlink pointing outside /usr/sbin must not produce a first-create golden")
	}
}

func TestFirstCreatePrewarmDoesNotCountAgainstPerTeamCapAndReportsPreparing(t *testing.T) {
	rt := newFirstCreateRuntime(t)
	m, srcA, srcB, _ := firstCreateHost(t, rt, 6, templateFacts{noStartHook: true}, nil)
	// Even with MaxTemplatesPerTeam = 1, shared public first-create goldens do not count against any team's
	// per-team cap (only the host-wide cap, leaving the host's last place free during prewarm).
	m.o.TeamTemplates.MaxTemplatesPerTeam = 1

	gate := make(chan struct{})
	rt.block = gate

	fA := FirstCreateTemplateName(srcA.SHA256)
	fB := FirstCreateTemplateName(srcB.SHA256)
	stateA, err := m.PrewarmFirstCreateTemplate(fcOwner, fA, srcA)
	if err != nil || stateA != PrewarmPreparing {
		t.Fatalf("prewarm fA = %q, %v; want preparing", stateA, err)
	}
	waitFor(t, func() bool { return rt.inBoot.Load() == 1 })
	// While in flight, PreparingTeamTemplates reports the first-create golden for coalescing.
	prep := m.PreparingTeamTemplates()
	if len(prep) != 1 || prep[0] != (ReadyTeamTemplate{Name: fA, Team: fcOwner}) {
		t.Fatalf("PreparingTeamTemplates while fA preparing = %+v; want [{Name:%s Team:%s}]", prep, fA, fcOwner)
	}
	// Second first-create golden of the same owner fits even when MaxTemplatesPerTeam == 1.
	stateB, err := m.PrewarmFirstCreateTemplate(fcOwner, fB, srcB)
	if err != nil || stateB != PrewarmPreparing {
		t.Fatalf("prewarm fB = %q, %v; want preparing (not blocked by per-team cap)", stateB, err)
	}
	waitFor(t, func() bool { return rt.inBoot.Load() == 2 })
	close(gate)
	waitFor(t, func() bool {
		return m.knows(fA) && m.knows(fB) && len(m.PreparingTeamTemplates()) == 0
	})
	// And the owner's own regular golden still fits under MaxTemplatesPerTeam = 1 because first-create goldens do not
	// consume its per-team cap.
	ownA := TeamTemplateName(fcOwner, srcA.SHA256)
	waitFor(t, func() bool { return m.EnsureTeamTemplate(context.Background(), fcOwner, ownA, srcA) == nil })
	if !m.knows(ownA) {
		t.Fatalf("owner's regular golden %s was blocked by first-create goldens", ownA)
	}
	// When the owner is at MaxTemplatesPerTeam = 1 with ownA pinned in use, per-team eviction must not evict a
	// shared first-create golden (which would bypass MaxTemplatesPerTeam).
	m.tt.mu.Lock()
	evict := m.evictableLocked(fcOwner, TeamTemplateName(fcOwner, srcB.SHA256), map[string]bool{ownA: true})
	m.tt.mu.Unlock()
	if evict != "" {
		t.Fatalf("per-team eviction picked %q when ownA is in use; must not evict shared first-create goldens", evict)
	}
}

func TestPrepareFirstCreateTemplateAsCreateAndCacheCleanup(t *testing.T) {
	ert := &evictingTeamTemplateRuntime{teamTemplateRuntime: newFirstCreateRuntime(t)}
	m, srcA, srcB, _ := firstCreateHost(t, ert.teamTemplateRuntime, 2, templateFacts{initSkipsGoldenStart: true}, nil)
	m.rt = ert
	prevIdle := goldenEvictIdle
	goldenEvictIdle = 0
	t.Cleanup(func() { goldenEvictIdle = prevIdle })

	// Fill both host slots so a background prewarm would skip, then verify PrepareFirstCreateTemplateAsCreate
	// evicts an idle golden and makes the first-create golden ready.
	ownA := TeamTemplateName(fcOwner, srcA.SHA256)
	ownB := TeamTemplateName(fcOne, srcB.SHA256)
	waitFor(t, func() bool { return m.EnsureTeamTemplate(context.Background(), fcOwner, ownA, srcA) == nil })
	waitFor(t, func() bool { return m.EnsureTeamTemplate(context.Background(), fcOne, ownB, srcB) == nil })

	fB := FirstCreateTemplateName(srcB.SHA256)
	waitFor(t, func() bool {
		state, err := m.PrepareFirstCreateTemplateAsCreate(fcOwner, fB, srcB)
		return err == nil && state == PrewarmReady
	})
	if !m.knows(fB) {
		t.Fatalf("PrepareFirstCreateTemplateAsCreate did not prepare %s", fB)
	}

	// Verify carriedCreate with runStartHook=true succeeds without overwriting startPid when startCmd is unset.
	code, out := carriedCreate(t, m, fcTwo, map[string]any{
		"template":       TeamTemplateName(fcTwo, srcB.SHA256),
		"templateSource": srcB,
		"firstGolden":    fB,
		"runStartHook":   true,
	})
	if code != http.StatusCreated || out["template"] != fB {
		t.Fatalf("carriedCreate with runStartHook = %d %v, want 201 from %s", code, out, fB)
	}
	if _, hasStartPid := out["startPid"]; hasStartPid {
		t.Fatalf("runStartHook must not set startPid: %v", out)
	}

	// Plant a synthetic cache entry for fB and verify evicting the last golden referencing srcB removes it.
	cacheDir := filepath.Join(m.o.TeamTemplates.Dir, rootfsCacheDirName)
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cacheFile := filepath.Join(cacheDir, rootfsCacheKey(srcB))
	if err := os.WriteFile(cacheFile, []byte("cached"), 0o400); err != nil {
		t.Fatal(err)
	}
	// Evict ownB first (fB still references srcB -> cache stays), then evict fB -> cache removed.
	m.tt.mu.Lock()
	if info, ok := m.tt.ready[ownB]; ok {
		info.evicting = true
		m.tt.ready[ownB] = info
	}
	m.tt.mu.Unlock()
	m.evictTeamTemplate(fcOne, ownB)
	if _, err := os.Stat(cacheFile); err != nil {
		t.Fatalf("cache file removed while %s still references it: %v", fB, err)
	}
	m.tt.mu.Lock()
	info := m.tt.ready[fB]
	info.evicting = true
	m.tt.ready[fB] = info
	m.tt.mu.Unlock()
	m.evictTeamTemplate(fcOwner, fB)
	if _, err := os.Stat(cacheFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cache file still exists after last referencing golden was evicted: %v", err)
	}
}
