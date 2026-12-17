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
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

func zstdOf(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func TestFetchTemplateRootfsChecksAndKeepsHoles(t *testing.T) {
	raw := append(append([]byte("head"), make([]byte, 4<<20)...), []byte("tail")...)
	z := zstdOf(t, raw)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(z) }))
	defer srv.Close()
	dst := filepath.Join(t.TempDir(), "rootfs.ext4")
	src := TemplateSource{URL: srv.URL, SHA256: sum(z), Size: int64(len(z))}
	if err := fetchTemplateRootfs(context.Background(), srv.Client(), src, dst, int64(len(raw))); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("decompressed %d bytes, want %d (%v)", len(got), len(raw), err)
	}
	// A wrong digest is refused.
	bad := filepath.Join(t.TempDir(), "rootfs.ext4")
	src.SHA256 = strings.Repeat("0", 64)
	if err := fetchTemplateRootfs(context.Background(), srv.Client(), src, bad, int64(len(raw))); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("a wrong sha256 = %v, want refused", err)
	}
	// A body longer than the size it claims fails the digest too (the hash covers what was read, size+1 at most).
	short := TemplateSource{URL: srv.URL, SHA256: sum(z[:len(z)-1]), Size: int64(len(z) - 1)}
	if err := fetchTemplateRootfs(context.Background(), srv.Client(), short, filepath.Join(t.TempDir(), "r"), int64(len(raw))); err == nil {
		t.Fatal("a body over its declared size was accepted")
	}
	// A whole body shorter than the size it claims fails on its length, whatever its digest.
	long := TemplateSource{URL: srv.URL, SHA256: sum(z), Size: int64(len(z) + 10)}
	if err := fetchTemplateRootfs(context.Background(), srv.Client(), long, filepath.Join(t.TempDir(), "l"), int64(len(raw))); err == nil || !strings.Contains(err.Error(), "bytes, not") {
		t.Fatalf("a body under its declared size = %v, want a length error", err)
	}
	// One that decompresses to any length but the one it was said to have is refused.
	src.SHA256 = sum(z)
	for _, n := range []int64{4, int64(len(raw)) + 1} {
		if err := fetchTemplateRootfs(context.Background(), srv.Client(), src, filepath.Join(t.TempDir(), "m"), n); err == nil {
			t.Fatalf("a root filesystem said to be %d bytes, decompressing to %d, was accepted", n, len(raw))
		}
	}
	for _, s := range []TemplateSource{
		{URL: "http://x", SHA256: sum(z), Size: 1, Bytes: 1},
		{URL: "https://x", SHA256: "abc", Size: 1, Bytes: 1},
		{URL: "https://x", SHA256: sum(z), Size: 0, Bytes: 1},
		{URL: "https://x", SHA256: sum(z), Size: MaxTemplateSourceBytes + 1, Bytes: 1},
		{URL: "https://x", SHA256: sum(z), Size: 1, Bytes: 0},
		{URL: "https://x", SHA256: sum(z), Size: 1, Bytes: MaxTemplateRootfsBytes + 1},
	} {
		if err := checkTemplateSource(s); err == nil {
			t.Fatalf("checkTemplateSource(%+v) accepted", s)
		}
	}
}

func TestInstallAgentsWithDebugfs(t *testing.T) {
	if _, err := exec.LookPath("mkfs.ext4"); err != nil {
		t.Skip("no mkfs.ext4")
	}
	if _, err := exec.LookPath("debugfs"); err != nil {
		t.Skip("no debugfs")
	}
	dir := t.TempDir()
	img := filepath.Join(dir, "rootfs.ext4")
	if out, err := exec.Command("mkfs.ext4", "-q", "-F", img, "16M").CombinedOutput(); err != nil {
		t.Fatalf("mkfs: %v %s", err, out)
	}
	agent := filepath.Join(dir, "odr-guest")
	body := bytes.Repeat([]byte("agent"), 1000)
	if err := os.WriteFile(agent, body, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := installAgents(context.Background(), img, map[string]string{"/usr/local/bin/odr-guest": agent}); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("debugfs", "-R", "cat /usr/local/bin/odr-guest", img).Output()
	if err != nil || !bytes.Equal(out, body) {
		t.Fatalf("the agent in the image is %d bytes, want %d (%v)", len(out), len(body), err)
	}
	// Installing again replaces it.
	if err := installAgents(context.Background(), img, map[string]string{"/usr/local/bin/odr-guest": agent}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"usr/bin/x", "/a b", "/a/../b", "/a\nwrite"} {
		if err := installAgents(context.Background(), img, map[string]string{bad: agent}); err == nil {
			t.Fatalf("agent path %q accepted", bad)
		}
	}
}

// teamTemplateRuntime is a jailed fake runtime that also boots team templates, keeping them as a host keeps them on
// disk (kept), so a new manager on it serves them again.
type teamTemplateRuntime struct {
	*jailedFakeRuntime
	mu     sync.Mutex
	made   map[string]string // template name -> team
	block  chan struct{}
	failed bool
	inBoot atomic.Int32 // golden boots under way now
}

func (r *teamTemplateRuntime) BootsTeamTemplates() bool { return true }

func (r *teamTemplateRuntime) MakeTeamTemplate(_ context.Context, team, name, rootfs string, _ Size) (int, error) {
	r.inBoot.Add(1)
	defer r.inBoot.Add(-1)
	if r.block != nil {
		<-r.block
	}
	if _, err := os.Stat(rootfs); err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed {
		r.failed = false
		return 0, errors.New("boot failed")
	}
	r.made[name] = team
	return 1024, nil
}

func (r *teamTemplateRuntime) LoadTeamTemplates() []LoadedTeamTemplate {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []LoadedTeamTemplate
	for name, team := range r.made {
		out = append(out, LoadedTeamTemplate{Team: team, Name: name, Size: Size{VCPUs: 1, MemMiB: 256}, DiskMiB: 1024})
	}
	return out
}

// templateServer serves two different compressed root filesystems at /a and /b.
func templateServer(t *testing.T) (*httptest.Server, TemplateSource, TemplateSource) {
	ra, rb := []byte("not really an ext4"), []byte("another not really an ext4")
	za, zb := zstdOf(t, ra), zstdOf(t, rb)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/b" {
			_, _ = w.Write(zb)
			return
		}
		_, _ = w.Write(za)
	}))
	t.Cleanup(srv.Close)
	return srv, TemplateSource{URL: srv.URL + "/a", SHA256: sum(za), Size: int64(len(za)), Bytes: int64(len(ra))},
		TemplateSource{URL: srv.URL + "/b", SHA256: sum(zb), Size: int64(len(zb)), Bytes: int64(len(rb))}
}

func newTeamTemplateManager(t *testing.T, rt *teamTemplateRuntime, srv *httptest.Server, max int) *Manager {
	agent := filepath.Join(t.TempDir(), "odr-guest")
	if err := os.WriteFile(agent, []byte("agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	return New(rt, Options{
		Max: 8, Idle: -1, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 256}},
		TeamTemplates: &TeamTemplatesConfig{Dir: t.TempDir(), Size: Size{VCPUs: 1, MemMiB: 256},
			Agents: map[string]string{"/usr/local/bin/odr-guest": agent}, Wait: 50 * time.Millisecond, Client: srv.Client(),
			MaxTemplates: max},
	}, "jh")
}

func TestTeamTemplateIsPreparedOnceAndServesItsTeamOnly(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{},
		block: make(chan struct{})}
	m := newTeamTemplateManager(t, rt, srv, 0)
	// The agent install needs debugfs on an ext4; this one is not, so skip it here (TestInstallAgentsWithDebugfs).
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	const team, otherTeam = "tq3k2a7bc5de9", "tz7m4p2qx6wa3"
	name := TeamTemplateName(team, src.SHA256)
	ctx := context.Background()
	// Another team asking for this team's name first gets nothing and holds nothing up.
	if err := m.EnsureTeamTemplate(ctx, otherTeam, name, src); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("another team's ensure of this team's name = %v, want ErrUnknownTemplate", err)
	}
	// First call: still preparing after the wait.
	if err := m.EnsureTeamTemplate(ctx, team, name, src); !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("first ensure = %v, want ErrTemplatePreparing", err)
	}
	if _, err := m.Create(ctx, Owner{Team: team, Session: "s"}, name, false); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("create before it is ready = %v, want ErrUnknownTemplate", err)
	}
	// One preparation per team at a time.
	if err := m.EnsureTeamTemplate(ctx, team, TeamTemplateName(team, srcB.SHA256), srcB); !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("a second template of the team while the first prepares = %v, want ErrTemplatePreparing", err)
	}
	close(rt.block)
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, name, src) == nil })
	if got := rt.made[name]; got != team {
		t.Fatalf("golden made for %q, want the team", got)
	}
	// Its team creates from it; another team cannot, even naming it or sending the source.
	if _, err := m.Create(ctx, Owner{Team: team, Session: "s"}, name, false); err != nil {
		t.Fatalf("its team's create: %v", err)
	}
	if _, err := m.Create(ctx, Owner{Team: otherTeam, Session: "s"}, name, false); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("another team's create = %v, want ErrUnknownTemplate", err)
	}
	if err := m.EnsureTeamTemplate(ctx, otherTeam, name, src); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("another team's ensure = %v, want ErrUnknownTemplate", err)
	}
	// A configured template's name is never a team template's.
	if err := m.EnsureTeamTemplate(ctx, team, "default", src); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("ensure on a configured name = %v, want ErrUnknownTemplate", err)
	}
	// A failed preparation answers its error, again for a while, and then tries again.
	rt.failed = true
	other := TeamTemplateName(team, srcB.SHA256)
	waitFor(t, func() bool {
		err := m.EnsureTeamTemplate(ctx, team, other, srcB)
		return err != nil && strings.HasPrefix(err.Error(), "template_failed")
	})
	if err := m.EnsureTeamTemplate(ctx, team, other, srcB); err == nil || !strings.HasPrefix(err.Error(), "template_failed") {
		t.Fatalf("a failure asked again at once = %v, want the same error, no new attempt", err)
	}
	defer func(old time.Duration) { teamTemplateFailureTTL = old }(teamTemplateFailureTTL)
	teamTemplateFailureTTL = 0
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, other, srcB) == nil })

	// After a restart the templates are served again from disk, to their team only, before local recovery.
	m2 := newTeamTemplateManager(t, rt, srv, 0)
	m2.reloadTeamTemplates()
	if err := m2.templateFor(team, name); err != nil {
		t.Fatalf("its team's template after a restart: %v", err)
	}
	if err := m2.templateFor(otherTeam, name); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("another team after a restart = %v, want ErrUnknownTemplate", err)
	}
	// A host now giving team templates another size keeps them for its sandboxes' recovery only.
	m3 := newTeamTemplateManager(t, rt, srv, 0)
	m3.o.TeamTemplates.Size = Size{VCPUs: 2, MemMiB: 512}
	m3.reloadTeamTemplates()
	if !m3.knows(name) || m3.sizeOf(name) != (Size{VCPUs: 1, MemMiB: 256}) {
		t.Fatalf("a template kept at another size: knows %v, size %+v; want known at its own size", m3.knows(name), m3.sizeOf(name))
	}
	if err := m3.templateFor(team, name); !errors.Is(err, ErrUnknownTemplate) || m3.readyOf(name) != 0 {
		t.Fatalf("a template kept at another size: templateFor %v, ready %d; want no new sandbox or clone", err, m3.readyOf(name))
	}
	if err := m3.EnsureTeamTemplate(ctx, team, name, src); !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("ensure of a template kept at another size = %v, want ErrTemplateCapacity", err)
	}
	// With team templates turned off, the ones on disk still serve their sandboxes' recovery, and nothing new.
	m4 := New(rt, Options{Max: 8, Idle: -1, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 256}}}, "jh")
	m4.reloadTeamTemplates()
	if !m4.knows(name) || m4.templateFor(team, name) == nil || m4.readyOf(name) != 0 {
		t.Fatalf("templates off: knows %v, templateFor %v, ready %d; want known for recovery only", m4.knows(name), m4.templateFor(team, name), m4.readyOf(name))
	}
}

func TestTeamTemplatesCapacityAndDrain(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	m := newTeamTemplateManager(t, rt, srv, 1)
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	ctx := context.Background()
	const team = "tq3k2a7bc5de9"
	a, b := TeamTemplateName(team, src.SHA256), TeamTemplateName(team, srcB.SHA256)
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, a, src) == nil })
	// With room for one, another is not prepared here: the create goes elsewhere.
	if err := m.EnsureTeamTemplate(ctx, team, b, srcB); !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("a second template with room for one = %v, want ErrTemplateCapacity", err)
	}
	if !m.knows(a) || m.knows(b) {
		t.Fatalf("knows a %v b %v; want the first kept and no second", m.knows(a), m.knows(b))
	}
	// The first boot went through the host's admission and gave everything back.
	m.mu.Lock()
	count, used, disk := m.count, m.memUsed, m.vmDiskMiB
	m.mu.Unlock()
	if count != 0 || used != 0 || disk != 0 {
		t.Fatalf("after the first boot: count %d, memory %d MiB, disk %d MiB held; want none", count, used, disk)
	}
	// A draining host prepares nothing new.
	m.CloseNew()
	c := TeamTemplateName("tz7m4p2qx6wa3", src.SHA256)
	if err := m.EnsureTeamTemplate(ctx, "tz7m4p2qx6wa3", c, src); !errors.Is(err, ErrHostDraining) && !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("ensure on a draining host = %v, want ErrHostDraining", err)
	}
}

// TestOneTeamNeverTakesEveryTemplatePlace: past its own limit a team prepares no more, while another team still can.
func TestOneTeamNeverTakesEveryTemplatePlace(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	m := newTeamTemplateManager(t, rt, srv, 4)
	m.o.TeamTemplates.MaxTemplatesPerTeam = 1
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	ctx := context.Background()
	const team, other = "tq3k2a7bc5de9", "tz7m4p2qx6wa3"
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, TeamTemplateName(team, src.SHA256), src) == nil })
	if err := m.EnsureTeamTemplate(ctx, team, TeamTemplateName(team, srcB.SHA256), srcB); !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("a team's second template past its limit = %v, want ErrTemplateCapacity", err)
	}
	waitFor(t, func() bool {
		return m.EnsureTeamTemplate(ctx, other, TeamTemplateName(other, srcB.SHA256), srcB) == nil
	})
}

// A prepare answers at once and the template becomes ready in the background; a second of the same team's templates,
// sent while the first is being prepared, waits behind it and becomes ready with no further call (issue 750).
func TestPrewarmPreparesInTheBackgroundAndWaitsBehindTheTeam(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{},
		block: make(chan struct{})}
	m := newTeamTemplateManager(t, rt, srv, 0)
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	prev := prewarmEvery
	prewarmEvery = 20 * time.Millisecond
	defer func() { prewarmEvery = prev }()
	const team = "tq3k2a7bc5de9"
	a, b := TeamTemplateName(team, src.SHA256), TeamTemplateName(team, srcB.SHA256)
	for _, c := range []struct {
		name string
		src  TemplateSource
	}{{a, src}, {b, srcB}} {
		state, err := m.PrewarmTeamTemplate(team, c.name, c.src)
		if err != nil || state != PrewarmPreparing {
			t.Fatalf("prepare %s = %q, %v; want preparing", c.name, state, err)
		}
	}
	if _, ok := m.teamTemplate(a); ok {
		t.Fatal("a template was ready before its boot finished")
	}
	close(rt.block)
	waitFor(t, func() bool {
		_, okA := m.teamTemplate(a)
		_, okB := m.teamTemplate(b)
		return okA && okB
	})
	if state, err := m.PrewarmTeamTemplate(team, a, src); err != nil || state != PrewarmReady {
		t.Fatalf("prepare of a ready template = %q, %v; want ready", state, err)
	}
	// A name the team does not compute for that content prepares nothing.
	if _, err := m.PrewarmTeamTemplate("tz7m4p2qx6wa3", a, src); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("another team's name = %v, want ErrUnknownTemplate", err)
	}
}

// Prepares take at most half of a team's places: past that a prepare is skipped (the template is prepared on its
// first create), so builds nobody created from yet never fill the places creates need.
func TestPrewarmTakesAtMostHalfATeamsPlaces(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	m := newTeamTemplateManager(t, rt, srv, 0)
	m.o.TeamTemplates.MaxTemplatesPerTeam = 2
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	const team = "tq3k2a7bc5de9"
	a, b := TeamTemplateName(team, src.SHA256), TeamTemplateName(team, srcB.SHA256)
	if state, err := m.PrewarmTeamTemplate(team, a, src); err != nil || state == PrewarmSkipped {
		t.Fatalf("first prepare = %q, %v", state, err)
	}
	waitFor(t, func() bool { _, ok := m.teamTemplate(a); return ok })
	if state, err := m.PrewarmTeamTemplate(team, b, srcB); err != nil || state != PrewarmSkipped {
		t.Fatalf("a prepare past half the team's places = %q, %v; want skipped", state, err)
	}
	// A create still may take the team's other place.
	waitFor(t, func() bool { return m.EnsureTeamTemplate(context.Background(), team, b, srcB) == nil })
	// And a template already here is reported ready, whatever the room.
	if state, err := m.PrewarmTeamTemplate(team, a, src); err != nil || state != PrewarmReady {
		t.Fatalf("prepare of a ready template = %q, %v; want ready", state, err)
	}
}

// A prepare asked as a template's first create would (PrepareTeamTemplateAsCreate: every host skipped the build's
// prepare for room) is not held to half of the team's places, as a create is not; the team's limit still holds.
func TestPrepareAsCreateTakesThePlaceAPrewarmMayNot(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	m := newTeamTemplateManager(t, rt, srv, 0)
	m.o.TeamTemplates.MaxTemplatesPerTeam = 2
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	const team = "tq3k2a7bc5de9"
	a, b := TeamTemplateName(team, src.SHA256), TeamTemplateName(team, srcB.SHA256)
	if state, err := m.PrewarmTeamTemplate(team, a, src); err != nil || state == PrewarmSkipped {
		t.Fatalf("first prepare = %q, %v", state, err)
	}
	waitFor(t, func() bool { _, ok := m.teamTemplate(a); return ok })
	if state, err := m.PrewarmTeamTemplate(team, b, srcB); err != nil || state != PrewarmSkipped {
		t.Fatalf("a prepare past half the team's places = %q, %v; want skipped", state, err)
	}
	// Asked as a create would ask it, the same template is prepared: it starts at once and goes on in the background.
	if state, err := m.PrepareTeamTemplateAsCreate(team, b, srcB); err != nil || state == PrewarmSkipped {
		t.Fatalf("a prepare as a create = %q, %v; want preparing or ready", state, err)
	}
	waitFor(t, func() bool { _, ok := m.teamTemplate(b); return ok })
	if state, err := m.PrepareTeamTemplateAsCreate(team, b, srcB); err != nil || state != PrewarmReady {
		t.Fatalf("a prepare as a create of a ready template = %q, %v; want ready", state, err)
	}
	// Another team's source never prepares under this team's name.
	if _, err := m.PrepareTeamTemplateAsCreate("tz9y8x7w6v5u4", b, srcB); err == nil {
		t.Fatal("another team prepared this team's template")
	}
}

// A prepare as a create never takes the host's last place: that may be another team's create's.
func TestPrepareAsCreateLeavesTheHostsLastPlace(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	m := newTeamTemplateManager(t, rt, srv, 0)
	m.o.TeamTemplates.MaxTemplates = 2
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	const team, other = "tq3k2a7bc5de9", "tz9y8x7w6v5u4"
	a, b := TeamTemplateName(other, src.SHA256), TeamTemplateName(team, srcB.SHA256)
	if err := m.EnsureTeamTemplate(context.Background(), other, a, src); err != nil {
		t.Fatal(err)
	}
	if state, err := m.PrepareTeamTemplateAsCreate(team, b, srcB); err != nil || state != PrewarmSkipped {
		t.Fatalf("a prepare as a create into the host's last place = %q, %v; want skipped", state, err)
	}
	if _, ok := m.teamTemplate(b); ok {
		t.Fatal("it was prepared")
	}
}

// The room prepares may take is checked when the preparation would start, under the lock that registers it: creates
// that took the team's places meanwhile leave the prepare nothing (it starts nothing), and a team with one place gives
// prepares none.
func TestPrewarmRoomIsCheckedWhereThePreparationStarts(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	m := newTeamTemplateManager(t, rt, srv, 0)
	m.o.TeamTemplates.MaxTemplatesPerTeam = 2
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	const team = "tq3k2a7bc5de9"
	a, b := TeamTemplateName(team, src.SHA256), TeamTemplateName(team, srcB.SHA256)
	// A create took the one place prepares may have (half of two).
	waitFor(t, func() bool { return m.EnsureTeamTemplate(context.Background(), team, a, src) == nil })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := m.ensureTeamTemplate(ctx, team, b, srcB, true); !errors.Is(err, errPrewarmNoRoom) {
		t.Fatalf("a prepare with no room left = %v; want errPrewarmNoRoom", err)
	}
	m.tt.mu.Lock()
	_, started := m.tt.inflight[b]
	_, owned := m.tt.owner[b]
	m.tt.mu.Unlock()
	if started || owned {
		t.Fatal("a prepare with no room started a preparation")
	}
	// A create of the same template still may.
	waitFor(t, func() bool { return m.EnsureTeamTemplate(context.Background(), team, b, srcB) == nil })

	one := newTeamTemplateManager(t, rt, srv, 0)
	one.o.TeamTemplates.MaxTemplatesPerTeam = 1
	if state, err := one.PrewarmTeamTemplate(team, a, src); err != nil || state != PrewarmSkipped {
		t.Fatalf("a prepare for a team with one place = %q, %v; want skipped", state, err)
	}
}

// A prepare's refusal for room or a draining host is not answered to the creates after it; any other failure, and a
// create's own refusals, are, for teamTemplateFailureTTL.
func TestPrepareRefusalsForRoomAreNotKept(t *testing.T) {
	for _, c := range []struct {
		background bool
		err        error
		keep       bool
	}{
		{true, ErrTemplateCapacity, false},
		{true, ErrHostDraining, false},
		{true, fmt.Errorf("%w: no memory", ErrTemplateCapacity), false},
		{true, errors.New("boot failed"), true},
		{false, ErrTemplateCapacity, true},
		{false, errors.New("boot failed"), true},
	} {
		if got := keepFailure(&ttAttempt{background: c.background}, c.err); got != c.keep {
			t.Errorf("keepFailure(background %v, %v) = %v, want %v", c.background, c.err, got, c.keep)
		}
	}
}

// A create that must not wait for its team template's preparation (templateWaitMs) is answered template_preparing at
// once, rather than after TeamTemplatesConfig.Wait, and the preparation goes on.
func TestCreateThatMustNotWaitForItsTeamTemplate(t *testing.T) {
	tsrv, src, _ := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{},
		block: make(chan struct{})}
	m := newTeamTemplateManager(t, rt, tsrv, 0)
	m.o.TeamTemplates.Wait = 5 * time.Second
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	srv := httptest.NewServer((&Server{M: m, Tokens: v}).Handler())
	defer srv.Close()
	const team = "tq3k2a7bc5de9"
	tok := signToken(priv, Claims{Team: team, Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300, Carried: true})
	name := TeamTemplateName(team, src.SHA256)
	body, _ := json.Marshal(map[string]any{"template": name, "templateSource": src, "templateWaitMs": 1})
	req, _ := http.NewRequest("POST", srv.URL+"/v1/sandboxes", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	t0 := time.Now()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(out), "template_preparing") {
		t.Fatalf("create that must not wait = %d %s; want 503 template_preparing", res.StatusCode, out)
	}
	if took := time.Since(t0); took > 2*time.Second {
		t.Fatalf("create that must not wait took %s", took)
	}
	close(rt.block)
	waitFor(t, func() bool { _, ok := m.teamTemplate(name); return ok })
}

// A host reports the team templates it has ready, each with its team, for the controller to try those hosts first.
func TestReadyTeamTemplatesNameTheirTeams(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	m := newTeamTemplateManager(t, rt, srv, 0)
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	const one, two = "tq3k2a7bc5de9", "tz7m4p2qx6wa3"
	a, b := TeamTemplateName(one, src.SHA256), TeamTemplateName(two, srcB.SHA256)
	if got := m.ReadyTeamTemplates(); len(got) != 0 {
		t.Fatalf("ready before any = %+v", got)
	}
	waitFor(t, func() bool { return m.EnsureTeamTemplate(context.Background(), one, a, src) == nil })
	waitFor(t, func() bool { return m.EnsureTeamTemplate(context.Background(), two, b, srcB) == nil })
	got := map[string]string{}
	for _, r := range m.ReadyTeamTemplates() {
		got[r.Name] = r.Team
	}
	if len(got) != 2 || got[a] != one || got[b] != two {
		t.Fatalf("ready = %v; want %s of %s and %s of %s", got, a, one, b, two)
	}
}

// evictingTeamTemplateRuntime is a teamTemplateRuntime that deletes goldens (TeamTemplateEvicter).
type evictingTeamTemplateRuntime struct {
	*teamTemplateRuntime
	deleted []string
}

func (r *evictingTeamTemplateRuntime) DeleteTeamTemplate(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.made, name)
	r.deleted = append(r.deleted, name)
	return nil
}

func (r *evictingTeamTemplateRuntime) deletedNames() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.deleted...)
}

// At a team's limit, a prepare as a create (a build nobody may create from yet) takes the place of the team's least
// recently used golden only once that one has gone prepareAsCreateEvictIdle (an hour) without a create: one the team
// creates from every half hour stays, and the build is skipped here.
func TestAPrepareAsCreateEvictsOnlyAGoldenIdleAnHour(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &evictingTeamTemplateRuntime{teamTemplateRuntime: &teamTemplateRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}}
	m := newTeamTemplateManager(t, rt.teamTemplateRuntime, srv, 4)
	m.rt = rt
	m.o.TeamTemplates.MaxTemplatesPerTeam = 1
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	prevIdle := goldenEvictIdle
	defer func() { goldenEvictIdle = prevIdle }()
	goldenEvictIdle = 10 * time.Minute
	ctx := context.Background()
	const team = "tq3k2a7bc5de9"
	a, b := TeamTemplateName(team, src.SHA256), TeamTemplateName(team, srcB.SHA256)
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, a, src) == nil })
	lastUsed := func(ago time.Duration) {
		m.tt.mu.Lock()
		info := m.tt.ready[a]
		info.lastUsed = time.Now().Add(-ago)
		m.tt.ready[a] = info
		m.tt.mu.Unlock()
	}
	// Used half an hour ago: a create could evict it (past goldenEvictIdle), a build's prepare may not.
	lastUsed(30 * time.Minute)
	if state, err := m.PrepareTeamTemplateAsCreate(team, b, srcB); err != nil || state != PrewarmSkipped {
		t.Fatalf("a prepare as a create at the limit, the old one used 30 min ago = %q, %v; want skipped", state, err)
	}
	if got := rt.deletedNames(); len(got) != 0 {
		t.Fatalf("deleted %v for a build's prepare", got)
	}
	// Used over an hour ago: its place goes to the build's template.
	lastUsed(61 * time.Minute)
	if state, err := m.PrepareTeamTemplateAsCreate(team, b, srcB); err != nil || state == PrewarmSkipped {
		t.Fatalf("a prepare as a create at the limit, the old one used 61 min ago = %q, %v; want preparing or ready", state, err)
	}
	waitFor(t, func() bool { _, ok := m.teamTemplate(b); return ok })
	waitFor(t, func() bool { return len(rt.deletedNames()) == 1 })
}

// At a team's limit, a new template takes the place of its least recently used one that no sandbox here uses and no
// create used lately, so a team rebuilding its templates is not refused for the host's life (issue 746's caps). One in
// use, or used within goldenEvictIdle, stays, and the new one goes elsewhere as before.
func TestAnUnusedTeamTemplateMakesRoomForANewOneAtTheLimit(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &evictingTeamTemplateRuntime{teamTemplateRuntime: &teamTemplateRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}}
	m := newTeamTemplateManager(t, rt.teamTemplateRuntime, srv, 4)
	m.rt = rt
	m.o.TeamTemplates.MaxTemplatesPerTeam = 1
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	prevIdle := goldenEvictIdle
	defer func() { goldenEvictIdle = prevIdle }()
	ctx := context.Background()
	const team = "tq3k2a7bc5de9"
	a, b := TeamTemplateName(team, src.SHA256), TeamTemplateName(team, srcB.SHA256)
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, a, src) == nil })
	// Used lately: kept; the new one goes elsewhere.
	goldenEvictIdle = time.Hour
	if err := m.EnsureTeamTemplate(ctx, team, b, srcB); !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("past the limit with the old one used lately = %v, want ErrTemplateCapacity", err)
	}
	// A sandbox here was made from it (any state, local included): kept.
	goldenEvictIdle = 0
	m.mu.Lock()
	m.live["sbx-uses-a"] = &sandbox{id: "sbx-uses-a", template: a}
	m.mu.Unlock()
	if err := m.EnsureTeamTemplate(ctx, team, b, srcB); !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("past the limit with the old one in use = %v, want ErrTemplateCapacity", err)
	}
	if got := rt.deletedNames(); len(got) != 0 {
		t.Fatalf("deleted %v while in use or used lately", got)
	}
	// Unused and idle: evicted, and the new one is prepared in its place.
	m.mu.Lock()
	delete(m.live, "sbx-uses-a")
	m.mu.Unlock()
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, b, srcB) == nil })
	waitFor(t, func() bool { return len(rt.deletedNames()) == 1 })
	if got := rt.deletedNames(); got[0] != a {
		t.Fatalf("evicted %v, want %s", got, a)
	}
	if m.knows(a) || !m.knows(b) {
		t.Fatalf("knows a %v b %v; want the old one gone and the new one ready", m.knows(a), m.knows(b))
	}
	// The evicted one comes back on its next create, in the place of the other (now unused and idle).
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, a, src) == nil })
	waitFor(t, func() bool { return len(rt.deletedNames()) == 2 })
}

// An evicted golden's ready clones go back at its size: the places, memory and disk they hold are all given back, and
// it is invisible meanwhile (issue 923's review). A refill making one of it keeps it from being picked.
func TestEvictingATeamTemplateGivesBackItsReadyClones(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &evictingTeamTemplateRuntime{teamTemplateRuntime: &teamTemplateRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}}
	m := newTeamTemplateManager(t, rt.teamTemplateRuntime, srv, 4)
	m.rt = rt
	m.o.TeamTemplates.MaxTemplatesPerTeam = 1
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	prevIdle := goldenEvictIdle
	defer func() { goldenEvictIdle = prevIdle }()
	goldenEvictIdle = 0
	ctx := context.Background()
	const team = "tq3k2a7bc5de9"
	m.o.ReadyRecent = 1
	a, b := TeamTemplateName(team, src.SHA256), TeamTemplateName(team, srcB.SHA256)
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, a, src) == nil })
	// The team created from it lately (its sandbox gone since): the refill keeps one clone of it.
	m.mu.Lock()
	m.recent[teamTemplate{team: team, template: a}] = m.clock()
	m.mu.Unlock()
	m.refill(ctx)
	waitFor(t, func() bool { return m.Stats().Ready[a] == 1 })
	held := func() (count, mem, disk int) {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.count, m.memUsed, m.vmDiskMiB
	}
	if n, mem, _ := held(); n != 1 || mem != m.memOf(a) {
		t.Fatalf("one ready clone holds %d places, %d MiB; want 1 and %d", n, mem, m.memOf(a))
	}
	// A refill making a clone of it: kept.
	k := teamTemplate{team: team, template: a}
	m.mu.Lock()
	m.teamFilling[k]++
	m.mu.Unlock()
	if err := m.EnsureTeamTemplate(ctx, team, b, srcB); !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("past the limit while a refill makes a clone of the old one = %v, want ErrTemplateCapacity", err)
	}
	m.mu.Lock()
	m.teamFilling[k]--
	m.mu.Unlock()
	// Evicted: its clone ends at its size, and every place, MiB and disk MiB comes back.
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, b, srcB) == nil })
	waitFor(t, func() bool { return len(rt.deletedNames()) == 1 })
	if n, mem, disk := held(); n != 0 || mem != 0 || disk != 0 {
		t.Fatalf("after the eviction: %d places, %d MiB, %d disk MiB held; want none", n, mem, disk)
	}
	if m.Stats().Ready[a] != 0 || m.knows(a) {
		t.Fatalf("the evicted golden still has %d ready clones (known %v)", m.Stats().Ready[a], m.knows(a))
	}
	for _, r := range m.ReadyTeamTemplates() {
		if r.Name == a {
			t.Fatalf("the evicted golden is still reported ready")
		}
	}
}

// A prepare never evicts: at the limit it is skipped, and the golden it would replace stays.
func TestAPrepareNeverEvictsATeamTemplate(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &evictingTeamTemplateRuntime{teamTemplateRuntime: &teamTemplateRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}}
	m := newTeamTemplateManager(t, rt.teamTemplateRuntime, srv, 4)
	m.rt = rt
	m.o.TeamTemplates.MaxTemplatesPerTeam = 1
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	prevIdle := goldenEvictIdle
	defer func() { goldenEvictIdle = prevIdle }()
	goldenEvictIdle = 0
	ctx := context.Background()
	const team = "tq3k2a7bc5de9"
	a, b := TeamTemplateName(team, src.SHA256), TeamTemplateName(team, srcB.SHA256)
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, a, src) == nil })
	// At the team's limit a create of b would evict a (unused and idle). A prepare's own ensure (a queued one's retry,
	// past PrewarmTeamTemplate's first room check) is refused instead, and a stays.
	if got, err := m.PrewarmTeamTemplate(team, b, srcB); err != nil || got != PrewarmSkipped {
		t.Fatalf("prepare at the limit = %q, %v; want skipped", got, err)
	}
	if err := m.ensureTeamTemplate(ctx, team, b, srcB, true); !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("a prepare's ensure at the limit = %v, want ErrTemplateCapacity", err)
	}
	time.Sleep(50 * time.Millisecond)
	if got := rt.deletedNames(); len(got) != 0 || !m.knows(a) {
		t.Fatalf("a prepare evicted %v", got)
	}
}

// A ready clone the refill drops while its golden is evicted gives back what it holds even when the eviction forgets
// the golden first (issue 1005): the drop uses the room recorded when it began, never the size of a template the host
// no longer knows.
func TestARefillDropRacingAnEvictionGivesBackItsRoom(t *testing.T) {
	srv, src, _ := templateServer(t)
	rt := &evictingTeamTemplateRuntime{teamTemplateRuntime: &teamTemplateRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}}
	m := newTeamTemplateManager(t, rt.teamTemplateRuntime, srv, 4)
	m.rt = rt
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	ctx := context.Background()
	const team = "tq3k2a7bc5de9"
	m.o.ReadyRecent = 1
	a := TeamTemplateName(team, src.SHA256)
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, a, src) == nil })
	m.mu.Lock()
	m.recent[teamTemplate{team: team, template: a}] = m.clock()
	m.mu.Unlock()
	m.refill(ctx)
	waitFor(t, func() bool { return m.Stats().Ready[a] == 1 })
	// The order the review found: the golden is marked, a refill takes its clone as unwanted (readyOf is 0 now), the
	// eviction finds none, deletes the golden and forgets it, and only then does the refill's drop end.
	m.tt.mu.Lock()
	info := m.tt.ready[a]
	info.evicting = true
	m.tt.ready[a] = info
	m.tt.mu.Unlock()
	m.mu.Lock()
	victims := m.takeUnwantedTeamReadyLocked(map[teamTemplate]int{})
	m.mu.Unlock()
	if len(victims) != 1 {
		t.Fatalf("the refill took %d clones, want 1", len(victims))
	}
	m.evictTeamTemplate(team, a)
	if m.knows(a) {
		t.Fatal("the evicted golden is still known")
	}
	m.dropTeamReady(victims)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.count != 0 || m.memUsed != 0 || m.vmDiskMiB != 0 || m.memMoving != 0 || m.vcpuMoving != 0 ||
		m.diskRelieving != 0 || m.movingCount != 0 {
		t.Fatalf("held after the drop: count %d mem %d disk %d, moving mem %d vcpu %d disk %d count %d; want none",
			m.count, m.memUsed, m.vmDiskMiB, m.memMoving, m.vcpuMoving, m.diskRelieving, m.movingCount)
	}
}

// stuckRestoreRuntime is an evictingTeamTemplateRuntime whose restores, once stuck, never answer: a VMM that stopped
// answering its API mid-fill.
type stuckRestoreRuntime struct {
	*evictingTeamTemplateRuntime
	stuck atomic.Bool
}

func (r *stuckRestoreRuntime) RestoreFor(ctx context.Context, team, t, id string, fresh bool) (Clone, error) {
	if r.stuck.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return r.evictingTeamTemplateRuntime.RestoreFor(ctx, team, t, id, fresh)
}

// A ready-clone fill whose restore never answers ends at readyFillTimeout, so an eviction of its golden, which waits
// for every fill of it, finishes, and gives everything back (issue 1055).
func TestAStuckFillEndsSoAnEvictionOfItsGoldenFinishes(t *testing.T) {
	srv, src, _ := templateServer(t)
	inner := &evictingTeamTemplateRuntime{teamTemplateRuntime: &teamTemplateRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}}
	rt := &stuckRestoreRuntime{evictingTeamTemplateRuntime: inner}
	m := newTeamTemplateManager(t, inner.teamTemplateRuntime, srv, 4)
	m.rt = rt
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	prevFill := readyFillTimeout
	readyFillTimeout = 200 * time.Millisecond
	defer func() { readyFillTimeout = prevFill }()
	ctx := context.Background()
	const team = "tq3k2a7bc5de9"
	m.o.ReadyRecent = 1
	a := TeamTemplateName(team, src.SHA256)
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, a, src) == nil })
	k := teamTemplate{team: team, template: a}
	m.mu.Lock()
	m.recent[k] = m.clock()
	m.mu.Unlock()
	rt.stuck.Store(true)
	m.refill(ctx)
	m.mu.Lock()
	filling := m.teamFilling[k]
	m.mu.Unlock()
	if filling != 1 {
		t.Fatalf("fills of the golden = %d, want 1 (stuck)", filling)
	}
	m.tt.mu.Lock()
	info := m.tt.ready[a]
	info.evicting = true
	m.tt.ready[a] = info
	m.tt.mu.Unlock()
	done := make(chan struct{})
	go func() { m.evictTeamTemplate(team, a); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the eviction still waits for a fill that never answers")
	}
	if m.knows(a) || len(rt.deletedNames()) != 1 {
		t.Fatalf("after the eviction: known %v, deleted %v", m.knows(a), rt.deletedNames())
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.count != 0 || m.memUsed != 0 || m.vmDiskMiB != 0 || len(m.teamFilling) != 0 {
		t.Fatalf("held after the stuck fill ended: count %d mem %d disk %d filling %v; want none",
			m.count, m.memUsed, m.vmDiskMiB, m.teamFilling)
	}
}

// A team's prepare never holds its create back: a create starts its own golden beside a prepare of the team's, and a
// prepare waits behind a create of the team's rather than start beside it (the sized-template round: 6 of 15 creates
// met a host busy with a prepare of another of the team's templates and were refused).
func TestATeamsPrepareNeverHoldsItsCreateBack(t *testing.T) {
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	prevEvery := prewarmEvery
	prewarmEvery = 20 * time.Millisecond
	defer func() { prewarmEvery = prevEvery }()
	const team = "tq3k2a7bc5de9"
	ctx := context.Background()
	inflight := func(m *Manager, name string) bool {
		m.tt.mu.Lock()
		defer m.tt.mu.Unlock()
		_, ok := m.tt.inflight[name]
		return ok
	}
	for _, prepareFirst := range []bool{true, false} {
		srv, src, srcB := templateServer(t)
		rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{},
			block: make(chan struct{})}
		m := newTeamTemplateManager(t, rt, srv, 16)
		m.o.TeamTemplates.MaxTemplatesPerTeam = 8
		prep, create := TeamTemplateName(team, src.SHA256), TeamTemplateName(team, srcB.SHA256)
		if prepareFirst {
			if s, err := m.PrewarmTeamTemplate(team, prep, src); err != nil || s != PrewarmPreparing {
				t.Fatalf("prepare = %q, %v; want preparing", s, err)
			}
			waitFor(t, func() bool { return rt.inBoot.Load() == 1 }) // the prepare's golden boots
			if err := m.EnsureTeamTemplate(ctx, team, create, srcB); !errors.Is(err, ErrTemplatePreparing) {
				t.Fatalf("create beside the prepare = %v, want ErrTemplatePreparing (its own, running)", err)
			}
			if !inflight(m, create) {
				t.Fatal("the create waits behind the team's prepare instead of preparing its own golden")
			}
			// Its golden boots beside the prepare's, not after it.
			waitFor(t, func() bool { return rt.inBoot.Load() == 2 })
		} else {
			if err := m.EnsureTeamTemplate(ctx, team, create, srcB); !errors.Is(err, ErrTemplatePreparing) || !inflight(m, create) {
				t.Fatalf("create = %v (preparing %v), want its preparation running", err, inflight(m, create))
			}
			if s, err := m.PrewarmTeamTemplate(team, prep, src); err != nil || s != PrewarmPreparing {
				t.Fatalf("prepare behind a create = %q, %v; want preparing (queued)", s, err)
			}
			if inflight(m, prep) || rt.inBoot.Load() != 1 {
				t.Fatalf("a prepare started beside the team's create (%d boots)", rt.inBoot.Load())
			}
		}
		close(rt.block)
		waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, create, srcB) == nil })
		waitFor(t, func() bool { return m.knows(prep) })
	}
}

// A prepare that a create joined while it waited for its prepare slot is promoted (it starts at once, as a create's)
// and its golden still seeds the team's ready clone, as a prepare's does (issue 1205); a prepare already started is
// not promoted: it frees nothing, and stays a prepare.
func TestAPromotedPrepareStillSeedsItsReadyClone(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{},
		block: make(chan struct{})}
	m := newTeamTemplateManager(t, rt, srv, 16)
	m.tt.slot = make(chan struct{}, 2)
	m.tt.prepareSlot = make(chan struct{}, 1)
	m.o.TeamTemplates.MaxTemplatesPerTeam = 8
	m.o.ReadyRecent = 1
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	const teamA, teamB = "tq3k2a7bc5de9", "tz7m4p2qx6wa3"
	ctx := context.Background()
	a, y := TeamTemplateName(teamA, src.SHA256), TeamTemplateName(teamB, srcB.SHA256)
	if s, err := m.PrewarmTeamTemplate(teamA, a, src); err != nil || s != PrewarmPreparing {
		t.Fatalf("A's prepare = %q, %v", s, err)
	}
	waitFor(t, func() bool { return rt.inBoot.Load() == 1 })
	attempt := func(name string) *ttAttempt {
		m.tt.mu.Lock()
		defer m.tt.mu.Unlock()
		return m.tt.inflight[name]
	}
	// A's own create joins its booting prepare: no promotion (it has started).
	if err := m.EnsureTeamTemplate(ctx, teamA, a, src); !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("A's create = %v", err)
	}
	m.tt.mu.Lock()
	stillPrepare := m.tt.inflight[a].background
	m.tt.mu.Unlock()
	if !stillPrepare {
		t.Fatal("a create promoted a prepare that had already started")
	}
	// B's prepare waits for the prepare slot; B's create of the same template promotes it, and it boots at once.
	if s, err := m.PrewarmTeamTemplate(teamB, y, srcB); err != nil || s != PrewarmPreparing {
		t.Fatalf("B's prepare = %q, %v", s, err)
	}
	waitFor(t, func() bool { return attempt(y) != nil })
	if err := m.EnsureTeamTemplate(ctx, teamB, y, srcB); !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("B's create = %v", err)
	}
	waitFor(t, func() bool { return rt.inBoot.Load() == 2 })
	close(rt.block)
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, teamB, y, srcB) == nil })
	// The golden is ready before it seeds the ready clone (notePrewarmed runs after the attempt is done).
	waitFor(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		_, seeded := m.prewarmed[teamTemplate{team: teamB, template: y}]
		return seeded
	})
	waitFor(t, func() bool { return attempt(a) == nil })
}

// A create takes its slot in the step that registers its preparation (issue 1144): whoever sees it registered sees
// its slot taken, so a second create of its team never finds the slot free and then waits for it.
func TestACreateHoldsItsSlotFromTheStepItRegisters(t *testing.T) {
	for range 3 {
		m, src, srcB, booting, release := prepTestManager(t)
		const teamA, teamC = "tq3k2a7bc5de9", "ta2b3c4d5e6f7"
		if s, err := m.PrewarmShapedTemplate(teamA, TeamTemplateName(teamA, src.SHA256)+"~4c4096m", src); err != nil ||
			s != PrewarmPreparing {
			t.Fatalf("prepare = %q, %v", s, err)
		}
		waitFor(t, func() bool { return booting.Load() == 1 })
		c := TeamTemplateName(teamC, srcB.SHA256) + "~4c4096m"
		go func() {
			cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = m.EnsureShapedTemplate(cctx, teamC, c, &srcB)
		}()
		var held int
		var own bool
		waitFor(t, func() bool {
			m.tt.mu.Lock()
			defer m.tt.mu.Unlock()
			a, ok := m.tt.inflight[c]
			if !ok {
				return false
			}
			held, own = len(m.tt.shapedSlot), a.slotHeld
			return true
		})
		if !own || held != 2 {
			t.Fatalf("C's preparation was registered without its slot (its own %v, %d of 2 held): taken only after", own, held)
		}
		release()
	}
}
