package sbx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// On a fresh host with default slot capacities, background prepares run concurrently (3 unshaped, 2 shaped) while
// leaving 2 dedicated slots of each kind strictly reserved for live creates, and queued prepares wake immediately
// when an active prepare finishes instead of waiting prewarmEvery.
func TestPostRollPrewarmConcurrencyCreateHeadroomAndInstantWake(t *testing.T) {
	// Register outer cleanup BEFORE prepTestManager(t) so LIFO cleanup always restores the real installAgents last.
	t.Cleanup(func() { installAgentsFn = installAgents })
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }

	// 1. Unshaped: 3 background prepares boot concurrently, 4th waits for prepareSlot, while 2 live creates still boot
	//    immediately beside them on the 2 reserved create slots (total 5 concurrent boots).
	srv, srcA, srcB := templateServer(t)
	rt := &teamTemplateRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true),
		made:              map[string]string{},
		block:             make(chan struct{}),
	}
	var closeRT sync.Once
	t.Cleanup(func() { closeRT.Do(func() { close(rt.block) }) })
	m := newTeamTemplateManager(t, rt, srv, 16)
	m.o.TeamTemplates.MaxTemplatesPerTeam = 8
	const (
		teamA = "tq3k2a7bc5de9"
		teamB = "tz7m4p2qx6wa3"
		teamC = "ta2b3c4d5e6f7"
		teamD = "tb3c4d5e6f7a8"
	)
	for _, p := range []struct {
		team string
		src  TemplateSource
	}{
		{teamA, srcA},
		{teamA, srcB}, // same team: teamPrewarmSlots=3 allows up to 3 concurrent prewarms when no live create runs
		{teamB, srcA},
		{teamB, srcB}, // 4th background prepare: waits for prepareSlot (cap 3)
	} {
		s, err := m.PrewarmTeamTemplate(p.team, TeamTemplateName(p.team, p.src.SHA256), p.src)
		if err != nil || s != PrewarmPreparing {
			t.Fatalf("PrewarmTeamTemplate(%s) = %q, %v; want preparing", p.team, s, err)
		}
	}
	waitFor(t, func() bool { return rt.inBoot.Load() == prepareSlots })
	time.Sleep(40 * time.Millisecond)
	if got := rt.inBoot.Load(); got != prepareSlots {
		t.Fatalf("background unshaped boots = %d, want %d", got, prepareSlots)
	}
	// Two live creates from teams C and D must boot immediately beside the 3 background prepares.
	ctx := context.Background()
	for _, tm := range []string{teamC, teamD} {
		if err := m.EnsureTeamTemplate(ctx, tm, TeamTemplateName(tm, srcA.SHA256), srcA); !errors.Is(err, ErrTemplatePreparing) {
			t.Fatalf("live create(%s) = %v, want ErrTemplatePreparing", tm, err)
		}
	}
	waitFor(t, func() bool { return rt.inBoot.Load() == prepSlots })
	closeRT.Do(func() { close(rt.block) })
	waitFor(t, func() bool {
		m.tt.mu.Lock()
		defer m.tt.mu.Unlock()
		return len(m.tt.inflight) == 0 && len(m.tt.prewarm) == 0
	})
	if !m.knows(TeamTemplateName(teamB, srcB.SHA256)) {
		t.Fatal("queued 4th prewarm did not finish")
	}

	// 2. Instant wake on queued prewarm: even with prewarmEvery = 10s, a queued prewarm wakes within <2s once
	//    the active prepare finishes (notify channel captured before ensure avoids any missed-wakeup race).
	prevEvery := prewarmEvery
	prewarmEvery = 10 * time.Second
	t.Cleanup(func() { prewarmEvery = prevEvery })
	srv2, s1, s2 := templateServer(t)
	rt2 := &teamTemplateRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true),
		made:              map[string]string{},
		block:             make(chan struct{}),
	}
	var closeRT2 sync.Once
	t.Cleanup(func() { closeRT2.Do(func() { close(rt2.block) }) })
	m2 := newTeamTemplateManager(t, rt2, srv2, 16)
	m2.o.TeamTemplates.MaxTemplatesPerTeam = 8
	// Create a live create first so a prewarm of the same team queues behind it in m2.tt.prewarm.
	cName := TeamTemplateName(teamA, s1.SHA256)
	pName := TeamTemplateName(teamA, s2.SHA256)
	if err := m2.EnsureTeamTemplate(ctx, teamA, cName, s1); !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("live create = %v, want ErrTemplatePreparing", err)
	}
	waitFor(t, func() bool { return rt2.inBoot.Load() == 1 })
	if s, err := m2.PrewarmTeamTemplate(teamA, pName, s2); err != nil || s != PrewarmPreparing {
		t.Fatalf("queued prewarm = %q, %v; want preparing", s, err)
	}
	waitFor(t, func() bool {
		m2.tt.mu.Lock()
		defer m2.tt.mu.Unlock()
		_, q := m2.tt.prewarm[pName]
		return q
	})
	t0 := time.Now()
	closeRT2.Do(func() { close(rt2.block) })
	waitFor(t, func() bool {
		m2.tt.mu.Lock()
		defer m2.tt.mu.Unlock()
		return len(m2.tt.prewarm) == 0 && len(m2.tt.inflight) == 0
	})
	if !m2.knows(pName) {
		t.Fatal("queued prewarm did not finish")
	}
	if took := time.Since(t0); took > 2*time.Second {
		t.Fatalf("queued prewarm took %s (expected instant wake via notify, not prewarmEvery=10s)", took)
	}

	// 3. Shaped: 2 background prepares boot concurrently while leaving 2 dedicated shaped slots for live creates.
	m3, shA, shB, booting, release := prepTestManager(t)
	var done atomic.Bool
	defer func() {
		if !done.Load() {
			release()
		}
	}()
	for _, p := range []struct {
		team string
		src  TemplateSource
	}{
		{teamA, shA},
		{teamB, shB},
		{teamC, shA}, // 3rd shaped prepare waits behind shapedPrepareSlots=2
	} {
		s, err := m3.PrewarmShapedTemplate(p.team, TeamTemplateName(p.team, p.src.SHA256)+"~4c4096m", p.src)
		if err != nil || s != PrewarmPreparing {
			t.Fatalf("PrewarmShapedTemplate(%s) = %q, %v; want preparing", p.team, s, err)
		}
	}
	waitFor(t, func() bool { return booting.Load() == shapedPrepareSlots })
	time.Sleep(40 * time.Millisecond)
	if got := booting.Load(); got != shapedPrepareSlots {
		t.Fatalf("background shaped boots = %d, want %d", got, shapedPrepareSlots)
	}
	// Two live shaped creates boot immediately on the 2 reserved shaped create slots.
	for _, p := range []struct {
		team string
		src  TemplateSource
	}{
		{teamD, shA},
		{teamD, shB},
	} {
		if err := m3.EnsureShapedTemplate(ctx, p.team, TeamTemplateName(p.team, p.src.SHA256)+"~2c2048m", &p.src); !errors.Is(err, ErrTemplatePreparing) {
			t.Fatalf("live shaped create(%s) = %v, want ErrTemplatePreparing", p.team, err)
		}
	}
	waitFor(t, func() bool { return booting.Load() == shapedPrepSlots })
	done.Store(true)
	release()
}

func TestPreparingTeamTemplatesReportsInFlightAndNotifies(t *testing.T) {
	t.Cleanup(func() { installAgentsFn = installAgents })
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	ctx := context.Background()
	srv, s1, _ := templateServer(t)
	rt := &teamTemplateRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true),
		made:              map[string]string{},
		block:             make(chan struct{}),
	}
	var closeOnce sync.Once
	t.Cleanup(func() { closeOnce.Do(func() { close(rt.block) }) })
	m := newTeamTemplateManager(t, rt, srv, 16)
	var notified atomic.Int32
	m.OnReadyChanged(func() { notified.Add(1) })

	if got := m.PreparingTeamTemplates(); len(got) != 0 {
		t.Fatalf("initial PreparingTeamTemplates = %+v, want empty", got)
	}
	name := TeamTemplateName("team-a", s1.SHA256)
	if err := m.EnsureTeamTemplate(ctx, "team-a", name, s1); !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("EnsureTeamTemplate = %v, want ErrTemplatePreparing", err)
	}
	waitFor(t, func() bool { return rt.inBoot.Load() == 1 })
	if got := m.PreparingTeamTemplates(); len(got) != 1 || got[0] != (ReadyTeamTemplate{Name: name, Team: "team-a"}) {
		t.Fatalf("PreparingTeamTemplates while in flight = %+v, want [{Name:%s Team:team-a}]", got, name)
	}
	startCount := notified.Load()
	if startCount == 0 {
		t.Fatalf("expected OnReadyChanged to fire when team template prepare started")
	}
	closeOnce.Do(func() { close(rt.block) })
	waitFor(t, func() bool {
		return len(m.PreparingTeamTemplates()) == 0 && m.knows(name) && notified.Load() > startCount
	})
	if got := m.ReadyTeamTemplates(); len(got) != 1 || got[0].Name != name || got[0].Team != "team-a" {
		t.Fatalf("ReadyTeamTemplates after finish = %+v, want %s", got, name)
	}
}

func TestSingleTeamThreeConcurrentPrewarmsWithCreateHeadroom(t *testing.T) {
	t.Cleanup(func() { installAgentsFn = installAgents })
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }

	ra, rb, rc := []byte("ext4-a"), []byte("ext4-b"), []byte("ext4-c")
	za, zb, zc := zstdOf(t, ra), zstdOf(t, rb), zstdOf(t, rc)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/b":
			_, _ = w.Write(zb)
		case "/c":
			_, _ = w.Write(zc)
		default:
			_, _ = w.Write(za)
		}
	}))
	t.Cleanup(srv.Close)
	srcA := TemplateSource{URL: srv.URL + "/a", SHA256: sum(za), Size: int64(len(za)), Bytes: int64(len(ra))}
	srcB := TemplateSource{URL: srv.URL + "/b", SHA256: sum(zb), Size: int64(len(zb)), Bytes: int64(len(rb))}
	srcC := TemplateSource{URL: srv.URL + "/c", SHA256: sum(zc), Size: int64(len(zc)), Bytes: int64(len(rc))}
	rt := &teamTemplateRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true),
		made:              map[string]string{},
		block:             make(chan struct{}),
	}
	var closeOnce sync.Once
	t.Cleanup(func() { closeOnce.Do(func() { close(rt.block) }) })
	m := newTeamTemplateManager(t, rt, srv, 16)
	m.o.TeamTemplates.MaxTemplatesPerTeam = 8

	const teamA = "tq3k2a7bc5de9"
	const teamB = "tz7m4p2qx6wa3"
	for _, src := range []TemplateSource{srcA, srcB, srcC} {
		name := TeamTemplateName(teamA, src.SHA256)
		if s, err := m.PrewarmTeamTemplate(teamA, name, src); err != nil || s != PrewarmPreparing {
			t.Fatalf("PrewarmTeamTemplate(%s) = %q, %v; want preparing", name, s, err)
		}
	}
	// All 3 of one busy team's top templates boot concurrently on prepareSlots=3.
	waitFor(t, func() bool { return rt.inBoot.Load() == teamPrewarmSlots })
	// Two live creates still boot immediately on the 2 dedicated create slots (total 5 = prepSlots).
	ctx := context.Background()
	for _, tm := range []string{teamB, "ta2b3c4d5e6f7"} {
		if err := m.EnsureTeamTemplate(ctx, tm, TeamTemplateName(tm, srcA.SHA256), srcA); !errors.Is(err, ErrTemplatePreparing) {
			t.Fatalf("live create(%s) = %v, want ErrTemplatePreparing", tm, err)
		}
	}
	waitFor(t, func() bool { return rt.inBoot.Load() == prepSlots })
	closeOnce.Do(func() { close(rt.block) })
	waitFor(t, func() bool {
		m.tt.mu.Lock()
		defer m.tt.mu.Unlock()
		return len(m.tt.inflight) == 0 && len(m.tt.prewarm) == 0
	})
}
