package sbx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/hostlink"
)

type publicTestClone struct {
	*muxClone
	mu          sync.Mutex
	team        string
	unclaimed   bool
	claimedOnce atomic.Bool
	bindCount   atomic.Int32
	events      []string
	netCalls    []struct{ none, allowVPC bool }
	destroyed   atomic.Bool
	frozen      atomic.Bool
	id          string
}

func (c *publicTestClone) Team() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.team
}

func (c *publicTestClone) SetID(id string) {
	c.mu.Lock()
	c.id = id
	c.mu.Unlock()
}

func (c *publicTestClone) SetNetPolicy(none, allowVPC bool) error {
	c.mu.Lock()
	c.netCalls = append(c.netCalls, struct{ none, allowVPC bool }{none: none, allowVPC: allowVPC})
	c.events = append(c.events, fmt.Sprintf("net:%v:%v", none, allowVPC))
	c.mu.Unlock()
	return nil
}

func (c *publicTestClone) PauseFreezingClock(ctx context.Context) (bool, error) {
	c.frozen.Store(true)
	return true, c.muxClone.Pause(ctx)
}

func (c *publicTestClone) Resume(ctx context.Context) error {
	c.mu.Lock()
	c.events = append(c.events, "resume")
	c.mu.Unlock()
	return c.muxClone.Resume(ctx)
}

func (c *publicTestClone) Destroy() error {
	c.destroyed.Store(true)
	return c.muxClone.Destroy()
}

type publicTestRuntime struct {
	muxRuntime
	mu            sync.Mutex
	templates     []string
	failBindNext  atomic.Bool
	unclaimed     []*publicTestClone
	teamRestores  atomic.Int32
	boundByClone  map[*publicTestClone]string
	firstCreateOk map[string]bool
	blockUnclaim  chan struct{}
	unclaimHit    chan struct{}
}

func (r *publicTestRuntime) Templates() []string {
	if len(r.templates) > 0 {
		return r.templates
	}
	return []string{"default", "code-interpreter-v1"}
}

func (r *publicTestRuntime) Shared() bool { return true }

func (r *publicTestRuntime) NetPolicySupported() bool { return true }

func (r *publicTestRuntime) RestoreFor(ctx context.Context, team, tmpl, id string, _ bool) (Clone, error) {
	if !isSandboxTeam(team) {
		return nil, ErrBadTeam
	}
	r.teamRestores.Add(1)
	c, err := r.muxRuntime.Restore(ctx, tmpl, id)
	if err != nil {
		return nil, err
	}
	return &publicTestClone{muxClone: c.(*muxClone), team: team, id: id}, nil
}

func (r *publicTestRuntime) RestoreUnclaimed(ctx context.Context, tmpl, id string) (Clone, error) {
	if tmpl == "" || IsTeamTemplateName(tmpl) || isShapedTeamTemplate(tmpl) {
		return nil, fmt.Errorf("refusing non-public template %q", tmpl)
	}
	if r.unclaimHit != nil {
		select {
		case r.unclaimHit <- struct{}{}:
		default:
		}
	}
	if r.blockUnclaim != nil {
		select {
		case <-r.blockUnclaim:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c, err := r.muxRuntime.Restore(ctx, tmpl, id)
	if err != nil {
		return nil, err
	}
	pc := &publicTestClone{muxClone: c.(*muxClone), unclaimed: true, id: id}
	r.mu.Lock()
	r.unclaimed = append(r.unclaimed, pc)
	r.mu.Unlock()
	return pc, nil
}

func (r *publicTestRuntime) BindCloneTeam(c Clone, team, finalID string) error {
	pc, ok := c.(*publicTestClone)
	if !ok {
		return errors.New("expected publicTestClone")
	}
	if !pc.claimedOnce.CompareAndSwap(false, true) {
		return fmt.Errorf("double claim on clone %s", pc.id)
	}
	if r.failBindNext.Swap(false) {
		return errors.New("injected bind failure")
	}
	pc.bindCount.Add(1)
	pc.mu.Lock()
	pc.unclaimed = false
	pc.team = team
	pc.id = finalID
	pc.events = append(pc.events, "bind:"+team+":"+finalID)
	pc.mu.Unlock()
	r.mu.Lock()
	if r.boundByClone == nil {
		r.boundByClone = map[*publicTestClone]string{}
	}
	r.boundByClone[pc] = team
	r.mu.Unlock()
	return nil
}

func startPublicTestManager(t *testing.T, rt *publicTestRuntime, o Options) (*Manager, context.CancelFunc) {
	return startPublicTestManagerClock(t, rt, o, nil)
}

func startPublicTestManagerClock(t *testing.T, rt *publicTestRuntime, o Options, clock func() time.Time) (*Manager, context.CancelFunc) {
	t.Helper()
	// Allocate a TempDir before registering cleanup so TempDir removal runs AFTER refills drain (LIFO cleanups).
	_ = t.TempDir()
	m := New(rt, o, "h-pub")
	if clock != nil {
		m.now = clock
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		waitCond(t, 3*time.Second, "all refills finished", func() bool {
			m.mu.Lock()
			defer m.mu.Unlock()
			return m.fillingAll() == 0 && m.movingCount == 0
		})
	})
	return m, cancel
}

func waitCond(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestPublicReadyTwoTeamsSequentialAndNetPolicyOrder(t *testing.T) {
	rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
	m, _ := startPublicTestManager(t, rt, Options{
		Max:         16,
		Ready:       map[string]int{"code-interpreter-v1": 1},
		ReadyRecent: 0,
		Sizes:       map[string]Size{"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048}},
	})
	if !m.SupportsPublicReady() {
		t.Fatal("SupportsPublicReady() = false, want true")
	}
	applied, _ := m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 2}, 4)
	if applied["code-interpreter-v1"] != 2 {
		t.Fatalf("applied = %v, want 2", applied)
	}
	waitCond(t, 3*time.Second, "2 public ready clones", func() bool {
		for _, p := range m.ReadyPublicTemplates() {
			if p.Name == "code-interpreter-v1" && p.Ready == 2 {
				return true
			}
		}
		return false
	})

	// Team A claims first (open internet): SetNetPolicy(false, false) MUST be called after bind and before resume.
	crA, _, err := m.CreateWithOptions(context.Background(), Owner{Team: "team-alpha", Session: "s1"}, "code-interpreter-v1", false, CreateOptions{})
	if err != nil {
		t.Fatalf("Team A create failed: %v", err)
	}
	if crA.From != "ready" {
		t.Fatalf("Team A From = %q, want ready", crA.From)
	}
	// Team B claims second (NetNone=true): SetNetPolicy(true, false) MUST keep slot closed.
	crB, _, err := m.CreateWithOptions(context.Background(), Owner{Team: "team-bravo", Session: "s2"}, "code-interpreter-v1", false, CreateOptions{NetNone: true})
	if err != nil {
		t.Fatalf("Team B create failed: %v", err)
	}
	if crB.From != "ready" {
		t.Fatalf("Team B From = %q, want ready", crB.From)
	}
	if crA.ID == crB.ID {
		t.Fatalf("Team A and Team B received same sandbox ID %q", crA.ID)
	}
	if rt.teamRestores.Load() != 0 {
		t.Fatalf("expected 0 cold RestoreFor calls, got %d", rt.teamRestores.Load())
	}

	rt.mu.Lock()
	clones := append([]*publicTestClone(nil), rt.unclaimed...)
	rt.mu.Unlock()
	seenA, seenB := false, false
	for _, pc := range clones {
		if pc.bindCount.Load() > 1 {
			t.Fatalf("clone %s bound %d times (double-claim!)", pc.id, pc.bindCount.Load())
		}
		pc.mu.Lock()
		team := pc.team
		evs := append([]string(nil), pc.events...)
		netCalls := append([]struct{ none, allowVPC bool }(nil), pc.netCalls...)
		pc.mu.Unlock()
		switch team {
		case "team-alpha":
			seenA = true
			if len(netCalls) != 1 || netCalls[0].none || netCalls[0].allowVPC {
				t.Fatalf("Team A netCalls = %+v, want [{false false}]", netCalls)
			}
			if len(evs) < 3 || evs[0] != "bind:team-alpha:"+crA.ID || evs[1] != "net:false:false" || evs[2] != "resume" {
				t.Fatalf("Team A event order = %v, want bind -> net -> resume", evs)
			}
		case "team-bravo":
			seenB = true
			if len(netCalls) != 1 || !netCalls[0].none || netCalls[0].allowVPC {
				t.Fatalf("Team B netCalls = %+v, want [{true false}]", netCalls)
			}
			if len(evs) < 3 || evs[0] != "bind:team-bravo:"+crB.ID || evs[1] != "net:true:false" || evs[2] != "resume" {
				t.Fatalf("Team B event order = %v, want bind -> net -> resume", evs)
			}
		}
	}
	if !seenA || !seenB {
		t.Fatalf("expected both teams bound to distinct public clones (seenA=%v, seenB=%v)", seenA, seenB)
	}
	// Guard check: popReadyForLocked with empty team MUST refuse to pop a public clone with fromPublic=false.
	m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 1}, 2)
	waitCond(t, 3*time.Second, "1 public clone refilled", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[teamTemplate{team: "", template: "code-interpreter-v1"}]) >= 1
	})
	m.mu.Lock()
	cEmpty, fromPubEmpty := m.popReadyForLocked("", "code-interpreter-v1")
	m.mu.Unlock()
	if cEmpty != nil || fromPubEmpty {
		t.Fatalf("popReadyForLocked(\"\", ...) = (%v, %v), want (nil, false)", cEmpty, fromPubEmpty)
	}
}

func TestPublicReadyConcurrentClaimsNoDoubleClaim(t *testing.T) {
	rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
	m, _ := startPublicTestManager(t, rt, Options{
		Max:         32,
		Ready:       map[string]int{"code-interpreter-v1": 1},
		ReadyRecent: 0, // public pool works even when per-team ReadyRecent is 0
		Sizes:       map[string]Size{"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048}},
	})
	m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 2}, 4)
	waitCond(t, 3*time.Second, "2 public clones ready", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[teamTemplate{team: "", template: "code-interpreter-v1"}]) == 2
	})

	teams := []string{"team-1", "team-2", "team-3", "team-4", "team-5", "team-6", "team-7", "team-8"}
	var wg sync.WaitGroup
	var readyHits atomic.Int32
	errs := make(chan error, len(teams))
	ids := sync.Map{}
	for _, tm := range teams {
		wg.Add(1)
		go func(team string) {
			defer wg.Done()
			cr, _, err := m.CreateWithOptions(context.Background(), Owner{Team: team, Session: "s"}, "code-interpreter-v1", false, CreateOptions{})
			if err != nil {
				errs <- err
				return
			}
			if _, dup := ids.LoadOrStore(cr.ID, team); dup {
				errs <- fmt.Errorf("duplicate sandbox ID %s", cr.ID)
				return
			}
			if cr.From == "ready" {
				readyHits.Add(1)
			}
		}(tm)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent create error: %v", err)
	}
	if readyHits.Load() < 2 {
		t.Fatalf("readyHits = %d, want at least 2", readyHits.Load())
	}
	rt.mu.Lock()
	for _, pc := range rt.unclaimed {
		if n := pc.bindCount.Load(); n > 1 {
			t.Fatalf("clone %s bound %d times (double claim)", pc.id, n)
		}
	}
	rt.mu.Unlock()
}

func TestPublicReadyBindFailureDestroysCloneAndNeverReturnsToPool(t *testing.T) {
	rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
	m, _ := startPublicTestManager(t, rt, Options{
		Max:         16,
		Ready:       map[string]int{"code-interpreter-v1": 1},
		ReadyRecent: 0,
		Sizes:       map[string]Size{"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048}},
	})
	m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 1}, 2)
	waitCond(t, 3*time.Second, "1 public clone ready", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[teamTemplate{team: "", template: "code-interpreter-v1"}]) == 1
	})
	m.mu.Lock()
	poisoned := m.teamReady[teamTemplate{team: "", template: "code-interpreter-v1"}][0].(*publicTestClone)
	m.mu.Unlock()

	rt.failBindNext.Store(true)
	if _, _, err := m.CreateWithOptions(context.Background(), Owner{Team: "team-a", Session: "s1"}, "code-interpreter-v1", false, CreateOptions{}); err == nil {
		t.Fatal("expected create error on BindCloneTeam failure, got nil")
	}
	if !poisoned.destroyed.Load() {
		t.Fatal("failed public clone was NOT destroyed")
	}
	m.mu.Lock()
	for _, c := range m.teamReady[teamTemplate{team: "", template: "code-interpreter-v1"}] {
		if c == poisoned {
			m.mu.Unlock()
			t.Fatal("failed public clone was returned to the pool!")
		}
	}
	m.mu.Unlock()
}

func TestPublicReadyRejectsPrivateTemplatesAndKillSwitchDrainsImmediately(t *testing.T) {
	rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 32, MemMiB: 65536}})
	m, _ := startPublicTestManager(t, rt, Options{
		Max:         16,
		Budget:      budget,
		Ready:       map[string]int{"code-interpreter-v1": 1, "default": 1},
		ReadyRecent: 0,
		Sizes: map[string]Size{
			"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048},
			"default":             {VCPUs: 2, MemMiB: 2048},
		},
	})
	privateTpl := "u11111111111111111111111111111111"
	shapedPrivate := privateTpl + "~2c2048m"
	applied, _ := m.SetPublicReadyTargets(map[string]int{
		"code-interpreter-v1": 2,
		privateTpl:            3,
		shapedPrivate:         2,
	}, 4)
	if applied[privateTpl] != 0 || applied[shapedPrivate] != 0 {
		t.Fatalf("private templates must be rejected, got applied=%v", applied)
	}
	if applied["code-interpreter-v1"] != 2 {
		t.Fatalf("code-interpreter-v1 applied=%d, want 2", applied["code-interpreter-v1"])
	}
	waitCond(t, 3*time.Second, "2 public clones ready", func() bool {
		return len(m.ReadyPublicTemplates()) == 1 && m.ReadyPublicTemplates()[0].Ready == 2
	})
	// DroppableReadyCapacity must report public ready clones so autoscaler sees 0 vCPU loss.
	cap := m.DroppableReadyCapacity()
	if cap.ReadyVCPUs != 4 || cap.ReadyMemMiB < 4096 {
		t.Fatalf("DroppableReadyCapacity() = %+v, want ReadyVCPUs=4 ReadyMemMiB>=4096", cap)
	}

	// Kill switch off: empty targets map drains idle public clones immediately.
	applied2, _ := m.SetPublicReadyTargets(map[string]int{}, 4)
	if len(applied2) != 0 {
		t.Fatalf("kill switch off applied = %v, want empty", applied2)
	}
	waitCond(t, 3*time.Second, "public ready pool drained", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[teamTemplate{team: "", template: "code-interpreter-v1"}]) == 0 && m.count == 0
	})
}

func TestPublicReadyInFlightRefillDroppedAfterKillSwitchOff(t *testing.T) {
	rt := &publicTestRuntime{
		muxRuntime:   muxRuntime{t: t},
		blockUnclaim: make(chan struct{}),
		unclaimHit:   make(chan struct{}, 4),
	}
	m, _ := startPublicTestManager(t, rt, Options{
		Max:         8,
		Ready:       map[string]int{"code-interpreter-v1": 1},
		ReadyRecent: 0,
		Sizes:       map[string]Size{"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048}},
	})
	m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 1}, 2)
	select {
	case <-rt.unclaimHit:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight public refill to start")
	}
	// Flip kill switch OFF while refill is still in flight.
	m.SetPublicReadyTargets(map[string]int{}, 2)
	close(rt.blockUnclaim)
	waitCond(t, 3*time.Second, "in-flight refill dropped without publishing", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.fillingAll() == 0 && m.movingCount == 0 && m.count == 0
	})
	if len(m.ReadyPublicTemplates()) != 0 {
		t.Fatalf("ReadyPublicTemplates() = %v, want empty after kill-switch drain", m.ReadyPublicTemplates())
	}
	rt.mu.Lock()
	for _, pc := range rt.unclaimed {
		if !pc.destroyed.Load() {
			rt.mu.Unlock()
			t.Fatal("in-flight public clone finished after kill switch off but was NOT destroyed")
		}
	}
	rt.mu.Unlock()
}

func TestPublicReadyEvictedBeforeTeamReadyAndCappedAt25PctFreeVCPUs(t *testing.T) {
	rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 16, MemMiB: 32768}})
	m := New(rt, Options{
		Max:         16,
		Budget:      budget,
		Ready:       map[string]int{"code-interpreter-v1": 1, "default": 1},
		ReadyRecent: 1,
		Sizes: map[string]Size{
			"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048},
			"default":             {VCPUs: 2, MemMiB: 2048},
		},
	}, "h-cap")
	// 16 free vCPUs -> 25% = 4 vCPUs -> at most 2 × 2-vCPU public clones even if controller asks for 6.
	m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 6}, 10)
	m.mu.Lock()
	targets := m.teamReadyTargetsLocked([]string{"code-interpreter-v1", "default"}, time.Now())
	m.mu.Unlock()
	gotPub := 0
	for _, tg := range targets {
		if tg.key.team == "" && tg.key.template == "code-interpreter-v1" {
			gotPub = tg.n
		}
	}
	if gotPub != 2 {
		t.Fatalf("public target under 16 free vCPUs = %d, want 2 (25%% cap = 4 vCPUs)", gotPub)
	}

	// Verify dropReadyFor evicts spare public clones (> 1) of a protected public template BEFORE teamReady clones,
	// and evicts the sole public clone before teamReady clones for an unrelated create.
	pub1, _ := rt.RestoreUnclaimed(context.Background(), "code-interpreter-v1", "p1")
	pub2, _ := rt.RestoreUnclaimed(context.Background(), "code-interpreter-v1", "p2")
	teamClone, _ := rt.RestoreFor(context.Background(), "team-a", "default", "t1", false)
	for _, tpl := range []string{"code-interpreter-v1", "code-interpreter-v1", "default"} {
		budget.Charge(capacity.ClassSandbox, m.readyRes(tpl))
	}
	m.mu.Lock()
	m.teamReady[teamTemplate{team: "", template: "code-interpreter-v1"}] = []Clone{pub1, pub2}
	m.teamReady[teamTemplate{team: "team-a", template: "default"}] = []Clone{teamClone}
	m.addVM("code-interpreter-v1", 2)
	m.addVM("default", 1)
	m.mu.Unlock()
	// startReady for code-interpreter-v1 protects 1 public clone, so it MUST drop spare pub2 before touching teamClone.
	if !m.dropReadyFor(start{kind: startReady, team: "team-b", t: "code-interpreter-v1"}) {
		t.Fatal("dropReadyFor(startReady) returned false")
	}
	if !pub2.(*publicTestClone).destroyed.Load() {
		t.Fatal("expected spare public clone pub2 to be evicted before teamReady clone")
	}
	if teamClone.(*publicTestClone).destroyed.Load() || pub1.(*publicTestClone).destroyed.Load() {
		t.Fatal("expected teamReady clone and sole protected public clone to survive spare eviction")
	}
	// startCreate for default MUST evict remaining public clone pub1 before teamClone.
	if !m.dropReadyFor(start{kind: startCreate, team: "team-b", t: "default"}) {
		t.Fatal("dropReadyFor(startCreate) returned false")
	}
	if !pub1.(*publicTestClone).destroyed.Load() {
		t.Fatal("expected remaining public clone pub1 to be evicted before teamReady clone")
	}
	if teamClone.(*publicTestClone).destroyed.Load() {
		t.Fatal("teamReady clone should NOT have been evicted while public clone existed")
	}
}

func TestPublicReadyEndpointAuthAndHostlinkPath(t *testing.T) {
	if !hostlink.PathOK("/v1/public-ready") {
		t.Fatal("hostlink.PathOK(/v1/public-ready) = false, want true")
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	v.SetJailed(true)
	rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
	m := New(rt, Options{
		Max:          8,
		AllowedTeams: []string{"team-a"},
		Ready:        map[string]int{"code-interpreter-v1": 1},
		Sizes:        map[string]Size{"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048}},
	}, "h-srv")
	srv := &Server{M: m, Tokens: v}
	h := srv.Handler()

	sign := func(c Claims) string {
		b, _ := json.Marshal(c)
		payload := "v2." + base64.RawURLEncoding.EncodeToString(b)
		return payload + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(payload)))
	}
	exp := time.Now().Add(2 * time.Minute).Unix()
	body := []byte(`{"targets":{"code-interpreter-v1":2},"maxPerHost":4}`)

	// 1. Direct (non-carried) token MUST be refused with 403.
	req := httptest.NewRequest(http.MethodPost, "/v1/public-ready", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+sign(Claims{Team: "team-a", Session: "s1", Scope: "sandbox", Exp: exp, Jailed: true}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-carried status = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}

	// 2. Valid EdgeDirect dataplane token MUST be refused with 403 (never allowed on /v1/public-ready).
	v.SetPolicyState(false, nil, 1, time.Now())
	req = httptest.NewRequest(http.MethodPost, "/v1/public-ready", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+sign(Claims{
		Team: "team-a", Session: "s1", Scope: "dataplane", Exp: exp, Jailed: true, EdgeDirect: true,
		Scopes: []string{"read"}, Sandboxes: &SandboxScope{Kind: "list", IDs: []string{"sbx-1"}}, TokenKid: "kid-1",
	}))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("edgeDirect status = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}

	// 3. Controller carried token for team "public-ready" (matching controller contract) MUST succeed with 200 even
	// when AllowedTeams is non-empty.
	req = httptest.NewRequest(http.MethodPost, "/v1/public-ready", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+sign(Claims{Team: "public-ready", Session: "s1", Scope: "sandbox", Exp: exp, Jailed: true, Carried: true}))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("carried status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	var resp struct {
		Targets map[string]int `json:"targets"`
		Ready   map[string]int `json:"ready"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Targets["code-interpreter-v1"] != 2 {
		t.Fatalf("resp.Targets = %v, want code-interpreter-v1=2", resp.Targets)
	}
}

// Reproduces prod host h-1b0bafc8646a: 32-vCPU host with 1 live 2-vCPU box (30 free sandbox vCPUs) and 34 prewarmed u*
// team templates (5x4c shaped, 4x2c shaped, 25x2c unshaped = 78 vCPU speculative demand) filling all 30 free vCPUs so
// Budget.Headroom(ClassSandbox) == 0. Public target 4 must budget from non-pinned sandbox room, evict speculative
// prewarms (rank 5), fill all 4 clones without livelock, and serve plain-team creates from ready without touching the
// live box.
func TestPublicReadyFillsByEvictingSpeculativePrewarmsOnFull32VCPUHost(t *testing.T) {
	rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 32, MemMiB: 65536}})
	now := time.Now()
	m, _ := startPublicTestManagerClock(t, rt, Options{
		Max:               32,
		Budget:            budget,
		MemCapMiB:         65536,
		Ready:             map[string]int{"code-interpreter-v1": 1, "default": 1},
		ReadyRecent:       1,
		ReadyRecentFor:    10 * time.Minute,
		ReadyRecentTeams:  32,
		ReadyPrewarmedFor: 2 * time.Hour,
		TeamTemplates:     &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
		Shapes:            &ShapesConfig{Max: Size{VCPUs: 4, MemMiB: 4096}},
		Sizes: map[string]Size{
			"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048},
			"default":             {VCPUs: 2, MemMiB: 2048},
		},
	}, func() time.Time { return now })
	ctx := context.Background()

	// 1 live 2-vCPU box (2 vCPU used -> 30 free sandbox vCPUs).
	liveOwner := Owner{Team: "team-live", Session: "s-live"}
	live, err := m.Create(ctx, liveOwner, "default", false)
	if err != nil {
		t.Fatalf("live create: %v", err)
	}
	defer func() { _ = m.Destroy(liveOwner, live.ID) }()
	// Clear team-live from m.recent so only the live box + 34 speculative u* templates occupy the host, matching
	// h-1b0bafc8646a's 30 free sandbox vCPUs filled by speculative prewarms.
	m.mu.Lock()
	delete(m.recent, teamTemplate{team: "team-live", template: "default"})
	delete(m.recentCreates, teamTemplate{team: "team-live", template: "default"})
	m.mu.Unlock()

	// Seed 34 prewarmed u* templates: 5x4c shaped, 4x2c shaped, 25x2c unshaped (78 vCPU total demand).
	const specTeam = "team-spec"
	m.tt.mu.Lock()
	var specNames []string
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("u%032x~4c4096m", i+1)
		m.tt.ready[name] = teamTemplateInfo{team: specTeam, size: Size{VCPUs: 4, MemMiB: 4096}, diskMiB: 1024, lastUsed: now}
		specNames = append(specNames, name)
	}
	for i := 0; i < 4; i++ {
		name := fmt.Sprintf("u%032x~2c2048m", i+10)
		m.tt.ready[name] = teamTemplateInfo{team: specTeam, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
		specNames = append(specNames, name)
	}
	for i := 0; i < 25; i++ {
		name := fmt.Sprintf("u%032x", i+20)
		m.tt.ready[name] = teamTemplateInfo{team: specTeam, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
		specNames = append(specNames, name)
	}
	m.tt.mu.Unlock()
	for _, name := range specNames {
		m.notePrewarmed(specTeam, name)
	}

	// Wait until speculative prewarms finish filling and completely exhaust Budget.Headroom(ClassSandbox) (0 vCPU left).
	waitFor(t, func() bool {
		head, _ := budget.Headroom(capacity.ClassSandbox)
		return head.VCPUs == 0 && m.Memory().FreeVCPUs == 30
	})

	// Controller sets public target 4 for code-interpreter-v1: must evict speculative prewarms and fill all 4 clones.
	m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 4}, 4)
	pubReady := func() int {
		for _, r := range m.ReadyPublicTemplates() {
			if r.Name == "code-interpreter-v1" {
				return r.Ready
			}
		}
		return 0
	}
	waitFor(t, func() bool { return pubReady() == 4 })

	// Repeated pokes must remain stable at 4 public clones (zero allocate-evict livelock).
	for i := 0; i < 5; i++ {
		m.poke()
		time.Sleep(15 * time.Millisecond)
	}
	if got := pubReady(); got != 4 {
		t.Fatalf("public ready after stability pokes = %d, want 4", got)
	}
	if _, err := m.get(liveOwner, live.ID); err != nil {
		t.Fatalf("live sandbox disturbed during public refill: %v", err)
	}

	// Plain-team create claims from the public ready pool without polluting m.recent and refills back to 4.
	plainOwner := Owner{Team: "team-plain", Session: "s-plain"}
	sb, err := m.Create(ctx, plainOwner, "code-interpreter-v1", false)
	if err != nil {
		t.Fatalf("plain create: %v", err)
	}
	if sb.From != "ready" {
		t.Fatalf("plain create from = %q, want ready", sb.From)
	}
	_ = m.Destroy(plainOwner, sb.ID)
	m.poke()
	waitFor(t, func() bool { return pubReady() == 4 })
}

// Verifies that public ready budgeting subtracts true pinned floors (both readyTierPinned and recently-active pinned
// templates), evicts only speculative prewarms, and never evicts pinned clones or live boxes when pinned demand grows.
func TestPublicReadyRespectsPinnedFloorsAndNeverEvictsPinnedOrLive(t *testing.T) {
	rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 32, MemMiB: 65536}})
	now := time.Now()
	m, _ := startPublicTestManagerClock(t, rt, Options{
		Max:               32,
		Budget:            budget,
		MemCapMiB:         65536,
		Ready:             map[string]int{"code-interpreter-v1": 1, "default": 1},
		ReadyRecent:       1,
		ReadyRecentFor:    10 * time.Minute,
		ReadyRecentTeams:  32,
		ReadyPrewarmedFor: 2 * time.Hour,
		TeamTemplates:     &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
		Sizes: map[string]Size{
			"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048},
			"default":             {VCPUs: 2, MemMiB: 2048},
		},
	}, func() time.Time { return now })
	ctx := context.Background()

	// 1 live 2-vCPU box -> 30 free sandbox vCPUs.
	liveOwner := Owner{Team: "team-live", Session: "s-live"}
	live, err := m.Create(ctx, liveOwner, "default", false)
	if err != nil {
		t.Fatalf("live create: %v", err)
	}
	defer func() { _ = m.Destroy(liveOwner, live.ID) }()
	m.mu.Lock()
	delete(m.recent, teamTemplate{team: "team-live", template: "default"})
	delete(m.recentCreates, teamTemplate{team: "team-live", template: "default"})
	m.mu.Unlock()

	const pinTeam = "team-blink"
	const specTeam = "team-spec"
	var pinNames, specNames []string
	m.tt.mu.Lock()
	for i := 0; i < 8; i++ {
		name := fmt.Sprintf("u%032x", 0x100+i)
		m.tt.ready[name] = teamTemplateInfo{team: pinTeam, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
		pinNames = append(pinNames, name)
	}
	for i := 0; i < 20; i++ {
		name := fmt.Sprintf("u%032x", 0x200+i)
		m.tt.ready[name] = teamTemplateInfo{team: specTeam, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
		specNames = append(specNames, name)
	}
	m.tt.mu.Unlock()

	// Pin 5 templates at readyTarget=2 (10 clones = 20 vCPUs), leaving 10 non-pinned free vCPUs filled by speculative.
	for i := 0; i < 5; i++ {
		m.SetPrewarmReadyTarget(pinTeam, pinNames[i], 2)
	}
	// Mark pinNames[0] also recently active so pinnedReadyVCPUsLocked covers readyTierActive pinned entries too.
	m.mu.Lock()
	m.recent[teamTemplate{team: pinTeam, template: pinNames[0]}] = now
	m.mu.Unlock()
	for _, name := range specNames {
		m.notePrewarmed(specTeam, name)
	}

	pinnedTotal := func() int {
		n := 0
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == pinTeam {
				n += r.Ready
			}
		}
		return n
	}
	pubReady := func() int {
		for _, r := range m.ReadyPublicTemplates() {
			if r.Name == "code-interpreter-v1" {
				return r.Ready
			}
		}
		return 0
	}
	waitFor(t, func() bool {
		head, _ := budget.Headroom(capacity.ClassSandbox)
		return pinnedTotal() == 10 && head.VCPUs == 0
	})

	// 30 free vCPU - 20 pinned = 10 non-pinned room >= 8 (25% cap) -> public fills all 4 clones, all 10 pinned stay intact.
	m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 4}, 4)
	waitFor(t, func() bool { return pubReady() == 4 && pinnedTotal() == 10 })

	// Pin 2 more templates (14 pinned clones = 28 vCPUs -> only 2 non-pinned free vCPUs left): public scales down to 1,
	// all 14 pinned clones fill, zero livelock.
	m.SetPrewarmReadyTarget(pinTeam, pinNames[5], 2)
	m.SetPrewarmReadyTarget(pinTeam, pinNames[6], 2)
	waitFor(t, func() bool { return pinnedTotal() == 14 && pubReady() == 1 })
	for i := 0; i < 4; i++ {
		m.poke()
		time.Sleep(15 * time.Millisecond)
	}
	if gotPin, gotPub := pinnedTotal(), pubReady(); gotPin != 14 || gotPub != 1 {
		t.Fatalf("after pin growth: pinned=%d public=%d, want 14, 1", gotPin, gotPub)
	}

	// Pin 1 more template (15 clones = 30 vCPUs = 100% of free room): public drops to 0, pinned reaches 15, live intact.
	m.SetPrewarmReadyTarget(pinTeam, pinNames[7], 1) // 1 is speculative, test pinned=2 clamped to 15th slot
	m.SetPrewarmReadyTarget(pinTeam, pinNames[7], 2)
	waitFor(t, func() bool { return pinnedTotal() == 15 && pubReady() == 0 })
	if _, err := m.get(liveOwner, live.ID); err != nil {
		t.Fatalf("live sandbox disturbed: %v", err)
	}
}

// Regression tests for Codex review findings on PR #2364:
// 1. P1: higher-priority larger public target evicting a lower-priority smaller public clone must not livelock.
// 2. P2: breadth-first shaped pin accounting must not over-reserve unreachable level-2 shaped pins.
// 3. P2: readyDroppingVCPUs must clear before Budget.Release so OnFree callbacks never double-count released vCPUs.
// 4. P2: in-flight public refill must revalidate against effective budgeted target after pinned demand grows.
func TestPublicReadyMultiTemplateEvictionNoLivelockAndBudgetAccuracy(t *testing.T) {
	newPool := func(t *testing.T, cpu, mem int) (*Manager, *capacity.Budget, *publicTestRuntime) {
		rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
		b := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: cpu, MemMiB: mem}})
		m := New(rt, Options{
			Max:           32,
			Budget:        b,
			MemCapMiB:     mem,
			Ready:         map[string]int{"code-interpreter-v1": 1, "default": 1},
			ReadyRecent:   1,
			TeamTemplates: &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
			Shapes:        &ShapesConfig{Max: Size{VCPUs: 4, MemMiB: 4096}},
			Sizes: map[string]Size{
				"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048},
				"default":             {VCPUs: 2, MemMiB: 2048},
			},
		}, "h-reg")
		return m, b, rt
	}
	counts := func(m *Manager) (team, pub, fill, drop int) {
		m.mu.Lock()
		defer m.mu.Unlock()
		for k, list := range m.teamReady {
			if k.team == "" {
				pub += len(list)
			} else {
				team += len(list)
			}
		}
		return team, pub, m.fillingAll(), m.movingCount
	}

	t.Run("higher_priority_public_target_evicts_smaller_without_livelock", func(t *testing.T) {
		m, _, rt := newPool(t, 12, 32768)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		m.o.ReadyRecentTeams = 20
		m.o.Ready["busy"] = 1
		m.known["busy"] = true
		m.o.Sizes["busy"] = Size{VCPUs: 2, MemMiB: 2048}
		m.o.Sizes["default"] = Size{VCPUs: 1, MemMiB: 2048}
		now := time.Now()
		m.now = func() time.Time { return now }
		for i := 0; i < 5; i++ {
			m.recent[teamTemplate{team: fmt.Sprintf("team-%d", i), template: "busy"}] = now
		}
		settle := func() {
			m.refill(ctx)
			waitFor(t, func() bool { _, _, f, d := counts(m); return f+d == 0 })
		}
		m.SetPublicReadyTargets(map[string]int{"default": 1}, 4)
		settle()
		if team, pub, _, _ := counts(m); team != 5 || pub != 1 {
			t.Fatalf("seed active=%d public=%d, want 5, 1", team, pub)
		}
		m.SetPublicReadyTargets(map[string]int{"default": 1, "code-interpreter-v1": 1}, 4)
		for i := 0; i < 6; i++ {
			settle()
		}
		defer m.closeAll()
		if r := m.ReadyPublicTemplates(); len(r) != 1 || r[0].Name != "code-interpreter-v1" || r[0].Ready != 1 {
			t.Fatalf("ReadyPublicTemplates = %+v, want [{code-interpreter-v1 1}]", r)
		}
		rt.mu.Lock()
		made := len(rt.unclaimed)
		rt.mu.Unlock()
		if made > 3 {
			t.Fatalf("excessive public restores = %d (livelock), want <= 3", made)
		}
	})

	t.Run("breadth_first_shaped_pin_budgeting", func(t *testing.T) {
		m, _, _ := newPool(t, 8, 24576)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		now := time.Now()
		m.now = func() time.Time { return now }
		for i, vc := range []int{4, 2} {
			name := fmt.Sprintf("u%032x~%dc4096m", i+1, vc)
			m.tt.mu.Lock()
			m.tt.ready[name] = teamTemplateInfo{team: "team-pin", size: Size{VCPUs: vc, MemMiB: 4096}, diskMiB: 512, lastUsed: now}
			m.tt.mu.Unlock()
			m.SetPrewarmReadyTargetWithPriority("team-pin", name, 2, 10-i)
		}
		m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 1}, 4)
		for i := 0; i < 4; i++ {
			m.refill(ctx)
			waitFor(t, func() bool { _, _, f, d := counts(m); return f+d == 0 })
		}
		defer m.closeAll()
		if pin, pub, _, _ := counts(m); pin != 2 || pub != 1 {
			t.Fatalf("pinned=%d public=%d, want 2, 1", pin, pub)
		}
	})

	t.Run("drop_release_onfree_no_double_count", func(t *testing.T) {
		m, b, rt := newPool(t, 12, 24576)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		b.Charge(capacity.ClassSandbox, capacity.Resources{VCPUs: 8})
		c, err := rt.RestoreFor(ctx, "team-spec", "default", "s1", false)
		if err != nil {
			t.Fatal(err)
		}
		b.Charge(capacity.ClassSandbox, m.readyRes("default"))
		m.mu.Lock()
		m.teamReady[teamTemplate{team: "team-spec", template: "default"}] = []Clone{c}
		m.addVM("default", 1)
		m.mu.Unlock()
		m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 1}, 4)
		pubTarget := func() int {
			m.mu.Lock()
			defer m.mu.Unlock()
			for _, tg := range m.teamReadyTargetsLocked(nil, m.clock()) {
				if tg.key.team == "" {
					return tg.n
				}
			}
			return 0
		}
		before := pubTarget()
		during, started := -1, -1
		b.OnFree(capacity.ClassSandbox, func() {
			if during != -1 {
				return
			}
			during = pubTarget()
			m.refill(ctx)
			_, p, f, _ := counts(m)
			started = p + f
		})
		if !m.dropReady() {
			t.Fatal("dropReady returned false")
		}
		after := pubTarget()
		if before != after || before != during || started != 0 {
			t.Fatalf("drop callback double-counted budget: before=%d during=%d after=%d started=%d", before, during, after, started)
		}
		waitFor(t, func() bool { _, _, f, d := counts(m); return f+d == 0 })
		m.closeAll()
	})

	t.Run("inflight_public_refill_dropped_when_pins_grow", func(t *testing.T) {
		m, _, rt := newPool(t, 8, 32768)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		rt.blockUnclaim = make(chan struct{})
		rt.unclaimHit = make(chan struct{}, 1)
		m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 1}, 4)
		m.refill(ctx)
		select {
		case <-rt.unclaimHit:
		case <-time.After(time.Second):
			t.Fatal("in-flight public fill never started")
		}
		for i := 0; i < 2; i++ {
			name := fmt.Sprintf("u%032x", i+1)
			m.tt.mu.Lock()
			m.tt.ready[name] = teamTemplateInfo{team: "team-pin", size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: time.Now()}
			m.tt.mu.Unlock()
			m.SetPrewarmReadyTarget("team-pin", name, 2)
		}
		m.refill(ctx)
		close(rt.blockUnclaim)
		waitFor(t, func() bool { _, _, f, d := counts(m); return f+d == 0 })
		defer m.closeAll()
		if _, pub, _, _ := counts(m); pub != 0 {
			t.Fatalf("published %d public clones after pinned demand filled all vCPUs, want 0", pub)
		}
	})
}

// Fail-first regression for prod burst starvation: creates on a template stocked in the shared public pool must skip
// noteRecent (unless the team has an explicit pin), and turning on public targets must prune stale unpinned m.recent
// entries so private per-team clones never steal slots from the shared public pool.
func TestPublicReadySkipsNoteRecentUnlessExplicitlyPinned(t *testing.T) {
	rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 32, MemMiB: 65536}})
	now := time.Now()
	m, _ := startPublicTestManagerClock(t, rt, Options{
		Max:                 32,
		Budget:              budget,
		MemCapMiB:           65536,
		Ready:               map[string]int{"code-interpreter-v1": 1, "default": 1},
		ReadyRecent:         1,
		ReadyRecentFor:      10 * time.Minute,
		ReadyRecentTeams:    32,
		ReadyRecentBurst:    6,
		ReadyRecentBurstFor: 5 * time.Minute,
		ReadyPrewarmedFor:   2 * time.Hour,
		TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
		Sizes: map[string]Size{
			"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048},
			"default":             {VCPUs: 2, MemMiB: 2048},
		},
	}, func() time.Time { return now })
	ctx := context.Background()

	const blinkTeam = "team-a"
	const plainTeam = "ttrsmonrtqs7z"
	const otherTeam = "totherplain99"
	const pinnedBuiltInTeam = "tpinnedbuiltin"

	// Pin 14 clones (28 vCPUs) for Blink, leaving exactly 4 vCPUs (2 clones) for public code-interpreter-v1.
	pinTargets := []int{6, 4, 2, 2}
	m.tt.mu.Lock()
	var blinkTemplates []string
	for i := range pinTargets {
		name := fmt.Sprintf("u%032x", 0x300+i)
		m.tt.ready[name] = teamTemplateInfo{team: blinkTeam, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
		blinkTemplates = append(blinkTemplates, name)
	}
	m.tt.mu.Unlock()
	for i, tgt := range pinTargets {
		m.SetPrewarmReadyTarget(blinkTeam, blinkTemplates[i], tgt)
	}

	pubReady := func(tpl string) int {
		for _, r := range m.ReadyPublicTemplates() {
			if r.Name == tpl {
				return r.Ready
			}
		}
		return 0
	}
	teamReadyCount := func(team, tpl string) int {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[teamTemplate{team: team, template: tpl}])
	}

	m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 2}, 4)
	waitFor(t, func() bool { return pubReady("code-interpreter-v1") == 2 })

	// Plain team creates 4 back-to-back code-interpreter-v1 boxes (first 2 claim public clones; subsequent creates
	// may hit public refill or cold fallback). None may record m.recent or spawn private per-team clones.
	plainOwner := Owner{Team: plainTeam, Session: "s-plain"}
	for i := 0; i < 4; i++ {
		sb, err := m.Create(ctx, plainOwner, "code-interpreter-v1", false)
		if err != nil {
			t.Fatalf("plain create %d: %v", i, err)
		}
		if i < 2 && sb.From != "ready" {
			t.Fatalf("plain create %d from = %q, want ready", i, sb.From)
		}
		_ = m.Destroy(plainOwner, sb.ID)
	}
	m.poke()

	m.mu.Lock()
	_, hasPlainRecent := m.recent[teamTemplate{team: plainTeam, template: "code-interpreter-v1"}]
	plainBursts := len(m.recentCreates[teamTemplate{team: plainTeam, template: "code-interpreter-v1"}])
	m.mu.Unlock()
	if hasPlainRecent || plainBursts > 0 {
		t.Fatalf("plain public-template create polluted m.recent=%v recentCreates=%d, want false/0", hasPlainRecent, plainBursts)
	}

	// Public pool must refill cleanly back to 2 clones with 0 private clones for plainTeam.
	waitFor(t, func() bool { return pubReady("code-interpreter-v1") == 2 })
	if priv := teamReadyCount(plainTeam, "code-interpreter-v1"); priv != 0 {
		t.Fatalf("private ready clones for plainTeam = %d, want 0", priv)
	}

	// A second plain team claims from the refilled shared public pool.
	otherOwner := Owner{Team: otherTeam, Session: "s-other"}
	sb2, err := m.Create(ctx, otherOwner, "code-interpreter-v1", false)
	if err != nil {
		t.Fatalf("other team create: %v", err)
	}
	if sb2.From != "ready" {
		t.Fatalf("other team create from = %q, want ready", sb2.From)
	}
	_ = m.Destroy(otherOwner, sb2.ID)
	m.poke()
	waitFor(t, func() bool { return pubReady("code-interpreter-v1") == 2 })

	// Explicit pin escape hatch: a team with prewarmTargets > ReadyRecent still records m.recent.
	m.mu.Lock()
	m.prewarmTargets[teamTemplate{team: pinnedBuiltInTeam, template: "code-interpreter-v1"}] = 2
	m.mu.Unlock()
	m.noteRecent(pinnedBuiltInTeam, "code-interpreter-v1")
	m.mu.Lock()
	_, hasPinnedRecent := m.recent[teamTemplate{team: pinnedBuiltInTeam, template: "code-interpreter-v1"}]
	delete(m.prewarmTargets, teamTemplate{team: pinnedBuiltInTeam, template: "code-interpreter-v1"})
	delete(m.recent, teamTemplate{team: pinnedBuiltInTeam, template: "code-interpreter-v1"})
	delete(m.recentCreates, teamTemplate{team: pinnedBuiltInTeam, template: "code-interpreter-v1"})
	m.mu.Unlock()
	if !hasPinnedRecent {
		t.Fatalf("explicitly pinned team failed to record m.recent")
	}

	// Stale unpinned m.recent entries for a template are pruned immediately when SetPublicReadyTargets stocks it.
	m.mu.Lock()
	m.recent[teamTemplate{team: plainTeam, template: "default"}] = now
	m.recentCreates[teamTemplate{team: plainTeam, template: "default"}] = []time.Time{now}
	m.mu.Unlock()
	m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 2, "default": 1}, 4)
	m.mu.Lock()
	_, staleDefault := m.recent[teamTemplate{team: plainTeam, template: "default"}]
	m.mu.Unlock()
	if staleDefault {
		t.Fatalf("SetPublicReadyTargets did not prune stale unpinned m.recent entry for newly public template")
	}
}

// Fail-first regression for prod active-burst starvation: readyTierPublic (within its vcpuBudget) must outrank
// unpinned readyTierActive level 2+ burst clones, while strictly preserving readyTierActive level 1 and all
// readyTierPinned clones (including pinned clones promoted to readyTierActive).
func TestPublicReadyOutranksActiveBurstButPreservesActiveLevel1AndBlinkPins(t *testing.T) {
	newHost := func(t *testing.T) (*Manager, *capacity.Budget, *publicTestRuntime, time.Time) {
		t.Helper()
		rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
		budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 32, MemMiB: 65536}})
		now := time.Now()
		m, _ := startPublicTestManagerClock(t, rt, Options{
			Max:                 32,
			Budget:              budget,
			MemCapMiB:           65536,
			Ready:               map[string]int{"code-interpreter-v1": 1, "default": 1},
			ReadyRecent:         1,
			ReadyRecentFor:      10 * time.Minute,
			ReadyRecentTeams:    32,
			ReadyRecentBurst:    6,
			ReadyRecentBurstFor: 5 * time.Minute,
			ReadyPrewarmedFor:   2 * time.Hour,
			TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
			Sizes: map[string]Size{
				"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048},
				"default":             {VCPUs: 2, MemMiB: 2048},
			},
		}, func() time.Time { return now })
		return m, budget, rt, now
	}

	pubReady := func(m *Manager) int {
		for _, r := range m.ReadyPublicTemplates() {
			if r.Name == "code-interpreter-v1" {
				return r.Ready
			}
		}
		return 0
	}
	teamTplReady := func(m *Manager, team, tpl string) int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == team && r.Name == tpl {
				return r.Ready
			}
		}
		return 0
	}

	t.Run("blink_pins_untouched_while_public_beats_excess_burst", func(t *testing.T) {
		m, _, _, now := newHost(t)
		ctx := context.Background()

		const blinkTeam = "team-a"
		// Exact Blink pin budget (28 vCPUs = 14 clones: 6+4+2+2) leaving 4 vCPUs (2 clones) for public.
		pins := []int{6, 4, 2, 2}
		var names []string
		m.tt.mu.Lock()
		for i := range pins {
			name := fmt.Sprintf("u%032x", 0x400+i)
			m.tt.ready[name] = teamTemplateInfo{team: blinkTeam, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
			names = append(names, name)
		}
		m.tt.mu.Unlock()
		for i, tgt := range pins {
			m.SetPrewarmReadyTarget(blinkTeam, names[i], tgt)
		}

		// Blink bursts 6 creates on names[1] (pinned=4 -> burst wantN=6, clones 5..6 are unpinned burst rank 4)
		// filling all 32 vCPUs (6+6+2+2 = 16 clones) before public targets arrive.
		oBlink := Owner{Team: blinkTeam, Session: "s-blink"}
		for i := 0; i < 6; i++ {
			sb, err := m.Create(ctx, oBlink, names[1], false)
			if err != nil {
				t.Fatalf("blink burst create %d: %v", i, err)
			}
			_ = m.Destroy(oBlink, sb.ID)
		}
		m.poke()
		waitFor(t, func() bool {
			return teamTplReady(m, blinkTeam, names[0]) == 6 &&
				teamTplReady(m, blinkTeam, names[1]) == 6 &&
				teamTplReady(m, blinkTeam, names[2]) == 2 &&
				teamTplReady(m, blinkTeam, names[3]) == 2
		})

		// Public target 2 arrives: must evict Blink's 2 excess unpinned burst clones (names[1]: 6 -> 4) while keeping
		// every single one of Blink's 14 pinned clones (6, 4, 2, 2) completely intact.
		m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 2}, 4)
		waitFor(t, func() bool {
			return pubReady(m) == 2 &&
				teamTplReady(m, blinkTeam, names[0]) == 6 &&
				teamTplReady(m, blinkTeam, names[1]) == 4 &&
				teamTplReady(m, blinkTeam, names[2]) == 2 &&
				teamTplReady(m, blinkTeam, names[3]) == 2
		})
		for i := 0; i < 5; i++ {
			m.poke()
			time.Sleep(15 * time.Millisecond)
		}
		if pubReady(m) != 2 || teamTplReady(m, blinkTeam, names[1]) != 4 || teamTplReady(m, blinkTeam, names[0]) != 6 {
			t.Fatalf("livelock/pin regression: pub=%d pins=(%d,%d,%d,%d) want pub=2 pins=(6,4,2,2)",
				pubReady(m),
				teamTplReady(m, blinkTeam, names[0]),
				teamTplReady(m, blinkTeam, names[1]),
				teamTplReady(m, blinkTeam, names[2]),
				teamTplReady(m, blinkTeam, names[3]),
			)
		}

		// Verify Blink keeps 100% warm rate across all pinned templates.
		for _, name := range names {
			sb, err := m.Create(ctx, oBlink, name, false)
			if err != nil {
				t.Fatalf("blink verify create %s: %v", name, err)
			}
			if sb.From != "ready" {
				t.Fatalf("blink template %s create from = %q, want ready", name, sb.From)
			}
			_ = m.Destroy(oBlink, sb.ID)
		}
	})

	t.Run("unpinned_active_burst_yields_to_public_while_level1_stays_above_public", func(t *testing.T) {
		m, _, _, now := newHost(t)
		ctx := context.Background()

		const custTeam = "tz4sezd7fviuk"
		var names []string
		m.tt.mu.Lock()
		for i := 0; i < 3; i++ {
			name := fmt.Sprintf("u%032x", 0x500+i)
			m.tt.ready[name] = teamTemplateInfo{team: custTeam, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
			names = append(names, name)
		}
		m.tt.mu.Unlock()

		// Customer bursts 6 creates on each of 3 templates (18 clones demand > 16 slots = 32 vCPUs).
		oCust := Owner{Team: custTeam, Session: "s-cust"}
		for _, name := range names {
			for i := 0; i < 6; i++ {
				sb, err := m.Create(ctx, oCust, name, false)
				if err != nil {
					t.Fatalf("cust burst create: %v", err)
				}
				_ = m.Destroy(oCust, sb.ID)
			}
		}
		m.poke()
		totalCust := func() int {
			n := 0
			for _, name := range names {
				n += teamTplReady(m, custTeam, name)
			}
			return n
		}
		waitFor(t, func() bool { return totalCust() == 16 })

		// Public target 2 evicts 2 burst clones (16 -> 14) and keeps all 3 templates' level-1 clones intact.
		m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 2}, 4)
		waitFor(t, func() bool { return pubReady(m) == 2 && totalCust() == 14 })
		for _, name := range names {
			if got := teamTplReady(m, custTeam, name); got < 1 {
				t.Fatalf("active level-1 clone evicted for %s: got %d, want >= 1", name, got)
			}
		}
		for i := 0; i < 5; i++ {
			m.poke()
			time.Sleep(15 * time.Millisecond)
		}
		if pubReady(m) != 2 || totalCust() != 14 {
			t.Fatalf("livelock after burst eviction: pub=%d cust=%d, want 2, 14", pubReady(m), totalCust())
		}
	})

	t.Run("active_level1_fills_host_and_is_never_evicted_by_public", func(t *testing.T) {
		m, _, _, now := newHost(t)

		const custTeam = "tactive16level1"
		var names []string
		m.tt.mu.Lock()
		for i := 0; i < 16; i++ {
			name := fmt.Sprintf("u%032x", 0x600+i)
			m.tt.ready[name] = teamTemplateInfo{team: custTeam, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
			names = append(names, name)
		}
		m.tt.mu.Unlock()
		m.mu.Lock()
		for _, name := range names {
			m.recent[teamTemplate{team: custTeam, template: name}] = now
		}
		m.mu.Unlock()
		m.poke()
		totalLvl1 := func() int {
			n := 0
			for _, name := range names {
				n += teamTplReady(m, custTeam, name)
			}
			return n
		}
		waitFor(t, func() bool { return totalLvl1() == 16 })

		m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 2}, 4)
		for i := 0; i < 5; i++ {
			m.poke()
			time.Sleep(15 * time.Millisecond)
		}
		if gotPub, gotLvl1 := pubReady(m), totalLvl1(); gotPub != 0 || gotLvl1 != 16 {
			t.Fatalf("public evicted active level-1 clones: pub=%d lvl1=%d, want 0, 16", gotPub, gotLvl1)
		}
	})
}

// Regression tests for Codex review findings on PR #2430:
// 1. P1: ReadyTeams targets with controller pins keep pinnedN across public refill and unpinned active bursts.
// 2. P1: Stage 2 single-victim eviction checks actual shortfall dimensions so ShapeBudget=true shaped pins do not livelock.
// 3. P2: A host whose effective public allocation is 0 (e.g. 4-vCPU host under 25% cap) preserves private warming.
func TestPublicReadyPR2430ReviewRegressions(t *testing.T) {
	t.Run("ready_teams_controller_pin_protected_from_public_and_burst", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			vcpu int
			mode string
		}{
			// Ready has 2 templates (code-interpreter-v1=1 + default=4 pinned => 10 vCPU total for team-listed).
			{name: "public_on_10vcpu", vcpu: 10, mode: "public"},
			// +2 vCPU for team-burst's rank-0 level-1 clone (12 vCPU total); burst level 2+ must not evict pinned default.
			{name: "burst_on_12vcpu", vcpu: 12, mode: "burst"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_ = t.TempDir()
				rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
				b := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: tc.vcpu, MemMiB: 32768}})
				now := time.Now()
				m, _ := startPublicTestManagerClock(t, rt, Options{
					Max:                 32,
					Budget:              b,
					MemCapMiB:           32768,
					Ready:               map[string]int{"code-interpreter-v1": 1, "default": 1},
					ReadyTeams:          []string{"team-listed"},
					ReadyRecent:         1,
					ReadyRecentFor:      10 * time.Minute,
					ReadyRecentTeams:    16,
					ReadyRecentBurst:    4,
					ReadyRecentBurstFor: 5 * time.Minute,
					TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
					Sizes: map[string]Size{
						"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048},
						"default":             {VCPUs: 2, MemMiB: 2048},
					},
				}, func() time.Time { return now })
				m.mu.Lock()
				m.prewarmTargets[teamTemplate{team: "team-listed", template: "default"}] = 4
				m.prewarmed[teamTemplate{team: "team-listed", template: "default"}] = now
				m.mu.Unlock()
				m.poke()
				listedDefault := func() int {
					m.mu.Lock()
					defer m.mu.Unlock()
					return len(m.teamReady[teamTemplate{team: "team-listed", template: "default"}])
				}
				waitCond(t, 3*time.Second, "listed team pinned to 4", func() bool { return listedDefault() == 4 })

				if tc.mode == "public" {
					m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 1}, 4)
				} else {
					m.mu.Lock()
					k := teamTemplate{team: "team-burst", template: "default"}
					m.recent[k] = now
					m.recentCreates[k] = []time.Time{now, now, now}
					m.mu.Unlock()
					m.poke()
				}
				for i := 0; i < 6; i++ {
					m.poke()
					time.Sleep(15 * time.Millisecond)
				}
				if got := listedDefault(); got != 4 {
					t.Fatalf("%s evicted ReadyTeams controller-pinned clones: got %d, want 4", tc.name, got)
				}
			})
		}
	})

	t.Run("shape_budget_stage2_no_allocate_evict_livelock", func(t *testing.T) {
		_ = t.TempDir()
		rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
		b := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 6, MemMiB: 32768}})
		now := time.Now()
		m := New(rt, Options{
			Max:               16,
			Budget:            b,
			ShapeBudget:       true,
			MemCapMiB:         32768,
			Ready:             map[string]int{"default": 1},
			ReadyRecent:       1,
			ReadyRecentFor:    10 * time.Minute,
			ReadyRecentTeams:  16,
			ReadyPrewarmedFor: 2 * time.Hour,
			TeamTemplates:     &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
			Shapes:            &ShapesConfig{Max: Size{VCPUs: 4, MemMiB: 4096}},
			Sizes:             map[string]Size{"default": {VCPUs: 2, MemMiB: 2048}},
		}, "h-shapebudget")
		m.now = func() time.Time { return now }
		const team = "team-a"
		unshaped := fmt.Sprintf("u%032x", 0x701)
		shaped := fmt.Sprintf("u%032x~2c2048m", 0x702)
		m.tt.mu.Lock()
		m.tt.ready[unshaped] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
		m.tt.ready[shaped] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
		m.tt.mu.Unlock()
		m.SetPrewarmReadyTarget(team, unshaped, 3)
		m.SetPrewarmReadyTarget(team, shaped, 2)
		m.mu.Lock()
		m.recent[teamTemplate{team: team, template: unshaped}] = now
		m.mu.Unlock()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		settle := func() {
			m.refill(ctx)
			waitCond(t, 3*time.Second, "refill settled", func() bool {
				m.mu.Lock()
				defer m.mu.Unlock()
				return m.fillingAll() == 0 && m.movingCount == 0
			})
		}
		for i := 0; i < 12; i++ {
			settle()
		}
		m.closeAll()
		restores := int(rt.teamRestores.Load())
		if restores > 5 {
			t.Fatalf("Stage 2 ShapeBudget allocate-evict loop: restores=%d across 12 passes, want <= 5", restores)
		}
	})

	t.Run("zero_effective_public_allocation_preserves_private_warming", func(t *testing.T) {
		_ = t.TempDir()
		rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
		// 4-vCPU host: 25% public budget = ceil(4/4) = 1 vCPU < 2 vCPU template -> 0 effective public clones.
		b := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 4, MemMiB: 16384}})
		now := time.Now()
		m, _ := startPublicTestManagerClock(t, rt, Options{
			Max:              8,
			Budget:           b,
			MemCapMiB:        16384,
			Ready:            map[string]int{"code-interpreter-v1": 1},
			ReadyRecent:      1,
			ReadyRecentFor:   10 * time.Minute,
			ReadyRecentTeams: 8,
			Sizes:            map[string]Size{"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048}},
		}, func() time.Time { return now })
		m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 1}, 4)

		ctx := context.Background()
		owner := Owner{Team: "team-small-host", Session: "s-small"}
		// First create warms private ready clone; subsequent creates must hit from == "ready".
		sb0, err := m.Create(ctx, owner, "code-interpreter-v1", false)
		if err != nil {
			t.Fatalf("seed create: %v", err)
		}
		_ = m.Destroy(owner, sb0.ID)
		m.poke()
		waitCond(t, 3*time.Second, "private clone warmed on 4-vCPU host", func() bool {
			m.mu.Lock()
			defer m.mu.Unlock()
			return len(m.teamReady[teamTemplate{team: owner.Team, template: "code-interpreter-v1"}]) >= 1
		})
		// Re-applying public target 1 (still 0 effective clones) must not prune private warming.
		m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 1}, 4)
		for i := 0; i < 3; i++ {
			sb, err := m.Create(ctx, owner, "code-interpreter-v1", false)
			if err != nil {
				t.Fatalf("warm create %d: %v", i, err)
			}
			if sb.From != "ready" {
				t.Fatalf("create %d on 4-vCPU host from = %q, want ready", i, sb.From)
			}
			_ = m.Destroy(owner, sb.ID)
			m.poke()
			waitCond(t, 3*time.Second, "private clone refilled", func() bool {
				m.mu.Lock()
				defer m.mu.Unlock()
				return len(m.teamReady[teamTemplate{team: owner.Team, template: "code-interpreter-v1"}]) >= 1
			})
		}
	})

	t.Run("overlapping_creates_never_starve_public_pool_after_destroy", func(t *testing.T) {
		_ = t.TempDir()
		rt := &publicTestRuntime{muxRuntime: muxRuntime{t: t}}
		b := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 32, MemMiB: 65536}})
		now := time.Now()
		m, _ := startPublicTestManagerClock(t, rt, Options{
			Max:                 32,
			Budget:              b,
			MemCapMiB:           65536,
			Ready:               map[string]int{"code-interpreter-v1": 1, "default": 1},
			ReadyRecent:         1,
			ReadyRecentFor:      10 * time.Minute,
			ReadyRecentTeams:    32,
			ReadyRecentBurst:    6,
			ReadyRecentBurstFor: 5 * time.Minute,
			ReadyPrewarmedFor:   2 * time.Hour,
			TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
			Sizes: map[string]Size{
				"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048},
				"default":             {VCPUs: 2, MemMiB: 2048},
			},
		}, func() time.Time { return now })

		const blinkTeam = "team-a"
		const plainTeam = "ttrsmonrtqs7z"
		pins := []int{6, 4, 2, 2}
		m.tt.mu.Lock()
		var blinkNames []string
		for i := range pins {
			name := fmt.Sprintf("u%032x", 0x800+i)
			m.tt.ready[name] = teamTemplateInfo{team: blinkTeam, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
			blinkNames = append(blinkNames, name)
		}
		m.tt.mu.Unlock()
		for i, tgt := range pins {
			m.SetPrewarmReadyTarget(blinkTeam, blinkNames[i], tgt)
		}
		m.SetPublicReadyTargets(map[string]int{"code-interpreter-v1": 2}, 4)

		counts := func() (pinned, pub, priv int) {
			m.mu.Lock()
			defer m.mu.Unlock()
			for k, list := range m.teamReady {
				switch k.team {
				case "":
					if k.template == "code-interpreter-v1" {
						pub += len(list)
					}
				case blinkTeam:
					pinned += len(list)
				case plainTeam:
					priv += len(list)
				}
			}
			return pinned, pub, priv
		}
		waitCond(t, 3*time.Second, "14 pinned + 2 public ready", func() bool {
			p, pub, _ := counts()
			return p == 14 && pub == 2
		})

		// 4 overlapping creates (8 live vCPUs -> freeSandboxVCPUs drops to 24 < 28 pinned) before destroying all 4.
		ctx := context.Background()
		owner := Owner{Team: plainTeam, Session: "s-overlap"}
		var created []string
		for i := 0; i < 4; i++ {
			sb, err := m.Create(ctx, owner, "code-interpreter-v1", false)
			if err != nil {
				t.Fatalf("overlap create %d: %v", i, err)
			}
			created = append(created, sb.ID)
		}
		for _, id := range created {
			_ = m.Destroy(owner, id)
		}
		for i := 0; i < 12; i++ {
			m.poke()
			time.Sleep(15 * time.Millisecond)
		}
		waitCond(t, 3*time.Second, "recovered 14 pinned, 2 public, 0 private", func() bool {
			p, pub, priv := counts()
			return p == 14 && pub == 2 && priv == 0
		})
	})
}
