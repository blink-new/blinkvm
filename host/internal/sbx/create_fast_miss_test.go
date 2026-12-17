package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestActivateAgentFirstFastPathAndDualDialFallback(t *testing.T) {
	// 1. Happy path: blink-guest answers quickly -> no fallback needed.
	exited := make(chan struct{})
	err, fallback := activateAgentFirst(context.Background(), 200*time.Millisecond, exited, func(context.Context) error {
		return nil
	})
	if err != nil || fallback {
		t.Fatalf("happy path: got err=%v fallback=%v, want nil, false", err, fallback)
	}

	// 2. Timeout/failure while VM and ctx remain live -> fallback=true so Activate falls back to dual-dial.
	t0 := time.Now()
	err, fallback = activateAgentFirst(context.Background(), 40*time.Millisecond, exited, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if err == nil || !fallback {
		t.Fatalf("budget timeout: got err=%v fallback=%v, want non-nil, true", err, fallback)
	}
	if took := time.Since(t0); took > 300*time.Millisecond {
		t.Fatalf("budget timeout took %v, want ~40ms", took)
	}

	// 3. Immediate dial error (e.g. ErrNoDataPlane) while VM and ctx live -> fallback=true.
	err, fallback = activateAgentFirst(context.Background(), 200*time.Millisecond, exited, func(context.Context) error {
		return ErrNoDataPlane
	})
	if !errors.Is(err, ErrNoDataPlane) || !fallback {
		t.Fatalf("dial error: got err=%v fallback=%v, want ErrNoDataPlane, true", err, fallback)
	}

	// 4. VM exits during dial -> errVMExitedDuringDial and fallback=false (never dual-dial a dead VM).
	exitedSoon := make(chan struct{})
	time.AfterFunc(20*time.Millisecond, func() { close(exitedSoon) })
	err, fallback = activateAgentFirst(context.Background(), time.Second, exitedSoon, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, errVMExitedDuringDial) || fallback {
		t.Fatalf("vm exited: got err=%v fallback=%v, want errVMExitedDuringDial, false", err, fallback)
	}

	// 5. Caller cancels ctx -> context.Canceled and fallback=false.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	err, fallback = activateAgentFirst(ctx, time.Second, exited, func(dctx context.Context) error {
		<-dctx.Done()
		return dctx.Err()
	})
	if !errors.Is(err, context.Canceled) || fallback {
		t.Fatalf("ctx cancel: got err=%v fallback=%v, want context.Canceled, false", err, fallback)
	}
}

type fastMissClone struct {
	mu           sync.Mutex
	id           string
	team         string
	template     string
	execs        []string
	setIDs       []string
	activated    int
	resumed      int
	paused       int
	warmMemCalls int
	warmMemAfter bool // true if WarmReadyMem was called after Pause
	recordCalls  int
	lastSlow     bool
	workNotified atomic.Int32
	destroyed    bool
	onActivate   func(context.Context) error
}

func (c *fastMissClone) NotifyWorkDone() {
	c.workNotified.Add(1)
}

func (c *fastMissClone) WarmReadyMem(context.Context) {
	c.mu.Lock()
	c.warmMemCalls++
	c.warmMemAfter = c.paused > 0
	c.mu.Unlock()
}

func (c *fastMissClone) RecordWakeSpansAsync(slow bool) {
	c.mu.Lock()
	c.recordCalls++
	c.lastSlow = slow
	c.mu.Unlock()
}

func (c *fastMissClone) Team() string { return c.team }
func (c *fastMissClone) SetID(id string) {
	c.mu.Lock()
	c.id = id
	c.setIDs = append(c.setIDs, id)
	c.mu.Unlock()
}
func (c *fastMissClone) Activate(ctx context.Context) error {
	c.mu.Lock()
	c.activated++
	fn := c.onActivate
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return nil
}
func (c *fastMissClone) Pause(context.Context) error {
	c.mu.Lock()
	c.paused++
	c.mu.Unlock()
	return nil
}
func (c *fastMissClone) Resume(context.Context) error {
	c.mu.Lock()
	c.resumed++
	c.mu.Unlock()
	return nil
}
func (c *fastMissClone) Exec(_ context.Context, cmd string) (Result, error) {
	c.mu.Lock()
	c.execs = append(c.execs, cmd)
	c.mu.Unlock()
	return Result{Output: "ran " + cmd}, nil
}
func (c *fastMissClone) Destroy() error {
	c.mu.Lock()
	c.destroyed = true
	c.mu.Unlock()
	return nil
}

type fastMissRuntime struct {
	mu           sync.Mutex
	templates    []string
	shared       bool
	restored     []*fastMissClone
	restoreCount map[teamTemplate]int
	onRestore    func(team, template, id string, fresh bool) (*fastMissClone, error)
}

func (r *fastMissRuntime) Templates() []string { return r.templates }
func (r *fastMissRuntime) Shared() bool        { return r.shared }
func (r *fastMissRuntime) Restore(_ context.Context, template, id string) (Clone, error) {
	return r.RestoreFor(context.Background(), "", template, id, false)
}
func (r *fastMissRuntime) RestoreFor(_ context.Context, team, template, id string, fresh bool) (Clone, error) {
	r.mu.Lock()
	if r.restoreCount == nil {
		r.restoreCount = map[teamTemplate]int{}
	}
	r.restoreCount[teamTemplate{team: team, template: template}]++
	fn := r.onRestore
	r.mu.Unlock()
	if fn != nil {
		c, err := fn(team, template, id, fresh)
		if err != nil {
			return nil, err
		}
		r.mu.Lock()
		r.restored = append(r.restored, c)
		r.mu.Unlock()
		return c, nil
	}
	c := &fastMissClone{id: id, team: team, template: template}
	r.mu.Lock()
	r.restored = append(r.restored, c)
	r.mu.Unlock()
	return c, nil
}

func TestPrepareSkipsWarmCommandForTeamTemplatesOnly(t *testing.T) {
	const (
		teamTmpl       = "u0123456789abcdef0123456789abcdef"
		shapedTeamTmpl = "u0123456789abcdef0123456789abcdef~4c4096m"
		teamID         = "100001"
	)
	rt := &fastMissRuntime{
		templates: []string{"default", teamTmpl, shapedTeamTmpl},
		shared:    true,
	}
	m := New(rt, Options{
		Max:          10,
		WarmCommand:  "node -v",
		AllowedTeams: []string{teamID},
	}, "h1")

	for _, tmpl := range []string{"default", teamTmpl, shapedTeamTmpl} {
		m.mu.Lock()
		m.teamFilling[teamTemplate{team: teamID, template: tmpl}]++
		m.addVM(tmpl, 1)
		m.mu.Unlock()
		m.prepareForPhys(context.Background(), teamID, tmpl, 0)
	}

	rt.mu.Lock()
	defer rt.mu.Unlock()
	byTmpl := map[string]*fastMissClone{}
	for _, c := range rt.restored {
		byTmpl[c.template] = c
	}
	if len(byTmpl["default"].execs) != 1 || byTmpl["default"].execs[0] != "node -v" {
		t.Fatalf("default template must still run WarmCommand, got execs=%v", byTmpl["default"].execs)
	}
	if len(byTmpl[teamTmpl].execs) != 0 {
		t.Fatalf("team template must skip WarmCommand, got execs=%v", byTmpl[teamTmpl].execs)
	}
	if len(byTmpl[shapedTeamTmpl].execs) != 0 {
		t.Fatalf("shaped team template must skip WarmCommand, got execs=%v", byTmpl[shapedTeamTmpl].execs)
	}
}

func TestInFlightFillHandoffSameTeamOnlyAndDoorAdmit(t *testing.T) {
	const (
		tmpl  = "u0123456789abcdef0123456789abcdef"
		teamA = "100001"
		teamB = "100002"
	)
	fillEntered := make(chan struct{})
	releaseFill := make(chan struct{})
	var fillClone *fastMissClone
	var fillOnce sync.Once

	rt := &fastMissRuntime{
		templates: []string{tmpl},
		shared:    true,
		onRestore: func(team, template, id string, fresh bool) (*fastMissClone, error) {
			c := &fastMissClone{id: id, team: team, template: template}
			if team == teamA && !fresh {
				fillOnce.Do(func() {
					fillClone = c
					c.onActivate = func(ctx context.Context) error {
						close(fillEntered)
						select {
						case <-releaseFill:
							return nil
						case <-ctx.Done():
							return ctx.Err()
						}
					}
				})
			}
			return c, nil
		},
	}
	m := New(rt, Options{
		Max:          10,
		WarmCommand:  "node -v",
		AllowedTeams: []string{teamA, teamB},
	}, "h1")

	// Start an in-flight fill strictly for teamA.
	kA := teamTemplate{team: teamA, template: tmpl}
	m.mu.Lock()
	m.teamFilling[kA]++
	m.addVM(tmpl, 1)
	m.mu.Unlock()
	fillDone := make(chan struct{})
	go func() {
		defer close(fillDone)
		m.prepareForPhys(context.Background(), teamA, tmpl, 0)
	}()
	<-fillEntered

	// Team B creates the exact same template name while Team A's fill is blocked:
	// Team B must NOT wait for Team A's fill and must NEVER receive Team A's clone.
	crB, _, err := m.CreateWithOptions(context.Background(), Owner{Team: teamB, Session: "s-b"}, tmpl, false, CreateOptions{})
	if err != nil {
		t.Fatalf("team B create failed: %v", err)
	}
	if crB.From != "new" {
		t.Fatalf("team B got from=%q, want new (must not claim team A's fill)", crB.From)
	}
	m.mu.Lock()
	sbB := m.live[crB.ID]
	m.mu.Unlock()
	if sbB == nil || sbB.clone == Clone(fillClone) || sbB.clone.(*fastMissClone).team != teamB {
		t.Fatalf("team B received wrong clone: %+v", sbB)
	}

	// Team A creates the same template while its fill is still in flight -> waits and claims it through admitVM(startReady).
	type createRes struct {
		cr  Created
		err error
	}
	resA := make(chan createRes, 1)
	go func() {
		cr, _, err := m.CreateWithOptions(context.Background(), Owner{Team: teamA, Session: "s-a"}, tmpl, false, CreateOptions{})
		resA <- createRes{cr: cr, err: err}
	}()

	// Wait until Team A's create has registered as a fill waiter.
	deadline := time.Now().Add(time.Second)
	for {
		m.mu.Lock()
		waiting := m.fillWaiting[kA]
		m.mu.Unlock()
		if waiting == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("team A create did not wait for in-flight fill")
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Release Team A's fill -> Team A claims it via admitVM(startReady), with SetID called and zero second RestoreFor.
	close(releaseFill)
	<-fillDone
	gotA := <-resA
	if gotA.err != nil {
		t.Fatalf("team A create failed: %v", gotA.err)
	}
	if gotA.cr.From != "ready" {
		t.Fatalf("team A got from=%q, want ready (handoff from in-flight fill)", gotA.cr.From)
	}
	rt.mu.Lock()
	restoresA := rt.restoreCount[kA]
	rt.mu.Unlock()
	if restoresA != 1 {
		t.Fatalf("team A RestoreFor calls = %d, want 1 (no competing fresh restore)", restoresA)
	}
	fillClone.mu.Lock()
	setIDs := append([]string(nil), fillClone.setIDs...)
	resumed := fillClone.resumed
	fillClone.mu.Unlock()
	if len(setIDs) != 1 || setIDs[0] != gotA.cr.ID {
		t.Fatalf("handed-off clone SetID calls = %v, want [%s]", setIDs, gotA.cr.ID)
	}
	if resumed != 1 {
		t.Fatalf("handed-off clone Resume calls = %d, want 1", resumed)
	}
	m.mu.Lock()
	readyPasses := m.doorPasses[startReady]
	sbA := m.live[gotA.cr.ID]
	m.mu.Unlock()
	if readyPasses < 1 {
		t.Fatalf("doorPasses[startReady] = %d, want >= 1", readyPasses)
	}
	if sbA == nil || sbA.clone != Clone(fillClone) {
		t.Fatalf("team A sandbox did not bind to the finishing fill clone")
	}
}

func TestInFlightFillHandoffFailureFallsBackPromptly(t *testing.T) {
	const (
		tmpl  = "u11111111111111111111111111111111"
		teamA = "100001"
	)
	fillEntered := make(chan struct{})
	failFill := make(chan struct{})
	var calls atomic.Int32

	rt := &fastMissRuntime{
		templates: []string{tmpl},
		shared:    true,
		onRestore: func(team, template, id string, fresh bool) (*fastMissClone, error) {
			n := calls.Add(1)
			c := &fastMissClone{id: id, team: team, template: template}
			if n == 1 {
				c.onActivate = func(ctx context.Context) error {
					close(fillEntered)
					<-failFill
					return errors.New("simulated fill failure")
				}
			}
			return c, nil
		},
	}
	m := New(rt, Options{
		Max:          4,
		AllowedTeams: []string{teamA},
	}, "h1")

	kA := teamTemplate{team: teamA, template: tmpl}
	m.mu.Lock()
	m.teamFilling[kA]++
	m.addVM(tmpl, 1)
	m.mu.Unlock()
	fillCtx, cancelFill := context.WithCancel(context.Background())
	defer cancelFill()
	go m.prepareForPhys(fillCtx, teamA, tmpl, 0)
	<-fillEntered

	resCh := make(chan Created, 1)
	errCh := make(chan error, 1)
	go func() {
		cr, _, err := m.CreateWithOptions(context.Background(), Owner{Team: teamA, Session: "s"}, tmpl, false, CreateOptions{})
		if err != nil {
			errCh <- err
			return
		}
		resCh <- cr
	}()

	deadline := time.Now().Add(time.Second)
	for {
		m.mu.Lock()
		w := m.fillWaiting[kA]
		m.mu.Unlock()
		if w == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("create did not wait for in-flight fill")
		}
		time.Sleep(2 * time.Millisecond)
	}

	t0 := time.Now()
	close(failFill)
	select {
	case err := <-errCh:
		t.Fatalf("create failed instead of falling back: %v", err)
	case cr := <-resCh:
		if cr.From != "new" {
			t.Fatalf("fallback create got from=%q, want new", cr.From)
		}
		if took := time.Since(t0); took > 500*time.Millisecond {
			t.Fatalf("fallback took %v after fill failure, want prompt wake", took)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for fallback create after fill failure")
	}
}

func TestCreateHTTPResponseIncludesReadyLeft(t *testing.T) {
	rt := &fastMissRuntime{templates: []string{"default"}}
	m := New(rt, Options{Max: 5}, "h1")
	// Seed 2 ready clones directly.
	m.mu.Lock()
	m.ready["default"] = []Clone{
		&fastMissClone{id: "r1", template: "default"},
		&fastMissClone{id: "r2", template: "default"},
	}
	m.addVM("default", 2)
	m.mu.Unlock()

	srv, tok := testAuthServer(t, m, me)
	post := func() map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", bytes.NewReader([]byte(`{"template":"default"}`)))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /v1/sandboxes status %d: %s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return out
	}

	r1 := post()
	if r1["from"] != "ready" || r1["readyLeft"] != float64(1) {
		t.Fatalf("create 1: from=%v readyLeft=%v, want ready, 1", r1["from"], r1["readyLeft"])
	}
	r2 := post()
	if r2["from"] != "ready" || r2["readyLeft"] != float64(0) {
		t.Fatalf("create 2: from=%v readyLeft=%v, want ready, 0", r2["from"], r2["readyLeft"])
	}
	r3 := post()
	if r3["from"] != "new" || r3["readyLeft"] != float64(0) {
		t.Fatalf("create 3: from=%v readyLeft=%v, want new, 0", r3["from"], r3["readyLeft"])
	}
}

func TestTeamReadyCloneWarmsMemAfterPauseAndRecordsWakeSpans(t *testing.T) {
	const team = "tteamwarm0001"
	const teamTmpl = "u11111111111111111111111111111111"

	rt := &fastMissRuntime{templates: []string{"default", teamTmpl}, shared: true}
	m := New(rt, Options{Max: 4, WarmCommand: "echo warm"}, "h1")

	// Prepare one default ready clone and one team-template ready clone.
	m.mu.Lock()
	m.teamFilling[teamTemplate{team: team, template: "default"}]++
	m.teamFilling[teamTemplate{team: team, template: teamTmpl}]++
	m.mu.Unlock()
	m.prepareFor(context.Background(), team, "default")
	m.prepareFor(context.Background(), team, teamTmpl)

	m.mu.Lock()
	defReady := m.teamReady[teamTemplate{team: team, template: "default"}]
	teamReady := m.teamReady[teamTemplate{team: team, template: teamTmpl}]
	m.mu.Unlock()
	if len(defReady) != 1 || len(teamReady) != 1 {
		t.Fatalf("ready counts: default=%d team=%d, want 1, 1", len(defReady), len(teamReady))
	}
	dc := defReady[0].(*fastMissClone)
	tc := teamReady[0].(*fastMissClone)

	if dc.warmMemCalls != 0 {
		t.Fatalf("default ready clone called WarmReadyMem %d times, want 0", dc.warmMemCalls)
	}
	if tc.warmMemCalls != 1 || !tc.warmMemAfter {
		t.Fatalf("team ready clone warmMemCalls=%d warmMemAfter=%v, want 1, true", tc.warmMemCalls, tc.warmMemAfter)
	}
	if len(tc.execs) != 0 {
		t.Fatalf("team ready clone ran legacy odr-guest WarmCommand %v, want none", tc.execs)
	}

	// Claim both clones via CreateWithOptions: only the team template triggers RecordWakeSpansAsync.
	if _, _, err := m.CreateWithOptions(context.Background(), Owner{Team: team, Session: "s1"}, "default", false, CreateOptions{}); err != nil {
		t.Fatalf("create default: %v", err)
	}
	if _, _, err := m.CreateWithOptions(context.Background(), Owner{Team: team, Session: "s2"}, teamTmpl, false, CreateOptions{}); err != nil {
		t.Fatalf("create team: %v", err)
	}
	if dc.recordCalls != 0 {
		t.Fatalf("default clone called RecordWakeSpansAsync %d times, want 0", dc.recordCalls)
	}
	if tc.recordCalls != 1 {
		t.Fatalf("team clone called RecordWakeSpansAsync %d times, want 1", tc.recordCalls)
	}
}

type readyRefillSplitRuntime struct {
	*fastMissRuntime
	mu             sync.Mutex
	readyForCalls  int
	restoreForArgs []bool
}

func (r *readyRefillSplitRuntime) RestoreReadyFor(ctx context.Context, team, template, id string) (Clone, error) {
	r.mu.Lock()
	r.readyForCalls++
	r.mu.Unlock()
	return r.fastMissRuntime.RestoreFor(ctx, team, template, id, false)
}

func (r *readyRefillSplitRuntime) RestoreFor(ctx context.Context, team, template, id string, fresh bool) (Clone, error) {
	r.mu.Lock()
	r.restoreForArgs = append(r.restoreForArgs, fresh)
	r.mu.Unlock()
	return r.fastMissRuntime.RestoreFor(ctx, team, template, id, fresh)
}

func TestReadyRefillDefersBurstWhileReadyMissGetsImmediateBurstAndWorkNotify(t *testing.T) {
	const team = "tteamwarm0002"
	const teamTmpl = "u22222222222222222222222222222222"

	rt := &readyRefillSplitRuntime{
		fastMissRuntime: &fastMissRuntime{templates: []string{teamTmpl}, shared: true},
	}
	m := New(rt, Options{Max: 4, WarmCommand: "echo warm"}, "h1")

	// 1. Ready-pool refill uses RestoreReadyFor (deferCreateBurst=true, armed after Pause in WarmReadyMem).
	m.mu.Lock()
	m.teamFilling[teamTemplate{team: team, template: teamTmpl}]++
	m.mu.Unlock()
	m.prepareFor(context.Background(), team, teamTmpl)
	if rt.readyForCalls != 1 || len(rt.restoreForArgs) != 0 {
		t.Fatalf("after refill: readyForCalls=%d restoreForArgs=%v, want 1, []", rt.readyForCalls, rt.restoreForArgs)
	}

	// 2. First create claims the ready clone; second create misses the ready pool (desc="new", fresh=false) and must
	//    use RestoreFor (deferCreateBurst=false) rather than RestoreReadyFor so it gets its 2 s CreateBurst immediately.
	cr1, _, err := m.CreateWithOptions(context.Background(), Owner{Team: team, Session: "s1"}, teamTmpl, false, CreateOptions{})
	if err != nil {
		t.Fatalf("create 1 (ready): %v", err)
	}
	cr2, _, err := m.CreateWithOptions(context.Background(), Owner{Team: team, Session: "s2"}, teamTmpl, false, CreateOptions{})
	if err != nil {
		t.Fatalf("create 2 (miss): %v", err)
	}
	if rt.readyForCalls != 1 || len(rt.restoreForArgs) != 1 || rt.restoreForArgs[0] != false {
		t.Fatalf("after ready miss: readyForCalls=%d restoreForArgs=%v, want 1, [false]", rt.readyForCalls, rt.restoreForArgs)
	}

	// 3. NotifyFirstWork wakes the live clone non-blockingly and ignores unknown IDs.
	m.NotifyFirstWork(cr1.ID)
	m.NotifyFirstWork(cr2.ID)
	m.NotifyFirstWork("nonexistent-id")
	rt.fastMissRuntime.mu.Lock()
	c1, c2 := rt.fastMissRuntime.restored[0], rt.fastMissRuntime.restored[1]
	rt.fastMissRuntime.mu.Unlock()
	if c1.workNotified.Load() != 1 || c2.workNotified.Load() != 1 {
		t.Fatalf("workNotified: c1=%d c2=%d, want 1, 1", c1.workNotified.Load(), c2.workNotified.Load())
	}
}
