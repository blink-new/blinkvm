package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestResumeForTimedSingleRevBumpAndServerTiming(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocalAfter(60 * time.Second)
	localDir := c.LocalDir()

	// Pause marks the local sandbox paused; rev bumps once.
	pauseRev, err := h.m.PauseRev(context.Background(), me, id)
	if err != nil {
		t.Fatalf("PauseRev: %v", err)
	}

	// ResumeForTimed with ttl > 0 must bump lifeRev once (single saveRecord) and populate Woke.Steps.
	rev, exp, life, kept, woke, saveDur, saved, err := h.m.ResumeForTimed(
		context.Background(), me, id, 5*time.Minute, false,
	)
	if err != nil {
		t.Fatalf("ResumeForTimed: %v", err)
	}
	if !saved || saveDur < 0 {
		t.Fatalf("expected saved=true and saveDur>=0, got saved=%v saveDur=%v", saved, saveDur)
	}
	if rev != pauseRev+1 {
		t.Fatalf("expected single rev bump %d, got %d", pauseRev+1, rev)
	}
	if exp == nil || life != 5*time.Minute || kept {
		t.Fatalf("unexpected expiry/life/kept: exp=%v life=%v kept=%v", exp, life, kept)
	}
	if woke.From != StateLocal {
		t.Fatalf("expected wake from %q, got %q", StateLocal, woke.From)
	}
	for _, k := range []string{"from_local", "activate", "retire", "clock"} {
		if _, ok := woke.Steps[k]; !ok {
			t.Fatalf("missing wake timing step %q in %+v", k, woke.Steps)
		}
	}
	st := woke.ServerTiming()
	for _, want := range []string{"host_from_local;dur=", "host_activate;dur=", "host_retire;dur=", "host_clock;dur="} {
		if !strings.Contains(st, want) {
			t.Fatalf("ServerTiming %q missing %q", st, want)
		}
	}
	// Checkpoint record was retired before ResumeForTimed returned.
	if _, err := os.Stat(filepath.Join(localDir, retiredName)); err != nil {
		t.Fatalf("expected retired checkpoint record: %v", err)
	}
}

func TestPauseAndResumeHTTPEmitServerTimingHeaders(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, _ := h.goLocalAfter(60 * time.Second)
	srv, tok := testAuthServer(t, h.m, me)

	do := func(path string, body any) *httptest.ResponseRecorder {
		var b []byte
		if body != nil {
			b, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	pRec := do("/v1/sandboxes/"+id+"/pause", nil)
	if pRec.Code != http.StatusOK {
		t.Fatalf("pause status %d: %s", pRec.Code, pRec.Body.String())
	}
	if st := pRec.Header().Get("Server-Timing"); !strings.Contains(st, "host_total;dur=") {
		t.Fatalf("pause Server-Timing missing host_total: %q", st)
	}

	rRec := do("/v1/sandboxes/"+id+"/resume", map[string]any{"ttlSeconds": 300})
	if rRec.Code != http.StatusOK {
		t.Fatalf("resume status %d: %s", rRec.Code, rRec.Body.String())
	}
	st := rRec.Header().Get("Server-Timing")
	if !strings.HasPrefix(st, "host_total;dur=") {
		t.Fatalf("resume Server-Timing must lead with host_total so controller 16-metric cap never drops it: %q", st)
	}
	for _, want := range []string{"host_from_local;dur=", "host_activate;dur=", "host_retire;dur=", "host_clock;dur=", "host_save;dur=", "host_total;dur="} {
		if !strings.Contains(st, want) {
			t.Fatalf("resume Server-Timing %q missing %q", st, want)
		}
	}
	if woke := rRec.Header().Get("X-Sandbox-Woke"); !strings.HasPrefix(woke, "local; ") {
		t.Fatalf("expected X-Sandbox-Woke local header, got %q", woke)
	}
	var out map[string]any
	if err := json.Unmarshal(rRec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode resume json: %v", err)
	}
	if out["wakeFrom"] != StateLocal {
		t.Fatalf("expected wakeFrom=%q, got %v", StateLocal, out["wakeFrom"])
	}
}

type windowTrackingClone struct {
	*idleClone
	epoch int
	ended map[int]int
}

func (c *windowTrackingClone) WakeWindowCloser() func() {
	ep := c.epoch
	return func() { c.ended[ep]++ }
}

func TestManagerUseEndsWakeWindowOnDone(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, _ := h.goLocalAfter(60 * time.Second)
	s, err := h.m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	wt := &windowTrackingClone{idleClone: s.clone.(*idleClone), epoch: 1, ended: map[int]int{}}
	s.clone = wt
	s.mu.Unlock()

	// Two overlapping calls: the first returning does not close the window while the second is still in flight.
	done1, _, err := h.m.Use(t.Context(), me, id)
	if err != nil {
		t.Fatalf("Use 1: %v", err)
	}
	done2, _, err := h.m.Use(t.Context(), me, id)
	if err != nil {
		t.Fatalf("Use 2: %v", err)
	}
	done1()
	if wt.ended[1] != 0 {
		t.Fatalf("EndWakeWindow called while another call remained in flight: %d", wt.ended[1])
	}
	done2()
	if wt.ended[1] != 1 {
		t.Fatalf("EndWakeWindow calls = %d, want 1", wt.ended[1])
	}
	// Repeating done is idempotent.
	done2()
	if wt.ended[1] != 1 {
		t.Fatalf("duplicate done called EndWakeWindow again: %d", wt.ended[1])
	}

	// Instance-bound closer captured in epoch 1 never closes epoch 2's wake window.
	closer1 := h.m.WakeWindowCloser(me, id)
	wt.epoch = 2
	closer1()
	if wt.ended[2] != 0 || wt.ended[1] != 2 {
		t.Fatalf("stale closer touched epoch 2: ended=%v", wt.ended)
	}
}

func TestPreDialMuxLoopRetriesWhileReconnectSettles(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	reconnectDone := make(chan struct{})
	attempts := 0
	preDialMuxLoop(ctx, reconnectDone, time.Millisecond, func(context.Context) error {
		attempts++
		if attempts < 3 {
			return ErrNoDataPlane
		}
		return nil
	})
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
}

func TestPreDialMuxLoopStopsPromptlyOnNoAgentAfterReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	reconnectDone := make(chan struct{})
	close(reconnectDone)
	attempts := 0
	preDialMuxLoop(ctx, reconnectDone, time.Millisecond, func(context.Context) error {
		attempts++
		return ErrNoDataPlane
	})
	if attempts != 2 {
		t.Fatalf("attempts = %d, want 2 (initial + single post-reconnect check)", attempts)
	}
}

func TestPreDialMuxLoopAbortsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	reconnectDone := make(chan struct{})
	attempts := 0
	preDialMuxLoop(ctx, reconnectDone, 10*time.Millisecond, func(context.Context) error {
		attempts++
		cancel()
		return ErrNoDataPlane
	})
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
}

func TestManagerWakeThrottleLifecycle(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	var active atomic.Int32
	var begins atomic.Int32
	h.m.SetOnWakeBegin(func() func() {
		begins.Add(1)
		active.Add(1)
		var once sync.Once
		return func() {
			once.Do(func() { active.Add(-1) })
		}
	})

	id, _ := h.goLocalAfter(60 * time.Second)
	// Resume from StateLocal claims the wake throttle and holds it until WakeWindowCloser (first command done).
	if err := h.m.Pause(t.Context(), me, id); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.ResumeRev(t.Context(), me, id); err != nil {
		t.Fatal(err)
	}
	if begins.Load() != 1 || active.Load() != 1 {
		t.Fatalf("after StateLocal resume: begins=%d active=%d, want 1/1", begins.Load(), active.Load())
	}
	closer := h.m.WakeWindowCloser(me, id)
	if closer == nil {
		t.Fatal("expected non-nil WakeWindowCloser while wake throttle is held")
	}
	closer()
	if active.Load() != 0 {
		t.Fatalf("after WakeWindowCloser: active=%d, want 0", active.Load())
	}
	// Repeating closer is idempotent.
	closer()
	if active.Load() != 0 {
		t.Fatalf("after duplicate WakeWindowCloser: active=%d, want 0", active.Load())
	}

	// Pause also releases an active wake throttle immediately.
	id2, _ := h.goLocalAfter(60 * time.Second)
	if err := h.m.Pause(t.Context(), me, id2); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.ResumeRev(t.Context(), me, id2); err != nil {
		t.Fatal(err)
	}
	if active.Load() != 1 {
		t.Fatalf("second StateLocal resume: active=%d, want 1", active.Load())
	}
	if err := h.m.Pause(t.Context(), me, id2); err != nil {
		t.Fatal(err)
	}
	if active.Load() != 0 {
		t.Fatalf("after Pause: active=%d, want 0", active.Load())
	}
}

type extendedWakeTrackingClone struct {
	*idleClone
	mu     sync.Mutex
	values []bool
}

func (c *extendedWakeTrackingClone) SetExtendedWakeBoost(on bool) {
	c.mu.Lock()
	c.values = append(c.values, on)
	c.mu.Unlock()
}

type extendedWakeTrackingRuntime struct {
	*idleRuntime
	clones []*extendedWakeTrackingClone
}

func (r *extendedWakeTrackingRuntime) Templates() []string {
	return []string{"default", "blink-computer-spike-v4"}
}

func (r *extendedWakeTrackingRuntime) Restore(ctx context.Context, template, id string) (Clone, error) {
	c, err := r.idleRuntime.Restore(ctx, template, id)
	if err != nil {
		return nil, err
	}
	ec := &extendedWakeTrackingClone{idleClone: c.(*idleClone)}
	r.clones = append(r.clones, ec)
	return ec, nil
}

func TestExtendedWakeBoostOptInOnlyForPixelComputer(t *testing.T) {
	for _, tc := range []struct {
		tmpl string
		want bool
	}{
		{"blink-computer-spike-v4", true},
		{"blink-computer-spike-v4~4c4096m", true},
		{"team/acme/blink-computer-spike-v4", true},
		{"default", false},
		{"nextjs-v2", false},
		{"vite-v2~2c4096m", false},
		{"u0123456789abcdef0123456789abcdef", false},
		{"", false},
	} {
		if got := isPixelComputerTemplate(tc.tmpl); got != tc.want {
			t.Fatalf("isPixelComputerTemplate(%q) = %v, want %v", tc.tmpl, got, tc.want)
		}
	}

	root := t.TempDir()
	baseRT := &idleRuntime{t: t, root: root}
	rt := &extendedWakeTrackingRuntime{idleRuntime: baseRT}
	m := New(rt, Options{Max: 4, Idle: 30 * time.Second, LocalAfter: 60 * time.Second}, "h1")
	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	m.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	var active atomic.Int32
	m.SetOnWakeBegin(func() func() {
		active.Add(1)
		var once sync.Once
		return func() { once.Do(func() { active.Add(-1) }) }
	})

	// 1. Default template keeps 1 s wakeThrottleWindow and opts out of extended wake boost.
	crDefault, _, err := m.CreateWithOptions(t.Context(), me, "default", true, CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sDefault, _ := m.get(me, crDefault.ID)
	if wakeThrottleWindowFor(sDefault) != time.Second {
		t.Fatalf("default wakeThrottleWindowFor = %v, want 1s", wakeThrottleWindowFor(sDefault))
	}

	// 2. Pixel computer template opts into 2 s wakeThrottleWindow and keeps throttle past WakeWindowCloser until Pause.
	crPixel, _, err := m.CreateWithOptions(t.Context(), me, "blink-computer-spike-v4", true, CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sPixel, _ := m.get(me, crPixel.ID)
	if wakeThrottleWindowFor(sPixel) != 2*time.Second {
		t.Fatalf("pixel wakeThrottleWindowFor = %v, want 2s", wakeThrottleWindowFor(sPixel))
	}

	// 3. Hashed team template with explicit CreateOptions.ExtendedWakeBoost opts in too.
	crOptIn, _, err := m.CreateWithOptions(t.Context(), me, "default", true, CreateOptions{ExtendedWakeBoost: true})
	if err != nil {
		t.Fatal(err)
	}
	sOptIn, _ := m.get(me, crOptIn.ID)
	if wakeThrottleWindowFor(sOptIn) != 2*time.Second {
		t.Fatalf("opt-in wakeThrottleWindowFor = %v, want 2s", wakeThrottleWindowFor(sOptIn))
	}

	// Move all three sandboxes to StateLocal (setting sid on each fake idleClone so ToLocal writes its record).
	moveLocal := func(s *sandbox, ec *extendedWakeTrackingClone) {
		t.Helper()
		ec.sid = s.id
		s.mu.Lock()
		s.idle.state = StateWarm
		m.toLocal(t.Context(), s)
		st := s.idle.state
		s.mu.Unlock()
		if st != StateLocal {
			t.Fatalf("sandbox %s state = %q, want %q", s.id, st, StateLocal)
		}
	}
	moveLocal(sDefault, rt.clones[0])
	moveLocal(sPixel, rt.clones[1])
	moveLocal(sOptIn, rt.clones[2])

	if err := m.Pause(t.Context(), me, crDefault.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ResumeRev(t.Context(), me, crDefault.ID); err != nil {
		t.Fatal(err)
	}
	if active.Load() != 1 {
		t.Fatalf("default template wake did not acquire throttle: active=%d, want 1", active.Load())
	}
	if closer := m.WakeWindowCloser(me, crDefault.ID); closer != nil {
		closer()
	}
	if active.Load() != 0 {
		t.Fatalf("default template wake throttle did not end on WakeWindowCloser: active=%d", active.Load())
	}

	if err := m.Pause(t.Context(), me, crPixel.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ResumeRev(t.Context(), me, crPixel.ID); err != nil {
		t.Fatal(err)
	}
	if active.Load() != 1 {
		t.Fatalf("pixel template wake did not acquire throttle: active=%d, want 1", active.Load())
	}
	if closer := m.WakeWindowCloser(me, crPixel.ID); closer != nil {
		closer()
	}
	if active.Load() != 1 {
		t.Fatalf("pixel template wake throttle closed early on WakeWindowCloser: active=%d, want 1", active.Load())
	}
	// Pause still closes the opt-in wake throttle immediately.
	if err := m.Pause(t.Context(), me, crPixel.ID); err != nil {
		t.Fatal(err)
	}
	if active.Load() != 0 {
		t.Fatalf("pixel template wake throttle did not close on Pause: active=%d, want 0", active.Load())
	}

	if err := m.Pause(t.Context(), me, crOptIn.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ResumeRev(t.Context(), me, crOptIn.ID); err != nil {
		t.Fatal(err)
	}
	if active.Load() != 1 {
		t.Fatalf("opt-in template wake did not acquire throttle: active=%d, want 1", active.Load())
	}
	if closer := m.WakeWindowCloser(me, crOptIn.ID); closer != nil {
		closer()
	}
	if active.Load() != 1 {
		t.Fatalf("opt-in template wake throttle closed early on WakeWindowCloser: active=%d, want 1", active.Load())
	}
	if err := m.Pause(t.Context(), me, crOptIn.ID); err != nil {
		t.Fatal(err)
	}
	if active.Load() != 0 {
		t.Fatalf("opt-in template wake throttle did not close on Pause: active=%d, want 0", active.Load())
	}

	// Verify SetExtendedWakeBoost passed false for default and true for pixel + opt-in.
	if len(rt.clones) < 3 {
		t.Fatalf("expected 3 clones, got %d", len(rt.clones))
	}
	want := []bool{false, true, true}
	for i, w := range want {
		rt.clones[i].mu.Lock()
		got := append([]bool(nil), rt.clones[i].values...)
		rt.clones[i].mu.Unlock()
		if len(got) != 1 || got[0] != w {
			t.Fatalf("clone[%d] SetExtendedWakeBoost = %v, want [%v]", i, got, w)
		}
	}
}
