package sbx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A ready-only create (readyWaitMs) on a host whose pool ran dry while a refill is under way waits only its own short
// wait for that fill, not fillWaitCap, then refuses with ErrNoReadyClone and restores nothing: the controller sends it
// to its next host inside the caller's budget. The fill still lands, and the next ready-only create takes it.
func TestAReadyOnlyCreateWaitsItsOwnWaitForAFillThenRefuses(t *testing.T) {
	rt := newGatedRuntime()
	m := New(rt, Options{Ready: map[string]int{"t2": 1}, Max: 4}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		m.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-runDone
	})
	<-rt.entered // the pool's first fill is under way, held by the runtime
	const wait = 120 * time.Millisecond
	t0 := time.Now()
	_, _, err := m.CreateWithOptions(ctx, me, "t2", false, CreateOptions{ReadyWait: wait})
	took := time.Since(t0)
	if !errors.Is(err, ErrNoReadyClone) {
		t.Fatalf("ready-only create with no ready clone = %v, want ErrNoReadyClone", err)
	}
	if took < wait-20*time.Millisecond {
		t.Fatalf("it refused after %v, before its wait (%v) for the fill under way", took, wait)
	}
	if took >= fillWaitCap/2 {
		t.Fatalf("it refused after %v: its own wait (%v) did not bound fillWaitCap (%v)", took, wait, fillWaitCap)
	}
	if got := rt.restored.Load(); got != 0 {
		t.Fatalf("clones restored: %d, want 0 (a ready-only create makes no new clone)", got)
	}
	if st := m.Stats(); st.Live != 0 || st.Arriving != 0 {
		t.Fatalf("after the refusal: %d live, %d arriving; want none", st.Live, st.Arriving)
	}
	close(rt.release)
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 1 })
	cr, _, err := m.CreateWithOptions(ctx, me, "t2", false, CreateOptions{ReadyWait: wait})
	if err != nil || cr.From != "ready" {
		t.Fatalf("ready-only create once the fill landed: %+v %v, want from ready", cr, err)
	}
}

// With nothing ready and no fill under way, a ready-only create refuses at once; a create without readyWaitMs (an
// older controller) restores a new clone as before.
func TestAReadyOnlyCreateWithNoFillRefusesAtOnceAndOthersAreUnchanged(t *testing.T) {
	rt := &fakeRuntime{}
	m := New(rt, Options{Max: 4}, "h1")
	ctx := context.Background()
	t0 := time.Now()
	if _, _, err := m.CreateWithOptions(ctx, me, "t2", false, CreateOptions{ReadyWait: 300 * time.Millisecond}); !errors.Is(err, ErrNoReadyClone) {
		t.Fatalf("ready-only create, nothing ready or filling = %v, want ErrNoReadyClone", err)
	}
	if took := time.Since(t0); took >= 250*time.Millisecond {
		t.Fatalf("it refused after %v; with no fill under way there is nothing to wait for", took)
	}
	if got := rt.restored.Load(); got != 0 {
		t.Fatalf("clones restored: %d, want 0", got)
	}
	cr, _, err := m.CreateWithOptions(ctx, me, "t2", false, CreateOptions{})
	if err != nil || cr.From != "new" {
		t.Fatalf("create without readyWaitMs: %+v %v, want from new (unchanged)", cr, err)
	}
	// Fresh asks for a new clone by name: it never is a ready-only create.
	cr, _, err = m.CreateWithOptions(ctx, me, "t2", true, CreateOptions{})
	if err != nil || cr.From != "new" {
		t.Fatalf("fresh create: %+v %v", cr, err)
	}
}

// The host answers a ready-only create it has no ready clone for 503 no_ready_clone, with no Retry-After (the
// controller's next host takes it at once), and a create body without readyWaitMs is unchanged.
func TestReadyWaitMsOnTheCreateRoute(t *testing.T) {
	rt := &fakeRuntime{}
	m := New(rt, Options{Max: 4}, "h1")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	srv := httptest.NewServer((&Server{M: m, Tokens: v}).Handler())
	defer srv.Close()
	tok := signToken(priv, Claims{Team: "team", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	post := func(payload map[string]any) (*http.Response, string) {
		t.Helper()
		body, _ := json.Marshal(payload)
		req, _ := http.NewRequest("POST", srv.URL+"/v1/sandboxes", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res, string(out)
	}
	res, out := post(map[string]any{"template": "t2", "readyWaitMs": 200})
	if res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(out, `"code":"no_ready_clone"`) {
		t.Fatalf("ready-only create with nothing ready = %d %s, want 503 no_ready_clone", res.StatusCode, out)
	}
	if ra := res.Header.Get("Retry-After"); ra != "" {
		t.Fatalf("Retry-After %q on no_ready_clone, want none", ra)
	}
	if got := rt.restored.Load(); got != 0 {
		t.Fatalf("clones restored: %d, want 0", got)
	}
	res, out = post(map[string]any{"template": "t2"})
	if res.StatusCode != http.StatusCreated || !strings.Contains(out, `"from":"new"`) {
		t.Fatalf("create without readyWaitMs = %d %s, want 201 from new", res.StatusCode, out)
	}
	// Fresh asks for a new clone by name: readyWaitMs never makes it ready-only.
	res, out = post(map[string]any{"template": "t2", "fresh": true, "readyWaitMs": 200})
	if res.StatusCode != http.StatusCreated || !strings.Contains(out, `"from":"new"`) {
		t.Fatalf("fresh create with readyWaitMs = %d %s, want 201 from new", res.StatusCode, out)
	}
}

// A claim that is not ready-only keeps its old answer when its context has ended: the deadline check is the
// ready-only create's alone.
func TestOnlyAReadyOnlyClaimChecksItsContextEachAdmissionPass(t *testing.T) {
	rt := &fakeRuntime{}
	m := New(rt, Options{Ready: map[string]int{"t2": 1}, Max: 4}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		m.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-runDone
	})
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 1 })
	done, cancelled := context.WithCancel(context.Background())
	cancelled()
	called := false
	if err := m.admitVM(done, start{kind: startReady, t: "t2", team: me.Team}, func() { called = true }); err != nil || !called {
		t.Fatalf("a ready claim that is not ready-only, its context ended: err %v, committed %v; want it admitted as before", err, called)
	}
	if err := m.admitVM(done, start{kind: startReady, t: "t2", team: me.Team, readyOnly: true}, func() {}); !errors.Is(err, context.Canceled) {
		t.Fatalf("a ready-only claim past its deadline: %v, want its context's error", err)
	}
}
