package sbx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClone struct {
	rt       *fakeRuntime
	running  atomic.Bool
	paused   atomic.Bool
	gone     atomic.Bool
	commands []string
	mu       sync.Mutex
}

func (c *fakeClone) Activate(context.Context) error { c.running.Store(true); return nil }
func (c *fakeClone) Exec(ctx context.Context, cmd string) (Result, error) {
	if !c.running.Load() || c.paused.Load() {
		return Result{}, errors.New("not running")
	}
	if strings.HasPrefix(cmd, "missing-tool") {
		return Result{Code: 127, Output: "sh: missing-tool: not found"}, nil
	}
	if cmd == "slow" {
		// A command that outlasts any timeout: the runtime gives up at the request's deadline.
		<-ctx.Done()
		return Result{}, ErrExecTimeout
	}
	c.mu.Lock()
	c.commands = append(c.commands, cmd)
	c.mu.Unlock()
	return Result{Code: 0, Output: "ran " + cmd}, nil
}
func (c *fakeClone) Pause(context.Context) error  { c.paused.Store(true); return nil }
func (c *fakeClone) Resume(context.Context) error { c.paused.Store(false); return nil }
func (c *fakeClone) Destroy() error {
	c.gone.Store(true)
	c.rt.destroyed.Add(1)
	return nil
}

type fakeRuntime struct {
	templates []string
	restored  atomic.Int64
	destroyed atomic.Int64
	fail      atomic.Bool
}

func (r *fakeRuntime) Restore(context.Context, string, string) (Clone, error) {
	if r.fail.Load() {
		return nil, errors.New("restore failed")
	}
	r.restored.Add(1)
	return &fakeClone{rt: r}, nil
}
func (r *fakeRuntime) Templates() []string {
	if r.templates != nil {
		return r.templates
	}
	return []string{"t2"}
}

var (
	me    = Owner{Team: "team", Session: "s1"}
	other = Owner{Team: "other", Session: "s1"}
	// sibling is the same team in another session: it must not reach the first session's sandboxes.
	sibling = Owner{Team: "team", Session: "s2"}
)

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestManagerReadyClonesAndLimits(t *testing.T) {
	rt := &fakeRuntime{}
	m := New(rt, Options{Ready: map[string]int{"t2": 2}, Max: 3}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 2 })

	a, err := m.Create(ctx, me, "t2", false)
	if err != nil || a.From != "ready" {
		t.Fatalf("first create: %+v %v", a, err)
	}
	// A ready clone ran the warm command before it was handed out.
	if res, err := m.Exec(ctx, me, a.ID, "node -v"); err != nil || res.Output != "ran node -v" {
		t.Fatalf("exec: %+v %v", res, err)
	}
	// Max 3: one live sandbox and two ready clones (one refilled).
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 2 })
	b, err := m.Create(ctx, me, "t2", false)
	if err != nil || b.From != "ready" {
		t.Fatalf("second create: %+v %v", b, err)
	}
	c, err := m.Create(ctx, me, "t2", false)
	if err != nil || c.From != "ready" {
		t.Fatalf("third create: %+v %v", c, err)
	}
	if _, err := m.Create(ctx, me, "t2", false); !errors.Is(err, ErrFull) {
		t.Fatalf("fourth create should be refused as full, got %v", err)
	}
	if _, err := m.Create(ctx, me, "nope", false); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("unknown template: %v", err)
	}
	// Another team, or another session of the same team, cannot reach the sandbox.
	if _, err := m.Exec(ctx, other, a.ID, "true"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other team: %v", err)
	}
	if _, err := m.Exec(ctx, sibling, a.ID, "true"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other session: %v", err)
	}
	if err := m.Destroy(sibling, a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other session destroy: %v", err)
	}
	if err := m.Destroy(me, a.ID); err != nil {
		t.Fatal(err)
	}
	// The freed room refills a ready clone.
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 1 })
	// Two live sandboxes and one ready clone fill the host, so a fresh restore is refused until one goes.
	if _, err := m.Create(ctx, me, "t2", true); !errors.Is(err, ErrFull) {
		t.Fatalf("fresh create on a full host: %v", err)
	}
	if err := m.Destroy(me, b.ID); err != nil {
		t.Fatal(err)
	}
	// The refill takes the freed room first (two ready clones), so the host is full again; then one more sandbox goes,
	// and with the ready pool at its target the room is the fresh create's.
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 2 })
	if err := m.Destroy(me, c.ID); err != nil {
		t.Fatal(err)
	}
	// fresh skips the ready clones.
	if d, err := m.Create(ctx, me, "t2", true); err != nil || d.From != "new" {
		t.Fatalf("fresh create: %+v %v", d, err)
	}
	if m.Stats().Ready["t2"] != 2 {
		t.Fatalf("the ready clones should still be there: %+v", m.Stats())
	}
}

func TestManagerCreatesNewWithoutReadyClonesAndPauses(t *testing.T) {
	rt := &fakeRuntime{}
	m := New(rt, Options{Max: 2}, "h1")
	ctx := context.Background()
	a, err := m.Create(ctx, me, "t2", false)
	if err != nil || a.From != "new" {
		t.Fatalf("create: %+v %v", a, err)
	}
	if err := m.Pause(ctx, me, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Exec(ctx, me, a.ID, "true"); !errors.Is(err, ErrPaused) {
		t.Fatalf("exec while paused: %v", err)
	}
	if err := m.Resume(ctx, me, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.Resume(ctx, me, a.ID); !errors.Is(err, ErrNotPaused) {
		t.Fatalf("second resume: %v", err)
	}
	if _, err := m.Exec(ctx, me, a.ID, "true"); err != nil {
		t.Fatal(err)
	}
	rt.fail.Store(true)
	if _, err := m.Create(ctx, me, "t2", false); err == nil {
		t.Fatal("create should fail when the restore fails")
	}
	// The failed restore gave its room back.
	rt.fail.Store(false)
	if _, err := m.Create(ctx, me, "t2", false); err != nil {
		t.Fatalf("room was not given back: %v", err)
	}
}

func signToken(priv ed25519.PrivateKey, c Claims) string {
	body, _ := json.Marshal(c)
	payload := "v1." + base64.RawURLEncoding.EncodeToString(body)
	return payload + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(payload)))
}

func TestVerifier(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1_800_000_000, 0)
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	good := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: now.Unix() + 300})
	if c, err := v.Verify(good); err != nil || c.Team != "acme" {
		t.Fatalf("good token: %+v %v", c, err)
	}
	for name, tok := range map[string]string{
		"expired":        signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: now.Unix() - 1}),
		"wrong key":      signToken(other, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: now.Unix() + 300}),
		"wrong scope":    signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "admin", Exp: now.Unix() + 300}),
		"no team":        signToken(priv, Claims{Session: "s1", Scope: "sandbox", Exp: now.Unix() + 300}),
		"no session":     signToken(priv, Claims{Team: "acme", Scope: "sandbox", Exp: now.Unix() + 300}),
		"lives too long": signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: now.Unix() + 3600}),
		"garbage":        "v1.e30.AAAA",
		"empty":          "",
	} {
		if _, err := v.Verify(tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A cached token still expires.
	now = now.Add(10 * time.Minute)
	if _, err := v.Verify(good); err == nil {
		t.Error("expired cached token accepted")
	}
	if _, err := NewVerifier("short", nil); err == nil {
		t.Error("bad public key accepted")
	}
}

func TestVerifierWaitsForTheKeyAndRevokesSessions(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1_800_000_000, 0)
	v, err := NewVerifier("", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: now.Unix() + 300})
	if _, err := v.Verify(tok); !errors.Is(err, errNoKey) || v.HasKey() {
		t.Fatalf("without a key every token waits: %v", err)
	}
	if err := v.SetKey(base64.RawURLEncoding.EncodeToString(pub)); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(tok); err != nil {
		t.Fatalf("after the key arrives: %v", err)
	}
	other := signToken(priv, Claims{Team: "acme", Session: "s2", Scope: "sandbox", Exp: now.Unix() + 300})
	v.Revoke([]string{"s1"}, now.Add(6*time.Minute))
	if _, err := v.Verify(tok); err == nil {
		t.Error("a revoked session's cached token was accepted")
	}
	if _, err := v.Verify(other); err != nil {
		t.Errorf("another session was revoked too: %v", err)
	}
	// A revocation ends after its time; a new token of the session works again.
	now = now.Add(7 * time.Minute)
	fresh := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: now.Unix() + 300})
	if _, err := v.Verify(fresh); err != nil {
		t.Errorf("after the revocation ended: %v", err)
	}
	// A rotated key refuses tokens signed with the old one.
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	_ = v.SetKey(base64.RawURLEncoding.EncodeToString(pub2))
	if _, err := v.Verify(fresh); err == nil {
		t.Error("a token signed with the old key was accepted after rotation")
	}
}

// Issue 445: only a call the controller carried (its token's carried claim) may choose a new sandbox's ID; a direct
// caller's create with an id is refused with a code and a fix, and an id is taken once.
func TestCreateIDOnlyFromCarriedCalls(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	m := New(&fakeRuntime{}, Options{Max: 4}, "h1")
	srv := httptest.NewServer((&Server{M: m, Tokens: v}).Handler())
	defer srv.Close()
	exp := time.Now().Unix() + 300
	direct := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp})
	carriedTok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp, Carried: true})
	create := func(token string, body map[string]string) (int, map[string]any) {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(body)
		req, _ := http.NewRequest("POST", srv.URL+"/v1/sandboxes", &buf)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}
	id := "h1-0123456789abcdef"

	t.Run("a direct create with an id is refused", func(t *testing.T) {
		code, out := create(direct, map[string]string{"template": "t2", "id": id})
		if code != http.StatusBadRequest || out["code"] != "id_not_allowed" || out["fix"] == "" {
			t.Fatalf("direct create with id: %d %v", code, out)
		}
		if len(m.List(Owner{Team: "acme", Session: "s1"})) != 0 {
			t.Fatal("the refused create made a sandbox")
		}
		// The refusal spent nothing: the controller can still use that id.
		if m.spent[id] {
			t.Fatal("a refused direct create spent the id")
		}
	})
	t.Run("a direct create without an id still works", func(t *testing.T) {
		code, out := create(direct, map[string]string{"template": "t2"})
		if code != http.StatusCreated || out["id"] == id {
			t.Fatalf("direct create: %d %v", code, out)
		}
	})
	t.Run("a carried create with a well-formed id is taken once", func(t *testing.T) {
		code, out := create(carriedTok, map[string]string{"template": "t2", "id": id})
		if code != http.StatusCreated || out["id"] != id {
			t.Fatalf("carried create: %d %v", code, out)
		}
		code, out = create(carriedTok, map[string]string{"template": "t2", "id": id})
		if code != http.StatusConflict || out["code"] != "id_taken" || out["fix"] == "" {
			t.Fatalf("second carried create of the same id: %d %v", code, out)
		}
		if err := m.Destroy(Owner{Team: "acme", Session: "s1"}, id); err != nil {
			t.Fatal(err)
		}
		if code, out := create(carriedTok, map[string]string{"template": "t2", "id": id}); code != http.StatusConflict || out["code"] != "id_taken" {
			t.Fatalf("a carried create reusing an ended sandbox's id: %d %v", code, out)
		}
	})
	t.Run("a malformed id or another host's prefix is refused", func(t *testing.T) {
		for _, bad := range []string{"h2-0123456789abcdef", "h1-0123", "h1-0123456789ABCDEF", "h1-0123456789abcdeg", "h1_0123456789abcdef", "../h1-0123456789abcdef"} {
			code, out := create(carriedTok, map[string]string{"template": "t2", "id": bad})
			if code != http.StatusBadRequest || out["code"] != "bad_id" || out["fix"] == "" {
				t.Errorf("%q: %d %v", bad, code, out)
			}
		}
	})
}

func TestServerFlow(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	rt := &fakeRuntime{}
	m := New(rt, Options{Ready: map[string]int{"t2": 1}, Max: 4}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 1 })
	srv := httptest.NewServer((&Server{M: m, Tokens: v}).Handler())
	defer srv.Close()
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})

	call := func(method, path, token string, body any) (int, map[string]any) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, srv.URL+path, &buf)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}

	if code, _ := call("POST", "/v1/sandboxes", "", map[string]string{"template": "t2"}); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	code, out := call("POST", "/v1/sandboxes", tok, map[string]string{"template": "t2", "exec": "node -v"})
	if code != http.StatusCreated || out["from"] != "ready" {
		t.Fatalf("create: %d %v", code, out)
	}
	if ex, _ := out["exec"].(map[string]any); ex["output"] != "ran node -v" {
		t.Fatalf("inline exec: %v", out)
	}
	id, _ := out["id"].(string)
	if code, out := call("POST", "/v1/sandboxes/"+id+"/exec", tok, map[string]string{"cmd": "true"}); code != 200 || out["output"] != "ran true" {
		t.Fatalf("exec: %d %v", code, out)
	}
	if code, _ := call("POST", "/v1/sandboxes/"+id+"/pause", tok, nil); code != 200 {
		t.Fatalf("pause: %d", code)
	}
	if code, _ := call("POST", "/v1/sandboxes/"+id+"/exec", tok, map[string]string{"cmd": "true"}); code != http.StatusConflict {
		t.Fatalf("exec while paused: %d", code)
	}
	if code, _ := call("POST", "/v1/sandboxes/"+id+"/resume", tok, nil); code != 200 {
		t.Fatalf("resume: %d", code)
	}
	if code, out := call("GET", "/v1/sandboxes", tok, nil); code != 200 || len(out["sandboxes"].([]any)) != 1 {
		t.Fatalf("list: %d %v", code, out)
	}
	session2 := signToken(priv, Claims{Team: "acme", Session: "s2", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	if code, _ := call("POST", "/v1/sandboxes/"+id+"/exec", session2, map[string]string{"cmd": "true"}); code != http.StatusNotFound {
		t.Fatalf("another session's exec: %d", code)
	}
	other := signToken(priv, Claims{Team: "other", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	if code, out := call("GET", "/v1/sandboxes", other, nil); code != 200 || len(out["sandboxes"].([]any)) != 0 {
		t.Fatalf("another team's list: %d %v", code, out)
	}
	if code, _ := call("POST", "/v1/sandboxes", tok, map[string]string{"template": "missing"}); code != http.StatusNotFound {
		t.Fatalf("unknown template: %d", code)
	}
	if code, _ := call("DELETE", "/v1/sandboxes/"+id, tok, nil); code != http.StatusNoContent {
		t.Fatalf("destroy: %d", code)
	}
	if code, _ := call("DELETE", "/v1/sandboxes/"+id, tok, nil); code != http.StatusNotFound {
		t.Fatalf("destroy twice: %d", code)
	}
}

func TestKeySource(t *testing.T) {
	file := t.TempDir() + "/key"
	_ = os.WriteFile(file, []byte("abc\n"), 0o600)
	if _, err := KeySource(true, "", file); err == nil {
		t.Error("a host with a controller accepted a local key file")
	}
	if k, err := KeySource(true, "", ""); err != nil || k != "" {
		t.Errorf("a host with a controller waits for its key: %q %v", k, err)
	}
	if k, err := KeySource(true, "launch", ""); err != nil || k != "launch" {
		t.Errorf("the launch config's key: %q %v", k, err)
	}
	if k, err := KeySource(false, "", file); err != nil || k != "abc" {
		t.Errorf("a standalone host's key file: %q %v", k, err)
	}
	if _, err := KeySource(false, "", ""); err == nil {
		t.Error("a standalone host without a key started")
	}
}

func TestServerAnswers503UntilTheKeyArrives(t *testing.T) {
	v, _ := NewVerifier("", nil)
	srv := httptest.NewServer((&Server{M: New(&fakeRuntime{}, Options{Max: 1}, "h1"), Tokens: v}).Handler())
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/v1/stats", nil)
	req.Header.Set("Authorization", "Bearer v1.x.y")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("got %d, want 503", res.StatusCode)
	}
}

func TestAllReportsEverySandboxWithItsOwner(t *testing.T) {
	m := New(&fakeRuntime{}, Options{Max: 4}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	a, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	b, err := m.Create(ctx, other, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, other, b.ID); err != nil {
		t.Fatal(err)
	}
	all := m.All()
	if len(all) != 2 || all[0].ID != a.ID || all[0].Owner != me || all[1].ID != b.ID || all[1].Owner != other {
		t.Fatalf("all %+v", all)
	}
	if all[0].Paused || !all[1].Paused || all[0].Template != "t2" {
		t.Fatalf("all %+v", all)
	}
	// A session's own list still shows only its sandboxes.
	if l := m.List(me); len(l) != 1 || l[0].ID != a.ID {
		t.Fatalf("list %+v", l)
	}
}

// meteredClone is a clone that tells the meter where its counters are.
type meteredClone struct{ fakeClone }

func (c *meteredClone) MeterTarget() (string, int, string) {
	return "/sys/fs/cgroup/odr/d1/vm7", 4242, "tap7"
}

type meteredRuntime struct{ fakeRuntime }

func (r *meteredRuntime) Restore(context.Context, string, string) (Clone, error) {
	return &meteredClone{fakeClone{rt: &r.fakeRuntime}}, nil
}

func TestVMsListsOwnedSandboxesForTheMeter(t *testing.T) {
	rt := &meteredRuntime{}
	m := New(rt, Options{Ready: map[string]int{"t2": 1}, Max: 4, Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 4096}}}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 1 })
	if vms := m.VMs(); len(vms) != 0 {
		t.Fatalf("a ready clone is the host's own stock, charged to nobody: %+v", vms)
	}
	a, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, me, a.ID); err != nil {
		t.Fatal(err)
	}
	vms := m.VMs()
	if len(vms) != 1 {
		t.Fatalf("one owned sandbox: %+v", vms)
	}
	v := vms[0]
	if v.ID != a.ID || v.Team != "team" || v.Kind != "sandbox" || v.Cgroup != "/sys/fs/cgroup/odr/d1/vm7" ||
		v.PID != 4242 || v.Tap != "tap7" || v.VCPUs != 2 || v.MemMiB != 4096 || !v.Paused {
		t.Fatalf("the sandbox as the meter sees it: %+v", v)
	}
}

func TestASandboxEndsWhenItsLifetimeIsOver(t *testing.T) {
	rt := &fakeRuntime{}
	m := New(rt, Options{Max: 2}, "h1")
	now := time.Now()
	m.now = func() time.Time { return now }
	c, err := m.Create(context.Background(), me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Expire(me, c.ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	m.expire()
	if len(m.List(me)) != 1 {
		t.Fatal("ended before its lifetime")
	}
	now = now.Add(time.Minute)
	m.expire()
	if len(m.List(me)) != 0 || rt.destroyed.Load() != 1 {
		t.Fatalf("still alive after its lifetime: %d listed, %d destroyed", len(m.List(me)), rt.destroyed.Load())
	}
}

func TestAHugeLifetimeIsRefusedNotWrapped(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	m := New(&fakeRuntime{}, Options{Max: 2}, "h1")
	srv := httptest.NewServer((&Server{M: m, Tokens: v}).Handler())
	defer srv.Close()
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	// 2^62 seconds wraps time.Duration negative when multiplied; it must be refused, not end the sandbox at once.
	req, _ := http.NewRequest("POST", srv.URL+"/v1/sandboxes", strings.NewReader(`{"template":"t2","ttlSeconds":4611686018427387904}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Fatalf("a huge lifetime answered %d", res.StatusCode)
	}
}

// A command on the control-agent path takes the request's timeoutMs (it was refused before), and one that runs past
// it answers 504 instead of an internal error.
func TestExecTakesTheRequestTimeoutAndAnswers504PastIt(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	m := New(&fakeRuntime{}, Options{Ready: map[string]int{"t2": 1}, Max: 2}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 1 })
	srv := httptest.NewServer((&Server{M: m, Tokens: v}).Handler())
	defer srv.Close()
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	call := func(path string, body any) (int, map[string]any) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", srv.URL+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}
	code, out := call("/v1/sandboxes", map[string]string{"template": "t2"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	if code, out := call("/v1/sandboxes/"+id+"/exec", map[string]any{"cmd": "true", "timeoutMs": 5000}); code != 200 || out["output"] != "ran true" {
		t.Fatalf("exec with timeoutMs: %d %v", code, out)
	}
	t0 := time.Now()
	if code, out := call("/v1/sandboxes/"+id+"/exec", map[string]any{"cmd": "slow", "timeoutMs": 100}); code != http.StatusGatewayTimeout {
		t.Fatalf("exec past its timeout: %d %v", code, out)
	}
	if d := time.Since(t0); d > 5*time.Second {
		t.Fatalf("the timeout took %v", d)
	}
	if code, out := call("/v1/sandboxes/"+id+"/exec", map[string]any{"cmd": "true"}); code != 200 || out["output"] != "ran true" {
		t.Fatalf("exec after a timeout: %d %v", code, out)
	}
	if code, _ := call("/v1/sandboxes/"+id+"/exec", map[string]any{"cmd": "true", "timeoutMs": 3_600_001}); code != http.StatusBadRequest {
		t.Fatalf("timeoutMs past an hour: %d", code)
	}

	// A long command holds no lock: another exec, a list and the host's sandbox walk answer while it runs.
	slow := make(chan int, 1)
	go func() {
		code, _ := call("/v1/sandboxes/"+id+"/exec", map[string]any{"cmd": "slow", "timeoutMs": 1500})
		slow <- code
	}()
	time.Sleep(100 * time.Millisecond)
	t0 = time.Now()
	if code, out := call("/v1/sandboxes/"+id+"/exec", map[string]any{"cmd": "true"}); code != 200 || out["output"] != "ran true" {
		t.Fatalf("exec beside a long one: %d %v", code, out)
	}
	req, _ := http.NewRequest("GET", srv.URL+"/v1/sandboxes", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != 200 {
		t.Fatalf("list beside a long exec: %v", err)
	}
	_, _ = m.All(), m.VMs()
	if d := time.Since(t0); d > 500*time.Millisecond {
		t.Fatalf("calls beside a long exec waited %v", d)
	}
	if code := <-slow; code != http.StatusGatewayTimeout {
		t.Fatalf("the long exec: %d", code)
	}
}

// Issue 358 item 2: a key rotation that lands while a token is being checked refuses the token if its key is gone,
// at once and on every later call: the check is made again against the new set, and nothing is cached from the old.
func TestARotationDuringACheckRefusesARemovedKeysToken(t *testing.T) {
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, _, _ := ed25519.GenerateKey(rand.Reader)
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pubA), nil)
	if err != nil {
		t.Fatal(err)
	}
	tok := signToken(privA, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	once := false
	v.checked = func() {
		if !once {
			once = true
			_ = v.SetKeys([]string{base64.RawURLEncoding.EncodeToString(pubB)}) // A is removed mid-check
		}
	}
	if _, err := v.Verify(tok); err == nil {
		t.Fatal("a token of a key removed during its check was accepted")
	}
	v.checked = nil
	if _, err := v.Verify(tok); err == nil {
		t.Fatal("a token of a removed key was accepted later (cached from the old set)")
	}
	// A token of a key still in the set is unaffected.
	_ = v.SetKeys([]string{base64.RawURLEncoding.EncodeToString(pubA), base64.RawURLEncoding.EncodeToString(pubB)})
	if _, err := v.Verify(tok); err != nil {
		t.Fatalf("a token of a key in the set: %v", err)
	}
}

// Issue 447: the host runs one warm command for every template's ready clones; on a template without the tool it
// exits 127, and the clone is still made, with nothing logged as a failure.
func TestAWarmCommandThatFailsStillMakesReadyClones(t *testing.T) {
	// Managers that earlier tests left stopping still write to the process's logger, so the capture is locked and only
	// this manager's own line about a ready clone counts.
	var mu sync.Mutex
	var logs strings.Builder
	out := log.Writer()
	log.SetOutput(writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return logs.Write(p) }))
	t.Cleanup(func() { log.SetOutput(out) })
	rt := &fakeRuntime{}
	m := New(rt, Options{Ready: map[string]int{"t2": 2}, Max: 3, WarmCommand: "missing-tool -v"}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	waitFor(t, func() bool { return m.Stats().Ready["t2"] == 2 })
	mu.Lock()
	got := logs.String()
	mu.Unlock()
	if strings.Contains(got, "ready clone for t2 failed") {
		t.Fatalf("a warm command's exit 127 was logged as a failure: %s", got)
	}
}
