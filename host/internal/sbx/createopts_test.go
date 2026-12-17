package sbx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// workRuntime is muxRuntime whose sandboxes' file trees hold /work, as an image with a WORKDIR does.
type workRuntime struct{ muxRuntime }

func (r *workRuntime) Restore(ctx context.Context, a, b string) (Clone, error) {
	c, err := r.muxRuntime.Restore(ctx, a, b)
	if err == nil {
		_ = os.MkdirAll(filepath.Join(c.(*muxClone).root, "work"), 0o755)
	}
	return c, err
}

// A create's workdir, env and startCmd apply as at the relay: the start command runs in the background in the
// workdir with the env, commands that name no directory run there, and PUT /env changes the env of later commands.
func TestACreatesWorkdirEnvAndStartCmdApplyToItsCommands(t *testing.T) {
	srv, priv := dpServer(t, &workRuntime{muxRuntime{t: t}})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	code, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "workdir": "/work",
		"env": map[string]string{"A": "1"}, "startCmd": "pwd > started.txt; echo \"a=$A\" >> started.txt"})
	if code != 201 || sb["startPid"] == nil || sb["workdir"] != "/work" {
		t.Fatalf("create %d %v", code, sb)
	}
	base := "/v1/sandboxes/" + sb["id"].(string)
	var got string
	waitFor(t, func() bool {
		code, _, b := c.do("GET", base+"/files?path=/work/started.txt", nil)
		got = string(b)
		return code == 200 && strings.Contains(got, "a=1")
	})
	if !strings.Contains(got, "/work\n") {
		t.Fatalf("the start command ran elsewhere: %q", got)
	}
	_, procs := c.json("GET", base+"/processes", nil)
	if !strings.Contains(strings.ReplaceAll(toJSON(procs), " ", ""), `"pid":`) {
		t.Fatalf("processes %v", procs)
	}
	_, ex := c.json("POST", base+"/exec", map[string]any{"cmd": "pwd"})
	if out, _ := ex["stdout"].(string); !strings.HasSuffix(out, "/work\n") {
		t.Fatalf("exec without a cwd ran in %q", out)
	}
	_, ex = c.json("POST", base+"/exec", map[string]any{"cmd": "pwd", "cwd": "/"})
	if out, _ := ex["stdout"].(string); strings.HasSuffix(out, "/work\n") {
		t.Fatalf("an explicit cwd was not kept: %q", out)
	}
	code, env := c.json("PUT", base+"/env", map[string]any{"set": map[string]string{"B": "2"}, "unset": []string{"A"}})
	if code != 200 || toJSON(env["envNames"]) != `["B"]` {
		t.Fatalf("env %d %v", code, env)
	}
	_, ex = c.json("POST", base+"/exec", map[string]any{"cmd": "echo \"$A-$B\""})
	if ex["stdout"] != "-2\n" {
		t.Fatalf("env after the update: %v", ex)
	}
	if code, _ := c.json("PUT", base+"/env", map[string]any{"set": map[string]string{"1bad": "x"}}); code != 400 {
		t.Fatalf("a bad name was taken: %d", code)
	}
	if code, out := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "workdir": "relative"}); code != 400 {
		t.Fatalf("a relative workdir: %d %v", code, out)
	}
	if code, out := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "onTimeout": "sleep"}); code != 400 {
		t.Fatalf("a bad onTimeout: %d %v", code, out)
	}
	// A start command that cannot start fails the create, and the sandbox is not left behind.
	code, out := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "workdir": "/missing", "startCmd": "true"})
	if code != 400 || !strings.Contains(toJSON(out), "start_failed") {
		t.Fatalf("a start that fails: %d %v", code, out)
	}
	_, list := c.json("GET", "/v1/sandboxes", nil)
	if n := len(list["sandboxes"].([]any)); n != 1 {
		t.Fatalf("%d sandboxes after a failed start", n)
	}
}

// onTimeout "pause": at the end of its lifetime the sandbox is paused, not ended, and says so in its events.
func TestOnTimeoutPausePausesTheSandboxAtTheEndOfItsLifetime(t *testing.T) {
	srv, priv := dpServer(t, &muxRuntime{t: t})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, paused := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "ttlSeconds": 1, "onTimeout": "pause"})
	_, ended := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "ttlSeconds": 1})
	if paused["onTimeout"] != "pause" {
		t.Fatalf("create %v", paused)
	}
	find := func(id string) map[string]any {
		_, list := c.json("GET", "/v1/sandboxes", nil)
		for _, x := range list["sandboxes"].([]any) {
			if m := x.(map[string]any); m["id"] == id {
				return m
			}
		}
		return nil
	}
	waitWithin(t, 10*time.Second, func() bool {
		p := find(paused["id"].(string))
		return find(ended["id"].(string)) == nil && p != nil && p["paused"] == true
	})
	p := find(paused["id"].(string))
	if p["expiresAt"] != nil || !strings.Contains(toJSON(p["events"]), "paused_on_timeout") {
		t.Fatalf("paused sandbox %v", p)
	}
	// A resume gives it its lifetime again (it pauses again at its end), or the resume's own ttlSeconds.
	code, res := c.json("POST", "/v1/sandboxes/"+paused["id"].(string)+"/resume", nil)
	if code != 200 || res["expiresAt"] == nil {
		t.Fatalf("resume %d %v", code, res)
	}
	waitWithin(t, 10*time.Second, func() bool { p := find(paused["id"].(string)); return p != nil && p["paused"] == true })
	code, res = c.json("POST", "/v1/sandboxes/"+paused["id"].(string)+"/resume", map[string]any{"ttlSeconds": 600})
	end, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(res["expiresAt"]))
	if code != 200 || time.Until(end) < 590*time.Second {
		t.Fatalf("resume with ttlSeconds %d %v", code, res)
	}
	if code, _ := c.json("POST", "/v1/sandboxes/"+ended["id"].(string)+"/resume", map[string]any{"ttlSeconds": -1}); code != 400 {
		t.Fatalf("a negative ttlSeconds: %d", code)
	}
}

// An onTimeout "pause" sandbox whose host is being reclaimed is never ended at its deadline (which would delete the
// checkpoint its recovery needs); a recovery that says the lifetime was cleared drops the checkpoint's deadline.
func TestAnInterruptedPauseOnTimeoutSandboxIsNotEndedAtItsDeadline(t *testing.T) {
	m := New(&muxRuntime{t: t}, Options{Max: 4}, "h1")
	o := Owner{Team: "acme", Session: "s1"}
	cr, _, err := m.CreateWithOptions(context.Background(), o, "t2", false, CreateOptions{PauseOnTimeout: true})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := m.get(o, cr.ID)
	s.mu.Lock()
	s.interrupted = true
	s.expires = time.Now().Add(-time.Second)
	s.mu.Unlock()
	m.expire()
	if _, err := m.get(o, cr.ID); err != nil {
		t.Fatalf("an interrupted pause-on-timeout sandbox was ended: %v", err)
	}
	s.mu.Lock()
	s.interrupted = false
	s.mu.Unlock()
	if _, err := m.RecoverAdopted(context.Background(), o, cr.ID, RecoverOptions{ClearExpires: true}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	cleared, events := s.expires.IsZero(), toJSON(s.events)
	s.mu.Unlock()
	if !cleared || strings.Contains(events, "paused_on_timeout") {
		t.Fatalf("a cleared lifetime: expires cleared %v, events %s", cleared, events)
	}
}

// The environment's limits hold for the whole environment after a change, each change has a larger revision, and the
// environment is kept in the sandbox's record.
func TestEnvChangesKeepTheLimitsAndAreRecorded(t *testing.T) {
	m := New(&muxRuntime{t: t}, Options{Max: 4}, "h1")
	o := Owner{Team: "acme", Session: "s1"}
	cr, _, err := m.CreateWithOptions(context.Background(), o, "t2", false, CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	big := map[string]string{}
	for i := range 150 {
		big[fmt.Sprintf("A%d", i)] = "x"
	}
	st1, err := m.SetEnv(o, cr.ID, big, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	more := map[string]string{}
	for i := range 60 {
		more[fmt.Sprintf("B%d", i)] = "x"
	}
	if _, err := m.SetEnv(o, cr.ID, more, nil, nil, true); !errors.Is(err, ErrInvalidEnv) {
		t.Fatalf("a change past 200 variables in all: %v", err)
	}
	st2, err := m.SetEnv(o, cr.ID, map[string]string{"C": "1", "K": "secret-value"}, []string{"A0"}, []string{"K"}, true)
	if err != nil || st2.Rev <= st1.Rev || len(st2.Names) != 151 || toJSON(st2.SecretNames) != `["K"]` {
		t.Fatalf("env %d, rev %d after %d, %v", len(st2.Names), st2.Rev, st1.Rev, err)
	}
	// Without the secrets scope, a secret is neither set, changed nor removed, and nothing of the change is made.
	for _, c := range []struct {
		set    map[string]string
		unset  []string
		secret []string
	}{
		{map[string]string{"K": "x"}, nil, nil},
		{nil, []string{"K"}, nil},
		{map[string]string{"N": "x"}, nil, []string{"N"}},
		{map[string]string{"D": "1", "K": "x"}, nil, nil},
	} {
		if _, err := m.SetEnv(o, cr.ID, c.set, c.unset, c.secret, false); !errors.Is(err, ErrSecretsScope) {
			t.Fatalf("%v without the scope: %v", c, err)
		}
	}
	if st, err := m.SetEnv(o, cr.ID, map[string]string{"D": "1"}, nil, nil, false); err != nil || len(st.Names) != 152 {
		t.Fatalf("a plain change without the scope: %v %d", err, len(st.Names))
	}
	// A secret's removal leaves a plain variable of the same name alone.
	if st, err := m.SetEnvSecrets(o, cr.ID, nil, nil, nil, []string{"C"}, true); err != nil || !strings.Contains(toJSON(st.Names), `"C"`) {
		t.Fatalf("a secret removal took a plain variable: %v %v", err, st.Names)
	}
	// A secret replaced by a plain value, with the scope, is said dropped (the controller audits it).
	if st, err := m.SetEnv(o, cr.ID, map[string]string{"K": "plain"}, nil, nil, true); err != nil || toJSON(st.Dropped) != `["K"]` {
		t.Fatalf("a secret replaced by a plain value: %v %v", err, st.Dropped)
	}
	s, _ := m.get(o, cr.ID)
	s.mu.Lock()
	var rec localRecord
	raw := recordOf(s)
	_ = json.Unmarshal(raw, &rec)
	s.mu.Unlock()
	// The record keeps the plain variables, never a value that came from secrets.
	if rec.Env["C"] != "1" || len(restoredEnv(rec.Env)) != 152 || strings.Contains(string(raw), "secret-value") {
		t.Fatalf("record env %d", len(rec.Env))
	}
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// waitWithin is waitFor with its own limit, for conditions on the manager's 2-second lifetime check.
func waitWithin(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A pause-on-timeout sandbox the lease had already paused, whose lifetime then ends, stays paused for its lifetime: a
// renewed lease does not start it again.
func TestALifetimePauseOutlastsALeasePause(t *testing.T) {
	m := New(&muxRuntime{t: t}, Options{Max: 4}, "h1")
	o := Owner{Team: "acme", Session: "s1"}
	cr, _, err := m.CreateWithOptions(context.Background(), o, "t2", false, CreateOptions{PauseOnTimeout: true})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := m.get(o, cr.ID)
	s.mu.Lock()
	s.paused, s.leasePaused = true, true
	s.expires = time.Now().Add(-time.Second)
	s.mu.Unlock()
	m.expire()
	s.mu.Lock()
	paused, leasePaused, expires := s.paused, s.leasePaused, s.expires
	s.mu.Unlock()
	if !paused || leasePaused || !expires.IsZero() {
		t.Fatalf("paused %v, lease paused %v, expires %v", paused, leasePaused, expires)
	}
}

func TestCreateWithTTLSecondsSetsExpiresAtInRegistrationWithoutSecondExpireWrite(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	m := New(&muxRuntime{t: t}, Options{Max: 4}, "h1")
	fixed := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	// Assign m.now before starting m.Run so background goroutines never race on it.
	m.now = func() time.Time { return fixed }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go m.Run(ctx)
	api := &Server{M: m, Tokens: v}
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	code, out := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "ttlSeconds": 120})
	if code != 201 {
		t.Fatalf("create %d %v", code, out)
	}
	want := fixed.Add(120 * time.Second)
	gotExp, err := time.Parse(time.RFC3339Nano, fmt.Sprint(out["expiresAt"]))
	if err != nil || !gotExp.Equal(want) {
		t.Fatalf("expiresAt = %v (err %v), want %v", out["expiresAt"], err, want)
	}
	s, err := api.M.get(Owner{Team: "acme", Session: "s1"}, out["id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	gotSExp, gotTTL, gotRev, gotCreated := s.expires, s.ttl, s.lifeRev, s.created
	raw := recordOf(s)
	s.mu.Unlock()
	if !gotSExp.Equal(want) || gotTTL != 120*time.Second {
		t.Fatalf("sandbox expires=%v ttl=%v, want %v / 120s", gotSExp, gotTTL, want)
	}
	// Single registration write: lifeRev equals initial created.UnixMicro() (no second bumpLifeRev from Expire).
	if gotRev != gotCreated.UnixMicro() {
		t.Fatalf("lifeRev = %d, want initial %d (single registration write)", gotRev, gotCreated.UnixMicro())
	}
	var rec localRecord
	if err := json.Unmarshal(raw, &rec); err != nil || !rec.Expires.Equal(want) {
		t.Fatalf("record expires = %v (err %v), want %v", rec.Expires, err, want)
	}
}
