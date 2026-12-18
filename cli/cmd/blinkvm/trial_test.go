package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const trialKey = "odr_trial_k3y_SECRET_1111111111111111"

// oldKey is a key a project already has, which a test replaces.
const oldKey = "odr_old_k3y_SECRET_fedcba9876543210"

// fakeAPI is the hosted API's trial and sign-in routes; each test sets the handlers it needs.
type fakeAPI struct {
	mu     sync.Mutex
	calls  []string
	routes map[string]func(w http.ResponseWriter, body map[string]any, r *http.Request)
}

func (f *fakeAPI) count(route string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == route {
			n++
		}
	}
	return n
}

func newFakeAPI(t *testing.T, routes map[string]func(http.ResponseWriter, map[string]any, *http.Request)) (*fakeAPI, *httptest.Server) {
	t.Helper()
	f := &fakeAPI{routes: routes}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route := r.Method + " " + r.URL.Path
		f.mu.Lock()
		f.calls = append(f.calls, route)
		f.mu.Unlock()
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		h, ok := f.routes[route]
		if !ok {
			writeJSON(w, 404, apiErr("not_found", "no route "+route))
			return
		}
		h(w, body, r)
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func apiErr(code, msg string) map[string]any {
	return map[string]any{"error": map[string]any{"code": code, "message": msg}}
}

// isolate gives the test its own working directory, config and environment.
func isolate(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("BLINK_SANDBOX_CONFIG", filepath.Join(t.TempDir(), "config.json"))
	for _, k := range []string{"BLINK_SANDBOX_URL", "SANDBOX_API_URL", "BLINK_SANDBOX_API_KEY", "SANDBOX_API_KEY", "BLINK_SANDBOX_JSON"} {
		t.Setenv(k, "")
	}
	old := pollDelay
	pollDelay = func(int) time.Duration { return time.Millisecond }
	t.Cleanup(func() { pollDelay = old })
	return dir
}

func powValid(challenge, nonce string, bits int) bool {
	sum := sha256.Sum256([]byte(challenge + ":" + nonce))
	// Reference check on the hex form: every full zero nibble, then the remaining bits of the next one.
	h := hex.EncodeToString(sum[:])
	for i := 0; i < bits/4; i++ {
		if h[i] != '0' {
			return false
		}
	}
	if r := bits % 4; r > 0 {
		var v byte
		c := h[bits/4]
		if c >= 'a' {
			v = c - 'a' + 10
		} else {
			v = c - '0'
		}
		return v>>(4-r) == 0
	}
	return true
}

var trialBody = map[string]any{
	"id": "trl_1", "expiresAt": "2026-12-18T21:41:00Z", "sandboxMinutes": 10.0, "maxSandboxes": 2.0,
	"maxSandboxSeconds": 600.0, "sizes": []any{"small"}, "network": "registries", "allowHosts": []any{"registry.npmjs.org"},
}

// trialRoutes answers a challenge and creates a trial when the proof of work is right.
func trialRoutes(t *testing.T) map[string]func(http.ResponseWriter, map[string]any, *http.Request) {
	n := 0
	return map[string]func(http.ResponseWriter, map[string]any, *http.Request){
		"POST /api/v1/trials/challenge": func(w http.ResponseWriter, _ map[string]any, _ *http.Request) {
			n++
			writeJSON(w, 200, map[string]any{"challenge": "ch_" + string(rune('a'+n)), "difficulty": 10, "algorithm": "sha256",
				"expiresAt": "2026-12-17T22:00:00Z", "how": "sha256"})
		},
		"POST /api/v1/trials": func(w http.ResponseWriter, b map[string]any, r *http.Request) {
			nonce := str(b["nonce"])
			if !powValid(str(b["challenge"]), nonce, 10) || len(nonce) > 20 || strings.Trim(nonce, "0123456789") != "" {
				writeJSON(w, 403, apiErr("pow_invalid", "bad nonce"))
				return
			}
			if !strings.HasPrefix(str(b["client"]), "blinkvm-cli/") || str(b["project"]) == "" {
				t.Errorf("trial body %v", b)
			}
			if r.Header.Get("Authorization") != "" {
				t.Errorf("trial create sent a key")
			}
			writeJSON(w, 201, map[string]any{"apiKey": trialKey, "apiUrl": hostedAPIURL,
				"team": map[string]any{"id": "team_t", "slug": "trial-x", "name": "Trial X"}, "trial": trialBody,
				"claimUrl": "https://app.blinkvm.dev/app/claim#ct_abc", "next": "load .env.local"})
		},
	}
}

func noKeyIn(t *testing.T, where string, outs ...string) {
	t.Helper()
	for _, o := range outs {
		if strings.Contains(o, trialKey) || strings.Contains(o, trialKey[:20]) || strings.Contains(o, oldKey) || strings.Contains(o, oldKey[:18]) {
			t.Fatalf("the key was printed in %s: %q", where, o)
		}
	}
}

func TestInitCreatesATrialAndNeverPrintsTheKey(t *testing.T) {
	dir := isolate(t)
	_, srv := newFakeAPI(t, trialRoutes(t))
	g := globals{url: srv.URL, masker: newSecretMasker(), verbose: true}
	out, errOut, err := captureStdoutStderr(t, func() error { return run(g, []string{"init"}) })
	if err != nil {
		t.Fatalf("init: %v\n%s", err, errOut)
	}
	noKeyIn(t, "init output", out, errOut)
	for _, want := range []string{
		"Created a free BlinkVM trial for team Trial X (10 sandbox-minutes, 2 sandboxes at once, package registries only).\n" +
			"Saved BLINK_SANDBOX_API_KEY to .env.local (git-ignored, readable only by you).\n" +
			"Added .env.local to .gitignore.\n" +
			"It ends ",
		" unless you claim it. To keep this team, open this link, sign in, click Claim and add a card:\n  https://app.blinkvm.dev/app/claim#ct_abc\n" +
			"Keep this link private: anyone with it can claim this team.\n" +
			`Next: load .env.local in your code (Python: load_dotenv(".env.local"); Node: node --env-file=.env.local app.mjs).`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout lacks %q:\n%s", want, out)
		}
	}
	if !strings.HasPrefix(errOut, "Starting a free trial...\n") || !strings.Contains(errOut, "Solving the 10-bit sign-up check...") {
		t.Fatalf("stderr %q", errOut)
	}
	info, err := os.Stat(filepath.Join(dir, ".env.local"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("env file %v %v", info, err)
	}
	if b, _ := os.ReadFile(".env.local"); string(b) != apiKeyVar+"="+trialKey+"\n" {
		t.Fatalf("env file %q", b)
	}
	if b, _ := os.ReadFile(".gitignore"); string(b) != ".env.local\n" {
		t.Fatalf(".gitignore %q", b)
	}

	// --json in another project: one object, no key.
	t.Chdir(t.TempDir())
	out, errOut, err = captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, json: true, masker: newSecretMasker()}, []string{"init"})
	})
	if err != nil {
		t.Fatal(err)
	}
	noKeyIn(t, "init --json", out, errOut)
	if errOut != "Starting a free trial...\n" {
		t.Fatalf("stderr without --verbose names the check: %q", errOut)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("json %q: %v", out, err)
	}
	if v["ok"] != true || v["mode"] != "trial" || v["envFile"] != ".env.local" || v["claimUrl"] == "" || v["trial"] == nil {
		t.Fatalf("json %v", v)
	}
	if _, ok := v["apiKey"]; ok {
		t.Fatal("json carries apiKey")
	}
}

func TestInitWithAKeyAlreadySetChecksItInstead(t *testing.T) {
	isolate(t)
	if err := os.WriteFile(".env.local", []byte("OTHER=1\n"+apiKeyVar+"="+trialKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	usageStatus := 200
	routes := trialRoutes(t)
	routes["GET /v1/usage"] = func(w http.ResponseWriter, _ map[string]any, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+trialKey {
			t.Errorf("auth %q", r.Header.Get("Authorization"))
		}
		if usageStatus != 200 {
			writeJSON(w, usageStatus, apiErr("unauthorized", "bad key"))
			return
		}
		writeJSON(w, 200, map[string]any{"team": "team_t", "totalUsd": 0.0})
	}
	routes["GET /api/v1/trials/current"] = func(w http.ResponseWriter, _ map[string]any, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"status": "active", "team": map[string]any{"name": "Trial X"}, "trial": trialBody,
			"usage": map[string]any{"sandboxSecondsUsed": 90.0, "sandboxSecondsHeld": 0.0, "sandboxSecondsLeft": 510.0, "running": 0.0}})
	}
	f, srv := newFakeAPI(t, routes)
	out, errOut, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init"})
	})
	if err != nil {
		t.Fatal(err)
	}
	noKeyIn(t, "existing", out, errOut)
	want := "BlinkVM is already set up here: team Trial X, key from .env.local.\n" +
		"Free trial: 1.5 of 10 sandbox-minutes used, 8.5 left; it ends "
	if !strings.HasPrefix(out, want) ||
		!strings.HasSuffix(out, "\nTo keep this team, run `blinkvm claim` for its link (a new link replaces earlier ones).\n") {
		t.Fatalf("stdout %q", out)
	}
	if f.count("POST /api/v1/trials/challenge") != 0 {
		t.Fatal("made a new trial although a key was set")
	}

	// --force makes a new one and replaces the line, keeping the others.
	_, errOut, err = captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init", "--force"})
	})
	if err != nil {
		t.Fatalf("--force: %v %s", err, errOut)
	}
	if f.count("POST /api/v1/trials") != 1 {
		t.Fatal("--force made no trial")
	}
	_ = usageStatus
	if b, _ := os.ReadFile(".env.local"); string(b) != "OTHER=1\n"+apiKeyVar+"="+trialKey+"\n" {
		t.Fatalf("env file %q", b)
	}
}

func needGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
}

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
}

func TestInitRefusesATrackedEnvFile(t *testing.T) {
	needGit(t)
	dir := isolate(t)
	gitIn(t, dir, "init", "-q")
	_ = os.WriteFile(".env.local", []byte("A=1\n"), 0o644)
	gitIn(t, dir, "add", ".env.local")
	f, srv := newFakeAPI(t, trialRoutes(t))
	_, _, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init"})
	})
	var u usageErr
	if !errors.As(err, &u) || !strings.Contains(err.Error(), "tracked by git") {
		t.Fatalf("tracked env file: %v", err)
	}
	if _, _, fix := describe(err); !strings.Contains(fix, "git rm --cached .env.local") {
		t.Fatalf("fix %q", fix)
	}
	if f.count("POST /api/v1/trials/challenge") != 0 {
		t.Fatal("asked for a trial before the git check")
	}
	if b, _ := os.ReadFile(".env.local"); string(b) != "A=1\n" {
		t.Fatalf("env file changed: %q", b)
	}
}

func TestInitRefusesASymlinkedEnvFile(t *testing.T) {
	needGit(t)
	dir := isolate(t)
	gitIn(t, dir, "init", "-q")
	target := filepath.Join("config", "app.env")
	_ = os.MkdirAll("config", 0o755)
	_ = os.WriteFile(target, []byte("A=1\n"), 0o644)
	gitIn(t, dir, "add", target)
	if err := os.Symlink(target, ".env.local"); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	f, srv := newFakeAPI(t, trialRoutes(t))
	_, _, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init"})
	})
	var u usageErr
	if !errors.As(err, &u) || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlinked env file: %v", err)
	}
	if f.count("POST /api/v1/trials/challenge") != 0 {
		t.Fatal("asked for a trial before the link check")
	}
	if b, _ := os.ReadFile(target); string(b) != "A=1\n" {
		t.Fatalf("the linked file changed: %q", b)
	}
	if err := writeEnvKey(".env.local", apiKeyVar, "x"); err == nil {
		t.Fatal("wrote through a symbolic link")
	}
}

func TestInitAddsTheEnvFileToGitignore(t *testing.T) {
	needGit(t)
	dir := isolate(t)
	gitIn(t, dir, "init", "-q")
	_ = os.WriteFile(".gitignore", []byte("node_modules"), 0o644)
	_, srv := newFakeAPI(t, trialRoutes(t))
	if _, errOut, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init"})
	}); err != nil {
		t.Fatal(err, errOut)
	}
	if b, _ := os.ReadFile(".gitignore"); string(b) != "node_modules\n.env.local\n" {
		t.Fatalf(".gitignore %q", b)
	}
	cmd := exec.Command("git", "check-ignore", "-q", ".env.local")
	cmd.Dir = dir
	if cmd.Run() != nil {
		t.Fatal("git does not ignore .env.local")
	}
	// An already-ignored file leaves .gitignore alone.
	if added, err := ensureGitIgnored(".env.local"); err != nil || added {
		t.Fatal(added, err)
	}
	if b, _ := os.ReadFile(".gitignore"); string(b) != "node_modules\n.env.local\n" {
		t.Fatalf(".gitignore changed again: %q", b)
	}
}

func TestInitWithoutGitStillWritesGitignore(t *testing.T) {
	isolate(t)
	old := gitBinary
	gitBinary = "git-that-does-not-exist"
	t.Cleanup(func() { gitBinary = old })
	_ = os.WriteFile(".gitignore", []byte("dist\n"), 0o644)
	if added, err := ensureGitIgnored(".env.local"); err != nil || !added {
		t.Fatal(added, err)
	}
	if b, _ := os.ReadFile(".gitignore"); string(b) != "dist\n.env.local\n" {
		t.Fatalf(".gitignore %q", b)
	}
}

func TestWriteEnvKeyReplacesOnlyTheKeyLine(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".env.local")
	before := "A=1\r\n# BLINK_SANDBOX_API_KEY=commented\n  export BLINK_SANDBOX_API_KEY=\"old\" \nB='two words' # note\nLAST=no newline"
	if err := os.WriteFile(p, []byte(before), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeEnvKey(p, apiKeyVar, "new_key"); err != nil {
		t.Fatal(err)
	}
	want := "A=1\r\n# BLINK_SANDBOX_API_KEY=commented\n  export BLINK_SANDBOX_API_KEY=new_key\nB='two words' # note\nLAST=no newline"
	if b, _ := os.ReadFile(p); string(b) != want {
		t.Fatalf("got  %q\nwant %q", b, want)
	}
	if info, _ := os.Stat(p); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}
	// No line yet: appended after a newline, the rest untouched.
	if err := writeEnvKey(p, "OTHER", "x"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != want+"\r\nOTHER=x\r\n" {
		t.Fatalf("append %q", b)
	}
	if v := envFileValue(p, "B"); v != "two words" {
		t.Fatalf("B = %q", v)
	}
	if v := envFileValue(p, apiKeyVar); v != "new_key" {
		t.Fatalf("key = %q", v)
	}
}

func TestSolveChallengeMatchesAReferenceCheck(t *testing.T) {
	for _, ch := range []string{"abc", "ch_0123456789", "émoji-ok"} {
		nonce, err := solveChallenge(t.Context(), ch, 12)
		if err != nil {
			t.Fatal(err)
		}
		if nonce == "" || len(nonce) > 20 || strings.Trim(nonce, "0123456789") != "" {
			t.Fatalf("nonce %q", nonce)
		}
		if !powValid(ch, nonce, 12) {
			t.Fatalf("nonce %q for %q fails the reference check", nonce, ch)
		}
	}
	if _, err := solveChallenge(t.Context(), "x", 41); err == nil {
		t.Fatal("solved 41 bits")
	}
}

func TestInitRetriesOnceOnAUsedChallenge(t *testing.T) {
	isolate(t)
	routes := trialRoutes(t)
	create := routes["POST /api/v1/trials"]
	first := true
	routes["POST /api/v1/trials"] = func(w http.ResponseWriter, b map[string]any, r *http.Request) {
		if first {
			first = false
			writeJSON(w, 409, apiErr("challenge_used", "challenge already used"))
			return
		}
		create(w, b, r)
	}
	f, srv := newFakeAPI(t, routes)
	if _, errOut, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init"})
	}); err != nil {
		t.Fatal(err, errOut)
	}
	if f.count("POST /api/v1/trials/challenge") != 2 || f.count("POST /api/v1/trials") != 2 {
		t.Fatalf("calls %v", f.calls)
	}

	// A second refusal is reported, not retried again.
	t.Chdir(t.TempDir())
	routes["POST /api/v1/trials"] = func(w http.ResponseWriter, _ map[string]any, _ *http.Request) {
		writeJSON(w, 403, apiErr("pow_invalid", "bad"))
	}
	_, _, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init"})
	})
	var api *APIError
	if !errors.As(err, &api) || api.Code != "pow_invalid" {
		t.Fatalf("err %v", err)
	}
}

func TestInitTrialLimitSaysWhatToRun(t *testing.T) {
	isolate(t)
	routes := trialRoutes(t)
	routes["POST /api/v1/trials"] = func(w http.ResponseWriter, _ map[string]any, _ *http.Request) {
		writeJSON(w, 429, apiErr("trial_limit", "this network made a trial in the last day"))
	}
	_, srv := newFakeAPI(t, routes)
	_, _, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init"})
	})
	var buf bytes.Buffer
	printErrorMasked(&buf, err, false, nil)
	want := "blinkvm: trial_limit (429): this network made a trial in the last day\n  fix: run `blinkvm init --login` to use your account instead"
	if !strings.HasPrefix(buf.String(), want) {
		t.Fatalf("error text %q", buf.String())
	}
	if _, err := os.Stat(".env.local"); err == nil {
		t.Fatal("wrote an env file after a refusal")
	}
}

// lastStartProject is the project the last sign-in start named ("" for none).
var lastStartProject string

func signInRoutes(t *testing.T, final func(http.ResponseWriter), pendingPolls int) (map[string]func(http.ResponseWriter, map[string]any, *http.Request), *int) {
	polls := 0
	return map[string]func(http.ResponseWriter, map[string]any, *http.Request){
		"POST /api/v1/auth/cli": func(w http.ResponseWriter, b map[string]any, _ *http.Request) {
			if !strings.HasPrefix(str(b["client"]), "blinkvm-cli/") {
				t.Errorf("client %v", b)
			}
			lastStartProject = str(b["project"])
			writeJSON(w, 201, map[string]any{"deviceCode": "dc_secret_device_code", "userCode": "WXYZ-1234",
				"verificationUri": "https://app.blinkvm.dev/app/cli?code=WXYZ-1234", "expiresIn": 600, "interval": 2})
		},
		"POST /api/v1/auth/cli/token": func(w http.ResponseWriter, b map[string]any, _ *http.Request) {
			if str(b["deviceCode"]) == "" {
				t.Errorf("poll without a device code")
			}
			polls++
			if polls <= pendingPolls {
				writeJSON(w, 202, map[string]any{"status": "pending", "interval": 2, "verificationUri": "x"})
				return
			}
			final(w)
		},
	}, &polls
}

func approved(w http.ResponseWriter) {
	writeJSON(w, 200, map[string]any{"apiKey": trialKey, "apiUrl": hostedAPIURL, "keyId": "kid_1",
		"expiresAt": nil, "team": map[string]any{"id": "team_k", "slug": "kai", "name": "Example Team"}, "approvedBy": "kai"})
}

// approvedMember is a member's approval: the key lasts 90 days.
func approvedMember(w http.ResponseWriter) {
	writeJSON(w, 200, map[string]any{"apiKey": trialKey, "apiUrl": hostedAPIURL, "keyId": "kid_2",
		"expiresAt": "2027-03-18T12:00:00Z", "team": map[string]any{"id": "team_k", "slug": "kai", "name": "Example Team"},
		"approvedBy": "sam"})
}

func TestInitLoginWaitsForApproval(t *testing.T) {
	isolate(t)
	old := waitNoticeEvery
	waitNoticeEvery = 0
	t.Cleanup(func() { waitNoticeEvery = old })
	routes, polls := signInRoutes(t, approved, 2)
	_, srv := newFakeAPI(t, routes)
	out, errOut, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init", "--login"})
	})
	if err != nil {
		t.Fatal(err, errOut)
	}
	noKeyIn(t, "init --login", out, errOut)
	if strings.Contains(out+errOut, "dc_secret_device_code") {
		t.Fatal("printed the device code")
	}
	if lastStartProject == "" {
		t.Fatal("init --login did not name the project")
	}
	link := "https://app.blinkvm.dev/app/cli?code=WXYZ-1234"
	if *polls != 3 || strings.Count(errOut, link) != 1 || !strings.Contains(errOut, "to give this project a BlinkVM key") ||
		!strings.Contains(errOut, "Your code is WXYZ-1234: check that the page shows it") {
		t.Fatalf("polls %d stderr %q", *polls, errOut)
	}
	if strings.Count(errOut, "Still waiting for approval (10 min left)...\n") != 2 {
		t.Fatalf("waiting lines %q", errOut)
	}
	if !strings.HasPrefix(out, "Approved by kai.\nSaved BLINK_SANDBOX_API_KEY for team Example Team to .env.local (git-ignored, readable only by you).\n") ||
		strings.Contains(out, "expires") {
		t.Fatalf("stdout %q", out)
	}
	if envFileValue(".env.local", apiKeyVar) != trialKey {
		t.Fatal("key not saved")
	}
	if _, err := os.Stat(pendingPath()); err == nil {
		t.Fatal("the pending sign-in was not removed")
	}
}

// A new team waits for its first card: the sign-in's answer says so, with its first run and the card link, and init
// --login prints that one line (and --json carries the fields).
func TestInitLoginPrintsTheCardStep(t *testing.T) {
	const card = "https://app.blinkvm.dev/app/billing?team=kai&card=add"
	next := "Your first sandbox runs now: one small sandbox with no network, for up to 5 minutes. Add a card to keep going after your first run: " + card
	withCard := func(w http.ResponseWriter) {
		writeJSON(w, 200, map[string]any{"apiKey": trialKey, "apiUrl": hostedAPIURL, "keyId": "kid_3", "expiresAt": nil,
			"team": map[string]any{"id": "team_k", "slug": "kai", "name": "Example Team"}, "approvedBy": "kai",
			"cardRequired": true, "cardUrl": card, "firstRun": map[string]any{"minutes": 5}, "next": next})
	}
	isolate(t)
	routes, _ := signInRoutes(t, withCard, 0)
	_, srv := newFakeAPI(t, routes)
	out, errOut, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init", "--login"})
	})
	if err != nil {
		t.Fatal(err, errOut)
	}
	noKeyIn(t, "init --login card step", out, errOut)
	if !strings.Contains(out, "\n"+next+"\n") {
		t.Fatalf("stdout %q", out)
	}
	// --json carries the card step's fields.
	isolate(t)
	routes, _ = signInRoutes(t, withCard, 0)
	_, srv = newFakeAPI(t, routes)
	out, _, err = captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, json: true, masker: newSecretMasker()}, []string{"init", "--login"})
	})
	if err != nil {
		t.Fatal(err)
	}
	var j map[string]any
	if json.Unmarshal([]byte(out), &j) != nil || j["cardRequired"] != true || j["cardUrl"] != card || j["next"] != next {
		t.Fatalf("json %q", out)
	}
	// A team with a card prints no card step.
	isolate(t)
	routes, _ = signInRoutes(t, approved, 0)
	_, srv = newFakeAPI(t, routes)
	out, _, _ = captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init", "--login"})
	})
	if strings.Contains(out, "card") {
		t.Fatalf("stdout for a team with a card %q", out)
	}
}

func TestInitLoginDeniedAndExpired(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
		want   string
	}{{403, "access_denied", "denied"}, {410, "expired_token", "expired"}} {
		t.Run(tc.code, func(t *testing.T) {
			isolate(t)
			routes, _ := signInRoutes(t, func(w http.ResponseWriter) { writeJSON(w, tc.status, apiErr(tc.code, tc.code)) }, 1)
			_, srv := newFakeAPI(t, routes)
			_, _, err := captureStdoutStderr(t, func() error {
				return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init", "--login"})
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v", err)
			}
			if _, _, fix := describe(err); !strings.Contains(fix, "again") {
				t.Fatalf("fix %q", fix)
			}
			if _, err := os.Stat(".env.local"); err == nil {
				t.Fatal("wrote a key")
			}
			if _, err := os.Stat(pendingPath()); err == nil {
				t.Fatal("kept the pending sign-in")
			}
		})
	}
}

func TestInitLoginResumesThePendingSignIn(t *testing.T) {
	isolate(t)
	routes, _ := signInRoutes(t, approved, 0)
	f, srv := newFakeAPI(t, routes)
	abs, _ := filepath.Abs(".env.local")
	if err := savePendingAll(map[string]pendingSignIn{"init:" + abs: {URL: srv.URL, DeviceCode: "dc_earlier",
		UserCode: "OLD-0001", VerificationURI: "https://app.blinkvm.dev/app/cli?code=OLD-0001",
		ExpiresAt: time.Now().Add(5 * time.Minute).UnixMilli(), Interval: 2}}); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(pendingPath()); info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode %v", info.Mode())
	}
	token := routes["POST /api/v1/auth/cli/token"]
	routes["POST /api/v1/auth/cli/token"] = func(w http.ResponseWriter, b map[string]any, r *http.Request) {
		if str(b["deviceCode"]) != "dc_earlier" {
			t.Errorf("polled %v, not the earlier sign-in", b["deviceCode"])
		}
		token(w, b, r)
	}
	out, errOut, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init", "--login"})
	})
	if err != nil {
		t.Fatal(err, errOut)
	}
	if f.count("POST /api/v1/auth/cli") != 0 {
		t.Fatal("started a new sign-in instead of resuming")
	}
	if !strings.Contains(errOut, "Still waiting for the sign-in started earlier") || !strings.Contains(errOut, "OLD-0001") {
		t.Fatalf("stderr %q", errOut)
	}
	noKeyIn(t, "resumed", out, errOut)
	if envFileValue(".env.local", apiKeyVar) != trialKey {
		t.Fatal("key not saved")
	}
}

func TestClaimPrintsTheLinkOrWhatHappened(t *testing.T) {
	isolate(t)
	_ = os.WriteFile(".env.local", []byte(apiKeyVar+"="+trialKey+"\n"), 0o600)
	claimed := false
	routes := map[string]func(http.ResponseWriter, map[string]any, *http.Request){
		"POST /api/v1/trials/current/claim-link": func(w http.ResponseWriter, _ map[string]any, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+trialKey {
				t.Errorf("auth %q", r.Header.Get("Authorization"))
			}
			if claimed {
				writeJSON(w, 409, apiErr("trial_claimed", "claimed"))
				return
			}
			writeJSON(w, 200, map[string]any{"claimUrl": "https://app.blinkvm.dev/app/claim#ct_new", "expiresAt": "2026-12-18T21:41:00Z", "note": "n"})
		},
		"GET /api/v1/trials/current": func(w http.ResponseWriter, _ map[string]any, _ *http.Request) {
			writeJSON(w, 200, map[string]any{"status": "claimed", "team": map[string]any{"name": "Acme"},
				"claimedAt": "2026-12-17T20:00:00Z", "keyKept": false, "trial": trialBody, "usage": map[string]any{}})
		},
	}
	_, srv := newFakeAPI(t, routes)
	out, errOut, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"claim"})
	})
	if err != nil {
		t.Fatal(err, errOut)
	}
	noKeyIn(t, "claim", out, errOut)
	if !strings.HasPrefix(out, "Open this link, sign in, click Claim, then add a card to keep this trial's team:\n"+
		"  https://app.blinkvm.dev/app/claim#ct_new\n"+
		"Keep this link private: anyone with it can claim this team.\n"+
		"It works until ") || !strings.HasSuffix(out, "; earlier claim links stop working.\n") {
		t.Fatalf("stdout %q", out)
	}
	claimed = true
	out, _, err = captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"claim"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "is now the full team Acme") || !strings.Contains(out, "This key was revoked") {
		t.Fatalf("claimed stdout %q", out)
	}
	routes["POST /api/v1/trials/current/claim-link"] = func(w http.ResponseWriter, _ map[string]any, _ *http.Request) {
		writeJSON(w, 401, apiErr("not_a_trial_key", "not a trial key"))
	}
	usageStatus := 200
	routes["GET /v1/usage"] = func(w http.ResponseWriter, _ map[string]any, _ *http.Request) {
		if usageStatus != 200 {
			writeJSON(w, usageStatus, apiErr("token_revoked", "this token was revoked"))
			return
		}
		writeJSON(w, 200, map[string]any{"team": "team_f", "totalUsd": 1.0})
	}
	out, _, err = captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"claim"})
	})
	if err != nil || out != "The key from .env.local belongs to a full team already, so there is nothing to claim.\n" {
		t.Fatalf("non-trial key: %v %q", err, out)
	}
	// A key the API no longer takes is not a full team's.
	usageStatus = 401
	out, _, err = captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"claim"})
	})
	if !errors.Is(err, errNoLogin) || !strings.Contains(err.Error(), "no longer works (it was revoked)") || strings.Contains(out, "full team") {
		t.Fatalf("revoked key: %v %q", err, out)
	}
	// An unreachable check is never an answer.
	usageStatus = 503
	_, _, err = captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"claim"})
	})
	if err == nil || !strings.Contains(err.Error(), "could not be reached") {
		t.Fatalf("503: %v", err)
	}
}

func TestLoginDefaultsToTheBrowserApproval(t *testing.T) {
	isolate(t)
	routes, _ := signInRoutes(t, approvedMember, 1)
	_, srv := newFakeAPI(t, routes)
	_, errOut, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"login"})
	})
	if err != nil {
		t.Fatal(err, errOut)
	}
	noKeyIn(t, "login", errOut)
	if !strings.Contains(errOut, "Open this link and click Approve to sign in the BlinkVM CLI (it works until ") ||
		strings.Contains(errOut, "project") || !strings.Contains(errOut, "as team Example Team (approved by sam)") ||
		!strings.Contains(errOut, "This key expires ") {
		t.Fatalf("stderr %q", errOut)
	}
	if lastStartProject != "" {
		t.Fatalf("login named a project %q", lastStartProject)
	}
	cfg := loadConfig()
	if cfg.Token != trialKey || cfg.URL != hostedAPIURL || cfg.TeamName != "Example Team" {
		t.Fatalf("config %+v", cfg)
	}

	// --json: one object with who approved it and when the key expires.
	_ = saveConfig(Config{})
	routes2, _ := signInRoutes(t, approvedMember, 0)
	_, srv2 := newFakeAPI(t, routes2)
	out, errOut, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv2.URL, json: true, masker: newSecretMasker()}, []string{"login"})
	})
	if err != nil {
		t.Fatal(err, errOut)
	}
	noKeyIn(t, "login --json", out, errOut)
	var v map[string]any
	if err := json.Unmarshal([]byte(out), &v); err != nil || v["approvedBy"] != "sam" || v["expiresAt"] != "2027-03-18T12:00:00Z" {
		t.Fatalf("json %q %v", out, err)
	}
}

func TestWhoamiShowsATrial(t *testing.T) {
	isolate(t)
	t.Setenv(apiKeyVar, trialKey)
	_, srv := newFakeAPI(t, map[string]func(http.ResponseWriter, map[string]any, *http.Request){
		"GET /v1/usage": func(w http.ResponseWriter, _ map[string]any, _ *http.Request) {
			writeJSON(w, 200, map[string]any{"team": "team_t", "totalUsd": 0.0, "month": "2026-12"})
		},
		"GET /api/v1/trials/current": func(w http.ResponseWriter, _ map[string]any, _ *http.Request) {
			writeJSON(w, 200, map[string]any{"status": "active", "trial": trialBody,
				"team": map[string]any{"id": "team_t", "name": "my-app (trial)"},
				"usage": map[string]any{"sandboxSecondsUsed": 60.0, "sandboxSecondsHeld": 240.0, "sandboxSecondsLeft": 300.0,
					"running": 2.0}})
		},
	})
	out, _, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"whoami"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "Team my-app (trial) at "+srv.URL+".\n") || strings.Contains(out, "spent") ||
		!strings.Contains(out, "Free trial: 1.0 of 10 sandbox-minutes used, 4.0 held by 2 running sandboxes, 5.0 left; it ends ") ||
		!strings.Contains(out, "`blinkvm claim`") {
		t.Fatalf("whoami %q", out)
	}
}

func TestWhoamiNamesAFullTeamAndNeverGuessesFromAFailedCheck(t *testing.T) {
	isolate(t)
	trialsStatus := 401
	_, srv := newFakeAPI(t, map[string]func(http.ResponseWriter, map[string]any, *http.Request){
		"GET /v1/usage": func(w http.ResponseWriter, _ map[string]any, _ *http.Request) {
			writeJSON(w, 200, map[string]any{"team": "team_k", "totalUsd": 1.5, "month": "2026-12"})
		},
		"GET /api/v1/trials/current": func(w http.ResponseWriter, _ map[string]any, _ *http.Request) {
			if trialsStatus == 401 {
				writeJSON(w, 401, apiErr("not_a_trial_key", "not a trial key"))
				return
			}
			writeJSON(w, trialsStatus, apiErr("internal", "boom"))
		},
	})
	if err := saveConfig(Config{URL: srv.URL, Token: oldKey, TeamName: "Example Team"}); err != nil {
		t.Fatal(err)
	}
	out, errOut, err := captureStdoutStderr(t, func() error {
		return run(globals{masker: newSecretMasker()}, []string{"whoami"})
	})
	if err != nil || out != "Team Example Team at "+srv.URL+"; spent $1.5000 in 2026-12.\n" || errOut != "" {
		t.Fatalf("whoami %v %q %q", err, out, errOut)
	}
	trialsStatus = 502
	_, errOut, _ = captureStdoutStderr(t, func() error {
		return run(globals{masker: newSecretMasker()}, []string{"whoami"})
	})
	if !strings.Contains(errOut, "could not check whether this key is a free trial's") {
		t.Fatalf("stderr %q", errOut)
	}
	noKeyIn(t, "whoami", out, errOut)
}

func TestProjectEnvFileKeyPrecedence(t *testing.T) {
	isolate(t)
	if err := saveConfig(Config{URL: "https://saved.example", Token: "saved_key_000000"}); err != nil {
		t.Fatal(err)
	}
	c, err := newClient(globals{})
	if err != nil || c.Token != "saved_key_000000" {
		t.Fatalf("saved login: %+v %v", c, err)
	}
	_ = os.WriteFile(".env", []byte("BLINK_SANDBOX_API_KEY=dotenv_key_0000\nBLINK_SANDBOX_URL=https://ignored.example\n"), 0o600)
	if c, _ = newClient(globals{}); c.Token != "dotenv_key_0000" {
		t.Fatalf(".env: %q", c.Token)
	}
	_ = os.WriteFile(".env.local", []byte("# BLINK_SANDBOX_API_KEY=commented\nBLINK_SANDBOX_API_KEY='local_key_0000'\n"), 0o600)
	if c, _ = newClient(globals{}); c.Token != "local_key_0000" {
		t.Fatalf(".env.local: %q", c.Token)
	}
	if c.URL != "https://saved.example" {
		t.Fatalf("url %q: the project file must not change the URL", c.URL)
	}
	// The project file gives the key only: with no URL anywhere the key is a hosted one.
	_ = saveConfig(Config{})
	if c, _ = newClient(globals{}); c.URL != hostedAPIURL || c.Token != "local_key_0000" {
		t.Fatalf("url %q", c.URL)
	}
	t.Setenv("SANDBOX_API_KEY", "env_old_key_0000")
	if c, _ = newClient(globals{url: "https://x"}); c.Token != "env_old_key_0000" {
		t.Fatalf("env var: %q", c.Token)
	}
	t.Setenv(apiKeyVar, "env_key_00000000")
	if c, _ = newClient(globals{url: "https://x"}); c.Token != "env_key_00000000" {
		t.Fatalf("env var: %q", c.Token)
	}
	if c, _ = newClient(globals{url: "https://x", token: "flag_key_0000000"}); c.Token != "flag_key_0000000" {
		t.Fatalf("--token: %q", c.Token)
	}
}

func TestTrialErrorFixes(t *testing.T) {
	for code, want := range map[string]string{
		"trial_compute_exhausted": "blinkvm claim",
		"trial_expired":           "blinkvm init",
		"trial_capacity":          "retry",
	} {
		_, _, fix := describe(&APIError{Status: 402, Code: code, Message: "m"})
		if !strings.Contains(fix, want) {
			t.Fatalf("%s fix %q", code, fix)
		}
	}
	// The API's own fix wins.
	if _, _, fix := describe(&APIError{Status: 402, Code: "trial_compute_exhausted", Fix: "from the API"}); fix != "from the API" {
		t.Fatalf("fix %q", fix)
	}
}

// keyRoutes answer for a key a project already has: GET /v1/usage with usageStatus and usageCode, and
// GET /api/v1/trials/current with trialsStatus (200 active, 401 not_a_trial_key, else an error; "expired" ends it).
type keyAnswers struct {
	usageStatus  int
	usageCode    string
	trialsStatus int
	trialState   string
}

func addKeyRoutes(t *testing.T, routes map[string]func(http.ResponseWriter, map[string]any, *http.Request), a *keyAnswers) {
	routes["GET /v1/usage"] = func(w http.ResponseWriter, _ map[string]any, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+oldKey {
			t.Errorf("usage auth %q", r.Header.Get("Authorization"))
		}
		if a.usageStatus != 200 {
			writeJSON(w, a.usageStatus, apiErr(a.usageCode, "refused: "+a.usageCode))
			return
		}
		writeJSON(w, 200, map[string]any{"team": "team_o", "totalUsd": 0.0})
	}
	routes["GET /api/v1/trials/current"] = func(w http.ResponseWriter, _ map[string]any, _ *http.Request) {
		switch a.trialsStatus {
		case 200:
			writeJSON(w, 200, map[string]any{"status": firstNonEmpty(a.trialState, "active"), "trial": trialBody,
				"team":  map[string]any{"id": "team_o", "name": "old (trial)"},
				"usage": map[string]any{"sandboxSecondsUsed": 0.0, "sandboxSecondsLeft": 600.0}})
		case 401:
			writeJSON(w, 401, apiErr("not_a_trial_key", "this is not a trial's key"))
		default:
			writeJSON(w, a.trialsStatus, apiErr("internal", "boom"))
		}
	}
}

func TestInitReplacesAKeyThatStoppedWorking(t *testing.T) {
	for _, tc := range []struct {
		name   string
		a      keyAnswers
		reason string
	}{
		{"revoked", keyAnswers{usageStatus: 401, usageCode: "token_revoked"}, "it was revoked"},
		{"unauthorized", keyAnswers{usageStatus: 401, usageCode: "unauthorized"}, "BlinkVM does not recognize it"},
		{"trial expired", keyAnswers{usageStatus: 403, usageCode: "trial_expired"}, "its free trial ended"},
		{"trial status expired", keyAnswers{usageStatus: 200, trialsStatus: 200, trialState: "expired"}, "its free trial ended"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolate(t)
			_ = os.WriteFile(".env.local", []byte("A=1\n"+apiKeyVar+"="+oldKey+"\n"), 0o600)
			routes := trialRoutes(t)
			a := tc.a
			addKeyRoutes(t, routes, &a)
			f, srv := newFakeAPI(t, routes)
			out, errOut, err := captureStdoutStderr(t, func() error {
				return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init"})
			})
			if err != nil {
				t.Fatal(err, errOut)
			}
			noKeyIn(t, "replaced", out, errOut)
			want := "The key in .env.local had stopped working (" + tc.reason
			if !strings.Contains(out, want) || !strings.Contains(out, "); saved a new trial key.\n") || strings.Contains(out, "Saved BLINK") {
				t.Fatalf("stdout %q", out)
			}
			if f.count("POST /api/v1/trials") != 1 {
				t.Fatal("no new trial")
			}
			if b, _ := os.ReadFile(".env.local"); string(b) != "A=1\n"+apiKeyVar+"="+trialKey+"\n" {
				t.Fatalf("env file %q", b)
			}
		})
	}
}

func TestInitLoginReplacesATrialOrStoppedKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		a    keyAnswers
		want string
	}{
		{"trial key", keyAnswers{usageStatus: 200, trialsStatus: 200}, "Replaced the trial key in .env.local with a key for team Example Team.\n"},
		{"stopped key", keyAnswers{usageStatus: 401, usageCode: "token_revoked"},
			"Replaced the key that had stopped working in .env.local with a key for team Example Team.\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolate(t)
			_ = os.WriteFile(".env.local", []byte(apiKeyVar+"="+oldKey+"\n"), 0o600)
			_ = os.WriteFile(".gitignore", []byte(".env.local\n"), 0o644)
			routes, _ := signInRoutes(t, approvedMember, 0)
			a := tc.a
			addKeyRoutes(t, routes, &a)
			_, srv := newFakeAPI(t, routes)
			out, errOut, err := captureStdoutStderr(t, func() error {
				return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init", "--login"})
			})
			if err != nil {
				t.Fatal(err, errOut)
			}
			noKeyIn(t, "init --login replace", out, errOut)
			if !strings.HasPrefix(out, "Approved by sam.\n"+tc.want+"This key expires ") {
				t.Fatalf("stdout %q", out)
			}
			if envFileValue(".env.local", apiKeyVar) != trialKey {
				t.Fatal("key not replaced")
			}

			// --json says who approved it and when it expires.
			_ = os.WriteFile(".env.local", []byte(apiKeyVar+"="+oldKey+"\n"), 0o600)
			out, errOut, err = captureStdoutStderr(t, func() error {
				return run(globals{url: srv.URL, json: true, masker: newSecretMasker()}, []string{"init", "--login"})
			})
			if err != nil {
				t.Fatal(err, errOut)
			}
			noKeyIn(t, "init --login --json", out, errOut)
			var v map[string]any
			if err := json.Unmarshal([]byte(out), &v); err != nil || v["approvedBy"] != "sam" ||
				v["expiresAt"] != "2027-03-18T12:00:00Z" || obj(v["replaced"])["envFile"] != ".env.local" {
				t.Fatalf("json %q %v", out, err)
			}
		})
	}
}

func TestInitKeepsAWorkingFullTeamKey(t *testing.T) {
	isolate(t)
	_ = os.WriteFile(".env.local", []byte(apiKeyVar+"="+oldKey+"\n"), 0o600)
	routes, _ := signInRoutes(t, approved, 0)
	addKeyRoutes(t, routes, &keyAnswers{usageStatus: 200, trialsStatus: 401})
	f, srv := newFakeAPI(t, routes)
	out, errOut, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init", "--login"})
	})
	if err != nil {
		t.Fatal(err, errOut)
	}
	if !strings.Contains(out, "BlinkVM is already set up here: team team_o, key from .env.local.") ||
		!strings.Contains(out, "`blinkvm init --login --force`") {
		t.Fatalf("stdout %q", out)
	}
	if f.count("POST /api/v1/auth/cli") != 0 || envFileValue(".env.local", apiKeyVar) != oldKey {
		t.Fatal("replaced a working full-team key without --force")
	}
}

func TestInitNeverReplacesAnExportedKey(t *testing.T) {
	for _, tc := range []struct {
		args []string
		a    keyAnswers
	}{
		{[]string{"init"}, keyAnswers{usageStatus: 401, usageCode: "token_revoked"}},
		{[]string{"init", "--login"}, keyAnswers{usageStatus: 401, usageCode: "token_revoked"}},
		{[]string{"init", "--login"}, keyAnswers{usageStatus: 200, trialsStatus: 200}},
		{[]string{"init", "--force"}, keyAnswers{usageStatus: 200}},
		{[]string{"init", "--login", "--force"}, keyAnswers{usageStatus: 200, trialsStatus: 200}},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			isolate(t)
			t.Setenv(apiKeyVar, oldKey)
			routes, _ := signInRoutes(t, approved, 0)
			for k, v := range trialRoutes(t) {
				routes[k] = v
			}
			a := tc.a
			addKeyRoutes(t, routes, &a)
			f, srv := newFakeAPI(t, routes)
			_, _, err := captureStdoutStderr(t, func() error {
				return run(globals{url: srv.URL, masker: newSecretMasker()}, tc.args)
			})
			if !errors.Is(err, errNoLogin) {
				t.Fatalf("err %v", err)
			}
			_, msg, fix := describe(err)
			if !strings.Contains(msg, "exported in your shell") ||
				fix != "unset BLINK_SANDBOX_API_KEY (or remove it from your shell profile), then run `blinkvm "+strings.Join(tc.args, " ")+"` again" {
				t.Fatalf("message %q fix %q", msg, fix)
			}
			var buf bytes.Buffer
			printErrorMasked(&buf, err, false, nil)
			noKeyIn(t, "exported-key error", buf.String())
			if _, err := os.Stat(".env.local"); err == nil {
				t.Fatal("wrote an env file")
			}
			if f.count("POST /api/v1/trials/challenge")+f.count("POST /api/v1/auth/cli") != 0 {
				t.Fatal("started a trial or a sign-in")
			}
		})
	}
}

func TestInitStopsWhenTheKeyCannotBeChecked(t *testing.T) {
	for _, tc := range []struct {
		name string
		a    keyAnswers
		args []string
	}{
		{"usage 503", keyAnswers{usageStatus: 503, usageCode: "internal"}, []string{"init"}},
		{"usage 503 login", keyAnswers{usageStatus: 503, usageCode: "internal"}, []string{"init", "--login"}},
		{"trial status 502", keyAnswers{usageStatus: 200, trialsStatus: 502}, []string{"init", "--login"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolate(t)
			_ = os.WriteFile(".env.local", []byte(apiKeyVar+"="+oldKey+"\n"), 0o600)
			routes, _ := signInRoutes(t, approved, 0)
			for k, v := range trialRoutes(t) {
				routes[k] = v
			}
			a := tc.a
			addKeyRoutes(t, routes, &a)
			f, srv := newFakeAPI(t, routes)
			out, _, err := captureStdoutStderr(t, func() error {
				return run(globals{url: srv.URL, masker: newSecretMasker()}, tc.args)
			})
			if err == nil || !strings.Contains(err.Error(), "BlinkVM could not be reached to check the key in .env.local") {
				t.Fatalf("err %v out %q", err, out)
			}
			if strings.Contains(out, "already set up") || f.count("POST /api/v1/auth/cli")+f.count("POST /api/v1/trials/challenge") != 0 {
				t.Fatalf("acted on a failed check: %q", out)
			}
			if envFileValue(".env.local", apiKeyVar) != oldKey {
				t.Fatal("changed the key")
			}
		})
	}
	// A network error is the same.
	isolate(t)
	_ = os.WriteFile(".env.local", []byte(apiKeyVar+"="+oldKey+"\n"), 0o600)
	_, srv := newFakeAPI(t, nil)
	srv.Close()
	_, _, err := captureStdoutStderr(t, func() error {
		return run(globals{url: srv.URL, masker: newSecretMasker()}, []string{"init"})
	})
	if err == nil || !strings.Contains(err.Error(), "could not be reached") {
		t.Fatalf("network error: %v", err)
	}
}

func TestSignInNoWaitThenResume(t *testing.T) {
	for _, args := range [][]string{{"init", "--login"}, {"login"}} {
		t.Run(args[0], func(t *testing.T) {
			isolate(t)
			routes, polls := signInRoutes(t, approved, 1)
			f, srv := newFakeAPI(t, routes)
			out, errOut, err := captureStdoutStderr(t, func() error {
				return run(globals{url: srv.URL, masker: newSecretMasker()}, append(append([]string{}, args...), "--no-wait"))
			})
			if err != nil {
				t.Fatal(err, errOut)
			}
			if *polls != 0 || !strings.Contains(out, "  https://app.blinkvm.dev/app/cli?code=WXYZ-1234\n") ||
				!strings.Contains(out, "Your code is WXYZ-1234: check that the page shows it") || !strings.Contains(out, "(it works until ") ||
				!strings.Contains(out, "After you approve, run `blinkvm "+strings.Join(args, " ")+"` to save the key") {
				t.Fatalf("polls %d stdout %q", *polls, out)
			}
			if _, err := os.Stat(pendingPath()); err != nil {
				t.Fatal("no pending sign-in kept")
			}
			// --json --no-wait on the same sign-in: status pending, no new sign-in.
			out, _, err = captureStdoutStderr(t, func() error {
				return run(globals{url: srv.URL, json: true, masker: newSecretMasker()}, append(append([]string{}, args...), "--no-wait"))
			})
			var v map[string]any
			if err != nil || json.Unmarshal([]byte(out), &v) != nil || v["status"] != "pending" || v["userCode"] != "WXYZ-1234" {
				t.Fatalf("json %v %q", err, out)
			}
			// The same command without --no-wait waits on that sign-in and saves the key.
			out, errOut, err = captureStdoutStderr(t, func() error {
				return run(globals{url: srv.URL, masker: newSecretMasker()}, args)
			})
			if err != nil {
				t.Fatal(err, errOut)
			}
			noKeyIn(t, "resume", out, errOut)
			if f.count("POST /api/v1/auth/cli") != 1 {
				t.Fatalf("started %d sign-ins", f.count("POST /api/v1/auth/cli"))
			}
			if args[0] == "init" && envFileValue(".env.local", apiKeyVar) != trialKey {
				t.Fatal("key not saved")
			}
			if args[0] == "login" && loadConfig().Token != trialKey {
				t.Fatal("login not saved")
			}
		})
	}
}

func TestInitNoWaitNeedsLogin(t *testing.T) {
	isolate(t)
	var u usageErr
	if err := run(globals{masker: newSecretMasker()}, []string{"init", "--no-wait"}); !errors.As(err, &u) {
		t.Fatalf("err %v", err)
	}
}
