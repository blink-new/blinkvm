package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := fn()
	w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)
	return string(out), runErr
}

func TestTokenCreateDefaultsAndFlags(t *testing.T) {
	t.Setenv("BLINK_SANDBOX_CONFIG", filepath.Join(t.TempDir(), "config.json"))
	t.Setenv("BLINK_SANDBOX_SESSION", "tok-test")
	rememberLast("sbx_last")

	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/tokens" {
			http.Error(w, "unexpected", 404)
			return
		}
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		bodies = append(bodies, b)
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":     "odr_sk_team_child_secret",
			"kid":       "kid_1",
			"parent":    "root_1",
			"scopes":    b["scopes"],
			"sandboxes": b["sandboxes"],
			"exp":       "2026-12-09T01:00:00Z",
			"createdAt": "2026-12-09T00:00:00Z",
		})
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Token: "odr_sk_team_root", HTTP: srv.Client()}

	// Default agent mint: specified sandbox, read,exec,write, 1h; prints raw token on stdout even when piped.
	out, err := captureStdout(t, func() error {
		return tokenCmd(globals{autoJSON: true}, c, []string{"create", "--sandbox", "sbx_1"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "odr_sk_team_child_secret" {
		t.Fatalf("plain stdout got %q", out)
	}
	got0, _ := json.Marshal(bodies[0])
	want0 := `{"expiresIn":"1h","sandboxes":["sbx_1"],"scopes":["read","exec","write"]}`
	if string(got0) != want0 {
		t.Fatalf("default mint body:\ngot  %s\nwant %s", got0, want0)
	}

	// Multiple sandboxes, comma-separated + repeated scopes, custom --expires, and --json output.
	outJSON, err := captureStdout(t, func() error {
		return tokenCmd(globals{json: true}, c, []string{
			"create", "--sandbox", "sbx_1", "--sandbox", "sbx_2",
			"--scope", "read,exec", "--scope", "lifecycle", "--expires", "8h",
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(outJSON), &parsed); err != nil || parsed["token"] != "odr_sk_team_child_secret" {
		t.Fatalf("json output %q (%v)", outJSON, err)
	}
	got1, _ := json.Marshal(bodies[1])
	want1 := `{"expiresIn":"8h","sandboxes":["sbx_1","sbx_2"],"scopes":["read","exec","lifecycle"]}`
	if string(got1) != want1 {
		t.Fatalf("multi body:\ngot  %s\nwant %s", got1, want1)
	}

	// --read-only with day duration (7d) and @last sandbox.
	if _, err := captureStdout(t, func() error {
		return tokenCmd(globals{}, c, []string{"create", "--sandbox", "@last", "--read-only", "--expires", "7d"})
	}); err != nil {
		t.Fatal(err)
	}
	got2, _ := json.Marshal(bodies[2])
	want2 := `{"expiresIn":"7d","sandboxes":["sbx_last"],"scopes":["read"]}`
	if string(got2) != want2 {
		t.Fatalf("read-only body:\ngot  %s\nwant %s", got2, want2)
	}

	// Special sandbox selectors ("created" and "*") and numeric seconds expiry.
	if _, err := captureStdout(t, func() error {
		return tokenCmd(globals{}, c, []string{"create", "--sandbox", "created", "--scope", "create,read", "--expires", "3600"})
	}); err != nil {
		t.Fatal(err)
	}
	got3, _ := json.Marshal(bodies[3])
	want3 := `{"expiresIn":3600,"sandboxes":"created","scopes":["create","read"]}`
	if string(got3) != want3 {
		t.Fatalf("created body:\ngot  %s\nwant %s", got3, want3)
	}

	if _, err := captureStdout(t, func() error {
		return tokenCmd(globals{}, c, []string{"create", "--sandbox", "*", "--expires", "1h30m"})
	}); err != nil {
		t.Fatal(err)
	}
	got4, _ := json.Marshal(bodies[4])
	want4 := `{"expiresIn":"1h30m","sandboxes":"*","scopes":["read","exec","write"]}`
	if string(got4) != want4 {
		t.Fatalf("wildcard body:\ngot  %s\nwant %s", got4, want4)
	}

	// Exact 30d boundary (both string and seconds) is accepted.
	if _, err := captureStdout(t, func() error {
		return tokenCmd(globals{}, c, []string{"create", "--sandbox", "*", "--expires", "30d"})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := captureStdout(t, func() error {
		return tokenCmd(globals{}, c, []string{"create", "--sandbox", "*", "--expires", "2592000"})
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTokenCreateValidationErrors(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Error(w, "should not be called", 500)
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Token: "t", HTTP: srv.Client()}
	badCases := [][]string{
		{"create"}, // missing required --sandbox
		{"create", "--read-only", "--expires", "1h"}, // missing required --sandbox
		{"create", "--sandbox", "sbx_1", "--read-only", "--scope", "exec"},
		{"create", "--sandbox", "sbx_1", "--scope", "bogus"},
		{"create", "--sandbox", "*", "--sandbox", "sbx_1"},
		{"create", "--sandbox", "created", "--sandbox", "sbx_1"},
		{"create", "--sandbox", "sbx_1", "--expires", "0s"},
		{"create", "--sandbox", "sbx_1", "--expires", "0"},
		{"create", "--sandbox", "sbx_1", "--expires", "-1h"},
		{"create", "--sandbox", "sbx_1", "--expires", "+1h"},
		{"create", "--sandbox", "sbx_1", "--expires", "+60"},
		{"create", "--sandbox", "sbx_1", "--expires", "-60"},
		{"create", "--sandbox", "sbx_1", "--expires", "500ms"},
		{"create", "--sandbox", "sbx_1", "--expires", "100us"},
		{"create", "--sandbox", "sbx_1", "--expires", "1ns"},
		{"create", "--sandbox", "sbx_1", "--expires", "1.5s"},
		{"create", "--sandbox", "sbx_1", "--expires", "1.5h"},
		{"create", "--sandbox", "sbx_1", "--expires", "31d"},
		{"create", "--sandbox", "sbx_1", "--expires", "30d1s"},
		{"create", "--sandbox", "sbx_1", "--expires", "2592001"},
		{"create", "--sandbox", "sbx_1", "--expires", "notaduration"},
		{"create", "--sandbox", "sbx_1", "extra-positional"},
		{"revoke"},
		{"revoke", ""},
		{"revoke", "   "},
		{"revoke", "."},
		{"revoke", ".."},
		{"revoke", "valid_kid", ".."},
		{"rotate"},
		{"rotate", ""},
		{"rotate", "."},
		{"rotate", ".."},
		{"rotate", "kid_1", "--read-only", "--scope", "exec"},
		{"rotate", "kid_1", "--expires", "+1h"},
		{"rotate", "kid_1", "--expires", "31d"},
		{"rotate", "kid_1", "extra"},
		{},
		{"unknown-sub"},
	}
	for _, args := range badCases {
		err := tokenCmd(globals{}, c, args)
		var u usageErr
		if !errors.As(err, &u) {
			t.Errorf("args %v: want usageErr, got %v", args, err)
		}
	}
	if hits != 0 {
		t.Fatalf("validation failures sent %d HTTP requests, want 0", hits)
	}
}

func TestTokenSelfListAndRevoke(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/tokens/self":
			_, _ = io.WriteString(w, `{"kid":"child_1","team":"acme","name":"agent","parent":"root_1","scopes":["read","exec"],"sandboxes":["sbx_1"],"exp":"2026-12-09T01:00:00Z","expiresAt":"2026-12-09T01:00:00Z","createdAt":"2026-12-09T00:00:00Z","lastUsedAt":"2026-12-09T00:10:00Z"}`)
		case r.Method == "POST" && r.URL.Path == "/v1/tokens/child_1/rotate":
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":           "odr_sk_team_child_2_secret",
				"kid":             "child_2",
				"team":            "acme",
				"name":            "agent",
				"parent":          "root_1",
				"rotatedFrom":     "child_1",
				"scopes":          []string{"read", "exec"},
				"sandboxes":       "created",
				"exp":             "2026-12-09T02:00:00Z",
				"expiresAt":       "2026-12-09T02:00:00Z",
				"createdAt":       "2026-12-09T01:00:00Z",
				"previousRevoked": b["revokePrevious"] == true,
			})
		case r.Method == "GET" && r.URL.Path == "/v1/tokens":
			_, _ = io.WriteString(w, `{"tokens":[{"kid":"child_1","parent":"root_1","scopes":["read","exec"],"sandboxes":["sbx_1"],"exp":"2026-12-09T01:00:00Z","createdAt":"2026-12-09T00:00:00Z","lastUsedAt":null}]}`)
		case r.Method == "DELETE" && r.URL.Path == "/v1/tokens/child_1":
			w.WriteHeader(204)
		default:
			http.Error(w, "unexpected", 404)
		}
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Token: "odr_sk_team_tok", HTTP: srv.Client()}

	// token self (terminal table and piped autoJSON)
	out, err := captureStdout(t, func() error { return tokenCmd(globals{}, c, []string{"self"}) })
	if err != nil || !strings.Contains(out, "child_1") || !strings.Contains(out, "acme") || !strings.Contains(out, "read,exec") || !strings.Contains(out, "sbx_1") {
		t.Fatalf("self plain: %q (%v)", out, err)
	}
	out, err = captureStdout(t, func() error { return tokenCmd(globals{autoJSON: true}, c, []string{"self"}) })
	if err != nil {
		t.Fatal(err)
	}
	var selfObj map[string]any
	if err := json.Unmarshal([]byte(out), &selfObj); err != nil || selfObj["kid"] != "child_1" || selfObj["expiresAt"] != "2026-12-09T01:00:00Z" {
		t.Fatalf("self json: %q (%v)", out, err)
	}

	// token rotate (plain raw token even when piped, and --json with --revoke-previous)
	out, err = captureStdout(t, func() error {
		return tokenCmd(globals{autoJSON: true}, c, []string{"rotate", "child_1", "--expires", "2h"})
	})
	if err != nil || strings.TrimSpace(out) != "odr_sk_team_child_2_secret" {
		t.Fatalf("rotate plain: %q (%v)", out, err)
	}
	out, err = captureStdout(t, func() error {
		return tokenCmd(globals{json: true}, c, []string{"rotate", "child_1", "--read-only", "--revoke-previous"})
	})
	if err != nil {
		t.Fatal(err)
	}
	var rotObj map[string]any
	if err := json.Unmarshal([]byte(out), &rotObj); err != nil || rotObj["kid"] != "child_2" || rotObj["rotatedFrom"] != "child_1" || rotObj["previousRevoked"] != true {
		t.Fatalf("rotate json: %q (%v)", out, err)
	}

	// token list (terminal table and piped autoJSON)
	out, err = captureStdout(t, func() error { return tokenCmd(globals{}, c, []string{"list"}) })
	if err != nil || !strings.Contains(out, "KID") || !strings.Contains(out, "child_1") || !strings.Contains(out, "never") {
		t.Fatalf("list plain: %q (%v)", out, err)
	}
	out, err = captureStdout(t, func() error { return tokenCmd(globals{autoJSON: true}, c, []string{"ls"}) })
	if err != nil {
		t.Fatal(err)
	}
	var listArr []map[string]any
	if err := json.Unmarshal([]byte(out), &listArr); err != nil || len(listArr) != 1 || listArr[0]["kid"] != "child_1" {
		t.Fatalf("list json: %q (%v)", out, err)
	}

	// token revoke (plain and --json with 204 response)
	out, err = captureStdout(t, func() error { return tokenCmd(globals{}, c, []string{"revoke", "child_1"}) })
	if err != nil || strings.TrimSpace(out) != "child_1 revoked" {
		t.Fatalf("revoke plain: %q (%v)", out, err)
	}
	out, err = captureStdout(t, func() error { return tokenCmd(globals{json: true}, c, []string{"revoke", "child_1"}) })
	if err != nil {
		t.Fatal(err)
	}
	var revObj map[string]any
	if err := json.Unmarshal([]byte(out), &revObj); err != nil || revObj["revoked"] != true {
		t.Fatalf("revoke json: %q (%v)", out, err)
	}

	want := "GET /v1/tokens/self,GET /v1/tokens/self,POST /v1/tokens/child_1/rotate,POST /v1/tokens/child_1/rotate,GET /v1/tokens,GET /v1/tokens,DELETE /v1/tokens/child_1,DELETE /v1/tokens/child_1"
	if strings.Join(seen, ",") != want {
		t.Fatalf("calls:\ngot  %s\nwant %s", strings.Join(seen, ","), want)
	}
}

func TestTokenErrorFixes(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
		scope  string
		want   string
	}{
		{403, "scope_required", "", "token create --scope"},
		{403, "scope_required", "fork", "--scope fork"},
		{401, "token_expired", "", "token create"},
		{401, "token_revoked", "", "login"},
	} {
		var buf bytes.Buffer
		printError(&buf, &APIError{Status: tc.status, Code: tc.code, Message: "denied", Scope: tc.scope}, false)
		if !strings.Contains(buf.String(), tc.want) {
			t.Errorf("%s (scope=%q): got %q, want %q", tc.code, tc.scope, buf.String(), tc.want)
		}
	}

	// Client decodes structured error.scope into APIError and --json output includes it.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		_, _ = io.WriteString(w, `{"error":{"code":"scope_required","scope":"fork","message":"token lacks required scope \"fork\"","retryable":false}}`)
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Token: "t", HTTP: srv.Client()}
	var out map[string]any
	err := c.json("GET", "/v1/tokens/self", nil, nil, &out)
	var api *APIError
	if !errors.As(err, &api) {
		t.Fatalf("want *APIError, got %v", err)
	}
	if api.Code != "scope_required" || api.Scope != "fork" {
		t.Fatalf("decoded APIError got code=%q scope=%q", api.Code, api.Scope)
	}
	var jsonBuf bytes.Buffer
	printError(&jsonBuf, err, true)
	var parsed struct {
		Error struct {
			Code  string `json:"code"`
			Scope string `json:"scope"`
			Fix   string `json:"fix"`
		} `json:"error"`
	}
	if uerr := json.Unmarshal(jsonBuf.Bytes(), &parsed); uerr != nil {
		t.Fatalf("json error unmarshal: %v (%s)", uerr, jsonBuf.String())
	}
	if parsed.Error.Scope != "fork" || !strings.Contains(parsed.Error.Fix, "--scope fork") {
		t.Fatalf("json error output: %s", jsonBuf.String())
	}
}
