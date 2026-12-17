package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type errReader struct{ called *atomic.Int32 }

func (e errReader) Read(_ []byte) (int, error) {
	e.called.Add(1)
	return 0, errors.New("stdin must not be read")
}

func captureStdoutStderr(t *testing.T, fn func() error) (string, string, error) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	ro, wo, _ := os.Pipe()
	re, we, _ := os.Pipe()
	os.Stdout, os.Stderr = wo, we
	err := fn()
	wo.Close()
	we.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	ob, _ := io.ReadAll(ro)
	eb, _ := io.ReadAll(re)
	return string(ob), string(eb), err
}

func TestSecretRuleSetReadsValueFromStdinAndMasksOutput(t *testing.T) {
	t.Setenv("BLINK_SANDBOX_CONFIG", filepath.Join(t.TempDir(), "c.json"))
	const secretVal = "sk-live-cli-stdin-99887766"
	var gotMethod, gotPath string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		// Even if an upstream unexpectedly echoed "value", typed output decoding must strip it.
		_, _ = io.WriteString(w, `{"name":"OPENAI_API_KEY","value":"`+secretVal+`","placeholder":"blink_sec_001122","hosts":["api.openai.com","*.openai.com"],"header":"Authorization","prefix":"Bearer ","kind":"ai-provider","provider":"openai","createdAt":"2026-12-09T00:00:00Z","updatedAt":"2026-12-09T00:00:00Z"}`)
	}))
	defer srv.Close()

	c := &Client{URL: srv.URL, Token: "tok", HTTP: srv.Client()}
	out, _, err := captureStdoutStderr(t, func() error {
		return secretRuleCmdWithStdin(
			globals{},
			c,
			[]string{
				"set", "h1-aabbccdd", "OPENAI_API_KEY",
				"--hosts", "api.openai.com,*.openai.com",
				"--kind", "ai-provider",
				"--provider", "openai",
				"--value", "-",
			},
			strings.NewReader(secretVal+"\n"),
			false,
		)
	})
	if err != nil {
		t.Fatalf("secret-rule set failed: %v", err)
	}
	if gotMethod != "PUT" || gotPath != "/v1/sandboxes/h1-aabbccdd/secret-rules/OPENAI_API_KEY" {
		t.Fatalf("unexpected request: %s %s", gotMethod, gotPath)
	}
	if gotBody["value"] != secretVal {
		t.Fatalf("expected stdin secret value, got %#v", gotBody["value"])
	}
	hosts, _ := gotBody["hosts"].([]any)
	if len(hosts) != 2 || hosts[0] != "api.openai.com" || hosts[1] != "*.openai.com" {
		t.Fatalf("unexpected hosts %#v", gotBody["hosts"])
	}
	if strings.Contains(out, secretVal) {
		t.Fatalf("CLI output leaked secret value: %q", out)
	}
	if !strings.Contains(out, "blink_sec_001122") {
		t.Fatalf("expected placeholder in CLI output, got %q", out)
	}

	// Verify --json decoding omits any unexpected value field.
	jsonOut, _, err := captureStdoutStderr(t, func() error {
		return secretRuleCmdWithStdin(
			globals{json: true},
			c,
			[]string{"set", "h1-aabbccdd", "OPENAI_API_KEY", "--hosts", "api.openai.com", "--value", "-"},
			strings.NewReader(secretVal),
			false,
		)
	})
	if err != nil {
		t.Fatalf("secret-rule set --json failed: %v", err)
	}
	if strings.Contains(jsonOut, secretVal) || strings.Contains(jsonOut, `"value"`) {
		t.Fatalf("secret-rule set --json leaked value field: %s", jsonOut)
	}
}

func TestSecretRuleListDeleteAiAccessAndFlatAiUsage(t *testing.T) {
	t.Setenv("BLINK_SANDBOX_CONFIG", filepath.Join(t.TempDir(), "c.json"))
	const leaked = "sk-must-be-stripped-from-list-json"
	var seen []string
	var patchBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/sandboxes/h1-a/secret-rules":
			_, _ = io.WriteString(w, `{"rules":[{"name":"GITHUB_TOKEN","value":"`+leaked+`","placeholder":"blink_sec_aa","hosts":["api.github.com"],"header":"Authorization","prefix":"Bearer ","kind":"header","createdAt":"2026-12-09T00:00:00Z","updatedAt":"2026-12-09T00:00:00Z"}],"aiEnabled":true}`)
		case r.Method == "DELETE" && r.URL.Path == "/v1/sandboxes/h1-a/secret-rules/GITHUB_TOKEN":
			_, _ = io.WriteString(w, `{"deleted":"GITHUB_TOKEN"}`)
		case r.Method == "PATCH" && r.URL.Path == "/v1/sandboxes/h1-a/ai-access":
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &patchBody)
			_, _ = io.WriteString(w, `{"sandboxId":"h1-a","enabled":false,"updatedAt":"2026-12-09T00:00:05Z"}`)
		case r.Method == "GET" && r.URL.Path == "/v1/sandboxes/h1-a/ai-usage":
			_, _ = io.WriteString(w, `{"sandboxId":"h1-a","aiEnabled":false,"requests":4,"blockedRequests":1,"inputTokens":120,"outputTokens":80,"totalTokens":200,"byProvider":{"openai":{"provider":"openai","requests":4,"blockedRequests":1,"inputTokens":120,"outputTokens":80,"totalTokens":200}},"byModel":{"openai:gpt-4o":{"provider":"openai","model":"gpt-4o","requests":4,"inputTokens":120,"outputTokens":80,"totalTokens":200}}}`)
		default:
			http.Error(w, "unexpected route", 404)
		}
	}))
	defer srv.Close()

	c := &Client{URL: srv.URL, Token: "tok", HTTP: srv.Client()}

	listOut, _, err := captureStdoutStderr(t, func() error {
		return secretRuleCmdWithStdin(globals{json: true}, c, []string{"list", "h1-a"}, strings.NewReader(""), false)
	})
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if strings.Contains(listOut, leaked) || strings.Contains(listOut, `"value"`) {
		t.Fatalf("secret-rule list --json leaked value field: %s", listOut)
	}
	if _, _, err := captureStdoutStderr(t, func() error {
		return secretRuleCmdWithStdin(globals{json: true}, c, []string{"delete", "h1-a", "GITHUB_TOKEN"}, strings.NewReader(""), false)
	}); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if _, _, err := captureStdoutStderr(t, func() error {
		return aiAccessCmd(globals{json: true}, c, []string{"h1-a", "off"})
	}); err != nil {
		t.Fatalf("ai-access failed: %v", err)
	}
	if patchBody["enabled"] != false {
		t.Fatalf("expected enabled=false, got %#v", patchBody)
	}
	usageText, _, err := captureStdoutStderr(t, func() error {
		return aiUsageCmd(globals{}, c, []string{"h1-a"})
	})
	if err != nil {
		t.Fatalf("ai-usage failed: %v", err)
	}
	if !strings.Contains(usageText, "requests=4  input=120  output=80  total=200  blocked=1") || !strings.Contains(usageText, "gpt-4o") {
		t.Fatalf("unexpected flat ai-usage output: %q", usageText)
	}

	want := []string{
		"GET /v1/sandboxes/h1-a/secret-rules",
		"DELETE /v1/sandboxes/h1-a/secret-rules/GITHUB_TOKEN",
		"PATCH /v1/sandboxes/h1-a/ai-access",
		"GET /v1/sandboxes/h1-a/ai-usage",
	}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got calls:\n%s\nwant:\n%s", strings.Join(seen, "\n"), strings.Join(want, "\n"))
	}
}

func TestSecretRuleRejectsTraversalNamesAndInvalidIDsBeforeIO(t *testing.T) {
	var httpHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Token: "tok", HTTP: srv.Client()}

	for _, badName := range []string{"..", ".", "a/b", `a\b`, "1BAD", "-bad", ""} {
		var stdinHits atomic.Int32
		if err := secretRuleCmdWithStdin(globals{}, c, []string{"set", "h1-a", badName, "--hosts", "api.openai.com", "--value", "-"}, errReader{&stdinHits}, false); err == nil {
			t.Errorf("set accepted invalid rule name %q", badName)
		}
		if stdinHits.Load() != 0 {
			t.Errorf("set read stdin for invalid rule name %q", badName)
		}
		if err := secretRuleCmdWithStdin(globals{}, c, []string{"delete", "h1-a", badName}, strings.NewReader(""), false); err == nil {
			t.Errorf("delete accepted invalid rule name %q", badName)
		}
	}
	for _, badID := range []string{"..", ".", "a/b", `a\b`} {
		if err := secretRuleCmdWithStdin(globals{}, c, []string{"list", badID}, strings.NewReader(""), false); err == nil {
			t.Errorf("list accepted invalid sandbox id %q", badID)
		}
		if err := aiAccessCmd(globals{}, c, []string{badID, "off"}); err == nil {
			t.Errorf("ai-access accepted invalid sandbox id %q", badID)
		}
		if err := aiUsageCmd(globals{}, c, []string{badID}); err == nil {
			t.Errorf("ai-usage accepted invalid sandbox id %q", badID)
		}
	}
	if httpHits.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls on validation failures, got %d", httpHits.Load())
	}
}

func TestReadSecretValueTTYDashInlineWarningAnd16KiBCap(t *testing.T) {
	origReadPassword := readPassword
	t.Cleanup(func() { readPassword = origReadPassword })
	var promptCalls int
	readPassword = func(_ int) ([]byte, error) {
		promptCalls++
		return []byte("sk-tty-hidden-secret"), nil
	}
	_, _, err := captureStdoutStderr(t, func() error {
		v, rerr := readSecretValue("-", true, strings.NewReader("must-not-read"), true)
		if rerr != nil {
			return rerr
		}
		if v != "sk-tty-hidden-secret" {
			t.Fatalf("got %q, want tty password", v)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("readSecretValue(--value -, tty=true): %v", err)
	}
	if promptCalls != 1 {
		t.Fatalf("expected readPassword to be called once for --value - on TTY, got %d", promptCalls)
	}

	// Inline --value emits a warning to stderr.
	_, stderrOut, err := captureStdoutStderr(t, func() error {
		v, rerr := readSecretValue("sk-inline-secret", true, strings.NewReader(""), false)
		if rerr != nil || v != "sk-inline-secret" {
			t.Fatalf("unexpected inline result: %q, %v", v, rerr)
		}
		return nil
	})
	if err != nil || !strings.Contains(stderrOut, "warning:") {
		t.Fatalf("expected stderr warning for inline --value, got err=%v stderr=%q", err, stderrOut)
	}

	// Both inline --value and stdin enforce the 16 KiB cap.
	oversize := strings.Repeat("x", maxSecretRuleValueBytes+1)
	if _, err := readSecretValue(oversize, true, strings.NewReader(""), false); err == nil {
		t.Fatal("expected inline --value > 16 KiB to fail")
	}
	if _, err := readSecretValue("-", true, strings.NewReader(oversize), false); err == nil {
		t.Fatal("expected stdin value > 16 KiB to fail")
	}
}

func TestSecretRuleSetRedactsUpstreamErrors(t *testing.T) {
	t.Setenv("BLINK_SANDBOX_CONFIG", filepath.Join(t.TempDir(), "c.json"))
	const secretVal = "sk-live-cli-echo-secret+123"
	b64 := base64.StdEncoding.EncodeToString([]byte(secretVal))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":{"code":"bad_request","message":"rejected `+secretVal+` and `+b64+`"}}`)
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Token: "tok", HTTP: srv.Client()}

	err := secretRuleCmdWithStdin(globals{}, c, []string{"set", "h1-a", "K", "--hosts", "api.openai.com", "--value", "-"}, strings.NewReader(secretVal), false)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), secretVal) || strings.Contains(err.Error(), b64) {
		t.Fatalf("error leaked secret: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] placeholder in error, got %v", err)
	}

	// Short 1-3 char secrets replace upstream text with a fixed safe message.
	shortErr := secretRuleCmdWithStdin(globals{}, c, []string{"set", "h1-a", "K", "--hosts", "api.openai.com", "--value", "-"}, strings.NewReader("ab"), false)
	if shortErr == nil || strings.Contains(shortErr.Error(), "rejected") {
		t.Fatalf("expected generic error for short secret, got %v", shortErr)
	}
}

func TestSecretRuleMissingSandboxIDPreservesTakeIDHint(t *testing.T) {
	t.Setenv("BLINK_SANDBOX_CONFIG", filepath.Join(t.TempDir(), "c.json"))
	c := &Client{URL: "http://127.0.0.1:1", Token: "tok", HTTP: http.DefaultClient}
	err := secretRuleCmdWithStdin(globals{}, c, []string{"list"}, strings.NewReader(""), false)
	if err == nil || !strings.Contains(err.Error(), "no sandbox id given") {
		t.Fatalf("expected takeID missing-sandbox error, got %v", err)
	}
}

func TestSecretRuleSetRejectsMissingHostsOrEmptyStdin(t *testing.T) {
	c := &Client{URL: "http://127.0.0.1:1", Token: "tok", HTTP: http.DefaultClient}
	if err := secretRuleCmdWithStdin(globals{}, c, []string{"set", "h1-a", "OPENAI_API_KEY", "--value", "-"}, strings.NewReader("sk-abc"), false); err == nil {
		t.Fatal("expected error when --hosts is omitted")
	}
	if err := secretRuleCmdWithStdin(globals{}, c, []string{"set", "h1-a", "OPENAI_API_KEY", "--hosts", "api.openai.com", "--value", "-"}, strings.NewReader(""), false); err == nil {
		t.Fatal("expected error when stdin value is empty")
	}
}
