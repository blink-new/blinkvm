package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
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

func TestParseSecretsFromStdin(t *testing.T) {
	t.Run("KEY=- trims single trailing LF and CRLF while preserving internal newlines", func(t *testing.T) {
		cases := []struct {
			name string
			in   string
			want string
		}{
			{"plain", "tok-123", "tok-123"},
			{"single_lf", "tok-123\n", "tok-123"},
			{"single_crlf", "tok-123\r\n", "tok-123"},
			{"double_lf_keeps_one", "tok-123\n\n", "tok-123\n"},
			{"multiline_pem", "line1\nline2\n", "line1\nline2"},
			{"spaces_preserved", "  padded  \n", "  padded  "},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var errOut bytes.Buffer
				m, err := parseSecrets([]string{"API_KEY=-"}, nil, nil, false, secretIO{
					in:     strings.NewReader(tc.in),
					errOut: &errOut,
					isTTY:  func() bool { return false },
				})
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if m["API_KEY"] != tc.want {
					t.Fatalf("got %q, want %q", m["API_KEY"], tc.want)
				}
				if errOut.Len() != 0 {
					t.Fatalf("unexpected stderr: %q", errOut.String())
				}
			})
		}
	})

	t.Run("bare --secret KEY reads piped stdin", func(t *testing.T) {
		var errOut bytes.Buffer
		m, err := parseSecrets([]string{"DB_PASS"}, nil, nil, false, secretIO{
			in:     strings.NewReader("s3cr3t-pass\n"),
			errOut: &errOut,
			isTTY:  func() bool { return false },
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if m["DB_PASS"] != "s3cr3t-pass" {
			t.Fatalf("got %q", m["DB_PASS"])
		}
	})

	t.Run("bare --secret KEY and KEY=- prompt silently on a TTY for multiple secrets", func(t *testing.T) {
		answers := []string{"first-secret", "second-secret"}
		idx := 0
		var errOut bytes.Buffer
		m, err := parseSecrets([]string{"A", "B=-"}, nil, nil, false, secretIO{
			errOut: &errOut,
			isTTY:  func() bool { return true },
			readPass: func() ([]byte, error) {
				v := answers[idx]
				idx++
				return []byte(v), nil
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if m["A"] != "first-secret" || m["B"] != "second-secret" {
			t.Fatalf("got %+v", m)
		}
		if strings.Contains(errOut.String(), "first-secret") || strings.Contains(errOut.String(), "second-secret") {
			t.Fatalf("prompt echoed secret: %q", errOut.String())
		}
		if !strings.Contains(errOut.String(), "Secret A: ") || !strings.Contains(errOut.String(), "Secret B: ") {
			t.Fatalf("expected prompts, got %q", errOut.String())
		}
	})

	t.Run("errors when piped stdin is used twice", func(t *testing.T) {
		for _, flags := range [][]string{
			{"A=-", "B=-"},
			{"A", "B"},
			{"A=-", "B"},
		} {
			_, err := parseSecrets(flags, nil, nil, false, secretIO{
				in:     strings.NewReader("only-one\n"),
				errOut: io.Discard,
				isTTY:  func() bool { return false },
			})
			var u usageErr
			if !errors.As(err, &u) {
				t.Fatalf("%v: expected usageErr, got %v", flags, err)
			}
			_, msg, fix := describe(err)
			if !strings.Contains(msg, "stdin") || !strings.Contains(fix, "--secret-file -") {
				t.Fatalf("%v: msg=%q fix=%q", flags, msg, fix)
			}
		}
	})

	t.Run("errors when piped stdin is combined with --secret-file -", func(t *testing.T) {
		_, err := parseSecrets([]string{"A=-"}, []string{"-"}, nil, false, secretIO{
			in:     strings.NewReader("X=1\n"),
			errOut: io.Discard,
			isTTY:  func() bool { return false },
		})
		var u usageErr
		if !errors.As(err, &u) {
			t.Fatalf("expected usageErr, got %v", err)
		}
	})

	t.Run("errors when piped stdin is empty", func(t *testing.T) {
		_, err := parseSecrets([]string{"API_KEY=-"}, nil, nil, false, secretIO{
			in:     strings.NewReader(""),
			errOut: io.Discard,
			isTTY:  func() bool { return false },
		})
		var u usageErr
		if !errors.As(err, &u) || !strings.Contains(err.Error(), "empty") {
			t.Fatalf("expected empty stdin usageErr, got %v", err)
		}
	})

	t.Run("inline KEY=VALUE warns without echoing value and invalid empty key never echoes value", func(t *testing.T) {
		var errOut bytes.Buffer
		m, err := parseSecrets([]string{"API_KEY=super-secret-value"}, nil, nil, false, secretIO{
			errOut: &errOut,
			isTTY:  func() bool { return false },
		})
		if err != nil || m["API_KEY"] != "super-secret-value" {
			t.Fatalf("got %+v err %v", m, err)
		}
		if !strings.Contains(errOut.String(), "warning:") || !strings.Contains(errOut.String(), "--secret API_KEY=-") {
			t.Fatalf("expected argv warning, got %q", errOut.String())
		}
		if strings.Contains(errOut.String(), "super-secret-value") {
			t.Fatalf("warning leaked secret value: %q", errOut.String())
		}

		// Suppress warning under --json.
		errOut.Reset()
		if _, err := parseSecrets([]string{"API_KEY=super-secret-value"}, nil, nil, true, secretIO{errOut: &errOut}); err != nil {
			t.Fatal(err)
		}
		if errOut.Len() != 0 {
			t.Fatalf("expected no warning when suppressed, got %q", errOut.String())
		}

		// Malformed =value must never echo the secret value in the error.
		_, err = parseSecrets([]string{"=do-not-leak-me"}, nil, nil, false, secretIO{errOut: io.Discard})
		if err == nil || strings.Contains(err.Error(), "do-not-leak-me") {
			t.Fatalf("malformed secret error leaked value: %v", err)
		}
	})
}

func TestParseSecretFileAndEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.env")
	content := "# comment\n\nAPI_KEY=val#with#hash\nexport DB_URL=\"postgres://u:p\\n2@host\"\nSINGLE='keep\\nliteral'\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOCAL_SECRET", "env-val-99")
	m, err := parseSecrets(
		[]string{"EXTRA=-"},
		[]string{path},
		[]string{"LOCAL_SECRET", "RENAMED=LOCAL_SECRET"},
		false,
		secretIO{
			in:     strings.NewReader("from-stdin\n"),
			errOut: io.Discard,
			isTTY:  func() bool { return false },
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"API_KEY":      "val#with#hash",
		"DB_URL":       "postgres://u:p\n2@host",
		"SINGLE":       `keep\nliteral`,
		"LOCAL_SECRET": "env-val-99",
		"RENAMED":      "env-val-99",
		"EXTRA":        "from-stdin",
	}
	for k, w := range want {
		if m[k] != w {
			t.Errorf("%s: got %q, want %q", k, m[k], w)
		}
	}

	// Multiple secrets from --secret-file - on stdin.
	m2, err := parseSecrets(nil, []string{"-"}, nil, false, secretIO{
		in:     strings.NewReader("K1=v1\nK2=v2\n"),
		errOut: io.Discard,
		isTTY:  func() bool { return false },
	})
	if err != nil || m2["K1"] != "v1" || m2["K2"] != "v2" {
		t.Fatalf("secret-file stdin: %+v %v", m2, err)
	}

	// Malformed line in secret file never echoes the line content.
	bad := filepath.Join(dir, "bad.env")
	_ = os.WriteFile(bad, []byte("OK=1\nsuper-secret-no-equals\n"), 0o600)
	_, err = parseSecrets(nil, []string{bad}, nil, false, secretIO{errOut: io.Discard})
	if err == nil || strings.Contains(err.Error(), "super-secret-no-equals") || !strings.Contains(err.Error(), ":2:") {
		t.Fatalf("bad secret file error: %v", err)
	}

	// Missing env var errors cleanly.
	_, err = parseSecrets(nil, nil, []string{"DEFINITELY_UNSET_SECRET_VAR_TEST"}, false, secretIO{errOut: io.Discard})
	var u usageErr
	if !errors.As(err, &u) {
		t.Fatalf("expected usageErr for unset env var, got %v", err)
	}
}

func TestStreamMaskWriterChunkBoundaries(t *testing.T) {
	m := newSecretMasker()
	m.add("secret-token-xyz", "secret-token", "overlap-abc")

	// Chunk-boundary invariance: 1-byte chunks produce the exact same result as whole-string masking.
	input := "start secret-token-xyz middle secret-token tail secret-toke overlap-abc end secret-to"
	want := m.mask(input)
	if strings.Contains(want, "secret-token") || strings.Contains(want, "overlap-abc") {
		t.Fatalf("mask left secret unmasked: %q", want)
	}
	if !strings.HasSuffix(want, " end secret-to") {
		t.Fatalf("false-alarm prefix should survive flush: %q", want)
	}

	var buf bytes.Buffer
	w := m.newWriter(&buf)
	for i := 0; i < len(input); i++ {
		if _, err := w.Write([]byte{input[i]}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if buf.String() != want {
		t.Fatalf("1-byte stream:\ngot  %q\nwant %q", buf.String(), want)
	}
}

func TestCLICreateAndRunMaskSecretsInOutputVerboseJSONAndErrors(t *testing.T) {
	t.Setenv("BLINK_SANDBOX_CONFIG", filepath.Join(t.TempDir(), "c.json"))
	secretVal := "sk_live_cli_secret_987654321"
	apiToken := "odr_sk_team_token_123456789"

	t.Run("create --secret KEY=- with --verbose and --json masks response and never logs secret or token", func(t *testing.T) {
		var sawSecrets map[string]string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Secrets map[string]string `json:"secrets"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			sawSecrets = body.Secrets
			_, _ = io.WriteString(w, `{"id":"sbx_sec","status":"running","error":"echoed `+secretVal+`"}`)
		}))
		defer srv.Close()

		var verboseBuf bytes.Buffer
		c := &Client{
			URL:        srv.URL,
			Token:      apiToken,
			HTTP:       srv.Client(),
			Verbose:    true,
			VerboseOut: &verboseBuf,
			Masker:     newSecretMasker(),
		}
		c.Masker.addCredential(apiToken)

		oldOut := os.Stdout
		pr, pw, _ := os.Pipe()
		os.Stdout = pw
		err := createWithIO(globals{json: true, verbose: true, masker: c.Masker}, c, []string{"--secret", "API_KEY=-"}, secretIO{
			in:     strings.NewReader(secretVal + "\n"),
			errOut: io.Discard,
			isTTY:  func() bool { return false },
		})
		pw.Close()
		os.Stdout = oldOut
		out, _ := io.ReadAll(pr)

		if err != nil {
			t.Fatal(err)
		}
		if sawSecrets["API_KEY"] != secretVal {
			t.Fatalf("controller did not receive secret: %+v", sawSecrets)
		}
		if strings.Contains(string(out), secretVal) || !strings.Contains(string(out), secretMask) {
			t.Fatalf("create JSON output leaked secret: %s", out)
		}
		if strings.Contains(verboseBuf.String(), secretVal) || strings.Contains(verboseBuf.String(), apiToken) {
			t.Fatalf("verbose log leaked credential: %s", verboseBuf.String())
		}
	})

	t.Run("run --secret KEY=- masks streamed stdout/stderr across chunks, --json output and API errors", func(t *testing.T) {
		split := 10
		part1, part2 := secretVal[:split], secretVal[split:]
		var sawSecrets map[string]string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == "POST" && r.URL.Path == "/v1/sandboxes":
				var body struct {
					Secrets map[string]string `json:"secrets"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				sawSecrets = body.Secrets
				_, _ = io.WriteString(w, `{"id":"sbx_r","status":"running","size":"small"}`)
			case strings.HasSuffix(r.URL.Path, "/exec"):
				lines := []string{
					`{"type":"start","pid":1}`,
					`{"type":"stdout","data":"key=` + part1 + `"}`,
					`{"type":"stderr","data":"err=` + part1 + `"}`,
					`{"type":"stdout","base64":"` + base64.StdEncoding.EncodeToString([]byte(part2+"\n")) + `"}`,
					`{"type":"stderr","data":"` + part2 + `\n"}`,
					`{"type":"exit","exitCode":0}`,
				}
				_, _ = io.WriteString(w, strings.Join(lines, "\n")+"\n")
			case r.Method == "DELETE":
				_, _ = io.WriteString(w, `{"id":"sbx_r","status":"deleted","usage":{"seconds":1,"costUsd":0.00001}}`)
			default:
				http.Error(w, "unexpected", 500)
			}
		}))
		defer srv.Close()

		var verboseBuf bytes.Buffer
		c := &Client{
			URL:        srv.URL,
			Token:      apiToken,
			HTTP:       srv.Client(),
			Verbose:    true,
			VerboseOut: &verboseBuf,
			Masker:     newSecretMasker(),
		}
		c.Masker.addCredential(apiToken)

		oldOut := os.Stdout
		pr, pw, _ := os.Pipe()
		os.Stdout = pw
		err := runCmdWithIO(globals{json: true, verbose: true, masker: c.Masker}, c, []string{"--secret", "API_KEY=-", "--", "env"}, secretIO{
			in:     strings.NewReader(secretVal + "\n"),
			errOut: io.Discard,
			isTTY:  func() bool { return false },
		})
		pw.Close()
		os.Stdout = oldOut
		out, _ := io.ReadAll(pr)

		if err != nil {
			t.Fatal(err)
		}
		if sawSecrets["API_KEY"] != secretVal {
			t.Fatalf("run did not send secret: %+v", sawSecrets)
		}
		var res RunResult
		if err := json.Unmarshal(out, &res); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if res.Stdout != "key=[REDACTED]\n" || res.Stderr != "err=[REDACTED]\n" {
			t.Fatalf("unexpected masked output: stdout=%q stderr=%q", res.Stdout, res.Stderr)
		}
		if strings.Contains(string(out), secretVal) || strings.Contains(verboseBuf.String(), secretVal) || strings.Contains(verboseBuf.String(), apiToken) {
			t.Fatalf("secret or token leaked: out=%s verbose=%s", out, verboseBuf.String())
		}
	})

	t.Run("API errors and printErrorMasked redact secrets, bearer tokens and access_token URLs", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":{"code":"bad_request","message":"failed with `+secretVal+` and Bearer `+apiToken+`","fix":"check https://c.example/pty?access_token=`+apiToken+`&cols=80"}}`)
		}))
		defer srv.Close()

		m := newSecretMasker()
		m.addCredential(apiToken)
		c := &Client{URL: srv.URL, Token: apiToken, HTTP: srv.Client(), Masker: m}
		err := createWithIO(globals{json: true, masker: m}, c, []string{"--secret", "API_KEY=-"}, secretIO{
			in:     strings.NewReader(secretVal + "\n"),
			errOut: io.Discard,
			isTTY:  func() bool { return false },
		})
		if err == nil {
			t.Fatal("expected API error")
		}
		for _, asJSON := range []bool{false, true} {
			var buf bytes.Buffer
			printErrorMasked(&buf, err, asJSON, m)
			s := buf.String()
			if strings.Contains(s, secretVal) || strings.Contains(s, apiToken) {
				t.Fatalf("asJSON=%v leaked secret/token: %s", asJSON, s)
			}
			if !strings.Contains(s, secretMask) {
				t.Fatalf("asJSON=%v expected %s in %s", asJSON, secretMask, s)
			}
		}
	})

	t.Run("streamExec directly masks chunked output on separate stdout and stderr streams", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, strings.Join([]string{
				`{"type":"stdout","data":"` + secretVal[:6] + `"}`,
				`{"type":"stderr","data":"notice\n"}`,
				`{"type":"stdout","data":"` + secretVal[6:] + ` done"}`,
				`{"type":"exit","exitCode":0}`,
			}, "\n")+"\n")
		}))
		defer srv.Close()

		c := &Client{URL: srv.URL, HTTP: srv.Client(), Masker: newSecretMasker()}
		c.addSecrets(map[string]string{"K": secretVal})
		var outBuf, errBuf bytes.Buffer
		code, err := streamExec(context.Background(), c, "sbx_a", map[string]any{"cmd": "x"}, &outBuf, &errBuf)
		if err != nil || code != 0 {
			t.Fatalf("code=%d err=%v", code, err)
		}
		if outBuf.String() != "[REDACTED] done" || errBuf.String() != "notice\n" {
			t.Fatalf("stdout=%q stderr=%q", outBuf.String(), errBuf.String())
		}
	})
}

// Every key in either form leaves errors and verbose logs, registered or not: a sandbox key, its E2B form (e2b_ and the
// key in hex, either letter case) and an API key. Output a caller asked for keeps them.
func TestMaskErrorTakesOutAnyKeyInEitherForm(t *testing.T) {
	key := "odr_sk_acme-team_k7q2mx" + strings.Repeat("Ab3_dE5-gH7jK9mN", 2)
	e2b := "e2b_" + hex.EncodeToString([]byte(key))
	apiKey := "odr_" + strings.Repeat("a2b3c4d5e6", 4)
	text := "refused " + key + ", sent as X-API-Key: " + e2b + " or " + strings.ToUpper(e2b) + "; console key " + apiKey
	want := "refused [REDACTED], sent as X-API-Key: [REDACTED] or [REDACTED]; console key [REDACTED]"
	m := newSecretMasker()
	if got := m.maskError(text); got != want {
		t.Fatalf("maskError = %q, want %q", got, want)
	}
	var none *Client
	if got := none.maskError(text); got != want {
		t.Fatalf("maskError with no masker = %q, want %q", got, want)
	}
	var buf bytes.Buffer
	c := &Client{Verbose: true, VerboseOut: &buf, Masker: m}
	c.logVerbose("GET %s -> error: %s", redactURL("https://api.example.com/v1/x?k="+key), "bad "+e2b)
	if s := strings.ToLower(buf.String()); strings.Contains(buf.String(), key) || strings.Contains(s, e2b[4:]) {
		t.Fatalf("verbose log leaked a key: %q", buf.String())
	}
	if got := m.mask(text); got != text {
		t.Fatalf("mask (output) changed text the caller asked for: %q", got)
	}
	plain := "set E2B_API_KEY and E2B_DOMAIN; the odr_preview cookie"
	if got := m.maskError(plain); got != plain {
		t.Fatalf("maskError = %q, want it unchanged", got)
	}
	// A registered secret that holds a key (a credential bundle) is still masked whole: known values go first.
	bundle := `{"apiKey":"` + key + `","password":"hunter2-bundle-pw"}`
	mb := newSecretMasker()
	mb.add(bundle)
	if got := mb.maskError("config " + bundle + " failed"); got != "config [REDACTED] failed" {
		t.Fatalf("maskError of a registered bundle = %q", got)
	}
	// The JSON error's code and scope come from the answer too.
	var out bytes.Buffer
	printErrorMasked(&out, &APIError{Status: 403, Code: key, Message: "refused", Scope: e2b}, true, nil)
	if s := strings.ToLower(out.String()); strings.Contains(out.String(), key) || strings.Contains(s, e2b[4:]) {
		t.Fatalf("JSON error leaked a key: %q", out.String())
	}
}

func TestRedactURL(t *testing.T) {
	got := redactURL("wss://user:pass@c.example/v1/sandboxes/sbx_1/pty?access_token=odr_sk_secret&cols=80")
	if strings.Contains(got, "odr_sk_secret") || strings.Contains(got, "pass") {
		t.Fatalf("redactURL leaked credentials: %s", got)
	}
	if !strings.Contains(got, "cols=80") {
		t.Fatalf("redactURL dropped non-secret param: %s", got)
	}
}

func TestOverlappingSecretSpansMerged(t *testing.T) {
	m := newSecretMasker()
	m.add("ab", "bcdefghij")

	if got := m.mask("abcdefghij"); got != "[REDACTED]" {
		t.Fatalf("whole mask: got %q, want [REDACTED]", got)
	}
	if got := m.mask("pre abcdefghij post"); got != "pre [REDACTED] post" {
		t.Fatalf("whole mask surrounded: got %q", got)
	}

	// Verify 1-byte streaming produces the exact same merged redaction across chunk boundaries.
	input := "pre abcdefghij mid abXYZ post"
	want := "pre [REDACTED] mid [REDACTED]XYZ post"
	var buf bytes.Buffer
	w := m.newWriter(&buf)
	for i := 0; i < len(input); i++ {
		if _, err := w.Write([]byte{input[i]}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if buf.String() != want {
		t.Fatalf("1-byte stream overlapping:\ngot  %q\nwant %q", buf.String(), want)
	}
}

func TestNewlineBidirectionalAndJSONEscapeVariants(t *testing.T) {
	m := newSecretMasker()
	m.add("line1\r\nline2", "tag<val>")

	if got := m.mask("lf: line1\nline2 crlf: line1\r\nline2"); got != "lf: [REDACTED] crlf: [REDACTED]" {
		t.Fatalf("newline normalization failed: %q", got)
	}
	if got := m.mask(`json: "tag<val>" go: "tag\u003cval\u003e"`); got != `json: "[REDACTED]" go: "[REDACTED]"` {
		t.Fatalf("JSON escape variants failed: %q", got)
	}
}

func TestPrintJSONMaskedPreservesStructureWithShortAndSpecialSecrets(t *testing.T) {
	m := newSecretMasker()
	m.add("true", "null", "size", `a"b`)

	res := RunResult{
		ExitCode:  0,
		Stdout:    `secret a"b and true and null`,
		Stderr:    "size=ok",
		SandboxID: "sbx_1",
		Size:      "small",
		Outcome:   "deleted",
		Resumed:   true,
		Usage:     nil,
		Summary:   "ok",
	}
	var buf bytes.Buffer
	printJSONMasked(&buf, res, m)

	var decoded map[string]any
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("printJSONMasked emitted invalid JSON: %v\n%s", err, buf.String())
	}
	if decoded["resumed"] != true {
		t.Fatalf("boolean literal corrupted: %+v", decoded["resumed"])
	}
	if decoded["size"] != "small" {
		t.Fatalf("key or non-matching value corrupted: %+v", decoded["size"])
	}
	if decoded["stdout"] != "secret [REDACTED] and [REDACTED] and [REDACTED]" {
		t.Fatalf("stdout not masked structurally: %q", decoded["stdout"])
	}
	if decoded["stderr"] != "[REDACTED]=ok" {
		t.Fatalf("stderr not masked structurally: %q", decoded["stderr"])
	}
}

func TestUnquoteSecretValueAndSecretFileLimit(t *testing.T) {
	// Unclosed trailing escaped quote must fail without echoing the secret.
	if _, err := unquoteSecretValue(`"abc\"`); err == nil {
		t.Fatal(`expected error for unclosed trailing escaped quote "abc\"`)
	}
	if _, err := unquoteSecretValue(`"abc\\\"`); err == nil {
		t.Fatal(`expected error for unclosed trailing escaped quote "abc\\\"`)
	}
	// Escaped backslash before real closing quote succeeds.
	got, err := unquoteSecretValue(`"abc\\"`)
	if err != nil || got != `abc\` {
		t.Fatalf(`got (%q, %v), want ("abc\\", nil)`, got, err)
	}
	got, err = unquoteSecretValue(`"abc\"def"`)
	if err != nil || got != `abc"def` {
		t.Fatalf(`got (%q, %v), want ("abc\"def", nil)`, got, err)
	}

	// Secret file over 1 MiB fails via LimitReader.
	dir := t.TempDir()
	bigPath := filepath.Join(dir, "big.env")
	big := append([]byte("K="), bytes.Repeat([]byte("a"), maxSecretBytes)...)
	if err := os.WriteFile(bigPath, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseSecrets(nil, []string{bigPath}, nil, false, secretIO{errOut: io.Discard}); err == nil {
		t.Fatal("expected error for secret file exceeding 1 MiB")
	}
}

type failOnRead struct {
	t *testing.T
}

func (f failOnRead) Read(_ []byte) (int, error) {
	f.t.Helper()
	f.t.Fatal("stdin should not be read before validating CLI flags")
	return 0, io.EOF
}

func TestParseRunValidatesFlagsBeforeReadingStdin(t *testing.T) {
	sio := secretIO{
		in:     failOnRead{t: t},
		errOut: io.Discard,
		isTTY:  func() bool { return false },
	}
	if _, err := parseRunWithIO([]string{"--warm", "--keep", "--secret", "API_KEY=-", "--", "echo", "hi"}, sio, false); err == nil {
		t.Fatal("expected error for --warm --keep")
	}
	if _, err := parseRunWithIO([]string{"--secret", "API_KEY=-"}, sio, false); err == nil {
		t.Fatal("expected error for missing command")
	}
}

func TestLogsProcessJSONOrderingAndBase64Preservation(t *testing.T) {
	t.Run("flushes pending stdout/stderr before exit event and preserves binary/split-UTF-8 base64 frames", func(t *testing.T) {
		secretVal := "sk_live_logs_secret_123" // gitleaks:allow (test fixture, not a credential)
		// Frame 1: prefix of secret (held back in outJW) in stdout.
		// Frame 2: binary + secret + split UTF-8 (€ = \xe2\x82\xac split as \xe2\x82 and \xac) in base64 frames.
		// Frame 3: trailing partial prefix of secret right before exit!
		// Frame 4: exit event.
		binPayload := append([]byte{0xff, 0xfe}, []byte(secretVal)...)
		binPayload = append(binPayload, 0xe2, 0x82)
		tailPayload := append([]byte{0xac}, []byte(secretVal[:8])...)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			lines := []string{
				`{"type":"stdout","base64":"` + base64.StdEncoding.EncodeToString(binPayload) + `"}`,
				`{"type":"stdout","base64":"` + base64.StdEncoding.EncodeToString(tailPayload) + `"}`,
				`{"type":"stderr","data":"` + secretVal[:6] + `"}`,
				`{"type":"exit","exitCode":0}`,
			}
			_, _ = io.WriteString(w, strings.Join(lines, "\n")+"\n")
		}))
		defer srv.Close()

		m := newSecretMasker()
		m.add(secretVal)
		c := &Client{URL: srv.URL, HTTP: srv.Client(), Masker: m}

		oldOut := os.Stdout
		pr, pw, _ := os.Pipe()
		os.Stdout = pw
		err := logs(globals{json: true, masker: m}, c, []string{"sbx_1", "--process", "7"})
		pw.Close()
		os.Stdout = oldOut
		out, _ := io.ReadAll(pr)
		if err != nil {
			t.Fatal(err)
		}

		rawLines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(rawLines) < 3 {
			t.Fatalf("expected at least 3 NDJSON events, got %d:\n%s", len(rawLines), out)
		}
		var events []map[string]any
		for _, line := range rawLines {
			var ev map[string]any
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("invalid NDJSON line %q: %v", line, err)
			}
			events = append(events, ev)
		}
		// The final event MUST be exit (stdout/stderr flushed before exit).
		if events[len(events)-1]["type"] != "exit" {
			t.Fatalf("expected exit event last, got order: %s", out)
		}
		// Reconstruct stdout bytes from base64 frames and verify binary + UTF-8 € + redaction survived intact.
		var stdoutBytes []byte
		var stderrText strings.Builder
		for _, ev := range events {
			switch ev["type"] {
			case "stdout":
				b64, ok := ev["base64"].(string)
				if !ok {
					t.Fatalf("expected base64 field preserved on binary/base64 stdout frame: %+v", ev)
				}
				d, err := base64.StdEncoding.DecodeString(b64)
				if err != nil {
					t.Fatalf("invalid base64 %q: %v", b64, err)
				}
				stdoutBytes = append(stdoutBytes, d...)
			case "stderr":
				if s, ok := ev["data"].(string); ok {
					stderrText.WriteString(s)
				}
			}
		}
		wantStdout := append([]byte{0xff, 0xfe}, []byte("[REDACTED]€"+secretVal[:8])...)
		if !bytes.Equal(stdoutBytes, wantStdout) {
			t.Fatalf("reconstructed stdout bytes mismatch:\ngot  %x (%q)\nwant %x (%q)", stdoutBytes, stdoutBytes, wantStdout, wantStdout)
		}
		if stderrText.String() != secretVal[:6] {
			t.Fatalf("flushed stderr prefix mismatch: got %q, want %q", stderrText.String(), secretVal[:6])
		}
	})

	t.Run("keeps base64 field intact when masker is empty", func(t *testing.T) {
		rawBytes := []byte{0x00, 0xff, 0xe2, 0x82}
		b64In := base64.StdEncoding.EncodeToString(rawBytes)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"type":"stdout","base64":"`+b64In+`"}`+"\n"+`{"type":"exit","exitCode":0}`+"\n")
		}))
		defer srv.Close()

		c := &Client{URL: srv.URL, HTTP: srv.Client(), Masker: newSecretMasker()}
		oldOut := os.Stdout
		pr, pw, _ := os.Pipe()
		os.Stdout = pw
		err := logs(globals{json: true, masker: c.Masker}, c, []string{"sbx_1", "--process", "8"})
		pw.Close()
		os.Stdout = oldOut
		out, _ := io.ReadAll(pr)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) != 2 {
			t.Fatalf("expected 2 lines, got %q", out)
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
			t.Fatal(err)
		}
		if ev["base64"] != b64In {
			t.Fatalf("expected base64 %q preserved untouched, got %+v", b64In, ev)
		}
		if _, hasData := ev["data"]; hasData {
			t.Fatalf("did not expect data field when base64 was preserved: %+v", ev)
		}
	})
}
