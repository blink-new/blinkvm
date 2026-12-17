package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGlobalFlagsAnywhereBeforeDoubleDash(t *testing.T) {
	g, rest := globalFlags([]string{"exec", "--json", "sbx_a", "--url", "https://x", "--", "echo", "--json"})
	if !g.json || g.url != "https://x" {
		t.Fatalf("globals %+v", g)
	}
	if strings.Join(rest, " ") != "exec sbx_a -- echo --json" {
		t.Fatalf("rest %q", rest)
	}
}

func TestParseInterspersedAndAfterDash(t *testing.T) {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	cwd := fs.String("cwd", "", "")
	pos, after, err := parse(fs, []string{"sbx_a", "--cwd", "/w", "--", "ls", "-la"})
	if err != nil || *cwd != "/w" || strings.Join(pos, ",") != "sbx_a" || strings.Join(after, " ") != "ls -la" {
		t.Fatalf("pos %v after %v cwd %q err %v", pos, after, *cwd, err)
	}
}

func TestRemoteSpec(t *testing.T) {
	if id, p, ok := remote("sbx_abc:/work/a.txt"); !ok || id != "sbx_abc" || p != "/work/a.txt" {
		t.Fatal(id, p, ok)
	}
	if _, _, ok := remote("./local:file"); ok {
		t.Fatal("local path taken as remote")
	}
}

func TestExtractRefusesEscapes(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "../../evil", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("x"))
	_ = tw.WriteHeader(&tar.Header{Name: "link", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
	tw.Close()
	gz.Close()
	dir := t.TempDir()
	if _, err := extractTarGz(&buf, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "evil")); err != nil {
		t.Fatalf("entry not confined to the target: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "link")); err == nil {
		t.Fatal("absolute symlink was created")
	}
}

func TestTarRoundTrip(t *testing.T) {
	src := t.TempDir()
	_ = os.MkdirAll(filepath.Join(src, "a", "b"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "a", "b", "f.txt"), []byte("hello"), 0o600)
	var buf bytes.Buffer
	if err := writeTarGz(&buf, src); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if n, err := extractTarGz(&buf, dst); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "a", "b", "f.txt")); string(b) != "hello" {
		t.Fatalf("%q", b)
	}
}

// A mock controller: exec streams NDJSON; the CLI mirrors the remote exit code and output.
func TestExecMirrorsExitCodeAndSendsToken(t *testing.T) {
	var sawAuth, sawBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		sawBody = string(b)
		if r.URL.Query().Get("stream") != "1" {
			http.Error(w, "want stream", 400)
			return
		}
		_, _ = io.WriteString(w, `{"type":"start","pid":3}`+"\n"+`{"type":"stdout","data":"hi\n","seq":0}`+"\n"+`{"type":"exit","exitCode":7,"seq":1}`+"\n")
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Token: "tok", HTTP: srv.Client()}
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	err := execCmd(globals{}, c, []string{"sbx_a", "--", "sh", "-c", "exit 7"})
	w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)
	var code exitCode
	if !errors.As(err, &code) || code != 7 || string(out) != "hi\n" {
		t.Fatalf("err %v out %q", err, out)
	}
	var body map[string]any
	_ = json.Unmarshal([]byte(sawBody), &body)
	if sawAuth != "Bearer tok" || len(body["cmd"].([]any)) != 3 {
		t.Fatalf("auth %q body %s", sawAuth, sawBody)
	}
}

func TestAPIErrorsCarryCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(409)
		_, _ = io.WriteString(w, `{"error":{"code":"not_running","message":"sandbox is paused"}}`)
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, HTTP: srv.Client()}
	err := c.json("GET", "/v1/sandboxes/sbx_a", nil, nil, nil)
	var api *APIError
	if !errors.As(err, &api) || api.Code != "not_running" || api.Status != 409 {
		t.Fatal(err)
	}
}

func TestConfigPrecedence(t *testing.T) {
	t.Setenv("BLINK_SANDBOX_CONFIG", filepath.Join(t.TempDir(), "c.json"))
	if err := saveConfig(Config{URL: "https://saved", Token: "saved"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BLINK_SANDBOX_API_KEY", "from-env")
	c, err := newClient(globals{url: "https://flag"})
	if err != nil || c.URL != "https://flag" || c.Token != "from-env" {
		t.Fatalf("%+v %v", c, err)
	}
	info, _ := os.Stat(configPath())
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %v", info.Mode())
	}
}

func TestAHostedKeyWithNoURLUsesTheHostedAPI(t *testing.T) {
	t.Setenv("BLINK_SANDBOX_CONFIG", filepath.Join(t.TempDir(), "c.json"))
	for _, k := range []string{"BLINK_SANDBOX_URL", "SANDBOX_API_URL", "BLINK_SANDBOX_API_KEY", "SANDBOX_API_KEY"} {
		t.Setenv(k, "")
	}
	if _, err := newClient(globals{}); !errors.Is(err, errNoLogin) {
		t.Fatalf("no key, no URL: %v", err)
	}
	// The older SANDBOX_API_KEY belongs to a self-hosted deployment and still needs its URL.
	t.Setenv("SANDBOX_API_KEY", "self-hosted")
	if _, err := newClient(globals{}); !errors.Is(err, errNoLogin) {
		t.Fatalf("SANDBOX_API_KEY alone: %v", err)
	}
	t.Setenv("BLINK_SANDBOX_API_KEY", "odr_x")
	if c, err := newClient(globals{}); err != nil || c.URL != hostedAPIURL {
		t.Fatalf("BLINK_SANDBOX_API_KEY alone: %+v %v", c, err)
	}
	t.Setenv("BLINK_SANDBOX_API_KEY", "")
	if c, err := newClient(globals{token: "odr_y"}); err != nil || c.URL != hostedAPIURL {
		t.Fatalf("--token alone: %+v %v", c, err)
	}
}

func TestLoadConfigFallsBackToTheOldCLIFolder(t *testing.T) {
	home := t.TempDir()
	t.Setenv("BLINK_SANDBOX_CONFIG", "")
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData"))
	old := filepath.Join(userConfigDir(), "blink-sandbox", "config.json")
	if err := os.MkdirAll(filepath.Dir(old), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte(`{"url":"https://old","token":"t_old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := loadConfig(); c.URL != "https://old" || c.Token != "t_old" {
		t.Fatalf("old folder not read: %+v", c)
	}
	// A login saved under the current name wins, and login writes there, not to the old folder.
	if err := saveConfig(Config{URL: "https://new", Token: "t_new"}); err != nil {
		t.Fatal(err)
	}
	if filepath.Base(filepath.Dir(configPath())) != cliName {
		t.Fatalf("config path %s is not under %s", configPath(), cliName)
	}
	if c := loadConfig(); c.URL != "https://new" {
		t.Fatalf("current folder should win: %+v", c)
	}
}

// A fork sends copySecrets only when --copy-secrets is given: by default the fork starts without the secrets.
func TestForkCopiesSecretsOnlyWithTheFlag(t *testing.T) {
	t.Setenv("BLINK_SANDBOX_CONFIG", filepath.Join(t.TempDir(), "c.json"))
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, r.Method+" "+r.URL.Path+" "+string(b))
		_, _ = io.WriteString(w, `{"id":"sbx_b","status":"starting"}`)
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Token: "tok", HTTP: srv.Client()}
	for _, args := range [][]string{{"sbx_a"}, {"sbx_a", "--copy-secrets"}, {"--copy-secrets", "sbx_a"}} {
		if err := forkCmd(globals{json: true}, c, args); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		"POST /v1/sandboxes/sbx_a/fork {}",
		`POST /v1/sandboxes/sbx_a/fork {"copySecrets":true}`,
		`POST /v1/sandboxes/sbx_a/fork {"copySecrets":true}`,
	}
	if strings.Join(bodies, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got %q", bodies)
	}
}
