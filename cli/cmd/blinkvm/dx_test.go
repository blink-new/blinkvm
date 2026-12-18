package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSummaryLine(t *testing.T) {
	r := RunResult{
		ExitCode: 0, SandboxID: "sbx_abc", Size: "small", Outcome: "deleted",
		Timings: RunTimings{StartMs: 1400, SyncMs: 300, RunMs: 10600, TotalMs: 12400},
		Usage:   &RunUsage{Seconds: 13, CostUsd: 0.00003},
	}
	want := "exit 0 · 12.4s (start 1.4s, sync 0.3s, run 10.6s) · small · $0.00003 · sbx_abc deleted"
	if got := summaryLine(r, true); got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	r.ExitCode, r.Outcome, r.Usage = 3, "paused", nil
	if got := summaryLine(r, false); got != "exit 3 · 12.4s (start 1.4s, run 10.6s) · small · sbx_abc paused" {
		t.Fatalf("no push, no usage: %q", got)
	}
	if formatCost(0.0123456) != "$0.0123" || formatCost(0.0000349) != "$0.000035" || formatCost(0.0000042) != "$0.0000042" || formatCost(0) != "$0" {
		t.Fatal(formatCost(0.0123456), formatCost(0.0000349))
	}
}

func TestLastIDState(t *testing.T) {
	t.Setenv("BLINK_SANDBOX_CONFIG", filepath.Join(t.TempDir(), "cfg", "config.json"))
	t.Setenv("BLINK_SANDBOX_SESSION", "shell-1")
	if _, _, err := takeID(nil); err == nil {
		t.Fatal("no state should be a usage error")
	}
	rememberLast("sbx_one")
	t.Setenv("BLINK_SANDBOX_SESSION", "shell-2")
	rememberLast("sbx_two")

	t.Setenv("BLINK_SANDBOX_SESSION", "shell-1")
	if id, here := lastID(); id != "sbx_one" || !here {
		t.Fatalf("per-terminal: %s %v", id, here)
	}
	t.Setenv("BLINK_SANDBOX_SESSION", "shell-3")
	if id, here := lastID(); id != "sbx_two" || here {
		t.Fatalf("global fallback: %s %v", id, here)
	}
	// An explicit id wins; @last and a missing id both resolve; the rest stays.
	if id, rest, _ := takeID([]string{"sbx_x", "a"}); id != "sbx_x" || len(rest) != 1 {
		t.Fatal(id, rest)
	}
	if id, rest, _ := takeID([]string{"@last", "8080"}); id != "sbx_two" || rest[0] != "8080" {
		t.Fatal(id, rest)
	}
	if id, rest, _ := takeID([]string{"8080"}); id != "sbx_two" || rest[0] != "8080" {
		t.Fatal(id, rest)
	}
	forgetLast("sbx_two")
	if id, _ := lastID(); id != "" {
		t.Fatalf("deleted id still remembered: %s", id)
	}
	info, err := os.Stat(statePath())
	if err != nil || info.Mode().Perm() != 0o600 || filepath.Dir(statePath()) != filepath.Dir(configPath()) {
		t.Fatalf("state file %v %v", info, err)
	}
}

func archiveNames(t *testing.T, dir string) ([]string, []byte) {
	t.Helper()
	var buf bytes.Buffer
	if _, err := writePushArchive(&buf, dir); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "a.tar.gz")
	_ = os.WriteFile(f, buf.Bytes(), 0o600)
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("no tar binary")
	}
	out, err := exec.Command("tar", "-tzf", f).Output()
	if err != nil {
		t.Fatalf("tar -tzf: %v", err)
	}
	names := strings.Fields(string(out))
	sort.Strings(names)
	return names, buf.Bytes()
}

func write(t *testing.T, root, rel, body string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, rel)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func TestPushArchiveWithoutGit(t *testing.T) {
	src := t.TempDir()
	write(t, src, "main.py", "print(1)", 0o644)
	write(t, src, "bin/run.sh", "#!/bin/sh\n", 0o755)
	write(t, src, ".git/HEAD", "ref", 0o644)
	write(t, src, "node_modules/x/index.js", "x", 0o644)
	write(t, src, "web/node_modules/y.js", "y", 0o644)
	names, raw := archiveNames(t, src)
	if strings.Join(names, ",") != "bin/run.sh,main.py" {
		t.Fatalf("archive holds %v", names)
	}
	dst := t.TempDir()
	if n, err := extractTarGz(bytes.NewReader(raw), dst); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if info, _ := os.Stat(filepath.Join(dst, "bin/run.sh")); info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("executable bit lost: %v", info.Mode())
	}
}

func TestPushArchiveInGitWorkTree(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	src := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", src}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	write(t, src, ".gitignore", "dist/\n*.log\n", 0o644)
	write(t, src, "tracked.go", "package x", 0o644)
	write(t, src, "gone.txt", "soon deleted", 0o644)
	git("add", ".")
	git("-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "init")
	_ = os.Remove(filepath.Join(src, "gone.txt"))
	write(t, src, "new.sh", "#!/bin/sh\n", 0o755)
	write(t, src, "dist/out.js", "built", 0o644)
	write(t, src, "debug.log", "noise", 0o644)
	names, _ := archiveNames(t, src)
	if strings.Join(names, ",") != ".gitignore,new.sh,tracked.go" {
		t.Fatalf("archive holds %v", names)
	}
	// A subfolder of the work tree sends only its own files, relative to itself.
	write(t, src, "sub/a.txt", "a", 0o644)
	names, _ = archiveNames(t, filepath.Join(src, "sub"))
	if strings.Join(names, ",") != "a.txt" {
		t.Fatalf("subfolder archive holds %v", names)
	}
}

func TestErrorPrinter(t *testing.T) {
	cases := []struct {
		err      error
		text     string
		jsonCode string
	}{
		{&APIError{Status: 404, Code: "not_found", Message: "sandbox not found", Fix: "list live ones with GET /v1/sandboxes"},
			"{cli}: not_found (404): sandbox not found\n  fix: list live ones with GET /v1/sandboxes\n", "not_found"},
		{&APIError{Status: 503, Code: "capacity", Message: "no capacity"},
			"{cli}: capacity (503): no capacity\n  fix: retry in a minute, or pass --size with another size (`{cli} sizes`)\n", "capacity"},
		{errNoLogin, "{cli}: not logged in: run `{cli} login` (one Approve click in the browser) or set BLINK_SANDBOX_API_KEY\n" +
			"  fix: run `{cli} login`, or create a key at https://app.blinkvm.dev/app/keys and set BLINK_SANDBOX_API_KEY; " +
			"for a self-hosted controller, add --url <controller> or set BLINK_SANDBOX_URL\n", "not_logged_in"},
		{run(globals{}, []string{"exce"}), "{cli}: unknown command exce\n  fix: did you mean exec? (`{cli} help` lists every command)\n", "usage"},
	}
	for _, c := range cases {
		c.text = strings.ReplaceAll(c.text, "{cli}", cliName)
		var buf bytes.Buffer
		printError(&buf, c.err, false)
		if buf.String() != c.text {
			t.Errorf("text:\ngot  %q\nwant %q", buf.String(), c.text)
		}
		buf.Reset()
		printError(&buf, c.err, true)
		var v struct {
			Error struct{ Code, Message, Fix string } `json:"error"`
		}
		if err := json.Unmarshal(buf.Bytes(), &v); err != nil || v.Error.Code != c.jsonCode || v.Error.Fix == "" || strings.Count(buf.String(), "\n") != 1 {
			t.Errorf("json: %s (%v)", buf.String(), err)
		}
	}
	var u usageErr
	if err := run(globals{}, []string{"exce"}); !errors.As(err, &u) {
		t.Fatal("an unknown command must stay a usage error (exit 2)")
	}
}

func TestParseRunFlags(t *testing.T) {
	o, err := parseRun([]string{"--push", "--size", "large", "--env", "A=1", "--keep-on-fail", "30m", "--", "sh", "-c", "exit 3"})
	if err != nil || o.push != "." || o.to != defaultPushDir || o.size != "large" || o.env["A"] != "1" ||
		o.keepOnFail != 30*time.Minute || strings.Join(o.command.([]string), "|") != "sh|-c|exit 3" {
		t.Fatalf("%+v %v", o, err)
	}
	if o, _ := parseRun([]string{"--push", "./app", "--to", "/srv", "--", "make"}); o.push != "./app" || o.to != "/srv" || o.command != "make" {
		t.Fatalf("%+v", o)
	}
	if o, _ := parseRun([]string{"--push=web", "--warm", "--", "npm", "test"}); o.push != "web" || !o.warm {
		t.Fatalf("%+v", o)
	}
	if o, _ := parseRun([]string{"--push", "--", "ls"}); o.push != "." {
		t.Fatalf("bare --push before --: %+v", o)
	}
	if o, _ := parseRun([]string{"--timeout", "2m", "--", "echo", "--push"}); o.push != "" || o.timeout != 2*time.Minute {
		t.Fatalf("--push after -- belongs to the command: %+v", o)
	}
	for _, bad := range [][]string{{"--warm", "--keep", "--", "ls"}, {"--size", "small"}, {"--env", "NOEQUALS", "--", "ls"}} {
		var u usageErr
		if _, err := parseRun(bad); !errors.As(err, &u) {
			t.Errorf("%v: want a usage error, got %v", bad, err)
		}
	}
}

// A mock controller for run: create, push, streamed exec with exit 3, delete with usage.
func TestRunAgainstMock(t *testing.T) {
	t.Setenv("BLINK_SANDBOX_CONFIG", filepath.Join(t.TempDir(), "config.json"))
	var mu sync.Mutex
	var calls []string
	var execBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		mu.Unlock()
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/sandboxes":
			_, _ = io.WriteString(w, `{"id":"sbx_m","status":"running","size":"small"}`)
		case r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "/files/archive"):
			n, _ := io.Copy(io.Discard, r.Body)
			if r.URL.Query().Get("path") != "/work" || n == 0 {
				http.Error(w, "bad push", 400)
				return
			}
			_, _ = io.WriteString(w, `{"path":"/work","files":1}`)
		case strings.HasSuffix(r.URL.Path, "/exec"):
			_ = json.NewDecoder(r.Body).Decode(&execBody)
			_, _ = io.WriteString(w, `{"type":"stdout","data":"hi\n"}`+"\n"+`{"type":"exit","exitCode":3}`+"\n")
		case r.Method == "DELETE":
			_, _ = io.WriteString(w, `{"id":"sbx_m","status":"deleted","usage":{"seconds":4,"costUsd":0.0000083}}`)
		default:
			http.Error(w, "unexpected", 500)
		}
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Token: "t", HTTP: srv.Client()}
	src := t.TempDir()
	write(t, src, "f.txt", "x", 0o644)

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	err := runCmd(globals{json: true}, c, []string{"--push", src, "--", "sh", "-c", "ls; exit 3"})
	w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)

	var code exitCode
	if !errors.As(err, &code) || code != 3 {
		t.Fatalf("exit: %v", err)
	}
	var res RunResult
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if res.ExitCode != 3 || res.Stdout != "hi\n" || res.Outcome != "deleted" || res.Usage == nil ||
		!strings.HasPrefix(res.Summary, "exit 3 · ") || !strings.HasSuffix(res.Summary, " · small · $0.0000083 · sbx_m deleted") {
		t.Fatalf("%+v", res)
	}
	if execBody["cwd"] != "/work" {
		t.Fatalf("run should start the command in the pushed folder: %v", execBody)
	}
	want := "POST /v1/sandboxes,PUT /v1/sandboxes/sbx_m/files/archive,POST /v1/sandboxes/sbx_m/exec,DELETE /v1/sandboxes/sbx_m"
	if strings.Join(calls, ",") != want {
		t.Fatalf("calls %v", calls)
	}
}

// --warm resumes the newest paused sandbox carrying the folder's label, and pauses it afterwards.
func TestRunWarmResumes(t *testing.T) {
	var calls []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		mu.Unlock()
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/sandboxes":
			_, _ = io.WriteString(w, `{"sandboxes":[{"id":"sbx_old","createdAt":"2026-01-01T00:00:00Z"},{"id":"sbx_new","createdAt":"2026-02-01T00:00:00Z"}]}`)
		case strings.HasSuffix(r.URL.Path, "/resume"):
			_, _ = io.WriteString(w, `{"id":"`+strings.Split(r.URL.Path, "/")[3]+`","status":"running","size":"small"}`)
		case strings.HasSuffix(r.URL.Path, "/exec"):
			_, _ = io.WriteString(w, `{"type":"exit","exitCode":0}`+"\n")
		case strings.HasSuffix(r.URL.Path, "/pause"):
			_, _ = io.WriteString(w, `{"id":"sbx_new","status":"paused","usage":{"seconds":1,"costUsd":0.000002}}`)
		default:
			http.Error(w, "unexpected", 500)
		}
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, HTTP: srv.Client()}
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	err := runCmd(globals{json: true}, c, []string{"--warm", "--", "true"})
	w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)
	var res RunResult
	_ = json.Unmarshal(out, &res)
	if err != nil || !res.Resumed || res.SandboxID != "sbx_new" || res.Outcome != "paused" {
		t.Fatalf("%v %+v", err, res)
	}
	if !strings.Contains(calls[0], "label=run%3A"+warmKey(".")) || !strings.Contains(calls[0], "status=paused") ||
		!strings.Contains(calls[1], "sbx_new/resume") {
		t.Fatalf("calls %v", calls)
	}
}

func TestCommandNotFound(t *testing.T) {
	msg, ok := commandNotFound(&APIError{Status: 400, Code: "exec_failed", Message: `exec: "npm": executable file not found in $PATH`})
	if !ok || !strings.HasPrefix(msg, "npm: command not found") || !strings.Contains(msg, "default image has Node 22") {
		t.Fatalf("%v %q", ok, msg)
	}
	if _, ok := commandNotFound(&APIError{Status: 404, Code: "not_found", Message: "sandbox not found"}); ok {
		t.Fatal("not a missing command")
	}
}

func TestCommandHelpPages(t *testing.T) {
	// Every command and alias has its own page, so `help <command>` and `<command> --help` never fall through to the
	// command itself (whose flag parser answers "flag: help requested") or to the top-level help.
	for _, c := range verbs {
		h, ok := commandHelpText(c)
		if !ok || !strings.HasPrefix(h, cliName+" ") {
			t.Fatalf("no help page for %s", c)
		}
	}
	if printCommandHelp("nope") {
		t.Fatal("unknown command printed help")
	}
}

func TestHelpRequest(t *testing.T) {
	login, _ := commandHelpText("login")
	create, _ := commandHelpText("create")
	helpPage, _ := commandHelpText("help")
	cases := []struct {
		args []string
		want string // "" for not a help request, "usage" for the top-level help
	}{
		{nil, "usage"},
		{[]string{"help"}, "usage"},
		{[]string{"--help"}, "usage"},
		{[]string{"-h"}, "usage"},
		{[]string{"help", "login"}, login},
		{[]string{"login", "--help"}, login},
		{[]string{"login", "-h"}, login},
		{[]string{"help", "--help"}, helpPage},
		{[]string{"help", "-h"}, helpPage},
		// Later among the flags, the command's own parser decides (TestHelpFlagAmongFlags).
		{[]string{"login", "--url", "https://x", "--help"}, ""},
		{[]string{"secret-rule", "set", "sbx_1", "K", "--value", "-h"}, ""},
		{[]string{"new", "--help"}, create},
		{[]string{"help", "new"}, create},
		{[]string{"exec", "sbx_1", "--", "ls", "--help"}, ""},
		{[]string{"run", "--", "grep", "-h", "x"}, ""},
		{[]string{"ls"}, ""},
	}
	for _, c := range cases {
		var buf bytes.Buffer
		ok, err := helpRequest(c.args, &buf)
		switch {
		case err != nil:
			t.Errorf("%v: %v", c.args, err)
		case c.want == "" && (ok || buf.Len() > 0):
			t.Errorf("%v: printed help %q", c.args, buf.String())
		case c.want == "usage" && (!ok || buf.String() != usage):
			t.Errorf("%v: want the top-level help, got %q", c.args, buf.String())
		case c.want != "" && c.want != "usage" && (!ok || buf.String() != c.want+"\n"):
			t.Errorf("%v: want %q, got %q", c.args, c.want, buf.String())
		}
	}
	// A help request for a command that does not exist is a usage error (exit 2) with "did you mean".
	for _, args := range [][]string{{"help", "lgin"}, {"lgin", "--help"}} {
		var buf bytes.Buffer
		ok, err := helpRequest(args, &buf)
		var u usageErr
		if ok || buf.Len() > 0 || !errors.As(err, &u) || !strings.Contains(describeFix(err), "did you mean login?") {
			t.Errorf("%v: %v %v %q", args, ok, err, buf.String())
		}
	}
	// The top-level help leads with the hosted sandboxes; CI and self-hosting come after.
	first, rest, _ := strings.Cut(usage, "\n")
	if !strings.Contains(first, "hosted sandboxes for AI agents") || strings.Contains(first, "own cloud") ||
		!strings.Contains(rest, "Blink Runners for CI") || !strings.Contains(rest, "self-hosted") {
		t.Fatalf("top-level help starts %q", first)
	}
}

func describeFix(err error) string {
	_, _, fix := describe(err)
	return fix
}

// A help flag among a command's flags is a help request only where its flag parser reads it as a flag: as a flag's value
// (`--value -h`) it stays the value.
func TestHelpFlagAmongFlags(t *testing.T) {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.String("url", "", "")
	if _, _, err := parse(fs, []string{"--url", "https://x", "--help"}); !errors.Is(err, errHelpRequested) {
		t.Fatalf("--help after a flag: %v", err)
	}
	fs = flag.NewFlagSet("set", flag.ContinueOnError)
	v := fs.String("value", "", "")
	pos, _, err := parse(fs, []string{"sbx_1", "K", "--value", "-h"})
	if err != nil || *v != "-h" || strings.Join(pos, " ") != "sbx_1 K" {
		t.Fatalf("--value -h: %v %q %q", err, *v, pos)
	}
}
