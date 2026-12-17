package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// fakeRunner is a runner folder whose own and self-updated Runner.Worker.dll each name ACTIONS_RESULTS_URL.
func fakeRunner(t *testing.T) (dir string, dlls []string) {
	t.Helper()
	dir = t.TempDir()
	body := append(append([]byte("MZ..."), utf16le("ACTIONS_RESULTS_URL")...), []byte("...end")...)
	for _, sub := range []string{"bin", "bin.2.330.0"} {
		p := filepath.Join(dir, sub, "Runner.Worker.dll")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o644); err != nil {
			t.Fatal(err)
		}
		dlls = append(dlls, p)
	}
	return dir, dlls
}

func patchedState(t *testing.T, dll string) (patched, original bool) {
	t.Helper()
	b, err := os.ReadFile(dll)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Contains(b, unusedURLName), bytes.Contains(b, resultsURLName)
}

func TestTheRunnerPatchIsTheOneEC2UserDataApplies(t *testing.T) {
	if len(resultsURLName) != len(unusedURLName) {
		t.Fatal("the rename must keep the string's length")
	}
	ud, err := os.ReadFile("../../../src/userdata.ts")
	if err != nil {
		t.Fatal(err)
	}
	escaped := func(b []byte) string { return strings.ReplaceAll(string(b), "\x00", `\\0`) }
	for _, name := range [][]byte{resultsURLName, unusedURLName} {
		if !strings.Contains(string(ud), `"`+escaped(name)+`"`) {
			t.Fatalf("src/userdata.ts does not rename %s the same way", escaped(name))
		}
	}
}

func TestTheEmbeddedAgentIsMachineCacheAgent(t *testing.T) {
	want, err := os.ReadFile("../../../machine/cache-agent.mjs")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cacheAgentSource, want) {
		t.Fatal("host/cmd/odr-guest/cache-agent.mjs differs from machine/cache-agent.mjs: run scripts/gen-host-assets.mjs")
	}
}

func TestTheGoldenPreparesThePatchAndOnlyACacheStartSwapsItIn(t *testing.T) {
	dir, dlls := fakeRunner(t)
	if n := prepareCachePatch(dir); n != 2 {
		t.Fatalf("prepared %d patched copies, want 2", n)
	}
	for _, dll := range dlls {
		// A clone with no cache runs the runner exactly as the image has it.
		if patched, original := patchedState(t, dll); patched || !original {
			t.Fatalf("%s changed before any start order", dll)
		}
		if patched, original := patchedState(t, dll+cachePatchSuffix); !patched || original {
			t.Fatalf("%s's prepared copy is not patched", dll)
		}
	}
	// A golden from an older guest agent has no prepared copy: that one is patched in place.
	if err := os.Remove(dlls[1] + cachePatchSuffix); err != nil {
		t.Fatal(err)
	}
	n, err := usePatchedWorkers(dir)
	if err != nil || n != 2 {
		t.Fatalf("patched %d, %v; want 2", n, err)
	}
	for _, dll := range dlls {
		if patched, original := patchedState(t, dll); !patched || original {
			t.Fatalf("%s is not patched after the cache start", dll)
		}
		if _, err := os.Stat(dll + cachePatchSuffix); !os.IsNotExist(err) {
			t.Fatalf("%s's prepared copy is left behind", dll)
		}
	}
	// A second pass (or a runner already patched) changes nothing and is no error.
	if n, err := usePatchedWorkers(dir); err != nil || n != 0 {
		t.Fatalf("second pass: %d, %v", n, err)
	}
}

func testSetup(t *testing.T, runner string, start func(*exec.Cmd) (<-chan struct{}, error)) cacheSetup {
	t.Helper()
	root := t.TempDir()
	return cacheSetup{
		runnerDir: runner,
		agentDir:  filepath.Join(root, "opt"),
		dataDir:   filepath.Join(root, "data"),
		logPath:   filepath.Join(root, "agent.log"),
		node:      "/usr/local/bin/node",
		cred:      &syscall.Credential{Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())},
		bridge:    func() string { return "172.17.0.1" },
		port:      freeTestPort(t),
		readyWait: 2 * time.Second,
		start:     start,
	}
}

func freeTestPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func envOf(cmd *exec.Cmd, key string) string {
	for _, kv := range cmd.Env {
		if v, ok := strings.CutPrefix(kv, key+"="); ok {
			return v
		}
	}
	return ""
}

// fakeAgentStart stands in for Node: it listens on the agent's port, answers its health check and writes its ready
// file, as machine/cache-agent.mjs does. It records the command.
func fakeAgentStart(t *testing.T, got **exec.Cmd) func(*exec.Cmd) (<-chan struct{}, error) {
	return func(cmd *exec.Cmd) (<-chan struct{}, error) {
		*got = cmd
		l, err := net.Listen("tcp", "0.0.0.0:"+envOf(cmd, "ODR_CACHE_PORT"))
		if err != nil {
			return nil, err
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"ok":true,"fallback":false}`))
		})}
		go func() { _ = srv.Serve(l) }()
		t.Cleanup(func() { _ = srv.Close() })
		port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
		if err := os.WriteFile(envOf(cmd, "ODR_CACHE_READY_FILE"), []byte(port+"\n"), 0o644); err != nil {
			return nil, err
		}
		return make(chan struct{}), nil
	}
}

// plainStart runs the agent command as this test's own user (only root may switch to nobody).
func plainStart(t *testing.T) func(*exec.Cmd) (<-chan struct{}, error) {
	return func(cmd *exec.Cmd) (<-chan struct{}, error) {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		exited := make(chan struct{})
		go func() { _ = cmd.Wait(); close(exited) }()
		t.Cleanup(func() { _ = cmd.Process.Kill(); <-exited })
		return exited, nil
	}
}

func TestACacheStartRunsTheAgentWithNoCredentialAndPointsTheRunnerAtIt(t *testing.T) {
	dir, dlls := fakeRunner(t)
	prepareCachePatch(dir)
	var cmd *exec.Cmd
	s := testSetup(t, dir, nil)
	s.start = fakeAgentStart(t, &cmd)
	env, err := s.startFor("https://ctl.example")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://172.17.0.1:" + strconv.Itoa(s.port)
	if want := []string{"ACTIONS_RESULTS_URL=" + url + "/", "ACTIONS_RUNNER_HOOK_JOB_STARTED=" + filepath.Join(s.agentDir, "job-started.sh")}; !slices.Equal(env, want) {
		t.Fatalf("runner env %v, want %v", env, want)
	}
	if cmd == nil || cmd.Path != s.node || !slices.Equal(cmd.Args, []string{s.node, filepath.Join(s.agentDir, "agent.mjs")}) {
		t.Fatalf("agent command %+v", cmd)
	}
	// The agent's whole environment: where to call, where it is reached, and nothing secret.
	for _, kv := range []string{
		"ODR_CACHE_CONTROLLER=https://ctl.example", "ODR_CACHE_PUBLIC_URL=" + url,
		"ODR_CACHE_PORT=" + strconv.Itoa(s.port), "ODR_CACHE_DIR=" + s.dataDir,
		"ODR_CACHE_READY_FILE=" + filepath.Join(s.dataDir, "ready"),
	} {
		if !slices.Contains(cmd.Env, kv) {
			t.Fatalf("agent env %v lacks %s", cmd.Env, kv)
		}
	}
	for _, kv := range cmd.Env {
		k, _, _ := strings.Cut(kv, "=")
		if !slices.Contains([]string{"ODR_CACHE_CONTROLLER", "ODR_CACHE_PUBLIC_URL", "ODR_CACHE_PORT", "ODR_CACHE_DIR", "ODR_CACHE_READY_FILE", "PATH", "HOME"}, k) {
			t.Fatalf("agent env carries %s", k)
		}
	}
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.Credential != s.cred || !cmd.SysProcAttr.Setsid {
		t.Fatalf("agent runs with %+v, want its own account in its own session", cmd.SysProcAttr)
	}
	if b, _ := os.ReadFile(filepath.Join(s.agentDir, "agent.mjs")); !bytes.Equal(b, cacheAgentSource) {
		t.Fatal("agent.mjs is not the embedded agent")
	}
	hook, _ := os.ReadFile(filepath.Join(s.agentDir, "job-started.sh"))
	if string(hook) != "#!/bin/bash\necho \"ACTIONS_RESULTS_URL="+url+"/\" >> \"$GITHUB_ENV\"\n" {
		t.Fatalf("hook %q", hook)
	}
	if fi, err := os.Stat(s.dataDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("data dir %v, %v", fi, err)
	}
	for _, dll := range dlls {
		if patched, _ := patchedState(t, dll); !patched {
			t.Fatalf("%s not patched", dll)
		}
	}
}

func TestACacheThatCannotStartLeavesTheRunnerOnGitHubsCache(t *testing.T) {
	for name, tc := range map[string]struct {
		controller string
		mutate     func(*cacheSetup)
	}{
		"the agent does not start": {"https://ctl.example", func(s *cacheSetup) {
			s.start = func(*exec.Cmd) (<-chan struct{}, error) { return nil, errors.New("exec format error") }
		}},
		"no Node.js":       {"https://ctl.example", func(s *cacheSetup) { s.node = "" }},
		"no agent account": {"https://ctl.example", func(s *cacheSetup) { s.cred = nil }},
		"a bad controller": {"https://x';reboot;'", func(*cacheSetup) {}},
		"a plain-text one": {"http://ctl.example", func(*cacheSetup) {}},
	} {
		t.Run(name, func(t *testing.T) {
			dir, dlls := fakeRunner(t)
			prepareCachePatch(dir)
			started := false
			s := testSetup(t, dir, func(*exec.Cmd) (<-chan struct{}, error) {
				started = true
				return make(chan struct{}), nil
			})
			tc.mutate(&s)
			env, err := s.startFor(tc.controller)
			if err == nil || env != nil {
				t.Fatalf("env %v, err %v; want an error and no env", env, err)
			}
			if started && name != "the agent does not start" {
				t.Fatal("the agent started")
			}
			for _, dll := range dlls {
				if patched, original := patchedState(t, dll); patched || !original {
					t.Fatalf("%s patched although the cache is off", dll)
				}
			}
		})
	}
}

func TestTheRunnerNeverSeesTheCacheController(t *testing.T) {
	rest, c := runnerCacheEnv(map[string]string{protocol.EnvCacheController: "https://ctl.example", "FOO": "1"})
	if c != "https://ctl.example" || len(rest) != 1 || rest["FOO"] != "1" {
		t.Fatalf("rest %v, controller %q", rest, c)
	}
	rest, c = runnerCacheEnv(map[string]string{protocol.EnvCacheController: "https://bad url"})
	if c != "" || len(rest) != 0 {
		t.Fatalf("an invalid controller: rest %v, controller %q", rest, c)
	}
	in := map[string]string{"FOO": "1"}
	if rest, c := runnerCacheEnv(in); c != "" || len(rest) != 1 {
		t.Fatalf("no controller: rest %v, controller %q", rest, c)
	}
	if rest, c := runnerCacheEnv(nil); c != "" || rest != nil {
		t.Fatalf("nil env: rest %v, controller %q", rest, c)
	}
}

func TestTheAgentRunsOnTheImagesNodeElseTheRunnersNewest(t *testing.T) {
	dir := t.TempDir()
	for _, v := range []string{"node12", "node16", "node20", "node24"} {
		p := filepath.Join(dir, "externals", v, "bin", "node")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	found := func(string) (string, error) { return "/usr/local/bin/node", nil }
	missing := func(string) (string, error) { return "", exec.ErrNotFound }
	if got := cacheNode(dir, found); got != "/usr/local/bin/node" {
		t.Fatalf("got %q", got)
	}
	if got := cacheNode(dir, missing); got != filepath.Join(dir, "externals", "node24", "bin", "node") {
		t.Fatalf("got %q", got)
	}
	if err := os.RemoveAll(filepath.Join(dir, "externals", "node24")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "externals", "node20")); err != nil {
		t.Fatal(err)
	}
	// Node 16 and older cannot run the agent.
	if got := cacheNode(dir, missing); got != "" {
		t.Fatalf("got %q", got)
	}
}

// Review P1 (#2419): an agent that dies before it listens (here it exits at once; Node does on EADDRINUSE) leaves the
// runner exactly as it was: no patch, no ACTIONS_RESULTS_URL, so artifacts and cache use GitHub's service.
func TestAnAgentThatNeverListensLeavesTheRunnerOnGitHub(t *testing.T) {
	falsePath, err := exec.LookPath("false")
	if err != nil {
		t.Skip("no false(1)")
	}
	dir, dlls := fakeRunner(t)
	prepareCachePatch(dir)
	s := testSetup(t, dir, plainStart(t))
	s.node = falsePath
	began := time.Now()
	env, err := s.startFor("https://ctl.example")
	if err == nil || env != nil {
		t.Fatalf("env %v, err %v; want an error and no env", env, err)
	}
	if took := time.Since(began); took > s.readyWait {
		t.Fatalf("waited %s for an agent that had exited", took)
	}
	for _, dll := range dlls {
		if patched, original := patchedState(t, dll); patched || !original {
			t.Fatalf("%s patched for an agent that never listened", dll)
		}
	}
	// One that runs but never listens is given up on at readyWait, and stopped.
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep(1)")
	}
	s = testSetup(t, dir, nil)
	s.readyWait = 200 * time.Millisecond
	var agentExited <-chan struct{}
	start := plainStart(t)
	s.start = func(c *exec.Cmd) (<-chan struct{}, error) {
		c.Path, c.Args = sleepPath, []string{"sleep", "30"}
		ex, err := start(c)
		agentExited = ex
		return ex, err
	}
	if env, err := s.startFor("https://ctl.example"); err == nil || env != nil {
		t.Fatalf("env %v, err %v", env, err)
	}
	select {
	case <-agentExited:
	case <-time.After(2 * time.Second):
		t.Fatal("the agent that never listened was not stopped")
	}
	for _, dll := range dlls {
		if patched, _ := patchedState(t, dll); patched {
			t.Fatalf("%s patched", dll)
		}
	}
}

// Review P1 (#2419): with the agent's port taken, the agent gets a free port, and the runner is pointed at the port the
// agent really listens on, never at the taken one. Runs the real agent when Node is on the PATH.
func TestATakenPortSendsTheAgentToOneItCanListenOn(t *testing.T) {
	taken, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	takenPort := taken.Addr().(*net.TCPAddr).Port
	dir, dlls := fakeRunner(t)
	prepareCachePatch(dir)
	s := testSetup(t, dir, nil)
	s.port = takenPort
	s.bridge = func() string { return "127.0.0.1" }
	if node, err := exec.LookPath("node"); err == nil {
		s.node = node
		s.start = plainStart(t)
	} else {
		var cmd *exec.Cmd
		s.start = fakeAgentStart(t, &cmd)
	}
	env, err := s.startFor("https://ctl.example")
	if err != nil {
		t.Fatal(err)
	}
	url := strings.TrimSuffix(strings.TrimPrefix(env[0], "ACTIONS_RESULTS_URL="), "/")
	if url == "http://127.0.0.1:"+strconv.Itoa(takenPort) {
		t.Fatalf("the runner was pointed at the taken port %d", takenPort)
	}
	resp, err := http.Get(url + "/odr/health")
	if err != nil {
		t.Fatalf("nothing answers at %s: %v", url, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("health at %s: %d %s", url, resp.StatusCode, body)
	}
	for _, dll := range dlls {
		if patched, _ := patchedState(t, dll); !patched {
			t.Fatalf("%s not patched for a listening agent", dll)
		}
	}
}
