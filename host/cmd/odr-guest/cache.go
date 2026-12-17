package main

// The S3 actions cache in a warm VM: the same agent and runner patch a per-job EC2 machine's user data sets up
// (src/userdata.ts renderCacheAgentStart), so a repository's cache entries are shared between the two (one bucket, one
// key scheme). The VM holds no cache credential: every cache call carries the job's own runtime token, which GitHub
// signs for one repository and which expires, and the controller scopes the cache by that token alone.

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// cacheAgentSource is machine/cache-agent.mjs (scripts/gen-host-assets.mjs copies it here; a test fails on drift).
//
//go:embed cache-agent.mjs
var cacheAgentSource []byte

const (
	// cacheAgentPort is the agent's port, as on EC2 (src/userdata.ts CACHE_AGENT_PORT).
	cacheAgentPort = 47100
	// cachePatchSuffix names the patched Runner.Worker.dll the golden boot writes beside each original.
	cachePatchSuffix = ".odr-cache"
	// cacheUser runs the agent, as on EC2: it holds no credential, and nothing else in the VM runs as it.
	cacheUser = "nobody"
	// cacheReadyWait bounds how long a start waits for the agent to listen. An agent that is not listening by then
	// (Node exited, the port could not be bound) is stopped and the runner keeps GitHub's cache, unpatched.
	cacheReadyWait = 3 * time.Second
)

// The runner sets ACTIONS_RESULTS_URL for every step from GitHub's job message, over the one in its own environment.
// Renaming that UTF-16 string in Runner.Worker.dll (same length) makes it set an unused name instead, so the value the
// guest gives the runner stands, as on EC2.
var (
	resultsURLName = utf16le("ACTIONS_RESULTS_URL")
	unusedURLName  = utf16le("ACTIONS_RESULTS_ORL")
	errNoURLName   = errors.New("Runner.Worker.dll has no ACTIONS_RESULTS_URL")
)

func utf16le(s string) []byte {
	b := make([]byte, 0, 2*len(s))
	for i := 0; i < len(s); i++ {
		b = append(b, s[i], 0)
	}
	return b
}

// workerDLLs is each Runner.Worker.dll of the runner: its own and any it updated itself to (bin.<version>).
func workerDLLs(runnerDir string) []string {
	own, _ := filepath.Glob(filepath.Join(runnerDir, "bin", "Runner.Worker.dll"))
	updated, _ := filepath.Glob(filepath.Join(runnerDir, "bin.*", "Runner.Worker.dll"))
	return append(own, updated...)
}

// writePatched writes src with ACTIONS_RESULTS_URL renamed to dst (a temporary file, then a rename, so the runner never
// loads a half-written one), with src's mode and owner.
func writePatched(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if !bytes.Contains(b, resultsURLName) {
		return errNoURLName
	}
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, bytes.ReplaceAll(b, resultsURLName, unusedURLName), fi.Mode().Perm()); err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(tmp, int(st.Uid), int(st.Gid))
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// prepareCachePatch runs on the golden boot, before the snapshot: beside each Runner.Worker.dll it writes the patched
// copy, so a clone whose start order turns the cache on swaps it in with one rename, and a clone without the cache runs
// the runner unchanged.
func prepareCachePatch(runnerDir string) int {
	n := 0
	for _, dll := range workerDLLs(runnerDir) {
		if err := writePatched(dll, dll+cachePatchSuffix); err != nil {
			logf("cache: no patched copy of %s: %v", dll, err)
			continue
		}
		n++
	}
	return n
}

// usePatchedWorkers swaps the golden's patched copies in; a Runner.Worker.dll without one (a golden from an older
// guest agent) is patched in place. It returns how many are patched.
func usePatchedWorkers(runnerDir string) (int, error) {
	n := 0
	for _, dll := range workerDLLs(runnerDir) {
		if err := os.Rename(dll+cachePatchSuffix, dll); err == nil {
			n++
			continue
		}
		switch err := writePatched(dll, dll); {
		case err == nil:
			n++
		case errors.Is(err, errNoURLName):
			// Already patched, or a runner that sets no such variable: the guest's value stands either way.
		default:
			return n, err
		}
	}
	return n, nil
}

var externalNodeRE = regexp.MustCompile(`/externals/node(\d+)/bin/node$`)

// cacheNode is the Node.js the agent runs on (18 or later): the image's own, else the newest the runner carries.
func cacheNode(runnerDir string, lookPath func(string) (string, error)) string {
	if p, err := lookPath("node"); err == nil {
		return p
	}
	type cand struct {
		path  string
		major int
	}
	var cands []cand
	for _, p := range globNodesIn(runnerDir) {
		if m := externalNodeRE.FindStringSubmatch(p); m != nil {
			if major, _ := strconv.Atoi(m[1]); major >= 18 {
				cands = append(cands, cand{p, major})
			}
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].major > cands[j].major })
	if len(cands) == 0 {
		return ""
	}
	return cands[0].path
}

func globNodesIn(runnerDir string) []string {
	m, _ := filepath.Glob(filepath.Join(runnerDir, "externals", "node*", "bin", "node"))
	return m
}

// dockerBridgeAddr is docker0's IPv4 address, which job containers and BuildKit reach the agent on, or "".
func dockerBridgeAddr() string {
	ifc, err := net.InterfaceByName("docker0")
	if err != nil {
		return ""
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	return ""
}

// cacheSetup is where a warm VM's cache agent lives and how it starts; tests replace the paths and the start.
type cacheSetup struct {
	runnerDir string
	agentDir  string
	dataDir   string
	logPath   string
	node      string
	cred      *syscall.Credential
	bridge    func() string
	// port is the port the agent takes when it is free (EC2's); else the kernel picks one.
	port int
	// readyWait bounds the wait for the agent to listen (cacheReadyWait).
	readyWait time.Duration
	// start starts the agent and returns a channel closed when it exits.
	start func(*exec.Cmd) (<-chan struct{}, error)
}

func defaultCacheSetup(node string, cred *syscall.Credential) cacheSetup {
	return cacheSetup{
		runnerDir: runnerDir,
		agentDir:  "/opt/odr-cache",
		dataDir:   "/var/lib/odr-cache",
		logPath:   "/var/log/odr-cache.log",
		node:      node,
		cred:      cred,
		bridge:    dockerBridgeAddr,
		port:      cacheAgentPort,
		readyWait: cacheReadyWait,
		start: func(cmd *exec.Cmd) (<-chan struct{}, error) {
			if err := children.start(cmd); err != nil {
				return nil, err
			}
			exited := make(chan struct{})
			go func() {
				err := children.wait(cmd)
				logf("cache: agent exited: %v", err)
				close(exited)
			}()
			return exited, nil
		},
	}
}

// agentPort is preferred when nothing listens on it, else a port the kernel has free. The agent still proves it bound
// the port (its ready file) before anything is pointed at it, so a port taken in between only costs the cache.
func agentPort(preferred int) (int, error) {
	if l, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", preferred)); err == nil {
		_ = l.Close()
		return preferred, nil
	}
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// waitReady waits, up to limit, for the agent to write port to readyFile (it does once it listens) and then to answer
// its health check there. An agent that exits first, or is not ready in time, is an error.
func waitReady(readyFile string, port int, exited <-chan struct{}, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	want := strconv.Itoa(port)
	for {
		if b, err := os.ReadFile(readyFile); err == nil && strings.TrimSpace(string(b)) == want {
			break
		}
		select {
		case <-exited:
			return errors.New("the agent exited before it listened")
		default:
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the agent was not listening after %s", limit)
		}
		time.Sleep(5 * time.Millisecond)
	}
	client := &http.Client{Timeout: time.Until(deadline) + 500*time.Millisecond}
	resp, err := client.Get("http://127.0.0.1:" + want + "/odr/health")
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check answered %d", resp.StatusCode)
	}
	return nil
}

// runnerCacheEnv takes the cache controller out of a start order's env (the runner never sees it) and returns the
// rest, with the controller, or "" when the order has none or an invalid one.
func runnerCacheEnv(env map[string]string) (map[string]string, string) {
	controller, ok := env[protocol.EnvCacheController]
	if !ok {
		return env, ""
	}
	rest := make(map[string]string, len(env))
	for k, v := range env {
		if k != protocol.EnvCacheController {
			rest[k] = v
		}
	}
	if !protocol.ValidCacheController(controller) {
		logf("cache: start order's controller URL refused; jobs use GitHub's cache")
		return rest, ""
	}
	return rest, controller
}

// startFor starts the cache agent for controller, waits until it listens, and only then patches the runner and returns
// its environment for it: ACTIONS_RESULTS_URL at the agent, and the job-started hook that carries it into container
// jobs. On an error the agent is stopped, nothing is patched and the runner keeps GitHub's cache (artifacts included).
func (c cacheSetup) startFor(controller string) ([]string, error) {
	if !protocol.ValidCacheController(controller) {
		return nil, errors.New("invalid controller URL")
	}
	if c.node == "" {
		return nil, errors.New("no Node.js 18 or later in the image")
	}
	if c.cred == nil {
		return nil, fmt.Errorf("no %s account", cacheUser)
	}
	if err := os.MkdirAll(c.agentDir, 0o755); err != nil {
		return nil, err
	}
	agent := filepath.Join(c.agentDir, "agent.mjs")
	if err := os.WriteFile(agent, cacheAgentSource, 0o644); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(c.dataDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chown(c.dataDir, int(c.cred.Uid), int(c.cred.Gid)); err != nil {
		return nil, err
	}
	addr := c.bridge()
	if addr == "" {
		addr = "127.0.0.1"
	}
	port, err := agentPort(c.port)
	if err != nil {
		return nil, fmt.Errorf("no port for the agent: %w", err)
	}
	url := fmt.Sprintf("http://%s:%d", addr, port)
	// In the agent's own data folder: the agent runs as nobody, and only it and root write there.
	readyFile := filepath.Join(c.dataDir, "ready")
	if err := os.Remove(readyFile); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	hook := filepath.Join(c.agentDir, "job-started.sh")
	if err := os.WriteFile(hook, []byte("#!/bin/bash\necho \"ACTIONS_RESULTS_URL="+url+"/\" >> \"$GITHUB_ENV\"\n"), 0o755); err != nil {
		return nil, err
	}
	logFile, err := os.OpenFile(c.logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	defer logFile.Close()
	cmd := exec.Command(c.node, agent)
	cmd.Dir = c.dataDir
	cmd.Env = []string{
		protocol.EnvCacheController + "=" + controller,
		"ODR_CACHE_PUBLIC_URL=" + url,
		"ODR_CACHE_PORT=" + strconv.Itoa(port),
		"ODR_CACHE_DIR=" + c.dataDir,
		"ODR_CACHE_READY_FILE=" + readyFile,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + c.dataDir,
	}
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: c.cred, Setsid: true}
	exited, err := c.start(cmd)
	if err != nil {
		return nil, fmt.Errorf("start agent: %w", err)
	}
	if err := waitReady(readyFile, port, exited, c.readyWait); err != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return nil, err
	}
	// The agent listens from here on, and passes every call it does not serve to GitHub, so the runner is pointed at it
	// whatever the patch does: an unpatched worker only overrides the value, and the job uses GitHub's cache.
	n, err := usePatchedWorkers(c.runnerDir)
	if err != nil {
		logf("cache: patching the runner: %v (%d patched); jobs may use GitHub's cache", err, n)
	}
	return []string{
		"ACTIONS_RESULTS_URL=" + url + "/",
		"ACTIONS_RUNNER_HOOK_JOB_STARTED=" + hook,
	}, nil
}
