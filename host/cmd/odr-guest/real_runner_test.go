package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestTheRealRunnerStartsWithItsRegistrationInMemory starts the actions runner itself (Runner.Listener, from a pinned
// release in ODR_TEST_RUNNER_DIR) the way the agent does: keepRegistrationInMemory on a real tmpfs, then the runner as a
// non-root user with --jitconfig. CI runs it as root (.github/workflows/ci.yml); elsewhere it is skipped.
//
// The runner's server is unreachable, so a runner that starts keeps trying to connect. Before the fix it died within a
// second instead, reading a link into the empty tmpfs (issue 454), and a unit test with a fake mount could not see it.
func TestTheRealRunnerStartsWithItsRegistrationInMemory(t *testing.T) {
	dir := os.Getenv("ODR_TEST_RUNNER_DIR")
	if dir == "" || os.Geteuid() != 0 {
		t.Skip("needs ODR_TEST_RUNNER_DIR (an extracted actions/runner release) and root")
	}
	uid, err1 := strconv.Atoi(os.Getenv("ODR_TEST_RUNNER_UID"))
	gid, err2 := strconv.Atoi(os.Getenv("ODR_TEST_RUNNER_GID"))
	if err1 != nil || err2 != nil || uid == 0 {
		t.Fatal("ODR_TEST_RUNNER_UID and ODR_TEST_RUNNER_GID name the non-root user that owns ODR_TEST_RUNNER_DIR")
	}
	// Under /run, as the agent's /run/odr-runner: the runner user must be able to reach it (t.TempDir is 0700 root).
	mem := fmt.Sprintf("/run/odr-runner-test-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_ = unix.Unmount(mem, 0)
		_ = os.Remove(mem)
	})
	jit, files := fakeJitConfig(t)
	if err := keepRegistrationInMemory(dir, mem, jit, uid, gid, mountTmpfs); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(filepath.Join(dir, "bin", "Runner.Listener"), "run", "--jitconfig", jit)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, Setpgid: true}
	var out lockedBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-exited
	}()

	select {
	case err := <-exited:
		exited <- err // for the deferred wait
		t.Fatalf("the runner exited (%v) within 10 s; its output:\n%s", err, out.String())
	case <-time.After(10 * time.Second):
	}
	if s := out.String(); strings.Contains(s, "Unhandled exception") || strings.Contains(s, "IOException") {
		t.Fatalf("the runner is up but hit an I/O error; its output:\n%s", s)
	}
	// The registration stayed in memory: the names are links into the tmpfs, which holds what the JIT config carried.
	for name, want := range files {
		target, err := os.Readlink(filepath.Join(dir, name))
		if err != nil || target != filepath.Join(mem, name) {
			t.Fatalf("%s points at %q (%v), want %q", name, target, err, filepath.Join(mem, name))
		}
		got, err := os.ReadFile(filepath.Join(mem, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s in memory: %d bytes (%v), want the JIT config's %d", name, len(got), err, len(want))
		}
	}
	t.Logf("the runner is up after 10 s; its output:\n%s", out.String())
}

// fakeJitConfig is a JIT config with the three files the runner needs to start: settings and an OAuth credential for a
// server that does not answer (127.0.0.1:9), and a real RSA key, as .NET imports it (fixed-length big-endian fields).
func fakeJitConfig(t *testing.T) (string, map[string][]byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key.Precompute()
	n := (key.N.BitLen() + 7) / 8
	fixed := func(x *big.Int, size int) []byte { return x.FillBytes(make([]byte, size)) }
	rsaParams, _ := json.Marshal(map[string][]byte{
		"d":        fixed(key.D, n),
		"dp":       fixed(key.Precomputed.Dp, n/2),
		"dq":       fixed(key.Precomputed.Dq, n/2),
		"exponent": big.NewInt(int64(key.E)).Bytes(),
		"inverseQ": fixed(key.Precomputed.Qinv, n/2),
		"modulus":  fixed(key.N, n),
		"p":        fixed(key.Primes[0], n/2),
		"q":        fixed(key.Primes[1], n/2),
	})
	runner, _ := json.Marshal(map[string]any{
		"agentId": 1, "agentName": "odr-test", "poolId": 1, "poolName": "Default",
		"serverUrl": "https://127.0.0.1:9/odr-test/", "gitHubUrl": "https://github.com/odr-test/odr-test",
		"workFolder": "_work", "ephemeral": true,
	})
	credentials, _ := json.Marshal(map[string]any{
		"scheme": "OAuth",
		"data": map[string]string{
			"clientId":                "00000000-0000-0000-0000-000000000001",
			"authorizationUrl":        "https://127.0.0.1:9/odr-test/token",
			"requireFipsCryptography": "False",
		},
	})
	files := map[string][]byte{".runner": runner, ".credentials": credentials, ".credentials_rsaparams": rsaParams}
	enc := map[string]string{}
	for name, b := range files {
		enc[name] = base64.StdEncoding.EncodeToString(b)
	}
	b, _ := json.Marshal(enc)
	return base64.StdEncoding.EncodeToString(b), files
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
