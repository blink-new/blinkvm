package main

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/guestmux/fakeguest"
	"github.com/blink-new/blinkvm/host/internal/sbx"
)

// sdkClone is a sandbox for the SDK check: a fake guest agent (guestmux/fakeguest) serves a folder as the guest's "/"
// and runs commands on this machine, and its network slot takes a policy.
type sdkClone struct {
	root    string
	once    sync.Once
	mc      *guestmux.Client
	err     error
	pipe    net.Conn
	netNone atomic.Bool
}

func (c *sdkClone) Activate(context.Context) error { return nil }
func (c *sdkClone) Exec(ctx context.Context, cmd string) (sbx.Result, error) {
	x := exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	x.Dir = c.root
	out, err := x.CombinedOutput()
	if x.ProcessState == nil {
		return sbx.Result{}, err
	}
	return sbx.Result{Code: x.ProcessState.ExitCode(), Output: string(out)}, nil
}
func (c *sdkClone) Pause(context.Context) error  { return nil }
func (c *sdkClone) Resume(context.Context) error { return nil }
func (c *sdkClone) Destroy() error {
	c.once.Do(func() { c.err = net.ErrClosed })
	if c.mc != nil {
		_ = c.mc.Close()
	}
	if c.pipe != nil {
		_ = c.pipe.Close()
	}
	return nil
}
func (c *sdkClone) SetNetPolicy(none, _ bool) error { c.netNone.Store(none); return nil }
func (c *sdkClone) Mux(context.Context) (*guestmux.Client, error) {
	c.once.Do(func() {
		a, b := net.Pipe()
		c.pipe = b
		fakeguest.Serve(b, c.root)
		c.mc, c.err = guestmux.New(a)
	})
	return c.mc, c.err
}

// statusWriter notes the status an answer started with; Flush and Unwrap keep streams and hijacks working.
type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status, w.wrote = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *statusWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}
func (w *statusWriter) Flush()                      { http.NewResponseController(w.ResponseWriter).Flush() }
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type sdkRuntime struct {
	testLocalRuntime
	dir string
	n   atomic.Int64
}

func (r *sdkRuntime) Restore(context.Context, string, string) (sbx.Clone, error) {
	root, err := os.MkdirTemp(r.dir, "vm")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(root, "home", "user"), 0o755); err != nil {
		return nil, err
	}
	r.n.Add(1)
	return &sdkClone{root: root}, nil
}

// sdkEnv is this process's environment for an SDK, with no setting of its own but the URL and the key (and a HOME of
// its own, so no saved CLI login is read).
func sdkEnv(url, home string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if k == "HOME" || strings.HasPrefix(k, "BLINK") || strings.HasPrefix(k, "SANDBOX_") || strings.HasPrefix(k, "E2B_") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "HOME="+home, "BLINK_SANDBOX_URL="+url, "BLINK_SANDBOX_API_KEY="+testLocalKey)
}

// TestServeLocalSDKs runs both published SDKs' quickstart and lifecycle (testdata/sdk) against serve-local's real front
// (localAPI over sbx.Server and an sbx.Manager) on a loopback TCP port, as a user would: nothing set but
// BLINK_SANDBOX_URL and BLINK_SANDBOX_API_KEY. It needs the SDKs installed, so it runs only when told where:
//
//	SERVE_LOCAL_SDK_NODE=<folder whose node_modules has @blinkdotnew/blinkvm> \
//	SERVE_LOCAL_SDK_PYTHON=<python with blinkvm installed> [SERVE_LOCAL_SDK_ADDR=127.0.0.1:8080] \
//	go test -race -run TestServeLocalSDKs ./cmd/odr-hostd
func TestServeLocalSDKs(t *testing.T) {
	nodeDir, python := os.Getenv("SERVE_LOCAL_SDK_NODE"), os.Getenv("SERVE_LOCAL_SDK_PYTHON")
	if nodeDir == "" && python == "" {
		t.Skip("set SERVE_LOCAL_SDK_NODE and SERVE_LOCAL_SDK_PYTHON to run the SDKs against serve-local")
	}
	rt := &sdkRuntime{testLocalRuntime: testLocalRuntime{root: t.TempDir()}, dir: t.TempDir()}
	m := sbx.New(rt, sbx.Options{Max: 8, LocalRootLocked: true, LocalAfter: -1}, "local")
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan struct{})
	go func() {
		m.Run(ctx)
		close(ran)
	}()
	a, err := newLocalAPI(m, rt.Templates(), testLocalKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", cmp.Or(os.Getenv("SERVE_LOCAL_SDK_ADDR"), "127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	// Every call the SDKs make, as "METHOD /path status" with sandbox IDs as {id}: the test log shows the wire contract.
	var callsMu sync.Mutex
	calls := map[string]int{}
	ids := regexp.MustCompile(`local-[0-9a-f]+`)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		a.ServeHTTP(sw, r)
		path := ids.ReplaceAllString(r.URL.Path, "{id}")
		if p := r.URL.Query().Get("path"); p != "" {
			path += "?path=" + p
		}
		callsMu.Lock()
		calls[fmt.Sprintf("%s %s %d", r.Method, path, sw.status)]++
		callsMu.Unlock()
	})}
	t.Cleanup(func() {
		callsMu.Lock()
		defer callsMu.Unlock()
		keys := slices.Sorted(maps.Keys(calls))
		for i, k := range keys {
			keys[i] = fmt.Sprintf("%4d  %s", calls[k], k)
		}
		t.Logf("calls:\n%s", strings.Join(keys, "\n"))
	})
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		endLocalSandboxes(m)
		cancel()
		<-ran
	})
	url := "http://" + ln.Addr().String()
	t.Logf("serve-local on %s", url)
	script, err := filepath.Abs(filepath.Join("testdata", "sdk"))
	if err != nil {
		t.Fatal(err)
	}
	runSDK := func(t *testing.T, name string, cmd *exec.Cmd, ok string) {
		cmd.Env = sdkEnv(url, t.TempDir())
		cmd.WaitDelay = 5 * time.Second
		out, err := cmd.CombinedOutput()
		t.Logf("%s:\n%s", name, out)
		if err != nil || !strings.Contains(string(out), ok) {
			t.Fatalf("%s failed: %v", name, err)
		}
		if left := m.List(localOwner); len(left) != 0 {
			t.Fatalf("%s left %d sandboxes", name, len(left))
		}
	}
	if nodeDir != "" {
		t.Run("typescript", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			src, err := os.Open(filepath.Join(script, "quickstart.mjs"))
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()
			// From stdin, the script's imports resolve from the working folder, where the SDK is installed.
			cmd := exec.CommandContext(ctx, "node", "--input-type=module", "-")
			cmd.Dir, cmd.Stdin = nodeDir, src
			runSDK(t, "typescript", cmd, "OK typescript")
		})
	}
	if python != "" {
		t.Run("python", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, python, "-I", filepath.Join(script, "quickstart.py"))
			cmd.Dir = t.TempDir()
			runSDK(t, "python", cmd, "OK python")
		})
	}
	if rt.n.Load() == 0 {
		t.Fatal("no sandbox was made")
	}
}
