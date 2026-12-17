package guest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func call(t *testing.T, h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		r = bytes.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		r = bytes.NewReader(j)
	}
	req := httptest.NewRequest(method, path, r)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestExecCollectsOutputAndExitCode(t *testing.T) {
	s := NewServer()
	w := call(t, s, "POST", "/exec", map[string]any{"cmd": "echo hello; echo oops >&2; exit 3"})
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var res struct {
		ExitCode int    `json:"exitCode"`
		Stdout   string `json:"stdout"`
		Stderr   string `json:"stderr"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if res.ExitCode != 3 || res.Stdout != "hello\n" || res.Stderr != "oops\n" {
		t.Fatalf("got %+v", res)
	}
}

func TestExecArgvEnvCwdAndStdin(t *testing.T) {
	s := NewServer()
	dir := t.TempDir()
	s.env = map[string]string{"FROM_SANDBOX": "s"}
	w := call(t, s, "POST", "/exec", map[string]any{
		"cmd":   []string{"sh", "-c", "pwd; echo $FROM_SANDBOX$FROM_REQ; cat"},
		"cwd":   dir,
		"env":   map[string]string{"FROM_REQ": "r"},
		"stdin": "piped",
	})
	var res map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	real, _ := filepath.EvalSymlinks(dir)
	out := res["stdout"].(string)
	if !strings.Contains(out, "sr\npiped") || (!strings.HasPrefix(out, dir) && !strings.HasPrefix(out, real)) {
		t.Fatalf("stdout %q", out)
	}
}

func TestExecTimeoutKills(t *testing.T) {
	s := NewServer()
	start := time.Now()
	w := call(t, s, "POST", "/exec", map[string]any{"cmd": "sleep 5", "timeoutMs": 200})
	var res map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if time.Since(start) > 3*time.Second || res["exitCode"].(float64) != 137 {
		t.Fatalf("got %v after %s", res, time.Since(start))
	}
}

// leaderTimeoutMs kills the command's own process alone, as E2B's envd does at a Start's deadline: a child it started
// runs on. timeoutMs still kills the whole process group.
func TestExecLeaderTimeoutKillsOnlyTheLeader(t *testing.T) {
	for _, tc := range []struct {
		field     string
		childLive bool
	}{{"leaderTimeoutMs", true}, {"timeoutMs", false}} {
		s := NewServer()
		pidFile := filepath.Join(t.TempDir(), "child")
		cmd := fmt.Sprintf("sleep 30 >/dev/null 2>&1 & echo $! > %s; wait", pidFile)
		w := call(t, s, "POST", "/exec", map[string]any{"cmd": cmd, tc.field: 300})
		var res map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &res)
		if res["exitCode"] != float64(137) {
			t.Fatalf("%s: got %v", tc.field, res)
		}
		raw, err := os.ReadFile(pidFile)
		if err != nil {
			t.Fatal(err)
		}
		var pid int
		_, _ = fmt.Sscan(string(raw), &pid)
		live := false
		for i := 0; i < 40; i++ {
			st, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
			parts := strings.SplitN(string(st), ") ", 2)
			live = err == nil && len(parts) == 2 && !strings.HasPrefix(parts[1], "Z")
			if live == tc.childLive {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		_ = syscall.Kill(pid, syscall.SIGKILL)
		if live != tc.childLive {
			t.Fatalf("%s: child alive %v, want %v", tc.field, live, tc.childLive)
		}
	}
}

func TestExecStreamsNDJSON(t *testing.T) {
	s := NewServer()
	srv := httptest.NewServer(s)
	defer srv.Close()
	res, err := http.Post(srv.URL+"/exec?stream=1", "application/json",
		strings.NewReader(`{"cmd":"echo a; sleep 0.1; echo b >&2"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var types []string
	sc := bufio.NewScanner(res.Body)
	for sc.Scan() {
		var e map[string]any
		_ = json.Unmarshal(sc.Bytes(), &e)
		types = append(types, e["type"].(string))
	}
	if strings.Join(types, ",") != "start,stdout,stderr,exit" {
		t.Fatalf("events %v", types)
	}
}

func TestBackgroundProcessOutputStdinAndKill(t *testing.T) {
	s := NewServer()
	w := call(t, s, "POST", "/exec", map[string]any{"cmd": "cat", "background": true})
	var started struct {
		Pid int `json:"pid"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &started)
	if started.Pid == 0 {
		t.Fatalf("no pid: %s", w.Body)
	}
	pid := itoa(started.Pid)
	if w := call(t, s, "POST", "/processes/"+pid+"/stdin?close=1", []byte("echoed\n")); w.Code != 204 {
		t.Fatalf("stdin: %d %s", w.Code, w.Body)
	}
	w = call(t, s, "GET", "/processes/"+pid+"/output", nil)
	if !strings.Contains(w.Body.String(), `"data":"echoed\n"`) || !strings.Contains(w.Body.String(), `"type":"exit"`) {
		t.Fatalf("output %s", w.Body)
	}
	w = call(t, s, "GET", "/processes", nil)
	if !strings.Contains(w.Body.String(), `"pid":`+pid) {
		t.Fatalf("list %s", w.Body)
	}
	w = call(t, s, "POST", "/exec", map[string]any{"cmd": "sleep 30", "background": true})
	_ = json.Unmarshal(w.Body.Bytes(), &started)
	if w := call(t, s, "DELETE", "/processes/"+itoa(started.Pid), nil); w.Code != 204 {
		t.Fatalf("kill: %d %s", w.Code, w.Body)
	}
	p := s.procs.Get(started.Pid)
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		t.Fatal("not killed")
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestFilesRoundTrip(t *testing.T) {
	s := NewServer()
	dir := t.TempDir()
	p := filepath.Join(dir, "a", "b.txt")
	if w := call(t, s, "PUT", "/files?path="+p+"&mode=0600", []byte("content")); w.Code != 200 {
		t.Fatalf("write %d %s", w.Code, w.Body)
	}
	if info, _ := os.Stat(p); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}
	if w := call(t, s, "GET", "/files?path="+p, nil); w.Body.String() != "content" {
		t.Fatalf("read %q", w.Body)
	}
	if w := call(t, s, "GET", "/files/list?path="+dir+"&recursive=1", nil); !strings.Contains(w.Body.String(), `"name":"b.txt"`) {
		t.Fatalf("list %s", w.Body)
	}
	if w := call(t, s, "POST", "/files/move", map[string]string{"from": p, "to": filepath.Join(dir, "c.txt")}); w.Code != 200 {
		t.Fatalf("move %d %s", w.Code, w.Body)
	}
	if w := call(t, s, "GET", "/files/stat?path="+filepath.Join(dir, "c.txt"), nil); !strings.Contains(w.Body.String(), `"size":7`) {
		t.Fatalf("stat %s", w.Body)
	}
	if w := call(t, s, "GET", "/files?path="+p, nil); w.Code != 404 {
		t.Fatalf("missing file: %d", w.Code)
	}
	if w := call(t, s, "DELETE", "/files?path="+filepath.Join(dir, "a")+"&recursive=1", nil); w.Code != 204 {
		t.Fatalf("delete %d %s", w.Code, w.Body)
	}
}

func TestArchiveRoundTrip(t *testing.T) {
	s := NewServer()
	src, dst := t.TempDir(), t.TempDir()
	_ = os.MkdirAll(filepath.Join(src, "x"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "x", "f"), []byte("data"), 0o640)
	_ = os.Symlink("x/f", filepath.Join(src, "link"))
	w := call(t, s, "GET", "/files/archive?path="+src, nil)
	if w := call(t, s, "PUT", "/files/archive?path="+dst, w.Body.Bytes()); w.Code != 200 {
		t.Fatalf("extract %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "link")); string(b) != "data" {
		t.Fatalf("link content %q", b)
	}
}

func TestExtractRefusesEscapes(t *testing.T) {
	var buf bytes.Buffer
	tw := newTar(&buf, "../../etc/evil", "x")
	tw.Close()
	dst := t.TempDir()
	if _, err := ExtractTar(&buf, dst, nil); err != nil {
		t.Fatal(err)
	}
	// "../../etc/evil" is cleaned to "/etc/evil" under the root, never above it.
	if _, err := os.Stat(filepath.Join(dst, "etc", "evil")); err != nil {
		t.Fatalf("entry not confined: %v", err)
	}
}

func TestPortProxy(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "app saw "+r.URL.Path+"?"+r.URL.RawQuery)
	}))
	defer app.Close()
	port := app.URL[strings.LastIndex(app.URL, ":")+1:]
	s := NewServer()
	w := call(t, s, "GET", "/ports/"+port+"/hello/world?q=1", nil)
	if w.Body.String() != "app saw /hello/world?q=1" {
		t.Fatalf("proxy %d %q", w.Code, w.Body)
	}
}

// A server bound to ::1 alone (one started on localhost where it resolves to ::1) answers through the proxy, and one on
// 127.0.0.1 alone still does.
func TestPortProxyReachesEitherLoopbackFamily(t *testing.T) {
	for _, bind := range []string{"127.0.0.1:0", "[::1]:0"} {
		l, err := net.Listen("tcp", bind)
		if err != nil {
			t.Skipf("no %s: %v", bind, err)
		}
		app := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "app on "+bind)
		})}
		go func() { _ = app.Serve(l) }()
		_, port, _ := net.SplitHostPort(l.Addr().String())
		w := call(t, NewServer(), "GET", "/ports/"+port+"/", nil)
		_ = app.Close()
		if w.Code != 200 || w.Body.String() != "app on "+bind {
			t.Fatalf("%s: proxy %d %q", bind, w.Code, w.Body)
		}
	}
}

func TestDialLoopbackRefusedOnBothFamilies(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	if _, err := dialLoopback(context.Background(), "tcp", addr); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("dial of a closed port: %v", err)
	}
}

func TestPortProxyHandsTheAppTheHostItWasAskedFor(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Host+"|"+r.Header.Get("X-Forwarded-Host")+"|"+r.Header.Get("X-Odr-App-Host"))
	}))
	defer app.Close()
	port := app.URL[strings.LastIndex(app.URL, ":")+1:]
	s := NewServer()
	get := func(appHost string) string {
		req := httptest.NewRequest("GET", "/ports/"+port+"/", nil)
		req.Host = "guest"
		if appHost != "" {
			req.Header.Set("X-Odr-App-Host", appHost)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		return w.Body.String()
	}
	if got := get("3000-sbxabc.vm.example.com"); got != "3000-sbxabc.vm.example.com|3000-sbxabc.vm.example.com|" {
		t.Fatalf("own origin: %q", got)
	}
	// Without the controller's header the server sees what it always did; a malformed one is ignored and removed.
	if got := get(""); got != "guest|guest|" {
		t.Fatalf("no app host: %q", got)
	}
	if got := get("evil.com\r\nX: y"); got != "guest|guest|" {
		t.Fatalf("malformed app host: %q", got)
	}
}

func TestPortProxyHandsTheAppAMaskedHostAndKeepsTheAskedForOneForwarded(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Host+"|"+r.Header.Get("X-Forwarded-Host")+"|"+r.Header.Get("X-Odr-App-Host-Mask"))
	}))
	defer app.Close()
	port := app.URL[strings.LastIndex(app.URL, ":")+1:]
	s := NewServer()
	get := func(mask string) string {
		req := httptest.NewRequest("GET", "/ports/"+port+"/", nil)
		req.Host = "guest"
		req.Header.Set("X-Odr-App-Host", "3000-sbxabc.vm.example.com")
		if mask != "" {
			req.Header.Set("X-Odr-App-Host-Mask", mask)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		return w.Body.String()
	}
	// E2B's maskRequestHost: the server sees the mask as its Host, and the host it was asked for as X-Forwarded-Host.
	if got := get("localhost:3000"); got != "localhost:3000|3000-sbxabc.vm.example.com|" {
		t.Fatalf("masked: %q", got)
	}
	if got := get("bad host"); got != "3000-sbxabc.vm.example.com|3000-sbxabc.vm.example.com|" {
		t.Fatalf("malformed mask: %q", got)
	}
}

func TestExecReturnsWhenABackgroundChildKeepsThePipe(t *testing.T) {
	s := NewServer()
	start := time.Now()
	w := call(t, s, "POST", "/exec", map[string]any{"cmd": "(sleep 30) & echo started"})
	var res map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if time.Since(start) > 5*time.Second || res["stdout"] != "started\n" || res["exitCode"].(float64) != 0 {
		t.Fatalf("got %v after %s", res, time.Since(start))
	}
}

func TestOutputIsNumberedInBytesAndResumesMidEvent(t *testing.T) {
	s := NewServer()
	w := call(t, s, "POST", "/exec", map[string]any{"cmd": "printf abc; sleep 0.05; printf de >&2; sleep 0.05; printf fgh", "background": true})
	var started struct {
		Pid int `json:"pid"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &started)
	p := s.procs.Get(started.Pid)
	<-p.done
	events, _, _ := p.Since(0)
	var seqs []int64
	for _, e := range events {
		seqs = append(seqs, e.Seq)
	}
	if fmt.Sprint(seqs) != "[3 5 8 8]" {
		t.Fatalf("seqs %v", seqs)
	}
	// Resume from byte 4: the stderr event is cut to "e", then "fgh" and the exit.
	events, _, _ = p.Since(4)
	var got string
	for _, e := range events {
		got += e.Type + ":" + string(e.Data) + ";"
	}
	if got != "stderr:e;stdout:fgh;exit:;" {
		t.Fatalf("resume %q", got)
	}
	// Resuming at the end returns only the exit.
	if events, _, _ = p.Since(8); len(events) != 1 || events[0].Type != "exit" {
		t.Fatalf("end %v", events)
	}
	w = call(t, s, "GET", "/processes/"+itoa(started.Pid)+"/output?from=6&follow=0", nil)
	if !strings.Contains(w.Body.String(), `"offset":6`) || !strings.Contains(w.Body.String(), `"data":"gh"`) {
		t.Fatalf("output %s", w.Body)
	}
}
