package guest

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A call id starts its command at most once: repeats, concurrent or late, answer with the first process (issue 589).
func TestExecCallIDStartsOnce(t *testing.T) {
	s := NewServer()
	dir := t.TempDir()
	// Each run appends a line, so the file counts how many times the command ran.
	cmd := "echo ran >> " + filepath.Join(dir, "runs") + "; sleep 0.3; echo done"
	body := map[string]any{"cmd": cmd, "callId": "call-1"}

	var wg sync.WaitGroup
	pids := make([]int, 8)
	for i := range pids {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			b := map[string]any{"background": true}
			for k, v := range body {
				b[k] = v
			}
			w := call(t, s, "POST", "/exec", b)
			if w.Code != 200 || w.Header().Get(CallOnceHeader) != "1" {
				t.Errorf("status %d header %q: %s", w.Code, w.Header().Get(CallOnceHeader), w.Body)
				return
			}
			var r struct {
				Pid int `json:"pid"`
			}
			_ = json.Unmarshal(w.Body.Bytes(), &r)
			pids[i] = r.Pid
		}(i)
	}
	wg.Wait()
	for _, pid := range pids {
		if pid == 0 || pid != pids[0] {
			t.Fatalf("pids %v: every call with one id must answer the same process", pids)
		}
	}

	// A one-shot repeat after the start waits for the same process and returns its output.
	w := call(t, s, "POST", "/exec", body)
	var res struct {
		Pid      int    `json:"pid"`
		ExitCode int    `json:"exitCode"`
		Stdout   string `json:"stdout"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if w.Header().Get("X-Call-Existing") != "1" || res.Pid != pids[0] || res.Stdout != "done\n" {
		t.Fatalf("repeat: %s %+v", w.Header(), res)
	}

	// A streamed repeat after the exit replays the kept output and the real exit code.
	srv := httptest.NewServer(s)
	defer srv.Close()
	j, _ := json.Marshal(body)
	hr, err := http.Post(srv.URL+"/exec?stream=1", "application/json", strings.NewReader(string(j)))
	if err != nil {
		t.Fatal(err)
	}
	defer hr.Body.Close()
	var events []string
	sc := bufio.NewScanner(hr.Body)
	for sc.Scan() {
		var e map[string]any
		_ = json.Unmarshal(sc.Bytes(), &e)
		events = append(events, e["type"].(string))
		if e["type"] == "start" && int(e["pid"].(float64)) != pids[0] {
			t.Fatalf("stream repeat answered pid %v, want %d", e["pid"], pids[0])
		}
	}
	if strings.Join(events, ",") != "start,stdout,exit" {
		t.Fatalf("stream repeat events %v", events)
	}

	runs, _ := os.ReadFile(filepath.Join(dir, "runs"))
	if strings.Count(string(runs), "ran") != 1 {
		t.Fatalf("the command ran %d times", strings.Count(string(runs), "ran"))
	}

	// The list by call id finds it and says the agent starts at most once; another id finds nothing.
	w = call(t, s, "GET", "/processes?callId=call-1", nil)
	var list struct {
		Processes []map[string]any `json:"processes"`
		CallOnce  bool             `json:"callOnce"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if !list.CallOnce || len(list.Processes) != 1 || list.Processes[0]["callId"] != "call-1" {
		t.Fatalf("list by call id: %s", w.Body)
	}
	w = call(t, s, "GET", "/processes?callId=other", nil)
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if !list.CallOnce || len(list.Processes) != 0 {
		t.Fatalf("list by unknown call id: %s", w.Body)
	}

	// A different id starts a new process.
	w = call(t, s, "POST", "/exec", map[string]any{"cmd": cmd, "callId": "call-2"})
	runs, _ = os.ReadFile(filepath.Join(dir, "runs"))
	if w.Code != 200 || strings.Count(string(runs), "ran") != 2 {
		t.Fatalf("a new id must run: %d %s", w.Code, runs)
	}
}

func TestExecCallIDIsChecked(t *testing.T) {
	s := NewServer()
	for _, id := range []string{"has space", "slash/no", strings.Repeat("a", 49)} {
		if w := call(t, s, "POST", "/exec", map[string]any{"cmd": "true", "callId": id}); w.Code != 400 {
			t.Fatalf("callId %q: status %d", id, w.Code)
		}
	}
}

// A start that fails keeps no call id, so the same call can be sent again.
func TestExecCallIDFailedStartIsNotKept(t *testing.T) {
	s := NewServer()
	bad := map[string]any{"cmd": []string{"/no/such/binary"}, "callId": "c1"}
	if w := call(t, s, "POST", "/exec", bad); w.Code != 400 {
		t.Fatalf("status %d", w.Code)
	}
	if s.procs.ByCall("c1") != nil {
		t.Fatal("a failed start kept its call id")
	}
	if w := call(t, s, "POST", "/exec", map[string]any{"cmd": "true", "callId": "c1"}); w.Code != 200 {
		t.Fatalf("retry: %d %s", w.Code, w.Body)
	}
}

// A repeat of a call the agent forgot (after callKeep) is refused with 410 call_expired and starts nothing; a first
// send always starts (ruling 2 on PR 592: the repeat carries its age on the client's monotonic clock).
func TestExecCallIDExpiredRepeatIsRefused(t *testing.T) {
	s := NewServer()
	runs := filepath.Join(t.TempDir(), "runs")
	count := func() int { b, _ := os.ReadFile(runs); return strings.Count(string(b), "ran") }
	send := func(id string, first bool, age time.Duration) *httptest.ResponseRecorder {
		return call(t, s, "POST", "/exec", map[string]any{"cmd": "echo ran >> " + runs, "callId": id,
			"callFirst": first, "callAgeMs": age.Milliseconds()})
	}
	s.procs.started = time.Now().Add(-time.Hour) // up for an hour

	if w := send("old", true, 0); w.Code != 200 || count() != 1 {
		t.Fatalf("first send: %d %s", w.Code, w.Body)
	}
	s.procs.forget(s.procs.ByCall("old"))
	if w := send("old", false, 11*time.Minute); w.Code != 410 || !strings.Contains(w.Body.String(), "call_expired") {
		t.Fatalf("repeat after the window: %d %s", w.Code, w.Body)
	}
	// A repeat 10 s after a first send that never arrived, to an agent up long before it: it starts.
	if w := send("lost-first", false, 10*time.Second); w.Code != 200 {
		t.Fatalf("repeat of a call that never arrived: %d %s", w.Code, w.Body)
	}
	if count() != 2 {
		t.Fatalf("runs %d, want 2", count())
	}
}

// The agent restarts between a call's first send and its repeat: the repeat is older than the agent, so it is refused
// with 410 and the command does not run a second time; a first send right after the restart still starts.
func TestARepeatAfterAnAgentRestartIsRefused(t *testing.T) {
	s := NewServer()
	runs := filepath.Join(t.TempDir(), "runs")
	count := func() int { b, _ := os.ReadFile(runs); return strings.Count(string(b), "ran") }
	body := func(first bool, age time.Duration) map[string]any {
		return map[string]any{"cmd": "echo ran >> " + runs, "callId": "across", "callFirst": first,
			"callAgeMs": age.Milliseconds()}
	}
	if w := call(t, s, "POST", "/exec", body(true, 0)); w.Code != 200 || count() != 1 {
		t.Fatalf("first send: %d %s", w.Code, w.Body)
	}
	restarted := NewServer() // the agent restarted: a new process, its tables empty, up for 20 s
	restarted.procs.started = time.Now().Add(-20 * time.Second)
	if w := call(t, restarted, "POST", "/exec", body(false, 45*time.Second)); w.Code != 410 {
		t.Fatalf("repeat across a restart: %d %s", w.Code, w.Body)
	}
	if count() != 1 {
		t.Fatalf("the command ran %d times", count())
	}
	b := body(true, 0)
	b["callId"] = "fresh"
	if w := call(t, restarted, "POST", "/exec", b); w.Code != 200 {
		t.Fatalf("first send after the restart: %d %s", w.Code, w.Body)
	}
}

// A one-shot call with an id whose client leaves mid-run is not killed: it runs to its end, and a repeat answers with
// it instead of running it again (ruling 1 on PR 592).
func TestAOneShotCallWhoseClientLeftRunsOnAndIsNotRunAgain(t *testing.T) {
	s := NewServer()
	dir := t.TempDir()
	runs, done := filepath.Join(dir, "runs"), filepath.Join(dir, "done")
	cmd := "echo ran >> " + runs + "; sleep 0.4; touch " + done
	srv := httptest.NewServer(s)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	j, _ := json.Marshal(map[string]any{"cmd": cmd, "callId": "left", "callFirst": true})
	req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+"/exec", strings.NewReader(string(j)))
	_, _ = http.DefaultClient.Do(req)
	j, _ = json.Marshal(map[string]any{"cmd": cmd, "callId": "left", "callAgeMs": 150})
	res, err := http.Post(srv.URL+"/exec", "application/json", strings.NewReader(string(j)))
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.Header.Get("X-Call-Existing") != "1" {
		t.Fatalf("the repeat started a new run: %v", res.Header)
	}
	if _, err := os.Stat(done); err != nil {
		t.Fatal("the command was killed when its client left")
	}
	b, _ := os.ReadFile(runs)
	if n := strings.Count(string(b), "ran"); n != 1 {
		t.Fatalf("the command ran %d times", n)
	}
}
