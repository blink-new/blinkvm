package sbx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/guestmux/fakeguest"
)

// A call id starts a command at most once on a microVM host too, and a streamed call with an id outlives its request
// so the client can re-attach by pid and offset (issue 589).
func TestACallIDStartsItsCommandOnce(t *testing.T) {
	rt := &muxRuntime{t: t}
	srv, priv := dpServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string)
	runs := filepath.Join(t.TempDir(), "runs")
	count := func() int { b, _ := os.ReadFile(runs); return strings.Count(string(b), "ran") }
	cmd := "echo ran >> " + runs + "; sleep 0.3; echo done"

	// Concurrent background calls with one id: one process, one run, every answer names it.
	var wg sync.WaitGroup
	pids := make([]float64, 6)
	for i := range pids {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			b, _ := json.Marshal(map[string]any{"cmd": cmd, "background": true, "callId": "bg-1"})
			code, h, body := c.do("POST", base+"/exec", bytes.NewReader(b))
			var r map[string]any
			_ = json.Unmarshal(body, &r)
			if code != 200 || h.Get(callOnceHeader) != "1" {
				t.Errorf("call %d: %d %s %s", i, code, h, body)
				return
			}
			pids[i], _ = r["pid"].(float64)
		}(i)
	}
	wg.Wait()
	for _, pid := range pids {
		if pid <= 0 || pid != pids[0] {
			t.Fatalf("pids %v: every call with one id must answer one process", pids)
		}
	}
	waitFor(t, func() bool { return count() == 1 })
	time.Sleep(400 * time.Millisecond)
	if n := count(); n != 1 {
		t.Fatalf("the command ran %d times", n)
	}

	// A streamed repeat answers with the first process's output; a one-shot repeat is refused with its pid.
	b, _ := json.Marshal(map[string]any{"cmd": cmd, "callId": "bg-1"})
	code, h, body := c.do("POST", base+"/exec?stream=1", bytes.NewReader(b))
	ev := events(t, body)
	if code != 200 || h.Get("X-Call-Existing") != "1" || ev[0]["pid"] != pids[0] || ev[len(ev)-1]["type"] != "exit" {
		t.Fatalf("streamed repeat: %d %s", code, body)
	}
	code, _, body = c.do("POST", base+"/exec", bytes.NewReader(b))
	if code != http.StatusConflict || !strings.Contains(string(body), `"call_exists"`) ||
		!strings.Contains(string(body), `"pid":`+strconv.Itoa(int(pids[0]))) {
		t.Fatalf("one-shot repeat: %d %s", code, body)
	}
	if n := count(); n != 1 {
		t.Fatalf("the command ran %d times after the repeats", n)
	}

	// The list by call id finds the process and says the host starts at most once.
	_, list := c.json("GET", base+"/processes?callId=bg-1", nil)
	procs, _ := list["processes"].([]any)
	if list["callOnce"] != true || len(procs) != 1 || procs[0].(map[string]any)["pid"] != pids[0] {
		t.Fatalf("list by call id: %v", list)
	}
	if _, list = c.json("GET", base+"/processes?callId=nope", nil); list["callOnce"] != true || len(list["processes"].([]any)) != 0 {
		t.Fatalf("list by an unknown call id: %v", list)
	}

	// A streamed call with an id whose client goes away keeps running; its output and exit are read by offset.
	ctx, cancel := context.WithCancel(context.Background())
	sb2, _ := json.Marshal(map[string]any{"cmd": "printf one; sleep 0.5; printf two; exit 4", "callId": "st-1"})
	req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+base+"/exec?stream=1", bytes.NewReader(sb2))
	req.Header.Set("Authorization", "Bearer "+c.tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 4096)
	n, _ := res.Body.Read(first)
	var start map[string]any
	_ = json.Unmarshal(bytes.SplitN(first[:n], []byte("\n"), 2)[0], &start)
	pid := int(start["pid"].(float64))
	cancel()
	_ = res.Body.Close()
	_, _, body = c.do("GET", base+"/processes/"+strconv.Itoa(pid)+"/output?from=0", nil)
	ev = events(t, body)
	out := ""
	for _, e := range ev {
		if d, ok := e["data"].(string); ok {
			out += d
		}
	}
	if out != "onetwo" || ev[len(ev)-1]["type"] != "exit" || ev[len(ev)-1]["exitCode"] != float64(4) {
		t.Fatalf("re-attach after the client left: %s", body)
	}

	// A bad call id is refused.
	if code, _, _ := c.do("POST", base+"/exec", strings.NewReader(`{"cmd":"true","callId":"no spaces"}`)); code != 400 {
		t.Fatalf("bad call id: %d", code)
	}
}

// callHost is a host with a fake guest, whose Server and Manager the tests reach (review of PR 592).
type callHost struct {
	t       *testing.T
	c       dpClient
	base    string
	id      string
	srv     *Server
	m       *Manager
	rt      *muxRuntime
	runs    string
	clockMu sync.Mutex
	clock   time.Time
}

func (h *callHost) now() time.Time {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()
	return h.clock
}

func (h *callHost) setClock(at time.Time) {
	h.clockMu.Lock()
	h.clock = at
	h.clockMu.Unlock()
}

func (h *callHost) advance(d time.Duration) time.Time {
	h.clockMu.Lock()
	h.clock = h.clock.Add(d)
	at := h.clock
	h.clockMu.Unlock()
	return at
}

func newCallHost(t *testing.T) *callHost {
	rt := &muxRuntime{t: t}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	m := New(rt, Options{Max: 4}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go m.Run(ctx)
	// Not t.TempDir: a background command the test sent may still append to runs while the test ends, and TempDir
	// fails the test when its removal meets a file written meanwhile ("directory not empty").
	runsDir, err := os.MkdirTemp("", "callhost-runs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for try := 0; try < 50 && os.RemoveAll(runsDir) != nil; try++ {
			time.Sleep(20 * time.Millisecond)
		}
	})
	h := &callHost{t: t, m: m, rt: rt, runs: filepath.Join(runsDir, "runs"), clock: time.Now()}
	h.srv = &Server{M: m, Tokens: v, started: h.now().Add(-time.Hour)}
	h.srv.procs.now = h.now
	hs := httptest.NewServer(h.srv.Handler())
	t.Cleanup(hs.Close)
	h.c = dpClient{t, hs.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := h.c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	h.id = sb["id"].(string)
	h.base = "/v1/sandboxes/" + h.id
	return h
}

func (h *callHost) count() int { b, _ := os.ReadFile(h.runs); return strings.Count(string(b), "ran") }

// send is one exec of call id: a first send (age 0) or a repeat of the given age; mode "" is one-shot.
func (h *callHost) send(id, mode string, age time.Duration, extra ...string) (int, []byte) {
	cmd := "echo ran >> " + h.runs + "; printf out"
	if len(extra) > 0 {
		cmd = extra[0]
	}
	body := map[string]any{"cmd": cmd, "callId": id}
	if age == 0 {
		body["callFirst"] = true
	} else {
		body["callAgeMs"] = age.Milliseconds()
	}
	path := h.base + "/exec"
	switch mode {
	case "stream":
		path += "?stream=1"
	case "background":
		body["background"] = true
	}
	b, _ := json.Marshal(body)
	code, _, out := h.c.do("POST", path, bytes.NewReader(b))
	return code, out
}

// Ruling 1: a repeat of a call that finished (its answer lost on the way, as in a controller deploy) is answered with
// the first run's record, streamed or one-shot, and never runs again.
func TestARepeatOfAFinishedCallIsAnsweredNotRun(t *testing.T) {
	h := newCallHost(t)
	if code, b := h.send("st", "stream", 0); code != 200 || !strings.Contains(string(b), `"exit"`) {
		t.Fatalf("first streamed call: %d %s", code, b)
	}
	code, b := h.send("st", "stream", 2*time.Second)
	ev := events(t, b)
	last := ev[len(ev)-1]
	if code != 200 || last["type"] != "exit" || last["exitCode"] != float64(0) || ev[0]["dropped"] != float64(3) {
		t.Fatalf("streamed repeat: %d %s", code, b)
	}
	if code, b := h.send("one", "", 0); code != 200 {
		t.Fatalf("first one-shot call: %d %s", code, b)
	}
	if code, b := h.send("one", "", 2*time.Second); code != 409 || !strings.Contains(string(b), `"call_exists"`) ||
		!strings.Contains(string(b), `"exitCode":0`) {
		t.Fatalf("one-shot repeat: %d %s", code, b)
	}
	if n := h.count(); n != 2 {
		t.Fatalf("runs %d, want 2: a finished call ran again", n)
	}
}

// Ruling 1: a one-shot call whose client left mid-run is neither killed nor forgotten: it runs to its end, and its
// repeat is answered with its pid, not run again.
func TestARepeatAfterItsClientLeftIsNotRun(t *testing.T) {
	h := newCallHost(t)
	done := filepath.Join(filepath.Dir(h.runs), "done")
	cmd := "echo ran >> " + h.runs + "; sleep 0.5; touch " + done
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	b, _ := json.Marshal(map[string]any{"cmd": cmd, "callId": "left", "callFirst": true})
	req, _ := http.NewRequestWithContext(ctx, "POST", h.c.url+h.base+"/exec", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+h.c.tok)
	_, _ = http.DefaultClient.Do(req)
	waitFor(t, func() bool { return h.count() == 1 })
	code, out := h.send("left", "", time.Second, cmd)
	if code != 409 || !strings.Contains(string(out), `"call_exists"`) || !strings.Contains(string(out), `"pid"`) {
		t.Fatalf("repeat after the client left: %d %s", code, out)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(done); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the command was killed when its client left")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := h.count(); n != 1 {
		t.Fatalf("runs %d, want 1", n)
	}
}

// Ruling 2: after callKeep (an injected clock), a repeat is refused with 410 call_expired and starts nothing; a first
// send always starts, and a repeat of a call whose first send never arrived starts.
func TestAnExpiredRepeatIsRefused(t *testing.T) {
	h := newCallHost(t)
	if code, b := h.send("old", "background", 0); code != 200 {
		t.Fatalf("first: %d %s", code, b)
	}
	waitFor(t, func() bool { return h.count() == 1 })
	pid := 0
	waitFor(t, func() bool {
		_, l := h.c.json("GET", h.base+"/processes?callId=old", nil)
		ps, _ := l["processes"].([]any)
		if len(ps) == 1 {
			pid = int(ps[0].(map[string]any)["pid"].(float64))
		}
		return pid != 0
	})
	h.c.do("GET", h.base+"/processes/"+strconv.Itoa(pid)+"/output", nil) // reads the exit
	at := h.advance(11 * time.Minute)
	h.srv.started = at.Add(-time.Hour)
	code, b := h.send("old", "background", 11*time.Minute)
	if code != 410 || !strings.Contains(string(b), `"call_expired"`) {
		t.Fatalf("repeat after callKeep: %d %s", code, b)
	}
	if code, b := h.send("lost-first", "background", 10*time.Second); code != 200 {
		t.Fatalf("repeat of a call whose first send never arrived: %d %s", code, b)
	}
	waitFor(t, func() bool { return h.count() == 2 })
}

// The host daemon restarts between a call's first send and its repeat: the repeat is older than what the host knows,
// so it gets 410 and the command does not run a second time; a first send right after the restart still starts.
func TestARepeatAfterADaemonRestartIsRefused(t *testing.T) {
	h := newCallHost(t)
	if code, b := h.send("across", "background", 0); code != 200 {
		t.Fatalf("first: %d %s", code, b)
	}
	waitFor(t, func() bool { return h.count() == 1 })
	// The restart: the daemon's tables are empty and it has known the sandbox's processes for 20 s.
	h.srv.procs.mu.Lock()
	h.srv.procs.m = nil
	h.srv.procs.calls = nil
	h.srv.procs.resets = nil
	h.srv.procs.mu.Unlock()
	h.srv.started = h.now().Add(-20 * time.Second)
	if code, b := h.send("across", "background", 45*time.Second); code != 410 {
		t.Fatalf("repeat across a restart: %d %s", code, b)
	}
	if code, b := h.send("fresh", "background", 0); code != 200 {
		t.Fatalf("first send after the restart: %d %s", code, b)
	}
	waitFor(t, func() bool { return h.count() == 2 })
}

// Ruling 6: a background start that fails releases its guest session and its id, so the same call can be sent again.
func TestAFailedBackgroundStartReleasesItsSession(t *testing.T) {
	h := newCallHost(t)
	b, _ := json.Marshal(map[string]any{"cmd": "true", "cwd": "/no/such/dir", "background": true, "callId": "bad",
		"callFirst": true})
	if code, _, out := h.c.do("POST", h.base+"/exec", bytes.NewReader(b)); code < 400 {
		t.Fatalf("a bad cwd started: %d %s", code, out)
	}
	g := h.rt.clones[0].guest
	select {
	case got := <-g.ReleaseAsked:
		if got != callSessionPrefix+"bad" {
			t.Fatalf("released %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the failed start's session was not released")
	}
	if code, out := h.send("bad", "background", time.Second); code != 200 {
		t.Fatalf("the same call sent again: %d %s", code, out)
	}
}

// Ruling 5: a streamed call with an id whose client left counts as attached for callAttachedFor, then as a background
// command under the normal idle rules, even while it still runs.
func TestADetachedCallCountsAsAttachedForTheReattachBudget(t *testing.T) {
	oldPoll, oldFor := holdPoll, callAttachedFor
	holdPoll, callAttachedFor = 20*time.Millisecond, 400*time.Millisecond
	defer func() { holdPoll, callAttachedFor = oldPoll, oldFor }()
	h := newCallHost(t)
	ctx, cancel := context.WithCancel(context.Background())
	b, _ := json.Marshal(map[string]any{"cmd": "printf go; sleep 3", "callId": "quiet", "callFirst": true})
	req, _ := http.NewRequestWithContext(ctx, "POST", h.c.url+h.base+"/exec?stream=1", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+h.c.tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	_, _ = res.Body.Read(buf)
	cancel()
	_ = res.Body.Close()
	inflight := func() int {
		s, err := h.m.get(Owner{Team: "acme", Session: "s1"}, h.id)
		if err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.idle.inflight
	}
	time.Sleep(150 * time.Millisecond) // the request has ended; the command still runs
	if n := inflight(); n < 1 {
		t.Fatalf("in flight %d within the re-attach budget: the sandbox could go idle under it", n)
	}
	time.Sleep(500 * time.Millisecond) // past callAttachedFor, the command still running
	if n := inflight(); n != 0 {
		t.Fatalf("in flight %d after the re-attach budget: it should be a background command now", n)
	}
}

// Ruling 4: after a rollback to a checkpoint taken before a call, a repeat gets 410 call_expired, never the pid of a
// process the restored VM does not have.
func TestARepeatAfterARollbackIsRefused(t *testing.T) {
	h := newCallHost(t)
	if code, b := h.send("rb", "background", 0, "sleep 30"); code != 200 {
		t.Fatalf("first: %d %s", code, b)
	}
	h.srv.procs.rolledBack(h.id, h.now().Add(-time.Minute)) // what noteRollback reports, through OnRollback
	code, b := h.send("rb", "background", 2*time.Second, "sleep 30")
	if code != 410 || strings.Contains(string(b), `"pid"`) {
		t.Fatalf("repeat after a rollback: %d %s", code, b)
	}
}

// The rollback hook reaches the process table: noteRollback runs every OnRollback hook with the checkpoint's time.
func TestOnRollbackRunsOnNoteRollback(t *testing.T) {
	h := newCallHost(t)
	var got string
	h.m.OnRollback(func(id string, _ time.Time) { got = id })
	s, err := h.m.get(Owner{Team: "acme", Session: "s1"}, h.id)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	h.m.noteRollback(s, t.TempDir(), causeVMEnded)
	s.mu.Unlock()
	if got != h.id {
		t.Fatalf("hook got %q", got)
	}
}

// Review P1 #1: a client disconnect or timeout while waiting for st.Reply(ctx) must NOT kill or release c.<callId>,
// so retries re-attach cleanly without running the command twice. Only an explicit guest spawn refusal releases it.
func TestClientDisconnectDuringReplyKeepsGuestSessionAliveAndReattaches(t *testing.T) {
	// spawnRefused must be false on cancel/timeout/transport/session_exists and true only on guest spawn refusals.
	for _, err := range []error{
		context.Canceled,
		context.DeadlineExceeded,
		guestmux.ErrConnectionLost,
		&guestmux.Error{Code: "session_exists", Message: "exists"},
		&guestmux.Error{Code: "shutdown", Message: "stopping"},
		&guestmux.Error{Code: "cancelled", Message: "cancelled"},
	} {
		if spawnRefused(err) {
			t.Fatalf("spawnRefused(%v) = true, want false", err)
		}
	}
	for _, err := range []error{
		&guestmux.Error{Code: "not_found", Message: "no such dir"},
		&guestmux.Error{Code: "exec_failed", Message: "spawn failed"},
		&guestmux.Error{Code: "bad_request", Message: "bad cmd"},
	} {
		if !spawnRefused(err) {
			t.Fatalf("spawnRefused(%v) = false, want true", err)
		}
	}

	oldPoll := holdPoll
	holdPoll = 20 * time.Millisecond
	defer func() { holdPoll = oldPoll }()

	h := newCallHost(t)
	// Warm up the mux so the fake guest is created.
	if code, _ := h.c.json("GET", h.base+"/processes", nil); code != 200 {
		t.Fatalf("warmup processes: %d", code)
	}
	g := h.rt.clones[0].guest

	drainReleases := func() []string {
		var got []string
		for {
			select {
			case s := <-g.ReleaseAsked:
				got = append(got, s)
			default:
				return got
			}
		}
	}

	// 1) Streamed call: client times out during st.Reply(ctx) -> guest session stays alive, repeat re-attaches.
	g.DropNextReply()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	sb, _ := json.Marshal(map[string]any{
		"cmd":       "echo ran >> " + h.runs + "; printf hello; sleep 0.3; printf world; exit 3",
		"callId":    "drop-stream",
		"callFirst": true,
	})
	req, _ := http.NewRequestWithContext(ctx, "POST", h.c.url+h.base+"/exec?stream=1", bytes.NewReader(sb))
	req.Header.Set("Authorization", "Bearer "+h.c.tok)
	_, _ = http.DefaultClient.Do(req)
	cancel()
	waitFor(t, func() bool { return h.count() == 1 })
	time.Sleep(50 * time.Millisecond)
	if rel := drainReleases(); len(rel) != 0 {
		t.Fatalf("stream disconnect during Reply released sessions: %v", rel)
	}
	if !g.HasSession(callSessionPrefix + "drop-stream") {
		t.Fatal("stream disconnect during Reply dropped the guest session")
	}
	rb, _ := json.Marshal(map[string]any{"cmd": "echo ran >> " + h.runs, "callId": "drop-stream", "callAgeMs": 200})
	code, hdr, body := h.c.do("POST", h.base+"/exec?stream=1", bytes.NewReader(rb))
	ev := events(t, body)
	var out string
	for _, e := range ev {
		if d, ok := e["data"].(string); ok {
			out += d
		}
	}
	last := ev[len(ev)-1]
	if code != 200 || hdr.Get("X-Call-Existing") != "1" || out != "helloworld" || last["type"] != "exit" || last["exitCode"] != float64(3) {
		t.Fatalf("stream repeat after Reply disconnect: %d hdr=%v body=%s", code, hdr, body)
	}
	if n := h.count(); n != 1 {
		t.Fatalf("stream call ran %d times, want 1", n)
	}
	drainReleases()

	// 2) Background call: client times out during st.Reply(ctx) -> guest session stays alive, repeat returns existing pid.
	g.DropNextReply()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	bgb, _ := json.Marshal(map[string]any{
		"cmd":        "echo ran >> " + h.runs + "; sleep 0.3; echo bg-ok",
		"background": true,
		"callId":     "drop-bg",
		"callFirst":  true,
	})
	req2, _ := http.NewRequestWithContext(ctx2, "POST", h.c.url+h.base+"/exec", bytes.NewReader(bgb))
	req2.Header.Set("Authorization", "Bearer "+h.c.tok)
	_, _ = http.DefaultClient.Do(req2)
	cancel2()
	waitFor(t, func() bool { return h.count() == 2 })
	time.Sleep(50 * time.Millisecond)
	if rel := drainReleases(); len(rel) != 0 {
		t.Fatalf("background disconnect during Reply released sessions: %v", rel)
	}
	if !g.HasSession(callSessionPrefix + "drop-bg") {
		t.Fatal("background disconnect during Reply dropped the guest session")
	}
	rb2, _ := json.Marshal(map[string]any{"cmd": "echo ran >> " + h.runs, "background": true, "callId": "drop-bg", "callAgeMs": 200})
	code, hdr, body = h.c.do("POST", h.base+"/exec", bytes.NewReader(rb2))
	var bgRes map[string]any
	_ = json.Unmarshal(body, &bgRes)
	if code != 200 || hdr.Get("X-Call-Existing") != "1" || bgRes["existing"] != true || num(bgRes["pid"]) <= 0 {
		t.Fatalf("background repeat after Reply disconnect: %d hdr=%v body=%s", code, hdr, body)
	}
	if n := h.count(); n != 2 {
		t.Fatalf("background call ran %d total times, want 2", n)
	}
	drainReleases()

	// 3) One-shot call: client times out during st.Reply(ctx) -> process completes, repeat returns 409 with pid.
	doneFile := filepath.Join(filepath.Dir(h.runs), "drop-one-done")
	g.DropNextReply()
	ctx3, cancel3 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	oneb, _ := json.Marshal(map[string]any{
		"cmd":       "echo ran >> " + h.runs + "; sleep 0.3; touch " + doneFile,
		"callId":    "drop-one",
		"callFirst": true,
	})
	req3, _ := http.NewRequestWithContext(ctx3, "POST", h.c.url+h.base+"/exec", bytes.NewReader(oneb))
	req3.Header.Set("Authorization", "Bearer "+h.c.tok)
	_, _ = http.DefaultClient.Do(req3)
	cancel3()
	waitFor(t, func() bool { return h.count() == 3 })
	time.Sleep(50 * time.Millisecond)
	if rel := drainReleases(); len(rel) != 0 {
		t.Fatalf("one-shot disconnect during Reply released sessions: %v", rel)
	}
	if !g.HasSession(callSessionPrefix + "drop-one") {
		t.Fatal("one-shot disconnect during Reply dropped the guest session")
	}
	rb3, _ := json.Marshal(map[string]any{"cmd": "echo ran >> " + h.runs, "callId": "drop-one", "callAgeMs": 200})
	code, hdr, body = h.c.do("POST", h.base+"/exec", bytes.NewReader(rb3))
	if code != 409 || hdr.Get("X-Call-Existing") != "1" || !strings.Contains(string(body), `"call_exists"`) || !strings.Contains(string(body), `"pid"`) {
		t.Fatalf("one-shot repeat after Reply disconnect: %d hdr=%v body=%s", code, hdr, body)
	}
	waitFor(t, func() bool { _, err := os.Stat(doneFile); return err == nil })
	if n := h.count(); n != 3 {
		t.Fatalf("one-shot call ran %d total times, want 3", n)
	}
	drainReleases()

	// 4) Actual guest spawn refusal (bad cwd) STILL releases c.<callId> on one-shot and stream so retry can run.
	for _, tc := range []struct {
		callID string
		path   string
	}{
		{"refused-one", h.base + "/exec"},
		{"refused-stream", h.base + "/exec?stream=1"},
	} {
		bad, _ := json.Marshal(map[string]any{"cmd": "true", "cwd": "/no/such/dir", "callId": tc.callID, "callFirst": true})
		if code, _, out := h.c.do("POST", tc.path, bytes.NewReader(bad)); code < 400 {
			t.Fatalf("%s with bad cwd started: %d %s", tc.callID, code, out)
		}
		select {
		case got := <-g.ReleaseAsked:
			if got != callSessionPrefix+tc.callID {
				t.Fatalf("%s released %q, want %q", tc.callID, got, callSessionPrefix+tc.callID)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s spawn refusal did not release its session", tc.callID)
		}
		if code, out := h.send(tc.callID, "", time.Second, "true"); code != 200 {
			t.Fatalf("%s retry after spawn refusal: %d %s", tc.callID, code, out)
		}
		// Wait for the finished retry's normal session.release before checking the next case.
		select {
		case <-g.ReleaseAsked:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s finished retry did not release its session", tc.callID)
		}
	}
}

// Review P1 #2: PID reuse never overwrites an unexpired callId; maxProcs eviction prunes expired rows first and
// advances resets[sandbox] when an unexpired callId must be evicted so retries fail safe (410) instead of running twice.
func TestProcTablePIDReuseAndMaxProcsEvictionPreserveOrFenceCalls(t *testing.T) {
	// Unit checks on procTable: PID reuse, non-callId churn, prune-before-evict, and unexpired eviction fence.
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	pt := procTable{now: func() time.Time { return now }}

	// 1) PID reuse: a new process taking the same PID (and even being forgotten) leaves the earlier callId intact.
	pt.put("s", 42, procMeta{session: callSessionPrefix + "c-orig", startedAt: now, callID: "c-orig"})
	pt.exitSession("s", 42, callSessionPrefix+"c-orig", 7, "", 10)
	pt.put("s", 42, procMeta{session: "h-reused", startedAt: now.Add(time.Second)})
	pt.exitSession("s", 42, "h-reused", 0, "", 0)
	pt.forget("s", 42, "h-reused")
	pt.put("s", 42, procMeta{session: callSessionPrefix + "c-new", startedAt: now.Add(2 * time.Second), callID: "c-new"})
	if p, ok := pt.byCall("s", "c-orig"); !ok || !p.exited || p.exitCode != 7 || p.pid != 42 {
		t.Fatalf("PID reuse lost or corrupted c-orig: ok=%v p=%+v", ok, p)
	}
	if p, ok := pt.byCall("s", "c-new"); !ok || p.exited || p.pid != 42 {
		t.Fatalf("c-new after PID reuse: ok=%v p=%+v", ok, p)
	}

	// 2) >maxProcs non-callId churn must NOT evict an unexpired callId from calls or advance resets.
	for i := 100; i < 100+maxProcs+25; i++ {
		pt.put("s", i, procMeta{session: "h" + strconv.Itoa(i), startedAt: now.Add(time.Duration(i) * time.Millisecond)})
	}
	if _, ok := pt.byCall("s", "c-orig"); !ok {
		t.Fatal("non-callId churn evicted unexpired c-orig from calls")
	}
	if r := pt.resetAt("s"); !r.IsZero() {
		t.Fatalf("non-callId churn advanced resetAt to %v", r)
	}

	// 3) Before evicting past maxProcs, prune expired rows first: unexpired callIds survive and resetAt stays zero.
	pt2 := procTable{now: func() time.Time { return now }}
	for i := 0; i < 500; i++ {
		cid := "exp-" + strconv.Itoa(i)
		pt2.put("s", i+1, procMeta{session: callSessionPrefix + cid, startedAt: now, callID: cid})
		pt2.exitSession("s", i+1, callSessionPrefix+cid, 0, "", 0)
	}
	now = now.Add(callKeep + time.Minute)
	for i := 0; i < 501; i++ {
		cid := "live-" + strconv.Itoa(i)
		pt2.put("s", 1000+i, procMeta{session: callSessionPrefix + cid, startedAt: now, callID: cid})
	}
	for i := 0; i < 501; i++ {
		if _, ok := pt2.byCall("s", "live-"+strconv.Itoa(i)); !ok {
			t.Fatalf("unexpired call live-%d was evicted despite 500 expired rows", i)
		}
	}
	if r := pt2.resetAt("s"); !r.IsZero() {
		t.Fatalf("pruning expired rows advanced resetAt to %v", r)
	}

	// 4) End-to-end on callHost: PID reuse keeps repeat deduplicated; evicting an unexpired callId fences with 410.
	h := newCallHost(t)
	if code, b := h.send("keep-reuse", "", 0); code != 200 {
		t.Fatalf("first keep-reuse: %d %s", code, b)
	}
	orig, ok := h.srv.procs.byCall(h.id, "keep-reuse")
	if !ok {
		t.Fatal("keep-reuse missing from calls")
	}
	// Overwrite orig.pid in m with an unrelated process and forget it.
	h.srv.procs.put(h.id, orig.pid, procMeta{session: "h-reuse", startedAt: h.now()})
	h.srv.procs.forget(h.id, orig.pid, "h-reuse")
	if code, b := h.send("keep-reuse", "", 2*time.Second); code != 409 || !strings.Contains(string(b), `"call_exists"`) {
		t.Fatalf("repeat after PID reuse: %d %s", code, b)
	}
	if _, list := h.c.json("GET", h.base+"/processes?callId=keep-reuse", nil); len(list["processes"].([]any)) != 1 {
		t.Fatalf("?callId= after PID reuse: %v", list)
	}
	if n := h.count(); n != 1 {
		t.Fatalf("keep-reuse ran %d times after PID reuse, want 1", n)
	}

	// Now fill maxProcs newer unexpired callIds so keep-reuse is forced out of calls.
	h.advance(10 * time.Second)
	at := h.now()
	for i := 0; i < maxProcs; i++ {
		cid := "fill-" + strconv.Itoa(i)
		h.srv.procs.put(h.id, 50000+i, procMeta{session: callSessionPrefix + cid, startedAt: at, callID: cid})
	}
	if _, ok := h.srv.procs.byCall(h.id, "keep-reuse"); ok {
		t.Fatal("keep-reuse should have been evicted after maxProcs newer callIds")
	}
	if r := h.srv.procs.resetAt(h.id); !r.Equal(at) {
		t.Fatalf("resetAt = %v, want %v after unexpired callId eviction", r, at)
	}
	h.advance(time.Second)
	if code, b := h.send("keep-reuse", "", 15*time.Second); code != 410 || !strings.Contains(string(b), `"call_expired"`) {
		t.Fatalf("repeat of evicted unexpired callId: %d %s (must fail safe with 410)", code, b)
	}
	if n := h.count(); n != 1 {
		t.Fatalf("evicted callId ran a second time: count=%d", n)
	}
}

// Review P2 #3: detached (holdUntilExit) and background (muxExecBackground) callId entries are marked p.exited = true
// when their guest session exits, so snapshots report running:false even after the guest drops the session and
// pruneLocked reclaims them after callKeep.
func TestDetachedAndBackgroundCallExitsAreRecordedAndPruned(t *testing.T) {
	oldPoll, oldFor := holdPoll, callAttachedFor
	holdPoll, callAttachedFor = 20*time.Millisecond, 2*time.Second
	defer func() { holdPoll, callAttachedFor = oldPoll, oldFor }()

	h := newCallHost(t)
	// 1) Detached streamed callId: client leaves mid-run, command exits, nobody calls /output.
	ctx, cancel := context.WithCancel(context.Background())
	sb, _ := json.Marshal(map[string]any{"cmd": "printf hi; sleep 0.1; exit 5", "callId": "det-exit", "callFirst": true})
	req, _ := http.NewRequestWithContext(ctx, "POST", h.c.url+h.base+"/exec?stream=1", bytes.NewReader(sb))
	req.Header.Set("Authorization", "Bearer "+h.c.tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	_, _ = res.Body.Read(buf)
	cancel()
	_ = res.Body.Close()

	waitFor(t, func() bool {
		p, ok := h.srv.procs.byCall(h.id, "det-exit")
		return ok && p.exited && p.exitCode == 5
	})
	detProc, _ := h.srv.procs.byCall(h.id, "det-exit")

	// 2) Background callId: finishes without anyone ever calling /output.
	code, bgBody := h.send("bg-exit", "background", 0, "sleep 0.1; exit 6")
	if code != 200 {
		t.Fatalf("bg-exit: %d %s", code, bgBody)
	}
	waitFor(t, func() bool {
		p, ok := h.srv.procs.byCall(h.id, "bg-exit")
		return ok && p.exited && p.exitCode == 6
	})
	bgProc, _ := h.srv.procs.byCall(h.id, "bg-exit")

	// Drop both sessions from the guest so procSnapshot relies on procMeta (not session.list).
	mc, _, err := h.m.Mux(context.Background(), Owner{Team: "acme", Session: "s1"}, h.id)
	if err != nil {
		t.Fatal(err)
	}
	for _, sess := range []string{detProc.session, bgProc.session} {
		if _, err := mc.Unary(context.Background(), "session.release", map[string]any{"session": sess}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		pid  int
		want int
	}{
		{"detached", detProc.pid, 5},
		{"background", bgProc.pid, 6},
	} {
		code, snap := h.c.json("GET", h.base+"/processes/"+strconv.Itoa(tc.pid), nil)
		if code != 200 || snap["running"] != false || snap["exitCode"] != float64(tc.want) {
			t.Fatalf("%s snapshot after guest drop: %d %v", tc.name, code, snap)
		}
	}

	// Advancing past callKeep reclaims both entries via pruneLocked, and repeats get 410 call_expired.
	at := h.advance(callKeep + time.Minute)
	h.srv.started = at.Add(-time.Hour)
	for _, cid := range []string{"det-exit", "bg-exit"} {
		if _, ok := h.srv.procs.byCall(h.id, cid); ok {
			t.Fatalf("%s was not pruned after callKeep", cid)
		}
		if code, body := h.send(cid, "background", callKeep+time.Minute); code != 410 || !strings.Contains(string(body), `"call_expired"`) {
			t.Fatalf("%s repeat after prune: %d %s", cid, code, body)
		}
	}
}

// Review P2 #4: on session_not_found, attachOutput re-reads s.procs instead of returning 404 from a stale pre-attach
// procMeta snapshot whose exited field was still false.
func TestAttachOutputRereadsExitAfterSessionNotFound(t *testing.T) {
	h := newCallHost(t)
	mc, _, err := h.m.Mux(context.Background(), Owner{Team: "acme", Session: "s1"}, h.id)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		pid     int
		session string
		callID  string
		code    int
		bytes   int64
	}{
		{"callId", 777, callSessionPrefix + "stale-call", "stale-call", 7, 12},
		{"plain", 778, "h-stale-plain", "", 9, 5},
	} {
		h.srv.procs.put(h.id, tc.pid, procMeta{session: tc.session, cmd: "true", startedAt: h.now(), callID: tc.callID})
		stale, ok := h.srv.procs.get(h.id, tc.pid)
		if !ok || stale.exited {
			t.Fatalf("%s precondition: ok=%v exited=%v", tc.name, ok, stale.exited)
		}
		// Another reader finishes and records the exit while attach is in flight (guest no longer has session).
		h.srv.procs.exitSession(h.id, tc.pid, tc.session, tc.code, "", tc.bytes)

		req := httptest.NewRequest("GET", h.base+"/processes/"+strconv.Itoa(tc.pid)+"/output?from=0", nil)
		req.SetPathValue("id", h.id)
		rec := httptest.NewRecorder()
		h.srv.attachOutput(rec, req, mc, stale, tc.pid, 0, true)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s attachOutput returned %d (%s), want 200 with recorded exit", tc.name, rec.Code, rec.Body.String())
		}
		ev := events(t, rec.Body.Bytes())
		if len(ev) != 2 || ev[0]["type"] != "start" || ev[0]["offset"] != float64(tc.bytes) || ev[0]["dropped"] != float64(tc.bytes) ||
			ev[1]["type"] != "exit" || ev[1]["exitCode"] != float64(tc.code) {
			t.Fatalf("%s attachOutput events: %s", tc.name, rec.Body.String())
		}
	}
}

// Review P2 #5: host/machine parity — callId appears in GET /processes, GET /processes/{pid} and ?callId= snapshots,
// and muxExecBackground and muxExec record startedAt using s.procs.clock().
func TestHostMachineParityCallIDInSnapshotsAndTableClock(t *testing.T) {
	h := newCallHost(t)
	shifted := time.Date(2030, 5, 1, 12, 0, 0, 0, time.UTC)
	h.setClock(shifted)
	h.srv.started = shifted.Add(-time.Hour)

	// Background call with callId: startedAt comes from s.procs.clock(), and callId appears in all process endpoints.
	code, bgBody := h.send("par-bg", "background", 0, "sleep 30")
	if code != 200 {
		t.Fatalf("par-bg: %d %s", code, bgBody)
	}
	var bg map[string]any
	_ = json.Unmarshal(bgBody, &bg)
	bgPID := int(num(bg["pid"]))
	if got, _ := bg["startedAt"].(string); got != shifted.Format(time.RFC3339Nano) && got != shifted.Format(time.RFC3339) {
		t.Fatalf("muxExecBackground startedAt = %q, want %q (s.procs.clock)", got, shifted.Format(time.RFC3339))
	}

	// GET /processes/{pid}
	code, single := h.c.json("GET", h.base+"/processes/"+strconv.Itoa(bgPID), nil)
	if code != 200 || single["callId"] != "par-bg" {
		t.Fatalf("GET /processes/{pid}: %d %v", code, single)
	}
	// GET /processes
	code, all := h.c.json("GET", h.base+"/processes", nil)
	if code != 200 {
		t.Fatalf("GET /processes: %d %v", code, all)
	}
	foundAll := false
	for _, item := range all["processes"].([]any) {
		m := item.(map[string]any)
		if int(num(m["pid"])) == bgPID {
			if m["callId"] != "par-bg" {
				t.Fatalf("GET /processes entry missing callId: %v", m)
			}
			foundAll = true
		}
	}
	if !foundAll {
		t.Fatalf("GET /processes did not list bgPID %d: %v", bgPID, all)
	}
	// GET /processes?callId=par-bg
	code, byCall := h.c.json("GET", h.base+"/processes?callId=par-bg", nil)
	if code != 200 || len(byCall["processes"].([]any)) != 1 || byCall["processes"].([]any)[0].(map[string]any)["callId"] != "par-bg" {
		t.Fatalf("GET /processes?callId=par-bg: %d %v", code, byCall)
	}

	// One-shot muxExec with callId: startedAt comes from s.procs.clock(), and GET /processes/{pid} includes callId.
	shifted2 := shifted.Add(5 * time.Second)
	h.setClock(shifted2)
	if code, body := h.send("par-one", "", 0, "printf ok"); code != 200 {
		t.Fatalf("par-one: %d %s", code, body)
	}
	oneMeta, ok := h.srv.procs.byCall(h.id, "par-one")
	if !ok || !oneMeta.startedAt.Equal(shifted2) {
		t.Fatalf("muxExec startedAt = %v (ok=%v), want %v (s.procs.clock)", oneMeta.startedAt, ok, shifted2)
	}
	code, oneSnap := h.c.json("GET", h.base+"/processes/"+strconv.Itoa(oneMeta.pid), nil)
	if code != 200 || oneSnap["callId"] != "par-one" {
		t.Fatalf("GET /processes/{pid} for one-shot: %d %v", code, oneSnap)
	}

	// Plain background process without callId omits "callId".
	code, plain := h.c.json("POST", h.base+"/exec", map[string]any{"cmd": "sleep 30", "background": true})
	if code != 200 {
		t.Fatalf("plain bg: %d %v", code, plain)
	}
	code, plainSnap := h.c.json("GET", h.base+"/processes/"+strconv.Itoa(int(num(plain["pid"]))), nil)
	if code != 200 {
		t.Fatalf("plain GET: %d %v", code, plainSnap)
	}
	if _, has := plainSnap["callId"]; has {
		t.Fatalf("plain process should omit callId: %v", plainSnap)
	}
}

type cachedMuxStub struct {
	fakeClone
	in      *int // intentionally unguarded: activeMux must invoke cachedMux under sandbox.mu
	mc      *guestmux.Client
	cachedN atomic.Int64
	dialedN atomic.Int64
	onDial  func()
}

func (c *cachedMuxStub) Mux(context.Context) (*guestmux.Client, error) {
	c.dialedN.Add(1)
	if c.onDial != nil {
		c.onDial()
	}
	return c.mc, nil
}

func (c *cachedMuxStub) cachedMux() *guestmux.Client {
	c.cachedN.Add(1)
	if c.in == nil {
		return nil
	}
	_ = *c.in
	return c.mc
}

func (c *cachedMuxStub) Destroy() error {
	c.in = nil
	c.mc = nil
	return nil
}

func (c *cachedMuxStub) EndVM() {
	c.in = nil
	c.mc = nil
}

type cachedMuxRuntime struct {
	fakeRuntime
	makeClone func() *cachedMuxStub
}

func (r *cachedMuxRuntime) Restore(context.Context, string, string) (Clone, error) {
	return r.makeClone(), nil
}

func newPipeMuxClient(t *testing.T, wrap func(net.Conn) net.Conn) *guestmux.Client {
	t.Helper()
	a, b := net.Pipe()
	fakeguest.Serve(b, t.TempDir())
	if wrap != nil {
		a = wrap(a)
	}
	mc, err := guestmux.New(a)
	if err != nil {
		_ = a.Close()
		_ = b.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = mc.Close()
		_ = b.Close()
	})
	return mc
}

type failSessionListConn struct {
	net.Conn
	armed   atomic.Bool
	tripped atomic.Bool
}

func (c *failSessionListConn) Write(p []byte) (int, error) {
	if c.armed.Load() && bytes.Contains(p, []byte("session.list")) {
		c.tripped.Store(true)
		_ = c.Conn.Close()
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

// Round-2 P1: activeMux inspects cachedDataPlane while holding sandbox.mu without dialling Mux, so concurrent
// Destroy and EndVM teardown never races on clone instance pointers or panics.
func TestActiveMuxConcurrentWithDestroyAndEndVM(t *testing.T) {
	sharedMC := newPipeMuxClient(t, nil)
	me := Owner{Team: "acme", Session: "s1"}

	for _, mode := range []string{"Destroy", "EndVM"} {
		t.Run(mode, func(t *testing.T) {
			var checking atomic.Bool
			rt := &cachedMuxRuntime{
				makeClone: func() *cachedMuxStub {
					v := 1
					return &cachedMuxStub{
						in: &v,
						mc: sharedMC,
						onDial: func() {
							if checking.Load() {
								t.Errorf("activeMux dialled Mux instead of using cachedMux")
							}
						},
					}
				},
			}
			m := New(rt, Options{Max: 4}, "h1")
			for i := 0; i < 40; i++ {
				checking.Store(false)
				cr, err := m.Create(context.Background(), me, "t2", false)
				if err != nil {
					t.Fatal(err)
				}
				checking.Store(true)
				var wg sync.WaitGroup
				start := make(chan struct{})
				for g := 0; g < 4; g++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						for j := 0; j < 20; j++ {
							_, alive := m.activeMux(cr.ID)
							if !alive {
								return
							}
						}
					}()
				}
				close(start)
				if mode == "Destroy" {
					if err := m.Destroy(me, cr.ID); err != nil {
						t.Fatal(err)
					}
				} else {
					s, err := m.get(me, cr.ID)
					if err != nil {
						t.Fatal(err)
					}
					s.mu.Lock()
					m.endVMOnly(s, "stop test")
					s.mu.Unlock()
					m.mu.Lock()
					delete(m.live, cr.ID)
					rel, memDropped := m.dropVMStartLocked(s)
					m.mu.Unlock()
					m.finishDropVM(s, rel, memDropped)
				}
				wg.Wait()
				if mc, alive := m.activeMux(cr.ID); mc != nil || alive {
					t.Fatalf("iter %d after %s: got (%v, %v), want (nil, false)", i, mode, mc, alive)
				}
			}
		})
	}
}

// Round-2 P2: activeMux skips sandboxes with a wake pending while reporting them still alive.
func TestActiveMuxSkipsWakePending(t *testing.T) {
	sharedMC := newPipeMuxClient(t, nil)
	v := 1
	stub := &cachedMuxStub{in: &v, mc: sharedMC}
	rt := &cachedMuxRuntime{makeClone: func() *cachedMuxStub { return stub }}
	m := New(rt, Options{Max: 2}, "h1")
	me := Owner{Team: "acme", Session: "s1"}
	cr, err := m.Create(context.Background(), me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	s, err := m.get(me, cr.ID)
	if err != nil {
		t.Fatal(err)
	}

	s.mu.Lock()
	s.paused = false
	s.idle.state = StateActive
	s.idle.wakePending = "pending-wake"
	s.mu.Unlock()

	before := stub.cachedN.Load()
	dialBefore := stub.dialedN.Load()
	if mc, alive := m.activeMux(cr.ID); mc != nil || !alive {
		t.Fatalf("activeMux with wakePending: got (%v, %v), want (nil, true)", mc, alive)
	}
	if stub.cachedN.Load() != before || stub.dialedN.Load() != dialBefore {
		t.Fatalf("activeMux touched clone while wakePending was set (cached=%d dialed=%d)", stub.cachedN.Load()-before, stub.dialedN.Load()-dialBefore)
	}

	s.mu.Lock()
	s.idle.wakePending = ""
	s.mu.Unlock()
	if mc, alive := m.activeMux(cr.ID); mc != sharedMC || !alive {
		t.Fatalf("activeMux after clearing wakePending: got (%v, %v), want (sharedMC, true)", mc, alive)
	}
}

// Round-2 P2: holdUntilExit hands off call-id exit tracking to watchCallsWith when returning early on mc.Err() != nil
// (or nil mc), transient Manager.Use failure, or a sessions() error.
func TestHoldUntilExitEarlyErrorHandsOffToWatchCalls(t *testing.T) {
	oldPoll, oldFor := holdPoll, callAttachedFor
	holdPoll, callAttachedFor = 20*time.Millisecond, 5*time.Second
	defer func() { holdPoll, callAttachedFor = oldPoll, oldFor }()

	h := newCallHost(t)
	me := Owner{Team: "acme", Session: "s1"}
	liveMC, _, err := h.m.Mux(context.Background(), me, h.id)
	if err != nil {
		t.Fatal(err)
	}
	s, err := h.m.get(me, h.id)
	if err != nil {
		t.Fatal(err)
	}
	hasWatcher := func() bool {
		h.srv.watchMu.Lock()
		defer h.srv.watchMu.Unlock()
		_, ok := h.srv.watchers[h.id]
		return ok
	}
	seedExitedGuestCall := func(callID string, code int) (int, string) {
		t.Helper()
		sess := callSessionPrefix + callID
		cmd := "exit " + strconv.Itoa(code)
		st, err := liveMC.Open("exec", map[string]any{"cmd": cmd, "session": sess}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := st.Reply(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		st.Close()
		pid := int(num(rep["pid"]))
		waitFor(t, func() bool {
			ss, err := sessions(context.Background(), liveMC)
			return err == nil && lineExited(ss[sess])
		})
		h.srv.procs.put(h.id, pid, procMeta{session: sess, cmd: cmd, startedAt: h.now(), callID: callID})
		return pid, sess
	}

	// 1) Nil mux and closed mux (mc.Err() != nil).
	pid0, sess0 := seedExitedGuestCall("early-nil", 10)
	h.srv.stopCallWatcher(h.id)
	h.srv.holdUntilExit(me, h.id, nil, sess0, pid0, "early-nil", "exit 10", "")
	waitFor(t, func() bool {
		p, ok := h.srv.procs.byCall(h.id, "early-nil")
		return ok && p.exited && p.exitCode == 10
	})
	h.srv.stopCallWatcher(h.id)

	closedMC := newPipeMuxClient(t, nil)
	_ = closedMC.Close()
	if closedMC.Err() == nil {
		t.Fatal("expected closedMC.Err() != nil")
	}
	pid1, sess1 := seedExitedGuestCall("early-closed", 11)
	h.srv.stopCallWatcher(h.id)
	h.srv.holdUntilExit(me, h.id, closedMC, sess1, pid1, "early-closed", "exit 11", "")
	waitFor(t, func() bool {
		p, ok := h.srv.procs.byCall(h.id, "early-closed")
		return ok && p.exited && p.exitCode == 11
	})
	h.srv.stopCallWatcher(h.id)

	// 2) Transient Manager.Use failure (ErrWakePending).
	pid2, sess2 := seedExitedGuestCall("early-use", 12)
	s.mu.Lock()
	s.idle.wakePending = "transient-wake"
	s.mu.Unlock()
	h.srv.holdUntilExit(me, h.id, liveMC, sess2, pid2, "early-use", "exit 12", "")
	if !hasWatcher() {
		t.Fatal("holdUntilExit did not hand off to watchCallsWith on Use error")
	}
	time.Sleep(60 * time.Millisecond)
	if p, ok := h.srv.procs.byCall(h.id, "early-use"); !ok || p.exited {
		t.Fatalf("watcher polled while wakePending was set: ok=%v p=%+v", ok, p)
	}
	s.mu.Lock()
	s.idle.wakePending = ""
	s.mu.Unlock()
	waitFor(t, func() bool {
		p, ok := h.srv.procs.byCall(h.id, "early-use")
		return ok && p.exited && p.exitCode == 12
	})
	h.srv.stopCallWatcher(h.id)

	// 3) sessions(ctx, mc) error inside the hold goroutine.
	var connWrap *failSessionListConn
	dropMC := newPipeMuxClient(t, func(c net.Conn) net.Conn {
		connWrap = &failSessionListConn{Conn: c}
		return connWrap
	})
	connWrap.armed.Store(true)
	s.mu.Lock()
	baseInflight := s.idle.inflight
	s.mu.Unlock()
	pid3, sess3 := seedExitedGuestCall("early-sessions", 13)
	h.srv.holdUntilExit(me, h.id, dropMC, sess3, pid3, "early-sessions", "exit 13", "")
	waitFor(t, func() bool {
		p, ok := h.srv.procs.byCall(h.id, "early-sessions")
		return connWrap.tripped.Load() && ok && p.exited && p.exitCode == 13
	})
	waitFor(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.idle.inflight == baseInflight
	})
	h.srv.stopCallWatcher(h.id)
}

// Round-2 P2: when a background call-id exec disconnects during st.Reply(ctx) and exits before the client polls
// GET /processes?callId=<id>, the poll adopts the exited guest session and returns its exit state.
func TestBackgroundReplyDisconnectFastExitListedByCallID(t *testing.T) {
	h := newCallHost(t)
	me := Owner{Team: "acme", Session: "s1"}
	mc, _, err := h.m.Mux(context.Background(), me, h.id)
	if err != nil {
		t.Fatal(err)
	}
	g := h.rt.clones[0].guest
	g.DropNextReply()

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	body, _ := json.Marshal(map[string]any{
		"cmd":        "echo ran >> " + h.runs + "; sleep 0.25; exit 7",
		"background": true,
		"callId":     "drop-bg-fast",
		"callFirst":  true,
	})
	req, _ := http.NewRequestWithContext(ctx, "POST", h.c.url+h.base+"/exec", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+h.c.tok)
	_, _ = http.DefaultClient.Do(req)
	cancel()

	sess := callSessionPrefix + "drop-bg-fast"
	waitFor(t, func() bool {
		if h.count() != 1 {
			return false
		}
		ss, err := sessions(context.Background(), mc)
		return err == nil && lineExited(ss[sess])
	})
	if _, ok := h.srv.procs.byCall(h.id, "drop-bg-fast"); ok {
		t.Fatal("expected drop-bg-fast to be untracked prior to ?callId= poll")
	}

	code, list := h.c.json("GET", h.base+"/processes?callId=drop-bg-fast", nil)
	procs, _ := list["processes"].([]any)
	if code != 200 || list["callOnce"] != true || len(procs) != 1 {
		t.Fatalf("GET /processes?callId=drop-bg-fast: %d %v", code, list)
	}
	got := procs[0].(map[string]any)
	if num(got["pid"]) <= 0 || got["callId"] != "drop-bg-fast" || got["running"] != false || got["exitCode"] != float64(7) {
		t.Fatalf("unexpected snapshot: %v", got)
	}
	meta, ok := h.srv.procs.byCall(h.id, "drop-bg-fast")
	if !ok || !meta.exited || meta.exitCode != 7 {
		t.Fatalf("adopted meta: ok=%v meta=%+v", ok, meta)
	}
	h.srv.watchMu.Lock()
	_, watching := h.srv.watchers[h.id]
	h.srv.watchMu.Unlock()
	if watching {
		t.Fatal("started call watcher for an already-exited adopted session")
	}

	if _, err := mc.Unary(context.Background(), "session.release", map[string]any{"session": sess}); err != nil {
		t.Fatal(err)
	}
	code, list = h.c.json("GET", h.base+"/processes?callId=drop-bg-fast", nil)
	procs, _ = list["processes"].([]any)
	if code != 200 || len(procs) != 1 || procs[0].(map[string]any)["running"] != false || procs[0].(map[string]any)["exitCode"] != float64(7) {
		t.Fatalf("poll after guest release: %d %v", code, list)
	}
	if n := h.count(); n != 1 {
		t.Fatalf("runs %d, want 1", n)
	}
}

// A host detach (Stream.Close) that arrives after a fast command already exited and sent its exit close must not
// acknowledge the exit or delete the guest session: session.list, /processes/{pid}/output, and watchCalls still see
// the output and real exit code.
func TestDetachAfterFastExitKeepsGuestSessionAndOutput(t *testing.T) {
	oldPoll := holdPoll
	holdPoll = 20 * time.Millisecond
	defer func() { holdPoll = oldPoll }()

	h := newCallHost(t)
	me := Owner{Team: "acme", Session: "s1"}
	mc, _, err := h.m.Mux(context.Background(), me, h.id)
	if err != nil {
		t.Fatal(err)
	}

	// Deterministic crossing: let the guest finish and send its exit close on the exec stream before calling st.Close().
	sess := callSessionPrefix + "fast-detach"
	st, err := mc.Open("exec", map[string]any{"cmd": "printf hi; exit 7", "session": sess}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reply(context.Background()); err != nil {
		t.Fatal(err)
	}
	for {
		_, err := st.Next(context.Background())
		if err != nil {
			break
		}
	}
	// Give the guest goroutine a moment to finish closeExit so st.Close() deterministically arrives after closeExit.
	waitFor(t, func() bool {
		ss, err := sessions(context.Background(), mc)
		return err == nil && lineExited(ss[sess])
	})
	time.Sleep(20 * time.Millisecond)
	st.Close()

	// The session, its output, and its exit code must still be present after detach.
	ss, err := sessions(context.Background(), mc)
	if err != nil || !lineExited(ss[sess]) || exitOf(ss[sess]) != 7 {
		t.Fatalf("session after detach: err=%v line=%v", err, ss[sess])
	}
	att, err := mc.Open("attach", map[string]any{"session": sess, "offset": 0}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := att.Reply(context.Background()); err != nil {
		t.Fatalf("attach after detach failed: %v", err)
	}
	var out strings.Builder
	for {
		c, err := att.Next(context.Background())
		if err != nil {
			break
		}
		out.Write(c.Data)
	}
	res, err := att.Result(context.Background())
	if err != nil || out.String() != "hi" || exitOf(res) != 7 {
		t.Fatalf("attach result: out=%q res=%v err=%v", out.String(), res, err)
	}

	// End-to-end fast background execs with callId must record the real exit code and serve output.
	for i := 0; i < 10; i++ {
		cid := "fast-bg-" + strconv.Itoa(i)
		code, body := h.send(cid, "background", 0, "printf ok; exit 7")
		if code != 200 {
			t.Fatalf("%s: %d %s", cid, code, body)
		}
		var bg map[string]any
		_ = json.Unmarshal(body, &bg)
		pid := int(num(bg["pid"]))
		waitFor(t, func() bool {
			p, ok := h.srv.procs.byCall(h.id, cid)
			return ok && p.exited && p.exitCode == 7
		})
		code, _, outBody := h.c.do("GET", h.base+"/processes/"+strconv.Itoa(pid)+"/output", nil)
		ev := events(t, outBody)
		var bgOut strings.Builder
		for _, e := range ev {
			if d, ok := e["data"].(string); ok {
				bgOut.WriteString(d)
			}
		}
		if code != 200 || bgOut.String() != "ok" || len(ev) < 2 || ev[len(ev)-1]["exitCode"] != float64(7) {
			t.Fatalf("%s output: %d out=%q %s", cid, code, bgOut.String(), outBody)
		}
	}
}
