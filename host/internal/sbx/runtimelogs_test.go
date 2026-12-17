package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/redact"
)

// Runtime logs (issue 1143): what the processes the exec API started printed, kept per sandbox with its values from
// `secrets` masked, read without waking it, and read on across its pauses.

// fastDrain reads background processes' output every d for the rest of the test.
func fastDrain(t *testing.T, d time.Duration) {
	runtimeLogDrainNs.Store(int64(d))
	t.Cleanup(func() { runtimeLogDrainNs.Store(0) })
}

type runtimeLogsReply struct {
	Logs []struct {
		At      time.Time `json:"at"`
		Level   string    `json:"level"`
		Source  string    `json:"source"`
		PID     int       `json:"pid"`
		Message string    `json:"message"`
	} `json:"logs"`
	Next string `json:"next"`
}

func readRuntimeLogs(t *testing.T, c dpClient, base, query string) runtimeLogsReply {
	t.Helper()
	code, _, b := c.do("GET", base+"/runtime-logs"+query, nil)
	if code != 200 {
		t.Fatalf("runtime-logs: %d %s", code, b)
	}
	var r runtimeLogsReply
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatalf("runtime-logs: %v %s", err, b)
	}
	return r
}

// output is what pid printed on source, as the runtime log has it, a line each.
func (r runtimeLogsReply) output(pid int, source string) string {
	var b strings.Builder
	for _, l := range r.Logs {
		if l.PID == pid && l.Source == source {
			b.WriteString(l.Message + "\n")
		}
	}
	return b.String()
}

// stored is what the host holds in sandbox id's runtime log, unmasked by any read.
func stored(t *testing.T, api *Server, id string) string {
	t.Helper()
	s, err := api.M.getByID(id)
	if err != nil {
		t.Fatal(err)
	}
	s.runtime.mu.Lock()
	defer s.runtime.mu.Unlock()
	var b strings.Builder
	for i := 0; i < s.runtime.n; i++ {
		b.WriteString(s.runtime.rec(i).msg + "\n")
	}
	return b.String()
}

func TestATeamSecretABackgroundProcessPrintsIsRedactedInRuntimeLogs(t *testing.T) {
	fastDrain(t, 20*time.Millisecond)
	c, base, _, api := secretSandbox(t)
	id := strings.TrimPrefix(base, "/v1/sandboxes/")

	// A background process prints the value in two writes, so the guest sends it in two chunks.
	code, bg := c.json("POST", base+"/exec", map[string]any{"cmd": printSplit + `; echo done >&2`, "background": true})
	if code != 200 {
		t.Fatalf("background exec: %d %v", code, bg)
	}
	pid := int(bg["pid"].(float64))
	var logs runtimeLogsReply
	waitFor(t, func() bool {
		logs = readRuntimeLogs(t, c, base, "")
		return logs.output(pid, "stderr") == "done\n"
	})
	out := logs.output(pid, "stdout")
	assertMasked(t, "the background process's runtime log", out)
	if out != redact.Marker+"\n" {
		t.Fatalf("the background process's stdout in the runtime log: %q", out)
	}
	for _, l := range logs.Logs {
		if l.PID == pid && (l.Level != map[string]string{"stdout": "info", "stderr": "warn"}[l.Source] || l.At.IsZero()) {
			t.Fatalf("line %+v", l)
		}
	}

	// A foreground command's output, buffered and streamed, is kept masked too.
	_, res := c.json("POST", base+"/exec", map[string]any{"cmd": `echo "fg=$API_TOKEN"; echo "$PLAIN"`})
	if res["stdout"] != "fg="+redact.Marker+"\nplain-visible-value\n" {
		t.Fatalf("exec: %v", res)
	}
	_, _, b := c.do("POST", base+"/exec?stream=1", strings.NewReader(`{"cmd":`+strconv.Quote(printSplit)+`}`))
	_ = events(t, b)
	logs = readRuntimeLogs(t, c, base, "")
	all := ""
	for _, l := range logs.Logs {
		all += l.Message + "\n"
	}
	assertMasked(t, "the runtime log", all)
	// The host never held the value in clear: it was masked before it was kept, not only when read.
	assertMasked(t, "the runtime log the host holds", stored(t, api, id))
	if !strings.Contains(all, "fg="+redact.Marker+"\n") || !strings.Contains(all, "plain-visible-value\n") ||
		strings.Count(all, redact.Marker+"\n") < 3 {
		t.Fatalf("runtime log: %q", all)
	}

	// A value printed before it became a secret is masked when it is read.
	const later = "later-secret-0042"
	c.json("POST", base+"/exec", map[string]any{"cmd": "echo was " + later})
	if code, r := c.json("PUT", base+"/env", map[string]any{"set": map[string]string{"LATER": later}, "secret": []string{"LATER"}}); code != 200 {
		t.Fatalf("set: %d %v", code, r)
	}
	logs = readRuntimeLogs(t, c, base, "")
	if b, _ := json.Marshal(logs); strings.Contains(string(b), later) {
		t.Fatalf("a value set as a secret later reads in clear: %s", b)
	}

	// Filters: errors and warnings only, then on from a cursor.
	warn := readRuntimeLogs(t, c, base, "?level=warn")
	for _, l := range warn.Logs {
		if l.Level == "info" {
			t.Fatalf("level=warn answered %+v", l)
		}
	}
	if len(warn.Logs) == 0 {
		t.Fatal("level=warn answered nothing")
	}
	first := readRuntimeLogs(t, c, base, "?limit=1")
	rest := readRuntimeLogs(t, c, base, "?cursor="+first.Next)
	if len(first.Logs) != 1 || len(rest.Logs) != len(logs.Logs)-1 || rest.Logs[0].Message != logs.Logs[1].Message {
		t.Fatalf("paging: %+v then %d of %d", first, len(rest.Logs), len(logs.Logs))
	}
	if code, _, _ := c.do("GET", base+"/runtime-logs?level=debug", nil); code != 400 {
		t.Fatalf("level=debug: %d", code)
	}
}

func TestRuntimeLogReadsKeepNoSandboxAwakeAndGoOnAfterAWakeFromLocal(t *testing.T) {
	fastDrain(t, 20*time.Millisecond)
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	api := &Server{M: h.m}
	api.Handler() // its hooks: a wake reads on
	id, c := h.create()
	c.sid = id
	s, _ := h.m.get(me, id)
	idleOf := func() (time.Time, int) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.idle.lastCall, s.idle.inflight
	}

	// A process the host did not start through a call prints a numbered line every 10 ms, read as a background one.
	mc, err := c.Mux(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st, err := mc.Open("exec", map[string]any{"session": "bg", "cmd": `i=0; while :; do i=$((i+1)); echo "line $i"; sleep 0.01; done`}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := st.Reply(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	t.Cleanup(func() {
		api.dropLogTaps(id)
		_, _ = mc.Unary(context.Background(), "session.release", map[string]any{"session": "bg", "kill": true})
	})
	pid := int(num(rep["pid"]))
	api.tapLogs(id, "bg", pid, 0, nil)
	numbered := func() []int {
		logs, _, err := h.m.RuntimeLogs(me, id, time.Time{}, 0, 1000, "")
		if err != nil {
			t.Fatal(err)
		}
		var n []int
		for _, l := range logs {
			var k int
			if l.PID == pid && l.Source == "stdout" {
				if _, err := fmt.Sscanf(l.Message, "line %d", &k); err != nil {
					t.Fatalf("line %q", l.Message)
				}
				n = append(n, k)
			}
		}
		return n
	}
	waitFor(t, func() bool { return len(numbered()) >= 5 })

	// The reads are not calls: 10 s on, the last call is still the create's and none is in flight.
	called, _ := idleOf()
	h.advance(10 * time.Second)
	before := len(numbered())
	waitFor(t, func() bool { return len(numbered()) > before+5 })
	if last, inflight := idleOf(); !last.Equal(called) || inflight != 0 {
		t.Fatalf("reading the output moved the last call to %v (was %v) with %d in flight", last, called, inflight)
	}

	// An idle guest goes warm on its idle timer while its process prints, and the reads stop.
	h.idle(c, nil)
	h.advance(21 * time.Second)
	waitFor(t, func() bool { h.step(); return h.state(id) == StateWarm })
	time.Sleep(100 * time.Millisecond) // a read that began before the pause ends
	paused := len(numbered())
	time.Sleep(200 * time.Millisecond)
	if n := len(numbered()); n != paused {
		t.Fatalf("a warm sandbox's output was read: %d lines, then %d", paused, n)
	}

	// Then local under memory pressure, and a call wakes it from local: the reads go on from where they stopped.
	waitFor(t, func() bool { h.stepMemoryLow(); return h.state(id) == StateLocal })
	if n := len(numbered()); n != paused {
		t.Fatalf("a local sandbox's log reads %d lines, want the %d it had", n, paused)
	}
	done, woke, err := h.m.Use(context.Background(), me, id)
	if err != nil || woke.From != StateLocal {
		t.Fatalf("wake: %v %+v", err, woke)
	}
	done()
	waitFor(t, func() bool { return len(numbered()) > paused+20 })
	for i, k := range numbered() {
		if k != i+1 {
			t.Fatalf("line %d reads %d: a line was lost or repeated across the pause (%v)", i+1, k, numbered())
		}
	}
}

func TestARuntimeLogKeepsItsNewestBytesAndLongLinesInPieces(t *testing.T) {
	var l runtimeLog
	p := &ProcessLog{log: &l, pid: 7, clock: time.Now, mask: redact.NewMasker(func() *redact.Redactor { return nil }, 0)}
	p.Write(false, []byte(strings.Repeat("x", runtimeLogLine+10)+"\npartial"))
	logs, _ := l.query(time.Time{}, 0, 100, lvlInfo)
	if len(logs) != 2 || len(logs[0].Message) != runtimeLogLine || logs[1].Message != strings.Repeat("x", 10) {
		t.Fatalf("a long line: %d entries", len(logs))
	}
	p.Close()
	logs, _ = l.query(time.Time{}, 0, 100, lvlInfo)
	if logs[len(logs)-1].Message != "partial" {
		t.Fatalf("the last line without its newline: %+v", logs[len(logs)-1])
	}
	for i := 0; i < 2*runtimeLogCap/runtimeLogLine; i++ {
		p.Write(i%2 == 1, []byte(fmt.Sprintf("%d %s\n", i, strings.Repeat("y", runtimeLogLine-100))))
	}
	if l.bytes > runtimeLogCap || l.n > len(l.buf) {
		t.Fatalf("the log holds %d bytes, over %d", l.bytes, runtimeLogCap)
	}
	logs, _ = l.query(time.Time{}, 0, 1000, lvlInfo)
	if want := fmt.Sprintf("%d ", 2*runtimeLogCap/runtimeLogLine-1); !strings.HasPrefix(logs[len(logs)-1].Message, want) {
		t.Fatalf("the newest line is %.20q, want %q…", logs[len(logs)-1].Message, want)
	}
}

// A process that prints as fast as it can ("yes") costs each line O(1): the log's upkeep stays far below the pipe.
func BenchmarkProcessLogNoisyOutput(b *testing.B) {
	var l runtimeLog
	p := &ProcessLog{log: &l, pid: 7, clock: time.Now, mask: redact.NewMasker(func() *redact.Redactor { return redact.New([]string{maskedValue}) }, 0)}
	chunk := []byte(strings.Repeat("noisy-line\n", 32<<10/11))
	b.SetBytes(int64(len(chunk)))
	for b.Loop() {
		p.Write(false, chunk)
	}
}

// A relay's log never slows its client: a chunk past its backlog is not kept, and the log says how much it missed and
// goes on with the lines after it.
func TestARelaysLogSaysWhatItCouldNotKeepAndGoesOn(t *testing.T) {
	var l runtimeLog
	p := (&ProcessLog{log: &l, pid: 9, clock: time.Now, mask: redact.NewMasker(func() *redact.Redactor { return nil }, 0)}).async(64)
	p.Write(false, []byte("first\npart"))
	p.Write(false, []byte(strings.Repeat("x", 100)+"\n")) // 101 bytes: past the backlog
	p.Write(true, []byte("after\n"))
	p.Write(false, []byte("last"))
	q := p.q
	p.Close()
	<-q.done
	logs, _ := l.query(time.Time{}, 0, 100, lvlInfo)
	var got []string
	for _, e := range logs {
		got = append(got, e.Source+":"+e.Message)
	}
	want := []string{"stdout:first", "stdout:part",
		"lifecycle:101 bytes of pid 9's output were not kept, and the rest of the line they ended in: it printed faster than its log keeps lines",
		"stderr:after", "stdout:last"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("lines %q, want %q", got, want)
	}
}

// A relay's log handed to a tap ends its goroutine on its own: when the tap is dropped before it reads (its sandbox
// ended), and when the tap is refused (the cap); a refused one keeps what it had (review of #1321).
func TestAHandedOverLogEndsWithoutItsTap(t *testing.T) {
	_, base, _, api := secretSandbox(t)
	id := strings.TrimPrefix(base, "/v1/sandboxes/")
	ended := func(what string, q *logQueue) {
		t.Helper()
		select {
		case <-q.done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the log's goroutine is still running", what)
		}
	}
	pl := api.M.ProcessLog(id, 41).Async()
	pl.Write(false, []byte("held "))
	q := pl.q
	api.tapLogs(id, "gone-session", 41, 5, pl)
	api.dropLogTaps(id)
	ended("a tap dropped before its first read", q)

	for i := range runtimeLogTaps {
		api.tapLogs(id, fmt.Sprintf("s-%d", i), 100+i, 0, nil)
	}
	pl = api.M.ProcessLog(id, 42).Async()
	pl.Write(false, []byte("last words"))
	q = pl.q
	api.tapLogs(id, "one-too-many", 42, 10, pl)
	ended("a tap refused at the cap", q)
	if got := stored(t, api, id); !strings.Contains(got, "last words\n") || !strings.Contains(got, "pid 42's output is not kept") {
		t.Fatalf("a refused tap's log: %q", got)
	}
	api.dropLogTaps(id)
}

// Output that goes on after a gap that cut into a value never shows the value's end: the masker cannot match it, so
// the rest of that line is left out (review of #1321).
func TestTheEndOfAValueAGapCutIsLeftOut(t *testing.T) {
	var l runtimeLog
	red := func() *redact.Redactor { return redact.New([]string{maskedValue}) }
	p := &ProcessLog{log: &l, pid: 3, clock: time.Now, red: red, mask: redact.NewMasker(red, 0)}
	p.Write(false, []byte("before DB=hunter2-se"))
	p.gap(500) // the bytes from 20 to 500 were dropped
	p.Write(false, []byte("cret-value rest\nnext line\n"))
	p.Close()
	var b strings.Builder
	for i := 0; i < l.n; i++ {
		b.WriteString(l.rec(i).msg + "\n")
	}
	got := b.String()
	if strings.Contains(got, "cret-value") || strings.Contains(got, "hunter2") || !strings.Contains(got, "next line\n") {
		t.Fatalf("after a gap that cut into a value: %q", got)
	}
}

// A log rebuilt after a host restart numbers its lines past the old ones, so a reader's cursor from before reads on.
func TestARuntimeLogsCursorReadsOnAcrossARestart(t *testing.T) {
	var before, after runtimeLog
	before.add(logRec{msg: "old"}, logRec{msg: "older"})
	_, cursor := before.query(time.Time{}, 0, 100, lvlInfo)
	time.Sleep(2 * time.Millisecond)
	after.add(logRec{msg: "new"})
	logs, _ := after.query(time.Time{}, cursor, 100, lvlInfo)
	if len(logs) != 1 || logs[0].Message != "new" {
		t.Fatalf("a cursor from before the restart (%d) reads %+v", cursor, logs)
	}
}

// A pause and a resume (the owner's, as a lease's) stop and start the reads of a background process's output.
func TestRuntimeLogReadsGoOnAfterAPauseAndResume(t *testing.T) {
	fastDrain(t, 20*time.Millisecond)
	c, base, _, _ := secretSandbox(t)
	_, bg := c.json("POST", base+"/exec", map[string]any{"background": true,
		"cmd": `i=0; while [ $i -lt 1500 ]; do i=$((i+1)); echo "line $i"; sleep 0.01; done`})
	pid := int(bg["pid"].(float64))
	count := func() int {
		return strings.Count(readRuntimeLogs(t, c, base, "?limit=1000").output(pid, "stdout"), "\n")
	}
	waitFor(t, func() bool { return count() >= 5 })
	if code, r := c.json("POST", base+"/pause", nil); code != 200 {
		t.Fatalf("pause: %d %v", code, r)
	}
	time.Sleep(100 * time.Millisecond)
	paused := count()
	time.Sleep(200 * time.Millisecond)
	if n := count(); n != paused {
		t.Fatalf("a paused sandbox's output was read: %d lines, then %d", paused, n)
	}
	if code, r := c.json("POST", base+"/resume", nil); code != 200 {
		t.Fatalf("resume: %d %v", code, r)
	}
	waitFor(t, func() bool { return count() > paused+10 })
	c.json("POST", base+"/processes/"+strconv.Itoa(pid)+"/signal", map[string]any{"signal": "SIGKILL"})
}

// A log cut before its output ended (its reader left mid-value) never keeps what the masker held back as the possible
// start of a value; one whose output ended keeps it, as a client is sent it at the exit (review of #1321).
func TestACutLogKeepsNoStartOfAValue(t *testing.T) {
	red := func() *redact.Redactor { return redact.New([]string{maskedValue}) }
	for _, async := range []bool{false, true} {
		var l runtimeLog
		p := &ProcessLog{log: &l, pid: 5, clock: time.Now, red: red, mask: redact.NewMasker(red, 0)}
		var q *logQueue
		if async {
			p = p.async(logBacklog)
			q = p.q
		}
		p.Write(false, []byte("line one\ntok=hunter2-secret-"))
		p.Cut()
		if q != nil {
			<-q.done
		}
		var b strings.Builder
		for i := 0; i < l.n; i++ {
			b.WriteString(l.rec(i).msg + "\n")
		}
		if got := b.String(); strings.Contains(got, "hunter2") || !strings.Contains(got, "line one\n") {
			t.Fatalf("async %v: a cut log keeps %q", async, got)
		}
	}
}
