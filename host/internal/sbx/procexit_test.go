package sbx

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
)

// A reported command name is the program alone: never a path, an argument, an environment value or a secret.
func TestACommandsNameIsItsProgramAlone(t *testing.T) {
	for _, tc := range []struct {
		cmd  any
		want string
	}{
		{"npx expo start --port 8081", "npx"},
		{"cd /home/user/app && npx expo start", "npx"},
		{"cd app; npm install && API_KEY=sk-live-123 npm run dev", "npm"},
		{"OPENAI_API_KEY=sk-abc PORT=3000 node server.js", "node"},
		{"nohup ./start-server.sh > /tmp/log 2>&1 &", "start-server.sh"},
		{"timeout 30 python3 -m http.server 3000", "python3"},
		{"timeout 5s node index.js", "node"},
		// A wrapper's flag may take a value: what follows is not named.
		{"env -u HOME node index.js", ""},
		{"sudo -u alice node index.js", ""},
		{"nice -n 10 make", ""},
		{"exec /usr/local/bin/bun dev", "bun"},
		{"npm run dev | tee /tmp/dev.log", "npm"},
		{"npm run dev &", "npm"},
		{"python3 -m http.server 8000 & node api.js", "node"},
		{"npm run dev &>/tmp/dev.log", "npm"},
		{"> /tmp/log npm start", "npm"},
		{"2>/dev/null node index.js", "node"},
		{[]string{"/bin/bash", "-l", "-c", "cd app && yarn start"}, "yarn"},
		{[]any{"/bin/sh", "-c", "PORT=3000 next dev"}, "next"},
		{[]string{"/usr/bin/node", "/home/user/secret-path/server.js"}, "node"},
		{[]any{"bash", "--norc", "-c", "sleep 5"}, "sleep"},
		{[]string{"/bin/bash", "-o", "pipefail", "-c", "cd x && make"}, "make"},
		{[]string{"sh", "-c"}, "sh"},
		{[]string{"bash", "-ceo", "pipefail", "node x.js"}, "node"},
		// A here-document's body is text, not commands.
		{"cat <<EOF\nhunter2-password", ""},
		{"cat <<EOF\nhunter2-password\nEOF", ""},
		{"cat <<< word", ""},
		{"FOO=bar", ""},
		{"", ""},
		{nil, ""},
		// Only a simple script is named: any quote, escape, expansion, substitution, group or glob names nothing.
		{`printf '%s' ';' 'sk_test_example' >/dev/null`, ""},
		{"LABEL=$(echo sample-value) node server.js", ""},
		{"rm -rf /tmp/x && $(echo evil) && ./ok", ""},
		{`PASSWORD="my secret value" ./run.sh --flag`, ""},
		{`DB_URL=postgres://u:p@h/db\ x go run .`, ""},
		{"(cd web && pnpm dev)", ""},
		{"$TOOL run dev", ""},
		{"`which node` server.js", ""},
		{"ls *.js && node app.js", ""},
		// Options come before a shell's script: `bash run.sh -c x` runs run.sh with arguments.
		{[]string{"bash", "script.sh", "-c", "sk_test_example"}, "bash"},
		// A name is whole or not at all: never cut to a part.
		{"/usr/bin/" + strings.Repeat("a", 40), ""},
		{strings.Repeat("b", commandNameMax), strings.Repeat("b", commandNameMax)},
		// A cut command (the host keeps at most so much of one) names nothing from the cut part.
		{"npm run dev; sk_live_abcdefghijklmn…", ""},
	} {
		if got := commandName(tc.cmd); got != tc.want {
			t.Errorf("%#v: %q, want %q", tc.cmd, got, tc.want)
		}
	}
}

// The process table hands each end it sees to its hook once, after its lock, with the number of the signal the
// agent gave (which the API does not show).
func TestTheProcessTableReportsEachEndOnce(t *testing.T) {
	var tab procTable
	now := time.Unix(1_800_000_000, 0)
	tab.now = func() time.Time { return now }
	var ended []procMeta
	tab.ended = func(sandbox string, p procMeta) {
		if !tab.mu.TryLock() {
			t.Error("the hook ran under the table's lock")
		} else {
			tab.mu.Unlock()
		}
		if sandbox != "sb" {
			t.Errorf("sandbox %q", sandbox)
		}
		ended = append(ended, p)
	}
	tab.put("sb", 41, procMeta{session: "c.call", cmd: "sleep 9", startedAt: now, callID: "call", background: true})
	now = now.Add(1500 * time.Millisecond)
	tab.exitResult("sb", 41, "c.call", map[string]any{"exitCode": nil, "signal": float64(9)}, 10)
	tab.exitResult("sb", 41, "c.call", map[string]any{"exitCode": nil, "signal": float64(9)}, 10)
	tab.exitSessionIfRunning("sb", 41, "c.call", -1, "", -1)
	if len(ended) != 1 {
		t.Fatalf("%d ends reported, want 1: %+v", len(ended), ended)
	}
	if p := ended[0]; p.pid != 41 || p.signo != 9 || p.signal != "" || p.exitCode != -1 || !p.background ||
		p.endedAt.Sub(p.startedAt) != 1500*time.Millisecond {
		t.Fatalf("ended %+v", p)
	}
	// An end learned from a session listing (adopt) is reported once too.
	tab.put("sb", 42, procMeta{session: "c.other", cmd: "node x", startedAt: now, callID: "other"})
	tab.adopt("sb", 42, procMeta{session: "c.other", callID: "other", exited: true, exitCode: 137})
	tab.adopt("sb", 42, procMeta{session: "c.other", callID: "other", exited: true, exitCode: 137})
	if len(ended) != 2 || ended[1].exitCode != 137 || ended[1].adopted {
		t.Fatalf("adopted end: %+v", ended)
	}
	// One the host learns of only from the guest's list, already ended (its first reply was lost): reported once, as
	// adopted. A record (an end the host read before) is not.
	tab.adopt("sb", 43, procMeta{session: "c.lost", callID: "lost", exited: true, exitCode: 7})
	tab.adopt("sb", 43, procMeta{session: "c.lost", callID: "lost", exited: true, exitCode: 7})
	tab.adopt("sb", 44, procMeta{session: "c.rec", callID: "rec", exited: true, exitCode: 3, record: true})
	if len(ended) != 3 || ended[2].pid != 43 || ended[2].exitCode != 7 || !ended[2].adopted {
		t.Fatalf("lost reply's end: %+v", ended)
	}
	// One adopted while it still runs stays adopted: its later ordinary end is reported too.
	tab.adopt("sb", 45, procMeta{session: "c.run", callID: "run"})
	tab.exitResult("sb", 45, "c.run", map[string]any{"exitCode": float64(1)}, 0)
	if len(ended) != 4 || ended[3].pid != 45 || ended[3].exitCode != 1 || !ended[3].adopted {
		t.Fatalf("an adopted running process's end: %+v", ended)
	}
}

// Every background process's end is reported; a foreground command's only when a signal ended it.
func TestBackgroundEndsAndSignalDeathsAreReported(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: time.Hour})
	id, c := h.create()
	c.sid = id
	var log eventLog
	h.m.OnGuestEvent(log.add)
	s := &Server{M: h.m}
	start := time.Unix(1_800_000_000, 0)
	end := start.Add(2 * time.Second)
	for i, tc := range []struct {
		p      procMeta
		report bool
		code   *int
		signal string
	}{
		{procMeta{background: true, exitCode: 0}, true, ptr(0), ""},
		{procMeta{background: true, exitCode: 1}, true, ptr(1), ""},
		{procMeta{exitCode: 0}, false, nil, ""},
		{procMeta{exitCode: 2}, false, nil, ""},
		{procMeta{exitCode: -1, signo: 9}, true, nil, "SIGKILL"},
		{procMeta{exitCode: -1, signo: 34}, true, nil, "SIG34"},
		{procMeta{exitCode: -1, signal: "SIGTERM"}, true, nil, "SIGTERM"},
		{procMeta{exitCode: 137}, true, ptr(137), ""},
		{procMeta{exitCode: -1}, true, ptr(-1), ""},
		{procMeta{exitCode: 7, adopted: true}, true, ptr(7), ""},
	} {
		p := tc.p
		p.pid, p.cmd, p.startedAt, p.endedAt, p.exited = 100+i, "API_KEY=s3cret npm run dev", start, end, true
		s.processEnded(id, p)
		evs := log.take()
		if !tc.report {
			if len(evs) != 0 {
				t.Errorf("case %d reported %+v", i, evs)
			}
			continue
		}
		if len(evs) != 1 {
			t.Fatalf("case %d: %+v", i, evs)
		}
		e := evs[0]
		runtime := int64(2000)
		if p.adopted {
			runtime = 0 // when it started is not known
		}
		if e.Kind != control.SandboxEventExit || e.ID != id || e.Team != me.Team || e.PID != 100+i || e.Name != "npm" ||
			e.RuntimeMs != runtime || e.UnixMs != end.UnixMilli() || e.Background != p.background || e.Signal != tc.signal ||
			fmt.Sprint(deref(e.ExitCode)) != fmt.Sprint(deref(tc.code)) {
			t.Errorf("case %d: %+v (exit %v)", i, e, deref(e.ExitCode))
		}
		if strings.Contains(fmt.Sprintf("%+v", e), "s3cret") {
			t.Errorf("case %d carries the command's environment: %+v", i, e)
		}
	}
	// A sandbox already gone: which values to mask is not known, so the program is not named.
	s.processEnded("h1-gone", procMeta{pid: 9, cmd: "node server.js", background: true, exited: true, endedAt: end})
	if evs := log.take(); len(evs) != 1 || evs[0].Name != "" || evs[0].Team != "" {
		t.Fatalf("a gone sandbox's end: %+v", evs)
	}
}

// A background process killed with SIGKILL is reported within the runtime log's read, with no client asking.
func TestABackgroundProcessKilledIsReportedWithoutAClientAsking(t *testing.T) {
	fastDrain(t, 20*time.Millisecond)
	c, base, _, api := secretSandbox(t)
	id := strings.TrimPrefix(base, "/v1/sandboxes/")
	var log eventLog
	api.M.OnGuestEvent(log.add)
	code, bg := c.json("POST", base+"/exec", map[string]any{"cmd": "cd /tmp && TOKEN=hunter2-secret sleep 30", "background": true})
	if code != 200 {
		t.Fatalf("background exec: %d %v", code, bg)
	}
	pid := int(bg["pid"].(float64))
	if code, r := c.json("POST", fmt.Sprintf("%s/processes/%d/signal", base, pid), map[string]any{"signal": "SIGKILL"}); code != 204 {
		t.Fatalf("signal: %d %v", code, r)
	}
	var got []control.SandboxEvent
	waitFor(t, func() bool {
		got = append(got, log.take()...)
		return len(got) > 0
	})
	e := got[0]
	if e.Kind != control.SandboxEventExit || e.ID != id || e.Team != "acme" || e.PID != pid || e.Name != "sleep" ||
		e.Signal != "SIGKILL" || e.ExitCode != nil || !e.Background {
		t.Fatalf("event %+v", e)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), "hunter2") {
		t.Fatalf("an event carries the command's environment: %+v", got)
	}
	// A program named by a value from the sandbox's secrets is not named.
	if code, r := c.json("POST", base+"/exec", map[string]any{"cmd": maskedValue + " --serve", "background": true}); code != 200 {
		t.Fatalf("exec: %d %v", code, r)
	}
	got = nil
	waitFor(t, func() bool {
		got = append(got, log.take()...)
		return len(got) > 0
	})
	if got[0].Name != "" || got[0].ExitCode == nil || *got[0].ExitCode != 127 {
		t.Fatalf("a secret-named program's end: %+v", got[0])
	}
	if strings.Contains(fmt.Sprintf("%+v", got), "hunter2") {
		t.Fatalf("an event carries a secret: %+v", got)
	}
	// A foreground command's ordinary failure is its caller's to see: not reported.
	if code, r := c.json("POST", base+"/exec", map[string]any{"cmd": "exit 3"}); code != 200 || r["exitCode"] != float64(3) {
		t.Fatalf("exec: %d %v", code, r)
	}
	time.Sleep(100 * time.Millisecond)
	if evs := log.take(); len(evs) != 0 {
		t.Fatalf("a foreground exit 3 was reported: %+v", evs)
	}
}

func ptr(v int) *int { return &v }

func deref(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}
