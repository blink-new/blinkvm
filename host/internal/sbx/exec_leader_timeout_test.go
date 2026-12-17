package sbx

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
)

// An exec's leaderTimeoutMs reaches the guest as asked, beside timeoutMs: the guest kills the command's own process
// alone at it (the E2B front door's Start deadline, as E2B's envd kills), and its process group at timeoutMs.
func TestExecArgsLeaderTimeout(t *testing.T) {
	w := httptest.NewRecorder()
	args, _, ok := execArgs(w, execRequest{Cmd: json.RawMessage(`["sleep","9"]`), LeaderTimeoutMs: 500}, "s1", false, false)
	if !ok || args["leaderTimeoutMs"] != int64(500) || args["timeoutMs"] != nil {
		t.Fatalf("ok %v args %v", ok, args)
	}
	args, _, ok = execArgs(w, execRequest{Cmd: json.RawMessage(`["sleep","9"]`), TimeoutMs: 700}, "s1", false, false)
	if !ok || args["timeoutMs"] != int64(700) || args["leaderTimeoutMs"] != nil {
		t.Fatalf("ok %v args %v", ok, args)
	}
}

// issue 1926: `login: true` reaches a guest that offers it (its hello lists "exec.login") and nothing else changes; a
// guest without it, or a list of arguments, is refused before anything runs, never run outside a login bash.
func TestExecArgsLogin(t *testing.T) {
	w := httptest.NewRecorder()
	args, _, ok := execArgs(w, execRequest{Cmd: json.RawMessage(`"echo hi"`), Login: true}, "s1", false, true)
	if !ok || args["login"] != true || args["cmd"] != "echo hi" {
		t.Fatalf("ok %v args %v", ok, args)
	}
	args, _, ok = execArgs(w, execRequest{Cmd: json.RawMessage(`"echo hi"`)}, "s1", false, true)
	if !ok || args["login"] != nil {
		t.Fatalf("a call without login sent %v", args)
	}
	w = httptest.NewRecorder()
	if _, _, ok = execArgs(w, execRequest{Cmd: json.RawMessage(`"echo hi"`), Login: true}, "s1", false, false); ok ||
		w.Code != 400 || !strings.Contains(w.Body.String(), "login_unsupported") {
		t.Fatalf("an older guest got the call: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	if _, _, ok = execArgs(w, execRequest{Cmd: json.RawMessage(`["echo","hi"]`), Login: true}, "s1", false, true); ok ||
		w.Code != 400 || !strings.Contains(w.Body.String(), "bad_request") {
		t.Fatalf("a list with login was taken: %d %s", w.Code, w.Body.String())
	}
	if guestRunsLogin(nil) || guestRunsLogin(&guestmux.Client{Hello: map[string]any{"ops": []any{"exec"}}}) ||
		!guestRunsLogin(&guestmux.Client{Hello: map[string]any{"features": []any{"exec.login"}}}) {
		t.Fatal("guestRunsLogin reads the hello wrong")
	}
}

// Review of PR 1950: a process listing shows a login command as the guest lists it, and a plain one as before.
func TestShownCmdLogin(t *testing.T) {
	if got := shownCmd(map[string]any{"cmd": "echo hi", "login": true}); fmt.Sprint(got) != "[/bin/bash -l -c echo hi]" {
		t.Fatalf("login shown as %v", got)
	}
	if got := shownCmd(map[string]any{"cmd": "echo hi"}); got != "echo hi" {
		t.Fatalf("plain shown as %v", got)
	}
}

// Review of PR 1950: a guest's own refusal of `login` (no bash, or an older guest) answers 400, as the host's does.
func TestLoginUnsupportedIs400(t *testing.T) {
	if s := (&guestmux.Error{Code: "login_unsupported"}).Status(); s != 400 {
		t.Fatalf("login_unsupported is %d", s)
	}
}
