package sbx

import (
	"fmt"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/redact"
)

// Process exits for the controller (control.SandboxEventExit): every process the exec API started ends through the
// process table (markExit, adopt), which hands each end to processEnded once. A background process's end is always
// reported: a dev server that stops is one. A foreground command's is reported only when a signal ended it (or a shell
// said so with 128 or more, or its end is unknown): its caller sees every other exit itself.

// commandNameMax bounds a reported command name.
const commandNameMax = 32

// exitSigno is the number of the signal a guest says ended a process: the agent gives a number, an older one a name
// (0 then, and for none).
func exitSigno(res map[string]any) int {
	if v, ok := res["signal"].(float64); ok && v > 0 && v < 128 {
		return int(v)
	}
	return 0
}

// signalName names a signal by its number: SIGKILL, or SIG34 for one without a name (a real-time signal).
func signalName(n int) string {
	if name := unix.SignalName(syscall.Signal(n)); name != "" {
		return name
	}
	return fmt.Sprintf("SIG%d", n)
}

// processEnded reports p's end to the controller when it should (above).
func (s *Server) processEnded(sandbox string, p procMeta) {
	if s.M == nil || s.M.guestEvents.Load() == nil {
		return
	}
	signal := p.signal
	if signal == "" && p.signo > 0 {
		signal = signalName(p.signo)
	}
	// A process learned of only from the guest's list (adopted) may have run in the background: its end is reported.
	if !p.background && !p.adopted && signal == "" && p.exitCode >= 0 && p.exitCode < 128 {
		return
	}
	team, red, live := s.M.secretsOf(sandbox)
	name := commandName(p.cmd)
	if name != "" {
		text := commandText(p.cmd)
		switch {
		case !live:
			name = "" // the sandbox is gone: which values to mask is not known
		case !red.Empty() && (red.String(text) != text || red.String(name) != name):
			name = "" // a command holding a value from the sandbox's secrets is never named
		}
	}
	e := control.SandboxEvent{ID: sandbox, Team: team, Kind: control.SandboxEventExit,
		UnixMs: p.endedAt.UnixMilli(), PID: p.pid, Name: name, Signal: signal, Background: p.background}
	if !p.adopted {
		e.RuntimeMs = max(0, p.endedAt.Sub(p.startedAt).Milliseconds())
	}
	if signal == "" {
		code := p.exitCode
		e.ExitCode = &code
	}
	s.M.guestEvent(e)
}

// secretsOf is a live sandbox's team and the masker of its secrets' values; live is false once it is gone.
func (m *Manager) secretsOf(id string) (team string, red *redact.Redactor, live bool) {
	m.mu.Lock()
	s := m.live[id]
	m.mu.Unlock()
	if s == nil {
		return "", nil, false
	}
	return s.owner.Team, s.redactor.Load(), true // the team is set when the sandbox is made, never changed
}

// commandText is a command as one string, for a check that it holds no secret value.
func commandText(cmd any) string {
	switch c := cmd.(type) {
	case string:
		return c
	case []string:
		return strings.Join(c, " ")
	case []any:
		parts := make([]string, 0, len(c))
		for _, a := range c {
			v, _ := a.(string)
			parts = append(parts, v)
		}
		return strings.Join(parts, " ")
	}
	return ""
}

// commandName is the name of the program a command runs, for the controller's log: its base name alone, never its
// path, arguments or environment, and only a plain name of at most commandNameMax characters of [A-Za-z0-9._+-]
// ("" otherwise, never a part of one). A shell's script (`sh -c`, `bash -l -c`, a command string) names the first
// program of its last command (`cd app && npx expo start` is npx), and only a simple script is named: plain words,
// NAME=value assignments, redirections and ; && || & |, with no quote, escape, expansion, substitution, group or glob.
func commandName(cmd any) string {
	var argv []string
	switch c := cmd.(type) {
	case string:
		return scriptName(c)
	case []string:
		argv = c
	case []any:
		for _, a := range c {
			v, _ := a.(string)
			argv = append(argv, v)
		}
	}
	if len(argv) == 0 {
		return ""
	}
	if isShell(argv[0]) {
		if script, ok := shellScript(argv[1:]); ok {
			return scriptName(script)
		}
	}
	return programName(argv[0])
}

// programName is a program's base name when that is a plain name of at most commandNameMax characters, else "".
func programName(prog string) string {
	base := prog[strings.LastIndexByte(prog, '/')+1:]
	if base == "" || len(base) > commandNameMax {
		return ""
	}
	for _, r := range base {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '+' || r == '-') {
			return ""
		}
	}
	return base
}

// simpleScript says a script holds only what a simple one may: plain words, assignments, redirections and operators.
func simpleScript(script string) bool {
	for _, r := range script {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(" \t\n_./:=,@%+-;&|<>", r)) {
			return false
		}
	}
	return true
}

// shellScript is the script a shell's arguments give it with -c: the first operand after its options, when an option
// cluster holds c. Options come only before the first operand (`bash run.sh -c x` runs run.sh).
func shellScript(args []string) (string, bool) {
	c := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--" || a == "-":
			if c && i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		case a == "-o" || a == "+o" || a == "-O" || a == "+O" || a == "--rcfile" || a == "--init-file":
			i++ // an option that takes an argument
		case strings.HasPrefix(a, "--"):
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			if a[0] == '-' && strings.ContainsRune(a[1:], 'c') {
				c = true
			}
			if strings.ContainsAny(a[1:], "oO") {
				i++ // a cluster with -o or -O takes its option's name next (-ceo pipefail)
			}
		default:
			return a, c
		}
	}
	return "", false
}

// isShell says a program is a shell that runs a script given with -c.
func isShell(prog string) bool {
	switch prog[strings.LastIndexByte(prog, '/')+1:] {
	case "sh", "bash", "dash", "zsh", "ash", "ksh":
		return true
	}
	return false
}

// shTok is one token of a shell script: an operator between commands (;, &&, ||, & or |; a newline is ;) or a word,
// its text without quotes. A plain word had no quote, backslash or expansion ($, `): it is what it looks like. bare is
// how many bytes of the text came before the first quote, backslash or expansion.
type shTok struct {
	text      string
	op, plain bool
	bare      int
}

// scriptName is the first program of a simple shell script's last command ("" for any other script).
func scriptName(script string) string {
	// A here-document's body is lines of text, not commands: a script with one is not named.
	if !simpleScript(script) || strings.Contains(script, "<<") {
		return ""
	}
	toks := shellTokens(script)
	isList := func(t shTok) bool { return t.op && t.text != "|" }
	// The last command of the list: after its last ;, &&, || or &, ignoring an ending one (`npm run dev &`).
	end := len(toks)
	for end > 0 && isList(toks[end-1]) {
		end--
	}
	start := end
	for start > 0 && !isList(toks[start-1]) {
		start--
	}
	wrapped, target := false, false
	for _, t := range toks[start:end] {
		if t.op {
			break // a pipe: a pipeline is named by its first program
		}
		w := strings.TrimLeft(t.text, "({!")
		redirect := strings.TrimLeft(w, "0123456789&")
		switch {
		case target:
			target = false // a redirection's file
		case strings.HasPrefix(redirect, ">") || strings.HasPrefix(redirect, "<"):
			// a redirection; one without its file (`> log`) takes the next word
			target = strings.Trim(redirect, "<>&|") == ""
		case w == "":
		case isAssignment(w) && strings.IndexByte(t.text, '=') < t.bare:
			// an environment assignment (NAME=value, its name unquoted): never reported
		case !t.plain:
			return "" // a quoted, escaped or expanded program is not named
		case wrapped && strings.HasPrefix(w, "-"):
			return "" // a wrapper's flag may take a value (env -u NAME, sudo -u user): the program is not known
		case wrapped && isNumberish(w):
			// a wrapper's duration (timeout 30)
		case isWrapper(w):
			wrapped = true
		default:
			return programName(w)
		}
	}
	return ""
}

// shellTokens splits a script into words and the operators between commands. Quotes and backslashes keep what they
// hold in one word. It is enough to name a program, never to run one.
func shellTokens(s string) []shTok {
	var toks []shTok
	var w strings.Builder
	inWord, plain, single, double := false, true, false, false
	bare := 0
	quoted := func() {
		if plain {
			plain, bare = false, w.Len()
		}
	}
	word := func() {
		if inWord {
			if plain {
				bare = w.Len()
			}
			toks = append(toks, shTok{text: w.String(), plain: plain, bare: bare})
		}
		w.Reset()
		inWord, plain = false, true
	}
	op := func(text string) {
		word()
		toks = append(toks, shTok{text: text, op: true})
	}
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case single:
			if r == '\'' {
				single = false
			} else {
				w.WriteRune(r)
			}
		case double:
			switch {
			case r == '"':
				double = false
			case r == '\\' && i+1 < len(rs):
				i++
				w.WriteRune(rs[i])
			default:
				w.WriteRune(r)
			}
		case r == '\'':
			quoted()
			single, inWord = true, true
		case r == '"':
			quoted()
			double, inWord = true, true
		case r == '\\' && i+1 < len(rs):
			quoted()
			i++
			w.WriteRune(rs[i])
			inWord = true
		case r == ' ' || r == '\t':
			word()
		case r == '\n' || r == ';':
			op(";")
		case r == '&' && (i > 0 && (rs[i-1] == '>' || rs[i-1] == '<') || i+1 < len(rs) && rs[i+1] == '>'):
			w.WriteRune(r) // a redirection: 2>&1, &>file
			inWord = true
		case r == '&' || r == '|':
			text := string(r)
			if i+1 < len(rs) && rs[i+1] == r {
				text += text
				i++
			}
			op(text)
		default:
			if r == '$' || r == '`' {
				quoted()
			}
			w.WriteRune(r)
			inWord = true
		}
	}
	word()
	return toks
}

// isAssignment says a word sets an environment variable (NAME=value).
func isAssignment(w string) bool {
	name, _, ok := strings.Cut(w, "=")
	if !ok || name == "" {
		return false
	}
	for i, r := range name {
		if !(r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || i > 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// isWrapper says a word runs the program after it.
func isWrapper(w string) bool {
	switch w {
	case "exec", "nohup", "env", "sudo", "time", "nice", "setsid", "command", "stdbuf", "timeout", "ionice", "builtin":
		return true
	}
	return false
}

// isNumberish says a word is a number or a duration (30, 1.5, 10s).
func isNumberish(w string) bool {
	return w != "" && w[0] >= '0' && w[0] <= '9' && strings.Trim(w, "0123456789.smhd") == ""
}
