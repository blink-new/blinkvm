package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The last sandbox each terminal created or forked, so commands can leave the id out. Kept in state.json next to
// config.json, keyed by the parent process id (the shell), with a global fallback for wrappers that add a process.

type lastEntry struct {
	ID string `json:"id"`
	At int64  `json:"at"`
}

type stateFile struct {
	Last     lastEntry            `json:"last"`
	ByParent map[string]lastEntry `json:"byParent,omitempty"`
}

const stateMaxAge = 7 * 24 * time.Hour

func statePath() string { return filepath.Join(filepath.Dir(configPath()), "state.json") }

func parentKey() string {
	if s := os.Getenv("BLINK_SANDBOX_SESSION"); s != "" {
		return s
	}
	return strconv.Itoa(os.Getppid())
}

func loadState() stateFile {
	var s stateFile
	if b, err := os.ReadFile(statePath()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	if s.ByParent == nil {
		s.ByParent = map[string]lastEntry{}
	}
	return s
}

func saveState(s stateFile) error {
	p := statePath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	cutoff := time.Now().Add(-stateMaxAge).UnixMilli()
	for k, e := range s.ByParent {
		if e.At < cutoff {
			delete(s.ByParent, k)
		}
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := p + ".tmp" + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// rememberLast records id as this terminal's last sandbox. Failure to write is not worth failing the command.
func rememberLast(id string) {
	if id == "" {
		return
	}
	s := loadState()
	e := lastEntry{ID: id, At: time.Now().UnixMilli()}
	s.Last = e
	s.ByParent[parentKey()] = e
	_ = saveState(s)
}

// forgetLast drops id from the state after it is deleted.
func forgetLast(id string) {
	s := loadState()
	changed := false
	if s.Last.ID == id {
		s.Last = lastEntry{}
		changed = true
	}
	for k, e := range s.ByParent {
		if e.ID == id {
			delete(s.ByParent, k)
			changed = true
		}
	}
	if changed {
		_ = saveState(s)
	}
}

// lastID returns this terminal's last sandbox, else the last one created anywhere; here says which.
func lastID() (id string, here bool) {
	s := loadState()
	if e, ok := s.ByParent[parentKey()]; ok && e.ID != "" {
		return e.ID, true
	}
	if s.Last.ID != "" && s.Last.At >= time.Now().Add(-stateMaxAge).UnixMilli() {
		return s.Last.ID, false
	}
	return "", false
}

func isID(s string) bool { return strings.HasPrefix(s, "sbx_") || s == "@last" }

// takeID splits an optional leading id off the positionals. With no id (or `@last`) it uses the last sandbox this
// terminal created and says so on stderr.
func takeID(pos []string) (string, []string, error) {
	if len(pos) > 0 && strings.HasPrefix(pos[0], "sbx_") {
		return pos[0], pos[1:], nil
	}
	if len(pos) > 0 && pos[0] == "@last" {
		pos = pos[1:]
	}
	id, here := lastID()
	if id == "" {
		return "", nil, withFix(usageErr("no sandbox id given and none created from this terminal"),
			"pass an id (`"+cliName+" ls`), or create one with `"+cliName+" create`")
	}
	where := "last created here"
	if !here {
		where = "last created"
	}
	fmt.Fprintf(os.Stderr, "using %s (%s)\n", id, where)
	return id, pos, nil
}
