package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

const (
	e2bUserFile          = "/etc/e2b/user"
	e2bWorkdirFile       = "/etc/e2b/user-workdir"
	e2bStartHookFile     = "/etc/e2b/start"
	e2bGoldenStartedFile = "/run/e2b-golden-started"
	e2bEnvHelperFile     = "/usr/local/bin/e2b-envs.py"
	passwdFile           = "/etc/passwd"

	// maxPasswdBytes caps /etc/passwd reads inside odr-guest.
	maxPasswdBytes = 4 * 1024 * 1024
	// maxPongLineBytes keeps the marshaled pong Event well under vm.ping's 4 KiB bufio.Reader.ReadSlice limit
	// even after JSON escaping (<, >, &, control chars) and envelope fields.
	maxPongLineBytes = 2048
)

// readE2bMeta inspects a team template's immutable E2B markers once during golden boot, matching the controller's
// PROBE script (src/frontdoors/e2b/control.ts). root is "/" in production (or a temp dir in unit tests).
func readE2bMeta(root string) *protocol.E2bMeta {
	p := func(rel string) string {
		if root == "" {
			return rel
		}
		return filepath.Join(root, strings.TrimPrefix(rel, "/"))
	}
	u, ok := readMarkerLine(p(e2bUserFile))
	if !ok {
		return &protocol.E2bMeta{ProbeError: true}
	}
	w, ok := readMarkerLine(p(e2bWorkdirFile))
	if !ok {
		return &protocol.E2bMeta{ProbeError: true}
	}
	meta := &protocol.E2bMeta{Workdir: w}
	if u != "" {
		if isASCIIUnsigned(u) {
			for len(u) > 1 && u[0] == '0' {
				u = u[1:]
			}
		}
		name, home, found, readOK := lookupPasswd(p(passwdFile), u)
		if !readOK {
			// Match PROBE: redirecting < /etc/passwd fails non-zero when /etc/passwd cannot be read.
			return &protocol.E2bMeta{ProbeError: true}
		}
		if found {
			meta.User = name
			meta.Home = home
		}
	}
	if st, err := os.Stat(p(e2bStartHookFile)); err == nil && st.Mode().Perm()&0o111 != 0 {
		if !st.Mode().IsRegular() {
			// A directory or special file with +x passes `[ -x /etc/e2b/start ]` in startCreated and fails exec:
			// delegate to startCreated so behavior matches.
			return &protocol.E2bMeta{ProbeError: true}
		}
		meta.HasStartHook = true
	}
	if _, err := os.Stat(p(e2bGoldenStartedFile)); err == nil {
		meta.StartReady = true
	}
	// Treat either a live target or a symlink at e2b-envs.py conservatively as having the env helper.
	if _, err := os.Stat(p(e2bEnvHelperFile)); err == nil {
		meta.HasEnvHelper = true
	} else if _, lerr := os.Lstat(p(e2bEnvHelperFile)); lerr == nil {
		meta.HasEnvHelper = true
	}
	// Guarantee the marshaled pong line always fits comfortably inside vm.ping's 4 KiB ReadSlice buffer.
	if b, err := json.Marshal(protocol.Event{Kind: "pong", Ready: true, E2bMeta: meta}); err != nil || len(b) > maxPongLineBytes {
		return &protocol.E2bMeta{ProbeError: true}
	}
	return meta
}

// readConfiguredE2bMeta inspects E2B markers for a configured host template image (such as code-interpreter-v1).
// Returns nil when no E2B markers or probe errors are present so non-E2B goldens (`default`, runner pool goldens)
// omit e2bMeta.
func readConfiguredE2bMeta(root string) *protocol.E2bMeta {
	meta := readE2bMeta(root)
	if *meta == (protocol.E2bMeta{}) {
		return nil
	}
	return meta
}

// readMarkerLine mirrors `[ -e f ] && [ -f f ] && IFS= read -r v < f`: missing file returns ("", true); an existing
// non-regular, unreadable, or oversized (>1024 B) file returns ("", false) so the controller falls back or refuses
// rather than inflating the guest pong line past ReadSlice's buffer.
func readMarkerLine(path string) (string, bool) {
	st, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", true
		}
		return "", false
	}
	if !st.Mode().IsRegular() || st.Size() > 1024 {
		return "", false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	line := string(b)
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	return line, true
}

func isASCIIUnsigned(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func lookupPasswd(path, want string) (name, home string, found, ok bool) {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxPasswdBytes {
		return "", "", false, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", false, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 6 {
			continue
		}
		if fields[0] == want || fields[2] == want {
			return fields[0], fields[5], true, true
		}
	}
	return "", "", false, true
}
