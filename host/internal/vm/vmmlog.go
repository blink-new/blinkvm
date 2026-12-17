package vm

import (
	"bytes"
	"strings"
	"sync"
)

const (
	// vmmLogLines is how many of the VMM's error lines are kept; vmmLogLineMax cuts each.
	vmmLogLines   = 3
	vmmLogLineMax = 240
	// vmmLogPartialMax cuts a line that never ends, so the buffer never grows without bound.
	vmmLogPartialMax = 4096
)

// vmmLog takes everything a VMM prints and keeps only its last error lines (a vCPU's KVM_EXIT_FAIL_ENTRY and the
// like), so a VM that dies under a job is reported with why. The rest, the guest's serial console among it, is dropped.
type vmmLog struct {
	mu      sync.Mutex
	partial []byte
	lines   []string
}

func (l *vmmLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	data := append(append([]byte(nil), l.partial...), p...)
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		l.keep(data[:i])
		data = data[i+1:]
	}
	if len(data) > vmmLogPartialMax {
		data = data[len(data)-vmmLogPartialMax:]
	}
	l.partial = append(l.partial[:0], data...)
	return len(p), nil
}

// keep records the VMM's own error lines (its log format names the level as ":ERROR:") and any KVM exit it reports.
func (l *vmmLog) keep(line []byte) {
	if !bytes.Contains(line, []byte(":ERROR:")) && !bytes.Contains(line, []byte("KVM_EXIT")) {
		return
	}
	s := strings.TrimSpace(string(line))
	if len(s) > vmmLogLineMax {
		s = s[:vmmLogLineMax]
	}
	l.lines = append(l.lines, s)
	if len(l.lines) > vmmLogLines {
		l.lines = l.lines[len(l.lines)-vmmLogLines:]
	}
}

// last is the VMM's last error line ("" if none).
func (l *vmmLog) last() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.lines) == 0 {
		return ""
	}
	return l.lines[len(l.lines)-1]
}
