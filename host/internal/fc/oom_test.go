//go:build linux

package fc

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// A VMM starts as the kernel's first choice under memory pressure, whatever the daemon's own kill preference: a runner
// VM keeps it, and the sandbox manager lowers a sandbox's from there.
func TestAVMMStartsAsTheKernelsFirstChoice(t *testing.T) {
	cmd := exec.Command("sleep", "10")
	if err := cmd.Start(); err != nil {
		t.Skip("no sleep")
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	setStartOOM(cmd.Process.Pid)
	b, err := os.ReadFile("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/oom_score_adj")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(b)); got != strconv.Itoa(StartOOMScore) {
		t.Fatalf("a new VMM's oom_score_adj is %s, want %d", got, StartOOMScore)
	}
}
