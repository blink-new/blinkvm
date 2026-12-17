package sbx

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// A wake names its VM's process beside the checkpoint (wakeName), so a daemon that restarts can tell a VM that
// outlived it (a VMM in its own session and cgroup survives the daemon) from one that is gone.

// wakeInfo is a VM process: its pid, its start time (/proc/<pid>/stat field 22) and the host's boot, so a pid the
// kernel gave to another process, or a reboot, reads as gone.
type wakeInfo struct {
	PID   int    `json:"pid"`
	Start uint64 `json:"start"`
	Boot  string `json:"boot"`
}

// vmmNamer is a clone that can name its VM's process.
type vmmNamer interface {
	VMMProcess() (pid int, ok bool)
}

// writeWake names the clone's VM process beside its checkpoint, flushed. A clone that cannot name it writes pid 0,
// and a restart during its wake quarantines the checkpoint instead of guessing.
func writeWake(dir string, c Clone) error {
	if err := writeWakeUnsynced(dir, c); err != nil {
		return err
	}
	return syncDir(dir)
}

// writeWakeUnsynced writes and fsyncs wake.json without syncing dir; callers must immediately follow with their
// same-directory metadata operation and syncDir(dir) before running the VM or promoting the checkpoint.
func writeWakeUnsynced(dir string, c Clone) error {
	var w wakeInfo
	if n, ok := c.(vmmNamer); ok {
		if pid, ok := n.VMMProcess(); ok {
			if start, err := procStart(pid); err == nil {
				w = wakeInfo{PID: pid, Start: start, Boot: bootID()}
			}
		}
	}
	b, _ := json.Marshal(w)
	return writeSynced(filepath.Join(dir, wakeName), b)
}

const (
	vmmGone = iota
	vmmAlive
	vmmUnknown
)

// vmmState says whether the VM a checkpoint's wakeName names still runs.
func vmmState(dir string) int {
	b, err := os.ReadFile(filepath.Join(dir, wakeName))
	if err != nil {
		return vmmUnknown
	}
	var w wakeInfo
	if json.Unmarshal(b, &w) != nil || w.PID <= 0 || w.Boot == "" {
		return vmmUnknown
	}
	boot := bootID()
	if boot == "" {
		return vmmUnknown
	}
	if boot != w.Boot {
		return vmmGone // the host restarted: every VM ended
	}
	start, err := procStart(w.PID)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return vmmGone
	case err != nil:
		return vmmUnknown
	case start != w.Start:
		return vmmGone // the pid is another process now
	}
	return vmmAlive
}

// stopVMM kills the VM a checkpoint's wakeName names and waits up to 5 s for it to go; it reports whether it went.
func stopVMM(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, wakeName))
	if err != nil {
		return false
	}
	var w wakeInfo
	if json.Unmarshal(b, &w) != nil || w.PID <= 0 {
		return false
	}
	if err := killProc(w.PID, w.Start); err != nil {
		log.Printf("stopping the VM %s names (pid %d): %v", wakeName, w.PID, err)
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if vmmState(dir) == vmmGone {
			return true
		}
	}
	return false
}

// Seams for tests: the host's boot, a process's start time, and a kill.
var (
	bootID = func() string {
		b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	procStart = func(pid int) (uint64, error) {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return 0, err
		}
		// The command name is in parentheses and may hold spaces: the fields after its closing one start at field 3.
		i := strings.LastIndexByte(string(b), ')')
		if i < 0 {
			return 0, errors.New("unreadable stat")
		}
		f := strings.Fields(string(b[i+1:]))
		if len(f) < 20 {
			return 0, errors.New("short stat")
		}
		if f[0] == "Z" || f[0] == "X" {
			return 0, fs.ErrNotExist // exited, not yet reaped
		}
		return strconv.ParseUint(f[19], 10, 64)
	}
	// killProc kills pid only while it is still the process that started at start (killVMM).
	killProc = killVMM
)
