package guest

import (
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type cpuSample struct {
	mu    sync.Mutex
	at    time.Time
	usecs uint64
}

func readUint(path string) (uint64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return v, err == nil
}

// cgroupCPU returns the CPU time the sandbox's cgroup has used, in microseconds (cgroup v2).
func cgroupCPU() (uint64, bool) {
	b, err := os.ReadFile("/sys/fs/cgroup/cpu.stat")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "usage_usec "); ok {
			n, err := strconv.ParseUint(v, 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

// Metrics returns CPU, memory, disk and process counts for the sandbox.
func (s *Server) Metrics() map[string]any {
	m := map[string]any{"uptimeMs": time.Since(s.started).Milliseconds()}
	if u, ok := cgroupCPU(); ok {
		s.cpu.mu.Lock()
		now := time.Now()
		if !s.cpu.at.IsZero() && u >= s.cpu.usecs {
			elapsed := now.Sub(s.cpu.at).Microseconds()
			if elapsed > 0 {
				m["cpuPercent"] = float64(u-s.cpu.usecs) / float64(elapsed) * 100
			}
		}
		s.cpu.at, s.cpu.usecs = now, u
		s.cpu.mu.Unlock()
		m["cpuSeconds"] = float64(u) / 1e6
	}
	if v, ok := readUint("/sys/fs/cgroup/memory.current"); ok {
		m["memoryBytes"] = v
	}
	if v, ok := readUint("/sys/fs/cgroup/memory.max"); ok {
		m["memoryLimitBytes"] = v
	}
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		m["diskTotalBytes"] = st.Blocks * uint64(st.Bsize)
		m["diskUsedBytes"] = (st.Blocks - st.Bfree) * uint64(st.Bsize)
	}
	if n := runtimeCPUs(); n > 0 {
		m["cpus"] = n
	}
	m["processes"] = len(systemProcs(nil))
	return m
}

func runtimeCPUs() int {
	b, err := os.ReadFile("/sys/fs/cgroup/cpu.max")
	if err == nil {
		f := strings.Fields(string(b))
		if len(f) == 2 && f[0] != "max" {
			q, _ := strconv.ParseFloat(f[0], 64)
			p, _ := strconv.ParseFloat(f[1], 64)
			if p > 0 {
				return int(q/p + 0.5)
			}
		}
	}
	return numCPU()
}

func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.Metrics())
}

// systemProcs lists every process in the sandbox from /proc, merged with what the API knows about the ones it started.
// Where /proc is missing (tests on macOS) it returns only the managed ones.
func systemProcs(managed map[int]map[string]any) []map[string]any {
	self := os.Getpid()
	out := []map[string]any{}
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		for _, m := range managed {
			out = append(out, m)
		}
		return out
	}
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil || pid == self {
			continue
		}
		if m, ok := managed[pid]; ok {
			out = append(out, m)
			delete(managed, pid)
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", d.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue // kernel threads and processes that just exited
		}
		args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		// The init that reaps zombies (docker --init, or odr-sandboxd init) is plumbing, not the user's.
		if pid == 1 && (strings.HasSuffix(args[0], "init") || (len(args) > 1 && args[1] == "init")) {
			continue
		}
		p := map[string]any{"pid": pid, "cmd": args, "running": true, "managed": false}
		if stat, err := os.ReadFile(filepath.Join("/proc", d.Name(), "stat")); err == nil {
			s := string(stat)
			if i := strings.LastIndexByte(s, ')'); i > 0 && i+4 < len(s) {
				f := strings.Fields(s[i+2:])
				if len(f) > 1 {
					p["state"] = f[0]
					if ppid, err := strconv.Atoi(f[1]); err == nil {
						p["ppid"] = ppid
					}
				}
			}
		}
		out = append(out, p)
	}
	for _, m := range managed {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["pid"].(int) < out[j]["pid"].(int) })
	return out
}
