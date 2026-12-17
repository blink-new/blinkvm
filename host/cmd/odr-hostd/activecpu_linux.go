//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
)

type cpuUsagePoint struct {
	at        time.Time
	usageUsec int64
}

// activeVCPUSampler measures active vCPUs consumed by running VMs over a short sliding window (default 5 s) by reading
// the VMs' parent cgroup cpu.stat (usage_usec), or /proc/stat total busy CPU time when unjailed.
type activeVCPUSampler struct {
	readUsec func() (int64, error)
	now      func() time.Time
	window   int

	mu      sync.Mutex
	samples []cpuUsagePoint
	active  float64
}

func newActiveVCPUSampler(cgroupDir string) *activeVCPUSampler {
	read := readProcStatBusyUsec
	if cgroupDir != "" {
		read = func() (int64, error) { return jail.CgroupCPUUsageUsec(cgroupDir) }
	}
	return &activeVCPUSampler{
		readUsec: read,
		now:      time.Now,
		window:   5,
	}
}

func (s *activeVCPUSampler) start(ctx context.Context) {
	s.sampleOnce()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.sampleOnce()
			}
		}
	}()
}

func (s *activeVCPUSampler) sampleOnce() {
	u, err := s.readUsec()
	if err != nil {
		return
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := len(s.samples); n > 0 && u < s.samples[n-1].usageUsec {
		// Counter reset (e.g. parent cgroup recreated): restart the window from this reading so recovery takes 1 tick.
		s.samples = []cpuUsagePoint{{at: now, usageUsec: u}}
		s.active = 0
		return
	}
	s.samples = append(s.samples, cpuUsagePoint{at: now, usageUsec: u})
	maxAge := time.Duration(s.window+2) * time.Second
	cut := 0
	for cut < len(s.samples)-1 && now.Sub(s.samples[cut].at) > maxAge {
		cut++
	}
	if cut > 0 {
		s.samples = s.samples[cut:]
	}
	if len(s.samples) > s.window+1 {
		s.samples = s.samples[len(s.samples)-(s.window+1):]
	}
	if len(s.samples) < 2 {
		return
	}
	first := s.samples[0]
	last := s.samples[len(s.samples)-1]
	dt := last.at.Sub(first.at).Microseconds()
	du := last.usageUsec - first.usageUsec
	if dt <= 0 || du <= 0 {
		s.active = 0
		return
	}
	active := float64(du) / float64(dt)
	// Decay promptly when VMs finish or go idle so an empty host never refuses creates for 5 s on a stale window.
	// Keep s.samples intact so a single quiet tick does not erase history if load immediately resumes.
	if len(s.samples) >= 3 {
		prev2 := s.samples[len(s.samples)-3]
		if dt2 := last.at.Sub(prev2.at).Microseconds(); dt2 > 0 {
			du2 := last.usageUsec - prev2.usageUsec
			if du2 <= 0 {
				active = 0
			} else if r2 := float64(du2) / float64(dt2); r2 < active {
				active = r2
			}
		}
	}
	prev1 := s.samples[len(s.samples)-2]
	if dt1 := last.at.Sub(prev1.at).Microseconds(); dt1 > 0 {
		du1 := last.usageUsec - prev1.usageUsec
		if du1 <= 0 {
			active = 0
		} else if r1 := float64(du1) / float64(dt1); r1 < 0.05 && r1 < active {
			active = r1
		}
	}
	s.active = active
}

func (s *activeVCPUSampler) ActiveVCPUs() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

// readProcStatBusyUsec converts /proc/stat aggregate non-idle jiffies (USER_HZ=100 on Linux) into busy CPU microseconds.
func readProcStatBusyUsec() (int64, error) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, err
	}
	return parseProcStatBusyUsec(string(b))
}

func parseProcStatBusyUsec(content string) (int64, error) {
	for _, line := range strings.Split(content, "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fs := strings.Fields(line)
		if len(fs) < 5 {
			break
		}
		// fields: user nice system idle iowait irq softirq steal
		var busy int64
		for i := 1; i < len(fs) && i <= 8; i++ {
			if i == 4 || i == 5 { // idle, iowait
				continue
			}
			v, err := strconv.ParseInt(fs[i], 10, 64)
			if err != nil {
				return 0, err
			}
			busy += v
		}
		return busy * 10_000, nil // 100 Hz -> 10,000 usec per tick
	}
	return 0, os.ErrNotExist
}

func hostPhysicalCores(reservedCPUs string) int {
	cpulist := ""
	if reservedCPUs != "" {
		if jobs, err := jail.CPUsWithout(reservedCPUs); err == nil {
			cpulist = jobs
		}
	}
	if n, err := jail.PhysicalCores(cpulist); err == nil && n > 0 {
		return n
	}
	return 0
}

func jailedParentCgroup(j jail.Config) string {
	if j.CgroupFS == "" {
		j.CgroupFS = "/sys/fs/cgroup"
	}
	if j.Cgroup == "" {
		j.Cgroup = "odr"
	}
	return filepath.Join(j.CgroupFS, j.Cgroup)
}
