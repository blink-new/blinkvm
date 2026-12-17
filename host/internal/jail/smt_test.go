package jail

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// host is a fake /sys topology: control and active are smt/control and smt/active ("" leaves the file out, and both
// out leaves no smt/ directory), possible and online the CPU lists, siblings(cpu) each online CPU's
// thread_siblings_list ("" leaves it out).
type host struct {
	control, active  string
	possible, online []int
	siblings         func(cpu int) string
}

func (h host) sysfs(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "devices/system/cpu")
	write := func(rel, v string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("online", FormatCPUList(h.online))
	possible := h.possible
	if possible == nil {
		possible = h.online
	}
	write("possible", FormatCPUList(possible))
	if h.control != "" {
		write("smt/control", h.control)
	}
	if h.active != "" {
		write("smt/active", h.active)
	}
	for _, c := range h.online {
		if s := h.siblings(c); s != "" {
			write(fmt.Sprintf("cpu%d/topology/thread_siblings_list", c), s)
		}
	}
	return root
}

func cpus(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

func alone(c int) string { return fmt.Sprint(c) }

// x86 threads n and n+4 of an 8-thread host.
func pairs(c int) string { return fmt.Sprintf("%d,%d", c%4, c%4+4) }

// Graviton (c8g.metal-24xl) on a kernel without SMT hotplug: no smt/ directory, every possible CPU online and alone.
func graviton(t *testing.T) string { return host{online: cpus(96), siblings: alone}.sysfs(t) }

// An x86-64 host with SMT on (m8id.2xlarge).
func smtHost(t *testing.T) string {
	return host{control: "on", active: "1", online: cpus(8), siblings: pairs}.sysfs(t)
}

func TestSiblingThreadsDecidesFromWhatTheHostCouldRun(t *testing.T) {
	for _, c := range []struct {
		name    string
		h       host
		smt     bool
		wantErr bool
	}{
		// Hosts with no sibling threads, now or later.
		{"Graviton: no smt/ directory, every possible CPU online and alone", host{online: cpus(96), siblings: alone}, false, false},
		{"smt/control notsupported", host{control: "notsupported", active: "0", online: cpus(64), siblings: alone}, false, false},
		{"smt/control forceoff (nosmt=force)", host{control: "forceoff", active: "0", online: cpus(4), siblings: alone}, false, false},
		// Hosts that have sibling threads, or can bring them online.
		{"x86-64 with SMT on", host{control: "on", active: "1", online: cpus(8), siblings: pairs}, true, false},
		// Soft nosmt: the siblings are offline, so what is online looks like whole cores, but root can turn them on.
		{"smt/control off, siblings offline", host{control: "off", active: "0", possible: cpus(8), online: cpus(4), siblings: alone}, true, false},
		{"no smt/ directory, a possible CPU offline", host{possible: cpus(8), online: cpus(4), siblings: alone}, true, false},
		{"no smt/control, smt/active 1", host{active: "1", online: cpus(8), siblings: pairs}, true, false},
		{"no smt/control, a sibling list names two CPUs", host{online: cpus(8), siblings: pairs}, true, false},
		// A topology that cannot be read is an error (callers count it as sibling threads).
		{"one CPU's siblings unreadable", host{online: cpus(4), siblings: func(c int) string {
			if c == 3 {
				return ""
			}
			return alone(c)
		}}, false, true},
	} {
		smt, why, err := siblingThreads(c.h.sysfs(t))
		if (err != nil) != c.wantErr || (err == nil && smt != c.smt) {
			t.Errorf("%s: smt %v (%s), err %v", c.name, smt, why, err)
		}
	}
	if _, _, err := siblingThreads(t.TempDir()); err == nil {
		t.Error("an empty /sys read as a topology")
	}
}

// A host that found no sibling threads at start refuses the next VM once smt/active turns on.
func TestSiblingThreadsTurningOnAfterStartRefusesTheNextVM(t *testing.T) {
	h := host{control: "notsupported", active: "0", online: cpus(4), siblings: alone}
	sysfs := h.sysfs(t)
	if smt, why, err := siblingThreads(sysfs); err != nil || smt {
		t.Fatalf("at start: smt %v (%s) %v", smt, why, err)
	}
	if err := siblingThreadsStillOff(sysfs); err != nil {
		t.Fatalf("before any change: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sysfs, "devices/system/cpu/smt/active"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := siblingThreadsStillOff(sysfs); err == nil {
		t.Fatal("smt/active turned on and the next VM would still start without cookies")
	}
	// A kernel without SMT hotplug has no smt/active: the start-time check covered every possible CPU.
	if err := siblingThreadsStillOff(graviton(t)); err != nil {
		t.Fatalf("Graviton: %v", err)
	}
}

// The reservation follows the topology: one CPU on a host without sibling threads, both threads of a core with them.
func TestTheReservedCoreIsOneCPUWithoutSiblingThreads(t *testing.T) {
	got, err := defaultReserved(graviton(t))
	if err != nil || got != "0" {
		t.Fatalf("Graviton reserves %q %v, want 0", got, err)
	}
	if left, err := cpusWithout("0-95", got); err != nil || left != "1-95" {
		t.Fatalf("Graviton leaves %q %v for jobs, want 1-95", left, err)
	}
	if got, err := defaultReserved(smtHost(t)); err != nil || got != "0,4" {
		t.Fatalf("an SMT host reserves %q %v, want 0,4", got, err)
	}
}
