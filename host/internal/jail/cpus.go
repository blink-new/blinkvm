package jail

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ParseCPUList reads a kernel cpulist ("0-3,8,10-11") into CPU numbers, sorted and without repeats.
func ParseCPUList(s string) ([]int, error) {
	seen := map[int]bool{}
	for _, part := range strings.Split(strings.TrimSpace(s), ",") {
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil || a < 0 {
			return nil, fmt.Errorf("cpulist %q: bad CPU %q", s, lo)
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil || b < a {
				return nil, fmt.Errorf("cpulist %q: bad range %q", s, part)
			}
		}
		for c := a; c <= b; c++ {
			seen[c] = true
		}
	}
	out := make([]int, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Ints(out)
	return out, nil
}

// FormatCPUList writes CPU numbers as a kernel cpulist, runs joined ("0-3,8").
func FormatCPUList(cpus []int) string {
	var parts []string
	for i := 0; i < len(cpus); {
		j := i
		for j+1 < len(cpus) && cpus[j+1] == cpus[j]+1 {
			j++
		}
		if j > i {
			parts = append(parts, fmt.Sprintf("%d-%d", cpus[i], cpus[j]))
		} else {
			parts = append(parts, strconv.Itoa(cpus[i]))
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

// CPUsWithout is the host's online CPUs less reserved (a cpulist), as a cpulist. It refuses a reservation that names
// a CPU the host does not have or leaves no CPU for VMs.
func CPUsWithout(reserved string) (string, error) {
	b, err := os.ReadFile("/sys/devices/system/cpu/online")
	if err != nil {
		return "", err
	}
	return cpusWithout(string(b), reserved)
}

func cpusWithout(online, reserved string) (string, error) {
	all, err := ParseCPUList(online)
	if err != nil {
		return "", err
	}
	res, err := ParseCPUList(reserved)
	if err != nil {
		return "", err
	}
	have := map[int]bool{}
	for _, c := range all {
		have[c] = true
	}
	for _, c := range res {
		if !have[c] {
			return "", fmt.Errorf("reserved CPU %d is not online (%s)", c, strings.TrimSpace(online))
		}
		delete(have, c)
	}
	var left []int
	for _, c := range all {
		if have[c] {
			left = append(left, c)
		}
	}
	if len(left) == 0 || len(res) == 0 {
		return "", fmt.Errorf("reserving %q leaves %d of %d CPUs for VMs", reserved, len(left), len(all))
	}
	return FormatCPUList(left), nil
}

// OnlineCPUs is the host's online CPUs.
func OnlineCPUs() ([]int, error) {
	b, err := os.ReadFile("/sys/devices/system/cpu/online")
	if err != nil {
		return nil, err
	}
	return ParseCPUList(string(b))
}

// PhysicalCores returns the number of distinct physical CPU cores across cpulist (or all online CPUs when cpulist is
// empty). Sibling hyperthreads of the same core count once, so active-vCPU admission caps running work at physical
// cores rather than SMT thread count.
func PhysicalCores(cpulist string) (int, error) {
	return physicalCores("/sys", cpulist)
}

func physicalCores(sysfs, cpulist string) (int, error) {
	if strings.TrimSpace(cpulist) == "" {
		b, err := os.ReadFile(sysfs + "/devices/system/cpu/online")
		if err != nil {
			return 0, err
		}
		cpulist = string(b)
	}
	cpus, err := ParseCPUList(cpulist)
	if err != nil {
		return 0, err
	}
	if len(cpus) == 0 {
		return 0, fmt.Errorf("no CPUs in %q", cpulist)
	}
	cores := map[string]struct{}{}
	for _, c := range cpus {
		top := fmt.Sprintf("%s/devices/system/cpu/cpu%d/topology", sysfs, c)
		// Prefer thread_siblings_list / core_cpus_list: uniquely identifies a physical core across sockets, dies, and
		// virtualized kernels where core_id can repeat across dies or read -1.
		matched := false
		for _, name := range []string{"thread_siblings_list", "core_cpus_list"} {
			if sibBytes, err := os.ReadFile(top + "/" + name); err == nil {
				if sib, err := ParseCPUList(string(sibBytes)); err == nil && len(sib) > 0 {
					cores["sib:"+strconv.Itoa(sib[0])] = struct{}{}
					matched = true
					break
				}
			}
		}
		if matched {
			continue
		}
		if coreBytes, err := os.ReadFile(top + "/core_id"); err == nil {
			if cid, err := strconv.Atoi(strings.TrimSpace(string(coreBytes))); err == nil && cid >= 0 {
				pkg := "0"
				if pkgBytes, err := os.ReadFile(top + "/physical_package_id"); err == nil {
					pkg = strings.TrimSpace(string(pkgBytes))
				}
				die := "0"
				if dieBytes, err := os.ReadFile(top + "/die_id"); err == nil {
					die = strings.TrimSpace(string(dieBytes))
				}
				cores[pkg+":"+die+":"+strconv.Itoa(cid)] = struct{}{}
				continue
			}
		}
		cores["cpu:"+strconv.Itoa(c)] = struct{}{}
	}
	return len(cores), nil
}

// DefaultReservedCPUs is the reservation a jailed host makes when its config names none: the whole lowest-numbered
// core, both its threads where it has two (x86-64 with SMT), its one CPU where it has one (arm64). No VM runs there.
// Measured on an m8id.2xlarge with every job CPU busy: a ready clone's first command at 24.6–28.7 ms p99 against
// 62–73 ms with no reservation, and three launches at once at 656–769 ms p99 against 1.4–2.1 s.
func DefaultReservedCPUs() (string, error) { return defaultReserved("/sys") }

func defaultReserved(sysfs string) (string, error) {
	b, err := os.ReadFile(sysfs + "/devices/system/cpu/online")
	if err != nil {
		return "", err
	}
	online, err := ParseCPUList(string(b))
	if err != nil || len(online) == 0 {
		return "", fmt.Errorf("online CPUs %q: %v", strings.TrimSpace(string(b)), err)
	}
	first := online[0]
	sib, err := os.ReadFile(fmt.Sprintf("%s/devices/system/cpu/cpu%d/topology/thread_siblings_list", sysfs, first))
	if err != nil {
		return strconv.Itoa(first), nil // no topology: the CPU alone
	}
	cpus, err := ParseCPUList(string(sib))
	if err != nil || len(cpus) == 0 {
		return strconv.Itoa(first), nil
	}
	return FormatCPUList(cpus), nil
}

// ResolveReservedCPUs turns a jailed host's reservedCpus setting into the CPUs to reserve: "" takes the default
// (DefaultReservedCPUs), "none" reserves nothing, anything else is a cpulist that must leave CPUs for VMs.
func ResolveReservedCPUs(setting string) (string, error) {
	switch strings.TrimSpace(setting) {
	case "none":
		return "", nil
	case "":
		d, err := DefaultReservedCPUs()
		if err != nil {
			return "", err
		}
		setting = d
	}
	if _, err := CPUsWithout(setting); err != nil {
		return "", err
	}
	return setting, nil
}

// SiblingThreads reports whether the host has, or could bring online, sibling threads (SMT): two CPUs that are threads
// of one core, which is what core scheduling exists for. It decides from what the host could run, not only from what
// is online now, since a sibling taken offline (soft nosmt, or one CPU offline) can be brought back by root later:
//   - smt/control reads notsupported or forceoff: no sibling threads, now or later;
//   - smt/control reads anything else (on, off): sibling threads;
//   - no smt/control (an arm64 kernel without HOTPLUG_SMT): none only when every possible CPU is online, smt/active (if
//     there) is 0, and every CPU's thread_siblings_list names that CPU alone.
//
// why says what decided it. A host whose topology cannot be read returns an error; callers treat that as having
// sibling threads.
func SiblingThreads() (smt bool, why string, err error) { return siblingThreads("/sys") }

func siblingThreads(sysfs string) (bool, string, error) {
	cpu := sysfs + "/devices/system/cpu"
	if b, err := os.ReadFile(cpu + "/smt/control"); err == nil {
		switch v := strings.TrimSpace(string(b)); v {
		case "notsupported", "forceoff":
			return false, fmt.Sprintf("the host has no sibling threads (smt/control = %s)", v), nil
		default:
			return true, fmt.Sprintf("the host has sibling threads, or can bring them online (smt/control = %s)", v), nil
		}
	} else if !os.IsNotExist(err) {
		return false, "", fmt.Errorf("smt/control: %w", err)
	}
	if b, err := os.ReadFile(cpu + "/smt/active"); err == nil {
		if v := strings.TrimSpace(string(b)); v != "0" {
			return true, fmt.Sprintf("the host has sibling threads (smt/active = %s)", v), nil
		}
	} else if !os.IsNotExist(err) {
		return false, "", fmt.Errorf("smt/active: %w", err)
	}
	list := func(name string) ([]int, error) {
		b, err := os.ReadFile(cpu + "/" + name)
		if err != nil {
			return nil, err
		}
		l, err := ParseCPUList(string(b))
		if err == nil && len(l) == 0 {
			err = fmt.Errorf("no CPUs in %s (%q)", name, strings.TrimSpace(string(b)))
		}
		return l, err
	}
	online, err := list("online")
	if err != nil {
		return false, "", err
	}
	possible, err := list("possible")
	if err != nil {
		return false, "", err
	}
	if FormatCPUList(possible) != FormatCPUList(online) {
		return true, fmt.Sprintf("the host could bring more CPUs online (possible %s, online %s), and one could be a sibling thread",
			FormatCPUList(possible), FormatCPUList(online)), nil
	}
	for _, c := range online {
		s, err := os.ReadFile(fmt.Sprintf("%s/cpu%d/topology/thread_siblings_list", cpu, c))
		if err != nil {
			return false, "", fmt.Errorf("cpu%d's sibling threads: %w", c, err)
		}
		sib, err := ParseCPUList(string(s))
		if err != nil || len(sib) == 0 {
			return false, "", fmt.Errorf("cpu%d's sibling threads %q: %v", c, strings.TrimSpace(string(s)), err)
		}
		if len(sib) > 1 {
			return true, fmt.Sprintf("the host has sibling threads (cpu%d shares its core with %s)", c, FormatCPUList(sib)), nil
		}
	}
	return false, fmt.Sprintf("the host has no sibling threads (no smt/control; all %d possible CPUs online, each a whole core)", len(online)), nil
}

// SiblingThreadsStillOff checks, before a jailed VM starts on a host that found no sibling threads, that none came
// online since: smt/active, when the kernel has it, still reads 0. An error refuses the VM.
func SiblingThreadsStillOff() error { return siblingThreadsStillOff("/sys") }

func siblingThreadsStillOff(sysfs string) error {
	b, err := os.ReadFile(sysfs + "/devices/system/cpu/smt/active")
	if os.IsNotExist(err) {
		return nil // no SMT hotplug: the start-time check covered every possible CPU
	}
	if err != nil {
		return fmt.Errorf("smt/active: %w", err)
	}
	if v := strings.TrimSpace(string(b)); v != "0" {
		return fmt.Errorf("sibling threads came online after the daemon started (smt/active = %s) and this host has no "+
			"core-scheduling cookies: two trust domains could share a core; restart the daemon", v)
	}
	return nil
}
