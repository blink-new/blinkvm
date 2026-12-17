//go:build linux

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/blink-new/blinkvm/host/internal/jail"
)

// Files a jailed VMM may hold, as paths inside its jail.
var jailAllowed = map[string]bool{
	"/dev/kvm": true, "/dev/net/tun": true, "/dev/urandom": true,
	"/rootfs.ext4": true, "/mem": true, "/vmstate": true,
}

// auditDescriptors checks every descriptor a VMM holds: none may be a directory (a directory descriptor from outside
// defeats chroot and pivot_root alike), and each must be a socket, pipe, event or KVM handle, /dev/null, or one of the
// files its jail places. It also checks the process's root and working directory.
func auditDescriptors(pid int, jailDir string) (bad []string, n int) {
	base := filepath.Join("/proc", strconv.Itoa(pid))
	if r, _ := os.Readlink(filepath.Join(base, "root")); r != jailDir {
		bad = append(bad, "root is "+r)
	}
	if c, _ := os.Readlink(filepath.Join(base, "cwd")); c != jailDir && !strings.HasPrefix(c, jailDir+"/") {
		bad = append(bad, "working directory is "+c)
	}
	// A unix socket accepted from a client in another namespace (the daemon's agent connection) belongs to the
	// client's namespace, so both the VMM's and the host's tables are read; both list only AF_UNIX sockets.
	unixInodes := map[string]bool{}
	for _, table := range []string{filepath.Join(base, "net", "unix"), "/proc/1/net/unix"} {
		b, err := os.ReadFile(table)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			if f := strings.Fields(line); len(f) >= 7 {
				unixInodes[f[6]] = true
			}
		}
	}
	fds, err := os.ReadDir(filepath.Join(base, "fd"))
	if err != nil {
		return append(bad, err.Error()), 0
	}
	for _, fd := range fds {
		p := filepath.Join(base, "fd", fd.Name())
		link, err := os.Readlink(p)
		if err != nil {
			continue // closed while we looked
		}
		n++
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			bad = append(bad, fmt.Sprintf("fd %s is a directory: %s", fd.Name(), link))
			continue
		}
		switch {
		case strings.HasPrefix(link, "socket:["):
			// Only unix sockets: a VMM in the host's network namespace must hold no IP or netlink socket.
			if inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]"); !unixInodes[inode] {
				bad = append(bad, fmt.Sprintf("fd %s is not a unix socket: %s", fd.Name(), link))
			}
		case strings.HasPrefix(link, "anon_inode:"), strings.HasPrefix(link, "pipe:"), link == "/dev/null":
		case strings.HasPrefix(link, jailDir+"/"):
			rel := strings.TrimPrefix(link, jailDir)
			if !jailAllowed[rel] && !strings.HasPrefix(rel, "/image/") {
				bad = append(bad, fmt.Sprintf("fd %s: %s", fd.Name(), link))
			}
		default:
			bad = append(bad, fmt.Sprintf("fd %s is outside the jail: %s", fd.Name(), link))
		}
	}
	return bad, n
}

// seccompRefusals checks, on every thread of pid, that the filter the VMM loaded refuses each escape call, for zero
// arguments and for all-ones arguments, with the host architecture's numbers, and allows the calls every VMM makes (so
// the check reads the filter's real rules). It returns the failures and a short summary.
func seccompRefusals(pid int) (bad []string, summary string) {
	tbl, ok := jail.SyscallsFor(runtime.GOARCH)
	if !ok {
		return []string{"no system-call table for " + runtime.GOARCH}, ""
	}
	threads, err := jail.ThreadFilters(pid)
	if err != nil {
		return []string{err.Error()}, ""
	}
	network := tbl.NetworkCalls()
	names := make([]string, 0, len(tbl.Escape))
	for name := range tbl.Escape {
		names = append(names, name)
	}
	sort.Strings(names)
	tids := make([]int, 0, len(threads))
	for tid := range threads {
		tids = append(tids, tid)
	}
	sort.Ints(tids)
	for _, tid := range tids {
		filters := threads[tid]
		comm, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "task", strconv.Itoa(tid), "comm"))
		who := fmt.Sprintf("%s/%d", strings.TrimSpace(string(comm)), tid)
		if len(filters) == 0 {
			bad = append(bad, who+": no seccomp filter")
			continue
		}
		for _, name := range names {
			for _, arg := range []uint64{0, ^uint64(0)} {
				d := jail.SeccompData{Nr: tbl.Escape[name], Arch: tbl.Arch}
				for i := range d.Args {
					d.Args[i] = arg
				}
				refused, rets, err := jail.EffectiveRefuses(filters, d)
				if err != nil || !refused {
					bad = append(bad, fmt.Sprintf("%s allows %s (args %#x): %#x %v", who, name, arg, rets, err))
				}
			}
		}
		// futex with FUTEX_WAKE_PRIVATE (129), the others on fd 1: one allowed call shows the filter reads this
		// architecture's numbers.
		var allows []string
		for name, nr := range tbl.Allowed {
			d := jail.SeccompData{Nr: nr, Arch: tbl.Arch, Args: [6]uint64{1, 129}}
			if refused, _, err := jail.EffectiveRefuses(filters, d); err == nil && !refused {
				allows = append(allows, name)
			}
		}
		if len(allows) == 0 {
			bad = append(bad, fmt.Sprintf("%s refuses every %s call tried (read, write, close, futex): the wrong table, or not the VMM's filter", who, tbl.Name))
		}
		for name, d := range network {
			refused, rets, err := jail.EffectiveRefuses(filters, d)
			if err != nil || !refused {
				bad = append(bad, fmt.Sprintf("%s allows %s: %#x %v", who, name, rets, err))
			}
		}
	}
	return bad, fmt.Sprintf("%s: %d threads, %d escape calls and %d network sockets each", tbl.Name, len(threads), len(names), len(network))
}

// seccompRefusalsApart runs seccompRefusals in a child process. A process that started the VMM waits on it, and that
// wait takes the ptrace stop the check needs, so the check must come from a process that is not the VMM's parent.
func seccompRefusalsApart(pid int) ([]string, string) {
	self, _ := os.Executable()
	out, err := exec.Command(self, "seccomp-check", strconv.Itoa(pid)).Output()
	var r struct {
		Bad     []string `json:"bad"`
		Summary string   `json:"summary"`
	}
	if err != nil || json.Unmarshal(out, &r) != nil {
		return []string{fmt.Sprintf("seccomp-check: %v %s", err, out)}, ""
	}
	return r.Bad, r.Summary
}

func cmdSeccompCheck(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: seccomp-check PID")
	}
	pid, err := strconv.Atoi(args[0])
	if err != nil {
		return err
	}
	bad, sum := seccompRefusals(pid)
	b, _ := json.Marshal(map[string]any{"bad": bad, "summary": sum})
	fmt.Println(string(b))
	return nil
}

// vmmVersion is the VMM binary's version line, recorded next to the seccomp check it was made against.
func vmmVersion(bin string) string {
	out, err := exec.Command(bin, "--version").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
}

// cmdAudit checks one running VMM: descriptors and seccomp. The integration gate runs it against the daemon's VMMs.
func cmdAudit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	pid := fs.Int("pid", 0, "VMM process")
	dir := fs.String("jail", "", "the VMM's jail directory")
	_ = fs.Parse(args)
	s := &suite{mode: "one running VMM"}
	bad, n := auditDescriptors(*pid, *dir)
	s.add("the VMM holds no directory and no file outside its allow-list", len(bad) == 0, "%d descriptors; %v", n, bad)
	bad, sum := seccompRefusals(*pid)
	s.add("the VMM's seccomp filter refuses every escape call on every thread", len(bad) == 0, "%s; %v", sum, bad)
	return s.report(hostLabel())
}

// hostAbstractSockets lists the abstract unix sockets listening in the host's namespace (names start with "@").
func hostAbstractSockets() []string {
	b, _ := os.ReadFile("/proc/1/net/unix")
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		// Num RefCount Protocol Flags Type St Inode Path; flags 00010000 is a listening socket.
		if len(f) >= 8 && strings.HasPrefix(f[7], "@") && f[3] == "00010000" && !seen[f[7]] {
			seen[f[7]] = true
			out = append(out, f[7])
		}
	}
	return out
}

// abstractReach tries every listening abstract socket of the host as uid:gid from inside a namespace ("" for the
// host's) and returns the ones it reached.
func abstractReach(ns string, uid, gid int, names []string) ([]string, error) {
	self, _ := os.Executable()
	args := append([]string{self, "probe-abstract", strconv.Itoa(uid), strconv.Itoa(gid)}, names...)
	if ns != "" {
		args = append([]string{"ip", "netns", "exec", ns}, args...)
	}
	out, err := exec.Command(args[0], args[1:]...).Output()
	if err != nil {
		return nil, fmt.Errorf("probe-abstract: %v", err)
	}
	var reached []string
	return reached, json.Unmarshal(out, &reached)
}

// namespaceInterfaces lists the interfaces of a named namespace.
func namespaceInterfaces(ns string) ([]string, error) {
	out, err := exec.Command("ip", "-n", ns, "-o", "link").Output()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 {
			names = append(names, strings.SplitN(strings.TrimSuffix(f[1], ":"), "@", 2)[0])
		}
	}
	return names, nil
}

// namespaceChecks: a VM process's namespace reaches no abstract unix socket of the host (with a control listener
// the same probe reaches from the host's namespace) and holds no interface but loopback, its taps and its uplink.
func namespaceChecks(s *suite, name string, uid, gid int, ns string) {
	control := fmt.Sprintf("@odr-isolation-control-%d", os.Getpid())
	if l, err := net.Listen("unix", control); err == nil {
		defer l.Close()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}
	names := hostAbstractSockets()
	fromHost, errH := abstractReach("", uid, gid, names)
	fromVM, errV := abstractReach(ns, uid, gid, names)
	s.add(name+"'s namespace reaches no abstract unix socket of the host", errH == nil && errV == nil && len(fromHost) > 0 && len(fromVM) == 0,
		"%d listening on the host; reached as the VM's user from the host's namespace: %d (control), from the VM's: %v %v %v",
		len(names), len(fromHost), fromVM, errH, errV)
	ifs, err := namespaceInterfaces(ns)
	var extra []string
	for _, i := range ifs {
		if i != "lo" && i != "uplink0" && !strings.HasPrefix(i, "odrt") {
			extra = append(extra, i)
		}
	}
	s.add(name+"'s namespace holds only loopback, its taps and its uplink", err == nil && len(extra) == 0, "%v; extra %v %v", ifs, extra, err)
}
