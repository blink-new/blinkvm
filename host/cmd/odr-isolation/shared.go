//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	vmnet "github.com/blink-new/blinkvm/host/internal/net"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// The shared-host test (architecture section 4.8): two teams' VMs on one host, restored through the daemon's own
// launch path with everything a host shared by teams turns on, then checked from inside each guest and from the host.

func (t *teamVM) reach(addr, port, extra string) (bool, string) {
	out, err := t.run(fmt.Sprintf("curl -s -o /dev/null -m 2 -w '%%{http_code}' %s http://%s:%s/ ; true", extra, addr, port))
	if err != nil {
		return true, "probe failed: " + err.Error()
	}
	code := strings.TrimSpace(out)
	if code == "000" {
		return false, code
	}
	if code == "" {
		return true, "no answer from the probe"
	}
	return true, code
}

// frames returns the physical frames a process maps, by frame number, skipping the kernel's own shared pages
// ([vdso], [vvar], [vsyscall]); each frame maps to the mapping it was found in.
func frames(pid int) (map[uint64]string, error) {
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	pm, err := os.Open(fmt.Sprintf("/proc/%d/pagemap", pid))
	if err != nil {
		return nil, err
	}
	defer pm.Close()
	out := map[uint64]string{}
	buf := make([]byte, 8*4096)
	for _, line := range strings.Split(string(maps), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		name := ""
		if len(f) >= 6 {
			name = f[5]
		}
		if name == "[vdso]" || name == "[vvar]" || name == "[vsyscall]" || name == "[vvar_vclock]" {
			continue
		}
		lo, hi, ok := strings.Cut(f[0], "-")
		if !ok {
			continue
		}
		start, _ := strconv.ParseUint(lo, 16, 64)
		end, _ := strconv.ParseUint(hi, 16, 64)
		for page := start / 4096; page < end/4096; {
			n := min(uint64(len(buf)/8), end/4096-page)
			if _, err := pm.ReadAt(buf[:n*8], int64(page*8)); err != nil {
				break
			}
			for i := uint64(0); i < n; i++ {
				e := binary.LittleEndian.Uint64(buf[i*8:])
				if e>>63 == 1 { // present
					if pfn := e & ((1 << 55) - 1); pfn != 0 {
						out[pfn] = name
					}
				}
			}
			page += n
		}
	}
	return out, nil
}

// zeroFrame reports whether a frame is the kernel's zero page (or huge zero page), which every process may map.
func zeroFrame(flags *os.File, pfn uint64) bool {
	b := make([]byte, 8)
	if _, err := flags.ReadAt(b, int64(pfn*8)); err != nil {
		return false
	}
	return binary.LittleEndian.Uint64(b)&(1<<24) != 0 // KPF_ZERO_PAGE
}

// fileIDs returns the device and inode of every descriptor a process holds (sockets and anonymous inodes included).
func fileIDs(pid int) map[string]string {
	out := map[string]string{}
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	fds, _ := os.ReadDir(dir)
	for _, fd := range fds {
		p := filepath.Join(dir, fd.Name())
		var st syscall.Stat_t
		if syscall.Stat(p, &st) != nil {
			continue
		}
		link, _ := os.Readlink(p)
		if strings.HasPrefix(link, "anon_inode:") {
			continue // one inode for every anonymous object of a kind; it carries no shared state
		}
		out[fmt.Sprintf("%d:%d", st.Dev, st.Ino)] = link
	}
	return out
}

func cmdShared(args []string) error {
	fs := flag.NewFlagSet("shared", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/2cpu", "golden snapshot directory")
	vmm := fs.String("vmm", "/srv/bin/firecracker", "VMM binary")
	work := fs.String("work", "/srv/vms", "work root")
	hold := fs.Duration("hold", 0, "print the VMM pids and wait this long before the checks (for inspection)")
	kind := fs.String("teams", "ci", "whose VMs: ci (two CI owners' account ids), sandbox (two sandbox teams named as the hosted service names them) or mixed (a CI owner and a sandbox team named by the same number)")
	_ = fs.Parse(args)
	keys, ok := sharedTeamKeys[*kind]
	if !ok {
		return fmt.Errorf("--teams must be ci, sandbox or mixed, not %q", *kind)
	}
	label := hostLabel()
	date := time.Now().UTC().Format("2006-01-02")
	s := &suite{mode: "two teams' VMs on one host, the daemon's launch path (" + *kind + " teams " + keys[0] + " and " + keys[1] + ", quotas from the disk budget), " + vmmVersion(*vmm)}
	if err := jail.CheckNoSamePageMerging(); err != nil {
		return err
	}
	s.add("same-page merging is off", true, "/sys/kernel/mm/ksm/run = 0")
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	teardown, err := setupPeer()
	if err != nil {
		return err
	}
	defer teardown()
	cfg := jail.Config{Kind: jail.KindNative, VMM: *vmm, Root: "/srv/jail"}
	d, err := newDaemonLauncher(vm.SharedConfig{Jails: cfg, Uplink: up, Egress: []string{peerHostIf}}, "/srv", 2048)
	if err != nil {
		return err
	}
	defer d.h.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conns := d.h.Connections()
	g := &vm.Golden{Dir: *golden, MemMiB: 2048}
	teams := []*teamVM{{name: "team A"}, {name: "team B"}}
	for i, t := range teams {
		account := keys[i]
		t0 := time.Now()
		in, _, err := d.launch(ctx, fmt.Sprintf("shared-%d", i), account, g, *work)
		if err != nil {
			return fmt.Errorf("%s: launch: %w", t.name, err)
		}
		t.in, t.slot, t.team = in, in.Slot, d.h.Team(account)
		defer d.destroy(in)
		row, _ := json.Marshal(map[string]any{"metric": "isolation.shared_vm_start", "unit": "ms", "host": label, "date": date,
			"source": "bench/isolation", "mode": "full jail, private image copy, team cookie, team ports, restore to guest agent",
			"value": round(ms(time.Since(t0))), "n": 1, "phases": in.Timings})
		fmt.Println(string(row))
	}
	a, b := teams[0], teams[1]
	// The two keys are two trust domains: a sandbox team named by a CI owner's number is still another domain.
	s.add("the two teams get different trust domains", a.team != b.team && a.team != 0 && b.team != 0,
		"%s is group %d, %s is group %d", keys[0], a.team, keys[1], b.team)
	s.add("the connection log names each domain by its own key", d.h.TeamName(a.team) == keys[0] && d.h.TeamName(b.team) == keys[1],
		"group %d is %q, group %d is %q", a.team, d.h.TeamName(a.team), b.team, d.h.TeamName(b.team))
	if *hold > 0 {
		fmt.Printf("HOLD %d %d\n", a.in.Proc.Cmd.Process.Pid, b.in.Proc.Cmd.Process.Pid)
		time.Sleep(*hold)
	}
	// Rule 2: jailed, under the team's cgroup.
	for _, t := range teams {
		pid := t.in.Proc.Cmd.Process.Pid
		h, err := Inspect(pid)
		if err != nil {
			s.add(t.name+" inspect", false, "%v", err)
			continue
		}
		checkHoldings(s, t.name, h, t.in.Jail)
		bad, n := auditDescriptors(pid, t.in.Jail.Dir)
		s.add(t.name+"'s VMM holds no directory, no socket but unix, nothing outside its jail", len(bad) == 0, "%d descriptors; %v", n, bad)
		bad, sum := seccompRefusalsApart(pid)
		s.add(t.name+"'s VMM filter refuses escape calls and network sockets on every thread", len(bad) == 0, "%s; %v", sum, bad)
		st, err := t.in.Jail.Stats()
		s.add(t.name+"'s VM reports its own CPU and memory", err == nil && st.CPUUsageUsec > 0 && st.MemoryBytes > 0, "%+v %v", st, err)
	}
	// Each team's VMs live in the team's own network namespace: no abstract unix socket of the host, no interface
	// but the team's taps and uplink, and nothing shared with the other team's.
	for _, t := range teams {
		namespaceChecks(s, t.name, t.in.Jail.UID, t.in.Jail.GID, t.slot.NS)
	}
	nsA, _ := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", a.in.Proc.Cmd.Process.Pid))
	nsB, _ := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", b.in.Proc.Cmd.Process.Pid))
	s.add("the two teams' VM processes are in different network namespaces", nsA != "" && nsA != nsB, "%s and %s", nsA, nsB)
	// Rule 4: on a host with sibling threads, one cookie per team, different between teams; on one without, none.
	smt, why, smtErr := jail.SiblingThreads()
	if smtErr != nil || smt {
		ca, ea := coreCookie(a.in.Proc.Cmd.Process.Pid)
		cb, eb := coreCookie(b.in.Proc.Cmd.Process.Pid)
		s.add("each team's VMM carries its team's core-scheduling cookie, and the two differ", ea == nil && eb == nil && ca != 0 && cb != 0 && ca != cb,
			"team A %#x, team B %#x (%v %v); %s", ca, cb, ea, eb, why)
	} else {
		ca, ea := coreCookie(a.in.Proc.Cmd.Process.Pid)
		s.add("the host has no sibling threads, so no core is shared and no cookie is needed", ea == nil && ca == 0,
			"%s; team A's cookie %#x (%v)", why, ca, ea)
	}
	// The two VM processes share no file, socket or cgroup.
	fa, fb := fileIDs(a.in.Proc.Cmd.Process.Pid), fileIDs(b.in.Proc.Cmd.Process.Pid)
	var shared []string
	for id, l := range fa {
		if _, ok := fb[id]; ok && l != "/dev/null" {
			shared = append(shared, l)
		}
	}
	s.add("the two VM processes share no file or socket", len(shared) == 0, "%d and %d descriptors; shared: %v", len(fa), len(fb), shared)
	s.add("the two VM processes share no cgroup", a.in.Jail.Cgroup != b.in.Jail.Cgroup && !strings.HasPrefix(a.in.Jail.Cgroup, filepath.Dir(b.in.Jail.Cgroup)+"/"),
		"%s and %s", a.in.Jail.Cgroup, b.in.Jail.Cgroup)
	// Work in both guests first, so each maps its image, its disk's cache and memory of its own.
	for _, t := range teams {
		_, _ = t.run("cat /usr/bin/* > /dev/null 2>&1; head -c 134217728 /dev/zero | tail -c 1 > /dev/null; true")
	}
	// No physical frame mapped by both, the zero page aside.
	pa, erra := frames(a.in.Proc.Cmd.Process.Pid)
	pb, errb := frames(b.in.Proc.Cmd.Process.Pid)
	kflags, errf := os.Open("/proc/kpageflags")
	common, zero := 0, 0
	var where []string
	if erra == nil && errb == nil && errf == nil {
		for pfn, name := range pa {
			if _, ok := pb[pfn]; !ok {
				continue
			}
			if zeroFrame(kflags, pfn) {
				zero++
				continue
			}
			common++
			if len(where) < 8 {
				where = append(where, fmt.Sprintf("%#x in %s / %s", pfn, name, pb[pfn]))
			}
		}
		kflags.Close()
	}
	s.add("no physical page frame is mapped by both VM processes, the zero page aside", erra == nil && errb == nil && errf == nil && common == 0,
		"%d and %d frames mapped; %d shared (zero page: %d); %v %v %v %v", len(pa), len(pb), common, zero, where, erra, errb, errf)
	frameRow, _ := json.Marshal(map[string]any{"metric": "isolation.shared_frames", "unit": "frames", "host": label, "date": date,
		"source": "bench/isolation", "mode": "frames mapped by both teams' VMM processes, zero page aside", "value": common, "n": len(pa) + len(pb)})
	fmt.Println(string(frameRow))
	// Rules 5 and 6 from inside each guest.
	for _, pair := range [][2]*teamVM{{a, b}, {b, a}} {
		t, other := pair[0], pair[1]
		ok, code := t.reach(peerIP, "80", "")
		s.add(t.name+" reaches the internet on an allowed port (TCP 80)", ok, "answered %s", code)
		ok, code = t.reach(peerIP, "8080", "")
		s.add(t.name+" cannot use a port outside the team's ports (TCP 8080)", !ok, "answered %s", code)
		ok, code = t.reach("169.254.169.254", "80", "")
		s.add(t.name+" cannot reach the metadata service over IPv4", !ok, "answered %s", code)
		_, _ = t.run("sudo -n sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0; sudo -n ip -6 addr add fd00:ec2::2/64 dev eth0 nodad; true")
		ok, code = t.reach("[fd00:ec2::254]", "80", "-6")
		s.add(t.name+" cannot reach the metadata service over IPv6", !ok, "answered %s", code)
		ok, code = t.reach(vmnet.GatewayIP, "80", "")
		s.add(t.name+" cannot reach the host", !ok, "answered %s", code)
		ok, code = t.reach(other.slot.Addr.String(), "80", "")
		s.add(t.name+" cannot reach the other team's VM", !ok, "answered %s", code)
		for _, p := range peerPrivate {
			ok, code = t.reach(p, "80", "")
			s.add(t.name+" cannot reach private address "+p, !ok, "answered %s", code)
		}
		_, _ = t.run("sudo -n ip addr add " + other.slot.Addr.String() + "/32 dev eth0; true")
		ok, code = t.reach(peerIP, "80", "--interface "+other.slot.Addr.String())
		s.add(t.name+" cannot send as the other team's address", !ok, "answered %s", code)
		_, _ = t.run("sudo -n ip addr del " + other.slot.Addr.String() + "/32 dev eth0; true")
	}
	// The connection log names the slot of every allowed new connection.
	seen := map[int]bool{}
	deadline := time.After(3 * time.Second)
collect:
	for {
		select {
		case c := <-conns:
			if c.Dst.String() == peerIP && c.DPort == 80 {
				seen[c.Slot] = true
			}
		case <-deadline:
			break collect
		}
	}
	s.add("each new outbound connection is recorded with its slot", seen[a.slot.Index] && seen[b.slot.Index], "slots seen for %s:80: %v", peerIP, seen)
	return s.report(label)
}

func coreCookie(pid int) (uint64, error) { return jail.CoreCookie(pid) }

// sharedTeamKeys are the trust-domain keys the shared-host test launches its two VMs under: two CI owners' account
// ids, two sandbox teams named as the hosted service names its teams ("t" and 12 of a-z, 2-7), or a CI owner and a
// sandbox team named by the same number, which the "sbx:" prefix keeps apart.
var sharedTeamKeys = map[string][2]string{
	"ci":      {accountA, accountB},
	"sandbox": {vm.SandboxDomain("tq3k2a7bc5de9"), vm.SandboxDomain("tz7m4p2qx6wa3")},
	"mixed":   {accountA, vm.SandboxDomain(accountA)},
}
