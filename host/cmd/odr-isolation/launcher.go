//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// cmdLauncher checks the daemon's launch path on a shared host: two teams' VMs keyed by their account ids, launched
// with the daemon's arguments (the size's memory, a quota from the pool's disk budget), each jailed in its team's
// namespace and cgroup, the team's ports, the connection log naming the team, a destroyed VM giving its slot and quota
// back, and one VM through the pool's own runtime.
func cmdLauncher(args []string) error {
	fs := flag.NewFlagSet("launcher", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/2cpu", "golden snapshot directory")
	vmm := fs.String("vmm", "/srv/bin/firecracker", "VMM binary")
	_ = fs.Parse(args)
	label := hostLabel()
	s := &suite{mode: "the daemon's launch path: two teams' VMs keyed by account id, quotas from the disk budget"}
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	teardown, err := setupPeer()
	if err != nil {
		return err
	}
	defer teardown()
	d, err := newDaemonLauncher(vm.SharedConfig{Jails: jail.Config{VMM: *vmm, Root: "/srv/jail"}, Uplink: up, Egress: []string{peerHostIf}}, "/srv", 2048)
	if err != nil {
		return err
	}
	h := d.h
	defer h.Close()
	budget0 := d.disk.Left()
	conns := h.Connections()
	g := &vm.Golden{Dir: *golden, MemMiB: 2048}
	var vms []*teamVM
	most, start, _ := g.Footprint()
	for i, team := range []string{accountA, accountB} {
		t0 := time.Now()
		in, quota, err := d.launch(context.Background(), fmt.Sprintf("launch-%d", i), team, g, "/srv/vms")
		if err != nil {
			return fmt.Errorf("%s: %w", team, err)
		}
		s.add(team+"'s VM launches", true, "%.0f ms to its guest agent", ms(time.Since(t0)))
		s.add(team+"'s disk quota is its full disk and image copies plus 2 GiB", quota == most+(2<<30) && quota > start+(2<<30),
			"quota %d MiB; full size %d MiB, held at start %d MiB", quota>>20, most>>20, start>>20)
		mx, _ := os.ReadFile(in.Jail.Cgroup + "/memory.max")
		hi, _ := os.ReadFile(in.Jail.Cgroup + "/memory.high")
		s.add(team+"'s memory is throttled at its size plus 384 MiB and capped at its size plus 1 GiB",
			strings.TrimSpace(string(hi)) == fmt.Sprint((2048+384)<<20) && strings.TrimSpace(string(mx)) == fmt.Sprint((2048+1024)<<20),
			"memory.high %s, memory.max %s", strings.TrimSpace(string(hi)), strings.TrimSpace(string(mx)))
		vms = append(vms, &teamVM{name: team, team: h.Team(team), in: in, slot: in.Slot})
	}
	for _, t := range vms {
		hd, err := Inspect(t.in.Proc.Cmd.Process.Pid)
		if err == nil {
			checkHoldings(s, t.name, hd, t.in.Jail)
		}
		namespaceChecks(s, t.name, t.in.Jail.UID, t.in.Jail.GID, t.slot.NS)
		ok, code := t.reach(peerIP, "80", "")
		s.add(t.name+" reaches TCP 80", ok, "answered %s", code)
		ok, code = t.reach(peerIP, "8080", "")
		s.add(t.name+" cannot use TCP 8080 (outside the team's ports)", !ok, "answered %s", code)
	}
	a, b := vms[0], vms[1]
	s.add("the two teams' VMs are in different trust domains and namespaces", a.team != b.team && a.slot.NS != b.slot.NS, "%d %s, %d %s", a.team, a.slot.NS, b.team, b.slot.NS)
	named := map[string]bool{}
	deadline := time.After(3 * time.Second)
collect:
	for {
		select {
		case c := <-conns:
			if c.DPort == 80 {
				named[h.TeamName(c.Team)] = true
			}
		case <-deadline:
			break collect
		}
	}
	s.add("each connection record names its team by account id", named[accountA] && named[accountB], "teams seen: %v", named)
	// Destroying a VM gives its slot back: the tap leaves the team's namespace and the next launch reuses the number.
	tap, ns, idx := a.slot.Tap, a.slot.NS, a.slot.Index
	d.destroy(a.in)
	out, _ := runOut("ip", "-n", ns, "-o", "link")
	s.add("a destroyed VM's tap leaves its team's namespace", !strings.Contains(out, tap+":"), "%s", strings.TrimSpace(out))
	c, _, err := d.launch(context.Background(), "launch-again", accountA, g, "/srv/vms")
	if err == nil {
		s.add("the next launch reuses the given-back slot", c.Slot.Index == idx, "slot %d, given back %d", c.Slot.Index, idx)
		s.add("the same account id gets the same trust domain again", c.Jail.GID == a.in.Jail.GID, "group %d, before %d", c.Jail.GID, a.in.Jail.GID)
		d.destroy(c)
	} else {
		s.add("the next launch reuses the given-back slot", false, "%v", err)
	}
	d.destroy(b.in)
	s.add("every destroyed VM gave its quota back", d.disk.Left() == budget0, "budget %d MiB, at start %d MiB", d.disk.Left()>>20, budget0>>20)
	// The pool's own runtime, as odr-hostd builds it: the account id from the start order, the quota from the budget.
	rt := d.runtime("2cpu", g, "/srv/vms")
	if _, err := rt.Restore(context.Background(), "pool-none", "2cpu", "", nil); err == nil {
		s.add("the pool refuses a VM without its team", false, "launched")
	} else {
		s.add("the pool refuses a VM without its team", true, "%v", err)
	}
	t0 := time.Now()
	guest, err := rt.Restore(context.Background(), "pool-1", "2cpu", accountB, nil)
	if err != nil {
		s.add("the pool's runtime launches a team's VM", false, "%v", err)
	} else {
		held := d.disk.Left()
		s.add("the pool's runtime launches a team's VM and takes its quota", budget0-held == most+(2<<30), "%.0f ms; %d MiB taken", ms(time.Since(t0)), (budget0-held)>>20)
		_ = guest.Destroy()
		_ = guest.Destroy() // a second destroy gives nothing back twice
		s.add("the pool's VM gives its quota back once", d.disk.Left() == budget0, "budget %d MiB, at start %d MiB", d.disk.Left()>>20, budget0>>20)
	}
	s.add("the team's namespace outlives its VMs", nsExists(ns), "%s", ns)
	return s.report(label)
}

func runOut(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

func nsExists(name string) bool {
	_, err := os.Stat("/var/run/netns/" + name)
	return err == nil
}
