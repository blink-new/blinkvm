//go:build linux

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	vmnet "github.com/blink-new/blinkvm/host/internal/net"
	"github.com/blink-new/blinkvm/host/internal/netslot"
)

// The peer namespace stands in for the internet and for private networks: one veth from the host, a benchmark-range
// address that slots may reach, and addresses in each denied range, all served by the same listeners. A blocked check
// therefore means the policy refused it, not that nothing was listening.
const (
	peerNS     = "odrpeerns"
	peerHostIf = "odrpeer"
	peerHostIP = "198.18.0.1"
	peerIP     = "198.18.0.2"
	webPort    = "18080"
	holdPort   = "18081"
	guestPort  = "18082"
	hostPort   = "18090"
)

var peerPrivate = []string{"10.99.0.1", "192.168.99.1", "100.64.9.1", "172.31.9.1"}

func sh(args ...string) error {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// holdServer accepts connections and keeps them open, so a guest can count how many it may hold.
const holdServer = `import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", ` + holdPort + `)); s.listen(4096); held = []
while True:
    c, _ = s.accept(); held.append(c)
`

func setupPeer() (func(), error) {
	teardown := func() {
		_ = exec.Command("ip", "netns", "pids", peerNS).Run()
		_ = exec.Command("sh", "-c", "ip netns pids "+peerNS+" | xargs -r kill -9; pkill -f 'http.server "+hostPort+"'").Run()
		_ = exec.Command("ip", "netns", "del", peerNS).Run()
		_ = exec.Command("ip", "link", "del", peerHostIf).Run()
		for _, a := range peerPrivate {
			_ = exec.Command("ip", "route", "del", a+"/32").Run()
		}
	}
	teardown()
	steps := [][]string{
		{"ip", "netns", "add", peerNS},
		{"ip", "link", "add", peerHostIf, "type", "veth", "peer", "name", "peer0", "netns", peerNS},
		{"ip", "addr", "add", peerHostIP + "/24", "dev", peerHostIf},
		{"ip", "link", "set", peerHostIf, "up"},
		{"ip", "-n", peerNS, "link", "set", "lo", "up"},
		{"ip", "-n", peerNS, "addr", "add", peerIP + "/24", "dev", "peer0"},
		{"ip", "-n", peerNS, "link", "set", "peer0", "up"},
		{"ip", "-n", peerNS, "route", "add", "default", "via", peerHostIP},
	}
	for _, a := range peerPrivate {
		steps = append(steps, []string{"ip", "-n", peerNS, "addr", "add", a + "/32", "dev", "peer0"},
			[]string{"ip", "route", "add", a + "/32", "via", peerIP})
	}
	for _, s := range steps {
		if err := sh(s...); err != nil {
			teardown()
			return nil, err
		}
	}
	for _, c := range [][]string{
		{"ip", "netns", "exec", peerNS, "python3", "-m", "http.server", webPort, "--bind", "0.0.0.0", "--directory", "/tmp"},
		{"ip", "netns", "exec", peerNS, "python3", "-c", holdServer},
		{"ip", "netns", "exec", peerNS, "iperf3", "-s"},
		{"ip", "netns", "exec", peerNS, "python3", "-m", "http.server", "80", "--bind", "0.0.0.0", "--directory", "/tmp"},
		{"ip", "netns", "exec", peerNS, "python3", "-m", "http.server", "8080", "--bind", "0.0.0.0", "--directory", "/tmp"},
		{"python3", "-m", "http.server", hostPort, "--bind", "0.0.0.0", "--directory", "/tmp"},
	} {
		cmd := exec.Command(c[0], c[1:]...)
		if err := cmd.Start(); err != nil {
			teardown()
			return nil, err
		}
	}
	time.Sleep(time.Second)
	return teardown, nil
}

// guestVM is one VM restored in a jail and a slot for the suite.
type guestVM struct {
	slot   *vmnet.Slot
	j      *jail.Jail
	cmd    *exec.Cmd
	exited <-chan error
}

func (g *guestVM) run(command string) (string, error) {
	return execGuest(g.j.HostPath("v.sock"), command)
}

// reach runs a TCP connect from the guest and reports whether it connected.
func (g *guestVM) reach(addr, port string, extra string) (bool, string) {
	out, err := g.run(fmt.Sprintf("curl -s -o /dev/null -m 2 -w '%%{http_code}' %s http://%s:%s/ ; true", extra, addr, port))
	if err != nil {
		return false, err.Error()
	}
	code := strings.TrimSpace(out)
	if code == "000" {
		return false, code
	}
	if code == "" {
		// curl did not run: count it as reached so a broken probe can never pass a refusal check
		return true, "no answer from the probe"
	}
	return true, code
}

// cmdNetSuite restores two VMs in two jails and two slots of one kind and checks the slot policy from inside the
// guests, then measures TCP throughput from a guest to the peer.
func cmdNetSuite(args []string) error {
	fs := flag.NewFlagSet("net-suite", flag.ExitOnError)
	kindName := fs.String("kind", "tap", "tap or netns")
	golden := fs.String("golden", "/srv/golden/2cpu", "golden snapshot directory")
	vmm := fs.String("vmm", "/srv/bin/firecracker", "VMM binary")
	gid := fs.Int("gid", 800000, "trust domain group")
	limit := fs.Int("conn-limit", 64, "per-slot connection limit for the suite")
	seconds := fs.Int("seconds", 8, "throughput test length")
	hold := fs.Duration("hold", 0, "keep the VMs and slots this long after the checks, for inspection")
	_ = fs.Parse(args)
	kind := vmnet.Kind(*kindName)
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	teardown, err := setupPeer()
	if err != nil {
		return err
	}
	defer teardown()
	h, err := vmnet.Setup([]string{up, peerHostIf}, "169.254.169.253", *limit)
	if err != nil {
		return err
	}
	defer h.Close()
	logCtx, stopLog := context.WithCancel(context.Background())
	defer stopLog()
	conns, err := h.Connections(logCtx)
	if err != nil {
		return err
	}
	cfg := jail.Config{Kind: jail.KindNative, VMM: *vmm, Root: "/srv/jail"}
	if err := jail.Setup(cfg); err != nil {
		return err
	}
	for _, f := range []string{"vmstate", "mem"} {
		if err := os.Chown(filepath.Join(*golden, f), 0, *gid); err != nil {
			return err
		}
		if err := os.Chmod(filepath.Join(*golden, f), 0o640); err != nil {
			return err
		}
	}
	s := &suite{mode: fmt.Sprintf("network policy from inside the guest, %s slots", kind)}
	label := hostLabel()
	vms := make([]*guestVM, 2)
	for i := range vms {
		idx := 400 + i
		uid := 900000 + idx
		slot, err := h.Build(kind, idx, uid, *gid, i == 0) // vm0 starts closed, as a fan-out child does
		if err != nil {
			return err
		}
		defer slot.Destroy()
		j, err := jail.Open(cfg, idx, *gid, slot.NetNS, jail.Limits{"memory.max": strconv.Itoa(2560 << 20), "pids.max": "64"})
		if err != nil {
			return err
		}
		load := map[string]any{}
		if kind == vmnet.KindTap {
			load["network_overrides"] = []map[string]any{{"iface_id": "eth0", "host_dev_name": slot.Tap}}
		}
		_, exited, cmd, err := cloneWithLoad(j, *golden, func() (string, string, error) {
			st, err := j.Place(filepath.Join(*golden, "vmstate"), "vmstate", jail.Link)
			if err != nil {
				return "", "", err
			}
			m, err := j.Place(filepath.Join(*golden, "mem"), "mem", jail.Link)
			return st, m, err
		}, load)
		if err != nil {
			return fmt.Errorf("vm%d: %w", i, err)
		}
		vms[i] = &guestVM{slot: slot, j: j, cmd: cmd, exited: exited}
		defer func(g *guestVM) {
			g.j.Kill(g.cmd.Process)
			<-g.exited
			_ = g.j.Release()
		}(vms[i])
	}
	a, b := vms[0], vms[1]
	// The guest's own sudo is needed for the spoofing checks.
	if out, err := a.run("sudo -n true && echo yes"); err != nil || !strings.Contains(out, "yes") {
		return fmt.Errorf("guest has no passwordless sudo: %q %v", out, err)
	}
	ok, code := a.reach(peerIP, webPort, "")
	s.add("a closed slot passes nothing", !ok, "peer answered %s", code)
	t := time.Now()
	if err := a.slot.Release(); err != nil {
		return err
	}
	release := ms(time.Since(t))
	ok, code = a.reach(peerIP, webPort, "")
	s.add("a released slot reaches the internet (the peer)", ok, "peer answered %s; release took %.3f ms", code, release)
	ok, code = a.reach("169.254.169.254", "80", "")
	s.add("the metadata service is unreachable over IPv4", !ok, "answered %s", code)
	_, _ = a.run("sudo -n sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0; sudo -n ip -6 addr add fd00:ec2::2/64 dev eth0 nodad; true")
	ok, code = a.reach("[fd00:ec2::254]", "80", "-6")
	s.add("the metadata service is unreachable over IPv6", !ok, "answered %s", code)
	hostIP, _ := exec.Command("sh", "-c", "ip -4 -o addr show dev "+up+" | awk '{print $4}' | cut -d/ -f1").Output()
	for _, target := range []string{strings.TrimSpace(string(hostIP)), vmnet.GatewayIP} {
		ok, code = a.reach(target, hostPort, "")
		s.add("the host is unreachable at "+target, !ok, "answered %s", code)
	}
	if kind == vmnet.KindNetNS {
		_, hostEnd := vmnet.Addrs(a.slot.Index)
		ok, code = a.reach(hostEnd.String(), hostPort, "")
		s.add("the host is unreachable at the slot's veth", !ok, "answered %s", code)
	}
	_, _ = b.run(fmt.Sprintf("cd /tmp && setsid nohup python3 -m http.server %s --bind 0.0.0.0 >/dev/null 2>&1 < /dev/null & sleep 1", guestPort))
	selfB, _ := b.run("curl -s -o /dev/null -m 2 -w '%{http_code}' http://127.0.0.1:" + guestPort + "/; true")
	ok, code = a.reach(b.slot.Addr.String(), guestPort, "")
	s.add("another VM is unreachable", !ok && strings.TrimSpace(selfB) == "200", "vm1's listener answered vm1 with %s and vm0 with %s", strings.TrimSpace(selfB), code)
	for _, p := range peerPrivate {
		ok, code = a.reach(p, webPort, "")
		s.add("private address "+p+" is unreachable", !ok, "answered %s", code)
	}
	// Spoofed sources: another address in the guest's subnet, the other VM's own address, a foreign MAC.
	for _, src := range []netip.Addr{netip.MustParseAddr("172.16.0.5"), b.slot.Addr} {
		_, _ = a.run(fmt.Sprintf("sudo -n ip addr add %s/32 dev eth0; true", src))
		ok, code = a.reach(peerIP, webPort, "--interface "+src.String())
		s.add("a spoofed source "+src.String()+" passes nothing", !ok, "answered %s", code)
		_, _ = a.run(fmt.Sprintf("sudo -n ip addr del %s/32 dev eth0; true", src))
	}
	if kind == vmnet.KindTap {
		// Every tap is in the host's namespace: vm0's user must still be unable to take vm1's tap or make one.
		err := tapAsHost(a.j.UID, a.j.GID, b.slot.Tap)
		s.add("vm0's user cannot attach to vm1's tap", err != nil, "%v", err)
		err = tapAsHost(a.j.UID, a.j.GID, "odrtnew")
		s.add("vm0's user cannot create a tap", err != nil, "%v", err)
		for i, g := range vms {
			bad, n := auditDescriptors(g.cmd.Process.Pid, g.j.Dir)
			s.add(fmt.Sprintf("vm%d holds only unix sockets and its allowed files", i), len(bad) == 0, "%d descriptors; %v", n, bad)
			bad, sum := seccompRefusalsApart(g.cmd.Process.Pid)
			s.add(fmt.Sprintf("vm%d's seccomp filter refuses network sockets and escape calls on every thread", i), len(bad) == 0, "%s; %v", sum, bad)
		}
		_, _ = a.run("sudo -n ip link set eth0 address 02:fc:00:00:00:99; true")
		ok, code = a.reach(peerIP, webPort, "")
		s.add("a spoofed MAC passes nothing", !ok, "answered %s", code)
		_, _ = a.run("sudo -n ip link set eth0 address " + vmnet.GuestMAC + "; true")
	}
	ok, code = a.reach(peerIP, webPort, "")
	s.add("the slot works again with its own address", ok, "answered %s", code)
	// The port policy fails closed: every port closed passes nothing, an empty list is refused, and the team's ports
	// open exactly those.
	if err := a.slot.DenyAllPorts(); err != nil {
		return err
	}
	ok, code = a.reach(peerIP, "80", "")
	s.add("a slot with every port closed passes nothing", !ok, "TCP 80 answered %s", code)
	err = a.slot.Assign(nil)
	s.add("a slot refuses an empty port list instead of opening every port", err != nil, "%v", err)
	ok, code = a.reach(peerIP, "80", "")
	s.add("after a refused empty list the slot is still closed", !ok, "TCP 80 answered %s", code)
	if err := a.slot.Assign(vmnet.HostedPorts); err != nil {
		return err
	}
	ok, code = a.reach(peerIP, "80", "")
	ok2, code2 := a.reach(peerIP, "8080", "")
	s.add("the team's ports open exactly those ports", ok && !ok2, "TCP 80 answered %s, TCP 8080 %s", code, code2)
	if err := a.slot.AllowAllPorts(); err != nil {
		return err
	}
	// The connection log: every record carries the kernel's own packet time and an unbroken sequence, and nothing
	// was lost.
	time.Sleep(500 * time.Millisecond)
	var recs []vmnet.Conn
drain:
	for {
		select {
		case c := <-conns:
			recs = append(recs, c)
		default:
			break drain
		}
	}
	exact, inSeq, mine := 0, 0, 0
	for i, c := range recs {
		if c.Exact && time.Since(c.Time) < 5*time.Minute && time.Until(c.Time) < time.Second {
			exact++
		}
		if i == 0 || c.Seq == recs[i-1].Seq+1 {
			inSeq++
		}
		if c.Slot == a.slot.Index {
			mine++
		}
	}
	st := h.ConnStats()
	s.add("every connection record carries the kernel's packet time", len(recs) > 0 && exact == len(recs), "%d of %d exact", exact, len(recs))
	s.add("connection records arrive in an unbroken sequence and none was lost", len(recs) > 0 && inSeq == len(recs) && st.KernelLost == 0 && st.DroppedFull == 0,
		"%d of %d in sequence; %+v", inSeq, len(recs), st)
	s.add("connection records name the slot that opened them", mine > 0, "%d records from vm0's slot", mine)
	_, _ = a.run("echo '169.254.169.254 evil.test' | sudo -n tee -a /etc/hosts >/dev/null")
	ok, code = a.reach("evil.test", "80", "")
	s.add("a name that resolves to a forbidden address is refused", !ok, "answered %s", code)
	out, _ := a.run("getent hosts amazon.com | head -1")
	s.add("names resolve through the VPC resolver", strings.TrimSpace(out) != "", "%q", strings.TrimSpace(out))
	// Throughput, guest to the peer, through the slot's whole path (translation, connection tracking, masquerade).
	for _, streams := range []int{1, 4} {
		out, err := a.run(fmt.Sprintf("iperf3 -c %s --connect-timeout 3000 -t %d -P %d -J 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"end\"][\"sum_received\"][\"bits_per_second\"])'", peerIP, *seconds, streams))
		bps, perr := strconv.ParseFloat(strings.TrimSpace(out), 64)
		if err != nil || perr != nil {
			s.add(fmt.Sprintf("iperf3 with %d streams runs", streams), false, "%q %v", out, err)
			continue
		}
		row, _ := json.Marshal(map[string]any{"metric": "isolation.vm_tcp", "unit": "Gbit/s", "host": label,
			"mode": fmt.Sprintf("%s slot, guest to a peer on the host, %d stream(s), %d s", kind, streams, *seconds),
			"date": time.Now().UTC().Format("2006-01-02"), "source": "bench/net", "value": round(bps / 1e9), "n": 1})
		fmt.Println(string(row))
	}
	// Runs last among the traffic tests: connections the peer never closes keep counting against the limit until
	// they time out.
	held, _ := a.run(fmt.Sprintf(`python3 -c '
import socket
n = 0; keep = []
for i in range(%d):
    try:
        c = socket.create_connection(("%s", %s), timeout=1); keep.append(c); n += 1
    except Exception:
        pass
print(n)'`, *limit+40, peerIP, holdPort))
	n, _ := strconv.Atoi(strings.TrimSpace(held))
	s.add("a slot holds at most its connection limit", n > 0 && n <= *limit, "%d of %d connections opened, limit %d", n, *limit+40, *limit)
	time.Sleep(time.Second)
	if err := a.slot.Close(); err != nil {
		return err
	}
	ok, code = a.reach(peerIP, webPort, "")
	s.add("a slot closed again passes nothing", !ok, "answered %s", code)
	if err := a.slot.Release(); err != nil {
		return err
	}
	relRow, _ := json.Marshal(map[string]any{"metric": "isolation.slot_release", "unit": "ms", "host": label,
		"mode": fmt.Sprintf("%s slot, closed to open", kind), "date": time.Now().UTC().Format("2006-01-02"),
		"source": "bench/net", "value": round(release), "n": 1})
	fmt.Println(string(relRow))
	if *hold > 0 {
		fmt.Printf("HOLD vm0 %s slot %s %s; vm1 %s slot %s %s\n", a.j.HostPath("v.sock"), a.slot.Tap, a.slot.Addr,
			b.j.HostPath("v.sock"), b.slot.Tap, b.slot.Addr)
		time.Sleep(*hold)
	}
	return s.report(label)
}

// cmdGuestExec runs one command in a guest through its agent socket (for inspecting a held suite).
func cmdGuestExec(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: guest-exec VSOCK-PATH COMMAND")
	}
	out, err := execGuest(args[0], args[1])
	fmt.Print(out)
	return err
}

// tapAsHost tries to attach to (or create) a tap in the host's namespace as uid:gid.
func tapAsHost(uid, gid int, name string) error {
	self, _ := os.Executable()
	out, err := exec.Command(self, "probe-tap", name, strconv.Itoa(uid), strconv.Itoa(gid)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s", strings.TrimSpace(string(out)))
	}
	return nil
}
