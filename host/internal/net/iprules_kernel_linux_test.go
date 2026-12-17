package vmnet

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// On a real kernel (issue 968): a slot's IP rules go into the host table's interval sets so that a packet from the
// slot's interface to a denied block matches them. #1247 wrote the interface index little-endian, where the kernel's
// concatenated interval sets keep it big-endian, and no element ever matched; the fake nftables in the other tests
// could not tell. Runs as root with `ip` and `nft` (rig, a host, the isolation suite); skipped elsewhere.
func TestIPRulesMatchOnARealKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: a network namespace and nftables")
	}
	for _, tool := range []string{"ip", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("needs %s", tool)
		}
	}
	ns := fmt.Sprintf("t968-%d", os.Getpid())
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	run("ip", "netns", "add", ns)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	in := func(args ...string) string { return run(append([]string{"ip", "netns", "exec", ns}, args...)...) }
	in("ip", "link", "set", "lo", "up")
	in("ip", "link", "add", "d0", "type", "dummy")
	in("ip", "link", "set", "d0", "up")
	in("ip", "route", "add", "1.1.0.0/16", "dev", "d0")

	// A kernel without connection counting (`ct count`, as some CI and rig kernels) loads the table without its
	// connection caps; the sets and chains the IP rules use are the same.
	probe := exec.Command("ip", "netns", "exec", ns, "nft", "-f", "-")
	probe.Stdin = strings.NewReader("table inet zp { set s { type iface_index; size 8; flags dynamic; } chain c { type filter hook output priority 0; add @s { oif ct count over 9 } } }\n")
	if probe.Run() != nil {
		prev := rulesetText
		rulesetText = func(c Config) string {
			var keep []string
			for _, l := range strings.Split(prev(c), "\n") {
				if !strings.Contains(l, "ct count") {
					keep = append(keep, l)
				}
			}
			return strings.Join(keep, "\n")
		}
		t.Cleanup(func() { rulesetText = prev })
		t.Log("this kernel has no ct count: the table is loaded without its connection caps")
	} else {
		in("nft", "delete", "table", "inet", "zp")
	}
	h, err := SetupWith(Config{NetNS: ns, Egress: []string{"d0"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	idx := 0
	for _, f := range strings.Fields(in("cat", "/sys/class/net/d0/ifindex")) {
		_, _ = fmt.Sscan(f, &idx)
	}
	if idx == 0 {
		t.Fatal("no index for d0")
	}
	s := &Slot{h: h, hostIdx: idx, hostIf: "d0", Addr: netip.MustParseAddr("10.200.0.9")}
	deny := []netip.Prefix{netip.MustParsePrefix("1.1.1.0/24")}
	allow := []netip.Prefix{netip.MustParsePrefix("1.1.2.7/32")}
	if err := s.SetIPRules(allow, deny, false); err != nil {
		t.Fatal(err)
	}
	// The elements name the interface: its index went in as the kernel reads it.
	for set, want := range map[string]string{"cidrdeny": `"d0" . 1.1.1.0/24`, "cidrallow": `"d0" . 1.1.2.7`} {
		if got := in("nft", "list", "set", "inet", Table, set); !strings.Contains(got, want) {
			t.Fatalf("%s holds no %s:\n%s", set, want, got)
		}
	}
	// A packet from the interface to the denied block matches the set the slot's rules are read from (the forward
	// chain reads iif; here the output chain reads oif, the same index), and one to another block does not.
	in("nft", "add", "chain", "inet", Table, "zprobe", "{ type filter hook output priority 0; policy accept; }")
	in("nft", "add", "rule", "inet", Table, "zprobe", "oif", ".", "ip", "daddr", "@cidrdeny", "counter", "drop")
	in("nft", "add", "rule", "inet", Table, "zprobe", "oif", ".", "ip", "daddr", "@cidrallow", "counter", "drop")
	for _, dst := range []string{"1.1.1.7", "1.1.2.7", "1.1.3.7"} {
		_ = exec.Command("ip", "netns", "exec", ns, "ping", "-c1", "-W1", dst).Run()
	}
	rules := in("nft", "list", "chain", "inet", Table, "zprobe")
	if !strings.Contains(rules, "@cidrdeny counter packets 1 ") || !strings.Contains(rules, "@cidrallow counter packets 1 ") {
		t.Fatalf("a packet to a slot's denied or allowed block did not match it:\n%s", rules)
	}
	// Narrowing and clearing take the elements back out (their delete keys match what was added).
	if err := s.SetIPRules(nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if got := in("nft", "list", "set", "inet", Table, "cidrdeny"); strings.Contains(got, "d0") {
		t.Fatalf("cleared rules left an element:\n%s", got)
	}

}

// The rules' interval sets key on the slot's interface index big-endian, as the kernel keeps every field of a
// concatenated interval set (issue 968): the host's own order (little-endian on x86 and arm64) matched nothing. Checked
// without a kernel, so CI catches a change back; TestIPRulesMatchOnARealKernel checks the match itself.
func TestIPRuleElementsTakeTheIndexBigEndian(t *testing.T) {
	es := ipRangeElems(0x01020304, []IPRange{{From: netip.MustParseAddr("1.1.1.0"), To: netip.MustParseAddr("1.1.1.255")}})
	if len(es) != 1 {
		t.Fatalf("%d elements", len(es))
	}
	want := []byte{1, 2, 3, 4, 1, 1, 1, 0}
	wantEnd := []byte{1, 2, 3, 4, 1, 1, 1, 255}
	if string(es[0].Key) != string(want) || string(es[0].KeyEnd) != string(wantEnd) {
		t.Fatalf("keys %v .. %v, want %v .. %v", es[0].Key, es[0].KeyEnd, want, wantEnd)
	}
}
