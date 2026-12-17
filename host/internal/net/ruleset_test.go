package vmnet

import (
	"strings"
	"testing"
)

func TestRulesetIncludesSecretProxySetsAndChains(t *testing.T) {
	r := RulesetFor(Config{Egress: []string{"eth0"}, Resolver: "169.254.169.253"})
	for _, want := range []string{
		"set proxyslots { type iface_index; }",
		"set strictproxy { type iface_index; }",
		"map httpproxy { type iface_index : ipv4_addr . inet_service; }",
		"map httpsproxy { type iface_index : ipv4_addr . inet_service; }",
		"iif @proxyslots tcp dport 80 dnat ip to iif map @httpproxy",
		"iif @proxyslots tcp dport 443 dnat ip to iif map @httpsproxy",
		"iif @proxyslots tcp dport { 80, 443 } drop",
		"iif @strictproxy drop",
		"iif @slots ct state new add @connlimit { iif ct count over 4096 } drop",
		"iif @slots ct state new add @connrate { iif limit rate over 100/second burst 100 packets } drop",
		"iif @proxyslots ct status dnat meta l4proto tcp accept",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	inIdx := strings.Index(r, "chain slot_input")
	if inIdx < 0 {
		t.Fatal("missing chain slot_input")
	}
	slotInput := r[inIdx:]
	if end := strings.Index(slotInput, "\n\t}"); end >= 0 {
		slotInput = slotInput[:end]
	}
	for _, want := range []string{"iif @closed drop", "@connlimit", "@connrate"} {
		if !strings.Contains(slotInput, want) {
			t.Errorf("slot_input missing %q:\n%s", want, slotInput)
		}
	}
}

// A closed slot's tap gets no packet at all: the last hook every packet to a tap passes (forwarded, or made on the host
// such as a DNS or proxy reply) drops it before the address rewrite.
func TestAClosedSlotGetsNoPacketFromTheHostEither(t *testing.T) {
	r := Ruleset([]string{"eth0"}, "", 64)
	i := strings.Index(r, "chain slot_out {")
	if i < 0 {
		t.Fatal("missing chain slot_out")
	}
	out := r[i:]
	drop, rewrite := strings.Index(out, "oif @closed drop"), strings.Index(out, "oif @taps ip daddr set")
	if drop < 0 || rewrite < 0 || drop > rewrite {
		t.Fatalf("slot_out does not drop for closed slots first:\n%s", out)
	}
}

// A slot with allowVpc reaches the deployment's private ranges, but never the slots' own range or the rest of Denied,
// and its traffic still passes the port policy, the connection limits, the egress interface rule and the log.
func TestRulesetOpensPrivateRangesOnlyToVPCSlots(t *testing.T) {
	r := RulesetFor(Config{Egress: []string{"eth0"}})
	fwd := r[strings.Index(r, "chain slot_forward"):]
	fwd = fwd[:strings.Index(fwd, "\n\t}")]
	vpc := "iif @vpcslots ip daddr { 10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16 } ip daddr != 10.200.0.0/16 goto slot_egress"
	vi, di, si := strings.Index(fwd, vpc), strings.Index(fwd, "ip daddr { 0.0.0.0/8"), strings.Index(fwd, "iif @strictproxy drop")
	if vi < 0 || di < 0 || si < 0 || !(si < vi && vi < di) {
		t.Fatalf("slot_forward order (strict %d, vpc %d, denied %d):\n%s", si, vi, di, fwd)
	}
	if !strings.HasSuffix(strings.TrimSpace(fwd), "goto slot_egress") {
		t.Fatalf("slot_forward must end in slot_egress:\n%s", fwd)
	}
	eg := r[strings.Index(r, "chain slot_egress"):]
	eg = eg[:strings.Index(eg, "\n\t}")]
	for _, want := range []string{"@portpolicy", "@connlimit", "@connrate", "oifname != @egress drop", "log group"} {
		if !strings.Contains(eg, want) {
			t.Errorf("slot_egress missing %q:\n%s", want, eg)
		}
	}
	if !strings.Contains(r, "set vpcslots { type iface_index; }") {
		t.Error("no vpcslots set")
	}
}

// A slot's IP rules (issue 968): an allowed address passes any protocol and skips the DNS and HTTP(S) redirects, but
// never into a Denied range; a denied one, and with strict everything else, is dropped after the slot's resolver.
func TestRulesetAppliesASlotsIPRulesInOrder(t *testing.T) {
	r := Ruleset([]string{"eth0"}, "10.0.0.2", 0)
	for _, want := range []string{
		"set cidrallow { type iface_index . ipv4_addr; flags interval; }",
		"set cidrdeny { type iface_index . ipv4_addr; flags interval; }",
		"set cidrstrict { type iface_index; }",
	} {
		if !strings.Contains(r, want) {
			t.Fatalf("ruleset lacks %q", want)
		}
	}
	nat := chainOf(t, r, "slot_dns")
	// An allowed address skips the redirects, never one every slot is denied (the gateway's DNS stays redirected).
	if !strings.Contains(nat, "iif . ip daddr @cidrallow ip daddr != { "+strings.Join(Denied, ", ")+" } accept") ||
		strings.Index(nat, "@cidrallow") > strings.Index(nat, "dnat ip to iif map @dns") {
		t.Fatalf("an allowed address is redirected:\n%s", nat)
	}
	fwd := chainOf(t, r, "slot_forward")
	order := []string{
		"iif != @slots accept",
		"iif . ip daddr @cidrallow ip daddr != { " + strings.Join(Denied, ", ") + " } goto slot_egress",
		// An allowed private block, only with allowVpc, and never the slots' own range.
		"iif @vpcslots iif . ip daddr @cidrallow ip daddr { " + strings.Join(VPCRanges, ", ") + " } ip daddr != " + SlotCIDR + " goto slot_egress",
		"iif @strictproxy drop",
		"ip daddr 10.0.0.2 udp dport 53 accept",
		"iif . ip daddr @cidrdeny drop",
		"iif @cidrstrict drop",
		"ip daddr { " + strings.Join(Denied, ", ") + " } drop",
	}
	at := -1
	for _, want := range order {
		i := strings.Index(fwd, want)
		if i < 0 || i < at {
			t.Fatalf("slot_forward lacks %q in order:\n%s", want, fwd)
		}
		at = i
	}
}

// chainOf is the text of chain `name` in the ruleset `r`, up to its closing brace.
func chainOf(t *testing.T, r, name string) string {
	t.Helper()
	i := strings.Index(r, "chain "+name+" {")
	if i < 0 {
		t.Fatalf("missing chain %s", name)
	}
	c := r[i:]
	if end := strings.Index(c, "\n\t}"); end >= 0 {
		c = c[:end]
	}
	return c
}
