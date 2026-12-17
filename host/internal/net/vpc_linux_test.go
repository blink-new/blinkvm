package vmnet

import (
	"strings"
	"testing"
)

// A domain's uplink passes the private ranges only while one of its slots has allowVpc, still through the egress
// interface rule, never to the domains' own range; every other domain's still drops them.
func TestTheDomainUplinkOpensPrivateRangesOnlyForVPCDomains(t *testing.T) {
	r := DomainRuleset([]string{"eth0"}, "")
	fwd := r[strings.Index(r, "chain domain_forward"):]
	fwd = fwd[:strings.Index(fwd, "\n\t}")]
	vpc := "iif @vpcdomains ip daddr { 10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16 } ip daddr != { " + DomainCIDR + ", " + EphemeralSlotCIDR + " } goto domain_egress"
	vi, di := strings.Index(fwd, vpc), strings.Index(fwd, "ip daddr { 0.0.0.0/8")
	if vi < 0 || di < 0 || vi > di {
		t.Fatalf("domain_forward order (vpc %d, denied %d):\n%s", vi, di, fwd)
	}
	if !strings.Contains(r, "chain domain_egress {\n\t\toifname != @egress drop") {
		t.Fatalf("no egress rule for the VPC path:\n%s", r)
	}
}

// The uplink opens with a table's first slot with the private ranges and closes with its last.
func TestTheUplinkOpensWithTheFirstVPCSlotAndClosesWithTheLast(t *testing.T) {
	var calls []bool
	h := &Host{onVPC: func(on bool) error { calls = append(calls, on); return nil }}
	for _, d := range []int{1, 1, -1, -1, -1} {
		if err := h.domainVPC(d); err != nil {
			t.Fatal(err)
		}
	}
	if len(calls) != 2 || !calls[0] || calls[1] || h.vpcSlots != 0 {
		t.Fatalf("calls %v, count %d", calls, h.vpcSlots)
	}
}
