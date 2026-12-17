package vmnet

import (
	"net/netip"
	"testing"
)

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, v := range s {
		out[i] = netip.MustParsePrefix(v)
	}
	return out
}

// A prefix inside another goes with it, so the ranges do not overlap, as an interval set needs; prefixes that only
// touch stay apart, each one aligned prefix (one kernel entry); an unmasked one is masked first.
func TestRangesDropNestedPrefixesAndKeepNeighboursApart(t *testing.T) {
	got, err := Ranges(prefixes("1.1.1.1/32", "1.1.1.0/24", "1.1.2.0/24", "8.8.8.8/32", "10.0.0.5/8", "0.0.0.0/0"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].From != netip.MustParseAddr("0.0.0.0") || got[0].To != netip.MustParseAddr("255.255.255.255") {
		t.Fatalf("0.0.0.0/0 holds every other prefix: %v", got)
	}
	got, err = Ranges(prefixes("1.1.2.0/24", "1.1.1.0/24", "1.1.1.1/32", "8.8.8.8/32", "10.0.0.5/8"))
	if err != nil {
		t.Fatal(err)
	}
	want := []IPRange{
		{netip.MustParseAddr("1.1.1.0"), netip.MustParseAddr("1.1.1.255")},
		{netip.MustParseAddr("1.1.2.0"), netip.MustParseAddr("1.1.2.255")},
		{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("8.8.8.8")},
		{netip.MustParseAddr("10.0.0.0"), netip.MustParseAddr("10.255.255.255")},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

// An IPv6 prefix is refused, never dropped; so is a list past MaxIPRules.
func TestRangesRefuseIPv6AndTooMany(t *testing.T) {
	if _, err := Ranges(prefixes("2606:4700::/32")); err == nil {
		t.Fatal("an IPv6 prefix was taken")
	}
	if _, err := Ranges(prefixes("::ffff:1.1.1.1/128")); err == nil {
		t.Fatal("an IPv4-mapped IPv6 prefix was taken")
	}
	many := make([]netip.Prefix, MaxIPRules+1)
	for i := range many {
		many[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{1, 1, byte(i), 1}), 32)
	}
	if _, err := Ranges(many); err == nil {
		t.Fatal("more than MaxIPRules were taken")
	}
	if r, err := Ranges(nil); err != nil || len(r) != 0 {
		t.Fatalf("no rules: %v %v", r, err)
	}
}
