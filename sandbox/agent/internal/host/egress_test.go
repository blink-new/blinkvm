package host

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A template build's RUN steps get an open sandbox's rules: DNS to the resolvers first, then no metadata service and
// no private range, then the internet.
func TestBuildRulesBlockMetadataAndPrivateRanges(t *testing.T) {
	rules := buildRules([]string{"10.0.0.2"})
	joined := make([]string, len(rules))
	for i, r := range rules {
		joined[i] = strings.Join(r, " ")
	}
	index := func(rule string) int {
		for i, r := range joined {
			if r == rule {
				return i
			}
		}
		t.Fatalf("missing rule %q in %q", rule, joined)
		return -1
	}
	established := index("-m conntrack --ctstate RELATED,ESTABLISHED -j RETURN")
	metadata := index("-d 169.254.0.0/16 -j DROP")
	dns := index("-d 10.0.0.2 -p udp --dport 53 -j RETURN")
	index("-d 10.0.0.2 -p tcp --dport 53 -j RETURN")
	if !(established < metadata && metadata < dns) {
		t.Fatalf("order: established %d, metadata %d, dns %d", established, metadata, dns)
	}
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
		if i := index("-d " + cidr + " -j DROP"); i < dns {
			t.Fatalf("%s is dropped before DNS is allowed", cidr)
		}
	}
	if last := joined[len(joined)-1]; last != "-j RETURN" {
		t.Fatalf("last rule %q, want the internet (RETURN)", last)
	}
	for _, r := range joined {
		if strings.Contains(r, ":") {
			t.Fatalf("an IPv6 range reached iptables: %q", r)
		}
	}
}

// iptablesOf runs applyNetwork with p and returns the rules it appended to each chain ("table chain" → rules).
func iptablesOf(t *testing.T, p NetworkPolicy) map[string][]string {
	t.Helper()
	prev := run
	t.Cleanup(func() { run = prev })
	out := map[string][]string{}
	run = func(_ context.Context, name string, args ...string) (string, error) {
		if name != "iptables" {
			return "", nil
		}
		// -w -t <table> -A <chain> <rule...>
		if len(args) > 5 && args[1] == "-t" && args[3] == "-A" {
			key := args[2] + " " + args[4]
			out[key] = append(out[key], strings.Join(args[5:], " "))
		}
		return "", nil
	}
	if err := applyNetwork(context.Background(), p, "172.30.0.0/24", nil); err != nil {
		t.Fatal(err)
	}
	return out
}

func indexIn(t *testing.T, rules []string, rule string) int {
	t.Helper()
	for i, r := range rules {
		if r == rule {
			return i
		}
	}
	t.Fatalf("missing rule %q in %q", rule, rules)
	return -1
}

// A sandbox's IP rules (issue 968) on a relay machine: an allowed block passes after the private-range drops (so it
// never opens one without allowVpc), before the denied blocks; strict drops everything else; in an allow-list an
// allowed address skips the redirects to the proxy and resolver.
func TestIPRulesOnTheBridge(t *testing.T) {
	open := iptablesOf(t, NetworkPolicy{Mode: "open", AllowCidrs: []string{"1.1.1.1", "10.1.2.0/24"},
		DenyCidrs: []string{"0.0.0.0/0"}, CidrStrict: true})["filter ODR-FWD"]
	private := indexIn(t, open, "-d 10.0.0.0/8 -j DROP")
	allow := indexIn(t, open, "-d 1.1.1.1/32 -j RETURN")
	vpcAllow := indexIn(t, open, "-d 10.1.2.0/24 -j RETURN")
	deny := indexIn(t, open, "-d 0.0.0.0/0 -j DROP")
	if !(private < allow && private < vpcAllow && allow < deny) {
		t.Fatalf("order: private %d, allow %d, vpc allow %d, deny %d in %q", private, allow, vpcAllow, deny, open)
	}
	if last := open[len(open)-1]; last != "-j DROP" {
		t.Fatalf("strict ends with %q", last)
	}
	plain := iptablesOf(t, NetworkPolicy{Mode: "open"})["filter ODR-FWD"]
	if last := plain[len(plain)-1]; last != "-j RETURN" {
		t.Fatalf("an open sandbox ends with %q", last)
	}
	list := iptablesOf(t, NetworkPolicy{Mode: "allowlist", Allow: []string{"pypi.org"}, AllowCidrs: []string{"1.1.1.1"}})
	nat := list["nat ODR-NAT"]
	if skip, redirect := indexIn(t, nat, "-d 1.1.1.1/32 -j RETURN"), indexIn(t, nat, "-p tcp --dport 443 -j REDIRECT --to-ports "+proxyHTTPSPort); skip > redirect {
		t.Fatalf("an allowed address is redirected first: %q", nat)
	}
	fwd := list["filter ODR-FWD"]
	if a, d := indexIn(t, fwd, "-d 1.1.1.1/32 -j RETURN"), indexIn(t, fwd, "-j DROP"); a > d || indexIn(t, fwd, "-d 192.168.0.0/16 -j DROP") > a {
		t.Fatalf("allow-list order: %q", fwd)
	}
}

// IPv6 and bad entries are refused, never dropped; so is a list past the limit.
func TestIPRulesRefuseIPv6AndBadEntries(t *testing.T) {
	for _, p := range []NetworkPolicy{
		{Mode: "open", AllowCidrs: []string{"2606:4700::/32"}},
		{Mode: "open", DenyCidrs: []string{"::ffff:1.1.1.1"}},
		{Mode: "open", AllowCidrs: []string{"example.com"}},
		{Mode: "open", DenyCidrs: make([]string, maxIPRules+1)},
	} {
		if err := p.validate(); err == nil {
			t.Fatalf("%+v was taken", p)
		}
	}
}

// A rebuild of the bridge's rules fails closed: a guard dropping the bridge's new flows goes in ahead of the chains
// being emptied and comes out only once the whole policy is in; a rebuild that fails part way leaves it.
func TestARebuildOfTheBridgeRulesDropsNewFlowsUntilItIsDone(t *testing.T) {
	prev := run
	t.Cleanup(func() { run = prev })
	var calls []string
	failAt := ""
	run = func(_ context.Context, name string, args ...string) (string, error) {
		if name != "iptables" {
			return "", nil
		}
		c := strings.Join(args, " ")
		calls = append(calls, c)
		if failAt != "" && strings.Contains(c, failAt) {
			return "", errors.New("iptables failed")
		}
		// A guard is deleted once; a second delete finds none.
		if strings.Contains(c, " -D ") && strings.Count(strings.Join(calls[:len(calls)-1], "\n"), c) > 0 {
			return "", errors.New("no such rule")
		}
		return "", nil
	}
	guard := "-i " + bridgeName + " -m conntrack ! --ctstate RELATED,ESTABLISHED -j DROP"
	at := func(prefix string) int {
		for i, c := range calls {
			if strings.HasPrefix(c, prefix) {
				return i
			}
		}
		return -1
	}
	if err := applyNetwork(context.Background(), NetworkPolicy{Mode: "open", DenyCidrs: []string{"8.8.8.8"}}, "172.30.0.0/24", nil); err != nil {
		t.Fatal(err)
	}
	in, flush, last, out := at("-w -t filter -I DOCKER-USER 1 "+guard), at("-w -t filter -F ODR-FWD"), at("-w -t filter -A ODR-IN -j DROP"), at("-w -t filter -D DOCKER-USER "+guard)
	if in < 0 || flush < in || last < flush || out < last || at("-w -t filter -D INPUT "+guard) < last {
		t.Fatalf("guard in %d, flush %d, last rule %d, guard out %d: %q", in, flush, last, out, calls)
	}
	calls = nil
	failAt = "-A ODR-FWD -d 8.8.8.8/32 -j DROP"
	if err := applyNetwork(context.Background(), NetworkPolicy{Mode: "open", DenyCidrs: []string{"8.8.8.8"}}, "172.30.0.0/24", nil); err == nil {
		t.Fatal("a failed rebuild succeeded")
	}
	if at("-w -t filter -I DOCKER-USER 1 "+guard) < 0 || at("-w -t filter -D DOCKER-USER "+guard) >= 0 {
		t.Fatalf("a failed rebuild took its guard out: %q", calls)
	}
}
