package host

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

// The rule of #187: loopback, link-local, the metadata addresses and unspecified addresses are refused always,
// with allowVpc or without it, on the address after resolution; allowVpc opens the VPC's private ranges and nothing else.
var neverAddrs = []string{
	"127.0.0.1", "127.1.2.3", "169.254.169.254", "169.254.170.2", "0.0.0.0", "0.1.2.3",
	"::1", "::", "fe80::1", "fd00:ec2::254", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:0.0.0.0",
}

func TestTheProxyNeverDialsLoopbackLinkLocalOrMetadataEvenWithAllowVPC(t *testing.T) {
	for _, vpc := range []bool{false, true} {
		p := NetworkPolicy{Mode: "allowlist", Allow: []string{"evil.example.com"}, AllowVPC: vpc}
		for _, a := range neverAddrs {
			if dialable(p, net.ParseIP(a)) {
				t.Errorf("allowVpc=%v: the proxy may dial %s", vpc, a)
			}
		}
		for a, want := range map[string]bool{"10.0.0.5": vpc, "172.20.1.1": vpc, "::ffff:10.0.0.5": vpc, "fd12::1": vpc, "93.184.216.34": true} {
			if got := dialable(p, net.ParseIP(a)); got != want {
				t.Errorf("allowVpc=%v: dialable(%s) = %v, want %v", vpc, a, got, want)
			}
		}
	}
}

func TestAnAllowedNameAnsweringTheMetadataAddressIsRefusedWithAllowVPC(t *testing.T) {
	p := NetworkPolicy{Mode: "allowlist", Allow: []string{"evil.example.com"}, AllowVPC: true}
	var dialled []string
	dial := func(addr string) (net.Conn, error) { dialled = append(dialled, addr); return nil, errors.New("test") }
	for _, a := range []string{"169.254.169.254", "127.0.0.1", "::ffff:169.254.169.254", "fd00:ec2::254"} {
		lookup := func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP(a)}, nil }
		if _, err := dialAllowed(context.Background(), p, "evil.example.com", "443", lookup, dial); err == nil || !strings.Contains(err.Error(), "not an address the policy allows") {
			t.Errorf("%s: %v", a, err)
		}
	}
	if len(dialled) != 0 {
		t.Errorf("the proxy dialled %v", dialled)
	}
}

func TestANameThatRebindsToLoopbackIsRefusedAtTheDial(t *testing.T) {
	p := NetworkPolicy{Mode: "allowlist", Allow: []string{"rebind.example.com"}, AllowVPC: true}
	answers := [][]net.IP{{net.ParseIP("93.184.216.34")}, {net.ParseIP("127.0.0.1")}}
	n := 0
	lookup := func(context.Context, string) ([]net.IP, error) { a := answers[n]; n++; return a, nil }
	var dialled []string
	dial := func(addr string) (net.Conn, error) {
		dialled = append(dialled, addr)
		c, s := net.Pipe()
		s.Close()
		return c, nil
	}
	if c, err := dialAllowed(context.Background(), p, "rebind.example.com", "443", lookup, dial); err != nil {
		t.Fatalf("first answer (public): %v", err)
	} else {
		c.Close()
	}
	if _, err := dialAllowed(context.Background(), p, "rebind.example.com", "443", lookup, dial); err == nil {
		t.Fatal("second answer (loopback) was dialled")
	}
	if len(dialled) != 1 || dialled[0] != "93.184.216.34:443" {
		t.Errorf("dialled %v, want only the public address", dialled)
	}
}

func TestAPullPinnedToLoopbackOrUnspecifiedIsRefusedWithAllowVPC(t *testing.T) {
	answers := map[string][]net.IP{
		"localhost":         {net.ParseIP("127.0.0.1")},
		"zero.example.com":  {net.ParseIP("0.0.0.0")},
		"meta6.example.com": {net.ParseIP("fd00:ec2::254")},
		"mapped.example":    {net.ParseIP("::ffff:169.254.169.254")},
		"registry.internal": {net.ParseIP("10.0.3.7")},
	}
	lookup := func(_ context.Context, h string) ([]net.IP, error) { return answers[h], nil }
	for _, ref := range []string{"localhost:5000/app", "0.0.0.0:5000/app", "zero.example.com/app", "[::1]:5000/app", "meta6.example.com/app", "mapped.example/app", "127.0.0.1/app"} {
		if pinned, err := checkPull(context.Background(), ref, true, lookup); err == nil {
			t.Errorf("%s with allowVpc: pinned %v, want a refusal", ref, pinned)
		}
	}
	if pinned, err := checkPull(context.Background(), "registry.internal/app", true, lookup); err != nil || len(pinned) != 1 {
		t.Errorf("a private registry with allowVpc: %v %v", pinned, err)
	}
	// Even if a caller pinned a loopback address, the rules would not let it through.
	for _, v6 := range []bool{false, true} {
		for _, r := range pullRules(v6, nil, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("0.0.0.0"), net.ParseIP("::1"), net.ParseIP("10.0.3.7")}) {
			if len(r) >= 3 && r[0] == "-d" && r[2] == "-j" && r[3] == "RETURN" && neverDialed(net.ParseIP(r[1])) {
				t.Errorf("v6=%v: a rule lets the pull reach %s", v6, r[1])
			}
		}
	}
}

func TestRegistryHostUppercase(t *testing.T) {
	if got := registryHost("Internal/app"); got != "Internal" {
		t.Errorf("registryHost(Internal/app) = %q", got)
	}
}
