package host

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestRegistryHost(t *testing.T) {
	for ref, want := range map[string]string{
		"ubuntu":                               "registry-1.docker.io",
		"library/ubuntu:24.04":                 "registry-1.docker.io",
		"ghcr.io/owner/image:tag":              "ghcr.io",
		"localhost/img":                        "localhost",
		"10.0.3.7:5000/team/app":               "10.0.3.7",
		"registry.internal:443/app@sha256:abc": "registry.internal",
		"[fd00::1]:5000/app":                   "fd00::1",
		"user/repo@sha256:0123456789abcdef":    "registry-1.docker.io",
	} {
		if got := registryHost(ref); got != want {
			t.Errorf("registryHost(%q) = %q, want %q", ref, got, want)
		}
	}
}

func TestCheckPullRefusesPrivateRegistriesWithoutAllowVPC(t *testing.T) {
	answers := map[string][]net.IP{
		"ghcr.io":            {net.ParseIP("140.82.112.34")},
		"registry.internal":  {net.ParseIP("10.0.3.7")},
		"rebind.example.com": {net.ParseIP("8.8.8.8"), net.ParseIP("192.168.1.5")},
		"meta.example.com":   {net.ParseIP("169.254.169.254")},
	}
	lookup := func(_ context.Context, h string) ([]net.IP, error) { return answers[h], nil }
	ctx := context.Background()
	if _, err := checkPull(ctx, "ghcr.io/owner/app", false, lookup); err != nil {
		t.Errorf("a public registry was refused: %v", err)
	}
	for _, ref := range []string{"registry.internal/app", "rebind.example.com/app", "meta.example.com/app", "10.1.2.3:5000/app", "localhost:5000/app", "127.0.0.1/app"} {
		if _, err := checkPull(ctx, ref, false, func(_ context.Context, h string) ([]net.IP, error) {
			if h == "localhost" {
				return []net.IP{net.ParseIP("127.0.0.1")}, nil
			}
			return lookup(ctx, h)
		}); err == nil {
			t.Errorf("%s: %v, want a refusal", ref, err)
		}
	}
	pinned, err := checkPull(ctx, "registry.internal/app", true, lookup)
	if err != nil || len(pinned) != 1 || !pinned[0].Equal(net.ParseIP("10.0.3.7")) {
		t.Errorf("allowVpc: pinned %v, %v", pinned, err)
	}
	if _, err := checkPull(ctx, "meta.example.com/app", true, lookup); err == nil {
		t.Error("allowVpc reached the metadata service")
	}
}

func TestPullRulesHoldTheDaemonToTheCheck(t *testing.T) {
	rules := pullRules(false, []string{"169.254.169.253"}, []net.IP{net.ParseIP("10.0.3.7")})
	text := ""
	for _, r := range rules {
		text += strings.Join(r, " ") + "\n"
	}
	pin := strings.Index(text, "-d 10.0.3.7 -j RETURN")
	drop := strings.Index(text, "-d 10.0.0.0/8 -j DROP")
	meta := strings.Index(text, "-d 169.254.0.0/16 -j DROP")
	dns := strings.Index(text, "-d 169.254.169.253 -p udp --dport 53 -j RETURN")
	if pin < 0 || drop < 0 || meta < 0 || dns < 0 || pin > drop || dns > meta || !strings.HasSuffix(text, "-j RETURN\n") {
		t.Errorf("rules out of order:\n%s", text)
	}
}
