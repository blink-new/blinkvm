package host

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
)

// Image pulls run on the host, outside the sandbox's own network policy (issue 187). A caller-supplied reference must
// not reach the host's private network, so the registry is checked before the pull, and the Docker daemon's own
// outbound traffic is firewalled during it: a name that answers differently the second time, or a registry that
// redirects a blob download to a private host, meets the same refusal.

// pullCgroups are the services that make a pull's connections (cgroup v2 paths).
var pullCgroups = []string{"system.slice/docker.service", "system.slice/containerd.service"}

// registryHost is the registry an image reference pulls from, by Docker's rule: the first path part when it has a dot
// or a colon, is "localhost" or has an uppercase letter, else Docker Hub.
func registryHost(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	first, _, ok := strings.Cut(ref, "/")
	if !ok || !(strings.ContainsAny(first, ".:") || first == "localhost" || first != strings.ToLower(first)) {
		return "registry-1.docker.io"
	}
	if h, _, err := net.SplitHostPort(first); err == nil {
		first = h
	}
	return strings.Trim(first, "[]")
}

// checkPull refuses a registry that resolves to a private, link-local, loopback or metadata address unless the
// team's policy has allowVpc, and returns the private addresses an allowVpc pull may reach.
func checkPull(ctx context.Context, ref string, allowVPC bool, lookup func(context.Context, string) ([]net.IP, error)) ([]net.IP, error) {
	host := registryHost(ref)
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		var err error
		if ips, err = lookup(ctx, host); err != nil {
			return nil, fmt.Errorf("image registry %s: %w", host, err)
		}
	}
	var private []net.IP
	for _, ip := range ips {
		switch {
		case neverDialed(ip):
			// Loopback, link-local (the metadata service), unspecified: never, whatever the team's policy.
			return nil, fmt.Errorf("image registry %s resolves to %s, the host's loopback, a link-local or metadata address, or an unspecified address; no policy allows it", host, ip)
		case inPrivateRanges(ip):
			if !allowVPC {
				return nil, fmt.Errorf("image registry %s resolves to %s, a private address; the team's network policy does not allow the VPC", host, ip)
			}
			private = append(private, ip)
		}
	}
	return private, nil
}

func lookupIP(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out, nil
}

// pullRules are the outbound rules of the services that pull, for IPv4 (v6 false) or IPv6: DNS to the host's
// resolvers, the private addresses an allowVpc pull was checked against, and never the metadata service, link-local
// or loopback addresses, or the other private ranges.
func pullRules(v6 bool, nameservers []string, pinned []net.IP) [][]string {
	rules := [][]string{{"-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "RETURN"}}
	ours := func(ip net.IP) bool { return ip != nil && (ip.To4() == nil) == v6 }
	resolvers := nameservers
	if !v6 {
		resolvers = append([]string{"127.0.0.53"}, nameservers...)
	}
	for _, ns := range resolvers {
		if ours(net.ParseIP(ns)) {
			rules = append(rules,
				[]string{"-d", ns, "-p", "udp", "--dport", "53", "-j", "RETURN"},
				[]string{"-d", ns, "-p", "tcp", "--dport", "53", "-j", "RETURN"})
		}
	}
	for _, ip := range pinned {
		if ours(ip) && !neverDialed(ip) {
			rules = append(rules, []string{"-d", ip.String(), "-j", "RETURN"})
		}
	}
	never := []string{"169.254.0.0/16", "127.0.0.0/8", "0.0.0.0/8", "224.0.0.0/4"}
	if v6 {
		never = []string{"fe80::/10", "::1/128", "::/128", "ff00::/8", "fd00:ec2::/32"}
	}
	for _, cidr := range never {
		rules = append(rules, []string{"-d", cidr, "-j", "DROP"})
	}
	for _, cidr := range privateRanges {
		if strings.Contains(cidr, ":") == v6 {
			rules = append(rules, []string{"-d", cidr, "-j", "DROP"})
		}
	}
	return append(rules, []string{"-j", "RETURN"})
}

// applyPullRules writes the pull services' outbound rules (pinned: the private addresses an allowVpc pull may reach,
// nil between pulls). It fails closed: without the rules there is no pull.
func applyPullRules(ctx context.Context, pinned []net.IP) error {
	for _, v6 := range []bool{false, true} {
		tool := "iptables"
		if v6 {
			tool = "ip6tables"
		}
		x := func(args ...string) error {
			_, err := run(ctx, tool, append([]string{"-w"}, args...)...)
			return err
		}
		_ = x("-t", "filter", "-N", "ODR-PULL")
		if err := x("-t", "filter", "-F", "ODR-PULL"); err != nil {
			return err
		}
		for _, cg := range pullCgroups {
			jump := []string{"-m", "cgroup", "--path", cg, "-j", "ODR-PULL"}
			if x(append([]string{"-t", "filter", "-C", "OUTPUT"}, jump...)...) != nil {
				if err := x(append([]string{"-t", "filter", "-I", "OUTPUT", "1"}, jump...)...); err != nil {
					return err
				}
			}
		}
		for _, r := range pullRules(v6, nameservers(), pinned) {
			if err := x(append([]string{"-t", "filter", "-A", "ODR-PULL"}, r...)...); err != nil {
				return err
			}
		}
	}
	return nil
}

// pullMu serializes pulls: they share the pull services' rules, which one pull's pins and another's reset would
// otherwise rewrite mid-pull.
var pullMu sync.Mutex

// pull checks a reference's registry, then pulls it with the daemon's outbound traffic held to the check.
func pull(ctx context.Context, ref string, allowVPC bool) error {
	pullMu.Lock()
	defer pullMu.Unlock()
	pinned, err := checkPull(ctx, ref, allowVPC, lookupIP)
	if err != nil {
		log.Printf("egress: refused image pull %q: %v", ref, err)
		return err
	}
	if err := applyPullRules(ctx, pinned); err != nil {
		return fmt.Errorf("the image pull's outbound rules: %w", err)
	}
	defer func() { _ = applyPullRules(context.Background(), nil) }()
	log.Printf("egress: allowed image pull %q from %s", ref, registryHost(ref))
	_, err = run(ctx, "docker", "pull", "--quiet", ref)
	return err
}
