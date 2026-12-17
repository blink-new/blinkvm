package secretproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

const localIPCacheTTL = 30 * time.Second

var (
	localIPCacheMu      sync.Mutex
	localIPCacheAt      time.Time
	localIPCacheEntries map[netip.Addr]bool

	// privatePrefixes holds RFC 1918, CGNAT, and IPv6 ULA ranges blocked on upstream dials.
	privatePrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fc00::/7"),
	}
	// neverDialPrefixes holds addresses no sandbox may ever reach via the egress proxy
	// (loopback, link-local / IMDS IPv4 & IPv6, "this network", multicast, unspecified,
	// IETF protocol assignments, benchmarking, NAT64, IPv4-mapped/translated, 6to4, site-local).
	neverDialPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("224.0.0.0/3"),
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("::ffff:0:0/96"),
		netip.MustParsePrefix("::ffff:0:0:0/96"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("fec0::/10"),
		netip.MustParsePrefix("fd00:ec2::/32"),
		netip.MustParsePrefix("ff00::/8"),
	}
)

// SafeDialer resolves upstream hostnames on the host, rejects private/link-local/metadata/loopback
// addresses (preventing SSRF and DNS rebinding), and dials the verified IP directly.
type SafeDialer struct {
	// LookupIP resolves a hostname to IP addresses (defaults to net.DefaultResolver.LookupNetIP).
	LookupIP func(ctx context.Context, host string) ([]netip.Addr, error)
	// DialContext connects to a verified IP:port (defaults to (&net.Dialer{Timeout: 10s}).DialContext).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// LocalIPs optionally overrides host interface IP discovery for tests.
	LocalIPs func() []netip.Addr
	// AllowPrivateDial, for local tests only, permits dialing loopback/private test servers.
	AllowPrivateDial bool
	// IPv4Only refuses every upstream address but IPv4, as a sandbox's own network slot does (it carries no IPv6), so
	// the proxy never reaches an upstream the guest could not.
	IPv4Only bool
}

func (d *SafeDialer) isLocalHostIP(addr netip.Addr) bool {
	target := addr.WithZone("").Unmap()
	if d.LocalIPs != nil {
		for _, ip := range d.LocalIPs() {
			if ip.IsValid() && ip.WithZone("").Unmap() == target {
				return true
			}
		}
		return false
	}
	now := time.Now()
	localIPCacheMu.Lock()
	defer localIPCacheMu.Unlock()
	if localIPCacheEntries == nil || now.Sub(localIPCacheAt) >= localIPCacheTTL {
		entries := make(map[netip.Addr]bool)
		if ifAddrs, err := net.InterfaceAddrs(); err == nil {
			for _, ia := range ifAddrs {
				var ip net.IP
				switch v := ia.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if parsed, ok := netip.AddrFromSlice(ip); ok {
					entries[parsed.WithZone("").Unmap()] = true
				}
			}
		}
		localIPCacheEntries = entries
		localIPCacheAt = now
	}
	return localIPCacheEntries[target]
}

// isDialable reports whether addr may be connected to by the egress proxy.
func (d *SafeDialer) isDialable(addr netip.Addr, explicitAllowIPs map[netip.Addr]bool) bool {
	if !addr.IsValid() {
		return false
	}
	if d.IPv4Only && !addr.Unmap().Is4() {
		return false
	}
	if d.AllowPrivateDial {
		return true
	}
	if addr.Zone() != "" || addr.Is4In6() {
		return false
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() || addr.IsMulticast() || addr.IsInterfaceLocalMulticast() {
		return false
	}
	for _, pfx := range neverDialPrefixes {
		if pfx.Contains(addr) {
			return false
		}
	}
	if d.isLocalHostIP(addr) {
		return false
	}
	for _, pfx := range privatePrefixes {
		if pfx.Contains(addr) {
			return false
		}
	}
	_ = explicitAllowIPs
	return true
}

// IPRules are a sandbox's own IP rules (issue 968), which the proxy keeps to as the sandbox's slot does: addresses
// it may always reach, ones it may not, and with Strict nothing else.
type IPRules struct {
	Allow, Deny []netip.Prefix
	Strict      bool
}

// ipCheck is one dial's IP rules: the sandbox's (nil for none), and whether its allow-list named the host, which then
// wins over a denied range (as an allowed host does over a denied one in E2B's allowOut and denyOut).
type ipCheck struct {
	rules *IPRules
	named bool
}

// admits says whether the dial may reach addr under the sandbox's IP rules.
func (c *ipCheck) admits(addr netip.Addr) bool {
	if c == nil || c.rules == nil {
		return true
	}
	a := addr.Unmap()
	for _, p := range c.rules.Allow {
		if p.Contains(a) {
			return true
		}
	}
	if c.named {
		return true
	}
	for _, p := range c.rules.Deny {
		if p.Contains(a) {
			return false
		}
	}
	return !c.rules.Strict
}

func (d *SafeDialer) dialHostPort(ctx context.Context, host, port string, explicitAllowIPs map[netip.Addr]bool, ip *ipCheck) (net.Conn, error) {
	dial := d.DialContext
	if dial == nil {
		nd := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		dial = nd.DialContext
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !d.isDialable(addr, explicitAllowIPs) || !ip.admits(addr) {
			return nil, errors.New("upstream address refused by egress policy")
		}
		return dial(ctx, "tcp", net.JoinHostPort(addr.Unmap().String(), port))
	}

	lookup := d.LookupIP
	if lookup == nil {
		network := "ip"
		if d.IPv4Only {
			network = "ip4"
		}
		lookup = func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, network, h)
		}
	}
	addrs, err := lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve upstream host: %w", err)
	}
	if len(addrs) == 0 {
		return nil, errors.New("upstream host resolved to no addresses")
	}

	var lastErr error = errors.New("no dialable upstream address")
	for _, addr := range addrs {
		if !d.isDialable(addr, nil) || !ip.admits(addr) {
			lastErr = errors.New("upstream address refused by egress policy")
			continue
		}
		conn, err := dial(ctx, "tcp", net.JoinHostPort(addr.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
