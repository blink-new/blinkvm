package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/dnsfilter"
)

// NetworkPolicy is a sandbox's outbound access.
//
//	open       everything except the instance metadata service and (unless AllowVPC) private address ranges
//	none       nothing at all
//	allowlist  HTTP and HTTPS to the listed host names only ("example.com", "*.example.com"); DNS only to the host's
//	           filtering resolver, which answers the listed names and refuses every other one (issue 187)
type NetworkPolicy struct {
	Mode     string   `json:"mode"`
	Allow    []string `json:"allow,omitempty"`
	AllowVPC bool     `json:"allowVpc,omitempty"`
	// AllowCidrs, DenyCidrs and CidrStrict are the sandbox's IP rules (issue 968): IPv4 addresses and blocks it may
	// always reach (any protocol, never a private range without AllowVPC, past the allow-list's redirects), ones it
	// may not, and with CidrStrict nothing else but its DNS (and, in an allow-list, its proxy).
	AllowCidrs []string `json:"allowCidrs,omitempty"`
	DenyCidrs  []string `json:"denyCidrs,omitempty"`
	CidrStrict bool     `json:"cidrStrict,omitempty"`
}

// maxIPRules is the most entries a sandbox's allowCidrs or denyCidrs holds.
const maxIPRules = 64

// ipRules parses a list of IP rules: a bare address is its /32, and anything but IPv4 is refused, never dropped (the
// bridge carries no IPv6, so a rule for it would be a promise it cannot keep).
func ipRules(list []string, what string) ([]string, error) {
	if len(list) > maxIPRules {
		return nil, fmt.Errorf("%s holds at most %d entries", what, maxIPRules)
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		var p netip.Prefix
		if strings.Contains(v, "/") {
			pp, err := netip.ParsePrefix(v)
			if err != nil {
				return nil, fmt.Errorf("%s: %q is not an IPv4 address or CIDR block", what, v)
			}
			p = pp
		} else {
			a, err := netip.ParseAddr(v)
			if err != nil {
				return nil, fmt.Errorf("%s: %q is not an IPv4 address or CIDR block", what, v)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !p.Addr().Is4() {
			return nil, fmt.Errorf("%s: %q is IPv6, which sandboxes do not carry", what, v)
		}
		out = append(out, p.Masked().String())
	}
	return out, nil
}

const (
	proxyHTTPPort  = "7080"
	proxyHTTPSPort = "7443"
	// proxyDNSPort is the filtering resolver on the bridge gateway, where the bridge's port 53 is redirected.
	proxyDNSPort = "7053"
)

var privateRanges = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"}

func (p NetworkPolicy) validate() error {
	if _, err := ipRules(p.AllowCidrs, "allowCidrs"); err != nil {
		return err
	}
	if _, err := ipRules(p.DenyCidrs, "denyCidrs"); err != nil {
		return err
	}
	switch p.Mode {
	case "", "open", "none":
		return nil
	case "allowlist":
		for _, a := range p.Allow {
			if !validHostPattern(a) {
				return fmt.Errorf("allow entry %q is not a host name or *.domain", a)
			}
		}
		return nil
	}
	return fmt.Errorf("network mode must be open, none or allowlist, not %q", p.Mode)
}

func validHostPattern(s string) bool {
	s = strings.TrimPrefix(s, "*.")
	if s == "" || len(s) > 253 {
		return false
	}
	for _, c := range s {
		if !(c == '.' || c == '-' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// allowed reports whether a host name matches the allowlist: the same test the filtering resolver applies, so a name
// the proxy accepts is one the resolver answers.
func (p NetworkPolicy) allowed(host string) bool {
	return dnsfilter.Match(p.Allow, host)
}

func nameservers() []string {
	var out []string
	for _, f := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "nameserver" && !strings.HasPrefix(fields[1], "127.") {
				out = append(out, fields[1])
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return out
}

func ipt(ctx context.Context, args ...string) error {
	_, err := run(ctx, "iptables", append([]string{"-w"}, args...)...)
	return err
}

// ensureChain creates a chain if missing, empties it, and makes sure `from` jumps to it.
func ensureChain(ctx context.Context, table, chain, from string, match ...string) error {
	_ = ipt(ctx, "-t", table, "-N", chain)
	if err := ipt(ctx, "-t", table, "-F", chain); err != nil {
		return err
	}
	jump := append(append([]string{}, match...), "-j", chain)
	if ipt(ctx, append([]string{"-t", table, "-C", from}, jump...)...) != nil {
		return ipt(ctx, append([]string{"-t", table, "-I", from, "1"}, jump...)...)
	}
	return nil
}

// applyNetwork writes the firewall rules for the sandbox bridge. The container's traffic leaves through the host's
// FORWARD chain (DOCKER-USER runs first) or, when redirected to the allowlist proxy, through INPUT.
func applyNetwork(ctx context.Context, p NetworkPolicy, subnet string, _ *egressProxy) error {
	if err := p.validate(); err != nil {
		return err
	}
	in := []string{"-i", bridgeName}
	// While the chains are rebuilt (emptied, then filled one rule at a time) a guard ahead of their jumps drops the
	// bridge's new flows, so none starts under a part-built policy; it goes only once the whole policy is in, and a
	// rebuild that fails leaves it, failing closed until a later one succeeds.
	guard := append(append([]string{}, in...), "-m", "conntrack", "!", "--ctstate", "RELATED,ESTABLISHED", "-j", "DROP")
	for _, from := range []string{"DOCKER-USER", "INPUT"} {
		if err := ipt(ctx, append([]string{"-t", "filter", "-I", from, "1"}, guard...)...); err != nil {
			return err
		}
	}
	if err := ensureChain(ctx, "filter", "ODR-FWD", "DOCKER-USER", in...); err != nil {
		return err
	}
	if err := ensureChain(ctx, "filter", "ODR-IN", "INPUT", in...); err != nil {
		return err
	}
	if err := ensureChain(ctx, "nat", "ODR-NAT", "PREROUTING", in...); err != nil {
		return err
	}
	add := func(table, chain string, rule ...string) error {
		return ipt(ctx, append([]string{"-t", table, "-A", chain}, rule...)...)
	}
	rules := [][]string{
		{"-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "RETURN"},
		{"-d", "169.254.0.0/16", "-j", "DROP"},
	}
	allowCidrs, _ := ipRules(p.AllowCidrs, "allowCidrs")
	denyCidrs, _ := ipRules(p.DenyCidrs, "denyCidrs")
	// The IP rules (issue 968): a private range stays closed to an allowed block without allowVpc, so they follow its
	// drops; an allowed address passes any protocol, and in an allow-list skips its redirects.
	privateDrops := func() [][]string {
		var out [][]string
		if !p.AllowVPC {
			for _, cidr := range privateRanges {
				if !strings.Contains(cidr, ":") {
					out = append(out, []string{"-d", cidr, "-j", "DROP"})
				}
			}
		}
		return out
	}
	in4 := [][]string{{"-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"}}
	switch p.Mode {
	case "none":
		rules = append(rules, []string{"-j", "DROP"})
	case "allowlist":
		// Nothing leaves the bridge directly, DNS included: every query, to any address, goes to the host's filtering
		// resolver, and HTTP and HTTPS to the proxy. An allowed address is the exception, reached as it is.
		for _, cidr := range allowCidrs {
			if err := add("nat", "ODR-NAT", "-d", cidr, "-j", "RETURN"); err != nil {
				return err
			}
		}
		if len(allowCidrs) > 0 {
			rules = append(rules, privateDrops()...)
		}
		for _, cidr := range allowCidrs {
			rules = append(rules, []string{"-d", cidr, "-j", "RETURN"})
		}
		rules = append(rules, []string{"-j", "DROP"})
		in4 = append(in4,
			[]string{"-p", "tcp", "--dport", proxyHTTPPort, "-j", "ACCEPT"},
			[]string{"-p", "tcp", "--dport", proxyHTTPSPort, "-j", "ACCEPT"},
			[]string{"-p", "udp", "--dport", proxyDNSPort, "-j", "ACCEPT"},
			[]string{"-p", "tcp", "--dport", proxyDNSPort, "-j", "ACCEPT"})
		for _, r := range [][3]string{{"tcp", "80", proxyHTTPPort}, {"tcp", "443", proxyHTTPSPort}, {"udp", "53", proxyDNSPort}, {"tcp", "53", proxyDNSPort}} {
			if err := add("nat", "ODR-NAT", "-p", r[0], "--dport", r[1], "-j", "REDIRECT", "--to-ports", r[2]); err != nil {
				return err
			}
		}
	default: // open
		// Docker's embedded DNS forwards to the host's resolver on the gateway (containerDNS), which answers every
		// name in open mode; queries to other resolvers go out as before.
		if gw, err := gatewayIP(subnet); err == nil {
			in4 = append(in4,
				[]string{"-p", "udp", "--dport", proxyDNSPort, "-j", "ACCEPT"},
				[]string{"-p", "tcp", "--dport", proxyDNSPort, "-j", "ACCEPT"})
			for _, proto := range []string{"udp", "tcp"} {
				if err := add("nat", "ODR-NAT", "-d", gw, "-p", proto, "--dport", "53", "-j", "REDIRECT", "--to-ports", proxyDNSPort); err != nil {
					return err
				}
			}
		}
		for _, ns := range nameservers() {
			rules = append(rules,
				[]string{"-d", ns, "-p", "udp", "--dport", "53", "-j", "RETURN"},
				[]string{"-d", ns, "-p", "tcp", "--dport", "53", "-j", "RETURN"})
		}
		rules = append(rules, privateDrops()...)
		for _, cidr := range allowCidrs {
			rules = append(rules, []string{"-d", cidr, "-j", "RETURN"})
		}
		for _, cidr := range denyCidrs {
			rules = append(rules, []string{"-d", cidr, "-j", "DROP"})
		}
		if p.CidrStrict {
			rules = append(rules, []string{"-j", "DROP"})
		} else {
			rules = append(rules, []string{"-j", "RETURN"})
		}
	}
	in4 = append(in4, []string{"-j", "DROP"})
	for _, r := range rules {
		if err := add("filter", "ODR-FWD", r...); err != nil {
			return err
		}
	}
	for _, r := range in4 {
		if err := add("filter", "ODR-IN", r...); err != nil {
			return err
		}
	}
	// Every guard goes, those earlier failed rebuilds left too (a flow the part-built chain returned met it either
	// way, ahead of the chain's jump or after it): deleted until none is left (iptables answers an error), up to one per
	// rebuild for the last 64.
	for _, from := range []string{"DOCKER-USER", "INPUT"} {
		for i := 0; i < 64 && ipt(ctx, append([]string{"-t", "filter", "-D", from}, guard...)...) == nil; i++ {
		}
	}
	return nil
}

// buildBridge is Docker's default bridge, where `docker build` runs a template's RUN steps.
const buildBridge = "docker0"

// buildRules are the outbound rules for a template build's RUN steps, those of an open sandbox without allowVpc: the
// internet, DNS to the host's resolvers, and never the instance metadata service or a private address range.
func buildRules(nameservers []string) [][]string {
	rules := [][]string{
		{"-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "RETURN"},
		{"-d", "169.254.0.0/16", "-j", "DROP"},
	}
	for _, ns := range nameservers {
		rules = append(rules,
			[]string{"-d", ns, "-p", "udp", "--dport", "53", "-j", "RETURN"},
			[]string{"-d", ns, "-p", "tcp", "--dport", "53", "-j", "RETURN"})
	}
	for _, cidr := range privateRanges {
		if !strings.Contains(cidr, ":") {
			rules = append(rules, []string{"-d", cidr, "-j", "DROP"})
		}
	}
	return append(rules, []string{"-j", "RETURN"})
}

// applyBuildNetwork polices a template build. A Dockerfile is the caller's code, and its RUN steps run in containers
// on Docker's default bridge, outside the sandbox bridge's rules; without this they could reach the VPC and the host.
// Fails closed: no rules, no build.
func applyBuildNetwork(ctx context.Context) error {
	in := []string{"-i", buildBridge}
	if err := ensureChain(ctx, "filter", "ODR-BUILD-FWD", "DOCKER-USER", in...); err != nil {
		return err
	}
	if err := ensureChain(ctx, "filter", "ODR-BUILD-IN", "INPUT", in...); err != nil {
		return err
	}
	for _, r := range buildRules(nameservers()) {
		if err := ipt(ctx, append([]string{"-t", "filter", "-A", "ODR-BUILD-FWD"}, r...)...); err != nil {
			return err
		}
	}
	for _, r := range [][]string{{"-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"}, {"-j", "DROP"}} {
		if err := ipt(ctx, append([]string{"-t", "filter", "-A", "ODR-BUILD-IN"}, r...)...); err != nil {
			return err
		}
	}
	return nil
}

// setNetwork applies a policy and starts or stops the allowlist proxy.
func (h *Host) setNetwork(ctx context.Context, p NetworkPolicy) error {
	if p.Mode == "" {
		p.Mode = "open"
	}
	if err := p.validate(); err != nil {
		return err
	}
	h.mu.Lock()
	h.network = p
	px := h.egress
	h.mu.Unlock()
	if p.Mode == "allowlist" || p.Mode == "open" {
		if err := h.startDNS(p); err != nil {
			return err
		}
	} else {
		h.mu.Lock()
		s := h.dns
		h.mu.Unlock()
		if pfx, err := netip.ParsePrefix(h.cfg.Subnet); err == nil && s != nil {
			s.Remove(pfx)
		}
	}
	if p.Mode == "allowlist" && px == nil {
		gw, err := gatewayIP(h.cfg.Subnet)
		if err != nil {
			return err
		}
		px = &egressProxy{policy: func() NetworkPolicy {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.network
		}}
		if err := px.start(gw); err != nil {
			return err
		}
		h.mu.Lock()
		h.egress = px
		h.mu.Unlock()
	}
	return applyNetwork(ctx, p, h.cfg.Subnet, px)
}

func (h *Host) handleNetwork(w http.ResponseWriter, r *http.Request) {
	var p NetworkPolicy
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	if err := h.setNetwork(r.Context(), p); err != nil {
		writeErr(w, 400, "network_failed", err.Error())
		return
	}
	writeJSON(w, 200, p)
}

// startDNS starts the allowlist's filtering resolver on the bridge gateway (once) and gives the bridge's subnet the
// policy's allow-list. Its decisions go to the egress log (issue 48).
func (h *Host) startDNS(p NetworkPolicy) error {
	subnet, err := netip.ParsePrefix(h.cfg.Subnet)
	if err != nil {
		return err
	}
	h.mu.Lock()
	s := h.dns
	h.mu.Unlock()
	if s == nil {
		gw, err := gatewayIP(h.cfg.Subnet)
		if err != nil {
			return err
		}
		ns := nameservers()
		if len(ns) == 0 {
			return errors.New("no upstream resolver for the allowlist's DNS")
		}
		s = dnsfilter.New(ns)
		port, _ := strconv.Atoi(proxyDNSPort)
		if err := s.Listen(context.Background(), netip.AddrPortFrom(netip.MustParseAddr(gw), uint16(port))); err != nil {
			return fmt.Errorf("the allowlist's DNS: %w", err)
		}
		h.mu.Lock()
		h.dns = s
		h.mu.Unlock()
	}
	s.Set(subnet, dnsfilter.Policy{Allow: p.Allow, AllowAll: p.Mode == "open", Log: func(d dnsfilter.Decision) {
		verdict := "refused"
		if d.Allowed {
			verdict = "allowed"
		}
		log.Printf("egress: dns %s %s %q from %s %v", verdict, d.Type, d.Name, d.Client, d.Addrs)
	}})
	return nil
}

// containerDNS points a sandbox container's DNS at the host's resolver on the bridge gateway. Docker's embedded DNS
// (127.0.0.11 in the container) forwards to it from the container's network namespace, through the bridge's rules;
// left to its default it forwards to the host's loopback resolver from the host's namespace, where no sandbox rule
// applies, and an allowlist sandbox could resolve any name (issue 187).
func containerDNS(subnet string) []string {
	gw, err := gatewayIP(subnet)
	if err != nil {
		return nil
	}
	return []string{"--dns", gw}
}

// gatewayIP is the first address of the bridge subnet, where the host listens for the container.
func gatewayIP(subnet string) (string, error) {
	ip, _, err := net.ParseCIDR(subnet)
	if err != nil {
		return "", err
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return "", errors.New("subnet must be IPv4")
	}
	gw := make(net.IP, 4)
	copy(gw, ip4)
	gw[3]++
	return gw.String(), nil
}

// egressProxy is the allowlist's transparent proxy. HTTPS connections are matched on the TLS server name (SNI) and
// HTTP requests on the Host header, then dialled by name from the host, so a client cannot claim an allowed name and
// reach a different address.
type egressProxy struct {
	policy func() NetworkPolicy
	once   sync.Once
}

func (e *egressProxy) start(gw string) error {
	ls, err := net.Listen("tcp", net.JoinHostPort(gw, proxyHTTPSPort))
	if err != nil {
		return err
	}
	lh, err := net.Listen("tcp", net.JoinHostPort(gw, proxyHTTPPort))
	if err != nil {
		ls.Close()
		return err
	}
	go e.serve(ls, true)
	go e.serve(lh, false)
	return nil
}

func (e *egressProxy) serve(l net.Listener, tls bool) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go e.handle(c, tls)
	}
}

func (e *egressProxy) handle(c net.Conn, tls bool) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(c, 16<<10)
	var host, port string
	if tls {
		host = peekSNI(br)
		port = "443"
	} else {
		host = peekHost(br)
		port = "80"
	}
	_ = c.SetReadDeadline(time.Time{})
	p := e.policy()
	if host == "" || !p.allowed(host) {
		log.Printf("egress: refused %q (port %s)", host, port)
		return
	}
	log.Printf("egress: allowed %q (port %s)", host, port)
	d := net.Dialer{Timeout: 10 * time.Second}
	up, err := dialAllowed(context.Background(), p, host, port, lookupIP, func(addr string) (net.Conn, error) {
		return d.Dial("tcp", addr)
	})
	if err != nil {
		log.Printf("egress: refused %q (port %s): %v", host, port, err)
		return
	}
	defer up.Close()
	go func() {
		_, _ = io.Copy(up, br)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	_, _ = io.Copy(c, up)
}

// neverDialed are addresses no sandbox reaches whatever its policy: the host's loopback, link-local addresses (the
// instance metadata service and its credentials among them), unspecified and multicast addresses. AllowVPC opens the
// private ranges, never these.
//
// The test is on the address itself, after resolution, and covers IPv4, IPv6 and IPv4-mapped forms
// (::ffff:127.0.0.1, ::ffff:169.254.169.254) and the IPv6 metadata address (fd00:ec2::254, inside fc00::/7).
func neverDialed(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() ||
		ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || metadataV6.Contains(ip) || zeroNet.Contains(ip)
}

var (
	// metadataV6 holds the instance metadata service's IPv6 address (fd00:ec2::254) and its siblings.
	_, metadataV6, _ = net.ParseCIDR("fd00:ec2::/32")
	// zeroNet is 0.0.0.0/8 ("this network"): 0.0.0.0 and its neighbours reach the host itself.
	_, zeroNet, _ = net.ParseCIDR("0.0.0.0/8")
)

// inPrivateRanges reports whether ip is in a private range (the VPC's), which AllowVPC opens.
func inPrivateRanges(ip net.IP) bool {
	for _, cidr := range privateRanges {
		_, n, _ := net.ParseCIDR(cidr)
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// dialAllowed resolves host and connects to the first of its addresses the policy may reach. Each address is checked
// after this resolution and dialled as that address, so a name that answers differently the second time is judged
// by what it answers now.
func dialAllowed(ctx context.Context, p NetworkPolicy, host, port string, lookup func(context.Context, string) ([]net.IP, error), dial func(addr string) (net.Conn, error)) (net.Conn, error) {
	ips, err := lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	last := fmt.Errorf("no address the policy allows")
	for _, ip := range ips {
		if !dialable(p, ip) {
			last = fmt.Errorf("%s is not an address the policy allows", ip)
			continue
		}
		c, err := dial(net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// dialable reports whether the allowlist's proxy may connect to ip for a policy. The proxy serves only an allow-list,
// whose hosts are named, and a named host wins over the policy's denyCidrs and cidrStrict (as an allowed host does over
// a denied range in E2B's allowOut and denyOut); its private ranges stay closed without allowVpc.
func dialable(p NetworkPolicy, ip net.IP) bool {
	return !neverDialed(ip) && (p.AllowVPC || !inPrivateRanges(ip))
}

func isPrivate(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, cidr := range privateRanges {
		_, n, _ := net.ParseCIDR(cidr)
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// peekHost reads the Host header of an HTTP request without consuming it.
func peekHost(br *bufio.Reader) string {
	for n := 512; n <= 16<<10; n *= 2 {
		b, err := br.Peek(n)
		if i := bytes.Index(b, []byte("\r\n\r\n")); i >= 0 || err != nil {
			for _, line := range strings.Split(string(b), "\r\n") {
				if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "host") {
					h := strings.TrimSpace(v)
					if hh, _, err := net.SplitHostPort(h); err == nil {
						h = hh
					}
					return h
				}
			}
			return ""
		}
	}
	return ""
}

// peekSNI reads the server name from a TLS ClientHello without consuming it.
func peekSNI(br *bufio.Reader) string {
	hdr, err := br.Peek(5)
	if err != nil || hdr[0] != 0x16 {
		return ""
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if n > 16<<10-5 {
		return ""
	}
	b, err := br.Peek(5 + n)
	if err != nil {
		return ""
	}
	return parseSNI(b[5:])
}

func parseSNI(b []byte) string {
	// Handshake: type(1) len(3) version(2) random(32) session_id cipher_suites compression extensions
	if len(b) < 42 || b[0] != 0x01 {
		return ""
	}
	p := 38
	if p >= len(b) {
		return ""
	}
	p += 1 + int(b[p])
	if p+2 > len(b) {
		return ""
	}
	p += 2 + (int(b[p])<<8 | int(b[p+1]))
	if p >= len(b) {
		return ""
	}
	p += 1 + int(b[p])
	if p+2 > len(b) {
		return ""
	}
	end := p + 2 + (int(b[p])<<8 | int(b[p+1]))
	p += 2
	if end > len(b) {
		end = len(b)
	}
	for p+4 <= end {
		typ := int(b[p])<<8 | int(b[p+1])
		l := int(b[p+2])<<8 | int(b[p+3])
		p += 4
		if p+l > end {
			return ""
		}
		if typ == 0 && l >= 5 {
			q := p + 2
			for q+3 <= p+l {
				nameType := b[q]
				nl := int(b[q+1])<<8 | int(b[q+2])
				q += 3
				if q+nl > p+l {
					return ""
				}
				if nameType == 0 {
					return string(b[q : q+nl])
				}
				q += nl
			}
		}
		p += l
	}
	return ""
}
