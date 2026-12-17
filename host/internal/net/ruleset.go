// Package vmnet gives every microVM a network slot: a tap its VMM's own user may open, a host-side address that is
// the slot's alone, and a policy keyed by the slot. Every guest keeps the address baked into its image (GuestIP); the
// host translates per slot, so a clone is never renumbered.
//
// Two kinds of slot exist so bench/net can compare them:
//
//   - KindNetNS: a network namespace per slot holding the tap and one end of a veth pair; the namespace translates the
//     guest's address to the slot's (today's design, built through netlink instead of `ip` commands).
//   - KindTap: a tap in the host's namespace; one nftables table rewrites the guest's source address to the slot's
//     before connection tracking sees it, and back on the way out. No namespace, no veth.
//
// Both share one host table (Ruleset), keyed by the slot's host-side interface: a slot passes only its own source
// address; never reaches the metadata service, the host, another slot or a private range (unless its sandbox's network
// policy has allowVpc, which opens the deployment's private ranges alone); carries no IPv6; has a connection limit;
// and can be closed (no traffic at all) until the daemon releases it. A sandbox's IP rules (issue 968) are per slot:
// addresses it may always reach (cidrallow: any protocol, past its DNS and HTTP(S) redirects, never a Denied range),
// addresses it may not (cidrdeny), and whether it reaches nothing else outside its proxy and resolver (cidrstrict).
package vmnet

import (
	"fmt"
	"strings"
)

const (
	// GuestIP, GatewayIP, GatewayMAC and GuestMAC are baked into every image; every slot reproduces them.
	GuestIP    = "172.16.0.2"
	GatewayIP  = "172.16.0.1"
	GatewayMAC = "02:fc:00:00:00:01"
	GuestMAC   = "02:fc:00:00:00:02"
	// SlotCIDR holds the slots' own addresses: slot i owns 10.200.0.0 + 4i + 2 (a /30 per slot for KindNetNS).
	SlotCIDR = "10.200.0.0/16"
	// Table is the host's nftables table for every slot.
	Table = "odrnet"
	// DefaultConnLimit caps each slot's tracked connections.
	DefaultConnLimit = 4096
	// DefaultConnRate caps each slot's new connections per second unless a host sets its own: a CI job's package
	// installs open tens per second; a VM opening hundreds per second is scanning or flooding from the shared address.
	DefaultConnRate = 100
)

// Denied are the destinations no slot may reach (the VPC resolver is allowed before them). IPv6 is dropped whole.
var Denied = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.168.0.0/16", "224.0.0.0/3",
}

// VPCRanges are the private ranges a slot with allowVpc may reach (a sandbox's network policy, issue 415): the
// deployment's own networks. Loopback, link-local (the metadata service), the slots' own range and the rest of Denied
// stay closed to it.
var VPCRanges = []string{"10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16"}

// LogGroup is the NFLOG group every slot's new outbound connections are sent to (Host.Connections reads it).
const LogGroup = 7810

// Config is the host table's settings.
type Config struct {
	// Egress names the interfaces slots may leave through: the uplink, and in benchmarks a peer.
	Egress []string
	// Resolver is the DNS server slots may reach inside a denied range ("" for none).
	Resolver string
	// ConnLimit caps each slot's tracked connections (DefaultConnLimit when 0).
	ConnLimit int
	// ConnRate caps each slot's new connections per second: DefaultConnRate when 0, no cap only when negative.
	ConnRate int
	// NetNS names the network namespace the table and its slots live in ("" for the host's): a trust domain's own
	// namespace (Domains.Add).
	NetNS string
}

// Ruleset is the host table, loaded once per host. egress names the interfaces slots may leave through (the uplink,
// and in benchmarks a peer); resolver is the DNS server slots may reach in a denied range ("" for none).
func Ruleset(egress []string, resolver string, connLimit int) string {
	return RulesetFor(Config{Egress: egress, Resolver: resolver, ConnLimit: connLimit})
}

// RulesetFor renders the host table for c.
func RulesetFor(c Config) string {
	if c.ConnLimit <= 0 {
		c.ConnLimit = DefaultConnLimit
	}
	q := make([]string, len(c.Egress))
	for i, e := range c.Egress {
		q[i] = fmt.Sprintf("%q", e)
	}
	dns := ""
	if c.Resolver != "" {
		dns = fmt.Sprintf("\t\tip daddr %s udp dport 53 accept\n\t\tip daddr %s tcp dport 53 accept\n", c.Resolver, c.Resolver)
	}
	if c.ConnRate == 0 {
		c.ConnRate = DefaultConnRate
	}
	rate := ""
	if c.ConnRate > 0 {
		rate = fmt.Sprintf("\t\tct state new add @connrate { iif limit rate over %d/second burst %d packets } drop\n", c.ConnRate, c.ConnRate)
	}
	inputRate := ""
	if c.ConnRate > 0 {
		inputRate = fmt.Sprintf("\t\tiif @slots ct state new add @connrate { iif limit rate over %d/second burst %d packets } drop\n", c.ConnRate, c.ConnRate)
	}
	return fmt.Sprintf(`table inet %[1]s {
	set slots { type iface_index; }
	set taps { type iface_index; }
	set closed { type iface_index; }
	set pairs { type iface_index . ipv4_addr; }
	map xlat { type iface_index : ipv4_addr; }
	set portpolicy { type iface_index; }
	set ports { type iface_index . inet_proto . inet_service; }
	set connlimit { type iface_index; size 65535; flags dynamic; }
	set connrate { type iface_index; size 65535; flags dynamic,timeout; timeout 10s; }
	set egress { type ifname; elements = { %[2]s } }
	set dnsslots { type iface_index; }
	map dns { type iface_index : ipv4_addr . inet_service; }
	set proxyslots { type iface_index; }
	set strictproxy { type iface_index; }
	set vpcslots { type iface_index; }
	set cidrallow { type iface_index . ipv4_addr; flags interval; }
	set cidrdeny { type iface_index . ipv4_addr; flags interval; }
	set cidrstrict { type iface_index; }
	map httpproxy { type iface_index : ipv4_addr . inet_service; }
	map httpsproxy { type iface_index : ipv4_addr . inet_service; }

	chain slot_dns {
		type nat hook prerouting priority dstnat; policy accept;
		iif . ip daddr @cidrallow ip daddr != { %[5]s } accept
		iif @vpcslots iif . ip daddr @cidrallow ip daddr { %[12]s } ip daddr != %[7]s accept
		iif @dnsslots meta l4proto { tcp, udp } th dport 53 dnat ip to iif map @dns
		iif @proxyslots tcp dport 80 dnat ip to iif map @httpproxy
		iif @proxyslots tcp dport 443 dnat ip to iif map @httpsproxy
	}

	chain slot_pre {
		type filter hook prerouting priority raw; policy accept;
		iif != @slots accept
		iif @closed drop
		meta nfproto ipv6 drop
		iif . ip saddr != @pairs drop
		iif @taps ether saddr != %[3]s drop
		iif @taps ip saddr set iif map @xlat
	}

	chain slot_forward {
		type filter hook forward priority filter; policy accept;
		iif @closed drop
		oif @closed drop
		oif @slots ct state established,related accept
		oif @slots drop
		iif != @slots accept
		iif . ip daddr @cidrallow ip daddr != { %[5]s } goto slot_egress
		iif @vpcslots iif . ip daddr @cidrallow ip daddr { %[12]s } ip daddr != %[7]s goto slot_egress
		iif @dnsslots meta l4proto { tcp, udp } th dport 53 drop
		iif @proxyslots tcp dport { 80, 443 } drop
		iif @strictproxy drop
%[4]s		iif . ip daddr @cidrdeny drop
		iif @cidrstrict drop
		iif @vpcslots ip daddr { %[12]s } ip daddr != %[7]s goto slot_egress
		ip daddr { %[5]s } drop
		goto slot_egress
	}

	chain slot_egress {
		iif @portpolicy iif . meta l4proto . th dport != @ports drop
		ct state new add @connlimit { iif ct count over %[6]d } drop
%[9]s		oifname != @egress drop
		ct state new log group %[10]d
	}

	chain slot_input {
		type filter hook input priority filter; policy accept;
		iif @closed drop
		iif @slots ct state new add @connlimit { iif ct count over %[6]d } drop
%[11]s		iif @dnsslots ct status dnat meta l4proto { tcp, udp } accept
		iif @proxyslots ct status dnat meta l4proto tcp accept
		iif @slots drop
	}

	chain slot_nat {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr %[7]s oifname @egress masquerade
	}

	chain slot_out {
		type filter hook postrouting priority 300; policy accept;
		oif @closed drop
		oif @taps ip daddr set %[8]s
	}
}
`, Table, strings.Join(q, ", "), GuestMAC, dns, strings.Join(Denied, ", "), c.ConnLimit, SlotCIDR, GuestIP, rate, LogGroup, inputRate,
		strings.Join(VPCRanges, ", "))
}
