//go:build linux

package vmnet

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Kind is how a slot is built.
type Kind string

const (
	KindNetNS Kind = "netns"
	KindTap   Kind = "tap"
)

// Host holds what every slot on a host shares: the loaded table and a lasting nftables connection.
type Host struct {
	nftMu                            sync.Mutex // serializes nft, nftClosed, newNFT, and each slot's mirrored nftables flags
	nft                              *nftables.Conn
	newNFT                           func() (*nftables.Conn, error)
	nftClosed                        bool
	table                            *nftables.Table
	slots, taps, closed, pairs, xlat *nftables.Set
	portpolicy, ports                *nftables.Set
	dnsslots, dns                    *nftables.Set
	proxyslots, strictproxy          *nftables.Set
	vpcslots                         *nftables.Set
	cidrallow, cidrdeny, cidrstrict  *nftables.Set
	httpproxy, httpsproxy            *nftables.Set
	mu                               sync.Mutex
	bySlotIf                         map[int]int // host-side ifindex to slot index, for the connection log
	connLog                          *connLog
	guestIP, gatewayIP               netip.Addr
	gatewayMAC, guestMAC             net.HardwareAddr
	// ns names the network namespace the table and its taps live in ("" for the host's); nsfd holds it open.
	ns   string
	nsfd int
	// onVPC opens or closes the private ranges at a domain's uplink (Domains.setVPC; nil for a table of its own), and
	// vpcSlots counts this table's slots with them open: the uplink opens with the first and closes with the last.
	vpcMu    sync.Mutex
	vpcSlots int
	onVPC    func(on bool) error
	// forgetConns, when set, stands in for dropping a slot's tracked connections (tests without CAP_NET_ADMIN).
	forgetConns func(*Slot) error
}

// domainVPC counts a slot's private ranges opening (+1) or closing (-1) and opens or closes the domain's uplink with
// the first or the last.
func (h *Host) domainVPC(delta int) error {
	h.vpcMu.Lock()
	defer h.vpcMu.Unlock()
	before := h.vpcSlots
	after := max(0, before+delta)
	if h.onVPC != nil && (before == 0) != (after == 0) {
		if err := h.onVPC(after > 0); err != nil {
			return err
		}
	}
	h.vpcSlots = after
	return nil
}

// inNS runs f on a thread inside the host's namespace (or right here for the host's own), so the netlink calls,
// tap ioctls and /proc/sys writes in f apply there. A thread that cannot return is dropped, never reused.
func (h *Host) inNS(f func() error) error {
	if h.ns == "" {
		return f()
	}
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		self, err := netns.Get()
		if err != nil {
			errc <- err
			return
		}
		defer self.Close()
		if err := netns.Set(netns.NsHandle(h.nsfd)); err != nil {
			errc <- err
			return
		}
		err = f()
		if netns.Set(self) == nil {
			runtime.UnlockOSThread()
		}
		errc <- err
	}()
	return <-errc
}

// Setup turns on forwarding, loads the table (replacing an older one) and opens the connection slots use.
func Setup(egress []string, resolver string, connLimit int) (*Host, error) {
	return SetupWith(Config{Egress: egress, Resolver: resolver, ConnLimit: connLimit})
}

// rulesetText is the table SetupWith loads (RulesetFor); a test on a kernel without some feature loads it trimmed.
var rulesetText = RulesetFor

// SetupWith is Setup with every setting. With c.NetNS set, the table and every slot it builds live in that
// (existing, named) network namespace.
func SetupWith(c Config) (*Host, error) {
	nsfd := -1
	nftOpts := []nftables.ConnOption{nftables.AsLasting()}
	nft := []string{"nft"}
	if c.NetNS != "" {
		fd, err := unix.Open(filepath.Join("/var/run/netns", c.NetNS), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("namespace %s: %w", c.NetNS, err)
		}
		nsfd = fd
		nftOpts = append(nftOpts, nftables.WithNetNSFd(fd))
		nft = []string{"ip", "netns", "exec", c.NetNS, "nft"}
	}
	probe := &Host{ns: c.NetNS, nsfd: nsfd}
	if err := probe.inNS(func() error {
		return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0)
	}); err != nil {
		return nil, err
	}
	if c.NetNS == "" {
		acceptForwardInIptables()
	}
	_ = exec.Command(nft[0], append(nft[1:], "delete", "table", "inet", Table)...).Run()
	cmd := exec.Command(nft[0], append(nft[1:], "-f", "-")...)
	cmd.Stdin = strings.NewReader(rulesetText(c))
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("load table: %v: %s", err, out)
	}
	openNFT := func() (*nftables.Conn, error) {
		return nftables.New(nftOpts...)
	}
	conn, err := openNFT()
	if err != nil {
		return nil, err
	}
	t := &nftables.Table{Name: Table, Family: nftables.TableFamilyINet}
	h := &Host{nft: conn, newNFT: openNFT, table: t,
		slots:  &nftables.Set{Table: t, Name: "slots", KeyType: nftables.TypeIFIndex},
		taps:   &nftables.Set{Table: t, Name: "taps", KeyType: nftables.TypeIFIndex},
		closed: &nftables.Set{Table: t, Name: "closed", KeyType: nftables.TypeIFIndex},
		pairs: &nftables.Set{Table: t, Name: "pairs", Concatenation: true,
			KeyType: nftables.MustConcatSetType(nftables.TypeIFIndex, nftables.TypeIPAddr)},
		xlat:       &nftables.Set{Table: t, Name: "xlat", IsMap: true, KeyType: nftables.TypeIFIndex, DataType: nftables.TypeIPAddr},
		portpolicy: &nftables.Set{Table: t, Name: "portpolicy", KeyType: nftables.TypeIFIndex},
		ports: &nftables.Set{Table: t, Name: "ports", Concatenation: true,
			KeyType: nftables.MustConcatSetType(nftables.TypeIFIndex, nftables.TypeInetProto, nftables.TypeInetService)},
		dnsslots: &nftables.Set{Table: t, Name: "dnsslots", KeyType: nftables.TypeIFIndex},
		dns: &nftables.Set{Table: t, Name: "dns", IsMap: true, KeyType: nftables.TypeIFIndex,
			DataType: nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeInetService)},
		proxyslots:  &nftables.Set{Table: t, Name: "proxyslots", KeyType: nftables.TypeIFIndex},
		strictproxy: &nftables.Set{Table: t, Name: "strictproxy", KeyType: nftables.TypeIFIndex},
		vpcslots:    &nftables.Set{Table: t, Name: "vpcslots", KeyType: nftables.TypeIFIndex},
		cidrallow: &nftables.Set{Table: t, Name: "cidrallow", Concatenation: true, Interval: true,
			KeyType: nftables.MustConcatSetType(nftables.TypeIFIndex, nftables.TypeIPAddr)},
		cidrdeny: &nftables.Set{Table: t, Name: "cidrdeny", Concatenation: true, Interval: true,
			KeyType: nftables.MustConcatSetType(nftables.TypeIFIndex, nftables.TypeIPAddr)},
		cidrstrict: &nftables.Set{Table: t, Name: "cidrstrict", KeyType: nftables.TypeIFIndex},
		httpproxy: &nftables.Set{Table: t, Name: "httpproxy", IsMap: true, KeyType: nftables.TypeIFIndex,
			DataType: nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeInetService)},
		httpsproxy: &nftables.Set{Table: t, Name: "httpsproxy", IsMap: true, KeyType: nftables.TypeIFIndex,
			DataType: nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeInetService)},
		bySlotIf: map[int]int{}, ns: c.NetNS, nsfd: nsfd,
		guestIP: netip.MustParseAddr(GuestIP), gatewayIP: netip.MustParseAddr(GatewayIP)}
	h.gatewayMAC, _ = net.ParseMAC(GatewayMAC)
	h.guestMAC, _ = net.ParseMAC(GuestMAC)
	return h, nil
}

// discardNFTLocked closes the current lasting nftables connection so buffered partial messages or sticky errors are
// dropped without flushing, and opens a fresh replacement when possible. Caller must hold h.nftMu.
func (h *Host) discardNFTLocked() {
	if h.nft != nil {
		_ = h.nft.CloseLasting()
		h.nft = nil
	}
	if !h.nftClosed && h.newNFT != nil {
		if conn, err := h.newNFT(); err == nil {
			h.nft = conn
		}
	}
}

// flushNFTLocked runs fn to queue one atomic nftables batch and flushes it. Any enqueue or flush error drops and
// replaces the connection instead of leaving partial queued messages behind. Caller must hold h.nftMu.
func (h *Host) flushNFTLocked(fn func(c *nftables.Conn) error) error {
	if h.nftClosed {
		return fmt.Errorf("vmnet: host closed")
	}
	if h.nft == nil {
		if h.newNFT == nil {
			return fmt.Errorf("vmnet: nftables connection closed")
		}
		conn, err := h.newNFT()
		if err != nil {
			return err
		}
		h.nft = conn
	}
	if err := fn(h.nft); err != nil {
		h.discardNFTLocked()
		return err
	}
	if err := h.nft.Flush(); err != nil {
		h.discardNFTLocked()
		return err
	}
	return nil
}

// Close releases the host's nftables connection.
func (h *Host) Close() {
	h.nftMu.Lock()
	h.nftClosed = true
	if h.nft != nil {
		_ = h.nft.CloseLasting()
		h.nft = nil
	}
	nsfd := h.nsfd
	h.nsfd = -1
	h.nftMu.Unlock()
	if nsfd >= 0 {
		_ = unix.Close(nsfd)
	}
}

// NetNS names the namespace the table and its slots live in ("" for the host's).
func (h *Host) NetNS() string { return h.ns }

// Slot is one VM's network.
type Slot struct {
	Index int
	Kind  Kind
	// Tap is the tap's name as the VMM sees it; NetNS is the namespace path the VMM joins ("" for the host's).
	Tap   string
	NetNS string
	// Addr is the slot's own address: what the guest's traffic carries once it leaves the slot.
	Addr       netip.Addr
	hostIf     string // the host-side interface: the tap (KindTap) or the veth end (KindNetNS)
	hostIdx    int
	registered bool
	isClosed   bool
	dnsOn      bool // the slot's DNS goes to its own resolver (SetDNS)
	dnsAddr    netip.AddrPort
	proxyOn    bool // the slot's TCP 80/443 go to the host secret egress proxy (SetProxy)
	strictOn   bool // all non-DNAT forwarded egress from the slot is dropped (allowlist mode)
	vpcOn      bool // the deployment's private ranges are open to the slot (allowVpc, SetVPC)
	// ipAllow, ipDeny and ipStrict are the slot's IP rules (SetIPRules, issue 968): its elements in cidrallow and
	// cidrdeny, and whether it is in cidrstrict.
	ipAllow, ipDeny []IPRange
	ipStrict        bool
	proxyHTTP       netip.AddrPort
	proxyHTTPS      netip.AddrPort
	ports           []Port
	policy          bool
	h               *Host
}

// Addrs returns slot i's own address and, for KindNetNS, the host end of its /30.
func Addrs(i int) (own, hostEnd netip.Addr) {
	base := binary.BigEndian.Uint32(netip.MustParseAddr("10.200.0.0").AsSlice()) + uint32(i)*4
	var a, b [4]byte
	binary.BigEndian.PutUint32(a[:], base+2)
	binary.BigEndian.PutUint32(b[:], base+1)
	return netip.AddrFrom4(a), netip.AddrFrom4(b)
}

func ifindexBytes(i int) []byte {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, uint32(i))
	return b
}

// Build makes slot i for a VMM running as uid:gid; gid -1 sets no group on the tap, so the owner alone may attach
// (with both set, the kernel requires both to match). A closed slot passes no traffic until Release.
func (h *Host) Build(kind Kind, i, uid, gid int, closed bool) (*Slot, error) {
	own, hostEnd := Addrs(i)
	s := &Slot{Index: i, Kind: kind, Addr: own, h: h}
	// A slot left by a daemon that died is replaced, never reused.
	_ = h.inNS(func() error {
		for _, name := range []string{"odrt" + strconv.Itoa(i), "odrv" + strconv.Itoa(i)} {
			if l, err := netlink.LinkByName(name); err == nil {
				_ = netlink.LinkDel(l)
			}
		}
		return nil
	})
	_ = netns.DeleteNamed("odrn" + strconv.Itoa(i))
	var err error
	switch kind {
	case KindTap:
		s.Tap, s.hostIf = "odrt"+strconv.Itoa(i), "odrt"+strconv.Itoa(i)
		if h.ns != "" {
			s.NetNS = filepath.Join("/var/run/netns", h.ns)
		}
		err = h.inNS(func() error { return h.buildTap(s, uid, gid) })
	case KindNetNS:
		// "odrv", not today's "odrh": the old design's iptables rules match "odrh*" and must not catch these slots.
		s.Tap, s.hostIf, s.NetNS = "tap0", "odrv"+strconv.Itoa(i), "/var/run/netns/odrn"+strconv.Itoa(i)
		err = h.buildNetNS(s, hostEnd, uid, gid)
	default:
		err = fmt.Errorf("unknown slot kind %q", kind)
	}
	if err != nil {
		s.Destroy()
		return nil, err
	}
	if err := h.register(s, closed); err != nil {
		s.Destroy()
		return nil, err
	}
	return s, nil
}

// newTap creates a persistent tap owned by uid (and by group gid unless it is -1) with the given MAC. It uses the
// ioctls directly: the kernel refuses a group of -1, and with a group set it lets only a process that matches both
// owner and group attach.
func newTap(name string, uid, gid int, mac net.HardwareAddr) (netlink.Link, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI | unix.IFF_VNET_HDR)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		return nil, fmt.Errorf("tap %s: %w", name, err)
	}
	if err := unix.IoctlSetInt(fd, unix.TUNSETOWNER, uid); err != nil {
		return nil, fmt.Errorf("tap %s owner: %w", name, err)
	}
	if gid >= 0 {
		if err := unix.IoctlSetInt(fd, unix.TUNSETGROUP, gid); err != nil {
			return nil, fmt.Errorf("tap %s group: %w", name, err)
		}
	}
	if err := unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 1); err != nil {
		return nil, fmt.Errorf("tap %s persist: %w", name, err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return nil, err
	}
	if err := netlink.LinkSetHardwareAddr(link, mac); err != nil {
		return nil, err
	}
	return link, nil
}

// disableIPv6 turns IPv6 off on one interface of the current thread's namespace, so the host never speaks it there.
func disableIPv6(ifname string) {
	_ = os.WriteFile(filepath.Join("/proc/sys/net/ipv6/conf", ifname, "disable_ipv6"), []byte("1"), 0)
}

func (h *Host) buildTap(s *Slot, uid, gid int) error {
	tap, err := newTap(s.hostIf, uid, gid, h.gatewayMAC)
	if err != nil {
		return err
	}
	disableIPv6(s.hostIf)
	// The gateway address answers the guest's ARP; /32 with no prefix route, so every tap can carry it.
	gw := &netlink.Addr{IPNet: &net.IPNet{IP: h.gatewayIP.AsSlice(), Mask: net.CIDRMask(32, 32)}, Flags: unix.IFA_F_NOPREFIXROUTE}
	if err := netlink.AddrAdd(tap, gw); err != nil {
		return fmt.Errorf("gateway address: %w", err)
	}
	if err := netlink.LinkSetUp(tap); err != nil {
		return err
	}
	link, err := netlink.LinkByName(s.hostIf)
	if err != nil {
		return err
	}
	s.hostIdx = link.Attrs().Index
	own := &net.IPNet{IP: s.Addr.AsSlice(), Mask: net.CIDRMask(32, 32)}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: s.hostIdx, Dst: own, Scope: netlink.SCOPE_LINK}); err != nil {
		return fmt.Errorf("route: %w", err)
	}
	return netlink.NeighAdd(&netlink.Neigh{LinkIndex: s.hostIdx, Family: unix.AF_INET, State: netlink.NUD_PERMANENT,
		IP: s.Addr.AsSlice(), HardwareAddr: h.guestMAC})
}

func (h *Host) buildNetNS(s *Slot, hostEnd netip.Addr, uid, gid int) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	host, err := netns.Get()
	if err != nil {
		return err
	}
	defer host.Close()
	ns, err := netns.NewNamed(filepath.Base(s.NetNS)) // the thread is now inside the new namespace
	if err != nil {
		return fmt.Errorf("namespace: %w", err)
	}
	defer ns.Close()
	inside := func() error {
		lo, err := netlink.LinkByName("lo")
		if err != nil {
			return err
		}
		if err := netlink.LinkSetUp(lo); err != nil {
			return err
		}
		_ = os.WriteFile("/proc/sys/net/ipv6/conf/all/disable_ipv6", []byte("1"), 0)
		if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0); err != nil {
			return err
		}
		veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth0"}, PeerName: s.hostIf, PeerNamespace: netlink.NsFd(int(host))}
		if err := netlink.LinkAdd(veth); err != nil {
			return fmt.Errorf("veth: %w", err)
		}
		v, err := netlink.LinkByName("veth0")
		if err != nil {
			return err
		}
		if err := netlink.AddrAdd(v, &netlink.Addr{IPNet: &net.IPNet{IP: s.Addr.AsSlice(), Mask: net.CIDRMask(30, 32)}}); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(v); err != nil {
			return err
		}
		if err := netlink.RouteAdd(&netlink.Route{Gw: hostEnd.AsSlice()}); err != nil {
			return fmt.Errorf("default route: %w", err)
		}
		tap, err := newTap(s.Tap, uid, gid, h.gatewayMAC)
		if err != nil {
			return err
		}
		if err := netlink.AddrAdd(tap, &netlink.Addr{IPNet: &net.IPNet{IP: h.gatewayIP.AsSlice(), Mask: net.CIDRMask(30, 32)}}); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(tap); err != nil {
			return err
		}
		return nsRules(int(ns), s.Addr, h.guestIP)
	}
	err = inside()
	if e := netns.Set(host); e != nil && err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	hv, err := netlink.LinkByName(s.hostIf)
	if err != nil {
		return err
	}
	disableIPv6(s.hostIf)
	if err := netlink.AddrAdd(hv, &netlink.Addr{IPNet: &net.IPNet{IP: hostEnd.AsSlice(), Mask: net.CIDRMask(30, 32)}}); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(hv); err != nil {
		return err
	}
	s.hostIdx = hv.Attrs().Index
	return nil
}

// nsRules installs the namespace's own table: the guest's address leaves as the slot's, and the guest cannot reach
// the namespace itself.
func nsRules(nsfd int, own, guest netip.Addr) error {
	c, err := nftables.New(nftables.WithNetNSFd(nsfd))
	if err != nil {
		return err
	}
	t := c.AddTable(&nftables.Table{Name: "slot", Family: nftables.TableFamilyIPv4})
	post := c.AddChain(&nftables.Chain{Name: "post", Table: t, Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityNATSource})
	c.AddRule(&nftables.Rule{Table: t, Chain: post, Exprs: []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: guest.AsSlice()},
		&expr.Immediate{Register: 1, Data: own.AsSlice()},
		&expr.NAT{Type: expr.NATTypeSourceNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1},
	}})
	drop := nftables.ChainPolicyDrop
	in := c.AddChain(&nftables.Chain{Name: "in", Table: t, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter, Policy: &drop})
	_ = in
	return c.Flush()
}

func (h *Host) register(s *Slot, closed bool) error {
	h.mu.Lock()
	h.bySlotIf[s.hostIdx] = s.Index
	h.mu.Unlock()
	idx := ifindexBytes(s.hostIdx)
	src := h.guestIP
	if s.Kind == KindNetNS {
		src = s.Addr
	}
	h.nftMu.Lock()
	err := h.flushNFTLocked(func(c *nftables.Conn) error {
		if err := c.SetAddElements(h.slots, []nftables.SetElement{{Key: idx}}); err != nil {
			return err
		}
		if err := c.SetAddElements(h.pairs, []nftables.SetElement{{Key: append(append([]byte{}, idx...), src.AsSlice()...)}}); err != nil {
			return err
		}
		if s.Kind == KindTap {
			if err := c.SetAddElements(h.taps, []nftables.SetElement{{Key: idx}}); err != nil {
				return err
			}
			if err := c.SetAddElements(h.xlat, []nftables.SetElement{{Key: idx, Val: s.Addr.AsSlice()}}); err != nil {
				return err
			}
		}
		if closed {
			if err := c.SetAddElements(h.closed, []nftables.SetElement{{Key: idx}}); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		s.registered = true
		s.isClosed = closed
	}
	h.nftMu.Unlock()
	if err != nil {
		h.mu.Lock()
		delete(h.bySlotIf, s.hostIdx)
		h.mu.Unlock()
	}
	return err
}

// Release opens a closed slot: the daemon lifts it once the guest agent has passed its barrier (a fan-out child).
func (s *Slot) Release() error {
	s.h.nftMu.Lock()
	defer s.h.nftMu.Unlock()
	if !s.isClosed {
		return nil
	}
	if err := s.h.flushNFTLocked(func(c *nftables.Conn) error {
		return c.SetDeleteElements(s.h.closed, []nftables.SetElement{{Key: ifindexBytes(s.hostIdx)}})
	}); err != nil {
		return err
	}
	s.isClosed = false
	return nil
}

// Close shuts the slot's network until Release.
func (s *Slot) Close() error {
	s.h.nftMu.Lock()
	defer s.h.nftMu.Unlock()
	if s.isClosed {
		return nil
	}
	if err := s.h.flushNFTLocked(func(c *nftables.Conn) error {
		return c.SetAddElements(s.h.closed, []nftables.SetElement{{Key: ifindexBytes(s.hostIdx)}})
	}); err != nil {
		return err
	}
	s.isClosed = true
	return nil
}

// SetDNS sends the VM's DNS (UDP and TCP port 53, to any address) only to resolver, and drops every other DNS path
// out of the slot: a sandbox with an allow-list resolves only through its filtering resolver (issue 187), which tells
// slots apart by their own addresses. The resolver listens in the slot's namespace (on the gateway address, which
// every tap carries). An invalid resolver returns the slot to today's DNS.
func (s *Slot) SetDNS(resolver netip.AddrPort) error {
	if resolver.IsValid() && !resolver.Addr().Is4() {
		return fmt.Errorf("the slot's resolver must be an IPv4 address, not %s", resolver)
	}
	idx := ifindexBytes(s.hostIdx)
	s.h.nftMu.Lock()
	defer s.h.nftMu.Unlock()
	if !resolver.IsValid() {
		if !s.dnsOn {
			return nil
		}
		if err := s.h.flushNFTLocked(func(c *nftables.Conn) error {
			if err := c.SetDeleteElements(s.h.dnsslots, []nftables.SetElement{{Key: idx}}); err != nil {
				return err
			}
			return c.SetDeleteElements(s.h.dns, []nftables.SetElement{{Key: idx}})
		}); err != nil {
			return err
		}
		s.dnsOn = false
		s.dnsAddr = netip.AddrPort{}
		return nil
	}
	if s.dnsOn && s.dnsAddr == resolver {
		return nil
	}
	// A concatenated value takes 4 bytes per field: the address, then the port in network order and padding.
	ip4 := resolver.Addr().As4()
	val := []byte{ip4[0], ip4[1], ip4[2], ip4[3], byte(resolver.Port() >> 8), byte(resolver.Port()), 0, 0}
	if err := s.h.flushNFTLocked(func(c *nftables.Conn) error {
		if s.dnsOn {
			if err := c.SetDeleteElements(s.h.dns, []nftables.SetElement{{Key: idx}}); err != nil {
				return err
			}
		}
		if err := c.SetAddElements(s.h.dns, []nftables.SetElement{{Key: idx, Val: val}}); err != nil {
			return err
		}
		if !s.dnsOn {
			if err := c.SetAddElements(s.h.dnsslots, []nftables.SetElement{{Key: idx}}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	s.dnsOn = true
	s.dnsAddr = resolver
	return nil
}

// SetProxy sends the VM's outbound HTTP (TCP 80) and HTTPS (TCP 443) traffic to the host secret egress proxy
// listeners in the slot's namespace (issue 59). When strict is true, all other forwarded egress from the slot is
// dropped so the guest cannot bypass the proxy or filtering DNS resolver. Passing invalid addresses clears the proxy.
func (s *Slot) SetProxy(httpAddr, httpsAddr netip.AddrPort, strict bool) error {
	clearing := !httpAddr.IsValid() && !httpsAddr.IsValid()
	if !clearing && (!httpAddr.IsValid() || !httpAddr.Addr().Is4() || !httpsAddr.IsValid() || !httpsAddr.Addr().Is4()) {
		return fmt.Errorf("the slot's proxy listeners must be IPv4 addresses, got http=%s https=%s", httpAddr, httpsAddr)
	}
	idx := ifindexBytes(s.hostIdx)
	s.h.nftMu.Lock()
	defer s.h.nftMu.Unlock()
	if clearing {
		if !s.proxyOn && !s.strictOn {
			return nil
		}
		if err := s.h.flushNFTLocked(func(c *nftables.Conn) error {
			if s.proxyOn {
				if err := c.SetDeleteElements(s.h.proxyslots, []nftables.SetElement{{Key: idx}}); err != nil {
					return err
				}
				if err := c.SetDeleteElements(s.h.httpproxy, []nftables.SetElement{{Key: idx}}); err != nil {
					return err
				}
				if err := c.SetDeleteElements(s.h.httpsproxy, []nftables.SetElement{{Key: idx}}); err != nil {
					return err
				}
			}
			if s.strictOn {
				if err := c.SetDeleteElements(s.h.strictproxy, []nftables.SetElement{{Key: idx}}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		s.proxyOn, s.strictOn = false, false
		s.proxyHTTP, s.proxyHTTPS = netip.AddrPort{}, netip.AddrPort{}
		return nil
	}
	if s.proxyOn && s.proxyHTTP == httpAddr && s.proxyHTTPS == httpsAddr {
		if strict == s.strictOn {
			return nil
		}
		if err := s.h.flushNFTLocked(func(c *nftables.Conn) error {
			if strict {
				return c.SetAddElements(s.h.strictproxy, []nftables.SetElement{{Key: idx}})
			}
			return c.SetDeleteElements(s.h.strictproxy, []nftables.SetElement{{Key: idx}})
		}); err != nil {
			return err
		}
		s.strictOn = strict
		return nil
	}
	httpIP := httpAddr.Addr().As4()
	httpsIP := httpsAddr.Addr().As4()
	httpVal := []byte{httpIP[0], httpIP[1], httpIP[2], httpIP[3], byte(httpAddr.Port() >> 8), byte(httpAddr.Port()), 0, 0}
	httpsVal := []byte{httpsIP[0], httpsIP[1], httpsIP[2], httpsIP[3], byte(httpsAddr.Port() >> 8), byte(httpsAddr.Port()), 0, 0}
	if err := s.h.flushNFTLocked(func(c *nftables.Conn) error {
		if s.proxyOn {
			if err := c.SetDeleteElements(s.h.httpproxy, []nftables.SetElement{{Key: idx}}); err != nil {
				return err
			}
			if err := c.SetDeleteElements(s.h.httpsproxy, []nftables.SetElement{{Key: idx}}); err != nil {
				return err
			}
		}
		if err := c.SetAddElements(s.h.httpproxy, []nftables.SetElement{{Key: idx, Val: httpVal}}); err != nil {
			return err
		}
		if err := c.SetAddElements(s.h.httpsproxy, []nftables.SetElement{{Key: idx, Val: httpsVal}}); err != nil {
			return err
		}
		if !s.proxyOn {
			if err := c.SetAddElements(s.h.proxyslots, []nftables.SetElement{{Key: idx}}); err != nil {
				return err
			}
		}
		if strict && !s.strictOn {
			if err := c.SetAddElements(s.h.strictproxy, []nftables.SetElement{{Key: idx}}); err != nil {
				return err
			}
		} else if !strict && s.strictOn {
			if err := c.SetDeleteElements(s.h.strictproxy, []nftables.SetElement{{Key: idx}}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	s.proxyOn, s.strictOn = true, strict
	s.proxyHTTP, s.proxyHTTPS = httpAddr, httpsAddr
	return nil
}

// SetVPC opens the deployment's private ranges (VPCRanges) to the slot, or closes them again: a sandbox's network policy
// with allowVpc (issue 415). Loopback, link-local and the slots' own range stay closed either way.
func (s *Slot) SetVPC(on bool) error {
	s.h.nftMu.Lock()
	cur := s.vpcOn
	s.h.nftMu.Unlock()
	if on == cur {
		return nil
	}
	// Outside in when opening (the domain's uplink, then the slot), inside out when closing.
	if on {
		if err := s.h.domainVPC(1); err != nil {
			return err
		}
	}
	if err := s.setVPCSet(on); err != nil {
		if on {
			_ = s.h.domainVPC(-1)
		}
		return err
	}
	if !on {
		return s.h.domainVPC(-1)
	}
	return nil
}

func (s *Slot) setVPCSet(on bool) error {
	idx := ifindexBytes(s.hostIdx)
	s.h.nftMu.Lock()
	defer s.h.nftMu.Unlock()
	if err := s.h.flushNFTLocked(func(c *nftables.Conn) error {
		if on {
			return c.SetAddElements(s.h.vpcslots, []nftables.SetElement{{Key: idx}})
		}
		return c.SetDeleteElements(s.h.vpcslots, []nftables.SetElement{{Key: idx}})
	}); err != nil {
		return err
	}
	s.vpcOn = on
	return nil
}

// deniedRanges is Denied parsed once into normalized IP ranges for SetIPRules narrowing checks while !vpcOn.
var deniedRanges = func() []IPRange {
	ps := make([]netip.Prefix, len(Denied))
	for i, s := range Denied {
		ps[i] = netip.MustParsePrefix(s)
	}
	rs, err := Ranges(ps)
	if err != nil {
		panic(err)
	}
	return rs
}()

// SetIPRules puts the sandbox's IP rules on the slot (issue 968), replacing any it had: addresses it may always reach
// (any protocol, past its DNS and HTTP(S) redirects, never a Denied range), ones it may not, and with strict nothing
// else outside its proxy and resolver. A prefix that is not IPv4 refuses the whole change, which leaves the slot as it
// was. Narrowing rules ends the slot's tracked connections, so no flow outlives the rule that would refuse it.
func (s *Slot) SetIPRules(allow, deny []netip.Prefix, strict bool) error {
	if len(allow) == 0 && len(deny) == 0 && !strict {
		s.h.nftMu.Lock()
		alreadyEmpty := len(s.ipAllow) == 0 && len(s.ipDeny) == 0 && !s.ipStrict
		s.h.nftMu.Unlock()
		if alreadyEmpty {
			return nil
		}
	}
	a, err := Ranges(allow)
	if err != nil {
		return err
	}
	d, err := Ranges(deny)
	if err != nil {
		return err
	}
	idx := ifindexBytes(s.hostIdx)
	elems := func(rs []IPRange) []nftables.SetElement { return ipRangeElems(s.hostIdx, rs) }
	s.h.nftMu.Lock()
	// The same rules again (a warm resume puts them back) change nothing and keep the slot's connections.
	if slices.Equal(a, s.ipAllow) && slices.Equal(d, s.ipDeny) && strict == s.ipStrict {
		s.h.nftMu.Unlock()
		return nil
	}
	// Only a change that refuses something the old rules let through ends the slot's connections: an allowed range
	// gone, a denied range new, or strict turned on. While VPC ranges are off (!s.vpcOn), baseline Denied ranges are
	// already dropped by slot_forward, so denying ranges covered by s.ipDeny or deniedRanges does not narrow egress.
	denyNarrowed := false
	for _, r := range d {
		if coveredBy([]IPRange{r}, s.ipDeny) {
			continue
		}
		if !s.vpcOn && coveredBy([]IPRange{r}, deniedRanges) {
			continue
		}
		denyNarrowed = true
		break
	}
	narrowed := !coveredBy(s.ipAllow, a) || denyNarrowed || (strict && !s.ipStrict)
	if err := s.h.flushNFTLocked(func(c *nftables.Conn) error {
		if len(s.ipAllow) > 0 {
			if err := c.SetDeleteElements(s.h.cidrallow, elems(s.ipAllow)); err != nil {
				return err
			}
		}
		if len(s.ipDeny) > 0 {
			if err := c.SetDeleteElements(s.h.cidrdeny, elems(s.ipDeny)); err != nil {
				return err
			}
		}
		if len(a) > 0 {
			if err := c.SetAddElements(s.h.cidrallow, elems(a)); err != nil {
				return err
			}
		}
		if len(d) > 0 {
			if err := c.SetAddElements(s.h.cidrdeny, elems(d)); err != nil {
				return err
			}
		}
		if strict {
			return c.SetAddElements(s.h.cidrstrict, []nftables.SetElement{{Key: idx}})
		}
		if s.ipStrict {
			return c.SetDeleteElements(s.h.cidrstrict, []nftables.SetElement{{Key: idx}})
		}
		return nil
	}); err != nil {
		s.h.nftMu.Unlock()
		return err
	}
	s.ipAllow, s.ipDeny, s.ipStrict = a, d, strict
	s.h.nftMu.Unlock()
	if narrowed {
		return s.ForgetConnections()
	}
	return nil
}

// coveredBy says whether every range of rs lies inside a range of by. Ranges from Ranges neither overlap nor touch, so
// a range covered at all lies inside one of them.
func coveredBy(rs, by []IPRange) bool {
	for _, r := range rs {
		ok := false
		for _, b := range by {
			if b.From.Compare(r.From) <= 0 && r.To.Compare(b.To) <= 0 {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// ipRangeElems are a slot's elements of cidrallow or cidrdeny: its interface index and each range's first and last
// address (an interval of a concatenated set takes its end inclusive).
func ipRangeElems(ifindex int, rs []IPRange) []nftables.SetElement {
	// A concatenated interval set keeps every field of its keys big-endian (so it can compare ranges byte by byte), and
	// nft turns the rule's iif to big-endian before it looks it up: the index goes in big-endian, never in the host's
	// order the plain sets take (issue 968: little-endian, no element ever matched).
	idx := make([]byte, 4)
	binary.BigEndian.PutUint32(idx, uint32(ifindex))
	out := make([]nftables.SetElement, len(rs))
	for i, r := range rs {
		out[i] = nftables.SetElement{
			Key:    append(append([]byte{}, idx...), r.From.AsSlice()...),
			KeyEnd: append(append([]byte{}, idx...), r.To.AsSlice()...),
		}
	}
	return out
}

// IPRules reports the slot's IP rules as ranges (SetIPRules).
func (s *Slot) IPRules() (allow, deny []IPRange, strict bool) {
	s.h.nftMu.Lock()
	defer s.h.nftMu.Unlock()
	return append([]IPRange(nil), s.ipAllow...), append([]IPRange(nil), s.ipDeny...), s.ipStrict
}

// Closed reports whether the slot passes no traffic.
func (s *Slot) Closed() bool {
	s.h.nftMu.Lock()
	defer s.h.nftMu.Unlock()
	return s.isClosed
}

// Reset forgets the slot's tracked connections, proxy redirection and DNS resolver, so the slot's next VM starts with
// none: it never resolves through or sends traffic through the previous sandbox's policy.
func (s *Slot) Reset() error {
	if err := s.Release(); err != nil {
		return err
	}
	if err := s.SetProxy(netip.AddrPort{}, netip.AddrPort{}, false); err != nil {
		return err
	}
	if err := s.SetDNS(netip.AddrPort{}); err != nil {
		return err
	}
	if err := s.SetVPC(false); err != nil {
		return err
	}
	if err := s.SetIPRules(nil, nil, false); err != nil {
		return err
	}
	return s.ForgetConnections()
}

// ForgetConnections drops the slot's tracked connections: after its policy narrows (no network, or no private ranges)
// none of its established flows outlives the rule that would refuse a new one.
func (s *Slot) ForgetConnections() error {
	if s.h.forgetConns != nil {
		return s.h.forgetConns(s)
	}
	f := &netlink.ConntrackFilter{}
	if err := f.AddIP(netlink.ConntrackOrigSrcIP, s.Addr.AsSlice()); err != nil {
		return err
	}
	return s.h.inNS(func() error {
		_, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, f)
		return err
	})
}

// Destroy removes the slot; its set elements go with its interface's index.
func (s *Slot) Destroy() {
	if s.h != nil && s.hostIdx != 0 {
		idx := ifindexBytes(s.hostIdx)
		s.h.nftMu.Lock()
		hadVPC := s.vpcOn
		if s.registered {
			if err := s.h.flushNFTLocked(func(c *nftables.Conn) error {
				if err := c.SetDeleteElements(s.h.slots, []nftables.SetElement{{Key: idx}}); err != nil {
					return err
				}
				if s.isClosed {
					if err := c.SetDeleteElements(s.h.closed, []nftables.SetElement{{Key: idx}}); err != nil {
						return err
					}
				}
				if s.dnsOn {
					if err := c.SetDeleteElements(s.h.dns, []nftables.SetElement{{Key: idx}}); err != nil {
						return err
					}
					if err := c.SetDeleteElements(s.h.dnsslots, []nftables.SetElement{{Key: idx}}); err != nil {
						return err
					}
				}
				if s.proxyOn {
					if err := c.SetDeleteElements(s.h.httpproxy, []nftables.SetElement{{Key: idx}}); err != nil {
						return err
					}
					if err := c.SetDeleteElements(s.h.httpsproxy, []nftables.SetElement{{Key: idx}}); err != nil {
						return err
					}
					if err := c.SetDeleteElements(s.h.proxyslots, []nftables.SetElement{{Key: idx}}); err != nil {
						return err
					}
				}
				if s.strictOn {
					if err := c.SetDeleteElements(s.h.strictproxy, []nftables.SetElement{{Key: idx}}); err != nil {
						return err
					}
				}
				if s.vpcOn {
					if err := c.SetDeleteElements(s.h.vpcslots, []nftables.SetElement{{Key: idx}}); err != nil {
						return err
					}
				}
				// The interface's index may be a later slot's: none of this one's IP rules may stay with it.
				if len(s.ipAllow) > 0 {
					if err := c.SetDeleteElements(s.h.cidrallow, ipRangeElems(s.hostIdx, s.ipAllow)); err != nil {
						return err
					}
				}
				if len(s.ipDeny) > 0 {
					if err := c.SetDeleteElements(s.h.cidrdeny, ipRangeElems(s.hostIdx, s.ipDeny)); err != nil {
						return err
					}
				}
				if s.ipStrict {
					if err := c.SetDeleteElements(s.h.cidrstrict, []nftables.SetElement{{Key: idx}}); err != nil {
						return err
					}
				}
				if s.policy {
					if del := portElemsFor(s.hostIdx, s.ports); len(del) > 0 {
						if err := c.SetDeleteElements(s.h.ports, del); err != nil {
							return err
						}
					}
					if err := c.SetDeleteElements(s.h.portpolicy, []nftables.SetElement{{Key: idx}}); err != nil {
						return err
					}
				}
				if s.Kind == KindTap {
					if err := c.SetDeleteElements(s.h.taps, []nftables.SetElement{{Key: idx}}); err != nil {
						return err
					}
					if err := c.SetDeleteElements(s.h.xlat, []nftables.SetElement{{Key: idx}}); err != nil {
						return err
					}
				}
				src := s.h.guestIP
				if s.Kind == KindNetNS {
					src = s.Addr
				}
				return c.SetDeleteElements(s.h.pairs, []nftables.SetElement{{Key: append(append([]byte{}, idx...), src.AsSlice()...)}})
			}); err == nil {
				s.registered = false
				s.isClosed = false
				s.dnsOn = false
				s.dnsAddr = netip.AddrPort{}
				s.proxyOn = false
				s.strictOn = false
				s.vpcOn = false
				s.ipAllow, s.ipDeny, s.ipStrict = nil, nil, false
				s.proxyHTTP = netip.AddrPort{}
				s.proxyHTTPS = netip.AddrPort{}
				s.policy = false
				s.ports = nil
			}
		}
		goneVPC := hadVPC && !s.vpcOn
		s.h.nftMu.Unlock()
		if goneVPC {
			_ = s.h.domainVPC(-1)
		}
		s.h.mu.Lock()
		delete(s.h.bySlotIf, s.hostIdx)
		s.h.mu.Unlock()
	}
	del := func() error {
		if l, err := netlink.LinkByName(s.hostIf); err == nil {
			_ = netlink.LinkDel(l)
		}
		return nil
	}
	if s.h != nil && s.Kind == KindTap {
		_ = s.h.inNS(del)
	} else {
		_ = del()
	}
	// Only a slot that owns its namespace removes it. A tap slot's namespace is its trust domain's, shared by every
	// VM of that domain, and outlives any one slot.
	if s.Kind == KindNetNS && s.NetNS != "" {
		_ = netns.DeleteNamed(filepath.Base(s.NetNS))
	}
}

// Port is one outbound protocol and port a team may use.
type Port struct {
	Proto uint8 // unix.IPPROTO_TCP or unix.IPPROTO_UDP
	Port  uint16
}

// HostedPorts are the outbound ports of the hosted service, the same its teams' security groups allow: TCP 22, 53,
// 80, 443 and 9418, UDP 53 and 123.
var HostedPorts = []Port{
	{unix.IPPROTO_TCP, 22}, {unix.IPPROTO_TCP, 53}, {unix.IPPROTO_TCP, 80}, {unix.IPPROTO_TCP, 443},
	{unix.IPPROTO_TCP, 9418}, {unix.IPPROTO_UDP, 53}, {unix.IPPROTO_UDP, 123},
}

func portElemsFor(hostIdx int, ports []Port) []nftables.SetElement {
	var out []nftables.SetElement
	for _, p := range ports {
		// iface_index (4) . inet_proto (1, padded to 4) . inet_service (2, big-endian, padded to 4)
		k := append([]byte{}, ifindexBytes(hostIdx)...)
		k = append(k, p.Proto, 0, 0, 0, byte(p.Port>>8), byte(p.Port), 0, 0)
		out = append(out, nftables.SetElement{Key: k})
	}
	return out
}

// The port policy fails closed. A slot on a host shared by teams starts with every port closed (DenyAllPorts) and
// returns to that between VMs; Assign opens exactly the team's ports, and refuses an empty list rather than reading
// it as "every port"; only AllowAllPorts, called on purpose, lifts the policy (a host with one owner).

// Assign gives the slot to a team's VM: only the team's outbound ports pass. An empty list is an error.
func (s *Slot) Assign(ports []Port) error {
	if len(ports) == 0 {
		return fmt.Errorf("slot %d: no outbound ports given; use DenyAllPorts or AllowAllPorts", s.Index)
	}
	return s.setPorts(ports, true)
}

// DenyAllPorts closes every outbound port of the slot (its state between a shared host's VMs).
func (s *Slot) DenyAllPorts() error { return s.setPorts(nil, true) }

// AllowAllPorts lifts the port policy: every port the slot's other rules allow passes. Only for a host with one owner.
func (s *Slot) AllowAllPorts() error { return s.setPorts(nil, false) }

// PortPolicy reports whether a port policy applies and the ports it opens.
func (s *Slot) PortPolicy() (bool, []Port) {
	s.h.nftMu.Lock()
	defer s.h.nftMu.Unlock()
	return s.policy, append([]Port(nil), s.ports...)
}

// Unassign returns the slot to every port closed.
func (s *Slot) Unassign() error { return s.DenyAllPorts() }

// setPorts replaces the slot's policy in one transaction: the new ports and the policy flag are written before the
// old ports are removed, so no moment passes with the policy off.
func (s *Slot) setPorts(ports []Port, policy bool) error {
	h := s.h
	var nextPorts []Port
	if len(ports) > 0 {
		nextPorts = append([]Port(nil), ports...)
		slices.SortFunc(nextPorts, func(a, b Port) int {
			if a.Proto != b.Proto {
				if a.Proto < b.Proto {
					return -1
				}
				return 1
			}
			if a.Port < b.Port {
				return -1
			}
			if a.Port > b.Port {
				return 1
			}
			return 0
		})
		nextPorts = slices.Compact(nextPorts)
	}
	h.nftMu.Lock()
	defer h.nftMu.Unlock()
	if s.policy == policy && slices.Equal(s.ports, nextPorts) {
		return nil
	}
	old := portElemsFor(s.hostIdx, s.ports)
	add := portElemsFor(s.hostIdx, nextPorts)
	idx := []nftables.SetElement{{Key: ifindexBytes(s.hostIdx)}}
	keep := make(map[string]bool, len(add))
	for _, e := range add {
		keep[string(e.Key)] = true
	}
	var del []nftables.SetElement
	for _, e := range old {
		if !keep[string(e.Key)] {
			del = append(del, e)
		}
	}
	if err := h.flushNFTLocked(func(c *nftables.Conn) error {
		if policy {
			if err := c.SetAddElements(h.portpolicy, idx); err != nil {
				return err
			}
		}
		if len(add) > 0 {
			if err := c.SetAddElements(h.ports, add); err != nil {
				return err
			}
		}
		if len(del) > 0 {
			if err := c.SetDeleteElements(h.ports, del); err != nil {
				return err
			}
		}
		if !policy && s.policy {
			if err := c.SetDeleteElements(h.portpolicy, idx); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	s.ports = nextPorts
	s.policy = policy
	return nil
}
