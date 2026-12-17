//go:build linux

package vmnet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// A trust domain's VMs never sit in the host's network namespace. Each domain (a team on a host shared by teams;
// the one owner otherwise) gets a namespace that holds only its VMs' taps and one uplink to the host. A VM process
// in it reaches no abstract unix socket of the host (those are scoped by network namespace, not by the file
// system), sees no host interface, and shares no socket namespace with another domain's VMs. The slot table
// (translation, per-slot policy, connection log) lives inside the domain's namespace; the host keeps a small table
// that treats each domain's uplink the way a slot is treated: one source address, the shared refusals, no IPv6.

// DomainTable is the host's table for domain uplinks.
const DomainTable = "odrhost"

// DomainCIDR holds the domains' uplink addresses: domain d owns 10.201.0.0 + 4d, the host end +1, the domain's +2.
const DomainCIDR = "10.201.0.0/16"

// EphemeralSlotCIDR holds per-slot ephemeral uplink addresses for unclaimed public ready clones: slot s owns
// 10.202.0.0 + 4s, recycled by slot index so ephemeral clones never consume persistent team domain IDs in DomainCIDR.
const EphemeralSlotCIDR = "10.202.0.0/16"

// DomainAddrs returns domain d's uplink addresses: the host's end and the domain's end.
func DomainAddrs(d int) (hostEnd, nsEnd netip.Addr) {
	base := binary.BigEndian.Uint32(netip.MustParseAddr("10.201.0.0").AsSlice()) + uint32(d)*4
	var a, b [4]byte
	binary.BigEndian.PutUint32(a[:], base+1)
	binary.BigEndian.PutUint32(b[:], base+2)
	return netip.AddrFrom4(a), netip.AddrFrom4(b)
}

// SlotAddrs returns ephemeral slot s's uplink addresses inside EphemeralSlotCIDR.
func SlotAddrs(s int) (hostEnd, nsEnd netip.Addr) {
	base := binary.BigEndian.Uint32(netip.MustParseAddr("10.202.0.0").AsSlice()) + uint32(s)*4
	var a, b [4]byte
	binary.BigEndian.PutUint32(a[:], base+1)
	binary.BigEndian.PutUint32(b[:], base+2)
	return netip.AddrFrom4(a), netip.AddrFrom4(b)
}

// DomainRuleset is the host's table for domains.
func DomainRuleset(egress []string, resolver string) string {
	q := make([]string, len(egress))
	for i, e := range egress {
		q[i] = fmt.Sprintf("%q", e)
	}
	dns := ""
	if resolver != "" {
		dns = fmt.Sprintf("\t\tip daddr %s udp dport 53 accept\n\t\tip daddr %s tcp dport 53 accept\n", resolver, resolver)
	}
	return fmt.Sprintf(`table inet %[1]s {
	set domains { type iface_index; }
	set pairs { type iface_index . ipv4_addr; }
	set egress { type ifname; elements = { %[2]s } }
	set vpcdomains { type iface_index; }

	chain domain_pre {
		type filter hook prerouting priority raw; policy accept;
		iif != @domains accept
		meta nfproto ipv6 drop
		iif . ip saddr != @pairs drop
	}

	chain domain_forward {
		type filter hook forward priority filter; policy accept;
		oif @domains ct state established,related accept
		oif @domains drop
		iif != @domains accept
%[3]s		iif @vpcdomains ip daddr { %[6]s } ip daddr != { %[5]s, %[7]s } goto domain_egress
		ip daddr { %[4]s } drop
		goto domain_egress
	}

	chain domain_egress {
		oifname != @egress drop
	}

	chain domain_input {
		type filter hook input priority filter; policy accept;
		iif @domains drop
	}

	chain domain_nat {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr { %[5]s, %[7]s } oifname @egress masquerade
	}
}
`, DomainTable, strings.Join(q, ", "), dns, strings.Join(Denied, ", "), DomainCIDR, strings.Join(VPCRanges, ", "), EphemeralSlotCIDR)
}

type slotEntry struct {
	h         *Host
	name      string
	hostIfIdx int
	nsEnd     netip.Addr
}

// Domains is the host side of every domain namespace.
type Domains struct {
	cfg            Config
	nft            *nftables.Conn
	domains, pairs *nftables.Set
	// vpcdomains are the domains with a slot whose sandbox has allowVpc: their uplinks pass the private ranges (each
	// domain's own slot table still keeps every other slot from them).
	vpcdomains  *nftables.Set
	mu          sync.Mutex
	hosts       map[int]*Host
	slotEntries map[int]*slotEntry
	slotGen     atomic.Uint64
}

// SetupDomains loads the host's domain table (replacing an older one). c's slot settings (connection limit and
// rate, resolver) are used for each domain's own slot table.
func SetupDomains(c Config) (*Domains, error) {
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0); err != nil {
		return nil, err
	}
	acceptForwardInIptables()
	_ = exec.Command("nft", "delete", "table", "inet", DomainTable).Run()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(DomainRuleset(c.Egress, c.Resolver))
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("load the domain table: %v: %s", err, out)
	}
	conn, err := nftables.New(nftables.AsLasting())
	if err != nil {
		return nil, err
	}
	t := &nftables.Table{Name: DomainTable, Family: nftables.TableFamilyINet}
	return &Domains{cfg: c, nft: conn, hosts: map[int]*Host{}, slotEntries: map[int]*slotEntry{},
		domains:    &nftables.Set{Table: t, Name: "domains", KeyType: nftables.TypeIFIndex},
		vpcdomains: &nftables.Set{Table: t, Name: "vpcdomains", KeyType: nftables.TypeIFIndex},
		pairs: &nftables.Set{Table: t, Name: "pairs", Concatenation: true,
			KeyType: nftables.MustConcatSetType(nftables.TypeIFIndex, nftables.TypeIPAddr)},
	}, nil
}

// NamespaceName is domain d's network namespace.
func NamespaceName(d int) string { return "odrd" + strconv.Itoa(d) }

// Get returns domain d's slot table, building the domain's namespace the first time.
func (ds *Domains) Get(d int) (*Host, error) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if h, ok := ds.hosts[d]; ok {
		return h, nil
	}
	hostEnd, nsEnd := DomainAddrs(d)
	h, _, err := ds.addNamed(NamespaceName(d), "odrd"+strconv.Itoa(d), hostEnd, nsEnd)
	if err != nil {
		return nil, err
	}
	ds.hosts[d] = h
	return h, nil
}

// flushHostConntrackFn deletes host-namespace conntrack entries for ip; tests replace it.
var flushHostConntrackFn = flushHostConntrack

// flushHostConntrack purges all host-namespace IPv4 conntrack flows whose original source or reply destination is ip.
func flushHostConntrack(ip netip.Addr) error {
	if !ip.Is4() {
		return nil
	}
	raw := ip.AsSlice()
	for _, ft := range []netlink.ConntrackFilterType{netlink.ConntrackOrigSrcIP, netlink.ConntrackReplyDstIP} {
		f := &netlink.ConntrackFilter{}
		if err := f.AddIP(ft, raw); err != nil {
			return err
		}
		if _, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, f); err != nil &&
			!errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
			return err
		}
	}
	return nil
}

// FlushSlotConntrack purges host-namespace conntrack flows associated with ephemeral slot s's uplink address.
func (ds *Domains) FlushSlotConntrack(s int) error {
	if s < 0 || s >= 16384 {
		return fmt.Errorf("ephemeral slot %d out of EphemeralSlotCIDR range", s)
	}
	_, nsEnd := SlotAddrs(s)
	return flushHostConntrackFn(nsEnd)
}

// NewSlot creates a fresh, unique ephemeral namespace and slot table for slot s (never reusing a previous occupant's
// namespace or conntrack state). Any leftover occupant on slot s is removed and its host conntrack flushed first.
func (ds *Domains) NewSlot(s int) (*Host, error) {
	if s < 0 || s >= 16384 {
		return nil, fmt.Errorf("ephemeral slot %d out of EphemeralSlotCIDR range", s)
	}
	if _, err := ds.RemoveSlot(s); err != nil {
		return nil, fmt.Errorf("remove prior ephemeral slot %d: %w", s, err)
	}
	hostEnd, nsEnd := SlotAddrs(s)
	if err := flushHostConntrackFn(nsEnd); err != nil {
		return nil, fmt.Errorf("flush conntrack for ephemeral slot %d (%s): %w", s, nsEnd, err)
	}
	name := "odrs" + strconv.FormatUint(ds.slotGen.Add(1), 36)
	ds.mu.Lock()
	defer ds.mu.Unlock()
	h, hostIfIdx, err := ds.addNamed(name, name, hostEnd, nsEnd)
	if err != nil {
		return nil, err
	}
	ds.slotEntries[s] = &slotEntry{h: h, name: name, hostIfIdx: hostIfIdx, nsEnd: nsEnd}
	return h, nil
}

// Hosts returns every domain built so far, by domain number.
func (ds *Domains) Hosts() map[int]*Host {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	out := make(map[int]*Host, len(ds.hosts))
	for d, h := range ds.hosts {
		out[d] = h
	}
	return out
}

// SlotHosts returns every live ephemeral slot host, by slot number.
func (ds *Domains) SlotHosts() map[int]*Host {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	out := make(map[int]*Host, len(ds.slotEntries))
	for s, e := range ds.slotEntries {
		out[s] = e.h
	}
	return out
}

func (ds *Domains) addNamed(name, hostIf string, hostEnd, nsEnd netip.Addr) (*Host, int, error) {
	_ = netns.DeleteNamed(name)
	if l, err := netlink.LinkByName(hostIf); err == nil {
		_ = netlink.LinkDel(l)
	}
	if err := func() error {
		// netns.NewNamed moves the calling thread into the new namespace; this thread goes back before it is reused.
		errc := make(chan error, 1)
		go func() {
			runtime.LockOSThread()
			host, err := netns.Get()
			if err != nil {
				errc <- err
				return
			}
			defer host.Close()
			ns, err := netns.NewNamed(name)
			if err != nil {
				errc <- fmt.Errorf("namespace %s: %w", name, err)
				return
			}
			ns.Close()
			err = func() error {
				// Only the taps and the uplink live here; loopback stays down and IPv6 off.
				_ = os.WriteFile("/proc/sys/net/ipv6/conf/all/disable_ipv6", []byte("1"), 0)
				_ = os.WriteFile("/proc/sys/net/ipv6/conf/default/disable_ipv6", []byte("1"), 0)
				veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "uplink0"}, PeerName: hostIf, PeerNamespace: netlink.NsFd(int(host))}
				if err := netlink.LinkAdd(veth); err != nil {
					return fmt.Errorf("uplink: %w", err)
				}
				up, err := netlink.LinkByName("uplink0")
				if err != nil {
					return err
				}
				if err := netlink.AddrAdd(up, &netlink.Addr{IPNet: &net.IPNet{IP: nsEnd.AsSlice(), Mask: net.CIDRMask(30, 32)}}); err != nil {
					return err
				}
				if err := netlink.LinkSetUp(up); err != nil {
					return err
				}
				return netlink.RouteAdd(&netlink.Route{Gw: hostEnd.AsSlice()})
			}()
			if e := netns.Set(host); e == nil {
				runtime.UnlockOSThread()
			} else if err == nil {
				err = e
			}
			errc <- err
		}()
		return <-errc
	}(); err != nil {
		_ = netns.DeleteNamed(name)
		return nil, 0, err
	}
	hv, err := netlink.LinkByName(hostIf)
	if err != nil {
		_ = netns.DeleteNamed(name)
		return nil, 0, err
	}
	disableIPv6(hostIf)
	if err := netlink.AddrAdd(hv, &netlink.Addr{IPNet: &net.IPNet{IP: hostEnd.AsSlice(), Mask: net.CIDRMask(30, 32)}}); err != nil {
		_ = netlink.LinkDel(hv)
		_ = netns.DeleteNamed(name)
		return nil, 0, err
	}
	if err := netlink.LinkSetUp(hv); err != nil {
		_ = netlink.LinkDel(hv)
		_ = netns.DeleteNamed(name)
		return nil, 0, err
	}
	hostIfIdx := hv.Attrs().Index
	idx := ifindexBytes(hostIfIdx)
	if err := ds.nft.SetAddElements(ds.domains, []nftables.SetElement{{Key: idx}}); err != nil {
		_ = netlink.LinkDel(hv)
		_ = netns.DeleteNamed(name)
		return nil, 0, err
	}
	if err := ds.nft.SetAddElements(ds.pairs, []nftables.SetElement{{Key: append(append([]byte{}, idx...), nsEnd.AsSlice()...)}}); err != nil {
		_ = ds.nft.SetDeleteElements(ds.domains, []nftables.SetElement{{Key: idx}})
		_ = ds.nft.Flush()
		_ = netlink.LinkDel(hv)
		_ = netns.DeleteNamed(name)
		return nil, 0, err
	}
	if err := ds.nft.Flush(); err != nil {
		_ = netlink.LinkDel(hv)
		_ = netns.DeleteNamed(name)
		return nil, 0, err
	}
	c := ds.cfg
	c.NetNS, c.Egress = name, []string{"uplink0"}
	h, err := SetupWith(c)
	if err != nil {
		_ = ds.nft.SetDeleteElements(ds.domains, []nftables.SetElement{{Key: idx}})
		_ = ds.nft.SetDeleteElements(ds.pairs, []nftables.SetElement{{Key: append(append([]byte{}, idx...), nsEnd.AsSlice()...)}})
		_ = ds.nft.Flush()
		_ = netlink.LinkDel(hv)
		_ = netns.DeleteNamed(name)
		return nil, 0, fmt.Errorf("namespace %s's slot table: %w", name, err)
	}
	h.onVPC = func(on bool) error { return ds.setVPC(idx, on) }
	return h, hostIfIdx, nil
}

// setVPC opens the private ranges at a domain's uplink (its first slot with allowVpc) or closes them (its last).
func (ds *Domains) setVPC(idx []byte, on bool) error {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	el := []nftables.SetElement{{Key: idx}}
	var err error
	if on {
		err = ds.nft.SetAddElements(ds.vpcdomains, el)
	} else {
		err = ds.nft.SetDeleteElements(ds.vpcdomains, el)
	}
	if err != nil {
		return err
	}
	return ds.nft.Flush()
}

// Remove deletes domain d's namespace, its uplink and its slots.
func (ds *Domains) Remove(d int) {
	ds.mu.Lock()
	h := ds.hosts[d]
	delete(ds.hosts, d)
	ds.mu.Unlock()
	if h != nil {
		h.Close()
	}
	if l, err := netlink.LinkByName("odrd" + strconv.Itoa(d)); err == nil {
		_ = netlink.LinkDel(l)
	}
	_ = netns.DeleteNamed(NamespaceName(d))
}

// RemoveSlot tears down ephemeral slot s's namespace, host nftables set entries, uplink veth, and host-namespace
// conntrack flows so no connection state can ever carry over to a subsequent occupant of slot s. Returns the removed
// namespace path ("/var/run/netns/<name>") when an entry existed, and any host conntrack flush error (so callers can
// retire the slot index instead of reusing it if cleanup fails).
func (ds *Domains) RemoveSlot(s int) (string, error) {
	ds.mu.Lock()
	e := ds.slotEntries[s]
	delete(ds.slotEntries, s)
	if e != nil && ds.nft != nil && e.hostIfIdx != 0 {
		idx := ifindexBytes(e.hostIfIdx)
		_ = ds.nft.SetDeleteElements(ds.vpcdomains, []nftables.SetElement{{Key: idx}})
		_ = ds.nft.Flush()
		_ = ds.nft.SetDeleteElements(ds.pairs, []nftables.SetElement{{Key: append(append([]byte{}, idx...), e.nsEnd.AsSlice()...)}})
		_ = ds.nft.SetDeleteElements(ds.domains, []nftables.SetElement{{Key: idx}})
		_ = ds.nft.Flush()
	}
	ds.mu.Unlock()
	if e == nil {
		return "", nil
	}
	if e.h != nil {
		e.h.Close()
	}
	if l, err := netlink.LinkByName(e.name); err == nil {
		_ = netlink.LinkDel(l)
	}
	_ = netns.DeleteNamed(e.name)
	err := flushHostConntrackFn(e.nsEnd)
	return filepath.Join("/var/run/netns", e.name), err
}

// Close removes every domain and ephemeral slot namespace and releases the host's connection.
func (ds *Domains) Close() {
	for d := range ds.Hosts() {
		ds.Remove(d)
	}
	for s := range ds.SlotHosts() {
		_, _ = ds.RemoveSlot(s)
	}
	_ = ds.nft.CloseLasting()
}

// NamespacePath is where a domain's namespace is mounted, for the VMM's jail to join.
func NamespacePath(d int) string { return filepath.Join("/var/run/netns", NamespaceName(d)) }
