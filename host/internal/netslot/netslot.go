// Package netslot gives every microVM its own network slot: a tap owned by the slot's jail user, inside its trust
// domain's network namespace, with the guest's fixed address translated to the slot's own one by that namespace's
// nftables table (host/internal/net). Clones of one snapshot all believe they are 172.16.0.2 behind the same
// gateway; the slot makes each one distinct on the way out and lets it pass only its own address, never the
// metadata service, the host, another slot or a private range, and no IPv6.
//
// Each trust domain (a team on a host shared by teams; the one owner otherwise, domain 0) has one namespace that
// holds only its VMs' taps and one uplink to the host, made once and kept. A VMM joins its domain's namespace, so it
// never shares the host's (or another domain's) abstract unix sockets or interfaces. A tap slot builds in 0.7 ms and
// holds about 290 KiB (bench/net, docs/decisions/2026-12-08-tap-slots.md).
package netslot

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"sync"

	vmnet "github.com/blink-new/blinkvm/host/internal/net"
)

const (
	// GuestIP, GatewayIP, GatewayMAC and GuestMAC are baked into the golden snapshot; every slot reproduces them.
	GuestIP    = vmnet.GuestIP
	GatewayIP  = vmnet.GatewayIP
	GatewayMAC = vmnet.GatewayMAC
	GuestMAC   = vmnet.GuestMAC
	// FirstUID is the jail user of slot 0; slot i's tap belongs to FirstUID+i, the user its VMM runs as.
	FirstUID = 900000
	// Resolver is the VPC resolver, the one address in a denied range a slot may reach (DNS only).
	Resolver = "169.254.169.253"
)

type occupantOwner struct {
	mu      sync.RWMutex
	team    int
	account string
	vmID    string
}

func (o *occupantOwner) set(team int, account, vmID string) {
	o.mu.Lock()
	o.team = team
	o.account = account
	o.vmID = vmID
	o.mu.Unlock()
}

func (o *occupantOwner) get() (team int, account, vmID string) {
	o.mu.RLock()
	team, account, vmID = o.team, o.account, o.vmID
	o.mu.RUnlock()
	return team, account, vmID
}

// Slot is one prepared network slot.
type Slot struct {
	Index int
	// Team is the trust domain whose namespace holds the slot (0: the host's one owner).
	Team int
	// NS names the network namespace the VMM joins: its trust domain's.
	NS string
	// Tap is the slot's tap; the VMM is given it at restore in place of the one the snapshot recorded.
	Tap string
	// Addr is the slot's own address: what its guest's traffic carries once it leaves the slot.
	Addr      netip.Addr
	s         *vmnet.Slot
	ephemeral bool
	owner     *occupantOwner
	cancelLog context.CancelFunc
	logDone   <-chan struct{}
}

// NSPath is the path of the slot's namespace, for a jail to join.
func (s *Slot) NSPath() string {
	if s.NS == "" {
		return ""
	}
	return "/var/run/netns/" + s.NS
}

var (
	mu                 sync.Mutex
	domains            *vmnet.Domains
	index              = map[int]int{} // team to domain number
	onEphemeralRemoved func(nsPath string)
	logs               = struct {
		sync.Mutex
		out     chan Conn
		readers map[int]bool
	}{readers: map[int]bool{}}
)

// OnEphemeralNSRemoved registers a hook invoked whenever an ephemeral public-ready slot namespace is torn down
// (used by odr-hostd to close secret egress proxy listeners for that namespace).
func OnEphemeralNSRemoved(fn func(nsPath string)) {
	mu.Lock()
	onEphemeralRemoved = fn
	mu.Unlock()
}

// Conn is one new outbound connection, with the team whose slot opened it. For ephemeral per-occupant slots,
// Account and VM are stamped at read time from that occupant's own owner record so buffered events can never be
// attributed to a later occupant of the same slot index.
type Conn struct {
	vmnet.Conn
	Team      int    `json:"team"`
	Account   string `json:"account,omitempty"`
	VM        string `json:"vm,omitempty"`
	Ephemeral bool   `json:"ephemeral,omitempty"`
}

// Uplink returns the host's default-route interface.
func Uplink() (string, error) {
	out, err := exec.Command("ip", "-j", "route", "show", "default").Output()
	if err != nil {
		return "", err
	}
	var routes []struct {
		Dev string `json:"dev"`
	}
	if err := json.Unmarshal(out, &routes); err != nil || len(routes) == 0 {
		return "", fmt.Errorf("no default route")
	}
	return routes[0].Dev, nil
}

// Options are the host-wide slot settings.
type Options struct {
	// ConnLimit caps each slot's tracked connections (default vmnet.DefaultConnLimit).
	ConnLimit int
	// ConnRate caps each slot's new connections per second (0: vmnet.DefaultConnRate, 100; negative: no cap).
	ConnRate int
	// Egress adds interfaces slots may leave through besides the uplink (a benchmark peer).
	Egress []string
}

// SetupHost turns on forwarding and loads the host's domain table once.
func SetupHost(uplink string) error { return SetupHostWith(uplink, Options{}) }

// SetupHostWith is SetupHost with limits.
func SetupHostWith(uplink string, o Options) error {
	mu.Lock()
	defer mu.Unlock()
	if domains != nil {
		domains.Close()
	}
	ds, err := vmnet.SetupDomains(vmnet.Config{Egress: append([]string{uplink}, o.Egress...), Resolver: Resolver,
		ConnLimit: o.ConnLimit, ConnRate: o.ConnRate})
	if err != nil {
		return err
	}
	domains, index = ds, map[int]int{}
	return nil
}

// TeardownHost removes what SetupHost made: every domain's namespace and uplink, the host's domain table and the
// iptables FORWARD rules for the slots. It is for a daemon that leaves nothing behind when it stops (odr-hostd
// serve-local); destroy the slots first.
func TeardownHost() {
	mu.Lock()
	ds := domains
	domains, index = nil, map[int]int{}
	mu.Unlock()
	if ds == nil {
		return
	}
	ds.Close()
	_ = exec.Command("nft", "delete", "table", "inet", vmnet.DomainTable).Run()
	vmnet.RemoveForwardAccepts()
}

// Domain returns team's slot table, making the team's namespace the first time.
func Domain(team int) (*vmnet.Host, error) {
	mu.Lock()
	ds := domains
	d, ok := index[team]
	if !ok {
		d = len(index)
		index[team] = d
	}
	mu.Unlock()
	if ds == nil {
		return nil, fmt.Errorf("netslot: SetupHost first")
	}
	h, err := ds.Get(d)
	if err != nil {
		return nil, err
	}
	startLog(team, h)
	return h, nil
}

// Create builds slot i in the host's one owner's domain (team 0), replacing any leftover.
func Create(i int) (*Slot, error) { return CreateFor(0, i) }

// CreateFor builds slot i in team's domain. Its tap belongs to the user slot i's jail runs as, and to no group.
func CreateFor(team, i int) (*Slot, error) { return createFor(team, i, false) }

// CreateForClosed is CreateFor with the slot registered inside its domain's closed nftables set at creation time,
// so no traffic passes until Slot.Net().Release is called.
func CreateForClosed(team, i int) (*Slot, error) { return createFor(team, i, true) }

// CreateSlotClosed builds slot i inside a brand-new dedicated ephemeral namespace (odrs<gen>, EphemeralSlotCIDR
// 10.202.0.0/16), closed in nftables with DenyAllPorts, with a per-occupant connection-log reader that exits when the
// slot is destroyed and never shares attribution state across occupants.
func CreateSlotClosed(ephemTeam, i int) (*Slot, error) {
	if ephemTeam <= 0 {
		return nil, fmt.Errorf("netslot: ephemeral slot team must be positive, got %d", ephemTeam)
	}
	mu.Lock()
	ds := domains
	mu.Unlock()
	if ds == nil {
		return nil, fmt.Errorf("netslot: SetupHost first")
	}
	h, err := ds.NewSlot(i)
	if err != nil {
		return nil, err
	}
	own := &occupantOwner{team: ephemTeam}
	logCtx, cancelLog := context.WithCancel(context.Background())
	logDone := startOccupantSlotLog(logCtx, h, own)
	s, err := h.Build(vmnet.KindTap, i, FirstUID+i, -1, true)
	if err != nil {
		cancelLog()
		if logDone != nil {
			<-logDone
		}
		if nsPath, _ := ds.RemoveSlot(i); nsPath != "" {
			notifyEphemeralRemoved(nsPath)
		}
		return nil, err
	}
	sl := &Slot{Index: i, Team: ephemTeam, NS: h.NetNS(), Tap: s.Tap, Addr: s.Addr, s: s, ephemeral: true, owner: own, cancelLog: cancelLog, logDone: logDone}
	if err := sl.closePorts(); err != nil {
		_ = sl.DestroyErr()
		return nil, err
	}
	return sl, nil
}

// FlushSlotConntrack purges host-namespace conntrack flows for ephemeral slot index i's uplink address.
func FlushSlotConntrack(i int) error {
	mu.Lock()
	ds := domains
	mu.Unlock()
	if ds == nil {
		return nil
	}
	return ds.FlushSlotConntrack(i)
}

func notifyEphemeralRemoved(nsPath string) {
	mu.Lock()
	fn := onEphemeralRemoved
	mu.Unlock()
	if fn != nil {
		fn(nsPath)
	}
}

// SetOwner updates the slot's attributed trust domain and its per-occupant connection-log owner record when an
// unclaimed public ready clone is bound to a claiming team.
func (s *Slot) SetOwner(team int, account, vmID string) {
	if s == nil || team <= 0 {
		return
	}
	s.Team = team
	if s.owner != nil {
		s.owner.set(team, account, vmID)
	}
}

func createFor(team, i int, closed bool) (*Slot, error) {
	h, err := Domain(team)
	if err != nil {
		return nil, err
	}
	// Owner only, no group (-1): with both set the kernel lets only a process that matches both attach.
	s, err := h.Build(vmnet.KindTap, i, FirstUID+i, -1, closed)
	if err != nil {
		return nil, err
	}
	sl := &Slot{Index: i, Team: team, NS: h.NetNS(), Tap: s.Tap, Addr: s.Addr, s: s}
	if err := sl.closePorts(); err != nil {
		s.Destroy()
		return nil, err
	}
	return sl, nil
}

// Net is the slot's policy handle: closed state, team ports.
func (s *Slot) Net() *vmnet.Slot { return s.s }

// closePorts sets the slot's resting port policy: every port closed for a team on a shared host (the VM's own
// ports are opened at launch), every port the policy allows for the host's one owner (team 0).
func (s *Slot) closePorts() error {
	if s.Team == 0 {
		return s.s.AllowAllPorts()
	}
	return s.s.DenyAllPorts()
}

// Reset clears connection tracking and returns the slot to its resting port policy, so the next VM starts clean.
func (s *Slot) Reset() error {
	if s.s == nil {
		return nil
	}
	if err := s.closePorts(); err != nil {
		return err
	}
	return s.s.Reset()
}

// Destroy removes the slot (see DestroyErr).
func (s *Slot) Destroy() { _ = s.DestroyErr() }

// DestroyErr removes the slot. For an ephemeral public-ready slot, this also tears down its dedicated network
// namespace, removes its host nftables entries, flushes host-namespace conntrack for its uplink IP, and notifies
// secretproxy so zero network state carries over to the next occupant. Returns any host conntrack cleanup error so
// callers can retire the slot index instead of reusing it.
func (s *Slot) DestroyErr() error {
	if s.cancelLog != nil {
		s.cancelLog()
	}
	if s.logDone != nil {
		<-s.logDone
	}
	if s.s != nil {
		s.s.Destroy()
	}
	if s.ephemeral {
		mu.Lock()
		ds := domains
		mu.Unlock()
		if ds != nil {
			nsPath, err := ds.RemoveSlot(s.Index)
			if nsPath != "" {
				notifyEphemeralRemoved(nsPath)
			}
			return err
		}
	}
	return nil
}

// ConnStats sums every domain's connection-log counters: what was delivered and every way records were lost.
func ConnStats() vmnet.ConnStats {
	mu.Lock()
	ds := domains
	mu.Unlock()
	var t vmnet.ConnStats
	if ds == nil {
		return t
	}
	for _, h := range ds.Hosts() {
		s := h.ConnStats()
		t.Delivered += s.Delivered
		t.DroppedFull += s.DroppedFull
		t.KernelLost += s.KernelLost
		t.Reconnects += s.Reconnects
	}
	for _, h := range ds.SlotHosts() {
		s := h.ConnStats()
		t.Delivered += s.Delivered
		t.DroppedFull += s.DroppedFull
		t.KernelLost += s.KernelLost
		t.Reconnects += s.Reconnects
	}
	return t
}

// Connections streams every domain's new outbound connections, with their team. Domains made later are included.
func Connections() <-chan Conn {
	logs.Lock()
	defer logs.Unlock()
	if logs.out == nil {
		logs.out = make(chan Conn, 4096)
	}
	return logs.out
}

func startOccupantSlotLog(ctx context.Context, h *vmnet.Host, own *occupantOwner) <-chan struct{} {
	logs.Lock()
	if logs.out == nil {
		logs.out = make(chan Conn, 4096)
	}
	out := logs.out
	logs.Unlock()
	in, err := h.Connections(ctx)
	if err != nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for c := range in {
			team, account, vmID := own.get()
			select {
			case out <- Conn{Conn: c, Team: team, Account: account, VM: vmID, Ephemeral: true}:
			default:
			}
		}
	}()
	return done
}

func startLog(team int, h *vmnet.Host) {
	logs.Lock()
	defer logs.Unlock()
	if logs.readers[team] {
		return
	}
	if logs.out == nil {
		logs.out = make(chan Conn, 4096)
	}
	in, err := h.Connections(context.Background())
	if err != nil {
		return
	}
	logs.readers[team] = true
	out := logs.out
	go func() {
		for c := range in {
			select {
			case out <- Conn{Conn: c, Team: team}:
			default:
			}
		}
	}()
}
