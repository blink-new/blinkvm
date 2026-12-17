//go:build linux

package vmnet

import (
	"fmt"
	"io"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

type nftOp struct {
	cmd  uint16
	set  string
	keys []string
}

type fakeNFT struct {
	mu         sync.Mutex
	sets       map[string]map[string]bool
	batches    [][]nftOp
	enoents    atomic.Int32
	overlapped atomic.Int32
	inFlight   atomic.Int32
	opens      atomic.Int32
	yield      bool
}

func newFakeHost(t *testing.T, yield bool) (*Host, *fakeNFT) {
	t.Helper()
	fk := &fakeNFT{sets: map[string]map[string]bool{}, yield: yield}
	open := func() (*nftables.Conn, error) {
		fk.opens.Add(1)
		return nftables.New(nftables.AsLasting(), nftables.WithTestDial(fk.handle))
	}
	conn, err := open()
	if err != nil {
		t.Fatal(err)
	}
	tbl := &nftables.Table{Name: Table, Family: nftables.TableFamilyINet}
	h := &Host{
		nft:         conn,
		newNFT:      open,
		table:       tbl,
		slots:       &nftables.Set{Table: tbl, Name: "slots", KeyType: nftables.TypeIFIndex},
		taps:        &nftables.Set{Table: tbl, Name: "taps", KeyType: nftables.TypeIFIndex},
		closed:      &nftables.Set{Table: tbl, Name: "closed", KeyType: nftables.TypeIFIndex},
		pairs:       &nftables.Set{Table: tbl, Name: "pairs", Concatenation: true, KeyType: nftables.MustConcatSetType(nftables.TypeIFIndex, nftables.TypeIPAddr)},
		xlat:        &nftables.Set{Table: tbl, Name: "xlat", IsMap: true, KeyType: nftables.TypeIFIndex, DataType: nftables.TypeIPAddr},
		portpolicy:  &nftables.Set{Table: tbl, Name: "portpolicy", KeyType: nftables.TypeIFIndex},
		ports:       &nftables.Set{Table: tbl, Name: "ports", Concatenation: true, KeyType: nftables.MustConcatSetType(nftables.TypeIFIndex, nftables.TypeInetProto, nftables.TypeInetService)},
		dnsslots:    &nftables.Set{Table: tbl, Name: "dnsslots", KeyType: nftables.TypeIFIndex},
		dns:         &nftables.Set{Table: tbl, Name: "dns", IsMap: true, KeyType: nftables.TypeIFIndex, DataType: nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeInetService)},
		proxyslots:  &nftables.Set{Table: tbl, Name: "proxyslots", KeyType: nftables.TypeIFIndex},
		strictproxy: &nftables.Set{Table: tbl, Name: "strictproxy", KeyType: nftables.TypeIFIndex},
		vpcslots:    &nftables.Set{Table: tbl, Name: "vpcslots", KeyType: nftables.TypeIFIndex},
		cidrallow:   &nftables.Set{Table: tbl, Name: "cidrallow", Concatenation: true, Interval: true, KeyType: nftables.MustConcatSetType(nftables.TypeIFIndex, nftables.TypeIPAddr)},
		cidrdeny:    &nftables.Set{Table: tbl, Name: "cidrdeny", Concatenation: true, Interval: true, KeyType: nftables.MustConcatSetType(nftables.TypeIFIndex, nftables.TypeIPAddr)},
		cidrstrict:  &nftables.Set{Table: tbl, Name: "cidrstrict", KeyType: nftables.TypeIFIndex},
		httpproxy:   &nftables.Set{Table: tbl, Name: "httpproxy", IsMap: true, KeyType: nftables.TypeIFIndex, DataType: nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeInetService)},
		httpsproxy:  &nftables.Set{Table: tbl, Name: "httpsproxy", IsMap: true, KeyType: nftables.TypeIFIndex, DataType: nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeInetService)},
		bySlotIf:    map[int]int{},
		nsfd:        -1,
		guestIP:     netip.MustParseAddr(GuestIP),
		gatewayIP:   netip.MustParseAddr(GatewayIP),
	}
	t.Cleanup(h.Close)
	return h, fk
}

func decodeSetElemMsg(msg netlink.Message) (nftOp, error) {
	op := nftOp{cmd: uint16(msg.Header.Type) & 0xff}
	if len(msg.Data) < 4 {
		return op, fmt.Errorf("short nft message (%d bytes)", len(msg.Data))
	}
	ad, err := netlink.NewAttributeDecoder(msg.Data[4:])
	if err != nil {
		return op, err
	}
	for ad.Next() {
		switch ad.Type() {
		case unix.NFTA_SET_ELEM_LIST_SET:
			op.set = ad.String()
		case unix.NFTA_SET_ELEM_LIST_ELEMENTS:
			ad.Nested(func(elems *netlink.AttributeDecoder) error {
				for elems.Next() {
					elems.Nested(func(elem *netlink.AttributeDecoder) error {
						for elem.Next() {
							if elem.Type() != unix.NFTA_SET_ELEM_KEY {
								continue
							}
							elem.Nested(func(data *netlink.AttributeDecoder) error {
								for data.Next() {
									if data.Type() == unix.NFTA_DATA_VALUE {
										op.keys = append(op.keys, string(data.Bytes()))
									}
								}
								return nil
							})
						}
						return nil
					})
				}
				return nil
			})
		}
	}
	return op, ad.Err()
}

func (f *fakeNFT) handle(req []netlink.Message) ([]netlink.Message, error) {
	if len(req) == 0 {
		return nil, io.EOF
	}
	if f.inFlight.Add(1) != 1 {
		f.overlapped.Add(1)
	}
	defer f.inFlight.Add(-1)
	if f.yield {
		runtime.Gosched()
	}
	var ops []nftOp
	for _, msg := range req {
		if uint16(msg.Header.Type)>>8 != unix.NFNL_SUBSYS_NFTABLES {
			continue
		}
		op, err := decodeSetElemMsg(msg)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	next := make(map[string]map[string]bool, len(f.sets))
	for name, elems := range f.sets {
		cp := make(map[string]bool, len(elems))
		for k, v := range elems {
			cp[k] = v
		}
		next[name] = cp
	}
	for _, op := range ops {
		switch op.cmd {
		case unix.NFT_MSG_NEWSETELEM:
			if next[op.set] == nil {
				next[op.set] = map[string]bool{}
			}
			for _, k := range op.keys {
				next[op.set][k] = true
			}
		case unix.NFT_MSG_DELSETELEM:
			for _, k := range op.keys {
				if !next[op.set][k] {
					f.enoents.Add(1)
					return nil, unix.ENOENT
				}
				delete(next[op.set], k)
			}
		}
	}
	f.sets = next
	f.batches = append(f.batches, ops)
	return nil, io.EOF
}

func (f *fakeNFT) has(set string, key []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sets[set][string(key)]
}

func (f *fakeNFT) count(set string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sets[set])
}

func testSlot(h *Host, idx int) *Slot {
	own, _ := Addrs(idx)
	return &Slot{
		Index:   idx,
		Kind:    KindTap,
		Addr:    own,
		hostIf:  fmt.Sprintf("odrt-test-missing-%d", idx),
		hostIdx: 1000 + idx,
		h:       h,
	}
}

func TestConcurrentHostNFTBatchesDoNotInterleave(t *testing.T) {
	h, fk := newFakeHost(t, true)
	const workers = 12
	const rounds = 20
	start := make(chan struct{})
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			dns := netip.MustParseAddrPort("172.16.0.1:5353")
			for r := range rounds {
				s := testSlot(h, w*rounds+r+1)
				key := ifindexBytes(s.hostIdx)
				closedAtBirth := r%2 == 0
				if err := h.register(s, closedAtBirth); err != nil {
					errCh <- fmt.Errorf("register slot %d: %w", s.Index, err)
					return
				}
				if closedAtBirth && (!s.Closed() || !fk.has("closed", key)) {
					errCh <- fmt.Errorf("slot %d not closed after closed register", s.Index)
					return
				}
				if err := s.Assign(HostedPorts[:2]); err != nil {
					errCh <- fmt.Errorf("assign slot %d: %w", s.Index, err)
					return
				}
				if err := s.SetDNS(dns); err != nil {
					errCh <- fmt.Errorf("set dns slot %d: %w", s.Index, err)
					return
				}
				if !closedAtBirth {
					if err := s.Close(); err != nil {
						errCh <- fmt.Errorf("close slot %d: %w", s.Index, err)
						return
					}
					if !s.Closed() || !fk.has("closed", key) {
						errCh <- fmt.Errorf("slot %d missing from closed set after Close", s.Index)
						return
					}
				}
				if r%3 == 0 {
					if err := s.Release(); err != nil {
						errCh <- fmt.Errorf("release slot %d: %w", s.Index, err)
						return
					}
					if s.Closed() || fk.has("closed", key) {
						errCh <- fmt.Errorf("slot %d remained in closed set after Release", s.Index)
						return
					}
				}
				s.Destroy()
			}
		}(w)
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if n := fk.overlapped.Load(); n != 0 {
		t.Fatalf("observed %d overlapping nftables flushes", n)
	}
	if n := fk.enoents.Load(); n != 0 {
		t.Fatalf("observed %d ENOENT batch failures", n)
	}
	for _, set := range []string{"slots", "taps", "closed", "pairs", "xlat", "portpolicy", "ports", "dnsslots", "dns"} {
		if c := fk.count(set); c != 0 {
			t.Errorf("set %q still holds %d elements after all slots destroyed", set, c)
		}
	}
}

func TestDestroySkipsClosedWhenOpenAndCleansPorts(t *testing.T) {
	h, fk := newFakeHost(t, false)
	// Unregistered slot sends no nftables batch.
	unreg := testSlot(h, 1)
	unreg.Destroy()
	fk.mu.Lock()
	initialBatches := len(fk.batches)
	fk.mu.Unlock()
	if initialBatches != 0 {
		t.Fatalf("unregistered Destroy flushed %d batches, want 0", initialBatches)
	}

	openSlot := testSlot(h, 2)
	if err := h.register(openSlot, false); err != nil {
		t.Fatal(err)
	}
	if err := openSlot.Assign(HostedPorts[:3]); err != nil {
		t.Fatal(err)
	}
	openSlot.Destroy()
	if fk.enoents.Load() != 0 {
		t.Fatalf("Destroy of open slot hit %d ENOENT errors", fk.enoents.Load())
	}
	fk.mu.Lock()
	destroyBatch := fk.batches[len(fk.batches)-1]
	batchCount := len(fk.batches)
	fk.mu.Unlock()
	var sawPortPolicy bool
	deletedPorts := map[string]bool{}
	deletedPortKeys := 0
	for _, op := range destroyBatch {
		if op.set == "closed" {
			t.Fatal("Destroy queued delete on closed set for an open slot")
		}
		if op.cmd == unix.NFT_MSG_DELSETELEM && op.set == "portpolicy" {
			sawPortPolicy = true
		}
		if op.cmd == unix.NFT_MSG_DELSETELEM && op.set == "ports" {
			deletedPortKeys += len(op.keys)
			for _, k := range op.keys {
				deletedPorts[k] = true
			}
		}
	}
	wantPorts := portElemsFor(openSlot.hostIdx, HostedPorts[:3])
	allPortsDeleted := deletedPortKeys == len(wantPorts) && len(deletedPorts) == len(wantPorts)
	for _, elem := range wantPorts {
		if !deletedPorts[string(elem.Key)] {
			allPortsDeleted = false
		}
	}
	if !sawPortPolicy || !allPortsDeleted {
		t.Fatalf("Destroy did not remove portpolicy (%v) and all %d expected ports (deleted=%d distinct=%d)", sawPortPolicy, len(wantPorts), deletedPortKeys, len(deletedPorts))
	}
	// Second Destroy is a no-op.
	openSlot.Destroy()
	fk.mu.Lock()
	afterSecond := len(fk.batches)
	fk.mu.Unlock()
	if afterSecond != batchCount {
		t.Fatalf("second Destroy flushed an extra batch (%d -> %d)", batchCount, afterSecond)
	}
	for _, set := range []string{"slots", "taps", "closed", "pairs", "xlat", "portpolicy", "ports"} {
		if c := fk.count(set); c != 0 {
			t.Errorf("set %q still holds %d entries", set, c)
		}
	}

	// Closed slot does delete from closed.
	closedSlot := testSlot(h, 3)
	if err := h.register(closedSlot, true); err != nil {
		t.Fatal(err)
	}
	if !fk.has("closed", ifindexBytes(closedSlot.hostIdx)) {
		t.Fatal("closed slot missing from closed set")
	}
	closedSlot.Destroy()
	if fk.count("closed") != 0 || fk.enoents.Load() != 0 {
		t.Fatalf("closed Destroy left %d entries (enoents=%d)", fk.count("closed"), fk.enoents.Load())
	}
}

func TestEnqueueErrorDiscardsPartialBatchAndPreservesMirrorState(t *testing.T) {
	h, fk := newFakeHost(t, false)
	s1 := testSlot(h, 1)
	if err := h.register(s1, false); err != nil {
		t.Fatal(err)
	}
	origPorts := HostedPorts[:1]
	if err := s1.Assign(origPorts); err != nil {
		t.Fatal(err)
	}
	fk.mu.Lock()
	batchesBefore := len(fk.batches)
	fk.mu.Unlock()
	opensBefore := fk.opens.Load()

	// Fail mid-batch in register (after slots, pairs and taps were queued).
	h.xlat.Anonymous = true
	s2 := testSlot(h, 2)
	if err := h.register(s2, true); err == nil {
		t.Fatal("register succeeded despite enqueue failure on xlat")
	}
	h.xlat.Anonymous = false
	if s2.Closed() || s2.registered {
		t.Fatalf("failed register mutated slot flags: registered=%v closed=%v", s2.registered, s2.Closed())
	}
	if fk.opens.Load() <= opensBefore {
		t.Fatal("enqueue error did not replace nftables connection to discard buffered messages")
	}

	// Fail mid-batch in setPorts (after portpolicy was queued).
	h.ports.Anonymous = true
	if err := s1.Assign(HostedPorts[:3]); err == nil {
		t.Fatal("Assign succeeded despite enqueue failure on ports")
	}
	h.ports.Anonymous = false
	policy, ports := s1.PortPolicy()
	if !policy || len(ports) != len(origPorts) || ports[0] != origPorts[0] {
		t.Fatalf("failed Assign mutated mirror policy: policy=%v ports=%v", policy, ports)
	}
	fk.mu.Lock()
	batchesAfterErrors := len(fk.batches)
	fk.mu.Unlock()
	if batchesAfterErrors != batchesBefore {
		t.Fatalf("enqueue errors flushed %d partial batches", batchesAfterErrors-batchesBefore)
	}

	// Next batch on s1 contains only s1's closed insert, with zero stale messages from the failed batches.
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}
	fk.mu.Lock()
	lastBatch := fk.batches[len(fk.batches)-1]
	fk.mu.Unlock()
	if len(lastBatch) != 1 || lastBatch[0].set != "closed" {
		t.Fatalf("subsequent Close flushed leaked ops: %+v", lastBatch)
	}
}

func TestRulesetDropsClosedInPreForwardAndInput(t *testing.T) {
	rs := RulesetFor(Config{Egress: []string{"eth0"}})
	for _, chain := range []string{"slot_pre", "slot_forward", "slot_input"} {
		marker := "chain " + chain + " {"
		_, rest, ok := strings.Cut(rs, marker)
		if !ok {
			t.Fatalf("missing %s", marker)
		}
		body, _, ok := strings.Cut(rest, "\n\t}")
		if !ok {
			t.Fatalf("unterminated %s", marker)
		}
		if !strings.Contains(body, "iif @closed drop") {
			t.Errorf("%s does not drop iif @closed:\n%s", chain, body)
		}
	}
}

func TestSetDNSAtomicBatchAndNoOpCache(t *testing.T) {
	h, fk := newFakeHost(t, false)
	s := testSlot(h, 7)
	if err := h.register(s, false); err != nil {
		t.Fatal(err)
	}
	r1 := netip.MustParseAddrPort("172.16.0.1:7053")
	r2 := netip.MustParseAddrPort("172.16.0.1:7054")
	httpA := netip.MustParseAddrPort("172.16.0.1:7080")
	httpsA := netip.MustParseAddrPort("172.16.0.1:7443")

	// Disabling when already off is a no-op.
	fk.mu.Lock()
	b0 := len(fk.batches)
	fk.mu.Unlock()
	if err := s.SetDNS(netip.AddrPort{}); err != nil {
		t.Fatal(err)
	}
	fk.mu.Lock()
	b1 := len(fk.batches)
	fk.mu.Unlock()
	if b1 != b0 {
		t.Fatalf("SetDNS(invalid) while off flushed %d batches, want 0", b1-b0)
	}

	// Enabling flushes one batch adding dns + dnsslots.
	if err := s.SetDNS(r1); err != nil {
		t.Fatal(err)
	}
	fk.mu.Lock()
	b2 := len(fk.batches)
	fk.mu.Unlock()
	if b2 != b1+1 {
		t.Fatalf("first SetDNS flushed %d batches, want 1", b2-b1)
	}

	// Re-applying identical resolver is a no-op (zero packet-drop gap).
	if err := s.SetDNS(r1); err != nil {
		t.Fatal(err)
	}
	fk.mu.Lock()
	b3 := len(fk.batches)
	fk.mu.Unlock()
	if b3 != b2 {
		t.Fatalf("identical SetDNS flushed %d batches, want 0", b3-b2)
	}

	// Updating to a different resolver performs delete+add in ONE atomic nftables batch.
	if err := s.SetDNS(r2); err != nil {
		t.Fatal(err)
	}
	fk.mu.Lock()
	b4 := len(fk.batches)
	updateBatch := fk.batches[len(fk.batches)-1]
	fk.mu.Unlock()
	if b4 != b3+1 {
		t.Fatalf("SetDNS update flushed %d batches, want 1", b4-b3)
	}
	if len(updateBatch) != 2 || updateBatch[0].cmd != unix.NFT_MSG_DELSETELEM || updateBatch[0].set != "dns" || updateBatch[1].cmd != unix.NFT_MSG_NEWSETELEM || updateBatch[1].set != "dns" {
		t.Fatalf("SetDNS update batch = %+v, want single atomic [del dns, add dns]", updateBatch)
	}

	// SetProxy + Destroy clears proxy, strictproxy, dns, and dnsslots cleanly with zero ENOENTs.
	if err := s.SetProxy(httpA, httpsA, true); err != nil {
		t.Fatal(err)
	}
	s.Destroy()
	if fk.enoents.Load() != 0 {
		t.Fatalf("observed %d ENOENT errors", fk.enoents.Load())
	}
	for _, set := range []string{"slots", "taps", "pairs", "xlat", "dnsslots", "dns", "proxyslots", "strictproxy", "httpproxy", "httpsproxy"} {
		if c := fk.count(set); c != 0 {
			t.Errorf("set %q still holds %d elements after Destroy", set, c)
		}
	}
}

// A slot's IP rules (issue 968) replace the ones it had, in one batch; narrowing them ends its tracked connections; a
// prefix that is not IPv4 changes nothing; Reset and Destroy leave none of them with the interface's index, which a
// later slot may get.
func TestSetIPRulesReplacesAndClearsTheSlotsRules(t *testing.T) {
	h, fk := newFakeHost(t, false)
	forgot := 0
	h.forgetConns = func(*Slot) error { forgot++; return nil }
	s := testSlot(h, 4)
	if err := h.register(s, false); err != nil {
		t.Fatal(err)
	}
	allow := []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32"), netip.MustParsePrefix("1.1.1.0/24")}
	deny := []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}
	if err := s.SetIPRules(allow, deny, true); err != nil {
		t.Fatal(err)
	}
	if fk.count("cidrallow") != 1 || fk.count("cidrdeny") != 1 || !fk.has("cidrstrict", ifindexBytes(s.hostIdx)) {
		t.Fatalf("rules not set: allow %d deny %d", fk.count("cidrallow"), fk.count("cidrdeny"))
	}
	if forgot != 1 {
		t.Fatalf("narrowing rules forgot connections %d times, want 1", forgot)
	}
	// The same rules again (a warm resume) change nothing and keep the slot's connections; an added allow widens only.
	if err := s.SetIPRules(allow, deny, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIPRules(append(allow, netip.MustParsePrefix("4.4.4.4/32")), deny, true); err != nil {
		t.Fatal(err)
	}
	if forgot != 1 {
		t.Fatalf("unchanged or wider rules forgot connections: %d", forgot)
	}
	if err := s.SetIPRules(allow, deny, true); err != nil {
		t.Fatal(err)
	}
	if forgot != 2 {
		t.Fatalf("an allow taken away kept connections: %d", forgot)
	}
	a, d, strict := s.IPRules()
	if len(a) != 1 || a[0].From != netip.MustParseAddr("1.1.1.0") || len(d) != 1 || !strict {
		t.Fatalf("rules read back as %v %v %v", a, d, strict)
	}
	// IPv6 refuses the whole change: the slot keeps the rules it had.
	if err := s.SetIPRules([]netip.Prefix{netip.MustParsePrefix("2606:4700::/32")}, nil, false); err == nil {
		t.Fatal("an IPv6 rule was taken")
	}
	if fk.count("cidrallow") != 1 || !fk.has("cidrstrict", ifindexBytes(s.hostIdx)) {
		t.Fatal("a refused change changed the slot")
	}
	// Replacing: the old elements go, the new come, strict goes.
	if err := s.SetIPRules([]netip.Prefix{netip.MustParsePrefix("9.9.9.9/32"), netip.MustParsePrefix("4.4.4.4/32")}, nil, false); err != nil {
		t.Fatal(err)
	}
	if fk.count("cidrallow") != 2 || fk.count("cidrdeny") != 0 || fk.count("cidrstrict") != 0 {
		t.Fatalf("replace left allow %d deny %d strict %d", fk.count("cidrallow"), fk.count("cidrdeny"), fk.count("cidrstrict"))
	}
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
	if fk.count("cidrallow") != 0 {
		t.Fatal("Reset kept the previous sandbox's allowed addresses")
	}
	if err := s.SetIPRules(nil, deny, true); err != nil {
		t.Fatal(err)
	}
	s.Destroy()
	if fk.count("cidrdeny") != 0 || fk.count("cidrstrict") != 0 || fk.enoents.Load() != 0 {
		t.Fatalf("Destroy left deny %d strict %d (enoents %d)", fk.count("cidrdeny"), fk.count("cidrstrict"), fk.enoents.Load())
	}
}

func TestSlotElidesNoOpNFTBatches(t *testing.T) {
	h, fk := newFakeHost(t, false)
	s := testSlot(h, 9)
	if err := h.register(s, false); err != nil {
		t.Fatal(err)
	}
	batchCount := func() int {
		fk.mu.Lock()
		defer fk.mu.Unlock()
		return len(fk.batches)
	}

	// Fresh slot starts closed=false, vpc=false, policy=portsAll, no IP rules.
	// Redundant no-op calls must flush 0 nftables batches.
	b0 := batchCount()
	if err := s.SetVPC(false); err != nil {
		t.Fatal(err)
	}
	if err := s.Release(); err != nil {
		t.Fatal(err)
	}
	if err := s.AllowAllPorts(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIPRules(nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if got := batchCount(); got != b0 {
		t.Fatalf("no-op calls on fresh slot flushed %d nftables batches, want 0", got-b0)
	}

	// Real port-policy transition flushes 1 batch; repeating identical Assign flushes 0.
	if err := s.Assign([]Port{{Proto: 6, Port: 80}, {Proto: 6, Port: 443}}); err != nil {
		t.Fatal(err)
	}
	b1 := batchCount()
	if b1 != b0+1 {
		t.Fatalf("Assign flushed %d batches, want 1", b1-b0)
	}
	if err := s.Assign([]Port{{Proto: 6, Port: 443}, {Proto: 6, Port: 80}}); err != nil {
		t.Fatal(err)
	}
	if got := batchCount(); got != b1 {
		t.Fatalf("identical Assign flushed %d batches, want 0", got-b1)
	}

	// DenyAllPorts flushes 1 batch; repeating DenyAllPorts flushes 0.
	if err := s.DenyAllPorts(); err != nil {
		t.Fatal(err)
	}
	b2 := batchCount()
	if b2 != b1+1 {
		t.Fatalf("DenyAllPorts flushed %d batches, want 1", b2-b1)
	}
	if err := s.DenyAllPorts(); err != nil {
		t.Fatal(err)
	}
	if got := batchCount(); got != b2 {
		t.Fatalf("redundant DenyAllPorts flushed %d batches, want 0", got-b2)
	}
	s.Destroy()
}

func TestSetIPRulesBaselineDeniedNoopWhenVPCOff(t *testing.T) {
	h, fk := newFakeHost(t, false)
	forgot := 0
	h.forgetConns = func(*Slot) error { forgot++; return nil }
	s := testSlot(h, 5)
	if err := h.register(s, false); err != nil {
		t.Fatal(err)
	}
	baselineDeny := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
	}
	// With !vpcOn, Denied ranges are already blocked by slot_forward: cidrdeny is populated without ForgetConnections.
	if err := s.SetIPRules(nil, baselineDeny, false); err != nil {
		t.Fatal(err)
	}
	if fk.count("cidrdeny") != 2 {
		t.Fatalf("cidrdeny count = %d, want 2", fk.count("cidrdeny"))
	}
	if forgot != 0 {
		t.Fatalf("baseline Denied rules with !vpcOn forgot connections %d times, want 0", forgot)
	}

	// Denying a non-baseline public CIDR narrows egress and must call ForgetConnections.
	if err := s.SetIPRules(nil, append(baselineDeny, netip.MustParsePrefix("8.8.8.0/24")), false); err != nil {
		t.Fatal(err)
	}
	if forgot != 1 {
		t.Fatalf("non-baseline deny forgot connections %d times, want 1", forgot)
	}

	// Clear deny rules and enable VPC: now denying 10.0.0.0/8 narrows effective egress and must call ForgetConnections.
	if err := s.SetIPRules(nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetVPC(true); err != nil {
		t.Fatal(err)
	}
	forgotBefore := forgot
	if err := s.SetIPRules(nil, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, false); err != nil {
		t.Fatal(err)
	}
	if forgot != forgotBefore+1 {
		t.Fatalf("VPC-enabled deny of 10.0.0.0/8 forgot connections %d times, want %d", forgot, forgotBefore+1)
	}
}
