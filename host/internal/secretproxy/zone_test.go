package secretproxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/blink-new/blinkvm/host/dnsfilter"
)

const (
	zoneA = "/var/run/netns/odrd1"
	zoneB = "/var/run/netns/odrd2"
)

func refusedBy(t *testing.T, dns *dnsfilter.Server, client netip.Addr, name string) bool {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, _ := b.Finish()
	var p dnsmessage.Parser
	hdr, err := p.Start(dns.Handle(context.Background(), client, q))
	if err != nil {
		t.Fatalf("parse the answer for %s: %v", name, err)
	}
	return hdr.RCode == dnsmessage.RCodeRefused
}

// Two teams' slots with the same address in their own namespaces (zones) are told apart: each zone's listeners and
// resolver match only their own zone's binding, and ending or moving one never touches the other.
func TestZonesNeverMatchAnotherZonesSlot(t *testing.T) {
	dnsA, dnsB := dnsfilter.New(nil), dnsfilter.New(nil)
	mgr := NewManager(Options{})
	defer mgr.Close()
	mgr.AddZone(zoneA, dnsA)
	mgr.AddZone(zoneB, dnsB)
	slot := netip.MustParseAddr("10.200.0.2")
	pa := Policy{SandboxID: "sbx-a", Mode: ModeAllowlist, Rules: []Rule{{Name: "r", Value: "sec-a-1", Header: "X-Key", Hosts: []string{"a.example.com"}}}}
	pb := Policy{SandboxID: "sbx-b", Mode: ModeAllowlist, Rules: []Rule{{Name: "r", Value: "sec-b-1", Header: "X-Key", Hosts: []string{"b.example.com"}}}}
	if _, _, err := mgr.ApplyPolicyIn(zoneA, "sbx-a", slot, pa); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.ApplyPolicyIn(zoneB, "sbx-b", slot, pb); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ zone, want string }{{zoneA, "sbx-a"}, {zoneB, "sbx-b"}, {"", ""}} {
		if id, _, _, _ := mgr.lookupByAddr(c.zone, slot); id != c.want {
			t.Fatalf("zone %q: slot %s is %q, want %q", c.zone, slot, id, c.want)
		}
	}
	if refusedBy(t, dnsA, slot, "a.example.com.") || !refusedBy(t, dnsA, slot, "b.example.com.") {
		t.Fatal("zone A's resolver must follow sbx-a's allow-list only")
	}
	if refusedBy(t, dnsB, slot, "b.example.com.") || !refusedBy(t, dnsB, slot, "a.example.com.") {
		t.Fatal("zone B's resolver must follow sbx-b's allow-list only")
	}
	mgr.RemoveSandbox("sbx-a")
	if id, _, _, _ := mgr.lookupByAddr(zoneA, slot); id != "" {
		t.Fatalf("zone A still matches %q after sbx-a ended", id)
	}
	if id, _, _, _ := mgr.lookupByAddr(zoneB, slot); id != "sbx-b" {
		t.Fatalf("ending sbx-a in zone A unbound zone B's sbx-b (got %q)", id)
	}
	if refusedBy(t, dnsB, slot, "b.example.com.") {
		t.Fatal("ending sbx-a in zone A cleared zone B's resolver entry")
	}
	// A binding that moves to another zone leaves none behind in the first.
	if !mgr.BindSlotIn(zoneA, "sbx-b", slot) {
		t.Fatal("BindSlotIn: sbx-b has a policy")
	}
	if id, _, _, _ := mgr.lookupByAddr(zoneB, slot); id != "" {
		t.Fatalf("zone B still matches %q after sbx-b moved to zone A", id)
	}
	if id, _, _, _ := mgr.lookupByAddr(zoneA, slot); id != "sbx-b" {
		t.Fatalf("zone A matches %q, want sbx-b", id)
	}
}

// AddZone after a binding gives the zone's new resolver that binding's entry.
func TestAddZoneSyncsSlotsAlreadyBound(t *testing.T) {
	mgr := NewManager(Options{})
	defer mgr.Close()
	slot := netip.MustParseAddr("10.200.0.6")
	p := Policy{SandboxID: "sbx-a", Mode: ModeAllowlist, Rules: []Rule{{Name: "r", Value: "sec-a-1", Header: "X-Key", Hosts: []string{"a.example.com"}}}}
	if _, _, err := mgr.ApplyPolicyIn(zoneA, "sbx-a", slot, p); err != nil {
		t.Fatal(err)
	}
	dns := dnsfilter.New(nil)
	mgr.AddZone(zoneA, dns)
	if !refusedBy(t, dns, slot, "b.example.com.") || refusedBy(t, dns, slot, "a.example.com.") {
		t.Fatal("a zone's resolver added late must hold its bound slots' allow-lists")
	}
}

// A listener serves only its own zone: a request through zone A's listener from an address bound in zone B finds no
// policy, and the same request through zone B's listener does.
func TestZoneListenerMatchesOnlyItsZone(t *testing.T) {
	mgr := NewManager(Options{})
	defer mgr.Close()
	loop := netip.MustParseAddr("127.0.0.1")
	p := Policy{SandboxID: "sbx-b", Rules: []Rule{{Name: "r", Value: "sec-b-1", Header: "X-Key", Hosts: []string{"b.example.com"}}}}
	if _, _, err := mgr.ApplyPolicyIn(zoneB, "sbx-b", loop, p); err != nil {
		t.Fatal(err)
	}
	get := func(zone string) (int, string) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() { _ = mgr.ServeHTTPIn(zone, ln) }()
		req, _ := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/", nil)
		req.Host = "127.0.0.1"
		resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get(zoneA); code != http.StatusForbidden || !strings.Contains(body, "policy_inactive") {
		t.Fatalf("zone A's listener: %d %q; want 403 policy_inactive for a slot bound in zone B", code, body)
	}
	if _, body := get(zoneB); strings.Contains(body, "policy_inactive") {
		t.Fatalf("zone B's listener found no policy for its own slot: %q", body)
	}
}

// The way out carries IPv4 only, as a slot does: a host name's IPv6 addresses are never dialed, nor an IPv6 literal.
func TestIPv4OnlyDialerNeverDialsIPv6(t *testing.T) {
	var dialed []string
	d := SafeDialer{
		IPv4Only: true,
		LookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("2600:1f18::1"), netip.MustParseAddr("93.184.216.34")}, nil
		},
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			c, s := net.Pipe()
			_ = s.Close()
			return c, nil
		},
		LocalIPs: func() []netip.Addr { return nil },
	}
	c, err := d.dialHostPort(context.Background(), "upstream.example", "443", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if len(dialed) != 1 || dialed[0] != "93.184.216.34:443" {
		t.Fatalf("dialed %v; want only the IPv4 address", dialed)
	}
	if _, err := d.dialHostPort(context.Background(), "2600:1f18::1", "443", nil, nil); err == nil {
		t.Fatal("an IPv6 literal was dialed")
	}
	if !(&SafeDialer{LocalIPs: func() []netip.Addr { return nil }}).isDialable(netip.MustParseAddr("2600:1f18::1"), nil) {
		t.Fatal("without IPv4Only a public IPv6 address stays dialable (unchanged)")
	}
}

// An open connection injects only while its sandbox is bound where the connection came from: a move to another zone
// or an unbind ends it, even with the policy still in place.
func TestAConnectionInjectsOnlyWhileItsSlotIsBound(t *testing.T) {
	mgr := NewManager(Options{})
	defer mgr.Close()
	slot := netip.MustParseAddr("10.200.0.2")
	p := Policy{SandboxID: "sbx-a", Rules: []Rule{{Name: "r", Value: "sec-a-1", Header: "X-Key", Hosts: []string{"a.example.com"}}}}
	if _, _, err := mgr.ApplyPolicyIn(zoneA, "sbx-a", slot, p); err != nil {
		t.Fatal(err)
	}
	conn := slotKey{zoneA, slot}
	if !mgr.boundAt("sbx-a", conn) {
		t.Fatal("a connection from the bound slot must inject")
	}
	if mgr.boundAt("sbx-a", slotKey{zoneB, slot}) {
		t.Fatal("a connection from another zone's slot with the same address must not inject")
	}
	mgr.BindSlotIn(zoneB, "sbx-a", slot)
	if mgr.boundAt("sbx-a", conn) {
		t.Fatal("a connection opened before the sandbox moved zones still injects")
	}
	mgr.UnbindSlot("sbx-a")
	if mgr.boundAt("sbx-a", slotKey{zoneB, slot}) {
		t.Fatal("a connection still injects after its slot was unbound")
	}
}

// Upstream requests are capped per zone: one team's requests in flight never take another team's room.
func TestUpstreamRequestsAreCappedPerZone(t *testing.T) {
	mgr := NewManager(Options{MaxUpstreamInFlight: 1})
	defer mgr.Close()
	release, ok := mgr.tryUpstream(zoneA)
	if !ok {
		t.Fatal("zone A's first request found no room")
	}
	if _, ok := mgr.tryUpstream(zoneA); ok {
		t.Fatal("zone A went past its cap")
	}
	releaseB, ok := mgr.tryUpstream(zoneB)
	if !ok {
		t.Fatal("zone A's requests took zone B's room")
	}
	releaseB()
	release()
	release() // releasing twice frees one place, once
	if r, ok := mgr.tryUpstream(zoneA); !ok {
		t.Fatal("zone A's place was not given back")
	} else {
		r()
	}
}

type flakyListener struct {
	net.Listener
	errs []error
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		return nil, err
	}
	return nil, net.ErrClosed
}

// A passing accept error (out of descriptors) is waited out; the HTTPS listener keeps serving until it is closed.
func TestHTTPSAcceptOutlivesAPassingError(t *testing.T) {
	mgr := NewManager(Options{})
	defer mgr.Close()
	ln := &flakyListener{errs: []error{&net.OpError{Op: "accept", Err: os.NewSyscallError("accept", syscall.EMFILE)}}}
	if err := mgr.ServeHTTPSIn(zoneA, ln); err != nil {
		t.Fatalf("a passing accept error ended the listener: %v", err)
	}
	bad := &flakyListener{errs: []error{errors.New("listener broken")}}
	if err := mgr.ServeHTTPSIn(zoneA, bad); err == nil {
		t.Fatal("a lasting accept error must end the listener so its zone opens again")
	}
}

// A request past its zone's room is answered at once, without waiting for a body the client is still sending.
func TestABusyRequestIsAnsweredBeforeItsBody(t *testing.T) {
	mgr := NewManager(Options{MaxUpstreamInFlight: 1})
	defer mgr.Close()
	loop := netip.MustParseAddr("127.0.0.1")
	p := Policy{SandboxID: "sbx-a", Rules: []Rule{{Name: "r", Value: "sec-a-1", Header: "X-Key", Hosts: []string{"a.example.com"}}}}
	if _, _, err := mgr.ApplyPolicyIn(zoneA, "sbx-a", loop, p); err != nil {
		t.Fatal(err)
	}
	hold, ok := mgr.tryUpstream(zoneA)
	if !ok {
		t.Fatal("no room for the holder")
	}
	defer hold()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = mgr.ServeHTTPIn(zoneA, ln) }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// A chunked upload that never ends.
	_, _ = io.WriteString(c, "POST /upload HTTP/1.1\r\nHost: a.example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("no answer while the body was still coming: %v", err)
	}
	if !strings.Contains(line, "429") {
		t.Fatalf("answer %q; want 429", line)
	}
}
