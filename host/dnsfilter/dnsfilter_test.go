package dnsfilter

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"os"
)

func TestMatch(t *testing.T) {
	allow := []string{"pypi.org", "*.example.com", "Files.PythonHosted.org."}
	for name, want := range map[string]bool{
		"pypi.org": true, "PYPI.ORG.": true, "evil.pypi.org": false, "notpypi.org": false,
		"example.com": false, "sub.example.com": true, "a.b.example.com": true, "badexample.com": false,
		"files.pythonhosted.org": true, "": false, "x.example.org": false,
	} {
		if got := Match(allow, name); got != want {
			t.Errorf("Match(%q) = %v, want %v", name, got, want)
		}
	}
}

func query(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4242, RecursionDesired: true})
	_ = b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	q, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// upstreamAnswer is what a resolver says for www.example.com: a CNAME chain to a CDN name, its address, and records a
// client must not see (another name's address, an authority record).
func upstreamAnswer(t *testing.T, q []byte) []byte {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		t.Fatal(err)
	}
	qs, _ := p.AllQuestions()
	h.Response, h.RecursionAvailable = true, true
	b := dnsmessage.NewBuilder(nil, h)
	_ = b.StartQuestions()
	_ = b.Question(qs[0])
	_ = b.StartAnswers()
	hdr := func(n string, typ dnsmessage.Type, ttl uint32) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(n), Type: typ, Class: dnsmessage.ClassINET, TTL: ttl}
	}
	_ = b.CNAMEResource(hdr("cdn.example.net.", dnsmessage.TypeCNAME, 300), dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("edge.cdn.example.")})
	_ = b.AResource(hdr("other.example.org.", dnsmessage.TypeA, 60), dnsmessage.AResource{A: [4]byte{6, 6, 6, 6}})
	_ = b.CNAMEResource(hdr("www.example.com.", dnsmessage.TypeCNAME, 120), dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("cdn.example.net.")})
	_ = b.AResource(hdr("edge.cdn.example.", dnsmessage.TypeA, 30), dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}})
	_ = b.StartAuthorities()
	_ = b.NSResource(hdr("example.com.", dnsmessage.TypeNS, 3600), dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns.attacker.example.")})
	a, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func parse(t *testing.T, a []byte) (dnsmessage.Header, []dnsmessage.Resource, []dnsmessage.Resource) {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(a)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.SkipAllQuestions()
	ans, err := p.AllAnswers()
	if err != nil {
		t.Fatal(err)
	}
	auth, _ := p.AllAuthorities()
	return h, ans, auth
}

func TestRefusesNamesOffTheListAndClientsWithoutAPolicy(t *testing.T) {
	s := New(nil)
	s.exchange = func(context.Context, []byte) ([]byte, error) {
		t.Fatal("a refused query went upstream")
		return nil, nil
	}
	var logged []Decision
	s.Set(netip.MustParsePrefix("172.16.0.2/32"), Policy{Allow: []string{"pypi.org"}, Log: func(d Decision) { logged = append(logged, d) }})
	client := netip.MustParseAddr("172.16.0.2")
	for _, name := range []string{"x7f3a9c.example.org.", "evil.pypi.org.", "data-leaks-here.attacker.example."} {
		h, ans, _ := parse(t, s.Handle(context.Background(), client, query(t, name, dnsmessage.TypeA)))
		if h.RCode != dnsmessage.RCodeRefused || len(ans) != 0 || h.ID != 0x4242 || !h.Response {
			t.Errorf("%s: rcode %v, %d answers, id %#x", name, h.RCode, len(ans), h.ID)
		}
	}
	if len(logged) != 3 || logged[0].Allowed || logged[0].Name != "x7f3a9c.example.org" {
		t.Errorf("logged %+v", logged)
	}
	h, _, _ := parse(t, s.Handle(context.Background(), netip.MustParseAddr("172.16.0.3"), query(t, "pypi.org.", dnsmessage.TypeA)))
	if h.RCode != dnsmessage.RCodeRefused {
		t.Errorf("a client with no policy got %v", h.RCode)
	}
}

func TestAnswersAnAllowedNameWithOnlyItsCNAMEChain(t *testing.T) {
	s := New(nil)
	s.exchange = func(_ context.Context, q []byte) ([]byte, error) { return upstreamAnswer(t, q), nil }
	var gotName string
	var gotAddrs []netip.Addr
	var gotTTL time.Duration
	s.Set(netip.MustParsePrefix("10.0.0.0/24"), Policy{
		Allow:  []string{"*.example.com"},
		Answer: func(n string, a []netip.Addr, ttl time.Duration) { gotName, gotAddrs, gotTTL = n, a, ttl },
	})
	h, ans, auth := parse(t, s.Handle(context.Background(), netip.MustParseAddr("10.0.0.9"), query(t, "WWW.Example.com.", dnsmessage.TypeA)))
	if h.RCode != dnsmessage.RCodeSuccess || h.ID != 0x4242 {
		t.Fatalf("rcode %v id %#x", h.RCode, h.ID)
	}
	var names []string
	for _, r := range ans {
		names = append(names, r.Header.Name.String())
	}
	if len(ans) != 3 || len(auth) != 0 {
		t.Fatalf("answers %v, %d authority records; want the 3 records of the chain and nothing else", names, len(auth))
	}
	for _, r := range ans {
		if r.Header.Name.String() == "other.example.org." {
			t.Fatalf("an unrelated record was passed on: %v", names)
		}
	}
	if gotName != "www.example.com" || len(gotAddrs) != 1 || gotAddrs[0] != netip.MustParseAddr("93.184.216.34") || gotTTL != 30*time.Second {
		t.Errorf("Answer got %q %v %v", gotName, gotAddrs, gotTTL)
	}
}

// onBothProtocols calls listen with a loopback port free for UDP and returns the port it took. The same TCP port may
// be taken (a test connection's local end, say, after many runs in one process), so a port in use is tried again with
// another one.
func onBothProtocols(t *testing.T, listen func(netip.AddrPort) error) netip.AddrPort {
	t.Helper()
	for i := 0; ; i++ {
		l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		at := l.LocalAddr().(*net.UDPAddr).AddrPort()
		l.Close()
		err = listen(at)
		if err == nil {
			return at
		}
		if !errors.Is(err, syscall.EADDRINUSE) || i == 50 {
			t.Fatal(err)
		}
	}
}

// fakeUpstream answers every query over UDP and TCP with upstreamAnswer.
func fakeUpstream(t *testing.T) string {
	t.Helper()
	var uc *net.UDPConn
	var tl *net.TCPListener
	at := onBothProtocols(t, func(at netip.AddrPort) (err error) {
		if uc, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(at)); err != nil {
			return err
		}
		if tl, err = net.ListenTCP("tcp", net.TCPAddrFromAddrPort(at)); err != nil {
			uc.Close()
		}
		return err
	})
	addr := net.UDPAddrFromAddrPort(at)
	t.Cleanup(func() { uc.Close(); tl.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = uc.WriteToUDP(upstreamAnswer(t, buf[:n]), from)
		}
	}()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			var l [2]byte
			if _, err := io.ReadFull(c, l[:]); err == nil {
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err == nil {
					a := upstreamAnswer(t, q)
					_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
				}
			}
			c.Close()
		}
	}()
	return addr.String()
}

func TestServesOverUDPAndTCP(t *testing.T) {
	s := New([]string{fakeUpstream(t)})
	s.Set(netip.MustParsePrefix("127.0.0.0/8"), Policy{Allow: []string{"www.example.com"}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	at := onBothProtocols(t, func(at netip.AddrPort) error { return s.Listen(ctx, at) })
	c, err := net.Dial("udp", at.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write(query(t, "www.example.com.", dnsmessage.TypeA))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if h, ans, _ := parse(t, buf[:n]); h.RCode != dnsmessage.RCodeSuccess || len(ans) != 3 {
		t.Fatalf("UDP: rcode %v, %d answers", h.RCode, len(ans))
	}
	tc, err := net.Dial("tcp", at.String())
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
	q := query(t, "nope.example.org.", dnsmessage.TypeTXT)
	_, _ = tc.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	var l2 [2]byte
	if _, err := io.ReadFull(tc, l2[:]); err != nil {
		t.Fatal(err)
	}
	a := make([]byte, binary.BigEndian.Uint16(l2[:]))
	if _, err := io.ReadFull(tc, a); err != nil {
		t.Fatal(err)
	}
	if h, _, _ := parse(t, a); h.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("TCP: a name off the list got %v", h.RCode)
	}
}

// A retired resolver (its context ended) closes the TCP connections it had open, not only its listeners, so a client
// on a kept connection reconnects to the resolver that replaced it.
func TestARetiredResolverClosesItsOpenTCPConnections(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at := netip.MustParseAddrPort(probe.Addr().String())
	_ = probe.Close()
	ctx, cancel := context.WithCancel(context.Background())
	if err := New(nil).Listen(ctx, at); err != nil {
		t.Skipf("listen on %s: %v", at, err)
	}
	c, err := net.Dial("tcp", at.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(50 * time.Millisecond) // the server has taken the connection
	cancel()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the retired resolver kept the connection open: %v", err)
	}
}
