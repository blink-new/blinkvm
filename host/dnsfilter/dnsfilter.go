// Package dnsfilter is the filtering resolver of a sandbox in allow-list mode (issue 187): a sandbox's DNS reaches only
// this resolver, which answers names on its allow-list (with their CNAME chains) from the upstream resolver and refuses
// every other name, so data cannot leave in queries. It is its own module so both the microVM host
// (host/internal/net) and the sandbox agent backend (sandbox/agent) can use it.
package dnsfilter

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Policy is what one client may resolve.
type Policy struct {
	// Allow holds host names ("pypi.org") and strict subdomain wildcards ("*.example.com": names strictly under example.com, not the apex).
	// Empty refuses every name.
	Allow []string
	// AllowAll answers every name (an open sandbox, whose queries still pass through here and are logged).
	AllowAll bool
	// Answer, when set, is told the addresses each allowed answer gave (to feed an address allow-list).
	Answer func(name string, addrs []netip.Addr, ttl time.Duration)
	// Log, when set, receives every decision (the egress decision log, issue 48).
	Log func(Decision)
}

// Decision is one query and what the resolver did with it.
type Decision struct {
	At      time.Time
	Client  netip.Addr
	Name    string
	Type    string
	Allowed bool
	Addrs   []netip.Addr
}

// Allowed reports whether a name matches the policy's allow-list.
func (p Policy) Allowed(name string) bool {
	return p.AllowAll || Match(p.Allow, name)
}

// Match reports whether name matches one of the patterns: an exact host name, or "*.domain" for strict subdomains
// under domain (excluding the apex domain itself). Case and a trailing dot are ignored.
func Match(patterns []string, name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" {
		return false
	}
	for _, a := range patterns {
		a = strings.ToLower(strings.TrimSuffix(a, "."))
		if suffix, ok := strings.CutPrefix(a, "*."); ok {
			if len(name) > len(suffix)+1 && strings.HasSuffix(name, "."+suffix) {
				return true
			}
		} else if name == a {
			return true
		}
	}
	return false
}

// Server answers DNS for the clients it has policies for.
type Server struct {
	upstream []string
	timeout  time.Duration

	mu       sync.RWMutex
	policies map[netip.Prefix]Policy
	// exchange forwards a query and returns the answer (a test replaces it).
	exchange func(ctx context.Context, q []byte) ([]byte, error)
}

// New returns a server forwarding allowed queries to the upstream resolvers ("169.254.169.253", or "host:port").
func New(upstream []string) *Server {
	s := &Server{policies: map[netip.Prefix]Policy{}, timeout: 3 * time.Second}
	for _, u := range upstream {
		if _, _, err := net.SplitHostPort(u); err != nil {
			u = net.JoinHostPort(u, "53")
		}
		s.upstream = append(s.upstream, u)
	}
	s.exchange = s.forward
	return s
}

// Set gives the clients in prefix (a slot's guest address, a bridge's subnet) a policy, replacing any before.
func (s *Server) Set(client netip.Prefix, p Policy) {
	s.mu.Lock()
	s.policies[client.Masked()] = p
	s.mu.Unlock()
}

// Remove forgets a prefix's policy: its clients are refused from then on.
func (s *Server) Remove(client netip.Prefix) {
	s.mu.Lock()
	delete(s.policies, client.Masked())
	s.mu.Unlock()
}

// policy is the most specific policy covering the client.
func (s *Server) policy(client netip.Addr) (Policy, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	best, found := -1, false
	var out Policy
	for pfx, p := range s.policies {
		if pfx.Contains(client.Unmap()) && pfx.Bits() > best {
			best, out, found = pfx.Bits(), p, true
		}
	}
	return out, found
}

// Listen serves UDP and TCP on at until ctx ends.
func (s *Server) Listen(ctx context.Context, at netip.AddrPort) error {
	uc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(at))
	if err != nil {
		return err
	}
	tl, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(at))
	if err != nil {
		uc.Close()
		return err
	}
	go func() {
		<-ctx.Done()
		uc.Close()
		tl.Close()
	}()
	go s.serveUDP(ctx, uc)
	go s.serveTCP(ctx, tl)
	return nil
}

// MaxInFlight caps the queries a server answers at once; past it a UDP query is dropped (its client asks again), so a
// flood cannot push the upstream resolver to its packet limit.
const MaxInFlight = 64

func (s *Server) serveUDP(ctx context.Context, uc *net.UDPConn) {
	buf := make([]byte, 65535)
	slots := make(chan struct{}, MaxInFlight)
	for {
		n, from, err := uc.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			defer func() { <-slots }()
			if a := s.Handle(ctx, from.Addr(), q); a != nil {
				if len(a) > 512 && !hasEDNS(q) {
					a = truncate(a)
				}
				_, _ = uc.WriteToUDPAddrPort(a, from)
			}
		}()
	}
}

func (s *Server) serveTCP(ctx context.Context, tl *net.TCPListener) {
	for {
		c, err := tl.AcceptTCP()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			// A retired resolver (ctx ended) ends its open connections too, so its clients reconnect to the new one.
			stop := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer stop()
			from := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
			for {
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				a := s.Handle(ctx, from, q)
				if a == nil {
					return
				}
				out := binary.BigEndian.AppendUint16(nil, uint16(len(a)))
				if _, err := c.Write(append(out, a...)); err != nil {
					return
				}
			}
		}()
	}
}

// Handle answers one query from client: the filtered upstream answer for an allowed name, REFUSED for anything else,
// FORMERR for a message it cannot read, nil for something that is not a query at all.
func (s *Server) Handle(ctx context.Context, client netip.Addr, q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil || h.Response {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 || h.OpCode != 0 {
		return reply(h, qs, dnsmessage.RCodeFormatError)
	}
	question := qs[0]
	name := strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
	pol, ok := s.policy(client)
	d := Decision{At: time.Now(), Client: client, Name: name, Type: strings.TrimPrefix(question.Type.String(), "Type")}
	if !ok || !pol.Allowed(name) {
		if ok && pol.Log != nil {
			pol.Log(d)
		}
		return reply(h, qs, dnsmessage.RCodeRefused)
	}
	fctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	a, err := s.exchange(fctx, q)
	if err != nil {
		return reply(h, qs, dnsmessage.RCodeServerFailure)
	}
	out, addrs, ttl, err := filter(a, h.ID, question)
	if err != nil {
		return reply(h, qs, dnsmessage.RCodeServerFailure)
	}
	d.Allowed, d.Addrs = true, addrs
	if pol.Log != nil {
		pol.Log(d)
	}
	if pol.Answer != nil && len(addrs) > 0 {
		pol.Answer(name, addrs, ttl)
	}
	return out
}

// reply is an answer with no records and the given code.
func reply(q dnsmessage.Header, qs []dnsmessage.Question, code dnsmessage.RCode) []byte {
	h := dnsmessage.Header{ID: q.ID, Response: true, OpCode: q.OpCode, RecursionDesired: q.RecursionDesired,
		RecursionAvailable: true, RCode: code}
	b := dnsmessage.NewBuilder(nil, h)
	b.EnableCompression()
	if len(qs) == 1 {
		_ = b.StartQuestions()
		_ = b.Question(qs[0])
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// filter keeps the upstream answer's records for the asked name and the CNAME targets its chain reaches, and nothing
// else: no authority or additional records a client could be steered by. It returns the addresses the answer gave
// and their shortest TTL.
func filter(a []byte, id uint16, q dnsmessage.Question) ([]byte, []netip.Addr, time.Duration, error) {
	var p dnsmessage.Parser
	h, err := p.Start(a)
	if err != nil {
		return nil, nil, 0, err
	}
	if _, err := p.AllQuestions(); err != nil {
		return nil, nil, 0, err
	}
	answers, err := p.AllAnswers()
	if err != nil {
		return nil, nil, 0, err
	}
	// Follow the chain from the asked name through CNAMEs, in whatever order the records came.
	want := map[string]bool{lower(q.Name): true}
	for changed := true; changed; {
		changed = false
		for _, r := range answers {
			if c, ok := r.Body.(*dnsmessage.CNAMEResource); ok && want[lower(r.Header.Name)] && !want[lower(c.CNAME)] {
				want[lower(c.CNAME)] = true
				changed = true
			}
		}
	}
	h.ID = id
	h.Authoritative = false
	b := dnsmessage.NewBuilder(nil, h)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, nil, 0, err
	}
	if err := b.Question(q); err != nil {
		return nil, nil, 0, err
	}
	if err := b.StartAnswers(); err != nil {
		return nil, nil, 0, err
	}
	var addrs []netip.Addr
	ttl := time.Duration(-1)
	for _, r := range answers {
		if !want[lower(r.Header.Name)] {
			continue
		}
		var err error
		switch body := r.Body.(type) {
		case *dnsmessage.AResource:
			addrs = append(addrs, netip.AddrFrom4(body.A))
			err = b.AResource(r.Header, *body)
		case *dnsmessage.AAAAResource:
			addrs = append(addrs, netip.AddrFrom16(body.AAAA))
			err = b.AAAAResource(r.Header, *body)
		case *dnsmessage.CNAMEResource:
			err = b.CNAMEResource(r.Header, *body)
		case *dnsmessage.MXResource:
			err = b.MXResource(r.Header, *body)
		case *dnsmessage.TXTResource:
			err = b.TXTResource(r.Header, *body)
		case *dnsmessage.SRVResource:
			err = b.SRVResource(r.Header, *body)
		case *dnsmessage.NSResource:
			err = b.NSResource(r.Header, *body)
		case *dnsmessage.PTRResource:
			err = b.PTRResource(r.Header, *body)
		default:
			continue
		}
		if err != nil {
			return nil, nil, 0, err
		}
		if t := time.Duration(r.Header.TTL) * time.Second; ttl < 0 || t < ttl {
			ttl = t
		}
	}
	out, err := b.Finish()
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	return out, addrs, max(ttl, 0), err
}

func lower(n dnsmessage.Name) string { return strings.ToLower(strings.TrimSuffix(n.String(), ".")) }

func hasEDNS(q []byte) bool {
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil {
		return false
	}
	_ = p.SkipAllQuestions()
	_ = p.SkipAllAnswers()
	_ = p.SkipAllAuthorities()
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			return false
		}
		if h.Type == dnsmessage.TypeOPT {
			return true
		}
		_ = p.SkipAdditional()
	}
}

// truncate is an answer cut to its question with TC set, so the client asks again over TCP.
func truncate(a []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(a)
	if err != nil {
		return nil
	}
	qs, _ := p.AllQuestions()
	h.Truncated = true
	b := dnsmessage.NewBuilder(nil, h)
	_ = b.StartQuestions()
	for _, q := range qs {
		_ = b.Question(q)
	}
	out, _ := b.Finish()
	return out
}

// forward sends a query to the upstream resolvers in turn, over UDP and again over TCP when the answer is truncated.
func (s *Server) forward(ctx context.Context, q []byte) ([]byte, error) {
	var last error = errors.New("no upstream resolver")
	for _, u := range s.upstream {
		a, err := exchangeUDP(ctx, u, q)
		if err == nil && isTruncated(a) {
			a, err = exchangeTCP(ctx, u, q)
		}
		if err == nil {
			return a, nil
		}
		last = err
	}
	return nil, last
}

func isTruncated(a []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(a)
	return err == nil && h.Truncated
}

func exchangeUDP(ctx context.Context, addr string, q []byte) ([]byte, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		// Only the answer to this query (same ID) counts.
		if n >= 2 && len(q) >= 2 && buf[0] == q[0] && buf[1] == q[1] {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

func exchangeTCP(ctx context.Context, addr string, q []byte) ([]byte, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	a := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err = io.ReadFull(c, a)
	return a, err
}
