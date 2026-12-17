package secretproxy

import (
	"net/netip"
	"sort"

	"github.com/blink-new/blinkvm/host/dnsfilter"
)

// AllowedDNSDomains returns the deduplicated, sorted DNS domain patterns a sandbox's filtering
// resolver should answer when the policy runs in allowlist mode. IP literals are excluded, and
// domains belonging exclusively to ai-provider rules are excluded while aiEnabled is false.
func AllowedDNSDomains(p Policy) ([]string, error) {
	cp, err := compilePolicy(p)
	if err != nil {
		return nil, err
	}
	return cp.allowedDNSDomains(), nil
}

func (cp *compiledPolicy) allowedDNSDomains() []string {
	seen := make(map[string]bool)
	addPattern := func(hp hostPattern) {
		if hp.isIP {
			return
		}
		pat := hp.domain
		if hp.wildcard {
			pat = "*." + hp.domain
		}
		seen[pat] = true
	}
	for _, hp := range cp.allowHosts {
		addPattern(hp)
	}
	for _, cr := range cp.rules {
		if cr.Kind == KindAIProvider && !cp.raw.AIEnabled {
			continue
		}
		for _, hp := range cr.hosts {
			addPattern(hp)
		}
	}
	out := make([]string, 0, len(seen))
	for pat := range seen {
		out = append(out, pat)
	}
	sort.Strings(out)
	return out
}

// syncDNS updates the coupled host filtering resolver of zone for a sandbox's slot address.
func (m *Manager) syncDNSLocked(zone string, slotAddr netip.Addr, cp *compiledPolicy) {
	dns := m.dns
	if zone != "" {
		dns = m.zoneDNS[zone]
	}
	if dns == nil || !slotAddr.IsValid() {
		return
	}
	pfx := netip.PrefixFrom(slotAddr.Unmap(), slotAddr.Unmap().BitLen())
	if cp == nil {
		dns.Remove(pfx)
		return
	}
	dns.Set(pfx, dnsfilter.Policy{
		Allow:    cp.allowedDNSDomains(),
		AllowAll: cp.mode != ModeAllowlist,
		Log:      m.dnsLog,
	})
}

// AddZone gives zone (a network namespace whose listeners serve ServeHTTPIn and ServeHTTPSIn) its own filtering
// resolver, listening in that namespace: a slot of zone resolves through it alone. Slots already bound in zone get
// their entries at once.
func (m *Manager) AddZone(zone string, dns *dnsfilter.Server) {
	if zone == "" || dns == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.zoneDNS[zone] = dns
	for _, st := range m.byID {
		if st.zone == zone && st.slotAddr.IsValid() && m.byAddr[st.key()] == st.id {
			m.syncDNSLocked(zone, st.slotAddr, st.policy)
		}
	}
}

// RemoveZone forgets a closed zone's DNS resolver and upstream concurrency semaphore (e.g. when an ephemeral
// public-ready slot namespace is torn down) so removed namespaces never leak entries in host RAM.
func (m *Manager) RemoveZone(zone string) {
	if zone == "" {
		return
	}
	m.mu.Lock()
	delete(m.zoneDNS, zone)
	delete(m.upstreamByZone, zone)
	m.mu.Unlock()
}
