package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	vmnet "github.com/blink-new/blinkvm/host/internal/net"
	"github.com/blink-new/blinkvm/host/internal/secretproxy"
)

// A sandbox's network policy on a host (issue 415), beside the egress proxy's allow-list (secretproxy.go):
//
//   - "open" (the default): the internet, never the metadata service, the host, another slot or a private range;
//   - "none": no traffic at all (its slot is closed); ports still work through the API, which reaches them over the
//     mux, not the network;
//   - allowVpc: the deployment's private ranges too (vmnet.VPCRanges), never loopback or link-local. Only the
//     controller may ask for it (a carried call), since it widens what the sandbox reaches.
//
// The policy is kept with the sandbox (and in its local record) and applied to every slot its VM gets: at create
// (before the create returns), at each wake (before the VM runs), and on a fork (which inherits it).

// NetPolicySlot is implemented by clones on a host network slot (vmClone on Linux, fakes in tests).
type NetPolicySlot interface {
	SetNetPolicy(none, allowVPC bool) error
}

// netPolicyRuntime is a runtime whose clones take a network policy (VMRuntime): the host says so in its hello.
type netPolicyRuntime interface {
	NetPolicySupported() bool
}

// NetPolicy says this host puts a sandbox's network policy on its slot (the hello's netPolicy).
func (m *Manager) NetPolicy() bool {
	r, ok := m.rt.(netPolicyRuntime)
	return ok && r.NetPolicySupported()
}

// applyNetPolicyLocked puts the sandbox's network policy on its VM's slot, its IP rules too; the caller holds s.mu. A
// sandbox with IP rules whose clone cannot hold them is refused, never run without them.
func (m *Manager) applyNetPolicyLocked(s *sandbox) error {
	m.publishIPRules(s.id, s.ipRules)
	if np, ok := s.clone.(NetPolicySlot); ok {
		if err := np.SetNetPolicy(s.netNone, s.allowVPC); err != nil {
			return err
		}
	}
	return applyIPRules(s.clone, s.ipRules, true)
}

// applyIPRules puts IP rules on a clone's slot (issue 968). An empty set is put only when asked (replace): a fresh slot
// holds none. Rules a clone cannot hold refuse the call.
func applyIPRules(c Clone, r IPRules, replace bool) error {
	rs, ok := c.(IPRulesSlot)
	if !ok {
		if r.Empty() {
			return nil
		}
		return ErrNetPolicyUnsupported
	}
	if r.Empty() && !replace {
		return nil
	}
	allow, deny, err := r.prefixes()
	if err != nil {
		return err
	}
	return rs.SetIPRules(allow, deny, r.Strict)
}

// setCreateNetPolicy puts a create's network policy on its paused clone. A policy the clone cannot hold (one with no
// network slot) is refused rather than dropped: a sandbox asked to have no network never runs with one.
func setCreateNetPolicy(c Clone, opts CreateOptions) error {
	return setCreateNetPolicyFor(c, opts, false)
}

// setCreateNetPolicyFor is setCreateNetPolicy with fromPublic: an unclaimed public ready clone boots with its slot
// closed (CreateSlotClosed), so SetNetPolicy is ALWAYS called after team binding to either keep it closed (NetNone) or
// release it with the claiming team's policy and IP rules already applied.
func setCreateNetPolicyFor(c Clone, opts CreateOptions, fromPublic bool) error {
	if err := applyIPRules(c, opts.IPRules, false); err != nil {
		return err
	}
	if !fromPublic && !opts.NetNone && !opts.AllowVPC {
		return nil
	}
	np, ok := c.(NetPolicySlot)
	if !ok {
		if !opts.NetNone && !opts.AllowVPC {
			return nil
		}
		return ErrNetPolicyUnsupported
	}
	return np.SetNetPolicy(opts.NetNone, opts.AllowVPC)
}

// ErrNetPolicyUnsupported is a network policy asked of a runtime whose clones have no network slot to hold it.
var ErrNetPolicyUnsupported = errors.New("network_policy_unsupported: this host's sandboxes cannot take a network policy")

// SetNetwork changes a sandbox's network policy now and for every later VM of it. It fails closed: when the slot cannot
// take "none", the sandbox is left as it was and the error is returned.
func (m *Manager) SetNetwork(o Owner, id string, none, allowVPC bool) error {
	return m.SetNetworkOp(o, id, none, allowVPC, nil, 0)
}

// SetNetworkOp is SetNetwork for a network change with op (the controller's change mark): one older than a change the
// sandbox took is refused (ErrStaleNetChange) under the lock it would be made under.
func (m *Manager) SetNetworkOp(o Owner, id string, none, allowVPC bool, ip *IPRules, op int64) error {
	s, err := m.get(o, id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return m.goneErr()
	}
	if _, ok := s.clone.(NetPolicySlot); !ok && (none || allowVPC) {
		return ErrNetPolicyUnsupported
	}
	if _, ok := s.clone.(IPRulesSlot); !ok && ip != nil && !ip.Empty() {
		return ErrNetPolicyUnsupported
	}
	if err := takeNetOp(s, op); err != nil {
		return err
	}
	prevNone, prevVPC, prevIP := s.netNone, s.allowVPC, s.ipRules
	nextIP := prevIP
	if ip != nil {
		nextIP = *ip
	}
	// Saved before it is applied, apart from the sandbox's checkpoints: a restore after a crash takes the newest
	// policy, never the one its last checkpoint held. A change that cannot be saved is not made.
	if err := m.persistNetPolicyIP(s.id, none, allowVPC, &nextIP); err != nil {
		return err
	}
	s.netNone, s.allowVPC, s.ipRules = none, allowVPC, nextIP
	if err := m.applyNetPolicyLocked(s); err != nil {
		s.netNone, s.allowVPC, s.ipRules = prevNone, prevVPC, prevIP
		_ = m.applyNetPolicyLocked(s)
		_ = m.persistNetPolicyIP(s.id, prevNone, prevVPC, &prevIP)
		return err
	}
	m.saveRecord(s)
	return nil
}

// netPolicyFile holds, under the host's local root, the newest network policy of each sandbox that was given one: a
// sandbox restored from a checkpoint (a restart, a crash) takes its entry over the checkpoint's own.
const netPolicyFile = "netpolicy.json"

type netRec struct {
	None bool `json:"none,omitempty"`
	VPC  bool `json:"allowVpc,omitempty"`
	// IP is the sandbox's IP rules (issue 968).
	IP *IPRules `json:"ip,omitempty"`
	// Proxy, from a wake's policy, is whether the sandbox needs its egress proxy's policy now.
	Proxy *bool `json:"proxy,omitempty"`
}

func readNetPolicies(root string) map[string]netRec {
	out := map[string]netRec{}
	if root == "" {
		return out
	}
	if b, err := os.ReadFile(filepath.Join(root, netPolicyFile)); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

// netFileMu orders writes of netPolicyFile (a sandbox's change, and a wake's policy from the controller), and guards
// netPending.
var netFileMu sync.Mutex

// netPending holds, by sandbox ID, when a wake saved the controller's policy for a sandbox not yet adopted here: until
// its adoption puts it among the live sandboxes (or netPendingFor passes), another sandbox's change never prunes it.
var netPending = map[string]time.Time{}

// netPendingFor is how long a wake's saved policy waits for its adoption before an unrelated change may prune it.
const netPendingFor = 10 * time.Minute

// SaveNetPolicy records, before a sandbox moved from another host is adopted here, the network policy the controller
// holds for it: the restore then takes it over the one in the checkpoint it came with.
func SaveNetPolicy(root, id string, none, allowVPC bool) error {
	return SaveWakePolicy(root, id, none, allowVPC, nil, nil)
}

// SaveWakePolicy is SaveNetPolicy with, when proxy is set, whether the sandbox needs its egress proxy's policy now: the
// restore takes it over an older checkpoint's requirement too.
func SaveWakePolicy(root, id string, none, allowVPC bool, proxy *bool, ip *IPRules) error {
	if root == "" {
		return nil
	}
	netFileMu.Lock()
	defer netFileMu.Unlock()
	cur := readNetPolicies(root)
	// A wake that names no IP rules (a controller from before them) keeps the ones saved here; a restore then takes
	// the checkpoint's when none are.
	if ip == nil {
		ip = cur[id].IP
	}
	cur[id] = netRec{None: none, VPC: allowVPC, Proxy: proxy, IP: ip}
	b, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	if err := replaceSynced(filepath.Join(root, netPolicyFile), b); err != nil {
		return err
	}
	netPending[id] = time.Now()
	return nil
}

// persistProxyRequired saves, with sandbox id's slot policy, whether it needs its egress proxy's policy now: a restart
// that restores it from an older checkpoint takes this over the checkpoint's (and its wake waits for the policy), so a
// policy taken while it ran is never lost to a crash. The caller holds the sandbox's lock.
func (m *Manager) persistProxyRequired(id string, none, allowVPC, required bool) error {
	root := m.localRoot()
	if root == "" {
		return nil
	}
	netFileMu.Lock()
	defer netFileMu.Unlock()
	cur := readNetPolicies(root)
	cur[id] = netRec{None: none, VPC: allowVPC, Proxy: &required, IP: cur[id].IP}
	b, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	return replaceSynced(filepath.Join(root, netPolicyFile), b)
}

// dropWakeProxy forgets a wake's proxy requirement for sandbox id once its restore took it into the sandbox's record:
// a later restore here takes the record's, which may be newer, never the wake's again.
func dropWakeProxy(root, id string) error {
	if root == "" {
		return nil
	}
	netFileMu.Lock()
	defer netFileMu.Unlock()
	cur := readNetPolicies(root)
	p, ok := cur[id]
	if !ok || p.Proxy == nil {
		return nil
	}
	p.Proxy = nil
	cur[id] = p
	b, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	return replaceSynced(filepath.Join(root, netPolicyFile), b)
}

// policyNarrows reports whether a slot's new policy (none, allowVPC) lets through less than the one it had, so the flows
// the wider one let start must end. The first policy on a slot (set false) narrows only when it closes the slot.
func policyNarrows(set, prevNone, prevVPC, none, allowVPC bool) bool {
	if !set {
		return none
	}
	return (none && !prevNone) || (prevVPC && !allowVPC)
}

// persistNetPolicy saves sandbox id's network policy (an open one too, so it overrides an older checkpoint's) and drops
// the entries of sandboxes no longer on this host.
func (m *Manager) persistNetPolicy(id string, none, allowVPC bool) error {
	return m.persistNetPolicyIP(id, none, allowVPC, nil)
}

// persistNetPolicyIP is persistNetPolicy with the sandbox's IP rules (nil keeps the saved ones).
func (m *Manager) persistNetPolicyIP(id string, none, allowVPC bool, ip *IPRules) error {
	root := m.localRoot()
	if root == "" {
		return nil
	}
	netFileMu.Lock()
	defer netFileMu.Unlock()
	cur := readNetPolicies(root)
	m.mu.Lock()
	for k := range cur {
		if k == id {
			continue
		}
		if m.live[k] != nil {
			delete(netPending, k) // adopted: its entry is kept as any live sandbox's is
			continue
		}
		// A wake's policy for a sandbox still being adopted here stays: its restore reads it.
		if at, ok := netPending[k]; ok && time.Since(at) < netPendingFor {
			continue
		}
		delete(netPending, k)
		delete(cur, k)
	}
	m.mu.Unlock()
	// A proxy requirement saved for it (persistProxyRequired) stays: it is still the sandbox's. Rules cleared are saved
	// as none ({}), so a restore takes that over an older checkpoint's rules; no rules given keeps the saved ones.
	if ip == nil {
		ip = cur[id].IP
	} else if ip.Empty() {
		ip = &IPRules{}
	}
	cur[id] = netRec{None: none, VPC: allowVPC, Proxy: cur[id].Proxy, IP: ip}
	b, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	return replaceSynced(filepath.Join(root, netPolicyFile), b)
}

// savedNetPolicy is the network policy saved for sandbox id, if any.
func (m *Manager) savedNetPolicy(id string) (netRec, bool) {
	p, ok := readNetPolicies(m.localRoot())[id]
	return p, ok
}

// Network reports a sandbox's network policy.
func (m *Manager) Network(o Owner, id string) (none, allowVPC bool, err error) {
	s, err := m.get(o, id)
	if err != nil {
		return false, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.netNone, s.allowVPC, nil
}

// publishIPRules gives sandbox id's IP rules to the host's egress proxy, which keeps its HTTP and HTTPS dials to them
// as the slot keeps the rest (issue 968). It runs before the sandbox's VM first runs (a create, a fork), at every wake
// and change, and the proxy drops them with the sandbox (RemoveSandbox). Rules that do not parse (never taken in)
// refuse everything a policy does not name.
func (m *Manager) publishIPRules(id string, r IPRules) {
	proxy, _ := m.secretProxyState()
	if proxy == nil {
		return
	}
	if r.Empty() {
		proxy.SetIPRules(id, nil)
		return
	}
	allow, deny, err := r.prefixes()
	if err != nil {
		proxy.SetIPRules(id, &secretproxy.IPRules{Strict: true})
		return
	}
	proxy.SetIPRules(id, &secretproxy.IPRules{Allow: allow, Deny: deny, Strict: r.Strict})
}

// IPRulesOf reports a sandbox's IP rules.
func (m *Manager) IPRulesOf(o Owner, id string) (IPRules, error) {
	s, err := m.get(o, id)
	if err != nil {
		return IPRules{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ipRules, nil
}

// proxyAllowlisted reports whether sandbox id's egress proxy holds an allow-list policy.
func (m *Manager) proxyAllowlisted(id string) bool {
	proxy, _ := m.secretProxyState()
	return proxy != nil && proxy.IsAllowlist(id)
}

// netPolicy is the network field of a create or of PUT /v1/sandboxes/{id}/network: the slot's part of the policy.
// An allow-list is the egress proxy's (secretPolicy); here it means only "not none".
type netPolicy struct {
	Mode     string `json:"mode"`
	AllowVPC bool   `json:"allowVpc"`
	// IPRules (allowCidrs, denyCidrs, cidrStrict) are the slot's IP rules (issue 968).
	IPRules
}

// check refuses a mode the slot does not know, and allowVpc from anyone but the controller.
func (p netPolicy) check(r *http.Request) (int, map[string]any) {
	switch p.Mode {
	case "", "open", "none", "allowlist":
	default:
		return http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "bad_request",
			"message": "network.mode must be open, none or allowlist", "retryable": false}}
	}
	if _, _, err := p.IPRules.prefixes(); err != nil {
		return http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "bad_request",
			"message": err.Error(), "retryable": false}}
	}
	if !p.IPRules.Empty() && !carried(r) {
		return http.StatusForbidden, map[string]any{"error": map[string]any{"code": "forbidden",
			"message": "IP rules are set through the controller, which records them", "retryable": false}}
	}
	if p.AllowVPC && !carried(r) {
		return http.StatusForbidden, map[string]any{"error": map[string]any{"code": "forbidden",
			"message": "network.allowVpc opens private ranges and only the controller may ask for it", "retryable": false}}
	}
	// A network policy is the controller's to set: it records it, so a recovery on another host keeps it, and it
	// installs an allow-list's egress policy. A direct caller's restriction would be lost there, or not enforced.
	if (p.Mode == "none" || p.Mode == "allowlist") && !carried(r) {
		return http.StatusForbidden, map[string]any{"error": map[string]any{"code": "forbidden",
			"message": "a network policy is set through the controller, which records it", "retryable": false}}
	}
	return 0, nil
}

// setNetwork is PUT /v1/sandboxes/{id}/network {"mode": "open"|"none"|"allowlist", "allowVpc": bool}.
func (s *Server) setNetwork(w http.ResponseWriter, r *http.Request) {
	var p netPolicy
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&p) != nil {
		badRequest(w, `body must be {"mode": "open"|"none"|"allowlist", "allowVpc": bool}`)
		return
	}
	if code, body := p.check(r); code != 0 {
		reply(w, code, body)
		return
	}
	// Every change of a sandbox's network policy goes through the controller, which records it (see check).
	if !carried(r) {
		reply(w, http.StatusForbidden, map[string]any{"error": map[string]any{"code": "forbidden",
			"message": "a network policy is changed through the controller, which records it", "retryable": false}})
		return
	}
	// The slot opens for an allow-list only once its egress policy is in place (the controller installs it first).
	if p.Mode == "allowlist" && !s.M.proxyAllowlisted(r.PathValue("id")) {
		reply(w, http.StatusConflict, map[string]any{"error": map[string]any{"code": "allowlist_not_installed",
			"message": "the sandbox's egress proxy holds no allow-list yet", "retryable": false}})
		return
	}
	var ip *IPRules
	if p.IPRules.Given() {
		ip = &p.IPRules
	}
	if err := s.M.SetNetworkOp(owner(r), r.PathValue("id"), p.Mode == "none", p.AllowVPC, ip, netOpOf(r)); err != nil {
		if errors.Is(err, ErrStaleNetChange) {
			replyStaleNetChange(w)
			return
		}
		failCtx(w, r.Context(), err)
		return
	}
	mode := p.Mode
	if mode == "" {
		mode = "open"
	}
	out := map[string]any{"mode": mode, "allowVpc": p.AllowVPC}
	// The rules the slot holds now, so the controller confirms the change took them.
	if cur, err := s.M.IPRulesOf(owner(r), r.PathValue("id")); err == nil && !cur.Empty() {
		out["allowCidrs"], out["denyCidrs"], out["cidrStrict"] = cur.Allow, cur.Deny, cur.Strict
	}
	reply(w, http.StatusOK, map[string]any{"id": r.PathValue("id"), "network": out})
}

// IPRules are a sandbox's own IP rules on its slot (issue 968): IPv4 addresses and prefixes it may always reach (any
// protocol, never a range every slot is denied), ones it may not, and with CidrStrict nothing else outside its egress
// proxy and resolver. The controller records them; a host applies them to every slot the sandbox's VM gets.
type IPRules struct {
	Allow  []string `json:"allowCidrs,omitempty"`
	Deny   []string `json:"denyCidrs,omitempty"`
	Strict bool     `json:"cidrStrict,omitempty"`
}

// Empty reports whether the rules ask nothing of the slot.
func (r IPRules) Empty() bool { return len(r.Allow) == 0 && len(r.Deny) == 0 && !r.Strict }

// Given reports whether a decoded policy names IP rules at all: a list sent empty ([]) decodes as non-nil, one left out
// as nil. A policy that names none keeps the sandbox's rules (a controller from before them sends none); one that
// names any replaces them all.
func (r IPRules) Given() bool { return r.Allow != nil || r.Deny != nil || r.Strict }

// Validate refuses rules a slot would not take (see prefixes).
func (r IPRules) Validate() error {
	_, _, err := r.prefixes()
	return err
}

// prefixes parses the rules: a bare address is its own /32, and anything but IPv4 is refused, never dropped (a slot
// carries no IPv6, so a rule for it would be a promise the slot cannot keep).
func (r IPRules) prefixes() (allow, deny []netip.Prefix, err error) {
	parse := func(list []string, what string) ([]netip.Prefix, error) {
		if len(list) > vmnet.MaxIPRules {
			return nil, fmt.Errorf("network.%s holds at most %d entries", what, vmnet.MaxIPRules)
		}
		out := make([]netip.Prefix, 0, len(list))
		for _, v := range list {
			var p netip.Prefix
			if strings.Contains(v, "/") {
				pp, err := netip.ParsePrefix(v)
				if err != nil {
					return nil, fmt.Errorf("network.%s: %q is not an IPv4 address or CIDR block", what, v)
				}
				p = pp
			} else {
				a, err := netip.ParseAddr(v)
				if err != nil {
					return nil, fmt.Errorf("network.%s: %q is not an IPv4 address or CIDR block", what, v)
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			if !p.Addr().Is4() {
				return nil, fmt.Errorf("network.%s: %q is IPv6, which sandboxes do not carry", what, v)
			}
			out = append(out, p.Masked())
		}
		return out, nil
	}
	if allow, err = parse(r.Allow, "allowCidrs"); err != nil {
		return nil, nil, err
	}
	if deny, err = parse(r.Deny, "denyCidrs"); err != nil {
		return nil, nil, err
	}
	return allow, deny, nil
}

// IPRulesSlot is implemented by clones on a host network slot that takes IP rules (vmClone on Linux, fakes in tests).
type IPRulesSlot interface {
	SetIPRules(allow, deny []netip.Prefix, strict bool) error
}

// ipRulesRec is the rules as a record holds them: nil for none.
func ipRulesRec(r IPRules) *IPRules {
	if r.Empty() {
		return nil
	}
	return &r
}

// derefIPRules is a record's rules (none for nil).
func derefIPRules(r *IPRules) IPRules {
	if r == nil {
		return IPRules{}
	}
	return *r
}

// netIPRules are a create's IP rules (none without a network policy).
func netIPRules(p *netPolicy) IPRules {
	if p == nil {
		return IPRules{}
	}
	return p.IPRules
}
