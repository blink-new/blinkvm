package sbx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// netFakeClone is proxyFakeClone with a network slot that takes a sandbox's network policy.
type netFakeClone struct {
	proxyFakeClone
	none, vpc       bool
	ipAllow, ipDeny []netip.Prefix
	ipStrict        bool
	setErr          error
}

func (c *netFakeClone) SetNetPolicy(none, allowVPC bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, fmt.Sprintf("net none=%v vpc=%v", none, allowVPC))
	if c.setErr != nil {
		return c.setErr
	}
	c.none, c.vpc = none, allowVPC
	return nil
}

func (c *netFakeClone) SetIPRules(allow, deny []netip.Prefix, strict bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, fmt.Sprintf("ip allow=%v deny=%v strict=%v", allow, deny, strict))
	if c.setErr != nil {
		return c.setErr
	}
	c.ipAllow, c.ipDeny, c.ipStrict = allow, deny, strict
	return nil
}

func (c *netFakeClone) policy() (bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.none, c.vpc
}

func (c *netFakeClone) eventList() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.events...)
}

type netFakeRuntime struct {
	fakeRuntime
	clones []*netFakeClone
}

func (r *netFakeRuntime) Restore(context.Context, string, string) (Clone, error) {
	c := &netFakeClone{proxyFakeClone: proxyFakeClone{fakeClone: fakeClone{rt: &r.fakeRuntime},
		slotAddr: netip.AddrFrom4([4]byte{10, 200, 0, byte(2 + len(r.clones)*4)})}}
	r.clones = append(r.clones, c)
	return c, nil
}

func netServer(t *testing.T, rt Runtime) (*httptest.Server, ed25519.PrivateKey, *Manager) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	m := New(rt, Options{Max: 4}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go m.Run(ctx)
	srv := httptest.NewServer((&Server{M: m, Tokens: v}).Handler())
	t.Cleanup(srv.Close)
	return srv, priv, m
}

func indexOf(evs []string, prefix string) int {
	for i, e := range evs {
		if strings.HasPrefix(e, prefix) {
			return i
		}
	}
	return -1
}

// A create's network policy is on the slot before the VM runs, PUT /network changes it at once, and a wake from local
// puts it on the slot the woken VM gets before that VM runs.
func TestANetworkPolicyIsOnTheSlotBeforeTheVMRunsAndKeptAcrossAWake(t *testing.T) {
	rt := &netFakeRuntime{}
	srv, priv, m := netServer(t, rt)
	exp := time.Now().Unix() + 300
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp, Carried: true})}
	code, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "network": map[string]any{"mode": "none", "allowVpc": true}})
	if code != 201 || toJSON(sb["network"]) != `{"allowVpc":true,"mode":"none"}` {
		t.Fatalf("create %d %v", code, sb)
	}
	id := sb["id"].(string)
	cl := rt.clones[0]
	evs := cl.eventList()
	if n, a := indexOf(evs, "net none=true vpc=true"), indexOf(evs, "activate"); n < 0 || a < 0 || n > a {
		t.Fatalf("the policy went on after the VM ran: %v", evs)
	}
	if none, vpc, _ := m.Network(Owner{Team: "acme", Session: "s1"}, id); !none || !vpc {
		t.Fatalf("network kept as %v %v", none, vpc)
	}

	code, out := c.json("PUT", "/v1/sandboxes/"+id+"/network", map[string]any{"mode": "open"})
	if code != 200 || toJSON(out["network"]) != `{"allowVpc":false,"mode":"open"}` {
		t.Fatalf("set network %d %v", code, out)
	}
	if none, vpc := cl.policy(); none || vpc {
		t.Fatalf("the slot kept none=%v vpc=%v", none, vpc)
	}
	if code, out := c.json("PUT", "/v1/sandboxes/"+id+"/network", map[string]any{"mode": "none"}); code != 200 {
		t.Fatalf("set none %d %v", code, out)
	}

	// The sandbox goes local and wakes: its policy is on the woken VM's slot before that VM runs.
	s, err := m.getByID(id)
	if err != nil {
		t.Fatal(err)
	}
	cl.mu.Lock()
	cl.localDir = t.TempDir()
	cl.events = nil
	cl.none = false // a slot given back is reset
	cl.mu.Unlock()
	s.mu.Lock()
	s.idle.state = StateWarm
	m.toLocal(context.Background(), s)
	if s.idle.state != StateLocal {
		s.mu.Unlock()
		t.Fatalf("state %q after toLocal", s.idle.state)
	}
	_, err = m.activate(context.Background(), s, "wake")
	s.mu.Unlock()
	if err != nil {
		t.Fatalf("wake: %v", err)
	}
	evs = cl.eventList()
	if f, n, a := indexOf(evs, "fromLocal"), indexOf(evs, "net none=true vpc=false"), indexOf(evs, "activate"); f < 0 || n < f || a < n {
		t.Fatalf("the woken VM ran before its policy: %v", evs)
	}
	if none, _ := cl.policy(); !none {
		t.Fatal("the woken slot is open")
	}
}

// allowVpc widens what a sandbox reaches, so only the controller may ask for it; a mode the host does not know is
// refused; a slot that cannot take the policy fails the change and keeps the old one.
func TestANetworkPolicyRefusesDirectAllowVPCBadModesAndKeepsTheOldPolicyOnFailure(t *testing.T) {
	rt := &netFakeRuntime{}
	srv, priv, m := netServer(t, rt)
	exp := time.Now().Unix() + 300
	direct := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp})}
	if code, out := direct.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "network": map[string]any{"allowVpc": true}}); code != 403 {
		t.Fatalf("a direct allowVpc create: %d %v", code, out)
	}
	if code, out := direct.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "network": map[string]any{"mode": "closed"}}); code != 400 {
		t.Fatalf("a bad mode: %d %v", code, out)
	}
	// A network policy is the controller's to set (it records it for recovery elsewhere): a direct caller is refused.
	if code, out := direct.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "network": map[string]any{"mode": "none"}}); code != 403 {
		t.Fatalf("a direct none create: %d %v", code, out)
	}
	if code, out := direct.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "network": map[string]any{"mode": "allowlist"}}); code != 403 {
		t.Fatalf("a direct allow-list create: %d %v", code, out)
	}
	carriedC := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp, Carried: true})}
	code, sb := carriedC.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "network": map[string]any{"mode": "none"}})
	if code != 201 {
		t.Fatalf("a carried none create: %d %v", code, sb)
	}
	id := sb["id"].(string)
	for _, body := range []map[string]any{{"mode": "open", "allowVpc": true}, {"mode": "open"}, {"mode": "none"}, {"mode": "allowlist"}} {
		if code, out := direct.json("PUT", "/v1/sandboxes/"+id+"/network", body); code != 403 {
			t.Fatalf("a direct change %v: %d %v", body, code, out)
		}
	}
	// A carried change opens the slot for an allow-list only once the proxy holds it.
	if code, out := carriedC.json("PUT", "/v1/sandboxes/"+id+"/network", map[string]any{"mode": "allowlist"}); code != 409 {
		t.Fatalf("a carried allow-list with no egress policy: %d %v", code, out)
	}
	if none, _, _ := m.Network(Owner{Team: "acme", Session: "s1"}, id); !none {
		t.Fatal("a refused change opened the slot")
	}
	cl := rt.clones[len(rt.clones)-1]
	cl.mu.Lock()
	cl.setErr = fmt.Errorf("nft down")
	cl.mu.Unlock()
	if code, _ := carriedC.json("PUT", "/v1/sandboxes/"+id+"/network", map[string]any{"mode": "open"}); code != 500 {
		t.Fatalf("a failed change answered %d", code)
	}
	if none, _, _ := m.Network(Owner{Team: "acme", Session: "s1"}, id); !none {
		t.Fatal("a failed change still opened the sandbox's policy")
	}
}

// A runtime whose clones have no network slot refuses a create that asks for no network, rather than running one
// with a network it was told not to have.
func TestACreateAskingForNoNetworkFailsWhereClonesHaveNoSlot(t *testing.T) {
	rt := &fakeRuntime{}
	srv, priv, _ := netServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300, Carried: true})}
	code, out := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "network": map[string]any{"mode": "none"}})
	if code != 501 || !strings.Contains(toJSON(out), "network_policy_unsupported") {
		t.Fatalf("create %d %v", code, out)
	}
	if n := rt.destroyed.Load(); n != 1 {
		t.Fatalf("%d clones destroyed, want the refused one", n)
	}
	// An open network needs no slot.
	if code, out := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "network": map[string]any{"mode": "open"}}); code != 201 {
		t.Fatalf("an open create %d %v", code, out)
	}
}

// A sandbox's newest network policy is saved apart from its checkpoints, so a restore takes it over a checkpoint's;
// the entries of sandboxes no longer on the host go at the next save.
func TestANetworkPolicyIsSavedApartFromCheckpoints(t *testing.T) {
	m := New(&localWireRuntime{root: t.TempDir()}, Options{Max: 2}, "h1")
	if err := m.persistNetPolicy("h1-a", true, false); err != nil {
		t.Fatal(err)
	}
	if p, ok := m.savedNetPolicy("h1-a"); !ok || !p.None || p.VPC {
		t.Fatalf("saved %+v %v", p, ok)
	}
	if err := m.persistNetPolicy("h1-b", false, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.savedNetPolicy("h1-a"); ok {
		t.Fatal("a sandbox no longer here kept its entry")
	}
	// An open policy is saved too: it overrides a checkpoint that still says none.
	if p, ok := m.savedNetPolicy("h1-b"); !ok || p.None {
		t.Fatalf("open saved as %+v %v", p, ok)
	}
}

// A wake's saved policy for a sandbox not yet adopted survives another sandbox's network change on the same host.
func TestAWakesSavedNetPolicyIsNotPrunedBeforeAdoption(t *testing.T) {
	root := t.TempDir()
	if err := SaveNetPolicy(root, "incoming", true, false); err != nil {
		t.Fatal(err)
	}
	m := New(&localWireRuntime{root: root}, Options{Max: 2}, "h1")
	if err := m.persistNetPolicy("other", false, false); err != nil {
		t.Fatal(err)
	}
	if p, ok := m.savedNetPolicy("incoming"); !ok || !p.None {
		t.Fatalf("the incoming sandbox's policy was pruned: %v %v", p, ok)
	}
}

// A wake's proxy requirement is saved with its policy, and dropped once a restore took it into the record: a later
// restore takes the record's, which may be newer.
func TestAWakesProxyRequirementIsTakenOnce(t *testing.T) {
	root := t.TempDir()
	no := false
	if err := SaveWakePolicy(root, "incoming", false, false, &no, nil); err != nil {
		t.Fatal(err)
	}
	m := New(&localWireRuntime{root: root}, Options{Max: 2}, "h1")
	p, ok := m.savedNetPolicy("incoming")
	if !ok || p.Proxy == nil || *p.Proxy {
		t.Fatalf("saved %+v %v", p, ok)
	}
	if err := dropWakeProxy(root, "incoming"); err != nil {
		t.Fatal(err)
	}
	p, ok = m.savedNetPolicy("incoming")
	if !ok || p.Proxy != nil || p.None {
		t.Fatalf("after the restore %+v %v", p, ok)
	}
	// A plain save carries no requirement: the checkpoint's stands.
	if err := SaveNetPolicy(root, "other", true, false); err != nil {
		t.Fatal(err)
	}
	if p, _ := m.savedNetPolicy("other"); p.Proxy != nil {
		t.Fatalf("a plain save carried %v", *p.Proxy)
	}
}

// Only a narrower policy ends a slot's tracked connections: the same one again (a warm resume) keeps them.
func TestOnlyANarrowerPolicyEndsConnections(t *testing.T) {
	for _, c := range []struct {
		set, prevNone, prevVPC, none, vpc, want bool
	}{
		{false, false, false, false, false, false}, // first policy, open
		{false, false, false, true, false, true},   // first policy, none
		{true, false, false, false, false, false},  // open again (warm resume)
		{true, true, false, true, false, false},    // none again
		{true, false, true, false, true, false},    // allowVpc again
		{true, false, false, true, false, true},    // open to none
		{true, false, true, false, false, true},    // allowVpc off
		{true, true, false, false, false, false},   // none to open widens
		{true, false, false, false, true, false},   // allowVpc on widens
	} {
		if got := policyNarrows(c.set, c.prevNone, c.prevVPC, c.none, c.vpc); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}

// A controller replay of a proxy policy read before a newer proxy change over the host link is refused; one read
// after it goes, and a change of the slot alone does not make it stale.
func TestAReplayReadBeforeAProxyChangeIsRefused(t *testing.T) {
	s := &sandbox{}
	if err := takeProxyOp(s, 0, true); err != nil {
		t.Fatalf("a replay before any change: %v", err)
	}
	if err := takeProxyOp(s, 40, false); err != nil {
		t.Fatal(err)
	}
	for _, op := range []int64{0, 30} {
		if err := takeProxyOp(s, op, true); !errors.Is(err, ErrStaleNetChange) {
			t.Fatalf("a replay read at %d before the change at 40: %v", op, err)
		}
	}
	if err := takeProxyOp(s, 40, true); err != nil {
		t.Fatalf("a replay read after the change: %v", err)
	}
	if err := takeNetOp(s, 50); err != nil {
		t.Fatal(err)
	}
	if err := takeProxyOp(s, 40, true); err != nil {
		t.Fatalf("a slot-only change made a current replay stale: %v", err)
	}
	if s.netOp != 50 || s.proxyOp != 40 {
		t.Fatalf("netOp %d proxyOp %d", s.netOp, s.proxyOp)
	}
}

// A network change older (by its op, the controller's change mark) than one the sandbox took is refused: a change
// that lost its lock never undoes a newer one.
func TestAnOlderNetworkChangeIsRefused(t *testing.T) {
	m := New(&muxRuntime{t: t}, Options{Max: 2}, "h1")
	o := Owner{Team: "acme", Session: "s1"}
	cr, err := m.Create(context.Background(), o, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetNetworkOp(o, cr.ID, false, false, nil, 20); err != nil {
		t.Fatal(err)
	}
	if err := m.SetNetworkOp(o, cr.ID, false, false, nil, 10); !errors.Is(err, ErrStaleNetChange) {
		t.Fatalf("an older change: %v", err)
	}
	if err := m.SetNetworkOp(o, cr.ID, false, false, nil, 0); err != nil {
		t.Fatalf("a change with no op: %v", err)
	}
	if err := m.SetNetworkOp(o, cr.ID, false, false, nil, 30); err != nil {
		t.Fatalf("a newer change: %v", err)
	}
}

// A proxy requirement saved while the sandbox runs survives a later change of its slot policy, and a restore takes it
// over its checkpoint's.
func TestAProxyRequirementSurvivesASlotChange(t *testing.T) {
	m := New(&localWireRuntime{root: t.TempDir()}, Options{Max: 2}, "h1")
	if err := m.persistProxyRequired("h1-a", false, false, true); err != nil {
		t.Fatal(err)
	}
	if err := m.persistNetPolicy("h1-a", true, false); err != nil {
		t.Fatal(err)
	}
	p, ok := m.savedNetPolicy("h1-a")
	if !ok || !p.None || p.Proxy == nil || !*p.Proxy {
		t.Fatalf("saved %+v %v", p, ok)
	}
	if err := m.persistProxyRequired("h1-a", true, false, false); err != nil {
		t.Fatal(err)
	}
	if p, _ := m.savedNetPolicy("h1-a"); p.Proxy == nil || *p.Proxy || !p.None {
		t.Fatalf("after removal %+v", p)
	}
}

// A sandbox's IP rules (issue 968) are the controller's to set: on the slot before the VM runs, changed at once,
// kept by a change that names none (a controller from before them), cleared by one that names them empty, kept across
// a wake, saved apart from checkpoints, echoed by the change. IPv6 or a bad entry is refused.
func TestIPRulesAreOnTheSlotBeforeTheVMRunsChangedClearedAndKeptAcrossAWake(t *testing.T) {
	rt := &netFakeRuntime{}
	srv, priv, m := netServer(t, &netRootRuntime{netFakeRuntime: rt, root: t.TempDir()})
	exp := time.Now().Unix() + 300
	direct := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp})}
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp, Carried: true})}
	rules := map[string]any{"mode": "open", "allowCidrs": []string{"1.1.1.1", "8.8.8.0/24"}, "denyCidrs": []string{"0.0.0.0/0"}, "cidrStrict": true}
	if code, out := direct.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "network": rules}); code != 403 {
		t.Fatalf("a direct create with IP rules: %d %v", code, out)
	}
	for _, bad := range []map[string]any{
		{"mode": "open", "allowCidrs": []string{"2606:4700::/32"}},
		{"mode": "open", "denyCidrs": []string{"::ffff:1.1.1.1"}},
		{"mode": "open", "allowCidrs": []string{"example.com"}},
	} {
		code, out := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "network": bad})
		if code != 400 {
			t.Fatalf("%v: %d %v", bad, code, out)
		}
	}
	code, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "network": rules})
	if code != 201 {
		t.Fatalf("create %d %v", code, sb)
	}
	id := sb["id"].(string)
	cl := rt.clones[len(rt.clones)-1]
	evs := cl.eventList()
	want := "ip allow=[1.1.1.1/32 8.8.8.0/24] deny=[0.0.0.0/0] strict=true"
	if i, a := indexOf(evs, want), indexOf(evs, "activate"); i < 0 || a < 0 || i > a {
		t.Fatalf("the rules went on after the VM ran: %v", evs)
	}
	if p, ok := m.savedNetPolicy(id); !ok || p.IP == nil || len(p.IP.Allow) != 2 || !p.IP.Strict {
		t.Fatalf("the rules were not saved apart from checkpoints: %+v", p)
	}
	// A change replaces them; one without them clears them.
	code, out := c.json("PUT", "/v1/sandboxes/"+id+"/network", map[string]any{"mode": "open", "allowCidrs": []string{"9.9.9.9/32"}})
	if code != 200 {
		t.Fatalf("change %d %v", code, out)
	}
	if echo := toJSON(out); !strings.Contains(echo, `"allowCidrs":["9.9.9.9/32"]`) {
		t.Fatalf("the change did not echo the rules the slot took: %s", echo)
	}
	cl.mu.Lock()
	got := fmt.Sprint(cl.ipAllow, cl.ipDeny, cl.ipStrict)
	cl.mu.Unlock()
	if got != "[9.9.9.9/32] [] false" {
		t.Fatalf("the slot holds %s", got)
	}
	if code, out := direct.json("PUT", "/v1/sandboxes/"+id+"/network", map[string]any{"mode": "open", "allowCidrs": []string{"1.1.1.1"}}); code != 403 {
		t.Fatalf("a direct change: %d %v", code, out)
	}
	if code, out := c.json("PUT", "/v1/sandboxes/"+id+"/network", map[string]any{"mode": "open", "denyCidrs": []string{"8.8.8.8"}}); code != 200 {
		t.Fatalf("change %d %v", code, out)
	}
	// The sandbox goes local and wakes: its rules are on the woken VM's slot before that VM runs.
	s, err := m.getByID(id)
	if err != nil {
		t.Fatal(err)
	}
	cl.mu.Lock()
	cl.localDir = t.TempDir()
	cl.events = nil
	cl.ipAllow, cl.ipDeny, cl.ipStrict = nil, nil, false // a slot given back is reset
	cl.mu.Unlock()
	s.mu.Lock()
	s.idle.state = StateWarm
	m.toLocal(context.Background(), s)
	_, err = m.activate(context.Background(), s, "wake")
	s.mu.Unlock()
	if err != nil {
		t.Fatalf("wake: %v", err)
	}
	evs = cl.eventList()
	if f, i, a := indexOf(evs, "fromLocal"), indexOf(evs, "ip allow=[] deny=[8.8.8.8/32] strict=false"), indexOf(evs, "activate"); f < 0 || i < f || a < i {
		t.Fatalf("the woken VM ran before its rules: %v", evs)
	}
	// A change that names no rules keeps them; one that names them empty clears them, saved as none ({}), so a
	// restore takes that over an older checkpoint's.
	if code, out := c.json("PUT", "/v1/sandboxes/"+id+"/network", map[string]any{"mode": "open"}); code != 200 {
		t.Fatalf("mode-only change %d %v", code, out)
	}
	if ip, _ := m.IPRulesOf(Owner{Team: "acme", Session: "s1"}, id); len(ip.Deny) != 1 {
		t.Fatalf("a change naming no rules dropped them: %+v", ip)
	}
	if code, out := c.json("PUT", "/v1/sandboxes/"+id+"/network", map[string]any{"mode": "open", "allowCidrs": []string{}, "denyCidrs": []string{}}); code != 200 {
		t.Fatalf("clear %d %v", code, out)
	}
	cl.mu.Lock()
	cleared := len(cl.ipAllow) == 0 && len(cl.ipDeny) == 0 && !cl.ipStrict
	cl.mu.Unlock()
	if p, _ := m.savedNetPolicy(id); !cleared || p.IP == nil || !p.IP.Empty() {
		t.Fatalf("a change naming empty rules left them: slot cleared %v, saved %+v", cleared, p.IP)
	}
}

// A wake's policy that names no IP rules (a controller from before them) keeps the ones saved for the sandbox; one
// that names them replaces them, empty ones included.
func TestAWakeNamingNoIPRulesKeepsTheSavedOnes(t *testing.T) {
	root := t.TempDir()
	if err := SaveWakePolicy(root, "s1", false, false, nil, &IPRules{Deny: []string{"8.8.8.8"}}); err != nil {
		t.Fatal(err)
	}
	if err := SaveWakePolicy(root, "s1", true, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	p := readNetPolicies(root)["s1"]
	if !p.None || p.IP == nil || len(p.IP.Deny) != 1 {
		t.Fatalf("a wake naming no rules: %+v", p)
	}
	if err := SaveWakePolicy(root, "s1", false, false, nil, &IPRules{}); err != nil {
		t.Fatal(err)
	}
	if p := readNetPolicies(root)["s1"]; p.IP == nil || !p.IP.Empty() {
		t.Fatalf("a wake naming empty rules: %+v", p.IP)
	}
	if (IPRules{}).Given() || !(IPRules{Allow: []string{}}).Given() {
		t.Fatal("Given tells a list sent empty from one left out")
	}
}

// A runtime whose clones cannot hold IP rules refuses a create that asks for them, never running it without them.
func TestACreateAskingForIPRulesFailsWhereClonesCannotHoldThem(t *testing.T) {
	rt := &fakeRuntime{}
	srv, priv, _ := netServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300, Carried: true})}
	code, out := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2", "network": map[string]any{"mode": "open", "denyCidrs": []string{"0.0.0.0/0"}}})
	if code != 501 || !strings.Contains(toJSON(out), "network_policy_unsupported") {
		t.Fatalf("a create with IP rules on a slotless runtime answered %d %v", code, out)
	}
	if n := rt.destroyed.Load(); n != 1 {
		t.Fatalf("%d clones destroyed, want the refused one", n)
	}
}

// netRootRuntime is netFakeRuntime with a local root, where a sandbox's network policy is saved.
type netRootRuntime struct {
	*netFakeRuntime
	root string
}

func (r *netRootRuntime) LocalRoot() string             { return r.root }
func (r *netRootRuntime) Recover(string) (Clone, error) { return nil, errors.New("nothing to recover") }
