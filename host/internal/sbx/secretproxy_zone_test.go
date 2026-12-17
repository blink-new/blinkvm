package sbx

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/secretproxy"
)

// zonedProxyClone is a jailed clone in its team's own network namespace, whose slot has the address every team's
// first slot has.
type zonedProxyClone struct {
	*proxyFakeClone
	team, zone string
}

func (c *zonedProxyClone) Team() string     { return c.team }
func (c *zonedProxyClone) SlotZone() string { return c.zone }

type zonedProxyRuntime struct {
	proxyFakeRuntime
}

func (r *zonedProxyRuntime) Shared() bool { return true }

func (r *zonedProxyRuntime) RestoreFor(_ context.Context, team, _, _ string, _ bool) (Clone, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pc := &proxyFakeClone{fakeClone: fakeClone{rt: &r.fakeRuntime}, slotAddr: netip.MustParseAddr("10.200.0.2")}
	r.clones = append(r.clones, pc)
	return &zonedProxyClone{proxyFakeClone: pc, team: team, zone: "/var/run/netns/zone-" + team}, nil
}

// A jailed host takes the secret proxy only with zones, opens each team's zone when its first sandbox takes a policy,
// and binds every sandbox in its own slot's zone: two teams' slots with one address stay apart.
func TestJailedSecretPolicyBindsInTheSlotsOwnZone(t *testing.T) {
	ctx := context.Background()
	rt := &zonedProxyRuntime{}
	m := New(rt, Options{Max: 4, Idle: -1, Sizes: map[string]Size{"t2": {VCPUs: 1, MemMiB: 512}}}, "jh")
	proxyMgr := secretproxy.NewManager(secretproxy.Options{})
	defer proxyMgr.Close()
	addrs := SecretProxyConfig{
		HTTPAddr:  netip.MustParseAddrPort("172.16.0.1:7080"),
		HTTPSAddr: netip.MustParseAddrPort("172.16.0.1:7443"),
		DNSAddr:   netip.MustParseAddrPort("172.16.0.1:7053"),
	}
	m.SetSecretProxy(proxyMgr, addrs)
	if m.HasSecretProxy() {
		t.Fatal("a jailed host took a proxy with no zones: its teams' namespaces would have no listeners")
	}
	var mu sync.Mutex
	opened := map[string]int{}
	failZone := "/var/run/netns/zone-team-c"
	zoned := addrs
	zoned.Zone = func(ns string) error {
		mu.Lock()
		defer mu.Unlock()
		if ns == failZone {
			return errors.New("no listener")
		}
		opened[ns]++
		return nil
	}
	m.SetSecretProxy(proxyMgr, zoned)
	if !m.HasSecretProxy() {
		t.Fatal("a jailed host with zones must take the proxy")
	}
	policy := func(value string) *secretproxy.Policy {
		return &secretproxy.Policy{Rules: []secretproxy.Rule{{Name: "k", Value: value, Header: "X-Key", Hosts: []string{"api.example.com"}}}}
	}
	for _, c := range []struct{ team, id string }{{"team-a", "jh-00000000000000a1"}, {"team-b", "jh-00000000000000b1"}} {
		if _, _, err := m.CreateWithSecretPolicy(ctx, Owner{Team: c.team, Session: "s"}, "t2", true, c.id, policy("sec-"+c.team)); err != nil {
			t.Fatalf("%s: create with a secret policy: %v", c.team, err)
		}
		zone, addr, ok := proxyMgr.BoundSlot(c.id)
		if want := "/var/run/netns/zone-" + c.team; !ok || zone != want || addr != netip.MustParseAddr("10.200.0.2") {
			t.Fatalf("%s is bound to %q %s (%v), want %q 10.200.0.2", c.id, zone, addr, ok, want)
		}
	}
	mu.Lock()
	if opened["/var/run/netns/zone-team-a"] != 1 || opened["/var/run/netns/zone-team-b"] != 1 {
		t.Fatalf("zones opened: %v; want each team's once", opened)
	}
	mu.Unlock()
	// A zone that cannot open fails the create and leaves no policy behind.
	if _, _, err := m.CreateWithSecretPolicy(ctx, Owner{Team: "team-c", Session: "s"}, "t2", true, "jh-00000000000000c1", policy("sec-c")); err == nil {
		t.Fatal("a create whose zone cannot open must fail")
	}
	if proxyMgr.HasPolicy("jh-00000000000000c1") {
		t.Fatal("a failed create left its policy in the proxy")
	}
	// Ending one team's sandbox leaves the other's binding.
	if err := m.Destroy(Owner{Team: "team-a", Session: "s"}, "jh-00000000000000a1"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := proxyMgr.BoundSlot("jh-00000000000000a1"); ok {
		t.Fatal("sbx-a is still bound after it ended")
	}
	if zone, _, ok := proxyMgr.BoundSlot("jh-00000000000000b1"); !ok || zone != "/var/run/netns/zone-team-b" {
		t.Fatalf("ending team-a's sandbox moved or dropped team-b's binding: %q %v", zone, ok)
	}
}
