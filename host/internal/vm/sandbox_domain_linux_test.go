//go:build linux

package vm

import (
	"strings"
	"testing"
)

func TestSandboxDomainNamespaceSeparateFromCIAccounts(t *testing.T) {
	h := &SharedHost{
		cfg: SharedConfig{
			FirstTeam: 810000,
			StateDir:  t.TempDir(),
			Trusted:   &TrustedDomain{Teams: []string{"100001"}, AllPorts: true},
		},
		teams:  map[string]int{},
		names:  map[int]string{},
		owners: map[int]slotOwner{3000: {team: SandboxDomain("100001"), vm: "ready-1"}},
	}
	ciGID, err := h.Domain("100001")
	if err != nil {
		t.Fatalf("CI Domain: %v", err)
	}
	sbxKey := SandboxDomain("100001")
	sbxGID, err := h.Domain(sbxKey)
	if err != nil {
		t.Fatalf("sandbox Domain: %v", err)
	}
	if ciGID == sbxGID {
		t.Fatalf("CI and sandbox domain keys collided onto gid %d", ciGID)
	}
	if !h.Trusted("100001") {
		t.Fatal("CI account 100001 should remain trusted")
	}
	if h.Trusted(sbxKey) || h.egressOpen(sbxKey) {
		t.Fatalf("sandbox domain %q must never inherit CI Trusted or open-egress privileges", sbxKey)
	}
	// A hosted team (a random id, not a number) gets its own domain too, apart from the CI owner and the numeric team.
	hostedGID, err := h.Domain(SandboxDomain("tq3k2a7bc5de9"))
	if err != nil {
		t.Fatalf("hosted sandbox Domain: %v", err)
	}
	if hostedGID == ciGID || hostedGID == sbxGID {
		t.Fatalf("hosted team's domain %d collided with CI %d or sandbox %d", hostedGID, ciGID, sbxGID)
	}
	for _, valid := range []string{"1", "100001", "sbx:1", "sbx:100001", "sbx:acme", "sbx:0", "sbx:tq3k2a7bc5de9", "sbx:a-b", "sbx:" + strings.Repeat("a", 40)} {
		if !IsDomainKey(valid) {
			t.Fatalf("IsDomainKey(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{"", "0", "01", "acme", "sbx:", "sbx:Acme", "sbx:-a", "sbx:a_b", "sbx:a/b", "sbx:a b", "gh:100001", "sbx:sbx:1", "sbx:" + strings.Repeat("a", 41)} {
		if IsDomainKey(invalid) {
			t.Fatalf("IsDomainKey(%q) = true, want false", invalid)
		}
	}
	h.SetOwnerVM(3000, "h1-0123456789abcdef")
	team, vmID := h.Owner(3000)
	if team != sbxKey || vmID != "h1-0123456789abcdef" {
		t.Fatalf("Owner after SetOwnerVM = (%q, %q), want (%q, h1-0123456789abcdef)", team, vmID, sbxKey)
	}
}
