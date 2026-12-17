//go:build linux

package sbx

import (
	"strings"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/vm"
)

// Condition 1(b) & 1(c): Only a single-team golden owned by the requesting team is eligible for same-team hard-link
// sharing; configured platform templates, shaped platform templates, first-create goldens, and other teams' goldens
// must always stay on private reflinks (jail.Copy).
func TestIsSharedTeamGoldenIsolationBoundaries(t *testing.T) {
	const teamA = "tteam00000001"
	const teamB = "tteam00000002"
	teamTmplA := TeamTemplateName(teamA, strings.Repeat("a", 64))
	shapedTeamA := teamTmplA + "~4c8192m"
	firstCreate := FirstCreateTemplateName(strings.Repeat("b", 64))
	shapedFirst := firstCreate + "~4c8192m"

	rt := &VMRuntime{
		Goldens: map[string]*vm.Golden{
			"default": {Dir: "/srv/goldens/default", VCPUs: 2, MemMiB: 2048},
		},
		teamGoldens: map[string]teamGolden{
			"default~4c4096m": {team: "", g: &vm.Golden{Dir: "/srv/shaped/default~4c4096m"}},
			firstCreate:       {team: teamA, g: &vm.Golden{Dir: "/srv/team-goldens/" + firstCreate}},
			shapedFirst:       {team: teamA, g: &vm.Golden{Dir: "/srv/shaped/" + shapedFirst}},
			teamTmplA:         {team: teamA, g: &vm.Golden{Dir: "/srv/team-goldens/" + teamTmplA}},
			shapedTeamA:       {team: teamA, g: &vm.Golden{Dir: "/srv/shaped/" + shapedTeamA}},
		},
	}

	cases := []struct {
		name     string
		team     string
		template string
		want     bool
	}{
		{"own unshaped team golden", teamA, teamTmplA, true},
		{"own shaped team golden (e.g. expo large)", teamA, shapedTeamA, true},
		{"cross-team access to team A golden refused", teamB, teamTmplA, false},
		{"cross-team access to shaped team A golden refused", teamB, shapedTeamA, false},
		{"configured platform golden stays jail.Copy", teamA, "default", false},
		{"shaped platform golden stays jail.Copy", teamA, "default~4c4096m", false},
		{"first-create golden stays jail.Copy (owner team)", teamA, firstCreate, false},
		{"first-create golden stays jail.Copy (other team)", teamB, firstCreate, false},
		{"shaped first-create golden stays jail.Copy", teamA, shapedFirst, false},
		{"empty team refused", "", teamTmplA, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := rt.isSharedTeamGolden(tc.team, tc.template); got != tc.want {
				t.Fatalf("isSharedTeamGolden(%q, %q) = %v, want %v", tc.team, tc.template, got, tc.want)
			}
			// Default OFF: sharedGoldenAllowed must be false for every team until explicitly opted in.
			if got := rt.sharedGoldenAllowed(tc.team, tc.template); got {
				t.Fatalf("sharedGoldenAllowed(%q, %q) = true by default, want false", tc.team, tc.template)
			}
		})
	}

	// Opting in teamA allows only teamA's own single-team custom goldens, never platform, first-create, or teamB.
	rt.SharedGoldenTeams = map[string]bool{teamA: true}
	for _, tc := range cases {
		t.Run("optin/"+tc.name, func(t *testing.T) {
			want := tc.want && tc.team == teamA
			if got := rt.sharedGoldenAllowed(tc.team, tc.template); got != want {
				t.Fatalf("sharedGoldenAllowed(%q, %q) = %v, want %v", tc.team, tc.template, got, want)
			}
		})
	}

	// DeleteTeamTemplate retires the removed golden so stale probes/recorders cannot overwrite a recreated directory.
	rt.WorkRoot = t.TempDir()
	g := rt.teamGoldens[teamTmplA].g
	g.InitWake()
	if err := rt.DeleteTeamTemplate(teamTmplA); err != nil {
		t.Fatalf("DeleteTeamTemplate: %v", err)
	}
	if !g.IsRetired() {
		t.Fatal("expected DeleteTeamTemplate to retire the golden")
	}
}
