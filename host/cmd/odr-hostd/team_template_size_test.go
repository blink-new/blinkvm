package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A mixed host given FAST_HOST_CI_SIZES runs a CI size beside its sandbox sizes. With no `default` template and a CI
// size of the same vCPUs, teamTemplatesConfig's own pick (fewest vCPUs, ties to the first name) is the CI size; the
// controller pins teamTemplates.size to the sandbox size (src/fastpath/hosts.ts withCiSizes), so team sandboxes keep it.
// The configs are the controller's rendering (test/region-host-shape.test.ts checks the same teamTemplates block).
func TestTeamTemplatesKeepTheSandboxSizeBesideACISize(t *testing.T) {
	dir := t.TempDir()
	agent := filepath.Join(dir, "odr-guest")
	if err := os.WriteFile(agent, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	const sizes = `"sizes":{"sandbox-x64-4cpu":{"vcpus":4,"memMiB":4096},"linux-x64-4cpu":{"vcpus":4,"memMiB":16384}}`
	for _, c := range []struct {
		name, teamTemplates, want string
		wantMem                   int
	}{
		{"pinned", `{"maxTemplates":32,"maxTemplatesPerTeam":16,"size":"sandbox-x64-4cpu"}`, "sandbox-x64-4cpu", 4096},
		{"unpinned takes the CI size", `{"maxTemplates":32,"maxTemplatesPerTeam":16}`, "linux-x64-4cpu", 16384},
	} {
		t.Run(c.name, func(t *testing.T) {
			var sc ServeConfig
			raw := `{` + sizes + `,"sandboxApi":{"listen":":7070","teamTemplates":` + c.teamTemplates + `}}`
			if err := json.Unmarshal([]byte(raw), &sc); err != nil {
				t.Fatal(err)
			}
			sc.SandboxAPI.TeamTemplates.Agents = map[string]string{"/usr/local/bin/odr-guest": agent}
			got := teamTemplatesConfig(sc, sc.SandboxAPI, dir)
			if got == nil {
				t.Fatal("team templates off")
			}
			if got.SizeName != c.want || got.Size.MemMiB != c.wantMem {
				t.Fatalf("team templates size %q (%d MiB), want %q (%d MiB)", got.SizeName, got.Size.MemMiB, c.want, c.wantMem)
			}
		})
	}
}
