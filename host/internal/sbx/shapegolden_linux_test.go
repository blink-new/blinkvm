//go:build linux

package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/vm"
)

func TestVMRuntimeReloadsShapedGoldensWithTheirOwners(t *testing.T) {
	work := t.TempDir()
	rt := &VMRuntime{WorkRoot: work}
	team := "zt4k6n3p2r8xq"
	configured := "default~4c16384m"
	private := "u0123456789abcdef0123456789abcdef~2c4096m"
	badSize := "default~1c512m"
	unfinished := "default~1c1024m"
	for _, entry := range []struct {
		name, team string
		size       Size
	}{
		{configured, "", Size{4, 16384}},
		{private, team, Size{2, 4096}},
		{badSize, "", Size{2, 512}},
		{unfinished, "", Size{1, 1024}},
	} {
		dir := filepath.Join(rt.shapedGoldensDir(), entry.name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, file := range []string{"rootfs.ext4", "mem", "vmstate"} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte("test snapshot file"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if entry.name == unfinished {
			continue
		}
		g := &vm.Golden{Dir: dir, VCPUs: entry.size.VCPUs, MemMiB: entry.size.MemMiB}
		if _, err := rt.persistTemplateGolden(entry.team, entry.name, g, nil); err != nil {
			t.Fatal(err)
		}
	}
	restarted := &VMRuntime{WorkRoot: work, Isolation: &SharedIsolation{}, TeamCheckpointable: true,
		Checkpointable: map[string]bool{"default": true}}
	if loaded := restarted.LoadShapedTemplates(); len(loaded) != 2 {
		t.Fatalf("loaded goldens: %+v", loaded)
	}
	for _, team := range []string{team, "zq8w2e4r6t9yu"} {
		g := restarted.goldenFor(team, configured)
		if g == nil || g.VCPUs != 4 || g.MemMiB != 16384 || !restarted.checkpointableFor(configured) {
			t.Fatalf("configured golden for %q: %+v", team, g)
		}
	}
	g := restarted.goldenFor(team, private)
	if g == nil || g.VCPUs != 2 || g.MemMiB != 4096 || !restarted.checkpointableFor(private) {
		t.Fatalf("team golden: %+v", g)
	}
	if restarted.goldenFor("zq8w2e4r6t9yu", private) != nil || restarted.goldenFor("", private) != nil {
		t.Fatal("a private golden reached another domain")
	}
	for _, name := range []string{badSize, unfinished} {
		if restarted.goldenFor(team, name) != nil {
			t.Fatalf("served invalid or unfinished golden %q", name)
		}
	}
}

func TestRecoveredConfiguredShapeUsesHostCheckpointPolicyAfterBaseRemoval(t *testing.T) {
	rt := &VMRuntime{WorkRoot: t.TempDir(), Isolation: &SharedIsolation{}, TeamCheckpointable: true}
	name := "removed~4c4096m"
	dir := filepath.Join(rt.shapedGoldensDir(), name)
	writeShapedGoldenFiles(t, dir, "old image")
	if _, err := rt.sealTemplateGolden(&vm.Golden{Dir: dir, VCPUs: 4, MemMiB: 4096}, "", name, "v1"); err != nil {
		t.Fatal(err)
	}
	if got := rt.LoadShapedTemplates(); len(got) != 1 {
		t.Fatalf("recovery-only golden was not loaded: %+v", got)
	}
	clone := &vmClone{in: &vm.Instance{}, checkpointable: rt.checkpointableFor(name)}
	if !clone.CanGoLocal() {
		t.Fatal("a recovered VM must be able to write a new local checkpoint")
	}
	rt.TeamCheckpointable = false
	if rt.checkpointableFor(name) {
		t.Fatal("a recovered VM ignored the host's disabled checkpoint policy")
	}
}

func writeShapedGoldenFiles(t *testing.T, dir, contents string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"rootfs.ext4", "mem", "vmstate"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPublishShapedGoldenPersistsVersionAndReplacesOnlyCompleteGoldens(t *testing.T) {
	rt := &VMRuntime{WorkRoot: t.TempDir()}
	name := "default~4c4096m"
	dir := filepath.Join(rt.shapedGoldensDir(), name)
	scratch := filepath.Join(rt.shapedGoldensDir(), ".boot")
	old := &vm.Golden{Dir: scratch, VCPUs: 4, MemMiB: 4096}
	writeShapedGoldenFiles(t, scratch, "first root")
	if _, err := rt.publishShapedGolden(name, dir, "v1", old, nil); err != nil {
		t.Fatal(err)
	}

	// A local checkpoint owns its image. Keep the old disk bytes as a separate file across the replacement.
	checkpoint := filepath.Join(t.TempDir(), "rootfs.ext4")
	if err := os.Link(old.RootfsPath(), checkpoint); err != nil {
		t.Fatal(err)
	}
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	replacement := &vm.Golden{Dir: scratch, VCPUs: 4, MemMiB: 4096}
	if _, err := rt.publishShapedGolden(name, dir, "v2", replacement, nil); err == nil || read(old.RootfsPath()) != "first root" {
		t.Fatalf("an unfinished build replaced the golden: %v", err)
	}

	writeShapedGoldenFiles(t, scratch, "second root")
	if _, err := rt.publishShapedGolden(name, dir, "v2", replacement, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(scratch); err != nil {
		t.Fatal(err)
	}
	restarted := &VMRuntime{WorkRoot: rt.WorkRoot}
	loaded := restarted.LoadShapedTemplates()
	if len(loaded) != 1 || loaded[0].BaseVersion != "v2" || read(restarted.goldenFor("", name).RootfsPath()) != "second root" {
		t.Fatalf("replacement did not persist its version and files: %+v", loaded)
	}
	if read(checkpoint) != "first root" {
		t.Fatal("replacement changed the existing sandbox's image")
	}
}

func TestShapedGoldenOfADisallowedTeamStaysOnDiskAndLoadsWhenAllowedAgain(t *testing.T) {
	work := t.TempDir()
	team, other := "zt4k6n3p2r8xq", "zq8w2e4r6t9yu"
	private := "u0123456789abcdef0123456789abcdef~2c4096m"
	dir := filepath.Join((&VMRuntime{WorkRoot: work}).shapedGoldensDir(), private)
	writeShapedGoldenFiles(t, dir, "team golden")
	if _, err := (&VMRuntime{WorkRoot: work}).sealTemplateGolden(&vm.Golden{Dir: dir, VCPUs: 2, MemMiB: 4096}, team, private, ""); err != nil {
		t.Fatal(err)
	}
	unfinished := filepath.Join((&VMRuntime{WorkRoot: work}).shapedGoldensDir(), "default~1c1024m")
	writeShapedGoldenFiles(t, unfinished, "a boot that never wrote its metadata")

	// The team is taken off the host's allowlist, then the daemon restarts.
	barred := &VMRuntime{WorkRoot: work, Isolation: &SharedIsolation{AllowedTeams: []string{other}}}
	if loaded := barred.LoadShapedTemplates(); len(loaded) != 0 || barred.goldenFor(team, private) != nil {
		t.Fatalf("a disallowed team's golden was served: %+v", loaded)
	}
	if _, err := os.Stat(filepath.Join(dir, teamGoldenMetaName)); err != nil {
		t.Fatalf("a disallowed team's golden was deleted: %v", err)
	}
	if _, err := os.Stat(unfinished); !os.IsNotExist(err) {
		t.Fatalf("a boot that never finished should go: %v", err)
	}

	// The team is allowed again: its golden serves its checkpoints.
	allowed := &VMRuntime{WorkRoot: work, Isolation: &SharedIsolation{AllowedTeams: []string{other, team}}}
	loaded := allowed.LoadShapedTemplates()
	if len(loaded) != 1 || loaded[0].Name != private || loaded[0].Team != team || allowed.goldenFor(team, private) == nil {
		t.Fatalf("the golden should load again for its team: %+v", loaded)
	}
}

func TestShapedGoldenWhoseMetadataLookupFailsIsKept(t *testing.T) {
	rt := &VMRuntime{WorkRoot: t.TempDir()}
	dir := filepath.Join(rt.shapedGoldensDir(), "default~2c1024m")
	writeShapedGoldenFiles(t, dir, "golden whose metadata cannot be read now")
	failing := errors.New("input/output error")
	goldenMetaLstat = func(string) (os.FileInfo, error) { return nil, failing }
	t.Cleanup(func() { goldenMetaLstat = os.Lstat })
	if loaded := rt.LoadShapedTemplates(); len(loaded) != 0 {
		t.Fatalf("loaded %+v", loaded)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("a metadata lookup error removed the golden: %v", err)
	}
	// Only a clean not-exist proves a boot that never finished.
	goldenMetaLstat = os.Lstat
	rt.LoadShapedTemplates()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("a golden without metadata should go: %v", err)
	}
}

func TestDeleteTeamTemplateSupportsShapedTeamGoldenAndRefusesConfigured(t *testing.T) {
	work := t.TempDir()
	const team = "tq3k2a7bc5de9"
	shapedTeam := TeamTemplateName(team, strings.Repeat("a", 64)) + "~4c4096m"
	configured := "default~4c4096m"

	rt := &VMRuntime{WorkRoot: work, Isolation: &SharedIsolation{AllowedTeams: []string{team}}}
	teamDir := filepath.Join(rt.shapedGoldensDir(), shapedTeam)
	confDir := filepath.Join(rt.shapedGoldensDir(), configured)
	writeShapedGoldenFiles(t, teamDir, "team shaped root")
	writeShapedGoldenFiles(t, confDir, "configured shaped root")
	if err := writeTeamGoldenMeta(teamDir, teamGoldenMeta{Team: team, VCPUs: 4, MemMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	if err := writeTeamGoldenMeta(confDir, teamGoldenMeta{VCPUs: 4, MemMiB: 4096, BaseVersion: "v1"}); err != nil {
		t.Fatal(err)
	}
	loaded := rt.LoadShapedTemplates()
	if len(loaded) != 2 || rt.goldenFor(team, shapedTeam) == nil || rt.goldenFor("", configured) == nil {
		t.Fatalf("LoadShapedTemplates = %+v; want both goldens loaded", loaded)
	}

	if err := rt.DeleteTeamTemplate(configured); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("DeleteTeamTemplate(%q) = %v; want ErrUnknownTemplate", configured, err)
	}
	if rt.goldenFor("", configured) == nil {
		t.Fatal("configured shaped golden was deleted from memory")
	}
	if _, err := os.Stat(confDir); err != nil {
		t.Fatalf("configured shaped golden directory was deleted: %v", err)
	}

	if err := rt.DeleteTeamTemplate(shapedTeam); err != nil {
		t.Fatalf("DeleteTeamTemplate(%q) = %v", shapedTeam, err)
	}
	if rt.goldenFor(team, shapedTeam) != nil {
		t.Fatal("shaped team golden still served after DeleteTeamTemplate")
	}
	if _, err := os.Stat(teamDir); !os.IsNotExist(err) {
		t.Fatalf("shaped team golden directory still exists: %v", err)
	}
}

type leftQuota struct{ left int64 }

func (q *leftQuota) Take(n int64) bool {
	if n <= 0 || n > q.left {
		return false
	}
	q.left -= n
	return true
}
func (q *leftQuota) Give(n int64)      { q.left += n }
func (q *leftQuota) Admit(int64) error { return nil }
func (q *leftQuota) Left() int64       { return q.left }

func TestShapeQuotaMiBNeverPromisesWhatTheJailRefuses(t *testing.T) {
	dir := t.TempDir()
	for name, size := range map[string]int64{"rootfs.ext4": 1024 << 20, "mem": 2048 << 20, "vmstate": 64 << 10} {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(size); err != nil {
			t.Fatal(err)
		}
		// The root disk is charged by what it holds (allocated blocks), so this one holds all of it.
		if name == "rootfs.ext4" {
			if err := unix.Fallocate(int(f.Fd()), 0, 0, size); err != nil {
				t.Skipf("fallocate: %v", err)
			}
		}
		f.Close()
	}
	g := &vm.Golden{Dir: dir, VCPUs: 2, MemMiB: 2048}
	const base, mem = 1024, 2048
	for _, checkpointable := range []bool{true, false} {
		for _, leftMiB := range []int64{3000, 5135, 5136, 6000, 11264, 11265, 11328, 11329, 20000} {
			q := &leftQuota{left: leftMiB << 20}
			rt := &VMRuntime{Isolation: &SharedIsolation{Disk: q}, Checkpointable: map[string]bool{"default": checkpointable}}
			room, ok := rt.ShapeQuotaMiB()
			d, err := rt.takeSharedDisk(g, mem, checkpointable, "sbx")
			if err == nil {
				d.give()
			}
			if !ok || (base+mem <= room && err != nil) {
				t.Fatalf("checkpointable %t, %d MiB left: reported %d MiB (ok %t) for %d+%d, but the jail refused: %v",
					checkpointable, leftMiB, room, ok, base, mem, err)
			}
		}
	}
	// The review's host: 6,000 MiB left, and the jail asks 11,265 MiB for a checkpointable default~2c2048m.
	rt := &VMRuntime{Isolation: &SharedIsolation{Disk: &leftQuota{left: 6000 << 20}}, Checkpointable: map[string]bool{"default": true}}
	if room, _ := rt.ShapeQuotaMiB(); room != 1296 || base+mem <= room {
		t.Fatalf("quota figure %d MiB, want 1296", room)
	}
	if _, ok := (&VMRuntime{}).ShapeQuotaMiB(); ok {
		t.Fatal("a host without a jail quota reported one")
	}
}
