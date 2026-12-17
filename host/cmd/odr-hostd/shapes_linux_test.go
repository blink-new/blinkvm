//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

func TestSandboxShapeConfigAndHello(t *testing.T) {
	var c ServeConfig
	err := json.Unmarshal([]byte(`{
		"kernel": "/srv/vmlinux",
		"templates": {"default": {"rootfs":"/srv/default.ext4","init":"/custom","warm":["node -v"]}},
		"sandboxApi": {"shapes":{"maxVcpus":8,"maxMemMiB":16384,"maxGoldens":4,"maxGoldensPerTeam":2},"teamTemplates":{"waitSeconds":5}}
	}`), &c)
	if err != nil {
		t.Fatal(err)
	}
	a := c.SandboxAPI
	if err := checkSandboxShapes(a.Shapes); err != nil {
		t.Fatal(err)
	}
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap: capacity.Resources{VCPUs: 12, MemMiB: 16384}, FloorCI: capacity.Resources{VCPUs: 6, MemMiB: 8192},
	})
	cfg, bases := sandboxShapesConfig(c, a, map[string]string{"default": "sandbox-default:1"}, budget, 12, 16384, 16384, false)
	if cfg == nil || cfg.Max != (sbx.Size{VCPUs: 4, MemMiB: 7936}) || cfg.MaxGoldens != 4 || cfg.MaxGoldensPerTeam != 2 || !strings.HasPrefix(cfg.BaseVersions["default"], "sandbox-default:1 boot:") ||
		cfg.Wait != 5*time.Second || cfg.Rootfs["default"] != "/srv/default.ext4" {
		t.Fatalf("shape configuration: %+v", cfg)
	}
	base := bases["default"]
	if base.Init != "/custom" || base.Kernel != "/srv/vmlinux" || len(base.Warm) != 1 || !base.FreePageReporting {
		t.Fatalf("golden options: %+v", base)
	}
	m := sbx.New(&sbx.VMRuntime{}, sbx.Options{Shapes: cfg}, "h1")
	wire, err := json.Marshal(control.Msg{Type: "hello", SandboxShapes: sandboxShapeLimits(m)})
	if err != nil || !strings.Contains(string(wire), `"sandboxShapes":{"maxVcpus":4,"maxMemMiB":7936}`) {
		t.Fatalf("hello: %s %v", wire, err)
	}
	m = sbx.New(&sbx.VMRuntime{}, sbx.Options{}, "h1")
	wire, err = json.Marshal(control.Msg{Type: "hello", SandboxShapes: sandboxShapeLimits(m)})
	if err != nil || strings.Contains(string(wire), "sandboxShapes") {
		t.Fatalf("disabled hello: %s %v", wire, err)
	}
	for _, bad := range []SandboxShapesSpec{
		{ShapeLimits: control.ShapeLimits{MaxVCPUs: 3, MaxMemMiB: 1024}},
		{ShapeLimits: control.ShapeLimits{MaxVCPUs: 4, MaxMemMiB: 1000}},
		{ShapeLimits: control.ShapeLimits{MaxVCPUs: 4, MaxMemMiB: 1024}, MaxGoldens: -1},
	} {
		if err := checkSandboxShapes(&bad); err == nil {
			t.Fatalf("accepted invalid config %+v", bad)
		}
	}
}

func TestSandboxStateReportUsesCPUHeadroomAfterCIFloor(t *testing.T) {
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap: capacity.Resources{VCPUs: 8, MemMiB: 8192}, FloorCI: capacity.Resources{VCPUs: 4},
	})
	if ok, _, _ := budget.TryReserve(capacity.ClassCI, capacity.Resources{VCPUs: 2}); !ok {
		t.Fatal("could not set up runner reservations")
	}
	m := sbx.New(&sbx.VMRuntime{}, sbx.Options{Budget: budget, Max: 4}, "h1")
	wire, err := json.Marshal(control.Msg{Type: "state", SandboxMemory: sandboxMemoryReport(m.Memory(), sbx.DiskReport{Checked: true, RoomMiB: 4096})})
	if err != nil || !strings.Contains(string(wire), `"freeMiB":4096,"freeVcpus":4`) {
		t.Fatalf("state: %s %v", wire, err)
	}
	if ok, _, _ := budget.TryReserve(capacity.ClassSandbox, capacity.Resources{VCPUs: 4}); !ok {
		t.Fatal("could not fill sandbox CPU budget")
	}
	wire, err = json.Marshal(control.Msg{Type: "state", SandboxMemory: sandboxMemoryReport(m.Memory(), sbx.DiskReport{})})
	if err != nil || !strings.Contains(string(wire), `"freeVcpus":0`) {
		t.Fatalf("state without CPU room: %s %v", wire, err)
	}
}

func TestShapedBaseVersionChangesWhenTheBootDiskChanges(t *testing.T) {
	rootfs := filepath.Join(t.TempDir(), "default.ext4")
	if err := os.WriteFile(rootfs, []byte("image with old agents"), 0o600); err != nil {
		t.Fatal(err)
	}
	var c ServeConfig
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"kernel":"/srv/vmlinux","templates":{"default":{"rootfs":%q}},
		"sandboxApi":{"shapes":{"maxVcpus":2,"maxMemMiB":2048}}}`, rootfs)), &c); err != nil {
		t.Fatal(err)
	}
	version := func(sidecar string) string {
		t.Helper()
		cfg, _ := sandboxShapesConfig(c, c.SandboxAPI, map[string]string{"default": sidecar}, nil, 8, 16384, 0, false)
		if cfg == nil {
			t.Fatal("shapes disabled")
		}
		return cfg.BaseVersions["default"]
	}
	before := version("sandbox-default:1")
	if !strings.HasPrefix(before, "sandbox-default:1 file:"+rootfs+":") {
		t.Fatalf("base version should name the image and the disk: %q", before)
	}
	if again := version("sandbox-default:1"); again != before {
		t.Fatalf("an unchanged disk changed its version: %q, then %q", before, again)
	}
	// The bootstrap installs new agents into the same image without touching its sidecar.
	if err := os.WriteFile(rootfs, []byte("image with the released agents"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(rootfs, later, later); err != nil {
		t.Fatal(err)
	}
	if after := version("sandbox-default:1"); after == before || !strings.HasPrefix(after, "sandbox-default:1 file:") {
		t.Fatalf("new agents in the disk kept the old version: %q", after)
	}
	if bare := version(""); !strings.HasPrefix(bare, "file:"+rootfs+":") {
		t.Fatalf("a disk without a sidecar: %q", bare)
	}
	// A change to what the boot runs before the snapshot (here its warm commands) rebuilds the shaped goldens too.
	settled := version("sandbox-default:1")
	tp := c.Templates["default"]
	tp.Warm = []string{"node -v"}
	c.Templates["default"] = tp
	if warmed := version("sandbox-default:1"); warmed == settled || !strings.Contains(warmed, " boot:") {
		t.Fatalf("new warm commands kept the old version: %q", warmed)
	}
}

func TestAJailedHostWithoutLocalCheckpointsServesNoShapes(t *testing.T) {
	var c ServeConfig
	if err := json.Unmarshal([]byte(`{"kernel":"/srv/vmlinux","templates":{"default":{"rootfs":"/srv/default.ext4"}},
		"sandboxApi":{"jailedCheckpoints":false,"shapes":{"maxVcpus":4,"maxMemMiB":4096}}}`), &c); err != nil {
		t.Fatal(err)
	}
	if cfg, _ := sandboxShapesConfig(c, c.SandboxAPI, nil, nil, 8, 16384, 0, true); cfg != nil {
		t.Fatalf("a jailed host without local checkpoints serves shapes: %+v", cfg)
	}
	m := sbx.New(&sbx.VMRuntime{}, sbx.Options{Max: 4}, "h1")
	if wire, _ := json.Marshal(control.Msg{Type: "hello", SandboxShapes: sandboxShapeLimits(m)}); strings.Contains(string(wire), "sandboxShapes") {
		t.Fatalf("hello: %s", wire)
	}
	// The setting binds jailed hosts only; an unjailed host keeps its local checkpoints.
	if cfg, _ := sandboxShapesConfig(c, c.SandboxAPI, nil, nil, 8, 16384, 0, false); cfg == nil {
		t.Fatal("an unjailed host should still serve shapes")
	}
}

func TestSandboxStateReportSendsShapeFreeMiBOnlyWithShapesAndCapsOnlyFreeMiBByRoom(t *testing.T) {
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 8, MemMiB: 8192}})
	shaped := sbx.New(&sbx.VMRuntime{}, sbx.Options{Budget: budget, Max: 4, Shapes: &sbx.ShapesConfig{Max: sbx.Size{VCPUs: 4, MemMiB: 4096}}}, "h1")
	wire, err := json.Marshal(control.Msg{Type: "state", SandboxMemory: sandboxMemoryReport(shaped.Memory(), sbx.DiskReport{Checked: true, RoomMiB: 3072})})
	// RoomMiB is the unshaped room: shapeFreeMiB is memory only, bounded by the largest shape, and shapeDiskMiB is the
	// manager's own (absent here: this host's disk is not checked).
	if err != nil || !strings.Contains(string(wire), `"freeMiB":3072,"shapeFreeMiB":4096,"freeVcpus"`) {
		t.Fatalf("shaped host: %s %v", wire, err)
	}
	full := sbx.New(&sbx.VMRuntime{}, sbx.Options{Budget: budget, Max: 0, Shapes: &sbx.ShapesConfig{Max: sbx.Size{VCPUs: 4, MemMiB: 4096}}}, "h1")
	wire, err = json.Marshal(control.Msg{Type: "state", SandboxMemory: sandboxMemoryReport(full.Memory(), sbx.DiskReport{})})
	if err != nil || !strings.Contains(string(wire), `"shapeFreeMiB":0,"freeVcpus":0`) {
		t.Fatalf("a host with no place must send zero shaped room, not omit it: %s %v", wire, err)
	}
	plain := sbx.New(&sbx.VMRuntime{}, sbx.Options{Budget: budget, Max: 4}, "h1")
	wire, err = json.Marshal(control.Msg{Type: "state", SandboxMemory: sandboxMemoryReport(plain.Memory(), sbx.DiskReport{})})
	if err != nil || strings.Contains(string(wire), "shapeFreeMiB") {
		t.Fatalf("a host without shapes sent shapeFreeMiB: %s %v", wire, err)
	}
}

func TestHelloNamesEachShapedBasesRootDisk(t *testing.T) {
	// "runner" is configured but no shape names it: only shaped bases are listed.
	rt := &sbx.VMRuntime{Goldens: map[string]*vm.Golden{"default": {Dir: t.TempDir()}, "runner": {Dir: t.TempDir()}}}
	m := sbx.New(rt, sbx.Options{Max: 4, DiskMiB: map[string]int{"default": 1024, "runner": 4096},
		Shapes: &sbx.ShapesConfig{Max: sbx.Size{VCPUs: 4, MemMiB: 4096}, Rootfs: map[string]string{"default": "/srv/default.ext4"}}}, "h1")
	wire, err := json.Marshal(control.Msg{Type: "hello", SandboxShapes: sandboxShapeLimits(m)})
	if err != nil || !strings.Contains(string(wire), `"sandboxShapes":{"maxVcpus":4,"maxMemMiB":4096,"baseDiskMiB":{"default":1024}}`) {
		t.Fatalf("hello: %s %v", wire, err)
	}
	// The config's own shapes spec takes no baseDiskMiB.
	b, _ := json.Marshal(SandboxShapesSpec{ShapeLimits: control.ShapeLimits{MaxVCPUs: 4, MaxMemMiB: 4096}})
	if strings.Contains(string(b), "baseDiskMiB") {
		t.Fatalf("config spec: %s", b)
	}
}

func TestApplyReadyHostCapacityRestoresRoomForIdleJailedHost(t *testing.T) {
	// Idle jailed sandbox-only host: 6 ready clones hold all 12 vCPUs and 12504 MiB, so pool.Manager leaves
	// FreeVCPUs=0. applyReadyHostCapacity restores FreeVCPUs=12 and FreeMemMiB=27600 (clamped at capMemMiB).
	sbxOnly := control.Msg{Type: "state", FreeVCPUs: 0, FreeMemMiB: 15096}
	applyReadyHostCapacity(&sbxOnly, true, 12, 27600, sbx.ReadyCapacity{
		ReadyVCPUs: 12, ReadyMemMiB: 12504,
		FreeVCPUs: 12, FreeMemMiB: 55200, // e.g. 2x MemOvercommit budget; must clamp to capMemMiB
		HasVCPUs: true, HasMem: true,
	})
	if sbxOnly.FreeVCPUs != 12 || sbxOnly.FreeMemMiB != 27600 || sbxOnly.SandboxFloorVCPUs != 0 {
		t.Fatalf("sandbox-only idle host = (%d vCPU, %d MiB, floor %d), want (12, 27600, 0)",
			sbxOnly.FreeVCPUs, sbxOnly.FreeMemMiB, sbxOnly.SandboxFloorVCPUs)
	}

	// Mixed jailed host (CI + sandboxes): CI uses 10 of 16 vCPUs, sandbox ready clones hold the other 6.
	// FreeVCPUs must stay 0 for CI placement while SandboxFloorVCPUs carries the 6 droppable sandbox vCPUs.
	mixed := control.Msg{Type: "state", FreeVCPUs: 0, FreeMemMiB: 10000}
	applyReadyHostCapacity(&mixed, false, 16, 32768, sbx.ReadyCapacity{
		ReadyVCPUs: 6, ReadyMemMiB: 6252,
		FreeVCPUs: 6, FreeMemMiB: 16252,
		HasVCPUs: true, HasMem: true,
	})
	if mixed.FreeVCPUs != 0 || mixed.SandboxFloorVCPUs != 6 || mixed.FreeMemMiB != 10000 || mixed.SandboxFloorMemMiB != 6252 {
		t.Fatalf("mixed jailed host = free(%d,%d) floor(%d,%d), want free(0,10000) floor(6,6252)",
			mixed.FreeVCPUs, mixed.FreeMemMiB, mixed.SandboxFloorVCPUs, mixed.SandboxFloorMemMiB)
	}

	// Wake CPU overcommit: signed headroom + ready clones <= 0 leaves FreeVCPUs at 0 (no overcounting).
	over := control.Msg{Type: "state", FreeVCPUs: 0, FreeMemMiB: 4096}
	applyReadyHostCapacity(&over, true, 12, 27600, sbx.ReadyCapacity{
		ReadyVCPUs: 2, FreeVCPUs: 0, HasVCPUs: true,
	})
	if over.FreeVCPUs != 0 {
		t.Fatalf("overcommitted host FreeVCPUs = %d, want 0", over.FreeVCPUs)
	}

	// Unjailed host (zero ReadyCapacity): message is untouched.
	unjailed := control.Msg{Type: "state", FreeVCPUs: 0, FreeMemMiB: 4096}
	applyReadyHostCapacity(&unjailed, true, 12, 27600, sbx.ReadyCapacity{})
	if unjailed.FreeVCPUs != 0 || unjailed.FreeMemMiB != 4096 {
		t.Fatalf("unjailed host was modified: %+v", unjailed)
	}
}

// Issue 1390: a host that checks its disk sends the disk any create could have (diskRoomMiB), so the controller holds a
// larger template's create to its own disk; one that does not check it sends none.
func TestSandboxStateReportSendsDiskRoomOnlyWhenTheDiskIsChecked(t *testing.T) {
	m := sbx.New(&sbx.VMRuntime{}, sbx.Options{Max: 4}, "h1")
	wire, err := json.Marshal(control.Msg{Type: "state", SandboxMemory: sandboxMemoryReport(m.Memory(),
		sbx.DiskReport{Checked: true, RoomMiB: 3000, RoomDiskMiB: 5000})})
	if err != nil || !strings.Contains(string(wire), `"diskRoomMiB":5000`) {
		t.Fatalf("checked disk: %s %v", wire, err)
	}
	wire, err = json.Marshal(control.Msg{Type: "state", SandboxMemory: sandboxMemoryReport(m.Memory(), sbx.DiskReport{})})
	if err != nil || strings.Contains(string(wire), "diskRoomMiB") {
		t.Fatalf("unchecked disk sent diskRoomMiB: %s %v", wire, err)
	}
}
