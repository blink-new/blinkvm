//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

func checkSandboxShapes(spec *SandboxShapesSpec) error {
	if spec == nil {
		return nil
	}
	size := sbx.Size{VCPUs: spec.MaxVCPUs, MemMiB: spec.MaxMemMiB}
	if !size.ValidShape() || spec.MaxGoldens < 0 || spec.MaxGoldensPerTeam < 0 {
		return fmt.Errorf("sandboxApi.shapes: maxVcpus must be 1, 2, 4 or 8, maxMemMiB a multiple of 256 from 512 to 16384, and maxGoldens and maxGoldensPerTeam nonnegative")
	}
	return nil
}

func sandboxShapesConfig(c ServeConfig, a *SandboxAPIConfig, versions map[string]string, budget *capacity.Budget, capCPU, capMem, sandboxMemCap int, jailed bool) (*sbx.ShapesConfig, map[string]vm.GoldenOptions) {
	spec := a.Shapes
	if spec == nil {
		return nil, nil
	}
	// A shaped sandbox keeps its state only in local checkpoints: a jailed host that writes none
	// (sandboxApi.jailedCheckpoints false) would lose it at a planned restart, so it serves no shapes.
	if !jailedCheckpointsAllowed(c, jailed) {
		log.Printf("sandbox API: shapes are off: this jailed host keeps no local checkpoints " +
			"(sandboxApi.jailedCheckpoints is false), and a shaped sandbox keeps its state only in them")
		return nil, nil
	}
	if budget != nil {
		cap, floor := budget.Cap(), budget.Floor(capacity.ClassCI)
		capCPU, capMem = min(capCPU, cap.VCPUs-floor.VCPUs), min(capMem, cap.MemMiB-floor.MemMiB)
	}
	if sandboxMemCap > 0 {
		capMem = min(capMem, sandboxMemCap)
	}
	cpu := spec.MaxVCPUs
	for cpu > capCPU && cpu > 0 {
		cpu /= 2
	}
	mem := spec.MaxMemMiB
	for mem >= 512 && mem+mem/100+16 > capMem {
		mem -= 256
	}
	size := sbx.Size{VCPUs: cpu, MemMiB: mem}
	if !size.ValidShape() {
		return nil, nil
	}
	cfg := &sbx.ShapesConfig{Max: size, MaxGoldens: spec.MaxGoldens, MaxGoldensPerTeam: spec.MaxGoldensPerTeam, Rootfs: map[string]string{}, BaseVersions: map[string]string{}}
	if team := a.TeamTemplates; team != nil && team.WaitSeconds > 0 {
		cfg.Wait = time.Duration(team.WaitSeconds) * time.Second
	}
	bases := make(map[string]vm.GoldenOptions, len(c.Templates))
	for name, tp := range c.Templates {
		o := templateGoldenOptions(c, name, tp)
		cfg.Rootfs[name] = tp.Rootfs
		cfg.BaseVersions[name] = baseVersion(versions[name], tp.Rootfs) + " boot:" + bootCommandsKey(o)
		bases[name] = o
	}
	return cfg, bases
}

// baseVersion names the disk a configured base's shaped goldens boot: its image version (the .version sidecar) and the
// file itself. host-bootstrap.sh installs the released guest agents into the disk without touching the sidecar, so
// the file's size and modification time tell a golden made before new agents from one made after.
func baseVersion(sidecar, rootfs string) string {
	st, err := os.Stat(rootfs)
	if err != nil {
		return sidecar
	}
	file := fmt.Sprintf("file:%s:%d:%d", rootfs, st.Size(), st.ModTime().UnixNano())
	if sidecar == "" {
		return file // a manually configured image may have no sidecar
	}
	return sidecar + " " + file
}

// bootCommandsKey names what a golden's boot runs in the guest before its snapshot (its init, warm, working-set
// commands, and thin-provisioned rootfs expansion target when set), so a change to them rebuilds the base's shaped
// goldens as it does its own golden.
func bootCommandsKey(o vm.GoldenOptions) string {
	b, _ := json.Marshal(struct {
		Init              string
		Warm              []string
		WorkingSet        []string
		RootfsTargetBytes int64 `json:",omitempty"`
	}{o.Init, o.Warm, o.WorkingSet, o.RootfsTargetBytes})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

func sandboxShapeLimits(m *sbx.Manager) *control.SandboxShapes {
	if m == nil {
		return nil
	}
	s := m.ShapeLimits()
	if s.VCPUs == 0 {
		return nil
	}
	return &control.SandboxShapes{ShapeLimits: control.ShapeLimits{MaxVCPUs: s.VCPUs, MaxMemMiB: s.MemMiB},
		BaseDiskMiB: m.ShapeBaseDiskMiB()}
}

func sandboxMemoryReport(mem sbx.MemoryReport, disk sbx.DiskReport) *control.SandboxMemory {
	free := mem.FreeMiB
	var diskRoom *int
	if disk.Checked {
		free = min(free, disk.RoomMiB)
		diskRoom = &disk.RoomDiskMiB
	}
	// Shaped figures are the manager's own: ShapeDiskMiB counts the disk a shaped create may reclaim, which RoomMiB
	// leaves out as an unshaped create may not reclaim it.
	return &control.SandboxMemory{CapMiB: mem.CapMiB, CommittedMiB: mem.CommittedMiB,
		WarmMiB: mem.WarmMiB, Local: mem.Local, Kills: mem.Kills, FreeMiB: free, DiskRoomMiB: diskRoom, ShapeFreeMiB: mem.ShapeFreeMiB,
		ShapeDiskMiB: mem.ShapeDiskMiB, FreeVCPUs: mem.FreeVCPUs,
		ActiveVCPUs: mem.ActiveVCPUs, PhysicalCores: mem.PhysicalCores,
		Lingering: mem.Lingering, SlotsHeld: vm.SlotsHeld(), FencedSlots: vm.FencedSlots(),
		WakesOverVcpuCap: mem.WakesOverVcpuCap, UnmovablePaused: mem.UnmovablePaused}
}

// applyReadyHostCapacity adds back idle ready clones that a sandbox create on a jailed host can drop
// (canDropReady(startCreate)) to the host-level capacity fields on a state message. On a sandbox-only host (no CI
// jobs), the reclaimed vCPUs and memory go into FreeVCPUs and FreeMemMiB (capped by the host's reported caps). On a
// mixed host (CI + sandboxes), FreeVCPUs and FreeMemMiB keep CI's strict headroom (CI jobs do not drop sandbox ready
// clones) and the reclaimable sandbox vCPUs go into SandboxFloorVCPUs so hostSandboxRoom and hostBusyShare count them
// without exposing them to CI placement.
func applyReadyHostCapacity(m *control.Msg, sandboxOnly bool, capVCPUs, capMemMiB int, rc sbx.ReadyCapacity) {
	if sandboxOnly {
		if rc.HasVCPUs && rc.ReadyVCPUs > 0 {
			v := rc.FreeVCPUs
			if capVCPUs > 0 {
				v = min(v, capVCPUs)
			}
			if v > m.FreeVCPUs {
				m.FreeVCPUs = v
			}
		}
		if rc.HasMem && rc.ReadyMemMiB > 0 {
			mem := rc.FreeMemMiB
			if capMemMiB > 0 {
				mem = min(mem, capMemMiB)
			}
			if mem > m.FreeMemMiB {
				m.FreeMemMiB = mem
			}
		}
		return
	}
	if rc.HasVCPUs && rc.ReadyVCPUs > 0 {
		v := rc.FreeVCPUs
		if capVCPUs > 0 {
			v = min(v, capVCPUs)
		}
		if extra := v - m.FreeVCPUs; extra > m.SandboxFloorVCPUs {
			m.SandboxFloorVCPUs = extra
		}
	}
	if rc.HasMem && rc.ReadyMemMiB > 0 {
		mem := rc.FreeMemMiB
		if capMemMiB > 0 {
			mem = min(mem, capMemMiB)
		}
		if extra := mem - m.FreeMemMiB; extra > m.SandboxFloorMemMiB {
			m.SandboxFloorMemMiB = extra
		}
	}
}
