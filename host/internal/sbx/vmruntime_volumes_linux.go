//go:build linux

package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// VolumesReady reports whether this runtime is jailed, was configured with volume placeholder slots, and every
// configured sandbox template golden (VolumeTemplates, or all configured Goldens when VolumeTemplates is unset) was
// built with the volumes-v1 layout (vols/vol0..vol3 + run/v.sock). CI runner goldens on mixed hosts are excluded.
func (r *VMRuntime) VolumesReady() bool {
	if r == nil || r.Isolation == nil || r.Isolation.Host == nil || r.VolumeSlots <= 0 || len(r.Goldens) == 0 {
		return false
	}
	if len(r.VolumeTemplates) > 0 {
		for name := range r.VolumeTemplates {
			g := r.Goldens[name]
			if g == nil || !vm.HasVolumeLayout(g.Dir) {
				return false
			}
		}
		return true
	}
	for _, g := range r.Goldens {
		if g == nil || !vm.HasVolumeLayout(g.Dir) {
			return false
		}
	}
	return true
}

// TemplateSupportsVolumes reports whether the specific golden snapshot that would serve (team, template) was built
// with the volumes-v1 layout (preventing legacy team goldens from reaching volume binding without volume slots).
func (r *VMRuntime) TemplateSupportsVolumes(team, template string) bool {
	if r == nil || r.Isolation == nil || r.Isolation.Host == nil || r.VolumeSlots <= 0 {
		return false
	}
	g := r.goldenFor(team, template)
	return g != nil && vm.HasVolumeLayout(g.Dir)
}

func (c *vmClone) RebindVolumesWhilePaused(ctx context.Context, bindings []vm.VolumeBinding) error {
	in := c.instance()
	if in == nil {
		return fmt.Errorf("rebind volumes: no VM instance")
	}
	return in.RebindVolumesWhilePaused(ctx, bindings)
}

func (c *vmClone) SetCheckpointVolumeMeta(meta []vm.CheckpointVolumeMeta) {
	cp := append([]vm.CheckpointVolumeMeta(nil), meta...)
	c.mmu.Lock()
	c.expectedVolumes = cp
	in := c.in
	c.mmu.Unlock()
	if in != nil {
		in.SetCheckpointVolumeMeta(cp)
	}
}

func (c *vmClone) MountVolume(ctx context.Context, slot int, mountPath string, bindPaths []string, expectedSizeBytes uint64, expectedFSUUID string) (protocol.Event, error) {
	in := c.instance()
	if in == nil {
		return protocol.Event{}, fmt.Errorf("mount volume: no VM instance")
	}
	return in.MountVolume(ctx, slot, mountPath, bindPaths, expectedSizeBytes, expectedFSUUID)
}

func (c *vmClone) UmountVolume(ctx context.Context, slot int) (protocol.Event, error) {
	in := c.instance()
	if in == nil {
		return protocol.Event{}, fmt.Errorf("umount volume: no VM instance")
	}
	return in.UmountVolume(ctx, slot)
}

func (c *vmClone) FreezeVolume(ctx context.Context, slot int, freezeOpID uint64) (protocol.Event, error) {
	in := c.instance()
	if in == nil {
		return protocol.Event{}, fmt.Errorf("freeze volume: no VM instance")
	}
	return in.FreezeVolume(ctx, slot, freezeOpID)
}

func (c *vmClone) ThawVolume(ctx context.Context, slot int, freezeOpID uint64) (protocol.Event, error) {
	in := c.instance()
	if in == nil {
		return protocol.Event{}, fmt.Errorf("thaw volume: no VM instance")
	}
	return in.ThawVolume(ctx, slot, freezeOpID)
}

// StopAndVerifyVolumeGate terminates the VMM, waits for actual VMM exit, and returns the authoritative pre-slot-reuse
// teardown gate result (empty cgroup + unlinked vols/vol0..vol3) recorded inside Instance.Destroy() before Jail.Release().
func (c *vmClone) StopAndVerifyVolumeGate() error {
	if c == nil {
		return nil
	}
	destroyErr := c.Destroy()
	if gone := c.Gone(); gone != nil {
		select {
		case <-gone:
		case <-time.After(10 * time.Second):
			return fmt.Errorf("timed out waiting for VMM exit and empty cgroup")
		}
	}
	c.mmu.Lock()
	gateErr := c.volumeGateErr
	gateFn := c.volumeGateFn
	c.mmu.Unlock()
	if gateErr == nil && gateFn != nil {
		gateErr = gateFn()
	}
	if gateErr != nil {
		return gateErr
	}
	return destroyErr
}

func (c *vmClone) HasLiveVMM() bool {
	in := c.instance()
	if in == nil || in.Proc == nil {
		return false
	}
	select {
	case <-in.Proc.Exited():
		return false
	default:
		return true
	}
}

func (c *vmClone) recordFailedWake(err error) {
	if err == nil {
		return
	}
	var le *vm.LingeringError
	if !errors.As(err, &le) {
		return
	}
	c.mmu.Lock()
	if le.Gone() != nil {
		c.gone = le.Gone()
	}
	if le.VolumeGateErr != nil {
		c.volumeGateErr = le.VolumeGateErr
	}
	c.volumeGateFn = le.GetVolumeGateErr
	c.mmu.Unlock()
}

// resolveCheckpointVolumeBindings reads CheckpointVolumesFile from a local/kept checkpoint directory, verifies an
// exact match against the authorized sandbox record's expectedVolumes (failing closed if missing, empty, or
// mismatched), and resolves each frozen volume's live host NVMe device name before WakePaused/Launch maps the block
// devices into the new jail.
func resolveCheckpointVolumeBindings(ctx context.Context, ckptDir string, expected []vm.CheckpointVolumeMeta) ([]vm.VolumeBinding, error) {
	if ckptDir == "" {
		if len(expected) > 0 {
			return nil, fmt.Errorf("checkpoint directory missing for %d expected volume(s)", len(expected))
		}
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Join(ckptDir, vm.CheckpointVolumesFile))
	if errors.Is(err, os.ErrNotExist) {
		if len(expected) > 0 {
			return nil, fmt.Errorf("checkpoint %s missing %s for %d authorized volume(s)", ckptDir, vm.CheckpointVolumesFile, len(expected))
		}
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read checkpoint volumes: %w", err)
	}
	var meta []vm.CheckpointVolumeMeta
	if err := json.Unmarshal(b, &meta); err != nil {
		return nil, fmt.Errorf("parse checkpoint volumes: %w", err)
	}
	if len(meta) != len(expected) {
		return nil, fmt.Errorf("checkpoint %s lists %d volume(s), authorized sandbox expects %d", ckptDir, len(meta), len(expected))
	}
	if len(meta) == 0 {
		return nil, nil
	}
	expBySlot := make(map[int]vm.CheckpointVolumeMeta, len(expected))
	for _, ev := range expected {
		expBySlot[ev.Slot] = ev
	}
	seenSlot := map[int]bool{}
	seenVol := map[string]bool{}
	bindings := make([]vm.VolumeBinding, 0, len(meta))
	for _, v := range meta {
		if v.VolumeID == "" || v.SizeGb <= 0 || !v.Frozen || v.Slot < 0 || v.Slot >= jail.MaxVolumeSlots {
			return nil, fmt.Errorf("checkpoint volume slot %d has invalid metadata", v.Slot)
		}
		if seenSlot[v.Slot] || seenVol[v.VolumeID] {
			return nil, fmt.Errorf("checkpoint volume slot %d / %s duplicated", v.Slot, v.VolumeID)
		}
		seenSlot[v.Slot] = true
		seenVol[v.VolumeID] = true
		ev, ok := expBySlot[v.Slot]
		if !ok || !checkpointVolumeMetaMatch(ev, v) {
			return nil, fmt.Errorf("checkpoint volume %s (slot %d) does not match authorized sandbox volume metadata", v.VolumeID, v.Slot)
		}
		devName, _, err := jail.WaitForEBSDevice(ctx, v.VolumeID, 20*time.Millisecond)
		if err != nil {
			return nil, fmt.Errorf("resolve checkpoint volume %s host device: %w", v.VolumeID, err)
		}
		bindings = append(bindings, vm.VolumeBinding{
			Slot:        v.Slot,
			VolumeID:    v.VolumeID,
			HostDevName: devName,
			SizeBytes:   uint64(v.SizeGb) << 30,
		})
	}
	return bindings, nil
}
