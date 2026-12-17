//go:build linux

package vm

import (
	"context"
	"fmt"
	"strconv"

	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/jail"
)

// prepareVolumesBeforeLoad populates all vols/vol0..vol<slots-1> paths inside the immutable jail vols/ directory
// BEFORE Firecracker executes LoadSnapshot: bound EBS devices for requested slots, 4 KiB sparse placeholders for
// unused slots.
func (in *Instance) prepareVolumesBeforeLoad(o RestoreOptions, slots int) error {
	if slots <= 0 || in.Jail == nil {
		return nil
	}
	if slots > jail.MaxVolumeSlots {
		return fmt.Errorf("volume slots %d exceeds max %d", slots, jail.MaxVolumeSlots)
	}
	bySlot := make(map[int]VolumeBinding, len(o.Volumes))
	for _, vb := range o.Volumes {
		if vb.Slot < 0 || vb.Slot >= slots {
			return fmt.Errorf("volume %s slot %d out of range [0,%d)", vb.VolumeID, vb.Slot, slots)
		}
		if _, dup := bySlot[vb.Slot]; dup {
			return fmt.Errorf("duplicate volume binding for slot %d", vb.Slot)
		}
		bySlot[vb.Slot] = vb
	}
	in.volumeSlots = slots
	in.boundVolumes = make(map[int]jail.BoundVolumeDevice, len(bySlot))
	for slot := 0; slot < slots; slot++ {
		if vb, ok := bySlot[slot]; ok {
			bound, err := in.Jail.BindVolumeDevice(slot, vb.HostDevName, vb.VolumeID, vb.SizeBytes)
			if err != nil {
				in.UnlinkAllVolumes()
				return err
			}
			in.boundVolumes[slot] = bound
		} else {
			if _, err := in.Jail.PlaceVolumePlaceholder(slot); err != nil {
				in.UnlinkAllVolumes()
				return err
			}
		}
	}
	return nil
}

// VerifyVolumesBeforeResume confirms AFTER LoadSnapshot or PATCH /drives/vol<i> (and BEFORE resuming vCPUs) that:
//  1. Every expected volume drive vol0..vol<slots-1> is configured with cache_type == "Writeback" and the expected
//     backing path and rate limiter directly from GET /vm/config (bypassing any cached drive-limit confirmation).
//  2. The VMM process holds an open block fd matching each bound volume's exact (major, minor) and the host device's
//     serial, size, and kernel BLKGETDISKSEQ have not drifted.
func (in *Instance) VerifyVolumesBeforeResume(ctx context.Context) error {
	if in == nil || in.volumeSlots <= 0 {
		return nil
	}
	if in.Proc == nil {
		return fmt.Errorf("verify volumes: VMM process not running")
	}
	expected := make([]fc.DriveExpectation, 0, in.volumeSlots)
	for slot := 0; slot < in.volumeSlots; slot++ {
		name := "vol" + strconv.Itoa(slot)
		expected = append(expected, fc.DriveExpectation{
			ID:         name,
			PathOnHost: "vols/" + name,
			CacheType:  "Writeback",
		})
	}
	var limit fc.DriveLimit
	if in.iso != nil {
		limit = in.iso.DriveLimit
	}
	// Always read live /vm/config and invalidate any cached drive-limit confirmation so newly bound/rebound drives
	// are verified end-to-end before vCPUs run.
	in.driveLimitMu.Lock()
	in.driveLimitConfirmed = fc.DriveLimit{}
	in.driveLimitMu.Unlock()
	if err := in.Proc.VerifyDrives(ctx, expected, limit); err != nil {
		return fmt.Errorf("verify volume drives: %w", err)
	}
	if limit != (fc.DriveLimit{}) {
		in.driveLimitMu.Lock()
		in.driveLimitConfirmed = limit
		in.driveLimitMu.Unlock()
	}
	if len(in.boundVolumes) > 0 {
		if in.Proc.Cmd == nil || in.Proc.Cmd.Process == nil || in.Proc.Cmd.Process.Pid <= 0 {
			return fmt.Errorf("verify bound volumes: VMM has no valid PID to verify open block descriptors")
		}
		pid := in.Proc.Cmd.Process.Pid
		for _, bound := range in.boundVolumes {
			if err := jail.VerifyVMMBoundVolume(pid, bound); err != nil {
				return fmt.Errorf("verify bound volume %s (slot %d): %w", bound.VolumeID, bound.Slot, err)
			}
		}
	}
	return nil
}

// RebindVolumesWhilePaused binds real EBS block devices into a paused ready-clone VMM, issues PATCH /drives/vol<i>,
// and runs full VerifyVolumesBeforeResume (including /vm/config + DriveLimit + /proc/<pid>/fd + BLKGETDISKSEQ)
// before the caller resumes vCPUs.
func (in *Instance) RebindVolumesWhilePaused(ctx context.Context, bindings []VolumeBinding) error {
	if in == nil || in.Jail == nil || in.Proc == nil {
		return fmt.Errorf("rebind volumes: VM not initialized")
	}
	if in.volumeSlots <= 0 {
		return fmt.Errorf("rebind volumes: VM golden does not support volumes-v1 layout")
	}
	if in.boundVolumes == nil {
		in.boundVolumes = map[int]jail.BoundVolumeDevice{}
	}
	for _, vb := range bindings {
		bound, err := in.Jail.BindVolumeDevice(vb.Slot, vb.HostDevName, vb.VolumeID, vb.SizeBytes)
		if err != nil {
			in.UnlinkAllVolumes()
			return err
		}
		driveID := "vol" + strconv.Itoa(vb.Slot)
		if err := in.Proc.PatchDrive(ctx, driveID, "vols/"+driveID); err != nil {
			in.UnlinkAllVolumes()
			return fmt.Errorf("patch drive %s: %w", driveID, err)
		}
		in.boundVolumes[vb.Slot] = bound
	}
	if err := in.VerifyVolumesBeforeResume(ctx); err != nil {
		in.UnlinkAllVolumes()
		return err
	}
	return nil
}

// UnlinkAllVolumes removes vols/vol0..vol<slots-1> from the jail. Called as part of the teardown release gate after
// VMM exit and empty-cgroup verification, or on bind failure.
func (in *Instance) UnlinkAllVolumes() error {
	if in == nil || in.Jail == nil || in.volumeSlots <= 0 {
		return nil
	}
	var firstErr error
	for slot := 0; slot < in.volumeSlots; slot++ {
		if err := in.Jail.UnlinkVolumeDevice(slot); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	in.boundVolumes = nil
	return firstErr
}
