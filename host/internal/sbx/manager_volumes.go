package sbx

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// volumeClone is implemented by *vmClone on Linux (and mocked in unit tests) for persistent EBS volume operations.
type volumeClone interface {
	guestVolumeController
	RebindVolumesWhilePaused(ctx context.Context, bindings []vm.VolumeBinding) error
	SetCheckpointVolumeMeta(meta []vm.CheckpointVolumeMeta)
	MountVolume(ctx context.Context, slot int, mountPath string, bindPaths []string, expectedSizeBytes uint64, expectedFSUUID string) (protocol.Event, error)
	StopAndVerifyVolumeGate() error
	HasLiveVMM() bool
}

type volumeReadyChecker interface {
	VolumesReady() bool
}

type volumeTemplateChecker interface {
	TemplateSupportsVolumes(team, template string) bool
}

// SetVolumeLedger attaches the persistent host-side EBS volume ledger to m.
func (m *Manager) SetVolumeLedger(l *VolumeLedger) {
	m.mu.Lock()
	m.volumes = l
	m.mu.Unlock()
}

// OnVolumeReleased registers a callback fired whenever sandbox teardown emits generation-specific volume release acks.
func (m *Manager) OnVolumeReleased(fn func([]control.VolumeReleaseAck)) {
	m.volumeReleasesMu.Lock()
	m.onVolumeReleased = fn
	m.volumeReleasesMu.Unlock()
}

// VolumesEnabled reports whether this host has a configured VolumeLedger and volume-ready goldens (volumes-v1).
func (m *Manager) VolumesEnabled() bool {
	if m == nil || m.volumes == nil || m.volumes.attachmentCap <= 0 {
		return false
	}
	if vr, ok := m.rt.(volumeReadyChecker); ok {
		return vr.VolumesReady()
	}
	return true
}

// templateSupportsVolumes reports whether (team, template) resolves to a volumes-v1 golden on this runtime.
func (m *Manager) templateSupportsVolumes(team, template string) bool {
	if !m.VolumesEnabled() {
		return false
	}
	if tc, ok := m.rt.(volumeTemplateChecker); ok {
		return tc.TemplateSupportsVolumes(team, template)
	}
	return true
}

// cloneHasLiveVMM reports whether s currently owns a live running VMM process whose guest can answer umount RPCs.
// Paused, interrupted, local, warm, or already-exited clones return false so teardown never dials an absent guest.
// Caller holds s.mu.
func (m *Manager) cloneHasLiveVMM(s *sandbox) bool {
	if s == nil || s.paused || s.interrupted || (s.idle.state != StateActive && s.idle.state != "") {
		return false
	}
	if vc, ok := s.clone.(volumeClone); ok {
		return vc.HasLiveVMM()
	}
	return true
}

// LiveSandboxIDs returns the set of currently known live/local sandbox IDs for startup ledger reconciliation.
func (m *Manager) LiveSandboxIDs() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]bool, len(m.live))
	for id, s := range m.live {
		if s != nil {
			out[id] = true
		}
	}
	return out
}

func (m *Manager) hasVolumes(id string) bool {
	if m == nil || id == "" {
		return false
	}
	if m.volumes != nil && len(m.volumes.LocksForSandbox(id)) > 0 {
		return true
	}
	m.mu.Lock()
	s := m.live[id]
	m.mu.Unlock()
	if s == nil {
		return false
	}
	return len(s.volumes) > 0
}

// sandboxHasVolumesLocked reports whether s is backed by persistent microVM volumes. Caller holds s.mu.
func (m *Manager) sandboxHasVolumesLocked(s *sandbox) bool {
	if s == nil {
		return false
	}
	if len(s.volumes) > 0 {
		return true
	}
	return m != nil && m.volumes != nil && len(m.volumes.LocksForSandbox(s.id)) > 0
}

// VolumeAttachmentReport returns the host's StateReport.EBSAttachments snapshot (nil when volumes are disabled).
func (m *Manager) VolumeAttachmentReport() *control.EBSAttachmentReport {
	if !m.VolumesEnabled() {
		return nil
	}
	return m.volumes.Report()
}

// ReleaseIdleVolume handles controller Protocol A / B idle release requests on this host.
func (m *Manager) ReleaseIdleVolume(volumeID string, attachmentGen int64) control.VolumeReleaseAck {
	if m.volumes == nil {
		return control.VolumeReleaseAck{VolumeID: volumeID, AttachmentGen: attachmentGen, Released: false, Error: "volumes_disabled"}
	}
	return m.volumes.ReleaseIdleVolume(volumeID, attachmentGen)
}

// ReleasePausedVolume handles controller source-first paused evacuation on a draining host.
// Fails closed whenever the sandbox is absent/unknown while its lock is still held, disarms the unexpected-exit
// watcher before stopping the paused VMM so multi-volume evacuations do not interrupt sibling paused locks, and
// runs the pre-slot-reuse volume gate even when s.gone is set.
func (m *Manager) ReleasePausedVolume(volumeID string, attachmentGen int64) control.VolumeReleaseAck {
	if m.volumes == nil {
		return control.VolumeReleaseAck{VolumeID: volumeID, AttachmentGen: attachmentGen, Released: false, Error: "volumes_disabled"}
	}
	return m.volumes.ReleasePausedVolume(volumeID, attachmentGen, func(sandboxID string) error {
		m.mu.Lock()
		s := m.live[sandboxID]
		ending := m.endingID[sandboxID] != nil
		m.mu.Unlock()
		if ending {
			return fmt.Errorf("sandbox %s teardown is already in flight", sandboxID)
		}
		if s == nil {
			// ReleasePausedVolume only invokes stopPaused while VolumeLedger still holds a paused lock for sandboxID;
			// absence from m.live means we cannot prove VMM exit/unlink on this host.
			return fmt.Errorf("sandbox %s is absent from live sandboxes while volume lock is held; refusing blind paused release", sandboxID)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.gone && !s.paused && !s.interrupted && s.idle.state != StateLocal && s.idle.state != StateWarm {
			return fmt.Errorf("sandbox %s is not paused", sandboxID)
		}
		// Disarm watchVM before intentional VMM teardown so an intentional paused-evacuation stop never triggers
		// rollbackToCheckpoint / MarkInterrupted on remaining sibling paused volume locks.
		s.idle.ch = nil
		if vc, ok := s.clone.(volumeClone); ok {
			if err := vc.StopAndVerifyVolumeGate(); err != nil {
				return err
			}
		} else if s.clone != nil {
			if err := s.clone.Destroy(); err != nil {
				return err
			}
		}
		if !s.vmDropped {
			s.vmEpoch++
			m.unbindSecretProxy(s.id)
			if m.o.Budget != nil {
				m.dropVM(s)
			}
		}
		return nil
	})
}

// FormatBlankVolume runs idempotent host-side ext4 formatting for blank-pool or unformatted non-pool volumes.
func (m *Manager) FormatBlankVolume(ctx context.Context, volumeID, ec2Device string, sizeBytes uint64, expectedFSUUID, formatToken string, attachmentGen int64) (jail.FormatResult, error) {
	if m.volumes == nil {
		return jail.FormatResult{}, errors.New("volumes_disabled")
	}
	return FormatBlankVolume(ctx, m.volumes, volumeID, ec2Device, sizeBytes, expectedFSUUID, formatToken, attachmentGen)
}

// PeekVolumeReleases returns a copy of cached volume release acks emitted when sandboxID ended without clearing them,
// so a failed control-plane send never loses generation-specific release proof on subsequent stop retries.
func (m *Manager) PeekVolumeReleases(sandboxID string) []control.VolumeReleaseAck {
	m.volumeReleasesMu.Lock()
	defer m.volumeReleasesMu.Unlock()
	if m.volumeReleases == nil {
		return nil
	}
	acks := m.volumeReleases[sandboxID]
	if len(acks) == 0 {
		return nil
	}
	return append([]control.VolumeReleaseAck(nil), acks...)
}

// ClearVolumeReleases removes cached volume release acks for sandboxID once the controller-bound send has succeeded,
// only if the cached slice still matches what was delivered.
func (m *Manager) ClearVolumeReleases(sandboxID string, delivered []control.VolumeReleaseAck) {
	m.volumeReleasesMu.Lock()
	defer m.volumeReleasesMu.Unlock()
	if m.volumeReleases == nil {
		return
	}
	cur := m.volumeReleases[sandboxID]
	if len(cur) != len(delivered) {
		return
	}
	for i := range cur {
		if cur[i] != delivered[i] {
			return
		}
	}
	delete(m.volumeReleases, sandboxID)
}

// TakeVolumeReleases returns and clears cached volume release acks emitted when sandboxID ended.
func (m *Manager) TakeVolumeReleases(sandboxID string) []control.VolumeReleaseAck {
	m.volumeReleasesMu.Lock()
	defer m.volumeReleasesMu.Unlock()
	if m.volumeReleases == nil {
		return nil
	}
	acks := m.volumeReleases[sandboxID]
	delete(m.volumeReleases, sandboxID)
	return acks
}

func (m *Manager) recordVolumeReleases(sandboxID string, acks []control.VolumeReleaseAck) {
	if len(acks) == 0 {
		return
	}
	m.volumeReleasesMu.Lock()
	if m.volumeReleases == nil {
		m.volumeReleases = map[string][]control.VolumeReleaseAck{}
	}
	m.volumeReleases[sandboxID] = append([]control.VolumeReleaseAck(nil), acks...)
	cb := m.onVolumeReleased
	m.volumeReleasesMu.Unlock()
	if cb != nil {
		cb(acks)
	}
}

func (m *Manager) releaseFailedCreateVolumes(c Clone, sandboxID string, bound bool, causeErr error) {
	if m.volumes == nil {
		return
	}
	identityMismatch := errors.Is(causeErr, jail.ErrDeviceIdentityMismatch)
	if !bound {
		if identityMismatch {
			acks := m.volumes.ReleaseSandboxVolumes(sandboxID, false, "create_device_identity_mismatch: "+causeErr.Error())
			m.recordVolumeReleases(sandboxID, acks)
			return
		}
		m.volumes.ReleaseSandboxVolumes(sandboxID, true, "")
		return
	}
	gateOK := true
	reason := ""
	if identityMismatch {
		gateOK = false
		reason = "create_device_identity_mismatch: " + causeErr.Error()
	}
	if vc, ok := c.(volumeClone); ok {
		if err := vc.StopAndVerifyVolumeGate(); err != nil {
			gateOK = false
			if reason != "" {
				reason += "; "
			}
			reason += "create_rollback_gate: " + err.Error()
		}
	}
	acks := m.volumes.ReleaseSandboxVolumes(sandboxID, gateOK, reason)
	m.recordVolumeReleases(sandboxID, acks)
}

func (m *Manager) teardownVolumeCloneLocked(ctx context.Context, s *sandbox, vmmRunning bool) {
	if m.volumes == nil {
		_ = s.clone.Destroy()
		return
	}
	var guest guestVolumeController
	var stopGate func() error
	if vc, ok := s.clone.(volumeClone); ok {
		guest = vc
		stopGate = vc.StopAndVerifyVolumeGate
	} else {
		stopGate = func() error {
			_ = s.clone.Destroy()
			return nil
		}
	}
	acks := TeardownSandboxVolumes(ctx, m.volumes, VolumeTeardownParams{
		SandboxID:      s.id,
		VMMRunning:     vmmRunning,
		Guest:          guest,
		StopAndWaitVMM: stopGate,
	})
	m.recordVolumeReleases(s.id, acks)
}

// interruptVolumeSandboxLocked terminates the VMM of a volume-backed sandbox after an ambiguous freeze/thaw/rollback
// or post-commit resume failure and persists interrupted state while retaining exclusive volume ownership (never
// releasing to Idle). Quarantines volumes whenever teardown fails OR causeErr indicates a device identity mismatch.
// Drops reserved VM capacity whenever !s.vmDropped (even if s.idle.state is still StateLocal). Caller holds s.mu.
func (m *Manager) interruptVolumeSandboxLocked(s *sandbox, reason string, causeErr error) {
	if s == nil {
		return
	}
	s.vmEpoch++
	s.idle.ch = nil
	m.unbindSecretProxy(s.id)
	var gateErr error
	if vc, ok := s.clone.(volumeClone); ok {
		gateErr = vc.StopAndVerifyVolumeGate()
	} else if s.clone != nil {
		gateErr = s.clone.Destroy()
	}
	if m.volumes != nil {
		quarantineWhy := ""
		if errors.Is(causeErr, jail.ErrDeviceIdentityMismatch) {
			quarantineWhy = "device_identity_mismatch: " + causeErr.Error()
		}
		if gateErr != nil {
			if quarantineWhy != "" {
				quarantineWhy += "; "
			}
			quarantineWhy += "interrupt_vmm_gate: " + gateErr.Error()
		}
		if quarantineWhy != "" {
			for _, lk := range m.volumes.LocksForSandbox(s.id) {
				if qerr := m.volumes.QuarantineVolume(lk.VolumeID, quarantineWhy); qerr != nil {
					log.Printf("error: sandbox %s: quarantine volume %s: %v", s.id, lk.VolumeID, qerr)
				}
			}
		}
		if merr := m.volumes.MarkInterrupted(s.id, reason); merr != nil {
			log.Printf("error: sandbox %s: persist interrupted volume state: %v", s.id, merr)
			for _, lk := range m.volumes.LocksForSandbox(s.id) {
				if qerr := m.volumes.QuarantineVolume(lk.VolumeID, "mark_interrupted_failed: "+merr.Error()); qerr != nil {
					log.Printf("error: sandbox %s: quarantine volume %s after mark_interrupted failure: %v", s.id, lk.VolumeID, qerr)
				}
			}
		}
		s.volumes = m.volumes.CheckpointMetaForSandbox(s.id)
	}
	if !s.vmDropped {
		m.dropVM(s)
	}
	s.paused = false
	s.leasePaused = false
	s.leasePausedLocal = false
	s.interrupted = true
	s.interruptedAt = m.clock()
	s.interruptedReason = reason
	s.movableMem.Store(0)
	m.saveRecord(s)
}

// pauseVMWithVolumeFreezeLocked freezes all attached volumes (if any), commits checkpoint volume metadata, pauses the
// VM, and durably marks the volumes paused in VolumeLedger. On ambiguous freeze/thaw/persistence failure, kills the
// VMM and marks the sandbox interrupted while preserving exclusive volume ownership. Caller holds s.mu.
func (m *Manager) pauseVMWithVolumeFreezeLocked(ctx context.Context, s *sandbox) error {
	if !m.sandboxHasVolumesLocked(s) {
		return s.clone.Pause(ctx)
	}
	if m.volumes == nil {
		return errors.New("volumes_disabled")
	}
	vc, ok := s.clone.(volumeClone)
	if !ok {
		return errors.New("clone does not support microvm volume freeze")
	}
	if err := FreezeSandboxVolumes(ctx, m.volumes, s.id, vc, 5*time.Second); err != nil {
		if errors.Is(err, ErrAmbiguousFreezeKillVMM) {
			m.interruptVolumeSandboxLocked(s, "ambiguous_freeze: "+err.Error(), err)
		}
		return err
	}
	meta := m.volumes.CheckpointMetaForSandbox(s.id)
	s.volumes = meta
	vc.SetCheckpointVolumeMeta(meta)
	if err := s.clone.Pause(ctx); err != nil {
		if terr := ThawSandboxVolumes(ctx, m.volumes, s.id, vc); terr != nil {
			m.interruptVolumeSandboxLocked(s, "pause_unwind_thaw_failed: "+terr.Error(), terr)
		} else {
			s.volumes = m.volumes.CheckpointMetaForSandbox(s.id)
		}
		return err
	}
	if err := m.volumes.MarkPaused(s.id); err != nil {
		m.interruptVolumeSandboxLocked(s, "mark_paused_persist_failed: "+err.Error(), err)
		return err
	}
	meta = m.volumes.CheckpointMetaForSandbox(s.id)
	s.volumes = meta
	vc.SetCheckpointVolumeMeta(meta)
	return nil
}

// bindCreateVolumes binds verified EBS block devices into a paused clone BEFORE Activate resumes vCPUs.
func (m *Manager) bindCreateVolumes(ctx context.Context, c Clone, specs []VolumeSpec) error {
	if len(specs) == 0 {
		return nil
	}
	vc, ok := c.(volumeClone)
	if !ok {
		return errors.New("clone does not support microvm volume binding")
	}
	bindings := make([]vm.VolumeBinding, 0, len(specs))
	for slot, v := range specs {
		devName, _, err := jail.WaitForEBSDevice(ctx, v.VolumeID, 20*time.Millisecond)
		if err != nil {
			return fmt.Errorf("wait for volume %s device: %w", v.VolumeID, err)
		}
		bindings = append(bindings, vm.VolumeBinding{
			Slot:        slot,
			VolumeID:    v.VolumeID,
			HostDevName: devName,
			SizeBytes:   uint64(v.SizeGb) << 30,
		})
	}
	if err := vc.RebindVolumesWhilePaused(ctx, bindings); err != nil {
		for _, v := range specs {
			if errors.Is(err, jail.ErrDeviceIdentityMismatch) {
				m.volumes.QuarantineVolume(v.VolumeID, err.Error())
			}
		}
		return err
	}
	return nil
}

// mountCreateVolumes asks odr-guest to verify capacity/writeback/UUID and mount each bound volume after Activate.
// Never falls back to ExpectedFSUUID: only committed formatted volumes with FSUUID may be mounted.
func (m *Manager) mountCreateVolumes(ctx context.Context, c Clone, specs []VolumeSpec) ([]MountedVolumeAck, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	vc, ok := c.(volumeClone)
	if !ok {
		return nil, errors.New("clone does not support microvm volume mount")
	}
	acks := make([]MountedVolumeAck, 0, len(specs))
	for slot, v := range specs {
		if v.FSUUID == "" {
			return nil, fmt.Errorf("%w: volume %s missing committed fsUuid", ErrVolumeUnformatted, v.VolumeID)
		}
		ev, err := vc.MountVolume(ctx, slot, v.MountPath, v.BindPaths, uint64(v.SizeGb)<<30, v.FSUUID)
		if err != nil {
			return nil, fmt.Errorf("mount volume %s at %s: %w", v.VolumeID, v.MountPath, err)
		}
		acks = append(acks, MountedVolumeAck{
			VolumeID:      v.VolumeID,
			Slot:          slot,
			AttachmentGen: v.AttachmentGen,
			ContentGen:    v.ContentGen,
			FSUUID:        ev.FSUUID,
		})
	}
	return acks, nil
}

// ResumeWithAuth enforces Global Coordinator's single-use ResumeAuth (two-phase validate before admission/binding,
// durable host-side nonce fsync immediately before vCPU resume, and post-resume FITHAW under s.mu).
func (m *Manager) ResumeWithAuth(ctx context.Context, o Owner, id string, ttl time.Duration, extendOnly bool, auth *ResumeAuth) (int64, *time.Time, time.Duration, bool, Woke, time.Duration, bool, error) {
	return m.resumeForTimedWithAuth(ctx, o, id, ttl, extendOnly, auth)
}
