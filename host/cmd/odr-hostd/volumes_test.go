package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

func TestStopAndAckAndVolumeReleasedWireSerialization(t *testing.T) {
	// End-to-end production path: real sbx.Manager + VolumeLedger + adopted paused volume-backed sandbox ->
	// 1. EvictPausedByID must refuse to evict the volume-backed sandbox.
	// 2. stopAndAck(mgr, ...) must route through endMoved -> teardownVolumeCloneLocked and emit VolumeReleases on "stopped".
	bucket := newAESBucket(t)
	mgr, _, _, _ := makeTestHost(t, "host-1", bucket, func(control.Msg) {})
	l, err := sbx.NewVolumeLedger(t.TempDir(), "host-1", 20)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetVolumeLedger(l)

	const sbxID = "sbx_stopack12345"
	stage := filepath.Join(mgr.LocalRoot(), ".seed-"+sbxID)
	if err := os.MkdirAll(stage, 0o750); err != nil {
		t.Fatal(err)
	}
	volMeta := []vm.CheckpointVolumeMeta{{
		VolumeID:         "vol-1",
		Slot:             0,
		MountPath:        "/data",
		SizeGb:           10,
		FSUUID:           "11223344-5566-4777-8888-99aabbccddee",
		Frozen:           true,
		FrozenContentGen: 2,
		FreezeOpSeq:      1,
		AttachmentGen:    9,
	}}
	rec, _ := json.Marshal(map[string]any{
		"id":                 sbxID,
		"team":               "acme",
		"session":            "ses_1",
		"template":           "default",
		"created":            time.Now().UTC(),
		"gen":                1,
		"checkpointUnixNano": time.Now().UnixNano(),
		"epoch":              1,
		"volumes":            volMeta,
	})
	if err := os.WriteFile(filepath.Join(stage, "sandbox.json"), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	volJSON, _ := json.Marshal(volMeta)
	if err := os.WriteFile(filepath.Join(stage, "volumes.json"), volJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "mem.bin"), []byte("DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AdoptLocalForRecover(
		sbx.Owner{Team: "acme", Session: "ses_1"},
		sbxID,
		stage,
		1,
		&sbx.RecoverOptions{
			Volumes: []sbx.AdoptedVolumeOverride{{
				VolumeID:      "vol-1",
				Device:        "/dev/sdg",
				AttachmentGen: 10,
			}},
		},
	); err != nil {
		t.Fatalf("AdoptLocalForRecover: %v", err)
	}

	// EvictPausedByID must refuse volume-backed paused sandboxes.
	if _, reason, ok := mgr.EvictPausedByID("acme", sbxID, func(sbx.Info) (*sbx.EvictedStoredMeta, bool) {
		return &sbx.EvictedStoredMeta{Base: "b1"}, true
	}); ok || reason != "ineligible" {
		t.Fatalf("EvictPausedByID must reject volume-backed sandbox: ok=%v reason=%q", ok, reason)
	}

	// stopAndAck runs Manager.Stop -> endMoved -> teardownVolumeCloneLocked -> VolumeReleases attached to "stopped".
	msgs := stopAndAck(mgr, []string{sbxID}, map[string]int{sbxID: 2})
	if len(msgs) != 1 || msgs[0].Type != "stopped" || msgs[0].ID != sbxID || msgs[0].Epoch != 2 {
		t.Fatalf("unexpected stopAndAck messages: %+v", msgs)
	}
	if len(msgs[0].VolumeReleases) != 1 {
		t.Fatalf("expected 1 VolumeRelease on stopped ack, got %+v", msgs[0].VolumeReleases)
	}
	rel := msgs[0].VolumeReleases[0]
	if !rel.Released || rel.VolumeID != "vol-1" || rel.AttachmentGen != 10 || rel.HostID != "host-1" {
		t.Fatalf("unexpected VolumeRelease on stopped ack: %+v", rel)
	}
	// P2 #6: A failed send does not call ClearVolumeReleases, so a repeated stop MUST still carry VolumeReleases.
	msgsRetry := stopAndAck(mgr, []string{sbxID}, map[string]int{sbxID: 2})
	if len(msgsRetry) != 1 || len(msgsRetry[0].VolumeReleases) != 1 || msgsRetry[0].VolumeReleases[0].AttachmentGen != 10 {
		t.Fatalf("expected repeated stop before ClearVolumeReleases to retain VolumeReleases, got %+v", msgsRetry)
	}
	// Once send succeeds and ClearVolumeReleases is called, subsequent stops no longer repeat the old release ack.
	mgr.ClearVolumeReleases(sbxID, msgsRetry[0].VolumeReleases)
	msgsAfterClear := stopAndAck(mgr, []string{sbxID}, map[string]int{sbxID: 2})
	if len(msgsAfterClear) != 1 || len(msgsAfterClear[0].VolumeReleases) != 0 {
		t.Fatalf("expected ClearVolumeReleases to clear delivered acks, got %+v", msgsAfterClear)
	}
	if rep := l.Report(); rep.Idle != 1 || rep.Paused != 0 || rep.Active != 0 {
		t.Fatalf("expected volume transitioned to idle after stopAndAck, got %+v", rep)
	}

	// P1 #3: Verify control.Msg JSON preserves AdoptedVolumes overrides for wake-stored cross-host adoption.
	wakeMsg := control.Msg{
		Type:  "wake-stored",
		ReqID: "req-adopt-1",
		ID:    sbxID,
		AdoptedVolumes: []control.AdoptedVolumeOverride{{
			VolumeID:      "vol-1",
			Device:        "/dev/sdg",
			AttachmentGen: 11,
		}},
	}
	wb, err := json.Marshal(wakeMsg)
	if err != nil {
		t.Fatal(err)
	}
	var decodedWake control.Msg
	if err := json.Unmarshal(wb, &decodedWake); err != nil {
		t.Fatal(err)
	}
	if len(decodedWake.AdoptedVolumes) != 1 || decodedWake.AdoptedVolumes[0].AttachmentGen != 11 || decodedWake.AdoptedVolumes[0].Device != "/dev/sdg" {
		t.Fatalf("decoded AdoptedVolumes mismatch: %+v", decodedWake.AdoptedVolumes)
	}

	// Verify control.Msg JSON preserves VolumeRelease.HostID and explicit Released: false without omitempty loss.
	failedAck := control.VolumeReleaseAck{
		VolumeID:      "vol-1",
		HostID:        "host-1",
		AttachmentGen: 9,
		Released:      false,
		Quarantined:   true,
		Error:         "cgroup_not_empty",
	}
	msg := control.Msg{
		Type:          "volume-released",
		ReqID:         "req-1",
		VolumeID:      failedAck.VolumeID,
		AttachmentGen: failedAck.AttachmentGen,
		Quarantined:   failedAck.Quarantined,
		Error:         failedAck.Error,
		VolumeRelease: &failedAck,
	}
	b, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(b)
	if !strings.Contains(raw, `"hostId":"host-1"`) || !strings.Contains(raw, `"released":false`) {
		t.Fatalf("volume-released JSON missing explicit hostId or released:false: %s", raw)
	}
	var decoded control.Msg
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.VolumeRelease == nil || decoded.VolumeRelease.HostID != "host-1" || decoded.VolumeRelease.Released || !decoded.VolumeRelease.Quarantined {
		t.Fatalf("decoded VolumeRelease mismatch: %+v", decoded.VolumeRelease)
	}
}
