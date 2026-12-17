package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

type fakeGuestVolumes struct {
	calls       []string
	freezeErrOn map[int]error
	thawErrOn   map[int]error
	umountErrOn map[int]error
}

func (f *fakeGuestVolumes) FreezeVolume(_ context.Context, slot int, opID uint64) (protocol.Event, error) {
	f.calls = append(f.calls, "freeze")
	if err := f.freezeErrOn[slot]; err != nil {
		return protocol.Event{}, err
	}
	return protocol.Event{Kind: "volume-frozen", FreezeOpID: opID}, nil
}

func (f *fakeGuestVolumes) ThawVolume(_ context.Context, slot int, opID uint64) (protocol.Event, error) {
	f.calls = append(f.calls, "thaw")
	if err := f.thawErrOn[slot]; err != nil {
		return protocol.Event{}, err
	}
	return protocol.Event{Kind: "volume-thawed", Thawed: true, FreezeOpID: opID}, nil
}

func (f *fakeGuestVolumes) UmountVolume(_ context.Context, slot int) (protocol.Event, error) {
	f.calls = append(f.calls, "umount")
	if err := f.umountErrOn[slot]; err != nil {
		return protocol.Event{}, err
	}
	return protocol.Event{Kind: "volume-unmounted"}, nil
}

func formattedSpec(volID, mountPath string, attGen, contentGen int64, uuid string) VolumeSpec {
	return VolumeSpec{
		VolumeID:      volID,
		MountPath:     mountPath,
		SizeGb:        10,
		AttachmentGen: attGen,
		ContentGen:    contentGen,
		FormatState:   "formatted",
		FSUUID:        uuid,
	}
}

func TestVolumeLedgerDedupValidationAtomicLockAndRestartReconstruction(t *testing.T) {
	dir := t.TempDir()
	l, err := NewVolumeLedger(dir, "h1", 20)
	if err != nil {
		t.Fatal(err)
	}

	// Unformatted volume or missing committed FSUUID or non-empty FormatToken must be rejected.
	if _, err := l.AcquireBatch("sbx_unfmt1234567", []VolumeSpec{
		{VolumeID: "vol-u", MountPath: "/data", SizeGb: 10, AttachmentGen: 1, ContentGen: 1, FormatState: "unformatted", ExpectedFSUUID: "11223344-5566-4777-8888-99aabbccddee"},
	}); !errors.Is(err, ErrVolumeUnformatted) {
		t.Fatalf("expected ErrVolumeUnformatted, got %v", err)
	}
	if _, err := l.AcquireBatch("sbx_tok123456789", []VolumeSpec{
		{VolumeID: "vol-u", MountPath: "/data", SizeGb: 10, AttachmentGen: 1, ContentGen: 1, FormatState: "formatted", FSUUID: "u1", FormatToken: "still-present"},
	}); !errors.Is(err, ErrVolumeUnformatted) {
		t.Fatalf("expected ErrVolumeUnformatted for non-empty formatToken, got %v", err)
	}

	// Overlapping/duplicate mount targets across distinct volumes must be rejected.
	if _, err := l.AcquireBatch("sbx_dup123456789", []VolumeSpec{
		formattedSpec("vol-1", "/data", 1, 1, "u1"),
		formattedSpec("vol-2", "/data/", 1, 1, "u2"),
	}); err == nil {
		t.Fatal("expected duplicate canonical mount path rejected")
	}

	// Duplicate volumeId at two mount paths deduplicates to 1 physical slot with BindPaths.
	s1 := formattedSpec("vol-1", "/data", 1, 1, "u1")
	s1.Name = "data"
	s1Alias := formattedSpec("vol-1", "/mirror", 1, 1, "u1")
	s1Alias.Name = "data-alias"
	s2 := formattedSpec("vol-2", "/cache", 1, 1, "u2")
	s2.Name = "cache"
	dedup, err := l.AcquireBatch("sbx_abcdef123456", []VolumeSpec{s1, s1Alias, s2})
	if err != nil {
		t.Fatalf("AcquireBatch: %v", err)
	}
	if len(dedup) != 2 || len(dedup[0].BindPaths) != 1 || dedup[0].BindPaths[0] != "/mirror" {
		t.Fatalf("unexpected dedup result: %+v", dedup)
	}

	// Second sandbox attempting vol-3 + vol-2 must fail atomically with ErrVolumeInUse and NOT leak vol-3 lock.
	_, err = l.AcquireBatch("sbx_other1234567", []VolumeSpec{
		formattedSpec("vol-3", "/extra", 1, 1, "u3"),
		formattedSpec("vol-2", "/cache", 2, 2, "u2"),
	})
	if !errors.Is(err, ErrVolumeInUse) {
		t.Fatalf("expected ErrVolumeInUse, got %v", err)
	}
	if len(l.LocksForSandbox("sbx_other1234567")) != 0 {
		t.Fatal("failed AcquireBatch leaked vol-3 lock")
	}

	// Simulate odr-hostd restart: reopen VolumeLedger from disk and verify locks survived.
	restarted, err := NewVolumeLedger(dir, "h1", 20)
	if err != nil {
		t.Fatalf("reopen VolumeLedger: %v", err)
	}
	if len(restarted.LocksForSandbox("sbx_abcdef123456")) != 2 {
		t.Fatalf("expected 2 locks after restart, got %d", len(restarted.LocksForSandbox("sbx_abcdef123456")))
	}
	if _, err := restarted.AcquireBatch("sbx_third1234567", []VolumeSpec{formattedSpec("vol-1", "/data", 2, 2, "u1")}); !errors.Is(err, ErrVolumeInUse) {
		t.Fatalf("expected ErrVolumeInUse after restart, got %v", err)
	}
}

func TestVolumeLedgerTwoPhaseResumeAuthAndStartupReconcile(t *testing.T) {
	dir := t.TempDir()
	l, err := NewVolumeLedger(dir, "h1", 20)
	if err != nil {
		t.Fatal(err)
	}
	_, err = l.AcquireBatch("sbx_resume123456", []VolumeSpec{
		formattedSpec("vol-a", "/data", 2, 3, "u-a"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.MarkPaused("sbx_resume123456"); err != nil {
		t.Fatal(err)
	}
	meta := l.CheckpointMetaForSandbox("sbx_resume123456")

	// ValidateResumeAuth succeeds WITHOUT burning the nonce (so retries after ErrHostFull still succeed).
	auth := ResumeAuth{
		ResumeNonce: "nonce-1",
		Volumes:     []ResumeVolumeExpectation{{VolumeID: "vol-a", ExpectedFrozenContentGen: 3, NextContentGen: 4, AttachmentGen: 3}},
	}
	if err := l.ValidateResumeAuth("sbx_resume123456", auth, meta); err != nil {
		t.Fatalf("ValidateResumeAuth first: %v", err)
	}
	if err := l.ValidateResumeAuth("sbx_resume123456", auth, meta); err != nil {
		t.Fatalf("ValidateResumeAuth must not burn nonce: %v", err)
	}

	// Wrong frozenContentGen is refused.
	if err := l.ValidateResumeAuth("sbx_resume123456", ResumeAuth{
		ResumeNonce: "nonce-bad",
		Volumes:     []ResumeVolumeExpectation{{VolumeID: "vol-a", ExpectedFrozenContentGen: 99, NextContentGen: 100, AttachmentGen: 3}},
	}, meta); !errors.Is(err, ErrResumeGenerationMismatch) {
		t.Fatalf("expected ErrResumeGenerationMismatch, got %v", err)
	}

	// Mismatched checkpoint metadata is refused even when ledger matches.
	badMeta := []vm.CheckpointVolumeMeta{{VolumeID: "vol-a", Frozen: true, FrozenContentGen: 99}}
	if err := l.ValidateResumeAuth("sbx_resume123456", auth, badMeta); !errors.Is(err, ErrResumeGenerationMismatch) {
		t.Fatalf("expected ErrResumeGenerationMismatch on checkpoint metadata mismatch, got %v", err)
	}

	// CommitResumeAuth consumes nonce durably and advances generations.
	if err := l.CommitResumeAuth("sbx_resume123456", auth, meta); err != nil {
		t.Fatalf("CommitResumeAuth valid: %v", err)
	}

	// Re-pause at contentGen 4, restart daemon, and verify replaying nonce-1 is STILL rejected from disk journal!
	if err := l.MarkPaused("sbx_resume123456"); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewVolumeLedger(dir, "h1", 20)
	if err != nil {
		t.Fatal(err)
	}
	err = restarted.CommitResumeAuth("sbx_resume123456", ResumeAuth{
		ResumeNonce: "nonce-1",
		Volumes:     []ResumeVolumeExpectation{{VolumeID: "vol-a", ExpectedFrozenContentGen: 4, NextContentGen: 5, AttachmentGen: 4}},
	}, restarted.CheckpointMetaForSandbox("sbx_resume123456"))
	if !errors.Is(err, ErrResumeNonceReplayed) {
		t.Fatalf("expected ErrResumeNonceReplayed after restart, got %v", err)
	}

	// ReconcileStartup transitions orphaned locks (sandbox not in recovered live set) to interrupted, retaining claim.
	if err := restarted.ReconcileStartup(map[string]bool{}); err != nil {
		t.Fatalf("ReconcileStartup: %v", err)
	}
	locks := restarted.LocksForSandbox("sbx_resume123456")
	if len(locks) != 1 || locks[0].State != "interrupted" {
		t.Fatalf("expected orphaned lock marked interrupted, got %+v", locks)
	}
}

func TestTeardownBranchesRunningVsPausedAndQuarantineOnGateOrUmountFailure(t *testing.T) {
	l, err := NewVolumeLedger(t.TempDir(), "h1", 20)
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: Running VMM dials umount, passes VMM exit + unlink gate -> moves to Idle and emits Released=true.
	_, _ = l.AcquireBatch("sbx_running12345", []VolumeSpec{formattedSpec("vol-run", "/data", 5, 2, "u-run")})
	guestRun := &fakeGuestVolumes{}
	unlinked := false
	acks := TeardownSandboxVolumes(context.Background(), l, VolumeTeardownParams{
		SandboxID:        "sbx_running12345",
		VMMRunning:       true,
		Guest:            guestRun,
		StopAndWaitVMM:   func() error { return nil },
		UnlinkAllVolumes: func() error { unlinked = true; return nil },
	})
	if len(guestRun.calls) != 1 || guestRun.calls[0] != "umount" || !unlinked {
		t.Fatalf("expected running teardown to umount and unlink, calls=%v unlinked=%v", guestRun.calls, unlinked)
	}
	if len(acks) != 1 || !acks[0].Released || acks[0].AttachmentGen != 5 || acks[0].HostID != "h1" {
		t.Fatalf("unexpected release acks: %+v", acks)
	}
	rep := l.Report()
	if rep.Idle != 1 || rep.Active != 0 {
		t.Fatalf("expected 1 idle volume after clean teardown, got %+v", rep)
	}

	// Case 1b: Running VMM whose guest umount fails MUST NOT move to Idle or emit Released=true.
	_, _ = l.AcquireBatch("sbx_umountfail12", []VolumeSpec{formattedSpec("vol-run", "/data", 6, 3, "u-run")})
	guestUmountFail := &fakeGuestVolumes{umountErrOn: map[int]error{0: errors.New("EBUSY")}}
	acksFail := TeardownSandboxVolumes(context.Background(), l, VolumeTeardownParams{
		SandboxID:        "sbx_umountfail12",
		VMMRunning:       true,
		Guest:            guestUmountFail,
		StopAndWaitVMM:   func() error { return nil },
		UnlinkAllVolumes: func() error { return nil },
	})
	if len(acksFail) != 1 || acksFail[0].Released || !acksFail[0].Quarantined {
		t.Fatalf("expected quarantine ack when running umount fails, got %+v", acksFail)
	}

	// Case 2: Paused VMM / exited VMM MUST NOT dial odr-guest umount.
	_, _ = l.AcquireBatch("sbx_paused123456", []VolumeSpec{formattedSpec("vol-paused", "/data", 6, 3, "u-p")})
	_ = l.MarkPaused("sbx_paused123456")
	guestPaused := &fakeGuestVolumes{}
	acks2 := TeardownSandboxVolumes(context.Background(), l, VolumeTeardownParams{
		SandboxID:        "sbx_paused123456",
		VMMRunning:       false,
		Guest:            guestPaused,
		StopAndWaitVMM:   func() error { return nil },
		UnlinkAllVolumes: func() error { return nil },
	})
	if len(guestPaused.calls) != 0 {
		t.Fatalf("paused teardown must never dial odr-guest, got calls=%v", guestPaused.calls)
	}
	if len(acks2) != 1 || !acks2[0].Released || acks2[0].AttachmentGen != 6 {
		t.Fatalf("unexpected paused teardown acks: %+v", acks2)
	}

	// Case 3: VMM exit / cgroup gate failure quarantines volume and keeps lock held (Released=false).
	_, _ = l.AcquireBatch("sbx_stuck1234567", []VolumeSpec{formattedSpec("vol-paused", "/data", 7, 4, "u-p")})
	acks3 := TeardownSandboxVolumes(context.Background(), l, VolumeTeardownParams{
		SandboxID:      "sbx_stuck1234567",
		VMMRunning:     false,
		StopAndWaitVMM: func() error { return errors.New("cgroup still populated") },
	})
	if len(acks3) != 1 || acks3[0].Released || !acks3[0].Quarantined {
		t.Fatalf("expected quarantine ack on gate failure, got %+v", acks3)
	}
	if _, err := l.AcquireBatch("sbx_next12345678", []VolumeSpec{formattedSpec("vol-paused", "/data", 8, 5, "u-p")}); !errors.Is(err, ErrVolumeQuarantined) {
		t.Fatalf("expected quarantined volume to reject claims, got %v", err)
	}
}

func TestFreezeSandboxVolumesUnwindAmbiguousAndPersistedFreezeSeq(t *testing.T) {
	dir := t.TempDir()
	l, _ := NewVolumeLedger(dir, "h1", 20)
	_, _ = l.AcquireBatch("sbx_freeze123456", []VolumeSpec{
		formattedSpec("vol-0", "/d0", 1, 1, "u0"),
		formattedSpec("vol-1", "/d1", 1, 1, "u1"),
	})

	// Clean freeze failure on slot 1 with confirmed thaw on both slots returns normal error (NOT ErrAmbiguousFreezeKillVMM).
	g1 := &fakeGuestVolumes{freezeErrOn: map[int]error{1: errors.New("busy")}}
	err := FreezeSandboxVolumes(context.Background(), l, "sbx_freeze123456", g1, time.Second)
	if err == nil || errors.Is(err, ErrAmbiguousFreezeKillVMM) {
		t.Fatalf("expected clean unwind error, got %v", err)
	}

	// Ambiguous freeze failure where thaw cannot be confirmed returns ErrAmbiguousFreezeKillVMM.
	g2 := &fakeGuestVolumes{
		freezeErrOn: map[int]error{1: context.DeadlineExceeded},
		thawErrOn:   map[int]error{1: context.DeadlineExceeded},
	}
	err = FreezeSandboxVolumes(context.Background(), l, "sbx_freeze123456", g2, 100*time.Millisecond)
	if !errors.Is(err, ErrAmbiguousFreezeKillVMM) {
		t.Fatalf("expected ErrAmbiguousFreezeKillVMM, got %v", err)
	}

	// FreezeSeq persists strictly monotonically across ledger restarts.
	seqBefore, err := l.NextFreezeOpID("vol-0")
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewVolumeLedger(dir, "h1", 20)
	if err != nil {
		t.Fatal(err)
	}
	seqAfter, err := restarted.NextFreezeOpID("vol-0")
	if err != nil {
		t.Fatal(err)
	}
	if seqAfter <= seqBefore {
		t.Fatalf("expected FreezeSeq to increase across restart: before=%d after=%d", seqBefore, seqAfter)
	}
}

func TestReleaseIdleReleasePausedAndFormatExclusivity(t *testing.T) {
	l, _ := NewVolumeLedger(t.TempDir(), "h1", 20)
	if err := l.RecordIdleVolume("vol-idle", "/dev/sdg", "u1", 2); err != nil {
		t.Fatal(err)
	}

	// Stale release-idle generation <= current (2) must be rejected.
	if stale := l.ReleaseIdleVolume("vol-idle", 2); stale.Released {
		t.Fatalf("expected stale release-idle gen=2 rejected, got %+v", stale)
	}

	// Protocol A: release idle succeeds at gen=3, replays idempotently at gen=3, and blocks stale acquire <= 3.
	ack := l.ReleaseIdleVolume("vol-idle", 3)
	if !ack.Released || ack.AttachmentGen != 3 {
		t.Fatalf("ReleaseIdleVolume failed: %+v", ack)
	}
	replay := l.ReleaseIdleVolume("vol-idle", 3)
	if !replay.Released || replay.AttachmentGen != 3 {
		t.Fatalf("expected idempotent ack replay for gen=3, got %+v", replay)
	}
	if _, err := l.AcquireBatch("sbx_stale1234567", []VolumeSpec{formattedSpec("vol-idle", "/d", 3, 1, "u1")}); !errors.Is(err, ErrStaleVolumeGeneration) {
		t.Fatalf("expected ErrStaleVolumeGeneration after idle release, got %v", err)
	}

	// Formatting reservation excludes concurrent AcquireBatch and ReleaseIdleVolume, coalesces identical tokens, and preserves Device.
	coalesced, err := l.BeginFormat("vol-fmt", "/dev/sdh", "tok-1", "11223344-5566-4777-8888-99aabbccddee", 1)
	if err != nil || coalesced {
		t.Fatalf("BeginFormat: coalesced=%v err=%v", coalesced, err)
	}
	if c2, err := l.BeginFormat("vol-fmt", "/dev/sdh", "tok-1", "11223344-5566-4777-8888-99aabbccddee", 1); err != nil || !c2 {
		t.Fatalf("expected identical formatToken to coalesce: coalesced=%v err=%v", c2, err)
	}
	if _, err := l.AcquireBatch("sbx_fmt123456789", []VolumeSpec{formattedSpec("vol-fmt", "/d", 2, 1, "u-f")}); !errors.Is(err, ErrVolumeInUse) {
		t.Fatalf("expected ErrVolumeInUse during format, got %v", err)
	}
	if rel := l.ReleaseIdleVolume("vol-fmt", 2); rel.Released {
		t.Fatalf("expected ReleaseIdleVolume refused while formatting, got %+v", rel)
	}
	if err := l.FinishFormat("vol-fmt", "tok-1", "/dev/sdh", "11223344-5566-4777-8888-99aabbccddee", 1, ""); err != nil {
		t.Fatalf("FinishFormat: %v", err)
	}
	rep := l.Report()
	if rep.Idle != 1 || len(rep.Volumes) != 1 || rep.Volumes[0].Device != "/dev/sdh" {
		t.Fatalf("expected formatted idle volume preserving /dev/sdh, got %+v", rep)
	}

	// Source-first paused evacuation: refuses live in_use, refuses stale gen, succeeds once paused.
	_, err = l.AcquireBatch("sbx_evac12345678", []VolumeSpec{formattedSpec("vol-idle", "/d", 4, 1, "u1")})
	if err != nil {
		t.Fatal(err)
	}
	if bad := l.ReleasePausedVolume("vol-idle", 5, nil); bad.Released {
		t.Fatalf("ReleasePausedVolume must refuse in_use volume: %+v", bad)
	}
	if err := l.MarkPaused("sbx_evac12345678"); err != nil {
		t.Fatal(err)
	}
	if stale := l.ReleasePausedVolume("vol-idle", 4, func(string) error { return nil }); stale.Released {
		t.Fatalf("ReleasePausedVolume must reject stale gen=4 <= 4: %+v", stale)
	}
	stopped := ""
	ok := l.ReleasePausedVolume("vol-idle", 5, func(sbxID string) error {
		stopped = sbxID
		return nil
	})
	if !ok.Released || stopped != "sbx_evac12345678" || ok.AttachmentGen != 5 {
		t.Fatalf("ReleasePausedVolume paused failed: ack=%+v stopped=%q", ok, stopped)
	}
}

func TestValidLogicalSandboxID(t *testing.T) {
	if !ValidLogicalSandboxID("sbx_abc123def456") {
		t.Fatal("expected valid logical sandbox ID")
	}
	if ValidLogicalSandboxID("sbx_bad") || ValidLogicalSandboxID("../escape") {
		t.Fatal("expected invalid logical sandbox ID rejected")
	}
}

func TestRound2RegressionsAdoptNestedDetachReplayAndReport(t *testing.T) {
	l, err := NewVolumeLedger(t.TempDir(), "h1", 20)
	if err != nil {
		t.Fatal(err)
	}

	// P2 #2: Nested mount targets and conflicting device/AZ across duplicate volumeIds must be rejected.
	if _, err := DeduplicateVolumeSpecs([]VolumeSpec{
		formattedSpec("vol-1", "/data/sub", 1, 1, "u1"),
		formattedSpec("vol-2", "/data", 1, 1, "u2"),
	}); err == nil {
		t.Fatal("expected nested mount targets rejected")
	}
	a := formattedSpec("vol-1", "/a", 1, 1, "u1")
	a.Device = "/dev/sdg"
	b := formattedSpec("vol-1", "/b", 1, 1, "u1")
	b.Device = "/dev/sdh"
	if _, err := DeduplicateVolumeSpecs([]VolumeSpec{a, b}); err == nil {
		t.Fatal("expected conflicting device on duplicate physical volume rejected")
	}

	// P1 #3: AdoptPausedVolumes installs paused+frozen locks and advances freezeSeq; empty resumeAuth rejected.
	meta := []vm.CheckpointVolumeMeta{{
		VolumeID:         "vol-adopt",
		Slot:             0,
		MountPath:        "/data",
		SizeGb:           10,
		FSUUID:           "11223344-5566-4777-8888-99aabbccddee",
		Frozen:           true,
		FrozenContentGen: 7,
		FreezeOpSeq:      42,
		AttachmentGen:    3,
	}}
	if _, err := l.AdoptPausedVolumes("sbx_adopt1234567", meta, nil); err != nil {
		t.Fatalf("AdoptPausedVolumes: %v", err)
	}
	if err := l.ValidateResumeAuth("sbx_adopt1234567", ResumeAuth{ResumeNonce: "n-empty"}, meta); !errors.Is(err, ErrResumeGenerationMismatch) {
		t.Fatalf("expected empty auth.Volumes rejected, got %v", err)
	}
	if err := l.CommitResumeAuth("sbx_adopt1234567", ResumeAuth{
		ResumeNonce: "n-adopt-1",
		Volumes:     []ResumeVolumeExpectation{{VolumeID: "vol-adopt", ExpectedFrozenContentGen: 7, NextContentGen: 8, AttachmentGen: 4}},
	}, meta); err != nil {
		t.Fatalf("CommitResumeAuth after adopt: %v", err)
	}
	seq, err := l.NextFreezeOpID("sbx_adopt1234567")
	if err != nil || seq <= 42 {
		t.Fatalf("expected freezeSeq > 42 after adopt, got %d (err=%v)", seq, err)
	}

	// P1 #12: Normal sandbox release->idle MUST NOT replay on ReleaseIdleVolume after reacquisition.
	_ = l.ReleaseSandboxVolumes("sbx_adopt1234567", true, "")
	if bad := l.ReleaseIdleVolume("vol-adopt", 4); bad.Released {
		t.Fatalf("ReleaseIdleVolume must not replay sandbox-delete gen=4 ack: %+v", bad)
	}
	okRel := l.ReleaseIdleVolume("vol-adopt", 5)
	if !okRel.Released || okRel.AttachmentGen != 5 {
		t.Fatalf("expected detach release at gen=5: %+v", okRel)
	}
	// Reacquire at gen=6 invalidates prior detach ack.
	if _, err := l.AcquireBatch("sbx_reacq1234567", []VolumeSpec{formattedSpec("vol-adopt", "/data", 6, 9, "11223344-5566-4777-8888-99aabbccddee")}); err != nil {
		t.Fatalf("AcquireBatch reacquire: %v", err)
	}
	if bad := l.ReleaseIdleVolume("vol-adopt", 5); bad.Released {
		t.Fatalf("stale detach ack gen=5 must not replay after reacquisition: %+v", bad)
	}

	// P1 #9 & P2 #5: Quarantined paused lock MUST NOT pass ReleasePausedVolume, and Report() must not double-count it.
	if err := l.MarkPaused("sbx_reacq1234567"); err != nil {
		t.Fatal(err)
	}
	if err := l.QuarantineVolume("vol-adopt", "teardown_gate_failed"); err != nil {
		t.Fatal(err)
	}
	qAck := l.ReleasePausedVolume("vol-adopt", 7, func(string) error {
		t.Fatal("stopPaused must never be called for a quarantined volume")
		return nil
	})
	if qAck.Released || !qAck.Quarantined {
		t.Fatalf("expected quarantined paused lock rejected, got %+v", qAck)
	}

	// P2 #5: Formatting reservation shows in Report() and quarantined lock is counted ONLY in Quarantined (not Active/Paused).
	if _, err := l.BeginFormat("vol-fmt2", "/dev/sdi", "tok-f2", "11223344-5566-4777-8888-99aabbccddee", 1); err != nil {
		t.Fatal(err)
	}
	rep := l.Report()
	if rep.Quarantined != 1 || rep.Paused != 0 || rep.Active != 1 {
		t.Fatalf("unexpected report counts (want active=1 formatting, paused=0, quarantined=1): %+v", rep)
	}
}

func TestRound3CanonicalDedupGenerationsAdoptRollbackReconcileAndFormat(t *testing.T) {
	dir := t.TempDir()
	l, err := NewVolumeLedger(dir, "h1", 20)
	if err != nil {
		t.Fatal(err)
	}

	// P1 #3: Canonical volume ID normalization collapses vol-0abc vs VOL0ABC across dedup, locks, idle, and quarantine.
	sA := formattedSpec("vol-0AbC123456789", "/a", 2, 3, "11223344-5566-4777-8888-99aabbccddee")
	sB := formattedSpec("VOL0abc123456789", "/b", 2, 3, "11223344-5566-4777-8888-99aabbccddee")
	dedup, err := l.AcquireBatch("sbx_canon1234567", []VolumeSpec{sA, sB})
	if err != nil {
		t.Fatalf("canonical AcquireBatch: %v", err)
	}
	if len(dedup) != 1 || len(dedup[0].BindPaths) != 1 || dedup[0].BindPaths[0] != "/b" {
		t.Fatalf("expected canonical dedup to 1 physical slot with /b bind, got %+v", dedup)
	}
	// A second sandbox using alternate spelling must collide with ErrVolumeInUse.
	if _, err := l.AcquireBatch("sbx_canon2345678", []VolumeSpec{
		formattedSpec("vol0abc123456789", "/c", 3, 4, "11223344-5566-4777-8888-99aabbccddee"),
	}); !errors.Is(err, ErrVolumeInUse) {
		t.Fatalf("expected ErrVolumeInUse for alternate spelling of locked volume, got %v", err)
	}
	// Release to idle -> idle entry stores attachmentGen=2, contentGen=3.
	_ = l.ReleaseSandboxVolumes("sbx_canon1234567", true, "")

	// P1 #4: AcquireBatch and BeginFormat must reject non-increasing AttachmentGen or regressed ContentGen against idle.
	if _, err := l.AcquireBatch("sbx_staleatt1234", []VolumeSpec{
		formattedSpec("vol-0abc123456789", "/a", 2, 4, "11223344-5566-4777-8888-99aabbccddee"),
	}); !errors.Is(err, ErrStaleVolumeGeneration) {
		t.Fatalf("expected ErrStaleVolumeGeneration for attachmentGen<=idle, got %v", err)
	}
	if _, err := l.AcquireBatch("sbx_stalecnt1234", []VolumeSpec{
		formattedSpec("vol-0abc123456789", "/a", 3, 2, "11223344-5566-4777-8888-99aabbccddee"),
	}); !errors.Is(err, ErrStaleVolumeGeneration) {
		t.Fatalf("expected ErrStaleVolumeGeneration for contentGen<idle, got %v", err)
	}
	if _, err := l.BeginFormat("vol-0abc123456789", "/dev/sdg", "tok-used", "11223344-5566-4777-8888-99aabbccddee", 5); !errors.Is(err, ErrVolumeInUse) {
		t.Fatalf("expected BeginFormat to reject idle volume with contentGen>0, got %v", err)
	}
	if _, err := l.BeginFormat("vol-zero-gen", "/dev/sdh", "tok-zero", "11223344-5566-4777-8888-99aabbccddee", 0); !errors.Is(err, ErrStaleVolumeGeneration) {
		t.Fatalf("expected BeginFormat to reject attachmentGen<=0, got %v", err)
	}

	// P1 #4 (blank idle): BeginFormat rejects attachmentGen <= idle.AttachmentGen even when ContentGen == 0.
	if err := l.RecordIdleVolume("vol-blank1", "/dev/sdi", "22223344-5566-4777-8888-99aabbccddee", 4); err != nil {
		t.Fatal(err)
	}
	if _, err := l.BeginFormat("vol-blank1", "/dev/sdi", "tok-b1", "22223344-5566-4777-8888-99aabbccddee", 4); !errors.Is(err, ErrStaleVolumeGeneration) {
		t.Fatalf("expected BeginFormat to reject attachmentGen<=idle on blank volume, got %v", err)
	}

	// P2 #6: Format coalescing requires matching device and expectedSizeBytes as well as token/gen/UUID.
	if waiter, done, err := l.beginFormatWithWaiter("vol-fmt-sz", "/dev/sdj", 10<<30, "tok-sz", "33223344-5566-4777-8888-99aabbccddee", 1); err != nil || waiter != nil || done {
		t.Fatalf("beginFormatWithWaiter owner: waiter=%v done=%v err=%v", waiter, done, err)
	}
	if _, _, err := l.beginFormatWithWaiter("vol-fmt-sz", "/dev/sdj", 20<<30, "tok-sz", "33223344-5566-4777-8888-99aabbccddee", 1); !errors.Is(err, ErrVolumeInUse) {
		t.Fatalf("expected size mismatch format retry rejected with ErrVolumeInUse, got %v", err)
	}
	if _, _, err := l.beginFormatWithWaiter("vol-fmt-sz", "/dev/sdk", 10<<30, "tok-sz", "33223344-5566-4777-8888-99aabbccddee", 1); !errors.Is(err, ErrVolumeInUse) {
		t.Fatalf("expected device mismatch format retry rejected with ErrVolumeInUse, got %v", err)
	}
	if waiter, done, err := l.beginFormatWithWaiter("vol-fmt-sz", "/dev/sdj", 10<<30, "tok-sz", "33223344-5566-4777-8888-99aabbccddee", 1); err != nil || waiter == nil || done {
		t.Fatalf("expected exact matching retry to coalesce: waiter=%v done=%v err=%v", waiter, done, err)
	}
	if err := l.FinishFormat("vol-fmt-sz", "tok-sz", "/dev/sdj", "33223344-5566-4777-8888-99aabbccddee", 1, ""); err != nil {
		t.Fatal(err)
	}

	// P1 #5 + P2 #2: AdoptPausedVolumes applies destination AttachmentGen/Device overrides AND rolls back exact snapshot!
	meta := []vm.CheckpointVolumeMeta{{
		VolumeID:         "vol-0abc123456789",
		Slot:             0,
		MountPath:        "/data",
		SizeGb:           10,
		FSUUID:           "11223344-5566-4777-8888-99aabbccddee",
		Frozen:           true,
		FrozenContentGen: 3,
		FreezeOpSeq:      12,
		AttachmentGen:    2,
	}}
	// Without override, attachmentGen=2 <= idle(2) fails.
	if _, err := l.AdoptPausedVolumes("sbx_ov1234567890", meta, nil); !errors.Is(err, ErrStaleVolumeGeneration) {
		t.Fatalf("expected AdoptPausedVolumes without override to fail stale gen<=idle, got %v", err)
	}
	// With destination override AttachmentGen=5 and Device=/dev/sdl, adoption succeeds and preserves FrozenContentGen=3.
	rb, err := l.AdoptPausedVolumes("sbx_ov1234567890", meta, []AdoptedVolumeOverride{{
		VolumeID:      "VOL0ABC123456789",
		Device:        "/dev/sdl",
		AttachmentGen: 5,
	}})
	if err != nil {
		t.Fatalf("AdoptPausedVolumes with override: %v", err)
	}
	locks := l.LocksForSandbox("sbx_ov1234567890")
	if len(locks) != 1 || locks[0].AttachmentGen != 5 || locks[0].Device != "/dev/sdl" || locks[0].ContentGen != 3 {
		t.Fatalf("unexpected adopted lock with override: %+v", locks)
	}
	// Rolling back restores prior idle entry (AttachmentGen=2, ContentGen=3) and removes the adopted lock.
	if err := rb(); err != nil {
		t.Fatalf("AdoptPausedVolumes rollback: %v", err)
	}
	if len(l.LocksForSandbox("sbx_ov1234567890")) != 0 {
		t.Fatal("rollback left adopted lock behind")
	}
	if _, err := l.AcquireBatch("sbx_postrb123456", []VolumeSpec{
		formattedSpec("vol-0abc123456789", "/data", 2, 3, "11223344-5566-4777-8888-99aabbccddee"),
	}); !errors.Is(err, ErrStaleVolumeGeneration) {
		t.Fatalf("expected restored idle gen=2 to still block gen=2 after rollback, got %v", err)
	}

	// P2 #1: validateResumeAuthLocked rejects empty checkpointVols and mismatched fields / FreezeOpSeq.
	_, err = l.AcquireBatch("sbx_meta12345678", []VolumeSpec{
		formattedSpec("vol-meta1", "/data", 1, 2, "44223344-5566-4777-8888-99aabbccddee"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.MarkPaused("sbx_meta12345678"); err != nil {
		t.Fatal(err)
	}
	validAuth := ResumeAuth{
		ResumeNonce: "n-meta-1",
		Volumes:     []ResumeVolumeExpectation{{VolumeID: "vol-meta1", ExpectedFrozenContentGen: 2, NextContentGen: 3, AttachmentGen: 2}},
	}
	if err := l.ValidateResumeAuth("sbx_meta12345678", validAuth, nil); !errors.Is(err, ErrResumeGenerationMismatch) {
		t.Fatalf("expected empty checkpointVols rejected, got %v", err)
	}
	goodMeta := l.CheckpointMetaForSandbox("sbx_meta12345678")
	tampered := append([]vm.CheckpointVolumeMeta(nil), goodMeta...)
	tampered[0].MountPath = "/tampered"
	if err := l.ValidateResumeAuth("sbx_meta12345678", validAuth, tampered); !errors.Is(err, ErrResumeGenerationMismatch) {
		t.Fatalf("expected tampered mountPath rejected, got %v", err)
	}
	tamperedSeq := append([]vm.CheckpointVolumeMeta(nil), goodMeta...)
	tamperedSeq[0].FreezeOpSeq = 999
	if err := l.ValidateResumeAuth("sbx_meta12345678", validAuth, tamperedSeq); !errors.Is(err, ErrResumeGenerationMismatch) {
		t.Fatalf("expected future FreezeOpSeq rejected, got %v", err)
	}
	if err := l.ValidateResumeAuth("sbx_meta12345678", validAuth, goodMeta); err != nil {
		t.Fatalf("expected exact checkpoint meta accepted, got %v", err)
	}

	// P2 #3: ReconcileStartup resets a surviving "draining" lock on a recovered live sandbox back to "paused".
	l.mu.Lock()
	lk := l.locks[canonicalVolumeKey("vol-meta1")]
	lk.State = "draining"
	l.locks[canonicalVolumeKey("vol-meta1")] = lk
	_ = l.persistLocked()
	l.mu.Unlock()
	restarted, err := NewVolumeLedger(dir, "h1", 20)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.ReconcileStartup(map[string]bool{"sbx_meta12345678": true}); err != nil {
		t.Fatalf("ReconcileStartup live draining: %v", err)
	}
	gotLocks := restarted.LocksForSandbox("sbx_meta12345678")
	if len(gotLocks) != 1 || gotLocks[0].State != "paused" {
		t.Fatalf("expected draining lock for live frozen sandbox restored to paused, got %+v", gotLocks)
	}
}

func TestRound4RegressionsContentGenAdoptFormatReplayTransientAndCollisions(t *testing.T) {
	dir := t.TempDir()
	l, err := NewVolumeLedger(dir, "h1", 20)
	if err != nil {
		t.Fatal(err)
	}

	// P1 #2: AdoptPausedVolumes must reject FrozenContentGen < idle.ContentGen even when override AttachmentGen is higher.
	_, err = l.AcquireBatch("sbx_cg1234567890", []VolumeSpec{
		formattedSpec("vol-cg1", "/data", 2, 5, "11223344-5566-4777-8888-99aabbccddee"),
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = l.ReleaseSandboxVolumes("sbx_cg1234567890", true, "")
	staleContentMeta := []vm.CheckpointVolumeMeta{{
		VolumeID:         "vol-cg1",
		Slot:             0,
		MountPath:        "/data",
		SizeGb:           10,
		FSUUID:           "11223344-5566-4777-8888-99aabbccddee",
		Frozen:           true,
		FrozenContentGen: 4, // strictly older than idle ContentGen=5
		FreezeOpSeq:      1,
		AttachmentGen:    2,
	}}
	if _, err := l.AdoptPausedVolumes("sbx_cg2345678901", staleContentMeta, []AdoptedVolumeOverride{{
		VolumeID:      "vol-cg1",
		Device:        "/dev/sdg",
		AttachmentGen: 9,
	}}); !errors.Is(err, ErrStaleVolumeGeneration) {
		t.Fatalf("expected AdoptPausedVolumes to reject FrozenContentGen < idle.ContentGen, got %v", err)
	}

	// P1 #5: afterResumeError preserves both ErrWakeUncertain and wrapped cause (e.g., ErrDeviceIdentityMismatch).
	mismatch := errors.Join(jail.ErrDeviceIdentityMismatch, errors.New("serial changed"))
	wrapped := afterResumeError(mismatch, nil, func() error { return nil })
	if !errors.Is(wrapped, ErrWakeUncertain) || !errors.Is(wrapped, jail.ErrDeviceIdentityMismatch) {
		t.Fatalf("expected afterResumeError to preserve both ErrWakeUncertain and ErrDeviceIdentityMismatch, got %v", wrapped)
	}

	// P2 #2: checkpointVolumeMetaMatch compares AttachmentGen.
	a := staleContentMeta[0]
	b := a
	b.AttachmentGen = a.AttachmentGen + 1
	if checkpointVolumeMetaMatch(a, b) {
		t.Fatal("expected checkpointVolumeMetaMatch to reject mismatched AttachmentGen")
	}

	// P2 #4: Exact idempotent replay of a completed format succeeds (alreadyCompleted=true), while mismatched token/gen fails.
	if w, done, err := l.beginFormatWithWaiter("vol-replay", "/dev/sdh", 10<<30, "tok-rep", "22223344-5566-4777-8888-99aabbccddee", 3); err != nil || w != nil || done {
		t.Fatalf("initial format begin: w=%v done=%v err=%v", w, done, err)
	}
	if err := l.finishFormatWithResult("vol-replay", "tok-rep", "/dev/sdh", 10<<30, "22223344-5566-4777-8888-99aabbccddee", 3, "", jail.FormatResult{FSUUID: "22223344-5566-4777-8888-99aabbccddee"}, nil); err != nil {
		t.Fatal(err)
	}
	if w, done, err := l.beginFormatWithWaiter("vol-replay", "/dev/sdh", 10<<30, "tok-rep", "22223344-5566-4777-8888-99aabbccddee", 3); err != nil || w != nil || !done {
		t.Fatalf("expected exact completed format retry to return alreadyCompleted=true: w=%v done=%v err=%v", w, done, err)
	}
	if _, _, err := l.beginFormatWithWaiter("vol-replay", "/dev/sdh", 10<<30, "tok-other", "22223344-5566-4777-8888-99aabbccddee", 3); !errors.Is(err, ErrStaleVolumeGeneration) {
		t.Fatalf("expected different token at same gen rejected with ErrStaleVolumeGeneration, got %v", err)
	}

	// P2 #5: Transient format failure restores previous idle entry and preserves its generation guard.
	if w, done, err := l.beginFormatWithWaiter("vol-replay", "/dev/sdh", 10<<30, "tok-trans", "22223344-5566-4777-8888-99aabbccddee", 4); err != nil || w != nil || done {
		t.Fatalf("transient format begin: w=%v done=%v err=%v", w, done, err)
	}
	if err := l.finishFormatWithResult("vol-replay", "tok-trans", "/dev/sdh", 10<<30, "", 4, "", jail.FormatResult{}, context.DeadlineExceeded); err != nil {
		t.Fatal(err)
	}
	// Earlier idle gen=3 must still be restored and reject gen=3 with a new token.
	if _, _, err := l.beginFormatWithWaiter("vol-replay", "/dev/sdh", 10<<30, "tok-old", "22223344-5566-4777-8888-99aabbccddee", 3); !errors.Is(err, ErrStaleVolumeGeneration) {
		t.Fatalf("expected restored idle gen=3 to block stale gen=3 after transient failure, got %v", err)
	}

	// P2 #1: Colliding legacy spellings on startup quarantine the volume instead of silently dropping an owner.
	colDir := t.TempDir()
	raw, _ := json.Marshal(persistedVolumeLedger{
		Locks: map[string]*VolumeLock{
			"vol-0dup123456": {VolumeID: "vol-0dup123456", SandboxID: "sbx_ownerA123456", AttachmentGen: 1, ContentGen: 1, State: "in_use"},
			"VOL0DUP123456":  {VolumeID: "VOL0DUP123456", SandboxID: "sbx_ownerB123456", AttachmentGen: 2, ContentGen: 2, State: "in_use"},
		},
	})
	if err := os.WriteFile(filepath.Join(colDir, "ledger.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := NewVolumeLedger(colDir, "h1", 20)
	if err != nil {
		t.Fatalf("NewVolumeLedger colliding spellings: %v", err)
	}
	if _, err := loaded.AcquireBatch("sbx_ownerC123456", []VolumeSpec{
		formattedSpec("vol-0dup123456", "/data", 5, 5, "33223344-5566-4777-8888-99aabbccddee"),
	}); !errors.Is(err, ErrVolumeQuarantined) {
		t.Fatalf("expected colliding legacy spellings to quarantine volume, got %v", err)
	}
}

func TestRound5RegressionsConflictingIdlePairsPersistRollbackAndReplayRevalidate(t *testing.T) {
	// P2 #1: Conflicting legacy idle generation pairs across 3 aliases (5,2), (6,1), (4,9) must quarantine
	// order-independently and report max(AttachmentGen)=6, max(ContentGen)=9 with 0 idle entries.
	colDir := t.TempDir()
	raw, _ := json.Marshal(persistedVolumeLedger{
		Idle: map[string]*IdleVolume{
			"vol-0pair1234": {VolumeID: "vol-0pair1234", Device: "/dev/sdg", AttachmentGen: 5, ContentGen: 2, FSUUID: "11223344-5566-4777-8888-99aabbccddee"},
			"VOL0PAIR1234":  {VolumeID: "VOL0PAIR1234", Device: "/dev/sdg", AttachmentGen: 6, ContentGen: 1, FSUUID: "11223344-5566-4777-8888-99aabbccddee"},
			"vol0pair1234":  {VolumeID: "vol0pair1234", Device: "/dev/sdg", AttachmentGen: 4, ContentGen: 9, FSUUID: "11223344-5566-4777-8888-99aabbccddee"},
		},
	})
	if err := os.WriteFile(filepath.Join(colDir, "ledger.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := NewVolumeLedger(colDir, "h1", 20)
	if err != nil {
		t.Fatalf("NewVolumeLedger conflicting idle pairs: %v", err)
	}
	if rep := loaded.Report(); rep.Idle != 0 || rep.Quarantined != 1 || len(rep.Volumes) != 1 || rep.Volumes[0].AttachmentGen != 6 || rep.Volumes[0].ContentGen != 9 {
		t.Fatalf("expected order-independent quarantine with max (att=6, content=9) and 0 idle, got %+v", rep)
	}
	if _, err := loaded.AdoptPausedVolumes("sbx_pair12345678", []vm.CheckpointVolumeMeta{{
		VolumeID:         "vol-0pair1234",
		Slot:             0,
		MountPath:        "/data",
		SizeGb:           10,
		FSUUID:           "11223344-5566-4777-8888-99aabbccddee",
		Frozen:           true,
		FrozenContentGen: 3,
		FreezeOpSeq:      1,
		AttachmentGen:    6,
	}}, nil); !errors.Is(err, ErrVolumeQuarantined) {
		t.Fatalf("expected conflicting idle generation pairs to quarantine volume, got %v", err)
	}

	// P2 #2: Failed persist in finishFormatWithResult rolls back in-memory idle publication so replay cannot succeed.
	badDir := t.TempDir()
	l2, err := NewVolumeLedger(badDir, "h1", 20)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l2.beginFormatWithWaiter("vol-persistfail", "/dev/sdh", 10<<30, "tok-pf", "22223344-5566-4777-8888-99aabbccddee", 1); err != nil {
		t.Fatal(err)
	}
	// Make persistLocked fail by removing the directory.
	if err := os.RemoveAll(badDir); err != nil {
		t.Fatal(err)
	}
	if err := l2.finishFormatWithResult("vol-persistfail", "tok-pf", "/dev/sdh", 10<<30, "22223344-5566-4777-8888-99aabbccddee", 1, "", jail.FormatResult{FSUUID: "22223344-5566-4777-8888-99aabbccddee"}, nil); err == nil {
		t.Fatal("expected finishFormatWithResult to fail when ledger dir is gone")
	}
	// Exact retry MUST NOT observe alreadyCompleted=true; formatting reservation remains rolled back in memory.
	if _, done, err := l2.beginFormatWithWaiter("vol-persistfail", "/dev/sdh", 10<<30, "tok-pf", "22223344-5566-4777-8888-99aabbccddee", 1); !errors.Is(err, ErrVolumeInUse) || done {
		t.Fatalf("expected unpersisted format completion rolled back (ErrVolumeInUse, done=false), got done=%v err=%v", done, err)
	}

	// P2 #3: Delayed format replay must NOT quarantine or erase detach proof once volume is released or acquired.
	l3, err := NewVolumeLedger(t.TempDir(), "h1", 20)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l3.beginFormatWithWaiter("vol-race", "/dev/sdi", 10<<30, "tok-race", "33223344-5566-4777-8888-99aabbccddee", 1); err != nil {
		t.Fatal(err)
	}
	if err := l3.finishFormatWithResult("vol-race", "tok-race", "/dev/sdi", 10<<30, "33223344-5566-4777-8888-99aabbccddee", 1, "", jail.FormatResult{FSUUID: "33223344-5566-4777-8888-99aabbccddee"}, nil); err != nil {
		t.Fatal(err)
	}
	// Concurrent detach release advances the volume out of idle with detach proof at gen=2.
	ack := l3.ReleaseIdleVolume("vol-race", 2)
	if !ack.Released || ack.AttachmentGen != 2 {
		t.Fatalf("ReleaseIdleVolume: %+v", ack)
	}
	// Stale replay attempting to quarantine after detach must be rejected and MUST NOT quarantine or erase detach proof.
	if err := l3.revalidateFormatReplay("vol-race", "/dev/sdi", 10<<30, "tok-race", "33223344-5566-4777-8888-99aabbccddee", 1, "device disappeared"); !errors.Is(err, ErrStaleVolumeGeneration) {
		t.Fatalf("expected stale replay rejected with ErrStaleVolumeGeneration, got %v", err)
	}
	if replayAck := l3.ReleaseIdleVolume("vol-race", 2); !replayAck.Released || replayAck.Quarantined {
		t.Fatalf("stale replay corrupted detach proof or quarantined released volume: %+v", replayAck)
	}
}
