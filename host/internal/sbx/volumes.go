package sbx

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

var (
	// ErrVolumeInUse indicates a volume is already locked or formatting on this host (409).
	ErrVolumeInUse = errors.New("volume_in_use")
	// ErrVolumeQuarantined indicates a volume failed verification or teardown and requires operator recovery.
	ErrVolumeQuarantined = errors.New("volume_quarantined")
	// ErrStaleVolumeGeneration indicates a claim or release carried an older attachmentGen than the host's floor.
	ErrStaleVolumeGeneration = errors.New("stale_volume_generation")
	// ErrResumeNonceReplayed indicates a wake retry attempted to reuse a single-use resumeNonce.
	ErrResumeNonceReplayed = errors.New("resume_nonce_replayed")
	// ErrResumeGenerationMismatch indicates checkpoint frozenContentGen does not match resumeAuth.
	ErrResumeGenerationMismatch = errors.New("resume_generation_mismatch")
	// ErrAmbiguousFreezeKillVMM indicates FIFREEZE timed out and clean thaw could not be confirmed; caller MUST
	// terminate the VMM, verify exit + empty cgroup + unlink, mark interrupted, and recover in a fresh guest.
	ErrAmbiguousFreezeKillVMM = errors.New("ambiguous_freeze_kill_vmm")
	// ErrVolumeOperationUnsupported indicates an operation (fork, named snapshot, rollback, running checkpoint)
	// is refused on volume-backed sandboxes in Phase B v1.
	ErrVolumeOperationUnsupported = errors.New("volume_operation_unsupported: fork, named snapshots, and historical rollback are not supported on volume-backed sandboxes")
	// ErrVolumeUnformatted indicates a create attempted to attach a volume whose formatting is not durably committed.
	ErrVolumeUnformatted = errors.New("volume_unformatted: volume must be durably formatted with committed fsUuid before attach")
)

var logicalSandboxIDRE = regexp.MustCompile(`^sbx_[a-z0-9]{12,32}$`)

// ValidLogicalSandboxID reports whether id is a host-independent controller-allocated sandbox ID (e.g. "sbx_...").
func ValidLogicalSandboxID(id string) bool {
	return logicalSandboxIDRE.MatchString(id)
}

// VolumeSpec describes one persistent microVM EBS volume requested via controller-signed create options.
type VolumeSpec struct {
	VolumeID         string   `json:"volumeId"`
	Name             string   `json:"name"`
	MountPath        string   `json:"mountPath"`
	BindPaths        []string `json:"bindPaths,omitempty"`
	SizeGb           int      `json:"sizeGb"`
	FSUUID           string   `json:"fsUuid,omitempty"`
	FormatState      string   `json:"formatState,omitempty"`
	FormatToken      string   `json:"formatToken,omitempty"`
	ExpectedFSUUID   string   `json:"expectedFsUuid,omitempty"`
	AvailabilityZone string   `json:"availabilityZone,omitempty"`
	AttachmentGen    int64    `json:"attachmentGen"`
	ContentGen       int64    `json:"contentGen"`
	Device           string   `json:"device,omitempty"`
}

// MountedVolumeAck is returned in Created.MountedVolumes after verified bind + guest ext4 mount.
type MountedVolumeAck struct {
	VolumeID      string `json:"volumeId"`
	Slot          int    `json:"slot"`
	AttachmentGen int64  `json:"attachmentGen"`
	ContentGen    int64  `json:"contentGen"`
	FSUUID        string `json:"fsUuid"`
}

// ResumeVolumeExpectation carries one volume's generation transition authorized by Global Coordinator.
type ResumeVolumeExpectation struct {
	VolumeID                 string `json:"volumeId"`
	ExpectedFrozenContentGen int64  `json:"expectedFrozenContentGen"`
	NextContentGen           int64  `json:"nextContentGen"`
	AttachmentGen            int64  `json:"attachmentGen"`
}

// ResumeAuth is the single-use Global Coordinator authorization required before resuming any volume-backed checkpoint.
type ResumeAuth struct {
	ResumeNonce string                    `json:"resumeNonce"`
	Volumes     []ResumeVolumeExpectation `json:"volumes"`
}

// VolumeLock is a persistent host-local exclusive ownership record for one attached EBS volume.
type VolumeLock struct {
	VolumeID         string   `json:"volumeId"`
	SandboxID        string   `json:"sandboxId"`
	Slot             int      `json:"slot"`
	Device           string   `json:"device,omitempty"`
	MountPath        string   `json:"mountPath"`
	BindPaths        []string `json:"bindPaths,omitempty"`
	SizeGb           int      `json:"sizeGb"`
	FSUUID           string   `json:"fsUuid,omitempty"`
	AvailabilityZone string   `json:"availabilityZone,omitempty"`
	AttachmentGen    int64    `json:"attachmentGen"`
	ContentGen       int64    `json:"contentGen"`
	FrozenContentGen int64    `json:"frozenContentGen,omitempty"`
	Frozen           bool     `json:"frozen,omitempty"`
	State            string   `json:"state"` // "in_use", "paused", "draining", "interrupted"
}

// IdleVolume tracks an unclaimed EBS volume that remains lazily attached to this host for Tier 1 reuse.
type IdleVolume struct {
	VolumeID              string `json:"volumeId"`
	Device                string `json:"device,omitempty"`
	AttachmentGen         int64  `json:"attachmentGen"`
	ContentGen            int64  `json:"contentGen"`
	IdleSinceMs           int64  `json:"idleSinceMs"`
	FSUUID                string `json:"fsUuid,omitempty"`
	LastFormatToken       string `json:"lastFormatToken,omitempty"`
	LastExpectedSizeBytes uint64 `json:"lastExpectedSizeBytes,omitempty"`
}

// FormatReservation tracks an active host-side formatting operation so concurrent claims, releases, or conflicting
// format requests are rejected while identical retries coalesce safely.
type FormatReservation struct {
	VolumeID          string                    `json:"volumeId"`
	Device            string                    `json:"device,omitempty"`
	ExpectedSizeBytes uint64                    `json:"expectedSizeBytes,omitempty"`
	AttachmentGen     int64                     `json:"attachmentGen"`
	FormatToken       string                    `json:"formatToken"`
	ExpectedFSUUID    string                    `json:"expectedFsUuid"`
	PrevIdle          *IdleVolume               `json:"prevIdle,omitempty"`
	PrevDetach        *control.VolumeReleaseAck `json:"prevDetach,omitempty"`
}

// AdoptedVolumeOverride carries the controller's current destination-host attachmentGen and EC2 device when a paused
// volume-backed checkpoint is adopted on another host after source-first evacuation (leaving frozenContentGen intact).
type AdoptedVolumeOverride struct {
	VolumeID      string `json:"volumeId"`
	Device        string `json:"device,omitempty"`
	AttachmentGen int64  `json:"attachmentGen"`
}

// QuarantinedVolumeMeta preserves the volume ID, attachment device, and generation of a quarantined volume for reporting.
type QuarantinedVolumeMeta struct {
	VolumeID      string `json:"volumeId,omitempty"`
	Device        string `json:"device,omitempty"`
	AttachmentGen int64  `json:"attachmentGen,omitempty"`
	ContentGen    int64  `json:"contentGen,omitempty"`
	Reason        string `json:"reason"`
}

// canonicalVolumeKey normalizes an EBS volume ID identically to Nitro sysfs serial normalization (trimmed, lowercase,
// hyphens stripped) so alternative spellings of the same physical EBS disk (e.g. "vol-0abc" vs "vol0abc") always map
// to one single lock/floor/quarantine entry.
func canonicalVolumeKey(volID string) string {
	return jail.NormalizeVolumeSerial(volID)
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func checkpointVolumeMetaMatch(a, b vm.CheckpointVolumeMeta) bool {
	return canonicalVolumeKey(a.VolumeID) != "" &&
		canonicalVolumeKey(a.VolumeID) == canonicalVolumeKey(b.VolumeID) &&
		a.Slot == b.Slot &&
		a.MountPath == b.MountPath &&
		stringSlicesEqual(a.BindPaths, b.BindPaths) &&
		a.SizeGb == b.SizeGb &&
		strings.EqualFold(a.FSUUID, b.FSUUID) &&
		a.AvailabilityZone == b.AvailabilityZone &&
		a.Frozen == b.Frozen &&
		a.FrozenContentGen == b.FrozenContentGen &&
		a.FreezeOpSeq == b.FreezeOpSeq &&
		a.AttachmentGen == b.AttachmentGen
}

type inFlightFormat struct {
	token string
	done  chan struct{}
	res   jail.FormatResult
	err   error
}

type persistedVolumeLedger struct {
	Locks           map[string]*VolumeLock              `json:"locks"`
	Idle            map[string]*IdleVolume              `json:"idle"`
	Quarantined     map[string]string                   `json:"quarantined"`
	QuarantinedMeta map[string]*QuarantinedVolumeMeta   `json:"quarantinedMeta,omitempty"`
	GenFloors       map[string]int64                    `json:"genFloors"`
	FreezeSeq       map[string]uint64                   `json:"freezeSeq"`
	Formatting      map[string]*FormatReservation       `json:"formatting"`
	DetachReleases  map[string]control.VolumeReleaseAck `json:"detachReleases,omitempty"`
}

// VolumeLedger owns host-local persistent volume locks, idle-volume tracking, exclusive formatting reservations,
// quarantine records, persisted freezeOpId sequences, and the durable fsynced single-use resumeNonce journal.
type VolumeLedger struct {
	mu              sync.Mutex
	dir             string
	hostID          string
	attachmentCap   int
	locks           map[string]*VolumeLock
	idle            map[string]*IdleVolume
	quarantined     map[string]string
	quarantinedMeta map[string]*QuarantinedVolumeMeta
	genFloors       map[string]int64
	freezeSeq       map[string]uint64
	formatting      map[string]*FormatReservation
	inFlightFormats map[string]*inFlightFormat
	detachReleases  map[string]control.VolumeReleaseAck
	consumedNonces  map[string]bool
	now             func() time.Time
}

// NewVolumeLedger opens (or creates) the persistent volume ledger in dir and reconstructs locks, idle volumes,
// quarantine records, freezeOpId sequences, formatting reservations, and consumed resume nonces from disk.
func NewVolumeLedger(dir, hostID string, attachmentCap int) (*VolumeLedger, error) {
	l := &VolumeLedger{
		dir:             dir,
		hostID:          hostID,
		attachmentCap:   attachmentCap,
		locks:           map[string]*VolumeLock{},
		idle:            map[string]*IdleVolume{},
		quarantined:     map[string]string{},
		quarantinedMeta: map[string]*QuarantinedVolumeMeta{},
		genFloors:       map[string]int64{},
		freezeSeq:       map[string]uint64{},
		formatting:      map[string]*FormatReservation{},
		inFlightFormats: map[string]*inFlightFormat{},
		detachReleases:  map[string]control.VolumeReleaseAck{},
		consumedNonces:  map[string]bool{},
		now:             time.Now,
	}
	if dir == "" {
		return l, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir volume ledger %s: %w", dir, err)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "ledger.json")); err == nil {
		var p persistedVolumeLedger
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("parse volume ledger %s: %w", dir, err)
		}
		normalizedConflict := false
		type keyedLock struct {
			rawKey string
			v      *VolumeLock
		}
		locksByKey := map[string][]keyedLock{}
		for k, v := range p.Locks {
			if ck := canonicalVolumeKey(k); ck != "" && v != nil {
				locksByKey[ck] = append(locksByKey[ck], keyedLock{rawKey: k, v: v})
			}
		}
		for ck, list := range locksByKey {
			if len(list) == 1 {
				l.locks[ck] = list[0].v
				continue
			}
			normalizedConflict = true
			sort.Slice(list, func(i, j int) bool {
				a, b := list[i].v, list[j].v
				if a.AttachmentGen != b.AttachmentGen {
					return a.AttachmentGen < b.AttachmentGen
				}
				if a.ContentGen != b.ContentGen {
					return a.ContentGen < b.ContentGen
				}
				if a.SandboxID != b.SandboxID {
					return a.SandboxID < b.SandboxID
				}
				if a.Device != b.Device {
					return a.Device < b.Device
				}
				return list[i].rawKey < list[j].rawKey
			})
			var maxAtt, maxCnt int64
			ownerConflict := false
			genDisagree := false
			devConflict := false
			firstOwner := list[0].v.SandboxID
			devByAtt := map[int64]string{}
			for i, item := range list {
				v := item.v
				if v.AttachmentGen > maxAtt {
					maxAtt = v.AttachmentGen
				}
				if v.ContentGen > maxCnt {
					maxCnt = v.ContentGen
				}
				if v.SandboxID != firstOwner {
					ownerConflict = true
				}
				if i > 0 && list[i-1].v.ContentGen > v.ContentGen {
					genDisagree = true
				}
				if v.Device != "" {
					if prevDev, ok := devByAtt[v.AttachmentGen]; ok && prevDev != v.Device {
						devConflict = true
					} else if !ok {
						devByAtt[v.AttachmentGen] = v.Device
					}
				}
			}
			best := *list[len(list)-1].v
			best.AttachmentGen = maxAtt
			best.ContentGen = maxCnt
			best.State = "interrupted"
			best.Frozen = false
			l.locks[ck] = &best
			if ownerConflict || genDisagree || devConflict {
				l.recordQuarantineLocked(best.VolumeID, fmt.Sprintf("conflicting legacy volume lock spellings for %s (att %d, content %d)", ck, maxAtt, maxCnt), best.Device, maxAtt, maxCnt)
				if maxAtt > l.genFloors[ck] {
					l.genFloors[ck] = maxAtt
				}
			}
		}
		type keyedIdle struct {
			rawKey string
			v      *IdleVolume
		}
		idleByKey := map[string][]keyedIdle{}
		for k, v := range p.Idle {
			if ck := canonicalVolumeKey(k); ck != "" && v != nil {
				idleByKey[ck] = append(idleByKey[ck], keyedIdle{rawKey: k, v: v})
			}
		}
		for ck, list := range idleByKey {
			if len(list) == 1 {
				l.idle[ck] = list[0].v
				continue
			}
			normalizedConflict = true
			sort.Slice(list, func(i, j int) bool {
				a, b := list[i].v, list[j].v
				if a.AttachmentGen != b.AttachmentGen {
					return a.AttachmentGen < b.AttachmentGen
				}
				if a.ContentGen != b.ContentGen {
					return a.ContentGen < b.ContentGen
				}
				ua, ub := strings.ToLower(a.FSUUID), strings.ToLower(b.FSUUID)
				if ua != ub {
					return ua < ub
				}
				if a.Device != b.Device {
					return a.Device < b.Device
				}
				return list[i].rawKey < list[j].rawKey
			})
			var maxAtt, maxCnt int64
			genDisagree := false
			uuidConflict := false
			devConflict := false
			uuidByAtt := map[int64]string{}
			devByAtt := map[int64]string{}
			for i, item := range list {
				v := item.v
				if v.AttachmentGen > maxAtt {
					maxAtt = v.AttachmentGen
				}
				if v.ContentGen > maxCnt {
					maxCnt = v.ContentGen
				}
				if i > 0 && list[i-1].v.ContentGen > v.ContentGen {
					genDisagree = true
				}
				if v.FSUUID != "" {
					if prevUUID, ok := uuidByAtt[v.AttachmentGen]; ok && !strings.EqualFold(prevUUID, v.FSUUID) {
						uuidConflict = true
					} else if !ok {
						uuidByAtt[v.AttachmentGen] = v.FSUUID
					}
				}
				if v.Device != "" {
					if prevDev, ok := devByAtt[v.AttachmentGen]; ok && prevDev != v.Device {
						devConflict = true
					} else if !ok {
						devByAtt[v.AttachmentGen] = v.Device
					}
				}
			}
			best := *list[len(list)-1].v
			if genDisagree || uuidConflict || devConflict {
				l.recordQuarantineLocked(best.VolumeID, fmt.Sprintf("conflicting legacy idle volume spellings for %s (att %d, content %d)", ck, maxAtt, maxCnt), best.Device, maxAtt, maxCnt)
				if maxAtt > l.genFloors[ck] {
					l.genFloors[ck] = maxAtt
				}
				continue
			}
			best.AttachmentGen = maxAtt
			best.ContentGen = maxCnt
			l.idle[ck] = &best
		}
		for k, v := range p.Quarantined {
			if ck := canonicalVolumeKey(k); ck != "" {
				l.quarantined[ck] = v
			}
		}
		for k, v := range p.QuarantinedMeta {
			if ck := canonicalVolumeKey(k); ck != "" && v != nil {
				if prev, dup := l.quarantinedMeta[ck]; !dup || v.AttachmentGen >= prev.AttachmentGen {
					l.quarantinedMeta[ck] = v
				}
			}
		}
		for k, v := range p.GenFloors {
			if ck := canonicalVolumeKey(k); ck != "" && v > l.genFloors[ck] {
				l.genFloors[ck] = v
			}
		}
		if p.FreezeSeq != nil {
			l.freezeSeq = p.FreezeSeq
		}
		for k, v := range p.Formatting {
			ck := canonicalVolumeKey(k)
			if ck == "" || v == nil {
				continue
			}
			if _, dup := l.formatting[ck]; dup {
				normalizedConflict = true
				l.recordQuarantineLocked(v.VolumeID, fmt.Sprintf("conflicting legacy formatting reservations for %s", ck), v.Device, v.AttachmentGen, 0)
				delete(l.formatting, ck)
				continue
			}
			l.formatting[ck] = v
		}
		for k, v := range p.DetachReleases {
			if ck := canonicalVolumeKey(k); ck != "" {
				if prev, dup := l.detachReleases[ck]; !dup || v.AttachmentGen > prev.AttachmentGen {
					l.detachReleases[ck] = v
				}
			}
		}
		// Never allow a conflicting lock + idle pair on the same canonical volume across legacy spellings.
		for ck, lk := range l.locks {
			if iv, hasIdle := l.idle[ck]; hasIdle {
				normalizedConflict = true
				if iv.AttachmentGen > lk.AttachmentGen || iv.ContentGen > lk.ContentGen {
					l.recordQuarantineLocked(lk.VolumeID, fmt.Sprintf("conflicting lock and newer idle record for %s across legacy spellings", ck), lk.Device, max(lk.AttachmentGen, iv.AttachmentGen), max(lk.ContentGen, iv.ContentGen))
				}
				delete(l.idle, ck)
			}
		}
		if normalizedConflict {
			if err := l.persistLocked(); err != nil {
				return nil, fmt.Errorf("persist normalized volume ledger: %w", err)
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read volume ledger: %w", err)
	}
	if f, err := os.Open(filepath.Join(dir, "resume-nonces.log")); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			n := strings.TrimSpace(sc.Text())
			if n != "" {
				l.consumedNonces[n] = true
			}
		}
		_ = f.Close()
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("read resume-nonces.log: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("open resume-nonces.log: %w", err)
	}
	return l, nil
}

func (l *VolumeLedger) persistLocked() error {
	if l.dir == "" {
		return nil
	}
	p := persistedVolumeLedger{
		Locks:           l.locks,
		Idle:            l.idle,
		Quarantined:     l.quarantined,
		QuarantinedMeta: l.quarantinedMeta,
		GenFloors:       l.genFloors,
		FreezeSeq:       l.freezeSeq,
		Formatting:      l.formatting,
		DetachReleases:  l.detachReleases,
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	tmp := filepath.Join(l.dir, "ledger.json.tmp")
	dst := filepath.Join(l.dir, "ledger.json")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	df, err := os.Open(l.dir)
	if err != nil {
		return fmt.Errorf("open ledger dir for sync: %w", err)
	}
	syncErr := df.Sync()
	_ = df.Close()
	if syncErr != nil {
		return fmt.Errorf("fsync ledger dir: %w", syncErr)
	}
	return nil
}

func (l *VolumeLedger) appendNonceDurableLocked(nonce string) error {
	if l.dir == "" {
		l.consumedNonces[nonce] = true
		return nil
	}
	p := filepath.Join(l.dir, "resume-nonces.log")
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open resume-nonces.log: %w", err)
	}
	if _, err := f.WriteString(nonce + "\n"); err != nil {
		_ = f.Close()
		return fmt.Errorf("write resume-nonces.log: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("fsync resume-nonces.log: %w", err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	l.consumedNonces[nonce] = true
	return nil
}

// ReconcileStartup reconciles persisted volume locks and interrupted formatting reservations against live recovered
// sandboxes before HTTP serving begins. Any lock whose sandbox is absent from liveSandboxes (or any in-flight
// formatting interrupted by a crash) is safely quarantined rather than silently dropped.
func (l *VolumeLedger) ReconcileStartup(liveSandboxes map[string]bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	changed := false
	for key, lk := range l.locks {
		if !liveSandboxes[lk.SandboxID] {
			if lk.State != "interrupted" || lk.Frozen {
				lk.State = "interrupted"
				lk.Frozen = false
				l.locks[key] = lk
				changed = true
			}
			if _, already := l.quarantined[key]; !already {
				l.recordQuarantineLocked(lk.VolumeID, fmt.Sprintf("orphaned volume lock for sandbox %s across daemon restart", lk.SandboxID), lk.Device, lk.AttachmentGen, lk.ContentGen)
				changed = true
			}
		} else if lk.State == "draining" {
			// A paused release interrupted by a daemon restart (or failed final persist) must never strand the lock in
			// "draining": no live VMM survives restart, so restore "paused" (if frozen) or "interrupted" for safe retry.
			if lk.Frozen {
				lk.State = "paused"
			} else {
				lk.State = "interrupted"
			}
			l.locks[key] = lk
			changed = true
		}
	}
	for key, fr := range l.formatting {
		delete(l.formatting, key)
		delete(l.idle, key)
		if _, already := l.quarantined[key]; !already {
			l.recordQuarantineLocked(fr.VolumeID, fmt.Sprintf("formatting interrupted across daemon restart for %s", fr.VolumeID), fr.Device, fr.AttachmentGen, 0)
		}
		changed = true
	}
	if changed {
		return l.persistLocked()
	}
	return nil
}

func canonicalMountTarget(p string) (string, error) {
	if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return "", fmt.Errorf("mountPath %q must be a valid absolute path", p)
	}
	clean := filepath.Clean(p)
	if clean != p || clean == "/" {
		return "", fmt.Errorf("mountPath %q must be canonical and non-root", p)
	}
	return clean, nil
}

// DeduplicateVolumeSpecs validates committed formatting metadata, canonicalizes every primary and bind mount path,
// rejects duplicate/overlapping targets or conflicting metadata across duplicate physical volumeIds, and enforces the
// 4-slot physical limit.
func DeduplicateVolumeSpecs(specs []VolumeSpec) ([]VolumeSpec, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	out := make([]VolumeSpec, 0, len(specs))
	byID := make(map[string]int, len(specs))
	usedTargets := make(map[string]string, len(specs))
	claimTarget := func(target, volID string) error {
		clean, err := canonicalMountTarget(target)
		if err != nil {
			return err
		}
		for prevTarget, prevVol := range usedTargets {
			if clean == prevTarget {
				return fmt.Errorf("duplicate mount target %q (volumes %s and %s)", clean, prevVol, volID)
			}
			if strings.HasPrefix(clean, prevTarget+"/") || strings.HasPrefix(prevTarget, clean+"/") {
				return fmt.Errorf("overlapping nested mount targets %q and %q (volumes %s and %s)", prevTarget, clean, prevVol, volID)
			}
		}
		usedTargets[clean] = volID
		return nil
	}

	for _, s := range specs {
		key := canonicalVolumeKey(s.VolumeID)
		if key == "" {
			return nil, errors.New("volumeId is required")
		}
		if s.FormatState != "formatted" || strings.TrimSpace(s.FSUUID) == "" || strings.TrimSpace(s.FormatToken) != "" {
			return nil, fmt.Errorf("%w: volume %s (formatState=%q fsUuid=%q)", ErrVolumeUnformatted, s.VolumeID, s.FormatState, s.FSUUID)
		}
		if s.SizeGb <= 0 {
			return nil, fmt.Errorf("volume %s sizeGb must be > 0", s.VolumeID)
		}
		if s.AttachmentGen <= 0 || s.ContentGen <= 0 {
			return nil, fmt.Errorf("volume %s must carry positive attachmentGen (%d) and contentGen (%d)", s.VolumeID, s.AttachmentGen, s.ContentGen)
		}
		if err := claimTarget(s.MountPath, s.VolumeID); err != nil {
			return nil, err
		}
		for _, bp := range s.BindPaths {
			if err := claimTarget(bp, s.VolumeID); err != nil {
				return nil, err
			}
		}
		if idx, exists := byID[key]; exists {
			existing := &out[idx]
			if existing.SizeGb != s.SizeGb || !strings.EqualFold(existing.FSUUID, s.FSUUID) ||
				existing.AttachmentGen != s.AttachmentGen || existing.ContentGen != s.ContentGen ||
				(existing.Device != "" && s.Device != "" && existing.Device != s.Device) ||
				(existing.AvailabilityZone != "" && s.AvailabilityZone != "" && existing.AvailabilityZone != s.AvailabilityZone) {
				return nil, fmt.Errorf("conflicting metadata for duplicate physical volume %s", s.VolumeID)
			}
			if existing.Device == "" {
				existing.Device = s.Device
			}
			if existing.AvailabilityZone == "" {
				existing.AvailabilityZone = s.AvailabilityZone
			}
			existing.BindPaths = append(existing.BindPaths, s.MountPath)
			existing.BindPaths = append(existing.BindPaths, s.BindPaths...)
			continue
		}
		if len(out) >= jail.MaxVolumeSlots {
			return nil, fmt.Errorf("at most %d physical volumes can be attached to a microVM", jail.MaxVolumeSlots)
		}
		byID[key] = len(out)
		cp := s
		cp.BindPaths = append([]string(nil), s.BindPaths...)
		out = append(out, cp)
	}
	return out, nil
}

// AcquireBatch atomically locks all deduplicated physical volumes for sandboxID, refusing with ErrVolumeInUse if any
// volume is already locked, actively formatting, quarantined, or stale-generation (against both detach floors AND
// existing idle/lock generations). Persists locks before returning.
func (l *VolumeLedger) AcquireBatch(sandboxID string, specs []VolumeSpec) ([]VolumeSpec, error) {
	dedup, err := DeduplicateVolumeSpecs(specs)
	if err != nil {
		return nil, err
	}
	if len(dedup) == 0 {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	for _, v := range dedup {
		key := canonicalVolumeKey(v.VolumeID)
		if reason, q := l.quarantined[key]; q {
			return nil, fmt.Errorf("%w: %s (%s)", ErrVolumeQuarantined, v.VolumeID, reason)
		}
		if _, formatting := l.formatting[key]; formatting {
			return nil, fmt.Errorf("%w: %s is currently formatting", ErrVolumeInUse, v.VolumeID)
		}
		if existing, held := l.locks[key]; held {
			if existing.SandboxID != sandboxID {
				return nil, fmt.Errorf("%w: %s held by %s (%s)", ErrVolumeInUse, v.VolumeID, existing.SandboxID, existing.State)
			}
			if v.AttachmentGen <= existing.AttachmentGen || v.ContentGen < existing.ContentGen {
				return nil, fmt.Errorf("%w: %s gen (%d,%d) <= existing (%d,%d)", ErrStaleVolumeGeneration, v.VolumeID, v.AttachmentGen, v.ContentGen, existing.AttachmentGen, existing.ContentGen)
			}
		}
		if iv, ok := l.idle[key]; ok {
			if v.AttachmentGen <= iv.AttachmentGen || v.ContentGen < iv.ContentGen {
				return nil, fmt.Errorf("%w: %s gen (%d,%d) <= idle (%d,%d)", ErrStaleVolumeGeneration, v.VolumeID, v.AttachmentGen, v.ContentGen, iv.AttachmentGen, iv.ContentGen)
			}
		}
		if floor := l.genFloors[key]; v.AttachmentGen <= floor {
			return nil, fmt.Errorf("%w: %s attachmentGen %d <= floor %d", ErrStaleVolumeGeneration, v.VolumeID, v.AttachmentGen, floor)
		}
	}
	prevLocks := make(map[string]*VolumeLock, len(dedup))
	prevIdle := make(map[string]*IdleVolume, len(dedup))
	prevDetach := make(map[string]control.VolumeReleaseAck, len(dedup))
	for slot, v := range dedup {
		key := canonicalVolumeKey(v.VolumeID)
		if old, ok := l.locks[key]; ok {
			prevLocks[key] = old
		}
		if old, ok := l.idle[key]; ok {
			prevIdle[key] = old
		}
		if old, ok := l.detachReleases[key]; ok {
			prevDetach[key] = old
		}
		dev := v.Device
		if dev == "" && prevIdle[key] != nil {
			dev = prevIdle[key].Device
		}
		delete(l.idle, key)
		delete(l.detachReleases, key)
		l.locks[key] = &VolumeLock{
			VolumeID:         v.VolumeID,
			SandboxID:        sandboxID,
			Slot:             slot,
			Device:           dev,
			MountPath:        v.MountPath,
			BindPaths:        append([]string(nil), v.BindPaths...),
			SizeGb:           v.SizeGb,
			FSUUID:           v.FSUUID,
			AvailabilityZone: v.AvailabilityZone,
			AttachmentGen:    v.AttachmentGen,
			ContentGen:       v.ContentGen,
			State:            "in_use",
		}
	}
	if err := l.persistLocked(); err != nil {
		for _, v := range dedup {
			key := canonicalVolumeKey(v.VolumeID)
			if old, ok := prevLocks[key]; ok {
				l.locks[key] = old
			} else {
				delete(l.locks, key)
			}
			if old, ok := prevIdle[key]; ok {
				l.idle[key] = old
			}
			if old, ok := prevDetach[key]; ok {
				l.detachReleases[key] = old
			}
		}
		return nil, err
	}
	return dedup, nil
}

// AdoptPausedVolumes atomically reconstructs paused+frozen ledger locks and synchronizes freezeSeq when a host adopts
// a cross-host paused checkpoint for sandboxID. Optional overrides supply the controller's current destination-host
// AttachmentGen (bumped during evacuation) and destination EC2 Device without mutating FrozenContentGen. Returns an
// exact snapshot rollback closure that restores prior locks, idle entries, detach acks, and freezeSeq if adoption
// fails before publication.
func (l *VolumeLedger) AdoptPausedVolumes(
	sandboxID string,
	meta []vm.CheckpointVolumeMeta,
	overrides []AdoptedVolumeOverride,
) (func() error, error) {
	if len(meta) == 0 {
		return nil, nil
	}
	if len(meta) > jail.MaxVolumeSlots {
		return nil, fmt.Errorf("adopted checkpoint names %d volumes, exceeding max %d", len(meta), jail.MaxVolumeSlots)
	}
	overrideByKey := map[string]AdoptedVolumeOverride{}
	if len(overrides) > 0 {
		if len(overrides) != len(meta) {
			return nil, fmt.Errorf("adopted volume overrides count %d does not match checkpoint count %d", len(overrides), len(meta))
		}
		for _, ov := range overrides {
			ck := canonicalVolumeKey(ov.VolumeID)
			if ck == "" || ov.AttachmentGen <= 0 {
				return nil, fmt.Errorf("adopted volume override %q requires positive attachmentGen", ov.VolumeID)
			}
			if _, dup := overrideByKey[ck]; dup {
				return nil, fmt.Errorf("duplicate adopted volume override %s", ov.VolumeID)
			}
			overrideByKey[ck] = ov
		}
	}
	seenVol := map[string]bool{}
	seenSlot := map[int]bool{}
	var maxSeq uint64
	resolvedGen := make([]int64, len(meta))
	resolvedDev := make([]string, len(meta))
	for i, m := range meta {
		ck := canonicalVolumeKey(m.VolumeID)
		if ck == "" || strings.TrimSpace(m.FSUUID) == "" || m.SizeGb <= 0 || !m.Frozen || m.AttachmentGen <= 0 {
			return nil, fmt.Errorf("adopted volume %q has incomplete paused metadata", m.VolumeID)
		}
		if m.Slot < 0 || m.Slot >= jail.MaxVolumeSlots {
			return nil, fmt.Errorf("adopted volume %s has invalid slot %d", m.VolumeID, m.Slot)
		}
		if seenVol[ck] || seenSlot[m.Slot] {
			return nil, fmt.Errorf("adopted checkpoint has duplicate volume %s or slot %d", m.VolumeID, m.Slot)
		}
		seenVol[ck] = true
		seenSlot[m.Slot] = true
		attGen := m.AttachmentGen
		dev := ""
		if len(overrideByKey) > 0 {
			ov, ok := overrideByKey[ck]
			if !ok {
				return nil, fmt.Errorf("missing adopted volume override for %s", m.VolumeID)
			}
			if ov.AttachmentGen < m.AttachmentGen {
				return nil, fmt.Errorf("%w: adopted override attachmentGen %d < checkpoint attachmentGen %d for %s", ErrStaleVolumeGeneration, ov.AttachmentGen, m.AttachmentGen, m.VolumeID)
			}
			attGen = ov.AttachmentGen
			dev = ov.Device
		}
		resolvedGen[i] = attGen
		resolvedDev[i] = dev
		if m.FreezeOpSeq > maxSeq {
			maxSeq = m.FreezeOpSeq
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, m := range meta {
		ck := canonicalVolumeKey(m.VolumeID)
		attGen := resolvedGen[i]
		if reason, q := l.quarantined[ck]; q {
			return nil, fmt.Errorf("%w: %s (%s)", ErrVolumeQuarantined, m.VolumeID, reason)
		}
		if _, formatting := l.formatting[ck]; formatting {
			return nil, fmt.Errorf("%w: %s is currently formatting", ErrVolumeInUse, m.VolumeID)
		}
		if existing, held := l.locks[ck]; held {
			if existing.SandboxID != sandboxID {
				return nil, fmt.Errorf("%w: %s held by %s (%s)", ErrVolumeInUse, m.VolumeID, existing.SandboxID, existing.State)
			}
			if attGen < existing.AttachmentGen {
				return nil, fmt.Errorf("%w: %s attachmentGen %d < existing lock %d", ErrStaleVolumeGeneration, m.VolumeID, attGen, existing.AttachmentGen)
			}
			if m.FrozenContentGen < existing.ContentGen {
				return nil, fmt.Errorf("%w: %s frozenContentGen %d < existing lock contentGen %d", ErrStaleVolumeGeneration, m.VolumeID, m.FrozenContentGen, existing.ContentGen)
			}
		}
		if iv, ok := l.idle[ck]; ok {
			if attGen <= iv.AttachmentGen {
				return nil, fmt.Errorf("%w: %s attachmentGen %d <= idle %d", ErrStaleVolumeGeneration, m.VolumeID, attGen, iv.AttachmentGen)
			}
			if m.FrozenContentGen < iv.ContentGen {
				return nil, fmt.Errorf("%w: %s frozenContentGen %d < idle contentGen %d", ErrStaleVolumeGeneration, m.VolumeID, m.FrozenContentGen, iv.ContentGen)
			}
		}
		if floor := l.genFloors[ck]; attGen <= floor {
			return nil, fmt.Errorf("%w: %s attachmentGen %d <= floor %d", ErrStaleVolumeGeneration, m.VolumeID, attGen, floor)
		}
	}
	prevLocks := make(map[string]*VolumeLock, len(meta))
	prevIdle := make(map[string]*IdleVolume, len(meta))
	prevDetach := make(map[string]control.VolumeReleaseAck, len(meta))
	prevSeq := l.freezeSeq[sandboxID]
	adoptedKeys := make([]string, 0, len(meta))
	for i, m := range meta {
		ck := canonicalVolumeKey(m.VolumeID)
		adoptedKeys = append(adoptedKeys, ck)
		if old, ok := l.locks[ck]; ok {
			cp := *old
			prevLocks[ck] = &cp
		}
		if old, ok := l.idle[ck]; ok {
			cp := *old
			prevIdle[ck] = &cp
		}
		if old, ok := l.detachReleases[ck]; ok {
			prevDetach[ck] = old
		}
		dev := resolvedDev[i]
		if dev == "" && prevIdle[ck] != nil {
			dev = prevIdle[ck].Device
		}
		delete(l.idle, ck)
		delete(l.detachReleases, ck)
		l.locks[ck] = &VolumeLock{
			VolumeID:         m.VolumeID,
			SandboxID:        sandboxID,
			Slot:             m.Slot,
			Device:           dev,
			MountPath:        m.MountPath,
			BindPaths:        append([]string(nil), m.BindPaths...),
			SizeGb:           m.SizeGb,
			FSUUID:           m.FSUUID,
			AvailabilityZone: m.AvailabilityZone,
			AttachmentGen:    resolvedGen[i],
			ContentGen:       m.FrozenContentGen,
			FrozenContentGen: m.FrozenContentGen,
			Frozen:           true,
			State:            "paused",
		}
	}
	if maxSeq > l.freezeSeq[sandboxID] {
		l.freezeSeq[sandboxID] = maxSeq
	}
	restoreLocked := func() {
		for _, ck := range adoptedKeys {
			if old, ok := prevLocks[ck]; ok {
				l.locks[ck] = old
			} else {
				delete(l.locks, ck)
			}
			if old, ok := prevIdle[ck]; ok {
				l.idle[ck] = old
			}
			if old, ok := prevDetach[ck]; ok {
				l.detachReleases[ck] = old
			}
		}
		l.freezeSeq[sandboxID] = prevSeq
	}
	if err := l.persistLocked(); err != nil {
		restoreLocked()
		return nil, err
	}
	rollback := func() error {
		l.mu.Lock()
		defer l.mu.Unlock()
		restoreLocked()
		return l.persistLocked()
	}
	return rollback, nil
}

// LocksForSandbox returns a deterministic slot-ordered copy of locks held by sandboxID.
func (l *VolumeLedger) LocksForSandbox(sandboxID string) []VolumeLock {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []VolumeLock
	for _, lk := range l.locks {
		if lk.SandboxID == sandboxID {
			cp := *lk
			cp.BindPaths = append([]string(nil), lk.BindPaths...)
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

// CheckpointMetaForSandbox returns authoritative volume metadata (including persisted freezeOpSeq and frozenContentGen)
// to be committed alongside a frozen checkpoint.
func (l *VolumeLedger) CheckpointMetaForSandbox(sandboxID string) []vm.CheckpointVolumeMeta {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	seq := l.freezeSeq[sandboxID]
	var out []vm.CheckpointVolumeMeta
	for _, lk := range l.locks {
		if lk.SandboxID != sandboxID {
			continue
		}
		out = append(out, vm.CheckpointVolumeMeta{
			VolumeID:         lk.VolumeID,
			Slot:             lk.Slot,
			MountPath:        lk.MountPath,
			BindPaths:        append([]string(nil), lk.BindPaths...),
			SizeGb:           lk.SizeGb,
			FSUUID:           lk.FSUUID,
			AvailabilityZone: lk.AvailabilityZone,
			Frozen:           lk.Frozen,
			FrozenContentGen: lk.FrozenContentGen,
			FreezeOpSeq:      seq,
			AttachmentGen:    lk.AttachmentGen,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

// NextFreezeOpID allocates and durably persists the next monotonically increasing freezeOpId for sandboxID so daemon
// restarts never issue an older freezeOpId to a restored guest.
func (l *VolumeLedger) NextFreezeOpID(sandboxID string) (uint64, error) {
	ids, err := l.AllocFreezeOpIDs(sandboxID, 1)
	if err != nil {
		return 0, err
	}
	return ids[0], nil
}

// AllocFreezeOpIDs atomically reserves and durably persists count consecutive freezeOpIds for sandboxID in a single
// persistLocked call so multi-volume freeze/thaw sequences never fail mid-sequence on disk persistence.
func (l *VolumeLedger) AllocFreezeOpIDs(sandboxID string, count int) ([]uint64, error) {
	if count <= 0 {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	prev := l.freezeSeq[sandboxID]
	l.freezeSeq[sandboxID] = prev + uint64(count)
	if err := l.persistLocked(); err != nil {
		l.freezeSeq[sandboxID] = prev
		return nil, err
	}
	out := make([]uint64, count)
	for i := 0; i < count; i++ {
		out[i] = prev + uint64(i+1)
	}
	return out, nil
}

// SyncFreezeOpSeq ensures the host's freezeSeq for sandboxID is at least minSeq (used when adopting a checkpoint).
func (l *VolumeLedger) SyncFreezeOpSeq(sandboxID string, minSeq uint64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if minSeq > l.freezeSeq[sandboxID] {
		l.freezeSeq[sandboxID] = minSeq
		return l.persistLocked()
	}
	return nil
}

// MarkPaused transitions all locks held by sandboxID to "paused" with frozen=true and persists atomically.
func (l *VolumeLedger) MarkPaused(sandboxID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, lk := range l.locks {
		if lk.SandboxID == sandboxID {
			lk.State = "paused"
			lk.Frozen = true
			lk.FrozenContentGen = lk.ContentGen
		}
	}
	return l.persistLocked()
}

// MarkInterrupted transitions all locks held by sandboxID to "interrupted" with frozen=false (invalidating frozen
// memory checkpoints while retaining exclusive ownership for fresh-guest recovery) and persists atomically.
func (l *VolumeLedger) MarkInterrupted(sandboxID, reason string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, lk := range l.locks {
		if lk.SandboxID == sandboxID {
			lk.State = "interrupted"
			lk.Frozen = false
		}
	}
	_ = reason
	return l.persistLocked()
}

// ValidateResumeAuth performs a pure read-only check of ResumeAuth against BOTH the host ledger locks and optional
// checkpoint metadata (without consuming ResumeNonce or advancing locks) so capacity refusals never burn authorization.
func (l *VolumeLedger) ValidateResumeAuth(sandboxID string, auth ResumeAuth, checkpointVols []vm.CheckpointVolumeMeta) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.validateResumeAuthLocked(sandboxID, auth, checkpointVols)
}

func (l *VolumeLedger) validateResumeAuthLocked(sandboxID string, auth ResumeAuth, checkpointVols []vm.CheckpointVolumeMeta) error {
	nonce := strings.TrimSpace(auth.ResumeNonce)
	if nonce == "" {
		return errors.New("resumeAuth.resumeNonce is required")
	}
	if l.consumedNonces[nonce] {
		return fmt.Errorf("%w: %s", ErrResumeNonceReplayed, nonce)
	}
	var held []*VolumeLock
	for _, lk := range l.locks {
		if lk.SandboxID == sandboxID {
			held = append(held, lk)
		}
	}
	if len(held) == 0 {
		return fmt.Errorf("%w: sandbox %s holds no volume locks on this host (checkpoint lists %d)", ErrResumeGenerationMismatch, sandboxID, len(checkpointVols))
	}
	if len(auth.Volumes) == 0 || len(held) != len(auth.Volumes) {
		return fmt.Errorf("%w: sandbox %s holds %d volume(s), resumeAuth names %d", ErrResumeGenerationMismatch, sandboxID, len(held), len(auth.Volumes))
	}
	if len(checkpointVols) != len(held) {
		return fmt.Errorf("%w: sandbox %s holds %d volume(s), checkpoint metadata lists %d", ErrResumeGenerationMismatch, sandboxID, len(held), len(checkpointVols))
	}
	byKey := make(map[string]ResumeVolumeExpectation, len(auth.Volumes))
	for _, exp := range auth.Volumes {
		ck := canonicalVolumeKey(exp.VolumeID)
		if ck == "" {
			return fmt.Errorf("%w: empty volumeId in resumeAuth", ErrResumeGenerationMismatch)
		}
		if _, dup := byKey[ck]; dup {
			return fmt.Errorf("%w: duplicate volume %s in resumeAuth", ErrResumeGenerationMismatch, exp.VolumeID)
		}
		byKey[ck] = exp
	}
	ckptByKey := make(map[string]vm.CheckpointVolumeMeta, len(checkpointVols))
	for _, cv := range checkpointVols {
		ck := canonicalVolumeKey(cv.VolumeID)
		if ck == "" {
			return fmt.Errorf("%w: empty volumeId in checkpoint metadata", ErrResumeGenerationMismatch)
		}
		if _, dup := ckptByKey[ck]; dup {
			return fmt.Errorf("%w: duplicate volume %s in checkpoint metadata", ErrResumeGenerationMismatch, cv.VolumeID)
		}
		ckptByKey[ck] = cv
	}
	curSeq := l.freezeSeq[sandboxID]
	for _, lk := range held {
		ck := canonicalVolumeKey(lk.VolumeID)
		if reason, q := l.quarantined[ck]; q {
			return fmt.Errorf("%w: %s (%s)", ErrVolumeQuarantined, lk.VolumeID, reason)
		}
		exp, ok := byKey[ck]
		if !ok {
			return fmt.Errorf("%w: missing volume %s in resumeAuth", ErrResumeGenerationMismatch, lk.VolumeID)
		}
		if lk.State != "paused" || !lk.Frozen {
			return fmt.Errorf("%w: volume %s is not paused+frozen (state=%s frozen=%v)", ErrResumeGenerationMismatch, lk.VolumeID, lk.State, lk.Frozen)
		}
		if lk.FrozenContentGen != exp.ExpectedFrozenContentGen {
			return fmt.Errorf("%w: volume %s frozenContentGen=%d want=%d", ErrResumeGenerationMismatch, lk.VolumeID, lk.FrozenContentGen, exp.ExpectedFrozenContentGen)
		}
		cv, has := ckptByKey[ck]
		if !has || !cv.Frozen || cv.Slot != lk.Slot || cv.MountPath != lk.MountPath ||
			!stringSlicesEqual(cv.BindPaths, lk.BindPaths) || cv.SizeGb != lk.SizeGb ||
			!strings.EqualFold(cv.FSUUID, lk.FSUUID) || cv.AvailabilityZone != lk.AvailabilityZone ||
			cv.FrozenContentGen != exp.ExpectedFrozenContentGen || cv.FreezeOpSeq > curSeq {
			return fmt.Errorf("%w: checkpoint metadata mismatch for volume %s", ErrResumeGenerationMismatch, lk.VolumeID)
		}
		if exp.NextContentGen <= lk.FrozenContentGen {
			return fmt.Errorf("%w: volume %s nextContentGen=%d must exceed frozenContentGen=%d", ErrResumeGenerationMismatch, lk.VolumeID, exp.NextContentGen, lk.FrozenContentGen)
		}
		if exp.AttachmentGen <= lk.AttachmentGen {
			return fmt.Errorf("%w: volume %s attachmentGen=%d must exceed current=%d", ErrStaleVolumeGeneration, lk.VolumeID, exp.AttachmentGen, lk.AttachmentGen)
		}
	}
	return nil
}

// CommitResumeAuth re-validates ResumeAuth under a SINGLE ledger lock immediately before Firecracker vCPUs resume,
// durably fsyncs ResumeNonce into resume-nonces.log, advances volume generations, and persists ledger.json (rolling
// back in-memory lock mutations if ledger persistence fails).
func (l *VolumeLedger) CommitResumeAuth(sandboxID string, auth ResumeAuth, checkpointVols []vm.CheckpointVolumeMeta) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.validateResumeAuthLocked(sandboxID, auth, checkpointVols); err != nil {
		return err
	}
	nonce := strings.TrimSpace(auth.ResumeNonce)
	byKey := make(map[string]ResumeVolumeExpectation, len(auth.Volumes))
	for _, exp := range auth.Volumes {
		byKey[canonicalVolumeKey(exp.VolumeID)] = exp
	}
	// Durably consume nonce BEFORE mutating locks or resuming vCPUs so replay is impossible across crashes.
	if err := l.appendNonceDurableLocked(nonce); err != nil {
		return err
	}
	type lockSnap struct {
		lk    *VolumeLock
		state VolumeLock
	}
	var snaps []lockSnap
	for _, lk := range l.locks {
		if lk.SandboxID != sandboxID {
			continue
		}
		snaps = append(snaps, lockSnap{lk: lk, state: *lk})
		exp := byKey[canonicalVolumeKey(lk.VolumeID)]
		lk.State = "in_use"
		lk.Frozen = false
		lk.ContentGen = exp.NextContentGen
		lk.AttachmentGen = exp.AttachmentGen
	}
	if err := l.persistLocked(); err != nil {
		for _, s := range snaps {
			*s.lk = s.state
		}
		return err
	}
	return nil
}

// AuthorizeAndConsumeResume is a convenience wrapper combining ValidateResumeAuth and CommitResumeAuth using the
// ledger's own checkpoint metadata snapshot.
func (l *VolumeLedger) AuthorizeAndConsumeResume(sandboxID string, auth ResumeAuth) error {
	return l.CommitResumeAuth(sandboxID, auth, l.CheckpointMetaForSandbox(sandboxID))
}

// ReleaseSandboxVolumes completes the common teardown release gate for sandboxID.
// Quarantined volumes NEVER move to Idle, and persistence errors fail closed (Released: false).
func (l *VolumeLedger) ReleaseSandboxVolumes(sandboxID string, gateOK bool, quarantineReason string) []control.VolumeReleaseAck {
	l.mu.Lock()
	defer l.mu.Unlock()

	nowMs := l.now().UnixMilli()
	type pendingRelease struct {
		key  string
		lock *VolumeLock
	}
	var pending []pendingRelease
	for key, lk := range l.locks {
		if lk.SandboxID == sandboxID {
			pending = append(pending, pendingRelease{key: key, lock: lk})
		}
	}
	sort.Slice(pending, func(i, j int) bool { return pending[i].lock.VolumeID < pending[j].lock.VolumeID })
	if len(pending) == 0 {
		return nil
	}

	acks := make([]control.VolumeReleaseAck, 0, len(pending))
	moved := make([]pendingRelease, 0, len(pending))
	for _, p := range pending {
		// Preserve existing quarantine exclusively: never release a quarantined volume back to idle.
		if existingQ, isQ := l.quarantined[p.key]; isQ || !gateOK {
			reason := existingQ
			if reason == "" {
				reason = quarantineReason
			}
			if reason == "" {
				reason = "teardown gate failed"
			}
			l.recordQuarantineLocked(p.lock.VolumeID, reason, p.lock.Device, p.lock.AttachmentGen, p.lock.ContentGen)
			delete(l.idle, p.key)
			acks = append(acks, control.VolumeReleaseAck{
				HostID:        l.hostID,
				VolumeID:      p.lock.VolumeID,
				AttachmentGen: p.lock.AttachmentGen,
				Released:      false,
				Quarantined:   true,
				Error:         reason,
			})
			continue
		}
		delete(l.locks, p.key)
		l.idle[p.key] = &IdleVolume{
			VolumeID:      p.lock.VolumeID,
			Device:        p.lock.Device,
			AttachmentGen: p.lock.AttachmentGen,
			ContentGen:    p.lock.ContentGen,
			IdleSinceMs:   nowMs,
			FSUUID:        p.lock.FSUUID,
		}
		moved = append(moved, p)
		// Do NOT cache sandbox->idle transitions in detachReleases: detachReleases is exclusively for host detach acks.
		acks = append(acks, control.VolumeReleaseAck{
			HostID:        l.hostID,
			VolumeID:      p.lock.VolumeID,
			AttachmentGen: p.lock.AttachmentGen,
			Released:      true,
		})
	}
	if err := l.persistLocked(); err != nil {
		// Roll back released locks and report Released=false on persistence failure (fail closed).
		for _, p := range moved {
			l.locks[p.key] = p.lock
			delete(l.idle, p.key)
		}
		for i := range acks {
			if acks[i].Released {
				acks[i].Released = false
				acks[i].Error = "persist volume release: " + err.Error()
			}
		}
	}
	return acks
}

func (l *VolumeLedger) recordQuarantineLocked(volumeID, reason, device string, attachmentGen, contentGen int64) {
	key := canonicalVolumeKey(volumeID)
	if key == "" {
		return
	}
	displayID := volumeID
	if device == "" || attachmentGen == 0 {
		if lk, ok := l.locks[key]; ok {
			if displayID == "" {
				displayID = lk.VolumeID
			}
			if device == "" {
				device = lk.Device
			}
			if attachmentGen == 0 {
				attachmentGen = lk.AttachmentGen
			}
			if contentGen == 0 {
				contentGen = lk.ContentGen
			}
		} else if iv, ok := l.idle[key]; ok {
			if displayID == "" {
				displayID = iv.VolumeID
			}
			if device == "" {
				device = iv.Device
			}
			if attachmentGen == 0 {
				attachmentGen = iv.AttachmentGen
			}
			if contentGen == 0 {
				contentGen = iv.ContentGen
			}
		} else if fr, ok := l.formatting[key]; ok {
			if displayID == "" {
				displayID = fr.VolumeID
			}
			if device == "" {
				device = fr.Device
			}
			if attachmentGen == 0 {
				attachmentGen = fr.AttachmentGen
			}
		} else if prev, ok := l.quarantinedMeta[key]; ok {
			if displayID == "" {
				displayID = prev.VolumeID
			}
			if device == "" {
				device = prev.Device
			}
			if attachmentGen == 0 {
				attachmentGen = prev.AttachmentGen
			}
			if contentGen == 0 {
				contentGen = prev.ContentGen
			}
		}
	}
	l.quarantined[key] = reason
	l.quarantinedMeta[key] = &QuarantinedVolumeMeta{
		VolumeID:      displayID,
		Device:        device,
		AttachmentGen: attachmentGen,
		ContentGen:    contentGen,
		Reason:        reason,
	}
	delete(l.detachReleases, key)
}

// QuarantineVolume marks a volume quarantined (preserving device/generation metadata) and persists immediately.
func (l *VolumeLedger) QuarantineVolume(volumeID, reason string) error {
	key := canonicalVolumeKey(volumeID)
	if key == "" {
		return errors.New("volumeId is required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.recordQuarantineLocked(volumeID, reason, "", 0, 0)
	delete(l.idle, key)
	delete(l.formatting, key)
	return l.persistLocked()
}

// BeginFormat acquires an exclusive durable formatting reservation for volumeID. Identical concurrent retries return
// coalesced=true and wait for the single reservation owner to complete instead of running mkfs.ext4 concurrently.
func (l *VolumeLedger) BeginFormat(volumeID, device, formatToken, expectedFSUUID string, attachmentGen int64) (coalesced bool, err error) {
	waiter, alreadyDone, err := l.beginFormatWithWaiter(volumeID, device, 0, formatToken, expectedFSUUID, attachmentGen)
	return waiter != nil || alreadyDone, err
}

func (l *VolumeLedger) beginFormatWithWaiter(volumeID, device string, expectedSizeBytes uint64, formatToken, expectedFSUUID string, attachmentGen int64) (waiter *inFlightFormat, alreadyCompleted bool, err error) {
	key := canonicalVolumeKey(volumeID)
	if key == "" {
		return nil, false, errors.New("volumeId is required")
	}
	if attachmentGen <= 0 {
		return nil, false, fmt.Errorf("%w: %s format requires positive attachmentGen", ErrStaleVolumeGeneration, volumeID)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if reason, q := l.quarantined[key]; q {
		return nil, false, fmt.Errorf("%w: %s (%s)", ErrVolumeQuarantined, volumeID, reason)
	}
	if lk, locked := l.locks[key]; locked {
		return nil, false, fmt.Errorf("%w: %s locked by %s", ErrVolumeInUse, volumeID, lk.SandboxID)
	}
	if existing, active := l.formatting[key]; active {
		if existing.FormatToken == formatToken &&
			existing.AttachmentGen == attachmentGen &&
			strings.EqualFold(existing.ExpectedFSUUID, expectedFSUUID) &&
			existing.Device == device &&
			existing.ExpectedSizeBytes == expectedSizeBytes {
			if inf, ok := l.inFlightFormats[key]; ok && inf.token == formatToken {
				return inf, false, nil
			}
			return nil, false, fmt.Errorf("%w: %s has an interrupted formatting reservation awaiting startup reconciliation", ErrVolumeInUse, volumeID)
		}
		return nil, false, fmt.Errorf("%w: %s is already formatting under another token/gen/device/size", ErrVolumeInUse, volumeID)
	}
	if iv, ok := l.idle[key]; ok {
		if iv.ContentGen > 0 {
			return nil, false, fmt.Errorf("%w: refusing to format volume %s with existing contentGen %d", ErrVolumeInUse, volumeID, iv.ContentGen)
		}
		// Exact idempotent replay after a lost format acknowledgement (design §3.2 / failure case 6):
		// allow read-only verification without re-running mkfs when every field matches the persisted completed format.
		if iv.AttachmentGen == attachmentGen &&
			iv.LastFormatToken != "" &&
			iv.LastFormatToken == formatToken &&
			strings.EqualFold(iv.FSUUID, expectedFSUUID) &&
			iv.Device == device &&
			iv.LastExpectedSizeBytes == expectedSizeBytes {
			return nil, true, nil
		}
		if attachmentGen <= iv.AttachmentGen {
			return nil, false, fmt.Errorf("%w: %s format attachmentGen %d <= idle %d", ErrStaleVolumeGeneration, volumeID, attachmentGen, iv.AttachmentGen)
		}
	}
	if floor := l.genFloors[key]; attachmentGen <= floor {
		return nil, false, fmt.Errorf("%w: %s attachmentGen %d <= floor %d", ErrStaleVolumeGeneration, volumeID, attachmentGen, floor)
	}
	var prevIdleCopy *IdleVolume
	if prevIdle := l.idle[key]; prevIdle != nil {
		cp := *prevIdle
		prevIdleCopy = &cp
	}
	var prevDetachCopy *control.VolumeReleaseAck
	if prevDetach, hadDetach := l.detachReleases[key]; hadDetach {
		cp := prevDetach
		prevDetachCopy = &cp
	}
	delete(l.idle, key)
	delete(l.detachReleases, key)
	l.formatting[key] = &FormatReservation{
		VolumeID:          volumeID,
		Device:            device,
		ExpectedSizeBytes: expectedSizeBytes,
		AttachmentGen:     attachmentGen,
		FormatToken:       formatToken,
		ExpectedFSUUID:    expectedFSUUID,
		PrevIdle:          prevIdleCopy,
		PrevDetach:        prevDetachCopy,
	}
	if err := l.persistLocked(); err != nil {
		delete(l.formatting, key)
		if prevIdleCopy != nil {
			l.idle[key] = prevIdleCopy
		}
		if prevDetachCopy != nil {
			l.detachReleases[key] = *prevDetachCopy
		}
		return nil, false, err
	}
	l.inFlightFormats[key] = &inFlightFormat{
		token: formatToken,
		done:  make(chan struct{}),
	}
	return nil, false, nil
}

// FinishFormat clears the exclusive formatting reservation and either records the volume in Idle (preserving the
// logical EC2 attachment device) or quarantines it on unexpected signature / identity errors.
func (l *VolumeLedger) FinishFormat(volumeID, formatToken, device, fsUUID string, attachmentGen int64, quarantineReason string) error {
	return l.finishFormatWithResult(volumeID, formatToken, device, 0, fsUUID, attachmentGen, quarantineReason, jail.FormatResult{FSUUID: fsUUID}, nil)
}

func (l *VolumeLedger) finishFormatWithResult(
	volumeID, formatToken, device string,
	expectedSizeBytes uint64,
	fsUUID string,
	attachmentGen int64,
	quarantineReason string,
	res jail.FormatResult,
	opErr error,
) error {
	key := canonicalVolumeKey(volumeID)
	l.mu.Lock()
	var inf *inFlightFormat
	if cur, ok := l.inFlightFormats[key]; ok && cur.token == formatToken {
		inf = cur
		delete(l.inFlightFormats, key)
	}
	var prevIdle *IdleVolume
	if cur, ok := l.idle[key]; ok && cur != nil {
		cp := *cur
		prevIdle = &cp
	}
	prevQuar, hadQuar := l.quarantined[key]
	var prevQuarMeta *QuarantinedVolumeMeta
	if cur, ok := l.quarantinedMeta[key]; ok && cur != nil {
		cp := *cur
		prevQuarMeta = &cp
	}
	prevDetach, hadDetach := l.detachReleases[key]
	var curRes *FormatReservation
	if cur, ok := l.formatting[key]; ok && cur.FormatToken == formatToken {
		curRes = cur
		if device == "" {
			device = cur.Device
		}
		if expectedSizeBytes == 0 {
			expectedSizeBytes = cur.ExpectedSizeBytes
		}
		delete(l.formatting, key)
	}
	if quarantineReason != "" {
		l.recordQuarantineLocked(volumeID, quarantineReason, device, attachmentGen, 0)
		delete(l.idle, key)
	} else if fsUUID != "" {
		l.idle[key] = &IdleVolume{
			VolumeID:              volumeID,
			Device:                device,
			AttachmentGen:         attachmentGen,
			IdleSinceMs:           l.now().UnixMilli(),
			FSUUID:                fsUUID,
			LastFormatToken:       formatToken,
			LastExpectedSizeBytes: expectedSizeBytes,
		}
	} else if curRes != nil {
		// Transient failure (e.g. device-discovery timeout): restore the prior idle entry / detach ack so earlier
		// generation guards are never erased.
		if curRes.PrevIdle != nil {
			l.idle[key] = curRes.PrevIdle
		}
		if curRes.PrevDetach != nil {
			l.detachReleases[key] = *curRes.PrevDetach
		}
	}
	persistErr := l.persistLocked()
	if persistErr != nil {
		// Roll back in-memory mutations when persistence fails so an unpersisted format completion is never published
		// to subsequent retries while disk still holds the active formatting reservation.
		if curRes != nil {
			l.formatting[key] = curRes
		}
		if prevIdle != nil {
			l.idle[key] = prevIdle
		} else {
			delete(l.idle, key)
		}
		if hadQuar {
			l.quarantined[key] = prevQuar
		} else {
			delete(l.quarantined, key)
		}
		if prevQuarMeta != nil {
			l.quarantinedMeta[key] = prevQuarMeta
		} else {
			delete(l.quarantinedMeta, key)
		}
		if hadDetach {
			l.detachReleases[key] = prevDetach
		} else {
			delete(l.detachReleases, key)
		}
	}
	l.mu.Unlock()
	if inf != nil {
		inf.res = res
		if opErr != nil {
			inf.err = errors.Join(opErr, persistErr)
		} else {
			inf.err = persistErr
		}
		close(inf.done)
	}
	return persistErr
}

// revalidateFormatReplay re-checks under l.mu that the volume has not been concurrently acquired, detached, formatted,
// or advanced while a format-replay disk verification ran; only when the exact idle format record still matches does
// it allow quarantine or replay acknowledgement.
func (l *VolumeLedger) revalidateFormatReplay(
	volumeID, device string,
	expectedSizeBytes uint64,
	formatToken, expectedFSUUID string,
	attachmentGen int64,
	quarantineReason string,
) error {
	key := canonicalVolumeKey(volumeID)
	l.mu.Lock()
	defer l.mu.Unlock()
	if reason, q := l.quarantined[key]; q {
		return fmt.Errorf("%w: %s (%s)", ErrVolumeQuarantined, volumeID, reason)
	}
	if lk, locked := l.locks[key]; locked {
		return fmt.Errorf("%w: %s concurrently acquired by %s during format replay", ErrVolumeInUse, volumeID, lk.SandboxID)
	}
	if _, active := l.formatting[key]; active {
		return fmt.Errorf("%w: %s concurrently formatting during format replay", ErrVolumeInUse, volumeID)
	}
	iv, ok := l.idle[key]
	if !ok ||
		iv.ContentGen != 0 ||
		iv.AttachmentGen != attachmentGen ||
		iv.LastFormatToken != formatToken ||
		!strings.EqualFold(iv.FSUUID, expectedFSUUID) ||
		iv.Device != device ||
		iv.LastExpectedSizeBytes != expectedSizeBytes {
		return fmt.Errorf("%w: %s state advanced during format replay", ErrStaleVolumeGeneration, volumeID)
	}
	if quarantineReason != "" {
		l.recordQuarantineLocked(volumeID, quarantineReason, device, attachmentGen, 0)
		delete(l.idle, key)
		return l.persistLocked()
	}
	return nil
}

// RecordIdleVolume adds a formatted idle EBS volume to the host's idle inventory.
func (l *VolumeLedger) RecordIdleVolume(volID, device, fsUUID string, attachmentGen int64) error {
	key := canonicalVolumeKey(volID)
	if key == "" {
		return errors.New("volumeId is required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, locked := l.locks[key]; locked {
		return fmt.Errorf("%w: %s is currently locked", ErrVolumeInUse, volID)
	}
	if _, q := l.quarantined[key]; q {
		return fmt.Errorf("%w: %s", ErrVolumeQuarantined, volID)
	}
	prevIdle := l.idle[key]
	prevDetach, hadDetach := l.detachReleases[key]
	delete(l.detachReleases, key)
	l.idle[key] = &IdleVolume{
		VolumeID:      volID,
		Device:        device,
		AttachmentGen: attachmentGen,
		IdleSinceMs:   l.now().UnixMilli(),
		FSUUID:        fsUUID,
	}
	if err := l.persistLocked(); err != nil {
		if prevIdle != nil {
			l.idle[key] = prevIdle
		} else {
			delete(l.idle, key)
		}
		if hadDetach {
			l.detachReleases[key] = prevDetach
		}
		return err
	}
	return nil
}

// ReleaseIdleVolume executes Protocol A / B host-side idle release: enforces strictly newer attachmentGen, replays
// persisted detach acks ONLY when the volume is no longer owned/idle/quarantined, verifies zero local locks or active
// formatting, removes from Idle, raises genFloors, and persists before returning Released=true.
func (l *VolumeLedger) ReleaseIdleVolume(volumeID string, attachmentGen int64) control.VolumeReleaseAck {
	key := canonicalVolumeKey(volumeID)
	if key == "" {
		return control.VolumeReleaseAck{HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen, Released: false, Error: "volumeId is required"}
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if lk, held := l.locks[key]; held {
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen, Released: false,
			Error: fmt.Sprintf("volume %s is locked by sandbox %s (%s)", volumeID, lk.SandboxID, lk.State),
		}
	}
	if _, formatting := l.formatting[key]; formatting {
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen, Released: false,
			Error: fmt.Sprintf("volume %s is currently formatting", volumeID),
		}
	}
	if reason, q := l.quarantined[key]; q {
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen, Released: false, Quarantined: true,
			Error: "volume quarantined: " + reason,
		}
	}
	if iv, ok := l.idle[key]; ok {
		if attachmentGen <= iv.AttachmentGen {
			return control.VolumeReleaseAck{
				HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen, Released: false,
				Error: fmt.Sprintf("stale release attachmentGen %d <= current idle attachmentGen %d", attachmentGen, iv.AttachmentGen),
			}
		}
	} else if prev, ok := l.detachReleases[key]; ok && prev.Released && prev.AttachmentGen == attachmentGen {
		return prev
	}
	if attachmentGen <= l.genFloors[key] {
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen, Released: false,
			Error: fmt.Sprintf("stale release attachmentGen %d <= floor %d", attachmentGen, l.genFloors[key]),
		}
	}
	prevIdle := l.idle[key]
	prevFloor := l.genFloors[key]
	prevDetach, hadDetach := l.detachReleases[key]
	delete(l.idle, key)
	l.genFloors[key] = attachmentGen
	ack := control.VolumeReleaseAck{
		HostID:        l.hostID,
		VolumeID:      volumeID,
		AttachmentGen: attachmentGen,
		Released:      true,
	}
	l.detachReleases[key] = ack
	if err := l.persistLocked(); err != nil {
		if prevIdle != nil {
			l.idle[key] = prevIdle
		}
		l.genFloors[key] = prevFloor
		if hadDetach {
			l.detachReleases[key] = prevDetach
		} else {
			delete(l.detachReleases, key)
		}
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen, Released: false, Error: err.Error(),
		}
	}
	return ack
}

// ReleasePausedVolume executes source-first paused evacuation release on a draining host: checks quarantine FIRST
// (even when a lock is still held), enforces strictly newer attachmentGen, replays persisted detach acks ONLY when
// already detached, stops the paused VMM (requiring verified exit + empty cgroup + unlink), rechecks exact ownership
// & draining state after the callback, removes the lock, raises genFloors, and persists before returning Released=true.
func (l *VolumeLedger) ReleasePausedVolume(volumeID string, attachmentGen int64, stopPaused func(sandboxID string) error) control.VolumeReleaseAck {
	key := canonicalVolumeKey(volumeID)
	if key == "" {
		return control.VolumeReleaseAck{HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen, Released: false, Error: "volumeId is required"}
	}
	l.mu.Lock()
	if reason, q := l.quarantined[key]; q {
		l.mu.Unlock()
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen,
			Released: false, Quarantined: true, Error: "volume quarantined: " + reason,
		}
	}
	lk, held := l.locks[key]
	if !held {
		if _, formatting := l.formatting[key]; formatting {
			l.mu.Unlock()
			return control.VolumeReleaseAck{
				HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen,
				Released: false, Error: fmt.Sprintf("volume %s is currently formatting", volumeID),
			}
		}
		if _, isIdle := l.idle[key]; !isIdle {
			if prev, ok := l.detachReleases[key]; ok && prev.Released && prev.AttachmentGen == attachmentGen {
				l.mu.Unlock()
				return prev
			}
		}
		if attachmentGen <= l.genFloors[key] {
			floor := l.genFloors[key]
			l.mu.Unlock()
			return control.VolumeReleaseAck{
				HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen,
				Released: false, Error: fmt.Sprintf("stale release attachmentGen %d <= floor %d", attachmentGen, floor),
			}
		}
		l.mu.Unlock()
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen,
			Released: false, Error: fmt.Sprintf("volume %s is not held by a paused sandbox on this host", volumeID),
		}
	}
	if attachmentGen <= lk.AttachmentGen {
		curGen := lk.AttachmentGen
		l.mu.Unlock()
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen,
			Released: false, Error: fmt.Sprintf("stale release attachmentGen %d <= paused lock attachmentGen %d", attachmentGen, curGen),
		}
	}
	if lk.State != "paused" {
		state := lk.State
		sbxID := lk.SandboxID
		l.mu.Unlock()
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen,
			Released: false, Error: fmt.Sprintf("volume %s is not paused (sandbox %s state=%s)", volumeID, sbxID, state),
		}
	}
	sbxID := lk.SandboxID
	origGen := lk.AttachmentGen
	lk.State = "draining"
	if err := l.persistLocked(); err != nil {
		lk.State = "paused"
		l.mu.Unlock()
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen,
			Released: false, Error: "persist draining state: " + err.Error(),
		}
	}
	l.mu.Unlock()

	if stopPaused == nil {
		_ = l.QuarantineVolume(volumeID, "release-paused-volume missing stopPaused callback")
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen,
			Released: false, Quarantined: true, Error: "missing stopPaused handler",
		}
	}
	if err := stopPaused(sbxID); err != nil {
		_ = l.QuarantineVolume(volumeID, "release-paused-volume stop failed: "+err.Error())
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen,
			Released: false, Quarantined: true, Error: err.Error(),
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if reason, q := l.quarantined[key]; q {
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen,
			Released: false, Quarantined: true, Error: "volume quarantined: " + reason,
		}
	}
	cur, stillHeld := l.locks[key]
	if !stillHeld || cur.SandboxID != sbxID || cur.AttachmentGen != origGen || cur.State != "draining" {
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen,
			Released: false, Error: "volume ownership changed during release-paused-volume",
		}
	}
	prevFloor := l.genFloors[key]
	prevDetach, hadDetach := l.detachReleases[key]
	delete(l.locks, key)
	delete(l.idle, key)
	l.genFloors[key] = attachmentGen
	ack := control.VolumeReleaseAck{
		HostID:        l.hostID,
		VolumeID:      volumeID,
		AttachmentGen: attachmentGen,
		Released:      true,
	}
	l.detachReleases[key] = ack
	if err := l.persistLocked(); err != nil {
		// Restore paused (not draining) so a retry after transient disk error (or daemon restart via ReconcileStartup)
		// can re-enter cleanly.
		cur.State = "paused"
		l.locks[key] = cur
		l.genFloors[key] = prevFloor
		if hadDetach {
			l.detachReleases[key] = prevDetach
		} else {
			delete(l.detachReleases, key)
		}
		return control.VolumeReleaseAck{
			HostID: l.hostID, VolumeID: volumeID, AttachmentGen: attachmentGen, Released: false, Error: err.Error(),
		}
	}
	return ack
}

// Report builds the StateReport.EBSAttachments snapshot without double-counting quarantined volumes, including active
// formatting reservations and preserved device/generation metadata for standalone quarantined volumes.
func (l *VolumeLedger) Report() *control.EBSAttachmentReport {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	rep := &control.EBSAttachmentReport{
		Cap: l.attachmentCap,
	}
	seen := map[string]bool{}
	for key, lk := range l.locks {
		seen[key] = true
		state := lk.State
		if _, q := l.quarantined[key]; q {
			state = "quarantined"
			rep.Quarantined++
		} else if state == "paused" {
			rep.Paused++
		} else {
			rep.Active++
		}
		rep.Volumes = append(rep.Volumes, control.EBSAttachmentEntry{
			VolumeID:      lk.VolumeID,
			Device:        lk.Device,
			State:         state,
			SandboxID:     lk.SandboxID,
			AttachmentGen: lk.AttachmentGen,
			ContentGen:    lk.ContentGen,
		})
	}
	for key, fr := range l.formatting {
		if seen[key] {
			continue
		}
		seen[key] = true
		if _, q := l.quarantined[key]; q {
			rep.Quarantined++
			rep.Volumes = append(rep.Volumes, control.EBSAttachmentEntry{
				VolumeID:      fr.VolumeID,
				Device:        fr.Device,
				State:         "quarantined",
				AttachmentGen: fr.AttachmentGen,
			})
			continue
		}
		rep.Active++
		rep.Volumes = append(rep.Volumes, control.EBSAttachmentEntry{
			VolumeID:      fr.VolumeID,
			Device:        fr.Device,
			State:         "formatting",
			AttachmentGen: fr.AttachmentGen,
		})
	}
	for key, iv := range l.idle {
		if seen[key] {
			continue
		}
		if _, q := l.quarantined[key]; q {
			continue
		}
		seen[key] = true
		rep.Idle++
		rep.Volumes = append(rep.Volumes, control.EBSAttachmentEntry{
			VolumeID:      iv.VolumeID,
			Device:        iv.Device,
			State:         "idle",
			AttachmentGen: iv.AttachmentGen,
			ContentGen:    iv.ContentGen,
			IdleSinceMs:   iv.IdleSinceMs,
		})
	}
	for key := range l.quarantined {
		if seen[key] {
			continue
		}
		rep.Quarantined++
		entry := control.EBSAttachmentEntry{
			VolumeID: key,
			State:    "quarantined",
		}
		if qm := l.quarantinedMeta[key]; qm != nil {
			if qm.VolumeID != "" {
				entry.VolumeID = qm.VolumeID
			}
			entry.Device = qm.Device
			entry.AttachmentGen = qm.AttachmentGen
			entry.ContentGen = qm.ContentGen
		}
		rep.Volumes = append(rep.Volumes, entry)
	}
	sort.Slice(rep.Volumes, func(i, j int) bool { return rep.Volumes[i].VolumeID < rep.Volumes[j].VolumeID })
	return rep
}

// guestVolumeController is the minimal guest-RPC interface implemented by *vm.Instance (and mocked in unit tests).
type guestVolumeController interface {
	FreezeVolume(ctx context.Context, slot int, freezeOpID uint64) (protocol.Event, error)
	ThawVolume(ctx context.Context, slot int, freezeOpID uint64) (protocol.Event, error)
	UmountVolume(ctx context.Context, slot int) (protocol.Event, error)
}

// FreezeSandboxVolumes executes deterministic slot-order FIFREEZE on all volumes held by sandboxID.
// Pre-allocates both freeze and worst-case unwind thaw opIDs in a single durable ledger write BEFORE freezing slot 0
// so a mid-freeze persistence error can never strand a partially frozen guest.
func FreezeSandboxVolumes(
	ctx context.Context,
	ledger *VolumeLedger,
	sandboxID string,
	guest guestVolumeController,
	thawTimeout time.Duration,
) error {
	locks := ledger.LocksForSandbox(sandboxID)
	if len(locks) == 0 {
		return nil
	}
	if thawTimeout <= 0 {
		thawTimeout = 5 * time.Second
	}
	// Reserve len(locks) freeze opIDs + len(locks) potential unwind thaw opIDs atomically BEFORE touching the guest.
	opIDs, err := ledger.AllocFreezeOpIDs(sandboxID, len(locks)*2)
	if err != nil {
		return fmt.Errorf("persist freezeOpIds: %w", err)
	}
	freezeIDs := opIDs[:len(locks)]
	thawIDs := opIDs[len(locks):]

	var frozenSlots []int
	for idx, lk := range locks {
		_, err = guest.FreezeVolume(ctx, lk.Slot, freezeIDs[idx])
		if err == nil {
			frozenSlots = append(frozenSlots, lk.Slot)
			continue
		}
		toThaw := append([]int(nil), frozenSlots...)
		toThaw = append(toThaw, lk.Slot)
		tctx, cancel := context.WithTimeout(context.Background(), thawTimeout)
		allThawed := true
		for i := len(toThaw) - 1; i >= 0; i-- {
			ev, terr := guest.ThawVolume(tctx, toThaw[i], thawIDs[len(toThaw)-1-i])
			if terr != nil || !ev.Thawed {
				allThawed = false
				break
			}
		}
		cancel()
		if !allThawed {
			return fmt.Errorf("%w: freeze slot %d failed (%v) and thaw could not be confirmed", ErrAmbiguousFreezeKillVMM, lk.Slot, err)
		}
		return fmt.Errorf("freeze volume slot %d failed (cleanly thawed): %w", lk.Slot, err)
	}
	return nil
}

// ThawSandboxVolumes confirms FITHAW on every volume slot held by sandboxID in reverse slot order after VM resume.
func ThawSandboxVolumes(ctx context.Context, ledger *VolumeLedger, sandboxID string, guest guestVolumeController) error {
	locks := ledger.LocksForSandbox(sandboxID)
	for i := len(locks) - 1; i >= 0; i-- {
		opID, err := ledger.NextFreezeOpID(sandboxID)
		if err != nil {
			return fmt.Errorf("persist thaw freezeOpId: %w", err)
		}
		ev, err := guest.ThawVolume(ctx, locks[i].Slot, opID)
		if err != nil || !ev.Thawed {
			return fmt.Errorf("thaw volume %s (slot %d): %w", locks[i].VolumeID, locks[i].Slot, err)
		}
	}
	return nil
}

// UmountSandboxVolumes runs clean syncfs+umount on every slot of a running VM (never called on paused/exited VMs).
func UmountSandboxVolumes(ctx context.Context, ledger *VolumeLedger, sandboxID string, guest guestVolumeController) error {
	locks := ledger.LocksForSandbox(sandboxID)
	var firstErr error
	for i := len(locks) - 1; i >= 0; i-- {
		if _, err := guest.UmountVolume(ctx, locks[i].Slot); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("umount volume %s (slot %d): %w", locks[i].VolumeID, locks[i].Slot, err)
		}
	}
	return firstErr
}

// VolumeTeardownParams describes the state-dependent teardown gate for deleting a volume-backed sandbox.
type VolumeTeardownParams struct {
	SandboxID        string
	VMMRunning       bool
	Guest            guestVolumeController
	StopAndWaitVMM   func() error
	UnlinkAllVolumes func() error
}

// TeardownSandboxVolumes executes Section 3.3's explicit state-branched teardown and common release gate.
// A failed clean syncfs/umount on a running VMM fails the gate (quarantining the volume rather than returning Released=true).
func TeardownSandboxVolumes(ctx context.Context, ledger *VolumeLedger, p VolumeTeardownParams) []control.VolumeReleaseAck {
	if ledger == nil || len(ledger.LocksForSandbox(p.SandboxID)) == 0 {
		return nil
	}
	gateOK := true
	var reasons []string
	if p.VMMRunning && p.Guest != nil {
		if err := UmountSandboxVolumes(ctx, ledger, p.SandboxID, p.Guest); err != nil {
			gateOK = false
			reasons = append(reasons, "umount: "+err.Error())
		}
	}
	if p.StopAndWaitVMM != nil {
		if err := p.StopAndWaitVMM(); err != nil {
			gateOK = false
			reasons = append(reasons, "vmm_exit: "+err.Error())
		}
	}
	if gateOK && p.UnlinkAllVolumes != nil {
		if err := p.UnlinkAllVolumes(); err != nil {
			gateOK = false
			reasons = append(reasons, "unlink: "+err.Error())
		}
	}
	return ledger.ReleaseSandboxVolumes(p.SandboxID, gateOK, strings.Join(reasons, "; "))
}

// FormatBlankVolume acquires an exclusive formatting reservation (coalescing identical retries onto the single owner
// without running concurrent mkfs.ext4), locates the attached EBS block device by serial, runs idempotent host-side
// mkfs.ext4 (lazy_journal_init=0, -U expectedFSUUID), quarantines on unexpected signatures, and records the logical
// EC2 device in Idle.
func FormatBlankVolume(
	ctx context.Context,
	ledger *VolumeLedger,
	volumeID string,
	ec2Device string,
	expectedSizeBytes uint64,
	expectedFSUUID string,
	formatToken string,
	attachmentGen int64,
) (jail.FormatResult, error) {
	alreadyCompleted := false
	if ledger != nil {
		waiter, done, err := ledger.beginFormatWithWaiter(volumeID, ec2Device, expectedSizeBytes, formatToken, expectedFSUUID, attachmentGen)
		if err != nil {
			return jail.FormatResult{}, err
		}
		if waiter != nil {
			// Coalesced duplicate retry: wait exclusively on the single reservation owner instead of running mkfs.
			select {
			case <-waiter.done:
				return waiter.res, waiter.err
			case <-ctx.Done():
				return jail.FormatResult{}, ctx.Err()
			}
		}
		alreadyCompleted = done
	}
	devName, _, err := jail.WaitForEBSDevice(ctx, volumeID, 20*time.Millisecond)
	if err != nil {
		if ledger != nil && !alreadyCompleted {
			if ferr := ledger.finishFormatWithResult(volumeID, formatToken, ec2Device, expectedSizeBytes, "", attachmentGen, "", jail.FormatResult{}, err); ferr != nil {
				err = errors.Join(err, fmt.Errorf("finish failed format reservation: %w", ferr))
			}
		}
		return jail.FormatResult{}, err
	}
	if alreadyCompleted {
		// Idempotent replay of a completed format (lost acknowledgement): verify on-disk identity and ext4 UUID
		// with an empty formatToken so mkfs.ext4 can never run on replay, then revalidate ownership and generation
		// under the ledger mutex before applying quarantine or returning success.
		res, err := jail.FormatVolumeIdempotent(ctx, devName, volumeID, expectedFSUUID, "", expectedSizeBytes)
		if ledger != nil {
			qReason := ""
			if err != nil && (errors.Is(err, jail.ErrUnexpectedSignature) || errors.Is(err, jail.ErrDeviceIdentityMismatch)) {
				qReason = err.Error()
			}
			if verr := ledger.revalidateFormatReplay(volumeID, ec2Device, expectedSizeBytes, formatToken, expectedFSUUID, attachmentGen, qReason); verr != nil {
				if qReason != "" && !errors.Is(verr, ErrStaleVolumeGeneration) && !errors.Is(verr, ErrVolumeInUse) {
					return jail.FormatResult{}, errors.Join(err, verr)
				}
				return jail.FormatResult{}, verr
			}
		}
		if err != nil {
			return jail.FormatResult{}, err
		}
		return res, nil
	}
	res, err := jail.FormatVolumeIdempotent(ctx, devName, volumeID, expectedFSUUID, formatToken, expectedSizeBytes)
	if err != nil {
		qReason := ""
		if errors.Is(err, jail.ErrUnexpectedSignature) || errors.Is(err, jail.ErrDeviceIdentityMismatch) {
			qReason = err.Error()
		}
		if ledger != nil {
			if ferr := ledger.finishFormatWithResult(volumeID, formatToken, ec2Device, expectedSizeBytes, "", attachmentGen, qReason, jail.FormatResult{}, err); ferr != nil {
				err = errors.Join(err, fmt.Errorf("finish failed format reservation: %w", ferr))
			}
		}
		return jail.FormatResult{}, err
	}
	if ledger != nil {
		if ferr := ledger.finishFormatWithResult(volumeID, formatToken, ec2Device, expectedSizeBytes, res.FSUUID, attachmentGen, "", res, nil); ferr != nil {
			return jail.FormatResult{}, ferr
		}
	}
	return res, nil
}
