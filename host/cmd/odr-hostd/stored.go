package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/secretproxy"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

const (
	defaultStoredFlushTimeout    = 90 * time.Second
	defaultStoredShutdownTimeout = 95 * time.Second
	initialConnectWait           = 5 * time.Second
)

// StoredConfig configures stored checkpoints in S3 (host/internal/stored, issue 70 / issue 602).
// When nil or Bucket is empty, sandboxes remain local-only (unencrypted local disk, preserving 78 ms local wake).
type StoredConfig struct {
	Bucket string `json:"bucket"`
	Region string `json:"region"`
	// Bin is the blink-store binary path (default "blink-store").
	Bin string `json:"bin,omitempty"`
	// EverySeconds is the cadence for checkpointing and uploading running sandboxes (default 60 s).
	EverySeconds int `json:"everySeconds,omitempty"`
	// Bases maps template name to its base golden image id; falls back to templateVersions(c) or the template name.
	Bases map[string]string `json:"bases,omitempty"`
	// FullUploadReserveMiB is the memory a sandbox's first upload (its whole checkpoint, built in memory) leaves the
	// host besides what it needs (fullUploads); default 1024.
	FullUploadReserveMiB int `json:"fullUploadReserveMiB,omitempty"`
	// NativeS3 controls whether BlinkStore uses the in-process Go warm-pool S3 client for GetHead, PutHead, Fetch,
	// and FetchChain (default true when nil). Set false to fall back to the blink-store subprocess path.
	NativeS3 *bool `json:"nativeS3,omitempty"`
	// ReadBuckets are the other stored-state buckets this host wakes checkpoints from: those of its residency's other
	// regions, where hosts of those regions stored their sandboxes' chains. A sandbox woken from one keeps its chain
	// there: its uploads and head writes go to that bucket too, so the host's role needs read and write on state/ in
	// each. New chains go to Bucket. Entries naming Bucket, repeats and invalid ones are skipped.
	ReadBuckets []StoredBucketRef `json:"readBuckets,omitempty"`
}

// StoredBucketRef names one stored-state bucket and its AWS region.
type StoredBucketRef struct {
	Bucket string `json:"bucket"`
	Region string `json:"region"`
}

// readBuckets is ReadBuckets without Bucket itself, repeats or entries that name no valid bucket and region.
func (c *StoredConfig) readBuckets() []StoredBucketRef {
	if c == nil {
		return nil
	}
	own := strings.TrimSpace(c.Bucket)
	seen := map[string]bool{}
	var out []StoredBucketRef
	for _, r := range c.ReadBuckets {
		b, reg := strings.TrimSpace(r.Bucket), strings.TrimSpace(r.Region)
		if b == "" || b == own || seen[b] || !validBucketName(b) || !validRegionName(reg) {
			if b != "" && b != own && !seen[b] {
				log.Printf("stored: read bucket %q (region %q) is not a valid bucket and region: skipped", b, reg)
			}
			continue
		}
		seen[b] = true
		out = append(out, StoredBucketRef{Bucket: b, Region: reg})
	}
	return out
}

// validBucketName says whether s is an S3 bucket name (3–63 of a-z, 0-9, '.', '-', starting and ending with a letter or
// digit, no "..").
func validBucketName(s string) bool {
	if len(s) < 3 || len(s) > 63 || strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !alnum && c != '.' && c != '-' {
			return false
		}
		if (i == 0 || i == len(s)-1) && !alnum {
			return false
		}
	}
	return true
}

// validRegionName says whether s looks like an AWS region name (us-west-2, eu-central-1): lowercase letters, digits
// and dashes, at least one dash, 4–32 long.
func validRegionName(s string) bool {
	if len(s) < 4 || len(s) > 32 || !strings.Contains(s, "-") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
			return false
		}
	}
	return true
}

func (c *StoredConfig) useNativeS3() bool {
	return c == nil || c.NativeS3 == nil || *c.NativeS3
}

// validStoreToken reports whether s is a single path-safe token (1..maxLen ASCII [A-Za-z0-9._-], no leading dot).
func validStoreToken(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen || s[0] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// DecodeStoredKeys parses per-epoch checkpoint keys from a controller `stored-keys` or `wake-stored` message
// (issue 602). Every key must carry a non-empty `sandbox`, a positive `epoch`, a 32-byte hex `key`, and a `kid`
// matching stored.KidOf(secret). Future-epoch own keys (sandbox == sandboxID && epoch > maxEpoch), duplicate kids,
// and duplicate own (sandbox, epoch) entries are refused before blink-store runs. Errors never include key material.
func DecodeStoredKeys(sandboxID string, maxEpoch int64, entries []control.KeyEntry) ([]stored.Key, error) {
	if sandboxID == "" {
		return nil, errors.New("stored keys: sandbox id is required")
	}
	if maxEpoch < 1 {
		return nil, fmt.Errorf("stored keys: epoch must be positive, got %d", maxEpoch)
	}
	out := make([]stored.Key, 0, len(entries))
	seenKID := make(map[string]struct{}, len(entries))
	seenOwnEpoch := make(map[int64]struct{}, len(entries))
	for i, e := range entries {
		if e.Sandbox == "" {
			return nil, fmt.Errorf("stored key %d (%s): missing sandbox label", i, e.KID)
		}
		if e.Epoch < 1 {
			return nil, fmt.Errorf("stored key %d (%s): epoch must be positive, got %d", i, e.KID, e.Epoch)
		}
		if e.Sandbox == sandboxID {
			if e.Epoch > maxEpoch {
				return nil, fmt.Errorf("stored key %d (%s): own epoch %d exceeds message epoch %d", i, e.KID, e.Epoch, maxEpoch)
			}
			if _, dup := seenOwnEpoch[e.Epoch]; dup {
				return nil, fmt.Errorf("stored key %d (%s): duplicate own key for epoch %d", i, e.KID, e.Epoch)
			}
			seenOwnEpoch[e.Epoch] = struct{}{}
		}
		raw, err := hex.DecodeString(e.Key)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("stored key %d (%s): key must be 32 hex bytes", i, e.KID)
		}
		var secret [32]byte
		copy(secret[:], raw)
		want := stored.KidOf(secret)
		if e.KID != want {
			return nil, fmt.Errorf("stored key %d: kid %q does not match key material", i, e.KID)
		}
		if _, dup := seenKID[e.KID]; dup {
			return nil, fmt.Errorf("stored key %d (%s): duplicate kid", i, e.KID)
		}
		seenKID[e.KID] = struct{}{}
		out = append(out, stored.Key{
			Kid:     e.KID,
			Sandbox: e.Sandbox,
			Epoch:   e.Epoch,
			Secret:  secret,
		})
	}
	return out, nil
}

type signReply struct {
	token string
	err   error
}

type keysReply struct {
	keys []stored.Key
	err  error
}

type keyWaiter struct {
	team  string
	id    string
	epoch int64
	ch    chan keysReply
}

type keyFlightKey struct {
	team  string
	id    string
	epoch int64
}

type keyCall struct {
	done   chan struct{}
	cancel context.CancelFunc
	refs   int
	keys   []stored.Key
	err    error
}

type idLockEntry struct {
	mu   sync.Mutex
	refs int
}

// storedBridge connects the controller WebSocket (control.Msg) with host/internal/stored and sbx.Manager:
//   - implements stored.Controller (Sign via sign-image, Keys via stored-keys-request, Stored, Incomplete);
//   - handles incoming controller messages: image-keys, image-signature, stored-keys, wake-stored, and delete.
type storedBridge struct {
	mu                sync.Mutex
	hostID            string
	store             *stored.Stored
	blink             *stored.BlinkStore
	readers           map[string]*stored.BlinkStore // read buckets' backends by bucket name (fixed at start)
	send              func(context.Context, control.Msg) error
	adopt             func(o sbx.Owner, id, dir string, epoch int64) error
	adoptForRecover   func(o sbx.Owner, id, dir string, epoch int64, opts *sbx.RecoverOptions) error
	recover           func(ctx context.Context, o sbx.Owner, id string, opts sbx.RecoverOptions) (sbx.Info, error)
	applySecretPolicy func(ctx context.Context, id string, p secretproxy.Policy) (secretproxy.PolicySummary, error)
	hasSecretProxy    func() bool
	evictLocal        func(ctx context.Context, team, id string, epoch int64) bool
	pause             func(ctx context.Context, o sbx.Owner, id string) error
	giveToStore       func(team, id string) bool
	defaultIdle       func() time.Duration
	released          func(id string, epoch int64) (int64, bool)
	deleteLocal       func(team, id string) error
	hasLive           func(team, id string) bool
	admitNew          func() (func(), bool)
	roomForWake       func(id, template string) bool
	// kept reports kept checkpoints' committed chains (kept-stored) instead of a sandbox's stored.
	kept       *keptStore
	localRoot  string
	reqTimeout time.Duration

	signWaiters map[string]chan signReply
	keyWaiters  map[string]keyWaiter
	keyInflight map[keyFlightKey]*keyCall
	idLocks     map[string]*idLockEntry
	nextReq     atomic.Uint64
	wg          sync.WaitGroup
	// wakes is this daemon's last wake-stored attempt for each sandbox (under mu): its epoch and nonce once it began
	// (past admission), and its reply once it succeeded, so a repeat of the same wake gets the same answer.
	wakes map[string]wakeAttempt
	// prefetches are move prefetches (!ForResume, A59) on this host (under mu): one per sandbox being built or
	// waiting for its cutover wake-stored with the same nonce.
	prefetches map[string]*prefetchEntry

	// wakeMu and wakeCond coordinate foreground wake priority and the per-host concurrent ForResume download cap.
	// Lock ordering: never acquire mu or stagingMu while holding wakeMu, and never call external callbacks under it.
	wakeMu                      sync.Mutex
	wakeCond                    *sync.Cond
	resumePrefetchActive        int
	resumePrefetchMaxConcurrent int
	foregroundWakes             atomic.Int32

	// stagingMu serializes every ForResume reserve, commit, release, and file deletion (os.RemoveAll) so concurrent
	// reclaims can never double-count or observe freed bytes before files are removed from disk.
	// Lock ordering: never acquire mu or wakeMu, and never call disk/team/send callbacks while holding stagingMu.
	stagingMu                   sync.Mutex
	resumePrefetches            map[string]*prefetchEntry
	resumePrefetchBytes         int64
	resumePrefetchReservedBytes int64
	resumePrefetchTeamBytes     map[string]int64
	resumePrefetchTeamReserved  map[string]int64
	resumePrefetchSeq           uint64
	// resumePrefetchDiskFrac is the fraction of conservative free-disk headroom ForResume staging may use (default 0.25).
	resumePrefetchDiskFrac float64
	// resumePrefetchMaxUsedPct caps filesystem usage percent that ForResume staging may reach (default 50, below all eviction tiers).
	resumePrefetchMaxUsedPct int
	// resumePrefetchMaxBytes, when > 0, overrides the dynamic headroom cap with a fixed byte cap (tests).
	resumePrefetchMaxBytes int64

	// pressurePending and pressureRunning coalesce non-blocking TriggerDiskPressure signals into an async drop pass.
	// stagingHeldBytes mirrors resumePrefetchBytes + resumePrefetchReservedBytes for lock-free pressure checks.
	pressurePending  atomic.Bool
	pressureRunning  atomic.Bool
	stagingHeldBytes atomic.Int64

	// diskHeadroom reports (free, total, headroom, ok) where headroom excludes DiskReserveMiB, owed VM/download disk,
	// and paused-in-memory resume credits so staging never competes with live work or enters the admission reserve.
	diskHeadroom func() (freeBytes, totalBytes, headroomBytes int64, ok bool)
	// diskFree and diskStats are test/fallback disk readers when diskHeadroom is nil.
	diskFree  func() (int64, error)
	diskStats func() (int64, int64, error)
	// teamKeptUsage reports a team's current kept-checkpoint bytes and per-domain quota limit (KeptPerDomain).
	teamKeptUsage func(team string) (used, limit int64)
	// diskReserveBytes is used only by the fallback diskFree/diskStats path when diskHeadroom is nil.
	diskReserveBytes int64
	// grants are the controller's per-sandbox write grants and whether it mints them on this connection (A106).
	grants storedGrants
	// reads are whether the controller scopes this host's reads on this connection, the stored-read-requests waiting
	// for an answer, and host snapshots' pushed GETs (A128).
	reads storedReads
}

// prefetchTTL is how long a move's staged checkpoint waits for its cutover before it goes.
const prefetchTTL = 15 * time.Minute

const (
	// defaultResumePrefetchTTL is the fallback TTL for a ForResume prefetch when the controller omits one.
	defaultResumePrefetchTTL = 24 * time.Hour
	// maxResumePrefetchTTL caps a ForResume prefetch's TTL (matching paused retention bounds).
	maxResumePrefetchTTL = 30 * 24 * time.Hour
	// defaultResumePrefetchDiskFrac is the share of usable free disk a host may use for staged-for-resume checkpoints.
	defaultResumePrefetchDiskFrac = 0.25
	// defaultResumePrefetchMaxConcurrent caps concurrent background ForResume downloads per host so foreground wakes
	// keep disk I/O and network headroom.
	defaultResumePrefetchMaxConcurrent = 2
)

var (
	errPrefetchBudgetExceeded    = errors.New("prefetch-stored: resume prefetch disk budget exceeded")
	errPrefetchTeamQuotaExceeded = errors.New("prefetch-stored: team kept-checkpoint quota exceeded")
	errPrefetchYielded           = errors.New("prefetch-stored: yielded to foreground wake")
)

func forResumeTTL(ttlSeconds int64) time.Duration {
	if ttlSeconds <= 0 {
		return defaultResumePrefetchTTL
	}
	d := time.Duration(ttlSeconds) * time.Second
	if d > maxResumePrefetchTTL {
		return maxResumePrefetchTTL
	}
	return d
}

// prefetchEntry is one move's first phase or a staged-for-resume checkpoint: the checkpoint the sandbox's stored head
// named, built in a staging directory with nothing claimed (stored.Prefetch). staged is nil while it is being built.
type prefetchEntry struct {
	nonce         string
	team          string
	forResume     bool
	canceled      bool
	staged        *stored.Staged
	bytes         int64
	reservedBytes int64
	stagedAt      time.Time
	seq           uint64
	cancel        context.CancelFunc
	timer         *time.Timer
}

// end stops what the entry runs and removes what it staged on disk.
func (e *prefetchEntry) end() {
	if e.timer != nil {
		e.timer.Stop()
	}
	e.cancel()
	e.staged.Drop()
}

func (b *storedBridge) ensureWakeCondLocked() *sync.Cond {
	if b.wakeCond == nil {
		b.wakeCond = sync.NewCond(&b.wakeMu)
	}
	return b.wakeCond
}

// subTeamBytesLocked updates per-team completed ForResume staging bytes. Caller holds b.stagingMu.
func (b *storedBridge) subTeamBytesLocked(team string, delta int64) {
	if delta <= 0 || b.resumePrefetchTeamBytes == nil {
		return
	}
	n := b.resumePrefetchTeamBytes[team] - delta
	if n <= 0 {
		delete(b.resumePrefetchTeamBytes, team)
	} else {
		b.resumePrefetchTeamBytes[team] = n
	}
}

// addTeamBytesLocked updates per-team completed ForResume staging bytes. Caller holds b.stagingMu.
func (b *storedBridge) addTeamBytesLocked(team string, delta int64) {
	if delta <= 0 {
		return
	}
	if b.resumePrefetchTeamBytes == nil {
		b.resumePrefetchTeamBytes = map[string]int64{}
	}
	b.resumePrefetchTeamBytes[team] += delta
}

// releaseReservedLocked releases an in-flight ForResume entry's reservation AFTER its files have been deleted on disk
// (or right as it transitions to a committed completed entry). Caller holds b.stagingMu.
func (b *storedBridge) releaseReservedLocked(e *prefetchEntry) {
	if e == nil || e.reservedBytes <= 0 {
		return
	}
	b.resumePrefetchReservedBytes -= e.reservedBytes
	if b.resumePrefetchReservedBytes < 0 {
		b.resumePrefetchReservedBytes = 0
	}
	if b.resumePrefetchTeamReserved != nil {
		n := b.resumePrefetchTeamReserved[e.team] - e.reservedBytes
		if n <= 0 {
			delete(b.resumePrefetchTeamReserved, e.team)
		} else {
			b.resumePrefetchTeamReserved[e.team] = n
		}
	}
	e.reservedBytes = 0
	b.syncStagingHeldLocked()
}

// syncStagingHeldLocked publishes resumePrefetchBytes + resumePrefetchReservedBytes for lock-free pressure checks.
// Caller holds b.stagingMu.
func (b *storedBridge) syncStagingHeldLocked() {
	b.stagingHeldBytes.Store(b.resumePrefetchBytes + b.resumePrefetchReservedBytes)
}

// takeMovePrefetchLocked removes the sandbox's move prefetch (!ForResume) from b.prefetches when its nonce matches
// (any nonce when nonce is ""), returning it for the caller to end or use. Caller holds b.mu.
func (b *storedBridge) takeMovePrefetchLocked(id, nonce string) *prefetchEntry {
	e := b.prefetches[id]
	if e == nil || (nonce != "" && e.nonce != nonce) {
		return nil
	}
	delete(b.prefetches, id)
	return e
}

func (b *storedBridge) cancelMovePrefetch(id, nonce string) {
	b.mu.Lock()
	e := b.takeMovePrefetchLocked(id, nonce)
	b.mu.Unlock()
	if e != nil {
		e.end()
	}
}

// cancelResumePrefetch cancels or deletes the sandbox's ForResume prefetch with this nonce (or any nonce when "").
// Completed entries are detached under b.stagingMu, deleted on disk outside the lock, and subtracted only after
// deletion completes; in-flight downloads are canceled non-blockingly and retain reservedBytes until os.RemoveAll.
func (b *storedBridge) cancelResumePrefetch(id, nonce string) {
	b.stagingMu.Lock()
	e := b.resumePrefetches[id]
	if e == nil || (nonce != "" && e.nonce != nonce) {
		b.stagingMu.Unlock()
		return
	}
	var detached []detachedPrefetch
	if e.staged != nil {
		delete(b.resumePrefetches, id)
		detached = append(detached, detachedPrefetch{id: id, entry: e})
	} else {
		e.canceled = true
		delete(b.resumePrefetches, id)
		e.cancel()
	}
	b.stagingMu.Unlock()
	b.finishEvictions(detached, false)
}

// cancelPrefetch ends the sandbox's prefetch with this nonce, if it is still here (prefetch-cancel, delete, or TTL).
func (b *storedBridge) cancelPrefetch(id, nonce string) {
	b.cancelMovePrefetch(id, nonce)
	b.cancelResumePrefetch(id, nonce)
}

func (b *storedBridge) notifyPrefetchEvicted(id, nonce, reason string) {
	if b.send == nil || id == "" || nonce == "" {
		return
	}
	nctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = b.send(nctx, control.Msg{
		Type:   "prefetch-evicted",
		ID:     id,
		Nonce:  nonce,
		Reason: reason,
	})
}

func (b *storedBridge) expireResumePrefetch(id, nonce string) {
	b.stagingMu.Lock()
	e := b.resumePrefetches[id]
	if e == nil || e.nonce != nonce {
		b.stagingMu.Unlock()
		return
	}
	var detached []detachedPrefetch
	if e.staged != nil {
		delete(b.resumePrefetches, id)
		detached = append(detached, detachedPrefetch{id: id, entry: e, reason: "expired"})
	} else {
		e.canceled = true
		delete(b.resumePrefetches, id)
		e.cancel()
	}
	b.stagingMu.Unlock()
	b.finishEvictions(detached, true)
}

// queryDiskHeadroom reads (freeBytes, totalBytes, headroomBytes, ok) on localRoot outside b.stagingMu.
// headroomBytes excludes the admission reserve, live VM/download obligations, and paused-in-memory resume credits.
func (b *storedBridge) queryDiskHeadroom() (freeBytes, totalBytes, headroomBytes int64, ok bool) {
	if b.diskHeadroom != nil {
		return b.diskHeadroom()
	}
	if b.diskStats != nil {
		free, total, err := b.diskStats()
		if err != nil {
			return 0, 0, 0, false
		}
		return free, total, max(int64(0), free-b.diskReserveBytes), true
	}
	if b.diskFree != nil {
		free, err := b.diskFree()
		if err != nil {
			return 0, 0, 0, false
		}
		return free, 0, max(int64(0), free-b.diskReserveBytes), true
	}
	if b.localRoot != "" {
		if free, total, err := sbx.DiskStatsOf(b.localRoot)(); err == nil {
			return free, total, max(int64(0), free-b.diskReserveBytes), true
		}
		if free, err := sbx.DiskFreeOf(b.localRoot)(); err == nil {
			return free, 0, max(int64(0), free-b.diskReserveBytes), true
		}
	}
	return 0, 0, 0, false
}

// resumePrefetchBudgetLocked computes the maximum total bytes ForResume staging (completed + in-flight) may occupy.
// Staging never enters the admission reserve (headroomBytes <= 0 => budget 0) and never crosses the conservative
// total-disk ceiling (default 50%, strictly below all 50/60/70/85% eviction watermarks). Caller holds b.stagingMu.
func (b *storedBridge) resumePrefetchBudgetLocked(freeBytes, totalBytes, headroomBytes int64, statsOK bool, extraOnDiskBytes int64) int64 {
	if b.resumePrefetchMaxBytes > 0 {
		return b.resumePrefetchMaxBytes
	}
	if !statsOK || headroomBytes <= 0 {
		return 0
	}
	usable := headroomBytes + b.resumePrefetchBytes + extraOnDiskBytes
	if usable <= 0 {
		return 0
	}
	frac := b.resumePrefetchDiskFrac
	if frac <= 0 || frac > 1 {
		frac = defaultResumePrefetchDiskFrac
	}
	budget := int64(float64(usable) * frac)
	if totalBytes > 0 {
		maxPct := b.resumePrefetchMaxUsedPct
		if maxPct <= 0 || maxPct > sbx.DefaultEvictMaxWindowPercent {
			maxPct = sbx.DefaultEvictMaxWindowPercent
		}
		maxUsed := (totalBytes*int64(maxPct))/100 - 1
		if maxUsed < 0 {
			maxUsed = 0
		}
		usedExclStaging := (totalBytes - freeBytes) - b.resumePrefetchBytes - extraOnDiskBytes
		if usedExclStaging < 0 {
			usedExclStaging = 0
		}
		watermarkHeadroom := maxUsed - usedExclStaging
		if watermarkHeadroom < 0 {
			watermarkHeadroom = 0
		}
		if watermarkHeadroom < budget {
			budget = watermarkHeadroom
		}
	}
	if budget < 0 {
		return 0
	}
	return budget
}

type detachedPrefetch struct {
	id     string
	entry  *prefetchEntry
	reason string
}

// detachEvictionsLocked detaches oldest completed ForResume entries from b.resumePrefetches (skipping skipID,
// optionally restricted to onlyTeam when non-empty) until the relevant byte total minus alreadyDetached and newly
// detached bytes is <= maxKeepBytes. Byte counters are NOT reduced here; the caller must invoke finishEvictions after
// unlocking b.stagingMu so files are deleted on disk outside the lock BEFORE counters drop and before notifications.
// Caller holds b.stagingMu.
func (b *storedBridge) detachEvictionsLocked(maxKeepBytes int64, skipID, onlyTeam, reason string, alreadyDetached int64) ([]detachedPrefetch, int64) {
	if maxKeepBytes < 0 {
		maxKeepBytes = 0
	}
	cur := b.resumePrefetchBytes
	if onlyTeam != "" {
		cur = b.resumePrefetchTeamBytes[onlyTeam]
	}
	if cur-alreadyDetached <= maxKeepBytes {
		return nil, 0
	}
	var cands []detachedPrefetch
	for id, e := range b.resumePrefetches {
		if id == skipID || e.staged == nil {
			continue
		}
		if onlyTeam != "" && e.team != onlyTeam {
			continue
		}
		cands = append(cands, detachedPrefetch{id: id, entry: e, reason: reason})
	}
	sort.Slice(cands, func(i, j int) bool {
		ti, tj := cands[i].entry.stagedAt, cands[j].entry.stagedAt
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return cands[i].entry.seq < cands[j].entry.seq
	})
	var (
		victims  []detachedPrefetch
		detached int64
	)
	for _, c := range cands {
		if cur-alreadyDetached-detached <= maxKeepBytes {
			break
		}
		if b.resumePrefetches[c.id] != c.entry {
			continue
		}
		delete(b.resumePrefetches, c.id)
		detached += c.entry.bytes
		victims = append(victims, c)
	}
	return victims, detached
}

// finishEvictions deletes detached entries' files on disk without holding b.stagingMu, then subtracts their byte
// counters under b.stagingMu (preserving "files deleted before counters drop"), then notifies the controller.
func (b *storedBridge) finishEvictions(victims []detachedPrefetch, notify bool) int64 {
	if len(victims) == 0 {
		return 0
	}
	for _, v := range victims {
		v.entry.end()
	}
	var freed int64
	b.stagingMu.Lock()
	for _, v := range victims {
		b.resumePrefetchBytes -= v.entry.bytes
		if b.resumePrefetchBytes < 0 {
			b.resumePrefetchBytes = 0
		}
		b.subTeamBytesLocked(v.entry.team, v.entry.bytes)
		freed += v.entry.bytes
	}
	b.syncStagingHeldLocked()
	b.stagingMu.Unlock()
	if notify {
		for _, v := range victims {
			b.notifyPrefetchEvicted(v.id, v.entry.nonce, v.reason)
		}
	}
	return freed
}

// beginForegroundWake marks a foreground wake-stored active and non-blockingly cancels any in-flight ForResume
// downloads so the foreground wake gets full disk/S3 I/O and no new staging downloads start until the wake completes.
func (b *storedBridge) beginForegroundWake() func() {
	b.wakeMu.Lock()
	b.foregroundWakes.Add(1)
	b.ensureWakeCondLocked().Broadcast()
	b.wakeMu.Unlock()

	b.stagingMu.Lock()
	for id, e := range b.resumePrefetches {
		if e.staged != nil {
			continue
		}
		e.canceled = true
		delete(b.resumePrefetches, id)
		e.cancel()
	}
	b.stagingMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			b.wakeMu.Lock()
			if b.foregroundWakes.Add(-1) < 0 {
				b.foregroundWakes.Store(0)
			}
			b.ensureWakeCondLocked().Broadcast()
			b.wakeMu.Unlock()
		})
	}
}

// acquireResumePrefetchSlot waits until no foreground wake is active and fewer than resumePrefetchMaxConcurrent
// ForResume downloads are running, or ctx is canceled.
func (b *storedBridge) acquireResumePrefetchSlot(ctx context.Context) (func(), bool) {
	b.wakeMu.Lock()
	cond := b.ensureWakeCondLocked()
	stop := context.AfterFunc(ctx, func() {
		b.wakeMu.Lock()
		cond.Broadcast()
		b.wakeMu.Unlock()
	})
	defer stop()
	maxConc := b.resumePrefetchMaxConcurrent
	if maxConc <= 0 {
		maxConc = defaultResumePrefetchMaxConcurrent
	}
	for ctx.Err() == nil && (b.foregroundWakes.Load() > 0 || b.resumePrefetchActive >= maxConc) {
		cond.Wait()
	}
	if ctx.Err() != nil {
		b.wakeMu.Unlock()
		return nil, false
	}
	b.resumePrefetchActive++
	b.wakeMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			b.wakeMu.Lock()
			if b.resumePrefetchActive > 0 {
				b.resumePrefetchActive--
			}
			b.ensureWakeCondLocked().Broadcast()
			b.wakeMu.Unlock()
		})
	}, true
}

// TriggerDiskPressure schedules a coalesced asynchronous drop of all ForResume staging without blocking the caller
// (VM admission refusal, ReserveDisk failure, or paused-eviction ticks). Returns true when staging currently holds
// completed or in-flight bytes so non-emergency eviction ticks skip victim selection until the drop finishes.
func (b *storedBridge) TriggerDiskPressure() bool {
	if b.stagingHeldBytes.Load() <= 0 {
		return false
	}
	b.pressurePending.Store(true)
	if !b.pressureRunning.CompareAndSwap(false, true) {
		return true
	}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		for {
			b.pressurePending.Store(false)
			b.DropResumePrefetches("disk_pressure")
			b.pressureRunning.Store(false)
			if !b.pressurePending.Load() || !b.pressureRunning.CompareAndSwap(false, true) {
				return
			}
		}
	}()
	return true
}

// FreeResumePrefetches detaches oldest completed ForResume staged checkpoints under b.stagingMu, deletes their files
// outside the lock before reducing byte counters or notifying the controller, and cancels in-flight ForResume
// downloads non-blockingly if more space is needed (without waiting and without crediting bytes whose files have not
// yet been deleted). Returns the exact number of completed on-disk bytes deleted by this call.
func (b *storedBridge) FreeResumePrefetches(needBytes int64) int64 {
	if needBytes <= 0 {
		return 0
	}
	b.stagingMu.Lock()
	target := b.resumePrefetchBytes - needBytes
	if target < 0 {
		target = 0
	}
	victims, detached := b.detachEvictionsLocked(target, "", "", "disk_pressure", 0)
	if detached < needBytes {
		for id, e := range b.resumePrefetches {
			if e.staged != nil {
				continue
			}
			e.canceled = true
			delete(b.resumePrefetches, id)
			e.cancel()
		}
	}
	b.stagingMu.Unlock()
	return b.finishEvictions(victims, true)
}

// DropResumePrefetches cancels in-flight ForResume downloads non-blockingly (keeping their reservations charged until
// their own os.RemoveAll finishes) and detaches all completed ForResume staged checkpoints under b.stagingMu, deleting
// their files outside the lock before reducing byte counters or notifying the controller.
func (b *storedBridge) DropResumePrefetches(reason string) {
	b.stagingMu.Lock()
	victims, _ := b.detachEvictionsLocked(0, "", "", reason, 0)
	for id, e := range b.resumePrefetches {
		if e.staged != nil {
			continue
		}
		e.canceled = true
		delete(b.resumePrefetches, id)
		e.cancel()
	}
	b.stagingMu.Unlock()
	b.finishEvictions(victims, true)
}

// takeStaged hands a wake a staged checkpoint for id:
//   - a move prefetch (!forResume) matches only when its nonce matches nonce and it has finished building (A59);
//   - a resume prefetch (forResume) matches any wake for id (FetchStagedTimed verifies bucket, base, and chain digest
//     against the S3 head it claims). If a forResume prefetch is still downloading, it is canceled non-blockingly so it
//     stops using disk and bandwidth once the wake begins.
func (b *storedBridge) takeStaged(id, nonce string) *stored.Staged {
	b.mu.Lock()
	if e := b.prefetches[id]; e != nil && e.nonce == nonce && e.staged != nil {
		delete(b.prefetches, id)
		b.mu.Unlock()
		if e.timer != nil {
			e.timer.Stop()
		}
		e.cancel()
		b.cancelResumePrefetch(id, "")
		return e.staged
	}
	b.mu.Unlock()

	b.stagingMu.Lock()
	e := b.resumePrefetches[id]
	if e == nil {
		b.stagingMu.Unlock()
		return nil
	}
	if e.staged != nil {
		if e.timer != nil {
			e.timer.Stop()
		}
		e.cancel()
		delete(b.resumePrefetches, id)
		b.resumePrefetchBytes -= e.bytes
		if b.resumePrefetchBytes < 0 {
			b.resumePrefetchBytes = 0
		}
		b.subTeamBytesLocked(e.team, e.bytes)
		b.syncStagingHeldLocked()
		staged := e.staged
		b.stagingMu.Unlock()
		return staged
	}
	e.canceled = true
	delete(b.resumePrefetches, id)
	e.cancel()
	b.stagingMu.Unlock()
	return nil
}

// handlePrefetchStored builds the checkpoint the sandbox's stored head names now in a staging directory, claiming
// nothing, and answers prefetched (with the head's epoch) or the error.
//   - Move prefetch (ForResume == false, A59): stays until the move's cutover wake-stored carrying the same nonce,
//     a newer prefetch, prefetch-cancel, or prefetchTTL (15 min). Checks roomForWake.
//   - Resume prefetch (ForResume == true): staged ahead of a detached paused sandbox's next resume, never competes
//     with live work (never calls sbx.Manager.ReserveDisk, stays strictly above the admission reserve + owed + paused
//     credits and strictly below the 50% eviction watermark), caps concurrent downloads (default 2) and yields to
//     foreground wakes, serializes reserve/commit/release/delete under b.stagingMu, and reduces reservations only
//     after files are actually deleted on disk.
func (b *storedBridge) handlePrefetchStored(ctx context.Context, m control.Msg) {
	reply := func(epoch int64, bytes int64, err error) {
		msg := control.Msg{
			Type:      "prefetched",
			ReqID:     m.ReqID,
			ID:        m.ID,
			Nonce:     m.Nonce,
			Epoch:     epoch,
			ForResume: m.ForResume,
			Bytes:     bytes,
		}
		if err != nil {
			msg.Error = err.Error()
		}
		_ = b.send(ctx, msg)
	}
	sto := b.getStore()
	if sto == nil {
		reply(0, 0, errors.New("stored state is not enabled on this host"))
		return
	}
	if !validStoreToken(m.ID, 80) || !validStoreToken(m.Team, 64) || m.Epoch < 1 || !validStoreToken(m.Nonce, 128) {
		reply(0, 0, errors.New("prefetch-stored: valid id, team, positive epoch and nonce are required"))
		return
	}
	if b.localRoot == "" {
		reply(0, 0, errors.New("prefetch-stored: host has no local checkpoint root"))
		return
	}
	// A chain in another bucket (Bucket) is staged only from one of this host's read buckets, as its wake is.
	srcBucket := ""
	if bk := strings.TrimSpace(m.Bucket); bk != "" && (b.blink == nil || bk != b.blink.Bucket) {
		if b.readers[bk] == nil {
			reply(0, 0, fmt.Errorf("%w: this host does not read stored-state bucket %q", stored.ErrNotAdmitted, bk))
			return
		}
		srcBucket = bk
	}
	keys, err := DecodeStoredKeys(m.ID, m.Epoch, m.Keys)
	if err != nil {
		reply(0, 0, err)
		return
	}
	// A resend of this prefetch (the controller sends it again when no answer came): it is built once. A built one is
	// answered again; one still building answers when it is done.
	if !m.ForResume {
		b.mu.Lock()
		if e := b.prefetches[m.ID]; e != nil && e.nonce == m.Nonce {
			staged := e.staged
			b.mu.Unlock()
			if staged != nil {
				reply(staged.Head.Epoch, 0, nil)
			}
			return
		}
		b.mu.Unlock()
	} else {
		b.stagingMu.Lock()
		if e := b.resumePrefetches[m.ID]; e != nil && e.nonce == m.Nonce {
			staged := e.staged
			bytes := e.bytes
			b.stagingMu.Unlock()
			if staged != nil {
				reply(staged.Head.Epoch, bytes, nil)
			}
			return
		}
		b.stagingMu.Unlock()
	}
	if b.hasLive != nil && b.hasLive(m.Team, m.ID) {
		reply(0, 0, errors.New("prefetch-stored: the sandbox is on this host already"))
		return
	}
	// A draining host takes no prefetch; a move prefetch also requires wake room now (ForResume claims nothing).
	if b.admitNew != nil {
		done, ok := b.admitNew()
		if !ok {
			reply(0, 0, sbx.ErrHostDraining)
			return
		}
		done()
	}
	if !m.ForResume && b.roomForWake != nil && !b.roomForWake(m.ID, m.Template) {
		reply(0, 0, sbx.ErrHostFull)
		return
	}
	if m.ForResume {
		freeBytes, totalBytes, headroomBytes, statsOK := b.queryDiskHeadroom()
		b.stagingMu.Lock()
		preBudget := b.resumePrefetchBudgetLocked(freeBytes, totalBytes, headroomBytes, statsOK, 0)
		b.stagingMu.Unlock()
		if preBudget <= 0 {
			reply(0, 0, errPrefetchBudgetExceeded)
			return
		}
		if b.teamKeptUsage != nil {
			used, limit := b.teamKeptUsage(m.Team)
			if limit > 0 && used >= limit {
				reply(0, 0, errPrefetchTeamQuotaExceeded)
				return
			}
		}
	}
	root := filepath.Clean(b.localRoot)
	dir := filepath.Join(root, ".prefetch-"+m.ID+"-"+m.Nonce)
	if filepath.Dir(dir) != root {
		reply(0, 0, errors.New("prefetch-stored: staging directory escapes local root"))
		return
	}
	pctx, cancel := context.WithCancel(ctx)
	e := &prefetchEntry{
		nonce:     m.Nonce,
		team:      m.Team,
		forResume: m.ForResume,
		cancel:    cancel,
	}
	if !m.ForResume {
		b.cancelResumePrefetch(m.ID, "")
		b.mu.Lock()
		if b.prefetches == nil {
			b.prefetches = map[string]*prefetchEntry{}
		}
		old := b.takeMovePrefetchLocked(m.ID, "")
		b.prefetches[m.ID] = e
		b.mu.Unlock()
		if old != nil {
			old.end()
		}
		_ = os.RemoveAll(dir)
		pctx = stored.WithReads(pctx, b.readsFor(m, srcBucket, true))
		staged, err := sto.PrefetchFromWithAdmit(pctx, srcBucket, stored.Ref{Team: m.Team, ID: m.ID, Template: m.Template, Base: m.Base}, keys, dir, false, nil)
		if err != nil {
			b.mu.Lock()
			if b.prefetches[m.ID] == e {
				delete(b.prefetches, m.ID)
			}
			b.mu.Unlock()
			cancel()
			reply(0, 0, err)
			return
		}
		b.mu.Lock()
		if b.prefetches[m.ID] != e {
			b.mu.Unlock()
			staged.Drop()
			cancel()
			reply(0, 0, errors.New("prefetch-stored: canceled"))
			return
		}
		e.staged = staged
		e.timer = time.AfterFunc(prefetchTTL, func() { b.cancelMovePrefetch(m.ID, m.Nonce) })
		b.mu.Unlock()
		reply(staged.Head.Epoch, 0, nil)
		return
	}

	// ForResume staging: install in b.resumePrefetches under b.stagingMu (detaching any old completed entry to delete
	// outside the lock, or non-blockingly canceling an old in-flight entry whose own cleanup releases its reservation).
	b.cancelMovePrefetch(m.ID, "")
	b.stagingMu.Lock()
	if b.resumePrefetches == nil {
		b.resumePrefetches = map[string]*prefetchEntry{}
	}
	var oldDetached []detachedPrefetch
	if old := b.resumePrefetches[m.ID]; old != nil {
		if old.staged != nil {
			delete(b.resumePrefetches, m.ID)
			oldDetached = append(oldDetached, detachedPrefetch{id: m.ID, entry: old})
		} else {
			old.canceled = true
			delete(b.resumePrefetches, m.ID)
			old.cancel()
		}
	}
	b.resumePrefetches[m.ID] = e
	b.stagingMu.Unlock()
	b.finishEvictions(oldDetached, false)

	releaseSlot, ok := b.acquireResumePrefetchSlot(pctx)
	if !ok {
		b.stagingMu.Lock()
		if b.resumePrefetches[m.ID] == e {
			delete(b.resumePrefetches, m.ID)
		}
		b.stagingMu.Unlock()
		cancel()
		reply(0, 0, errPrefetchYielded)
		return
	}
	defer releaseSlot()

	_ = os.RemoveAll(dir)
	pctx = stored.WithReads(pctx, b.readsFor(m, srcBucket, true))
	admitFn := func(wantBytes int64) error {
		if wantBytes <= 0 {
			wantBytes = 1
		}
		for attempt := 0; attempt < 4; attempt++ {
			freeBytes, totalBytes, headroomBytes, statsOK := b.queryDiskHeadroom()
			var teamUsed, teamLimit int64
			if b.teamKeptUsage != nil {
				teamUsed, teamLimit = b.teamKeptUsage(m.Team)
			}
			b.stagingMu.Lock()
			if e.canceled || b.resumePrefetches[m.ID] != e {
				b.stagingMu.Unlock()
				return errors.New("prefetch-stored: canceled")
			}
			if b.foregroundWakes.Load() > 0 {
				b.stagingMu.Unlock()
				return errPrefetchYielded
			}
			budget := b.resumePrefetchBudgetLocked(freeBytes, totalBytes, headroomBytes, statsOK, 0)
			if wantBytes > budget || b.resumePrefetchReservedBytes+wantBytes > budget {
				b.stagingMu.Unlock()
				return errPrefetchBudgetExceeded
			}
			var teamRoom, teamReserved int64
			if teamLimit > 0 {
				teamRoom = teamLimit - teamUsed
				teamReserved = b.resumePrefetchTeamReserved[m.Team]
				if wantBytes > teamRoom || teamReserved+wantBytes > teamRoom {
					b.stagingMu.Unlock()
					return errPrefetchTeamQuotaExceeded
				}
			}
			var victims []detachedPrefetch
			var detachedHost int64
			if teamLimit > 0 {
				tv, tb := b.detachEvictionsLocked(teamRoom-teamReserved-wantBytes, m.ID, m.Team, "team_quota", 0)
				victims = append(victims, tv...)
				detachedHost += tb
			}
			hv, _ := b.detachEvictionsLocked(budget-b.resumePrefetchReservedBytes-wantBytes, m.ID, "", "budget", detachedHost)
			victims = append(victims, hv...)
			if len(victims) > 0 {
				b.stagingMu.Unlock()
				b.finishEvictions(victims, true)
				continue
			}
			e.reservedBytes = wantBytes
			b.resumePrefetchReservedBytes += wantBytes
			if b.resumePrefetchTeamReserved == nil {
				b.resumePrefetchTeamReserved = map[string]int64{}
			}
			b.resumePrefetchTeamReserved[m.Team] += wantBytes
			b.syncStagingHeldLocked()
			b.stagingMu.Unlock()
			return nil
		}
		return errPrefetchBudgetExceeded
	}
	staged, err := sto.PrefetchFromWithAdmit(pctx, srcBucket, stored.Ref{Team: m.Team, ID: m.ID, Template: m.Template, Base: m.Base}, keys, dir, true, admitFn)
	if err != nil {
		// PrefetchFromWithAdmit has already released Manager.ReserveDisk and removed partial files in dir (defer)
		// before returning, so releasing e.reservedBytes now strictly follows file deletion.
		b.stagingMu.Lock()
		if b.resumePrefetches[m.ID] == e {
			delete(b.resumePrefetches, m.ID)
		}
		b.releaseReservedLocked(e)
		b.stagingMu.Unlock()
		cancel()
		reply(0, 0, err)
		return
	}
	// Files are now written on disk (already counted in filesystem free space), so release the in-flight
	// Manager.ReserveDisk hold before re-checking headroom and publishing e.staged (avoiding double-counting and
	// keeping Manager.mu strictly outside b.stagingMu).
	staged.ReleaseReservation()
	// dropStagedAndRelease removes staged files on disk outside b.stagingMu BEFORE releasing e.reservedBytes.
	dropStagedAndRelease := func(repErr error) {
		staged.Drop()
		b.stagingMu.Lock()
		if b.resumePrefetches[m.ID] == e {
			delete(b.resumePrefetches, m.ID)
		}
		b.releaseReservedLocked(e)
		b.stagingMu.Unlock()
		cancel()
		reply(0, 0, repErr)
	}
	bytes := allocatedBytes(staged.Dir)
	if bytes <= 0 {
		bytes = stored.ChainBytes(staged.Head.Chain)
	}
	if bytes <= 0 {
		bytes = 1
	}
	// Re-check liveness, drain, headroom, and team quota outside b.stagingMu before committing.
	if b.hasLive != nil && b.hasLive(m.Team, m.ID) {
		dropStagedAndRelease(errors.New("prefetch-stored: the sandbox is on this host already"))
		return
	}
	if b.admitNew != nil {
		done, ok := b.admitNew()
		if !ok {
			dropStagedAndRelease(sbx.ErrHostDraining)
			return
		}
		done()
	}
	freeBytes, totalBytes, headroomBytes, statsOK := b.queryDiskHeadroom()
	var teamUsed, teamLimit int64
	if b.teamKeptUsage != nil {
		teamUsed, teamLimit = b.teamKeptUsage(m.Team)
	}
	ttl := forResumeTTL(m.PrefetchTTLSeconds)

	b.stagingMu.Lock()
	var rejectErr error
	var teamRoom, otherTeamReserved int64
	budget := b.resumePrefetchBudgetLocked(freeBytes, totalBytes, headroomBytes, statsOK, bytes)
	otherReserved := b.resumePrefetchReservedBytes - e.reservedBytes
	if otherReserved < 0 {
		otherReserved = 0
	}
	switch {
	case e.canceled || b.resumePrefetches[m.ID] != e:
		rejectErr = errors.New("prefetch-stored: canceled")
	case b.foregroundWakes.Load() > 0:
		rejectErr = errPrefetchYielded
	case bytes+otherReserved > budget:
		rejectErr = errPrefetchBudgetExceeded
	case teamLimit > 0:
		teamRoom = teamLimit - teamUsed
		otherTeamReserved = b.resumePrefetchTeamReserved[m.Team] - e.reservedBytes
		if otherTeamReserved < 0 {
			otherTeamReserved = 0
		}
		if bytes+otherTeamReserved > teamRoom {
			rejectErr = errPrefetchTeamQuotaExceeded
		}
	}
	if rejectErr != nil {
		if b.resumePrefetches[m.ID] == e {
			delete(b.resumePrefetches, m.ID)
		}
		b.stagingMu.Unlock()
		dropStagedAndRelease(rejectErr)
		return
	}
	var victims []detachedPrefetch
	var detachedHost int64
	if teamLimit > 0 {
		tv, tb := b.detachEvictionsLocked(teamRoom-otherTeamReserved-bytes, m.ID, m.Team, "team_quota", 0)
		victims = append(victims, tv...)
		detachedHost += tb
	}
	hv, _ := b.detachEvictionsLocked(budget-otherReserved-bytes, m.ID, "", "budget", detachedHost)
	victims = append(victims, hv...)
	b.releaseReservedLocked(e)
	e.staged = staged
	e.bytes = bytes
	e.stagedAt = time.Now()
	b.resumePrefetchSeq++
	e.seq = b.resumePrefetchSeq
	b.resumePrefetchBytes += bytes
	b.addTeamBytesLocked(m.Team, bytes)
	b.syncStagingHeldLocked()
	e.timer = time.AfterFunc(ttl, func() { b.expireResumePrefetch(m.ID, m.Nonce) })
	b.stagingMu.Unlock()
	b.finishEvictions(victims, true)
	reply(staged.Head.Epoch, bytes, nil)
}

// boolInt is 1 for true, 0 for false (a timing map's flag).
func boolInt(v bool) int64 {
	if v {
		return 1
	}
	return 0
}

// removeStaleStaging removes staging directories a daemon left in the local root when it stopped (a move's prefetch,
// .prefetch-*): nothing refers to them after a restart.
func removeStaleStaging(root string) {
	if root == "" {
		return
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.IsDir() && strings.HasPrefix(e.Name(), ".prefetch-") {
			_ = os.RemoveAll(filepath.Join(root, e.Name()))
		}
	}
}

// wakeAttempt is one wake-stored attempt this daemon began; done is its success reply, nil until it succeeded, and
// refused its never-admitted refusal (a base this host cannot make), nil unless it was refused so, at refusedAt.
type wakeAttempt struct {
	epoch     int64
	nonce     string
	done      *control.Msg
	refused   *control.Msg
	refusedAt time.Time
}

// wakeRefusalReplay is how long a repeat of a wake this daemon answered never admitted gets that same answer: the
// controller has placed the wake elsewhere, so a resend that arrives late never claims the sandbox here.
const wakeRefusalReplay = 30 * time.Minute

// maxWakeAttempts bounds storedBridge.wakes; past it, an arbitrary older entry goes (its repeat then gets a plain answer).
const maxWakeAttempts = 4096

// wakeAttemptFor returns the attempt this daemon began for exactly this wake (id, epoch and nonce).
func (b *storedBridge) wakeAttemptFor(id string, epoch int64, nonce string) (wakeAttempt, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, ok := b.wakes[id]
	if !ok || a.epoch != epoch || a.nonce != nonce {
		return wakeAttempt{}, false
	}
	return a, true
}

func (b *storedBridge) noteWakeAttempt(id string, a wakeAttempt) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.wakes == nil {
		b.wakes = map[string]wakeAttempt{}
	}
	if _, ok := b.wakes[id]; !ok && len(b.wakes) >= maxWakeAttempts {
		for k := range b.wakes {
			delete(b.wakes, k)
			break
		}
	}
	b.wakes[id] = a
}

type storedBridgeOptions struct {
	HostID            string
	Blink             *stored.BlinkStore
	Readers           map[string]*stored.BlinkStore // read buckets' backends by bucket name (StoredConfig.ReadBuckets)
	Send              func(context.Context, control.Msg) error
	Adopt             func(o sbx.Owner, id, dir string, epoch int64) error
	AdoptForRecover   func(o sbx.Owner, id, dir string, epoch int64, opts *sbx.RecoverOptions) error
	Recover           func(ctx context.Context, o sbx.Owner, id string, opts sbx.RecoverOptions) (sbx.Info, error)
	ApplySecretPolicy func(ctx context.Context, id string, p secretproxy.Policy) (secretproxy.PolicySummary, error)
	HasSecretProxy    func() bool
	// EvictLocal removes an adopted local copy as moved (never tombstoning the shared S3 head) when post-adopt setup fails,
	// and says whether the host now provably holds nothing of it (sbx.Manager.MovedReleased): no live copy, no VMM still
	// running, its epoch floor on disk.
	EvictLocal func(ctx context.Context, team, id string, epoch int64) bool
	// Released says whether the host provably holds nothing of the sandbox at an epoch or below, and the epoch floor
	// it proved (sbx.Manager.Released): the floor on disk, no live, ending, adopting or lingering copy. Without it a
	// wake is never answered as never admitted.
	Released    func(id string, epoch int64) (int64, bool)
	DeleteLocal func(team, id string) error
	HasLive     func(team, id string) bool
	// Pause pauses an adopted sandbox (sbx.Manager.Pause): a move that keeps it paused (wake-stored keepPaused).
	Pause func(ctx context.Context, o sbx.Owner, id string) error
	// GiveToStore gives the store an adopted sandbox's paused checkpoint now (sbx.Manager.GiveToStore): a host snapshot
	// adopted as its sandbox (wake-stored fromKept) has no chain of its own until then.
	GiveToStore func(team, id string) bool
	// DefaultIdle is the host's idle setting (sbx.Manager.DefaultIdle): a sandbox adopted from a host snapshot whose
	// wake names no idle time of its own idles after it.
	DefaultIdle func() time.Duration
	// AdmitNew admits a sandbox recovered from the store as a new one on this host (sbx.Manager.AdmitNew): a draining
	// host refuses it, and counts it until it is adopted or given up.
	AdmitNew func() (func(), bool)
	// RoomForWake says whether the host has room for the sandbox's wake beside what it keeps for others (issue 1290):
	// asked before the fetch, so a wake it cannot hold costs no download here.
	RoomForWake                 func(id, template string) bool
	DiskHeadroom                func() (freeBytes, totalBytes, headroomBytes int64, ok bool)
	DiskFree                    func() (int64, error)
	DiskStats                   func() (int64, int64, error)
	TeamKeptUsage               func(team string) (used, limit int64)
	DiskReserveBytes            int64
	ResumePrefetchDiskFrac      float64
	ResumePrefetchMaxUsedPct    int
	ResumePrefetchMaxBytes      int64
	ResumePrefetchMaxConcurrent int
	LocalRoot                   string
	ReqTimeout                  time.Duration
}

func newStoredBridge(o storedBridgeOptions) *storedBridge {
	removeStaleStaging(o.LocalRoot)
	timeout := o.ReqTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	frac := o.ResumePrefetchDiskFrac
	if frac <= 0 || frac > 1 {
		frac = defaultResumePrefetchDiskFrac
	}
	maxConc := o.ResumePrefetchMaxConcurrent
	if maxConc <= 0 {
		maxConc = defaultResumePrefetchMaxConcurrent
	}
	b := &storedBridge{
		hostID:                      o.HostID,
		blink:                       o.Blink,
		readers:                     o.Readers,
		send:                        o.Send,
		adopt:                       o.Adopt,
		adoptForRecover:             o.AdoptForRecover,
		admitNew:                    o.AdmitNew,
		roomForWake:                 o.RoomForWake,
		diskHeadroom:                o.DiskHeadroom,
		diskFree:                    o.DiskFree,
		diskStats:                   o.DiskStats,
		teamKeptUsage:               o.TeamKeptUsage,
		diskReserveBytes:            o.DiskReserveBytes,
		resumePrefetchDiskFrac:      frac,
		resumePrefetchMaxUsedPct:    o.ResumePrefetchMaxUsedPct,
		resumePrefetchMaxBytes:      o.ResumePrefetchMaxBytes,
		resumePrefetchMaxConcurrent: maxConc,
		recover:                     o.Recover,
		applySecretPolicy:           o.ApplySecretPolicy,
		hasSecretProxy:              o.HasSecretProxy,
		evictLocal:                  o.EvictLocal,
		pause:                       o.Pause,
		giveToStore:                 o.GiveToStore,
		defaultIdle:                 o.DefaultIdle,
		released:                    o.Released,
		deleteLocal:                 o.DeleteLocal,
		hasLive:                     o.HasLive,
		localRoot:                   o.LocalRoot,
		reqTimeout:                  timeout,
		signWaiters:                 map[string]chan signReply{},
		keyWaiters:                  map[string]keyWaiter{},
		keyInflight:                 map[keyFlightKey]*keyCall{},
		idLocks:                     map[string]*idLockEntry{},
	}
	b.wakeCond = sync.NewCond(&b.wakeMu)
	return b
}

func (b *storedBridge) SetStore(s *stored.Stored) {
	b.mu.Lock()
	b.store = s
	b.mu.Unlock()
}

func (b *storedBridge) getStore() *stored.Stored {
	b.mu.Lock()
	s := b.store
	b.mu.Unlock()
	return s
}

func (b *storedBridge) newReqID(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, b.nextReq.Add(1))
}

// lockID serializes wake-stored and delete operations targeting the same sandbox ID without retaining entries.
func (b *storedBridge) lockID(id string) func() {
	b.mu.Lock()
	e := b.idLocks[id]
	if e == nil {
		e = &idLockEntry{}
		b.idLocks[id] = e
	}
	e.refs++
	b.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		b.mu.Lock()
		e.refs--
		if e.refs == 0 && b.idLocks[id] == e {
			delete(b.idLocks, id)
		}
		b.mu.Unlock()
	}
}

// Wait blocks until all in-flight wake-stored and delete handlers spawned by HandleMessage finish.
func (b *storedBridge) Wait() { b.wg.Wait() }

// CancelPending aborts every in-flight sign-image and stored-keys-request waiter immediately (e.g. on reconnect).
func (b *storedBridge) CancelPending(err error) {
	if err == nil {
		err = errors.New("control connection reset")
	}
	b.mu.Lock()
	signs := b.signWaiters
	b.signWaiters = map[string]chan signReply{}
	keys := b.keyWaiters
	b.keyWaiters = map[string]keyWaiter{}
	b.mu.Unlock()
	for _, ch := range signs {
		select {
		case ch <- signReply{err: err}:
		default:
		}
	}
	for _, w := range keys {
		select {
		case w.ch <- keysReply{err: err}:
		default:
		}
	}
	b.resetGrants(err)
	b.resetReads(err)
}

// Sign asks the controller to sign a delta's digest for the sandbox's trust domain (`sign-image` / `image-signature`).
func (b *storedBridge) Sign(ctx context.Context, r stored.Ref, digest string) (string, error) {
	id := b.newReqID("sig")
	ch := make(chan signReply, 1)
	b.mu.Lock()
	b.signWaiters[id] = ch
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.signWaiters, id)
		b.mu.Unlock()
	}()
	if err := b.send(ctx, control.Msg{
		Type:     "sign-image",
		ID:       id,
		Domain:   stored.Domain(r.Team),
		Image:    r.ID,
		Manifest: digest,
	}); err != nil {
		return "", err
	}
	t := time.NewTimer(b.reqTimeout)
	defer t.Stop()
	select {
	case rep := <-ch:
		return rep.token, rep.err
	case <-t.C:
		return "", fmt.Errorf("sign-image %s: timed out waiting for controller", r.ID)
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// Keys asks the controller for the sandbox's checkpoint keys at `epoch` (`stored-keys-request` / `stored-keys`)
// after a daemon restart dropped in-memory keys. Concurrent callers for the same (team, id, epoch) share one request.
func (b *storedBridge) Keys(ctx context.Context, r stored.Ref, epoch int64) ([]stored.Key, error) {
	fk := keyFlightKey{team: r.Team, id: r.ID, epoch: epoch}
	b.mu.Lock()
	call := b.keyInflight[fk]
	if call == nil {
		fctx, cancel := context.WithTimeout(context.Background(), b.reqTimeout)
		call = &keyCall{done: make(chan struct{}), cancel: cancel, refs: 1}
		b.keyInflight[fk] = call
		b.mu.Unlock()
		go b.runKeysFlight(fctx, fk, call)
	} else {
		call.refs++
		b.mu.Unlock()
	}
	defer func() {
		b.mu.Lock()
		call.refs--
		cancel := call.refs == 0
		if cancel && b.keyInflight[fk] == call {
			delete(b.keyInflight, fk)
		}
		b.mu.Unlock()
		if cancel {
			call.cancel()
		}
	}()
	select {
	case <-call.done:
		if call.err != nil {
			return nil, call.err
		}
		return append([]stored.Key(nil), call.keys...), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (b *storedBridge) runKeysFlight(ctx context.Context, fk keyFlightKey, call *keyCall) {
	reqID := b.newReqID("keys")
	ch := make(chan keysReply, 1)
	b.mu.Lock()
	b.keyWaiters[reqID] = keyWaiter{team: fk.team, id: fk.id, epoch: fk.epoch, ch: ch}
	b.mu.Unlock()
	defer func() {
		call.cancel()
		b.mu.Lock()
		delete(b.keyWaiters, reqID)
		if b.keyInflight[fk] == call {
			delete(b.keyInflight, fk)
		}
		b.mu.Unlock()
		close(call.done)
	}()
	if err := b.send(ctx, control.Msg{
		Type:  "stored-keys-request",
		ReqID: reqID,
		ID:    fk.id,
		Team:  fk.team,
		Epoch: fk.epoch,
	}); err != nil {
		call.err = err
		return
	}
	select {
	case rep := <-ch:
		call.keys, call.err = rep.keys, rep.err
		if errors.Is(rep.err, stored.ErrKeysRefused) && sbx.IsKeptID(fk.id) {
			// The controller has no keys for this kept checkpoint (or refuses them): it is given up wherever the
			// request came from, a stored round's retry included.
			b.mu.Lock()
			kept := b.kept
			b.mu.Unlock()
			if kept != nil {
				kept.refused(fk.team, fk.id, rep.err)
			}
		}
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			call.err = fmt.Errorf("stored-keys-request %s: timed out waiting for controller", fk.id)
		} else {
			call.err = ctx.Err()
		}
	}
}

// keysReplyError is a stored-keys reply's error: the controller's definitive refusal (stored.ErrKeysRefused: no keys
// for the ID, or not for this host), unless it says its keys are unavailable for now, which another request may pass.
func keysReplyError(msg string) error {
	if strings.Contains(msg, "unavailable") {
		return errors.New(msg)
	}
	return fmt.Errorf("%w: %s", stored.ErrKeysRefused, msg)
}

// Stored reports the sandbox's committed chain to the controller after a head write succeeded; a kept checkpoint's is
// kept-stored.
func (b *storedBridge) Stored(ctx context.Context, r stored.Ref, epoch int64, chain []stored.Delta, bytes int64) error {
	wire := make([]control.StoredDelta, len(chain))
	for i, d := range chain {
		wire[i] = control.StoredDelta{
			Seq:    d.Seq,
			Key:    d.Key,
			Digest: d.Digest,
			Bytes:  d.Bytes,
			CkGen:  d.CkGen,
			CkN:    d.CkN,
			Kid:    d.Kid,
		}
	}
	if sbx.IsKeptID(r.ID) {
		b.mu.Lock()
		kept := b.kept
		b.mu.Unlock()
		if kept == nil {
			return errors.New("kept checkpoints are not stored on this host")
		}
		return kept.committed(ctx, r, epoch, wire, bytes)
	}
	return b.send(ctx, control.Msg{
		Type:     "stored",
		ID:       r.ID,
		Team:     r.Team,
		Template: r.Template,
		Base:     r.Base,
		Epoch:    epoch,
		Chain:    wire,
		Bytes:    bytes,
	})
}

// StoredIn is Stored for a chain kept in one of this host's read buckets (stored.BucketReporter): the `stored` report
// names that bucket, so the controller records the chain there, never under this host's own bucket.
func (b *storedBridge) StoredIn(ctx context.Context, r stored.Ref, epoch int64, chain []stored.Delta, bytes int64, bucket string) error {
	if bucket == "" || sbx.IsKeptID(r.ID) {
		return b.Stored(ctx, r, epoch, chain, bytes)
	}
	wire := make([]control.StoredDelta, len(chain))
	for i, d := range chain {
		wire[i] = control.StoredDelta{Seq: d.Seq, Key: d.Key, Digest: d.Digest, Bytes: d.Bytes, CkGen: d.CkGen, CkN: d.CkN, Kid: d.Kid}
	}
	return b.send(ctx, control.Msg{
		Type:     "stored",
		ID:       r.ID,
		Team:     r.Team,
		Template: r.Template,
		Base:     r.Base,
		Epoch:    epoch,
		Chain:    wire,
		Bytes:    bytes,
		Bucket:   bucket,
	})
}

// Incomplete reports sandboxes that an interruption flush could not finish uploading.
func (b *storedBridge) Incomplete(ctx context.Context, refs []stored.Ref) {
	// A kept checkpoint is no sandbox: one left unstored is reported kept-lost when the host powers off.
	ids := make([]string, 0, len(refs))
	for _, r := range refs {
		if !sbx.IsKeptID(r.ID) {
			ids = append(ids, r.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	if err := b.send(ctx, control.Msg{Type: "stored-incomplete", IDs: ids}); err != nil {
		log.Printf("stored: report incomplete: %v", err)
	}
}

// HandleReply dispatches controller replies needed by in-flight uploads and fetches (`image-keys`, `image-signature`,
// and `stored-keys` matched by `reqId`) without starting any new `wake-stored` or `delete` handlers. Used both during
// normal operation and while draining `client.In` during graceful shutdown so `sto.Flush` never starves.
func (b *storedBridge) HandleReply(m control.Msg) bool {
	switch m.Type {
	case "image-keys":
		pubs := make([]string, 0, len(m.Keys))
		for _, k := range m.Keys {
			if k.PublicKey != "" {
				pubs = append(pubs, k.PublicKey)
			}
		}
		if b.blink != nil {
			b.blink.SetPublicKeys(pubs)
		}
		// A read bucket's chains are verified with the same image keys as the host's own.
		for _, r := range b.readers {
			r.SetPublicKeys(pubs)
		}
		return true

	case "image-signature":
		b.mu.Lock()
		ch := b.signWaiters[m.ID]
		delete(b.signWaiters, m.ID)
		b.mu.Unlock()
		if ch != nil {
			var err error
			if m.Error != "" {
				err = errors.New(m.Error)
			} else if m.Token == "" {
				err = errors.New("image-signature: empty token")
			}
			select {
			case ch <- signReply{token: m.Token, err: err}:
			default:
			}
		}
		return true

	case "stored-keys":
		if m.ReqID == "" {
			return false
		}
		b.mu.Lock()
		w, ok := b.keyWaiters[m.ReqID]
		if ok {
			delete(b.keyWaiters, m.ReqID)
		}
		b.mu.Unlock()
		if !ok {
			// Late or unsolicited reply referencing an unknown request id: drop without caching keys.
			return true
		}
		var (
			keys []stored.Key
			err  error
		)
		switch {
		case m.Error != "":
			err = keysReplyError(m.Error)
		case (m.ID != "" && m.ID != w.id) || (m.Team != "" && m.Team != w.team) || (m.Epoch != 0 && m.Epoch != w.epoch):
			err = errors.New("stored-keys reply metadata does not match request")
		default:
			keys, err = DecodeStoredKeys(w.id, w.epoch, m.Keys)
		}
		select {
		case w.ch <- keysReply{keys: keys, err: err}:
		default:
		}
		return true

	default:
		return false
	}
}

// HandleMessage dispatches incoming controller messages for stored state and keys.
// Returns true when the message type was handled.
func (b *storedBridge) HandleMessage(ctx context.Context, m control.Msg) bool {
	if b.HandleReply(m) {
		return true
	}
	switch m.Type {
	case "stored-grants":
		b.setGrantsOn(m.GrantsOn)
		b.setReadsOn(m.GrantsOn && m.ReadsOn)
		return true

	case "stored-read":
		b.handleStoredRead(m)
		return true

	case "stored-grant":
		b.handleStoredGrant(m)
		return true

	case "stored-keys":
		if m.Error != "" {
			log.Printf("stored-keys %s epoch %d refused: %v", m.ID, m.Epoch, m.Error)
			return true
		}
		if !validStoreToken(m.ID, 80) || !validStoreToken(m.Team, 64) || m.Epoch < 1 {
			return true
		}
		// A kept checkpoint's keys come before its keep (or before a restore from the store on this host), so no
		// sandbox or copy of it need be here yet.
		if !sbx.IsKeptID(m.ID) && (b.hasLive == nil || !b.hasLive(m.Team, m.ID)) {
			return true
		}
		keys, err := DecodeStoredKeys(m.ID, m.Epoch, m.Keys)
		if err != nil {
			log.Printf("stored-keys %s epoch %d refused: %v", m.ID, m.Epoch, err)
			return true
		}
		if sto := b.getStore(); sto != nil {
			if err := sto.SetKeys(stored.Ref{Team: m.Team, ID: m.ID}, m.Epoch, keys); err != nil {
				log.Printf("stored-keys %s epoch %d: %v", m.ID, m.Epoch, err)
			}
		}
		return true

	case "wake-stored":
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			b.handleWakeStored(ctx, m)
		}()
		return true

	case "prefetch-stored":
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			b.handlePrefetchStored(ctx, m)
		}()
		return true

	case "prefetch-cancel":
		if m.ID != "" && m.Nonce != "" {
			b.wg.Add(1)
			go func() {
				defer b.wg.Done()
				b.cancelPrefetch(m.ID, m.Nonce)
			}()
		}
		return true

	case "delete":
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			b.handleDelete(ctx, m)
		}()
		return true

	default:
		return false
	}
}

// neverAdmitted is the never-admitted answer to wake m, given only when this host proves it holds nothing of the
// sandbox at m's epoch or below (sbx.Manager.Released: the epoch floor on disk, at m's epoch+1 or the floor a stop set
// here if higher; no live, ending, adopting or lingering copy), the same proof a stopped carries, and naming the floor
// it proved (stoppedEpoch). Without that proof (false) only a plain error may answer, and the controller fences.
func (b *storedBridge) neverAdmitted(m control.Msg, err error) (control.Msg, bool) {
	if b.released == nil {
		return control.Msg{}, false
	}
	floor, ok := b.released(m.ID, m.Epoch)
	if !ok {
		return control.Msg{}, false
	}
	return control.Msg{
		Type:         "woken",
		ID:           m.ID,
		Epoch:        m.Epoch,
		Nonce:        m.Nonce,
		Error:        err.Error(),
		NotAdmitted:  true,
		StoppedEpoch: floor,
	}, true
}

func (b *storedBridge) handleWakeStored(ctx context.Context, m control.Msg) {
	replyErr := func(headEpoch int64, err error) {
		_ = b.send(ctx, control.Msg{
			Type:      "woken",
			ReqID:     m.ReqID,
			ID:        m.ID,
			Epoch:     m.Epoch,
			Nonce:     m.Nonce,
			HeadEpoch: headEpoch,
			Error:     err.Error(),
		})
	}
	// replyReleased answers a wake this host gave up after it may have claimed the store's head. When it provably holds
	// nothing of the sandbox now (released: what it fetched or adopted is gone; and neverAdmitted's proof: its epoch
	// floor on disk, no live, ending, adopting or lingering copy), as never admitted, so the controller places the wake
	// elsewhere above its epoch at once; resends of this wake get the same answer. Otherwise a plain error, which the
	// controller fences: a stop that has taken a copy out of the live map is proof only once its VMM is gone, and a VMM
	// that outlived its kill is rare, and counted until it exits (issue 486).
	replyReleased := func(err error, released bool) {
		if !released {
			replyErr(0, err)
			return
		}
		refusal, ok := b.neverAdmitted(m, err)
		if !ok {
			replyErr(0, err)
			return
		}
		b.noteWakeAttempt(m.ID, wakeAttempt{epoch: m.Epoch, nonce: m.Nonce, refused: &refusal, refusedAt: time.Now()})
		reply := refusal
		reply.ReqID = m.ReqID
		_ = b.send(ctx, reply)
	}
	sto := b.getStore()
	if sto == nil {
		replyErr(0, errors.New("stored state is not enabled on this host"))
		return
	}
	if !validStoreToken(m.ID, 80) || !validStoreToken(m.Team, 64) || m.Epoch < 1 || !validStoreToken(m.Nonce, 128) {
		replyErr(0, errors.New("wake-stored: valid id, team, positive epoch and nonce are required"))
		return
	}
	if b.localRoot == "" {
		replyErr(0, errors.New("wake-stored: host has no local checkpoint root"))
		return
	}
	if m.RequireSecretPolicy && m.SecretPolicy == nil {
		replyErr(0, sbx.ErrSecretPolicyRequired)
		return
	}
	// A host snapshot adopted as its sandbox moves a paused sandbox that stays paused, and nothing else.
	if m.FromKept != nil && (!m.KeepPaused || m.Recover) {
		replyErr(0, errors.New("wake-stored fromKept: only the move of a paused sandbox that stays paused"))
		return
	}
	if m.SecretPolicy != nil {
		if m.SecretPolicy.SandboxID != "" && m.SecretPolicy.SandboxID != m.ID {
			replyErr(0, fmt.Errorf("secret policy sandboxId %q mismatches %q", m.SecretPolicy.SandboxID, m.ID))
			return
		}
		checkPolicy := *m.SecretPolicy
		if checkPolicy.SandboxID == "" {
			checkPolicy.SandboxID = m.ID
		}
		if err := checkPolicy.Validate(); err != nil {
			replyErr(0, fmt.Errorf("wake-stored: invalid secret policy: %w", err))
			return
		}
		if b.applySecretPolicy == nil || (b.hasSecretProxy != nil && !b.hasSecretProxy()) {
			replyErr(0, sbx.ErrSecretProxyDisabled)
			return
		}
	}
	keys, err := DecodeStoredKeys(m.ID, m.Epoch, m.Keys)
	if err != nil {
		replyErr(0, err)
		return
	}
	unlock := b.lockID(m.ID)
	defer unlock()
	// A repeat of a wake this daemon completed (its reply lost) gets the same success, as long as the sandbox is still
	// here; a repeat of one it began and did not complete is never answered as never admitted.
	prev, began := b.wakeAttemptFor(m.ID, m.Epoch, m.Nonce)
	// A repeat of a wake this daemon answered never admitted gets that answer again, whatever changed since: the
	// controller took the refusal and may have woken the sandbox elsewhere.
	if began && prev.refused != nil && time.Since(prev.refusedAt) < wakeRefusalReplay {
		again := *prev.refused
		again.ReqID = m.ReqID
		_ = b.send(ctx, again)
		return
	}
	if began && prev.done != nil && b.hasLive != nil && b.hasLive(m.Team, m.ID) {
		again := *prev.done
		again.ReqID = m.ReqID
		_ = b.send(ctx, again)
		return
	}
	if b.admitNew != nil {
		done, ok := b.admitNew()
		if !ok {
			// Draining: this wake fetched nothing here. Say it was never admitted only when no attempt of it began on
			// this daemon and the host holds no copy; otherwise the plain error, and the controller fences.
			refusal, ok := control.Msg{}, false
			if !began {
				refusal, ok = b.neverAdmitted(m, sbx.ErrHostDraining)
			}
			if !ok {
				replyErr(0, sbx.ErrHostDraining)
				return
			}
			refusal.ReqID = m.ReqID
			_ = b.send(ctx, refusal)
			return
		}
		defer done()
	}
	// No room here for its wake beside what this host keeps for its own: answered at once, before any fetch, as a
	// draining host answers (never admitted when no attempt of it began here), so the controller places it elsewhere.
	if b.roomForWake != nil && !b.roomForWake(m.ID, m.Template) {
		refusal, ok := control.Msg{}, false
		if !began {
			refusal, ok = b.neverAdmitted(m, sbx.ErrHostFull)
		}
		if !ok {
			replyErr(0, sbx.ErrHostFull)
			return
		}
		// Kept for the wake's resends (wakeRefusalReplay): one that comes after room frees gets this answer again,
		// rather than fetch a copy the epoch floor this refusal raised would then refuse (issue 1305).
		b.noteWakeAttempt(m.ID, wakeAttempt{epoch: m.Epoch, nonce: m.Nonce, refused: &refusal, refusedAt: time.Now()})
		refusal.ReqID = m.ReqID
		_ = b.send(ctx, refusal)
		return
	}
	// Give this foreground wake priority over background ForResume staging downloads (canceling in-flight staging
	// downloads and holding new ones until the wake finishes).
	endWake := b.beginForegroundWake()
	defer endWake()
	// A chain in another bucket (Bucket, a chain another region's host stored) wakes here only from one of this host's
	// read buckets. Any other is refused before anything is fetched or claimed, as never admitted, so the controller
	// places the wake on a host that reads it. So is a move from a host snapshot (FromKept) naming another bucket: the
	// snapshot is read from this host's own bucket and the sandbox stored there, so its chain would not be in the
	// bucket the wake names.
	srcBucket := ""
	if bk := strings.TrimSpace(m.Bucket); bk != "" && (b.blink == nil || bk != b.blink.Bucket) {
		var unreadable error
		switch {
		case b.readers[bk] == nil:
			unreadable = fmt.Errorf("%w: this host does not read stored-state bucket %q", stored.ErrNotAdmitted, bk)
		case m.FromKept != nil:
			unreadable = fmt.Errorf("%w: a move from a host snapshot stores the sandbox in this host's own bucket, not %q", stored.ErrNotAdmitted, bk)
		}
		if unreadable != nil {
			refusal, ok := control.Msg{}, false
			if !began {
				refusal, ok = b.neverAdmitted(m, unreadable)
			}
			if !ok {
				replyErr(0, unreadable)
				return
			}
			b.noteWakeAttempt(m.ID, wakeAttempt{epoch: m.Epoch, nonce: m.Nonce, refused: &refusal, refusedAt: time.Now()})
			refusal.ReqID = m.ReqID
			_ = b.send(ctx, refusal)
			return
		}
		srcBucket = bk
	}
	b.noteWakeAttempt(m.ID, wakeAttempt{epoch: m.Epoch, nonce: m.Nonce})

	ref := stored.Ref{Team: m.Team, ID: m.ID, Template: m.Template, Base: m.Base}
	root := filepath.Clean(b.localRoot)
	stageDir := filepath.Join(root, ".waking-"+m.ID+"-"+m.Nonce)
	if filepath.Dir(stageDir) != root {
		replyErr(0, errors.New("wake-stored: staging directory escapes local root"))
		return
	}
	_ = os.RemoveAll(stageDir)
	tWakeStart := time.Now()
	// The disk the fetch reserved stays reserved until the adoption has booked what it wrote (or the wake gave up).
	// A move's cutover (the nonce of its first phase, prefetch-stored): the checkpoint built then is used when the head
	// this wake claims still names the same chain in the same bucket, so the move downloads nothing now.
	var head stored.Head
	var fetched func()
	var ft stored.FetchTimings
	// The wake's claim of the head (or a host snapshot's fresh claim) writes through the head write the controller
	// presigned for it, when it carries one (A106): no grant is asked for on a wake.
	wctx := stored.WithWriteEpoch(b.withHeadWrite(ctx, m, srcBucket), m.Epoch)
	// Its head is read with the GET the wake carries, and its chain with the GETs asked for once the head is read, while
	// the head is written (A128): no wake reads with a grant it would have to wait for.
	wctx = stored.WithReads(wctx, b.readsFor(m, srcBucket, true))
	if m.FromKept != nil {
		// A host snapshot adopted as the sandbox (A87): its chain is read under the snapshot's id and keys, and the
		// sandbox's own head is never claimed (it has none); it is stored under its own id once adopted.
		fetched, err = b.fetchKeptAs(wctx, sto, m, stageDir)
	} else {
		head, fetched, ft, err = sto.FetchStagedTimedFrom(wctx, srcBucket, ref, m.Epoch, m.Nonce, keys, stageDir, b.takeStaged(m.ID, m.Nonce))
	}
	releaseFetch := func() {
		if fetched != nil {
			fetched()
			fetched = nil
		}
	}
	defer releaseFetch()
	if err != nil && m.FromKept != nil {
		// Nothing was adopted (the snapshot's chain is only read; the sandbox's own head may hold this wake's empty
		// claim, which a later move raises): the store's state of the sandbox here, if any, is left as it is. Never
		// admitted when this host provably holds nothing of the sandbox, kept for the wake's resends as other refusals
		// are; otherwise a plain error.
		_ = os.RemoveAll(stageDir)
		if !began {
			if refusal, ok := b.neverAdmitted(m, err); ok {
				b.noteWakeAttempt(m.ID, wakeAttempt{epoch: m.Epoch, nonce: m.Nonce, refused: &refusal, refusedAt: time.Now()})
				reply := refusal
				reply.ReqID = m.ReqID
				_ = b.send(ctx, reply)
				return
			}
		}
		replyErr(0, err)
		return
	}
	if err != nil {
		_ = os.RemoveAll(stageDir)
		// Refused before the head was touched (a base this host cannot make): nothing was fetched or claimed, so the
		// wake is answered as never admitted and the controller places it elsewhere with no fence. The answer is kept
		// for the wake's resends (wakeRefusalReplay). Room and disk are refused after the claim, as a plain error.
		if errors.Is(err, stored.ErrNotAdmitted) && !began {
			if refusal, ok := b.neverAdmitted(m, err); ok {
				b.noteWakeAttempt(m.ID, wakeAttempt{epoch: m.Epoch, nonce: m.Nonce, refused: &refusal, refusedAt: time.Now()})
				reply := refusal
				reply.ReqID = m.ReqID
				_ = b.send(ctx, reply)
				return
			}
		}
		var stale stored.StaleError
		if errors.As(err, &stale) {
			replyErr(stale.Epoch, err)
			return
		}
		// A fetch that failed (perhaps after claiming the head) leaves nothing here: no VM was started for this wake.
		_ = sto.Forget(context.WithoutCancel(ctx), ref, m.Epoch)
		replyReleased(err, true)
		return
	}
	// The controller's network policy, saved where the restore reads it, before the sandbox is adopted (its
	// checkpoint may hold an older one).
	if m.Network != nil {
		// Rules the wake names replace the sandbox's (sent empty, they clear them); a wake naming none keeps them.
		var ip *sbx.IPRules
		if r := (sbx.IPRules{Allow: m.Network.AllowCidrs, Deny: m.Network.DenyCidrs, Strict: m.Network.CidrStrict}); r.Given() {
			ip = &r
		}
		var perr error
		if ip != nil {
			perr = ip.Validate()
		}
		if perr == nil {
			perr = sbx.SaveWakePolicy(b.localRoot, m.ID, m.Network.None, m.Network.AllowVPC, m.Network.Proxy, ip)
		}
		if perr != nil {
			_ = os.RemoveAll(stageDir)
			_ = sto.Forget(context.WithoutCancel(ctx), ref, m.Epoch)
			replyReleased(perr, true)
			return
		}
	}
	var adoptedOverrides []sbx.AdoptedVolumeOverride
	if len(m.AdoptedVolumes) > 0 {
		adoptedOverrides = make([]sbx.AdoptedVolumeOverride, len(m.AdoptedVolumes))
		for i, ov := range m.AdoptedVolumes {
			adoptedOverrides[i] = sbx.AdoptedVolumeOverride{
				VolumeID:      ov.VolumeID,
				Device:        ov.Device,
				AttachmentGen: ov.AttachmentGen,
			}
		}
	}
	var preRecoverOpts *sbx.RecoverOptions
	if m.Recover && b.recover != nil {
		ro := sbx.RecoverOptions{
			HostID:              b.hostID,
			Epoch:               m.Epoch,
			Activate:            !m.KeepPaused,
			RequireSecretPolicy: m.RequireSecretPolicy,
			SecretPolicy:        m.SecretPolicy,
			Volumes:             adoptedOverrides,
		}
		if m.ExpiresMs > 0 {
			ro.Expires = time.UnixMilli(m.ExpiresMs).UTC()
		} else if m.ExpiresClear {
			ro.ClearExpires = true
		}
		if m.LifeSeconds > 0 {
			ro.LifeSeconds = m.LifeSeconds
		}
		preRecoverOpts = &ro
	} else if len(adoptedOverrides) > 0 {
		preRecoverOpts = &sbx.RecoverOptions{Volumes: adoptedOverrides}
	}
	tAdopt := time.Now()
	if preRecoverOpts != nil && b.adoptForRecover != nil {
		if err := b.adoptForRecover(sbx.Owner{Team: m.Team, Session: m.Session}, m.ID, stageDir, m.Epoch, preRecoverOpts); err != nil {
			_ = os.RemoveAll(stageDir)
			_ = sto.Forget(context.WithoutCancel(ctx), ref, m.Epoch)
			replyReleased(err, true)
			return
		}
	} else if len(adoptedOverrides) > 0 {
		_ = os.RemoveAll(stageDir)
		_ = sto.Forget(context.WithoutCancel(ctx), ref, m.Epoch)
		replyReleased(fmt.Errorf("adopt_refused: destination volume overrides require AdoptForRecover"), true)
		return
	} else if b.adopt != nil {
		if err := b.adopt(sbx.Owner{Team: m.Team, Session: m.Session}, m.ID, stageDir, m.Epoch); err != nil {
			_ = os.RemoveAll(stageDir)
			_ = sto.Forget(context.WithoutCancel(ctx), ref, m.Epoch)
			replyReleased(err, true)
			return
		}
	}
	adoptMs := time.Since(tAdopt).Milliseconds()
	// Adopted: what the fetch wrote is booked now (the local checkpoint, or the team's kept one), so the disk it held
	// goes back before the sandbox is activated, whose own admission must not see both.
	releaseFetch()
	reply := control.Msg{
		Type:      "woken",
		ReqID:     m.ReqID,
		ID:        m.ID,
		Epoch:     m.Epoch,
		Nonce:     m.Nonce,
		HeadEpoch: head.Epoch,
		WakeTimings: map[string]int64{
			"precheck_head": ft.PrecheckHeadMs,
			"raise":         ft.RaiseMs,
			"raise_tries":   ft.RaiseTries,
			"fetch":         ft.FetchMs,
			"post_head":     ft.PostHeadMs,
			"copy_sync":     ft.CopySyncMs,
			"fetch_total":   ft.TotalMs,
			"adopt":         adoptMs,
			"blob_bytes":    ft.BlobBytes,
			"chain_len":     ft.ChainLen,
			"staged":        boolInt(ft.Staged),
		},
	}
	// failPostAdopt ends the copy it adopted (its epoch floor raised past this wake's, so it never serves it again) and
	// its stored state, and answers the wake as given up (replyReleased), as never admitted only once its VMM is proven
	// gone and the floor is on disk.
	failPostAdopt := func(_ int64, err error) {
		released := false
		if b.evictLocal != nil {
			released = b.evictLocal(context.WithoutCancel(ctx), m.Team, m.ID, m.Epoch)
		} else if b.deleteLocal != nil {
			_ = b.deleteLocal(m.Team, m.ID)
		}
		_ = sto.Forget(context.WithoutCancel(ctx), ref, m.Epoch)
		replyReleased(err, released)
	}
	if m.Recover && b.recover != nil {
		ropts := sbx.RecoverOptions{
			HostID: b.hostID,
			Epoch:  m.Epoch,
			// A recovery of a sandbox its owner had paused (keepPaused) is recorded as recovered and left paused.
			Activate:            !m.KeepPaused,
			RequireSecretPolicy: m.RequireSecretPolicy,
			SecretPolicy:        m.SecretPolicy,
		}
		if m.ExpiresMs > 0 {
			ropts.Expires = time.UnixMilli(m.ExpiresMs).UTC()
		} else if m.ExpiresClear {
			ropts.ClearExpires = true
		}
		if m.LifeSeconds > 0 {
			ropts.LifeSeconds = m.LifeSeconds
		}
		tActivate := time.Now()
		info, rerr := b.recover(ctx, sbx.Owner{Team: m.Team, Session: m.Session}, m.ID, ropts)
		reply.WakeTimings["activate"] = time.Since(tActivate).Milliseconds()
		reply.WakeTimings["wake_total"] = time.Since(tWakeStart).Milliseconds()
		if rerr != nil {
			// Fail closed if a required secret egress policy is missing or could not be installed: delete the adopted
			// copy from m.live so it cannot stay live/activatable without its policy.
			if errors.Is(rerr, sbx.ErrSecretPolicyRequired) || errors.Is(rerr, sbx.ErrSecretProxyDisabled) || m.RequireSecretPolicy || (m.SecretPolicy != nil && info.ID == "") {
				failPostAdopt(head.Epoch, rerr)
				return
			}
			// Any other failure to activate (no room for its VM: memory, vCPUs or disk; a restore that failed; its
			// lifetime over) is a refusal of the recovery, not a paused success: the adopted copy goes and the controller
			// recovers the sandbox on another host at once (never admitted: this host holds nothing of it now). A
			// lifetime that ended with onTimeout: "pause" is no failure: it comes back paused, as it would have here.
			log.Printf("wake-stored recover %s: adopted at epoch %d but not activated, refused: %v", m.ID, m.Epoch, rerr)
			failPostAdopt(head.Epoch, fmt.Errorf("activate: %w", rerr))
			return
		} else {
			paused := info.Paused
			reply.Paused = &paused
			reply.State = info.State
		}
	} else if m.SecretPolicy != nil {
		if b.applySecretPolicy == nil || (b.hasSecretProxy != nil && !b.hasSecretProxy()) {
			failPostAdopt(head.Epoch, sbx.ErrSecretProxyDisabled)
			return
		}
		if _, perr := b.applySecretPolicy(ctx, m.ID, *m.SecretPolicy); perr != nil {
			failPostAdopt(head.Epoch, fmt.Errorf("apply secret policy: %w", perr))
			return
		}
	} else if m.RequireSecretPolicy {
		failPostAdopt(head.Epoch, sbx.ErrSecretPolicyRequired)
		return
	}
	// A paused sandbox's move that keeps it paused: it is adopted paused, as POST /pause leaves it, never as an idle
	// sandbox the next call wakes (its checkpoint may say it ran).
	if m.KeepPaused {
		if b.pause == nil {
			failPostAdopt(head.Epoch, errors.New("keep paused: this host cannot pause the adopted sandbox"))
			return
		}
		if err := b.pause(context.WithoutCancel(ctx), sbx.Owner{Team: m.Team, Session: m.Session}, m.ID); err != nil {
			failPostAdopt(head.Epoch, fmt.Errorf("keep paused: %w", err))
			return
		}
		paused := true
		reply.Paused = &paused
		reply.State = sbx.StatePaused
	}
	// A snapshot adopted as its sandbox has no chain of its own yet: it goes to the store now, under the sandbox's own
	// id and its keys of this epoch, which the store asks for once this host holds the sandbox's lease. Not taken now, a
	// restart's check gives it later (a shaped sandbox's checkpoint the store does not know).
	if m.FromKept != nil && b.giveToStore != nil && !b.giveToStore(m.Team, m.ID) {
		log.Printf("wake-stored %s: the snapshot %s adopted at epoch %d was not given to the store now", m.ID, m.FromKept.ID, m.Epoch)
	}
	b.noteWakeAttempt(m.ID, wakeAttempt{epoch: m.Epoch, nonce: m.Nonce, done: &reply})
	_ = b.send(ctx, reply)
}

func (b *storedBridge) handleDelete(ctx context.Context, m control.Msg) {
	reply := func(msg control.Msg) {
		if b.send == nil {
			return
		}
		msg.Type = "deleted"
		msg.ReqID = m.ReqID
		msg.ID = m.ID
		_ = b.send(ctx, msg)
	}
	if !validStoreToken(m.ID, 80) || !validStoreToken(m.Team, 64) || m.Epoch < 1 {
		epoch := m.Epoch
		if epoch < 0 {
			epoch = 0
		}
		reply(control.Msg{
			Epoch: epoch,
			Error: "delete: valid id, team, and positive epoch are required",
		})
		return
	}
	sto := b.getStore()
	if sto == nil {
		reply(control.Msg{
			Epoch: m.Epoch,
			Error: "stored state is not enabled on this host",
		})
		return
	}
	unlock := b.lockID(m.ID)
	defer unlock()
	b.cancelPrefetch(m.ID, "")
	ref := stored.Ref{Team: m.Team, ID: m.ID, Template: m.Template, Base: m.Base}
	alreadyDeleted := false
	// The delete's mark writes through the head write the controller presigned for it, when it carries one (A106).
	dctx := stored.WithWriteEpoch(b.withHeadWrite(ctx, m, b.deleteHeadWriteBucket(m)), m.Epoch)
	// It reads the head with the GET the delete carries (A128).
	if m.Reads != nil {
		dctx = stored.WithReads(dctx, b.readsFor(m, m.Reads.Bucket, false))
	}
	if err := sto.DeleteDirected(dctx, ref, m.Epoch); err != nil {
		if errors.Is(err, stored.ErrDeleted) {
			alreadyDeleted = true
		} else {
			log.Printf("stored delete %s epoch %d: %v", m.ID, m.Epoch, err)
			var stale stored.StaleError
			if errors.As(err, &stale) {
				reply(control.Msg{
					Epoch:     m.Epoch,
					HeadEpoch: stale.Epoch,
					Error:     err.Error(),
				})
				return
			}
			reply(control.Msg{
				Epoch: m.Epoch,
				Error: err.Error(),
			})
			return
		}
	}
	if b.deleteLocal != nil {
		if err := b.deleteLocal(m.Team, m.ID); err != nil && !errors.Is(err, sbx.ErrNotFound) {
			log.Printf("stored delete local %s: %v", m.ID, err)
			reply(control.Msg{
				Epoch: m.Epoch,
				Error: err.Error(),
			})
			return
		}
	}
	reply(control.Msg{
		Epoch:          m.Epoch,
		AlreadyDeleted: alreadyDeleted,
	})
}

// replyStoredDisabled rejects stored-state control frames explicitly when sandboxApi.stored.bucket is unset,
// instead of letting them fall through to pool.Manager.
func replyStoredDisabled(ctx context.Context, send func(context.Context, control.Msg) error, m control.Msg) bool {
	const msg = "stored state is not enabled on this host"
	switch m.Type {
	case "wake-stored":
		_ = send(ctx, control.Msg{Type: "woken", ReqID: m.ReqID, ID: m.ID, Epoch: m.Epoch, Nonce: m.Nonce, Error: msg})
		return true
	case "delete":
		_ = send(ctx, control.Msg{Type: "deleted", ReqID: m.ReqID, ID: m.ID, Epoch: m.Epoch, Error: msg})
		return true
	default:
		return false
	}
}

// drainFlusher deduplicates drain and Spot interruption stored-state flush triggers so at most one flush runs for a
// drain/interruption cycle, and lets power-off wait until that flush completes or reaches its deadline.
type drainFlusher struct {
	mu        sync.Mutex
	triggered bool
	closed    bool
	done      chan struct{}
	timeout   time.Duration
	baseCtx   context.Context
	wg        *sync.WaitGroup
	run       func(ctx context.Context, deadline time.Time)
}

func newDrainFlusher(baseCtx context.Context, timeout time.Duration, wg *sync.WaitGroup, run func(ctx context.Context, deadline time.Time)) *drainFlusher {
	if timeout <= 0 {
		timeout = defaultStoredFlushTimeout
	}
	return &drainFlusher{baseCtx: baseCtx, timeout: timeout, wg: wg, run: run}
}

func (f *drainFlusher) Trigger() <-chan struct{} {
	f.mu.Lock()
	if f.triggered {
		done := f.done
		f.mu.Unlock()
		return done
	}
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.triggered = true
	done := make(chan struct{})
	f.done = done
	if f.wg != nil {
		f.wg.Add(1)
	}
	f.mu.Unlock()
	go func() {
		defer close(done)
		if f.wg != nil {
			defer f.wg.Done()
		}
		deadline := time.Now().Add(f.timeout)
		fctx, cancel := context.WithDeadline(f.baseCtx, deadline)
		defer cancel()
		f.run(fctx, deadline)
	}()
	return done
}

func (f *drainFlusher) Close() {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
}

func (f *drainFlusher) Wait() {
	f.mu.Lock()
	done := f.done
	f.mu.Unlock()
	if done == nil {
		return
	}
	t := time.NewTimer(f.timeout + 2*time.Second)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	}
}

func checkpointAllAndFlush(ctx context.Context, deadline time.Time, sandboxes *sbx.Manager, sto *stored.Stored) []stored.Ref {
	fctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var failedMoves []stored.Ref
	if sandboxes != nil {
		// Move only warm/paused sandboxes to local here; sto.FlushWithFailed checkpoints active sandboxes once
		// (most recently active first) and reports any failed moves alongside failed active checkpoints/uploads.
		resCh := make(chan []sbx.StoredRef, 1)
		go func() {
			resCh <- sandboxes.MoveIdleToLocal(fctx)
		}()
		select {
		case failed := <-resCh:
			for _, r := range failed {
				failedMoves = append(failedMoves, stored.Ref{
					Team:     r.Team,
					ID:       r.ID,
					Template: r.Template,
					Base:     r.Base,
				})
			}
		case <-fctx.Done():
			for _, r := range sandboxes.IdleLocalPending() {
				failedMoves = append(failedMoves, stored.Ref{
					Team:     r.Team,
					ID:       r.ID,
					Template: r.Template,
					Base:     r.Base,
				})
			}
		}
	}
	if sto != nil {
		return sto.FlushWithFailed(fctx, deadline, failedMoves)
	}
	return failedMoves
}

func waitForConnect(ctx context.Context, ready <-chan struct{}, timeout time.Duration) {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-ready:
	case <-t.C:
	case <-ctx.Done():
	}
}

func waitGroupTimeout(wg *sync.WaitGroup, timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

// sbxStoreAdapter adapts *sbx.Manager to stored.Manager without an import cycle.
type sbxStoreAdapter struct{ m *sbx.Manager }

func (a sbxStoreAdapter) Checkpointables() []stored.Checkpointable {
	cs := a.m.StoredCandidates()
	out := make([]stored.Checkpointable, len(cs))
	for i, c := range cs {
		out[i] = stored.Checkpointable{
			Ref:             c.Ref,
			Active:          c.Active,
			Written:         c.Written,
			LastActive:      c.LastActive,
			CheckpointEvery: c.CheckpointEvery,
			LastCheckpoint:  c.LastCheckpoint,
			Created:         c.Created,
		}
	}
	return out
}

func (a sbxStoreAdapter) Checkpoint(ctx context.Context, team, id string) error {
	return a.m.CheckpointByTeam(ctx, team, id)
}

func (a sbxStoreAdapter) ReserveDisk(bytes int64) (func(), error) {
	return a.m.ReserveDisk(bytes)
}

func (a sbxStoreAdapter) Moved(ctx context.Context, team, id string, epoch int64) {
	a.m.Moved(ctx, team, id, epoch)
}

// setupStored constructs the stored-state uploader and control bridge when sandboxApi.stored is configured.
func setupStored(
	c ServeConfig,
	sc *StoredConfig,
	sandboxes *sbx.Manager,
	send func(context.Context, control.Msg) error,
) (*stored.Stored, *storedBridge, *keptStore, error) {
	bin := sc.Bin
	if bin == "" {
		bin = "blink-store"
	}
	every := time.Duration(sc.EverySeconds) * time.Second
	if every <= 0 {
		every = stored.DefaultEvery
	}
	baseOf := storedBaseOf(sc.Bases, templateVersions(c))
	zeroRoot := filepath.Join(sandboxes.LocalRoot(), ".stored-zero")
	baseDir := func(r stored.Ref) (string, error) {
		if sbx.IsKeptID(r.ID) {
			// A kept checkpoint's chain is over the empty base it was kept over, which every host makes alike from its
			// name: whether this host may restore it (its template's base) is the restore's to check.
			mem, disk, ok := parseZeroBase(r.Base)
			if !ok {
				return "", fmt.Errorf("stored %s: base %q is no empty base", r.ID, r.Base)
			}
			return zeroBase(zeroRoot, mem, disk)
		}
		mem, disk, ok := zeroBaseSizes(r.Base, baseOf(r.Template))
		if !ok {
			return "", fmt.Errorf("stored %s: base %q is not an empty base of this host's %q (a chain over a host's own golden wakes on no host)",
				r.ID, r.Base, baseOf(r.Template))
		}
		return zeroBase(zeroRoot, mem, disk)
	}
	startBase := func(r stored.Ref, ckDir string) (string, error) {
		return startZeroBase(baseOf(r.Template), ckDir)
	}
	keepsBase := func(base string) bool {
		_, _, ok := parseZeroBase(base)
		return ok
	}
	reserve := int64(sc.FullUploadReserveMiB) << 20
	if reserve <= 0 {
		reserve = defaultFullUploadReserve
	}
	full := &fullUploads{slot: make(chan struct{}, 1), reserve: reserve, memAvailable: memAvailable,
		reserveMem: sandboxes.ReserveMem, makeRoom: sandboxes.ReserveMemMakingRoom, memTotal: memTotal,
		maxHold: sandboxes.MaxReserveMem}
	// blink-store holds a whole checkpoint in memory for a full upload or a fetch: if memory still runs out, the kernel
	// ends it before any VM (it would otherwise inherit the daemon's own score, below every VM's), and the upload or
	// fetch fails alone and is tried again.
	blink := &stored.BlinkStore{Bin: bin, Bucket: sc.Bucket, Region: sc.Region, OOMScoreAdj: blinkStoreOOM, NativeS3: sc.useNativeS3()}
	// blink-store reads S3 credentials from its environment only; a launched host has its instance role alone, so the
	// daemon hands blink-store the role's credentials. A host given AWS_ACCESS_KEY_ID (a dev host) keeps its own.
	if os.Getenv("AWS_ACCESS_KEY_ID") == "" {
		blink.Env = (&stored.InstanceCredentials{}).Env
	}
	root := sandboxes.LocalRoot()
	if throttle := setupStoredUploadThrottle(c.Shared || c.Trusted != nil, root); throttle != nil {
		blink.UploadThrottle = throttle
		sandboxes.SetOnWakeBegin(throttle.BeginWake)
	}
	// One backend per read bucket, with the same binary, credentials, client and upload throttle as the host's own: a
	// sandbox woken from one keeps its chain there, so its uploads and head writes go there too.
	readers := map[string]*stored.BlinkStore{}
	readerBackends := map[string]stored.Backend{}
	for _, rb := range sc.readBuckets() {
		r := &stored.BlinkStore{Bin: bin, Bucket: rb.Bucket, Region: rb.Region, OOMScoreAdj: blinkStoreOOM,
			NativeS3: sc.useNativeS3(), Env: blink.Env, UploadThrottle: blink.UploadThrottle}
		readers[rb.Bucket], readerBackends[rb.Bucket] = r, r
	}
	maxStagingPct := sbx.DefaultEvictMaxWindowPercent
	if ev := pausedEvictOptions(c.SandboxAPI); ev != nil {
		for _, p := range []int{ev.MaxWindowPercent, ev.LowPercent, ev.HighPercent, ev.EmergencyPercent} {
			if p > 0 && p < maxStagingPct {
				maxStagingPct = p
			}
		}
	}
	bridge := newStoredBridge(storedBridgeOptions{
		HostID:                   c.HostID,
		Blink:                    blink,
		Readers:                  readers,
		Send:                     send,
		Adopt:                    sandboxes.AdoptLocal,
		AdoptForRecover:          sandboxes.AdoptLocalForRecover,
		Recover:                  sandboxes.RecoverAdopted,
		ApplySecretPolicy:        sandboxes.ApplySecretPolicy,
		HasSecretProxy:           sandboxes.HasSecretProxy,
		EvictLocal:               sandboxes.MovedReleased,
		Pause:                    sandboxes.PauseAdopted,
		GiveToStore:              sandboxes.GiveToStore,
		DefaultIdle:              sandboxes.DefaultIdle,
		Released:                 sandboxes.Released,
		DeleteLocal:              sandboxes.DeleteLocal,
		HasLive:                  sandboxes.HasLive,
		AdmitNew:                 sandboxes.AdmitNew,
		RoomForWake:              sandboxes.RoomForWake,
		DiskHeadroom:             sandboxes.DiskHeadroomBytes,
		TeamKeptUsage:            sandboxes.TeamKeptUsage,
		ResumePrefetchMaxUsedPct: maxStagingPct,
		LocalRoot:                root,
	})
	sandboxes.SetOnDiskPressure(bridge.TriggerDiskPressure)
	// Every write of a sandbox's stored state goes with its write grant once the controller mints them (A106).
	blink.Grants = bridge.Grant
	// Every signed read of a sandbox's stored state goes with its grant once the controller scopes reads (A128).
	blink.ReadGrant = bridge.ReadGrant
	for _, r := range readers {
		r.Grants = bridge.Grant
		r.ReadGrant = bridge.ReadGrant
	}
	sto, err := stored.New(stored.Options{
		HostID:     c.HostID,
		Root:       root,
		Every:      every,
		Backend:    blink,
		Readers:    readerBackends,
		Controller: bridge,
		Manager:    sbxStoreAdapter{sandboxes},
		BaseDir:    baseDir,
		StartBase:  startBase,
		KeepsBase:  keepsBase,
		FetchBytes: storedFetchBytes,
		FullUpload: full.Admit,
		// Every upload names the base its chain is over, and a fetch replays a chain only over that base.
		MarkBase: true,
		// A first delta may take as much of the data disk as the checkpoint's allocated blocks.
		DeltaDisk: allocatedBytes,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	bridge.SetStore(sto)
	sandboxes.SetStore(sto, baseOf)
	kept := newKeptStore(sto, sandboxes, send)
	// A restore or adoption of a host snapshot reads with the GETs pushed right behind its keys (A128).
	kept.reads = bridge.keptReads
	// Whether this host's own role may still read stored state, reported in its state (storedRoleReadable).
	go bridge.probeRole(context.Background())
	bridge.mu.Lock()
	bridge.kept = kept
	bridge.mu.Unlock()
	sandboxes.SetKeptStore(kept)
	return sto, bridge, kept, nil
}

// storedBaseOf is the base a new chain of a template's sandboxes starts from: an empty base (zeroBase) named for the
// template's version (the configured base, else the version its image published beside its root file system) and,
// once the first checkpoint is known, its memory and disk sizes (startBase). A team's own template is named for its
// content, so its name is its version. A template whose version this host does not know (its .version file was not
// fetched) has none (""): a chain named for its bare name would be one no peer that knows the version wakes, so its
// sandboxes' checkpoints stay local, as before the store, and this is logged once.
func storedBaseOf(bases, versions map[string]string) func(template string) string {
	var logged sync.Map
	return func(template string) string {
		if b := storedBaseName(bases, versions, template); b != "" {
			return b
		}
		if _, seen := logged.LoadOrStore(template, true); !seen {
			log.Printf("stored: template %q has no known version on this host (its .version file is missing): "+
				"its sandboxes' checkpoints are not uploaded, so the store does not protect them", template)
		}
		return ""
	}
}

// storedFetchBytes is the disk a fetch of chain over base holds until the checkpoint is adopted: the expanded bytes
// replaying the chain can write into the sparse empty base, plus the largest of its compressed deltas (blink-store
// streams each delta's frames into the same files as they arrive, so deltas never sit on disk together).
// When every delta in chain carries its uncompressed RawBytes (blink-store's blob.raw_bytes), the reservation uses
// min(sum(RawBytes), mem+disk) + 64 MiB slack + largest so highly compressible chains (e.g. repeated non-zero bytes)
// never under-reserve while sparse checkpoints reserve only what they write. Legacy chains without RawBytes fall back
// to mem + disk + largest. A base that is no empty base holds the chain's own bytes.
func storedFetchBytes(base string, chain []stored.Delta) int64 {
	mem, disk, ok := parseZeroBase(base)
	if !ok {
		return stored.ChainBytes(chain)
	}
	const fetchSlack = int64(64) << 20
	capBytes := mem + disk
	var largest, rawSum int64
	allHaveRaw := len(chain) > 0
	for _, d := range chain {
		largest = max(largest, d.Bytes)
		if d.RawBytes <= 0 {
			allHaveRaw = false
		} else if rawSum < capBytes {
			rem := capBytes - rawSum
			if d.RawBytes >= rem {
				rawSum = capBytes
			} else {
				rawSum += d.RawBytes
			}
		}
	}
	if allHaveRaw {
		return rawSum + fetchSlack + largest
	}
	return capBytes + largest
}

// storedBaseName is storedBaseOf's answer, without its log.
func storedBaseName(bases, versions map[string]string, template string) string {
	if v := bases[template]; v != "" {
		return zeroBasePrefix + v
	}
	if v := versions[template]; v != "" {
		return zeroBasePrefix + v
	}
	if sbx.IsTeamTemplateName(template) {
		return zeroBasePrefix + template
	}
	// A shaped template (<base>~<vCPUs>c<MiB>m) is its base's version at that shape: its chains are named for both, so a
	// host knows them as its own only when it serves that base at that version.
	if base, size, ok := sbx.ParseShapedTemplate(template); ok {
		if b := storedBaseName(bases, versions, base); b != "" {
			return fmt.Sprintf("%s~%dc%dm", b, size.VCPUs, size.MemMiB)
		}
	}
	return ""
}

// zeroBasePrefix names the empty base a sandbox's stored chain starts from (zeroBase): "z1.<template's base>", and
// once a chain starts, "z1.<template's base>.<memory bytes>.<disk bytes>" (startZeroBase).
const zeroBasePrefix = stored.EmptyBasePrefix

// The largest memory and disk an empty base is made for: a base named by a wake (its ref comes from the controller)
// never makes sparse files past them.
const (
	zeroBaseMaxMem  = int64(1) << 40
	zeroBaseMaxDisk = int64(4) << 40
)

// startZeroBase names the base a new chain of a sandbox of template (base, baseOf's name) starts from: its empty base
// sized like the first checkpoint's own memory and disk, so a host needs no golden of the template to make it (a team
// template's sandbox uploads and recovers like any other).
func startZeroBase(base, ckDir string) (string, error) {
	mem, err := os.Stat(filepath.Join(ckDir, "mem"))
	if err != nil {
		return "", err
	}
	disk, err := os.Stat(filepath.Join(ckDir, "rootfs.ext4"))
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s.%d.%d", base, mem.Size(), disk.Size())
	if _, _, ok := parseZeroBase(name); !ok {
		return "", fmt.Errorf("a checkpoint of %d bytes of memory and %d of disk has no empty base", mem.Size(), disk.Size())
	}
	return name, nil
}

// parseZeroBase reads an empty base's sizes from its name ("z1.<template's base>.<memory>.<disk>"); ok is false for any
// other base (a host's own golden, or a name without sizes).
func parseZeroBase(base string) (mem, disk int64, ok bool) {
	if !strings.HasPrefix(base, zeroBasePrefix) {
		return 0, 0, false
	}
	parts := strings.Split(strings.TrimPrefix(base, zeroBasePrefix), ".")
	if len(parts) < 3 || parts[0] == "" {
		return 0, 0, false
	}
	m, merr := strconv.ParseInt(parts[len(parts)-2], 10, 64)
	d, derr := strconv.ParseInt(parts[len(parts)-1], 10, 64)
	if merr != nil || derr != nil || m <= 0 || d <= 0 || m > zeroBaseMaxMem || d > zeroBaseMaxDisk {
		return 0, 0, false
	}
	return m, d, true
}

// zeroBaseSizes is the sizes of base, an empty base compatible with the template whose base this host names template:
// exact match, or a same-template z1. chain across a .version bump (<family>:<verA> -> <family>:<verB>) with matching
// shape suffix. Chains of another template family, mismatched shape, non-canonical size suffixes (+5, 0005, extra
// segments), or invalid size bounds are refused.
func zeroBaseSizes(base, template string) (mem, disk int64, ok bool) {
	mem, disk, ok = parseZeroBase(base)
	if !ok {
		return 0, 0, false
	}
	suffix := fmt.Sprintf(".%d.%d", mem, disk)
	if !strings.HasSuffix(base, suffix) {
		return 0, 0, false
	}
	chainPrefix := strings.TrimSuffix(base, suffix)
	if chainPrefix == template {
		return mem, disk, true
	}
	if !sbx.StoredZeroBaseCompatible(base, template) {
		return 0, 0, false
	}
	return mem, disk, true
}

// zeroBase is an empty base for the store: a folder with sparse files of the given memory and disk sizes, holding
// nothing. Every host builds its own golden when it boots (another boot's memory, its own kernel layout), so a delta
// taken over one host's golden cannot be applied to another's: a sandbox recovered that way wakes with another boot's
// pages wherever it had not written. Every chain starts from an empty base instead, which every host makes alike from
// the sizes its name carries, so its first upload carries the whole checkpoint (holes stay holes) and later ones only
// what changed.
func zeroBase(root string, mem, disk int64) (string, error) {
	dir := filepath.Join(root, fmt.Sprintf("%d-%d", mem, disk))
	if st, err := os.Stat(filepath.Join(dir, "rootfs.ext4")); err == nil && st.Size() == disk {
		return dir, nil
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(root, ".tmp-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	for name, size := range map[string]int64{"mem": mem, "rootfs.ext4": disk} {
		f, err := os.OpenFile(filepath.Join(tmp, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
		if err != nil {
			return "", err
		}
		err = f.Truncate(size)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return "", err
		}
	}
	if err := os.Rename(tmp, dir); err != nil {
		// Another call made it meanwhile: use theirs.
		if st, serr := os.Stat(filepath.Join(dir, "rootfs.ext4")); serr == nil && st.Size() == disk {
			return dir, nil
		}
		return "", err
	}
	return dir, nil
}

// fullUploads admits uploads that start a chain (stored.Options.FullUpload): such a delta carries the sandbox's whole
// checkpoint, and blink-store builds it in memory (the checkpoint's data, its compressed frames and the assembled delta
// at once), then reads and seals it again to put it. One runs at a time on the host, and only while the host has the
// memory it may take: fullUploadFactor times the checkpoint's allocated bytes, held in the sandbox memory guard's count
// for the upload's whole life (reserveMem, as a VM's memory is), so no create or wake is admitted into it and no VM
// already admitted is left short, and free now beside the reserve. When the host is short, the upload first makes room
// as a create does, ending idle ready clones (makeRoom): a paused sandbox's first upload outranks stock the host makes
// again (issue 2059). One that still does not fit stays pending and goes up in a later round, once memory is free;
// incremental deltas are never held up.
type fullUploads struct {
	slot    chan struct{}
	reserve int64
	// memAvailable is the host's available memory in bytes; ok is false when it cannot be read (then nothing waits).
	memAvailable func() (int64, bool)
	// reserveMem holds MiB of the host's sandbox memory until its release (sbx.Manager.ReserveMem), or until a create
	// or a wake needs it, which calls cancel first; nil holds none.
	reserveMem func(mib int, cancel func()) (func(), error)
	// makeRoom, when set, holds as reserveMem does and also stands for the free-memory check: when either is short it
	// first ends idle ready clones until both fit (sbx.Manager.ReserveMemMakingRoom). physShort is the MiB the host's
	// free memory still lacks for the upload (0: enough).
	makeRoom func(ctx context.Context, mib int, physShort func() int, cancel func()) (func(), error)
	// memTotal is the host's memory in all, in bytes; ok is false when it cannot be read (then no upload is too large).
	memTotal func() (int64, bool)
	// maxHold is the most reserveMem could ever hold, in MiB (sbx.Manager.MaxReserveMem; 0 or nil: unbounded).
	maxHold func() int
}

// blinkStoreOOM is blink-store's kill preference (oom_score_adj): the highest, so the kernel takes it before any VM.
const blinkStoreOOM = 1000

// tooLarge is stored.ErrCheckpointTooLarge when a full upload holding held bytes could never fit this host: past its
// memory in all less the reserve, or past the most the sandboxes' memory budget could ever hold.
func (g *fullUploads) tooLarge(held int64) error {
	limit, why := int64(-1), ""
	if g.memTotal != nil {
		if total, ok := g.memTotal(); ok {
			limit, why = max(0, total-g.reserve), fmt.Sprintf("the host has %d MiB in all, %d MiB of it kept spare", total>>20, g.reserve>>20)
		}
	}
	if g.maxHold != nil {
		if most := int64(g.maxHold()) << 20; most > 0 && (limit < 0 || most < limit) {
			limit, why = most, fmt.Sprintf("the sandboxes' memory budget holds at most %d MiB", most>>20)
		}
	}
	if limit >= 0 && held > limit {
		return fmt.Errorf("%w: its full upload needs %d MiB (3 times the checkpoint's %d MiB of data), and %s",
			stored.ErrCheckpointTooLarge, held>>20, (held/fullUploadFactor)>>20, why)
	}
	return nil
}

// fullUploadFactor is how many times a full upload's checkpoint data blink-store may hold in memory at once.
const fullUploadFactor = 3

// defaultFullUploadReserve is the memory a full upload leaves the host (StoredConfig.FullUploadReserveMiB).
const defaultFullUploadReserve = int64(1) << 30

// errFullUploadMemory is a full upload the host's available memory does not fit now: it waits for a later round.
var errFullUploadMemory = errors.New("not enough free memory for a full upload now")

func (g *fullUploads) Admit(ctx context.Context, src string, wait bool, stop func()) (func(), error) {
	// A checkpoint whose full upload needs more than this host could ever give it never goes up from here, however long
	// it waits: said at once (stored.ErrCheckpointTooLarge), without taking the way. The most it could get is the
	// smaller of the host's memory in all, less the reserve, and the most the sandboxes' memory budget could ever hold
	// for it (on a host shared with CI, the sandboxes' share).
	if err := g.tooLarge(allocatedBytes(src) * fullUploadFactor); err != nil {
		return nil, err
	}
	if wait {
		select {
		case g.slot <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	} else {
		select {
		case g.slot <- struct{}{}:
		default:
			return nil, stored.ErrFullUploadBusy
		}
	}
	freeSlot := func() { <-g.slot }
	held := allocatedBytes(src) * fullUploadFactor
	need := held + g.reserve
	mib := int((held + (1 << 20) - 1) >> 20)
	freeMem := func() {}
	if g.makeRoom != nil {
		physShort := func() int {
			if g.memAvailable == nil {
				return 0
			}
			avail, ok := g.memAvailable()
			if !ok || need <= avail {
				return 0
			}
			return int((need - avail + (1 << 20) - 1) >> 20)
		}
		// A create or a wake that needs this memory stops the upload (its blink-store is killed) and takes it; the
		// checkpoint stays pending for a later round.
		rel, err := g.makeRoom(ctx, mib, physShort, stop)
		if err != nil {
			freeSlot()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return nil, fmt.Errorf("%w: it needs %d MiB of the sandboxes' memory and %d MiB free, even past every idle ready clone: %v",
				errFullUploadMemory, mib, need>>20, err)
		}
		freeMem = rel
	} else {
		if g.memAvailable != nil {
			if avail, ok := g.memAvailable(); ok && need > avail {
				freeSlot()
				return nil, fmt.Errorf("%w: it needs %d MiB, %d MiB are free", errFullUploadMemory, need>>20, avail>>20)
			}
		}
		if g.reserveMem != nil {
			// A create or a wake that needs this memory stops the upload (its blink-store is killed) and takes it; the
			// checkpoint stays pending for a later round.
			rel, err := g.reserveMem(mib, stop)
			if err != nil {
				freeSlot()
				return nil, fmt.Errorf("%w: the sandboxes' memory has no %d MiB for it now: %v", errFullUploadMemory, mib, err)
			}
			freeMem = rel
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			freeMem()
			freeSlot()
		})
	}, nil
}

// allocatedBytes is the space the regular files under dir take on disk (their allocated blocks: holes count nothing).
func allocatedBytes(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if fi, err := d.Info(); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				n += int64(st.Blocks) * 512
			} else {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// memTotal reads MemTotal from /proc/meminfo.
func memTotal() (int64, bool) { return meminfoField("MemTotal:") }

// memAvailable reads MemAvailable from /proc/meminfo.
func memAvailable() (int64, bool) { return meminfoField("MemAvailable:") }

// meminfoField reads one field of /proc/meminfo, in bytes.
func meminfoField(field string) (int64, bool) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == field {
			kb, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil {
				return 0, false
			}
			return kb << 10, true
		}
	}
	return 0, false
}

// keptIdleAfter is the idle time of a sandbox adopted from a host snapshot (fromKept): the wake's, or, when it names
// none (0), the host's own idle setting. Never 0 by default: 0 would mean it never idles, and never pauses itself.
func keptIdleAfter(ms int64, def func() time.Duration) time.Duration {
	if ms > 0 {
		return time.Duration(ms) * time.Millisecond
	}
	if def != nil {
		return def()
	}
	return sbx.DefaultIdle
}

// fetchKeptAs builds wake m's sandbox in stageDir from the host snapshot it names (FromKept, A87): a shaped sandbox an
// older daemon kept on its host's disk alone has no chain of its own, only its snapshot's, whose stored frames are
// sealed and signed for the snapshot's id. That chain is fetched read-only under the snapshot's id and keys (sent by
// stored-keys before the wake), never claiming any head, and its files become the sandbox's checkpoint
// (sbx.PrepareKeptAdoption). A sandbox that has a head of its own in the store is refused: its first upload here would
// start a chain under a head this host cannot see the chain of.
func (b *storedBridge) fetchKeptAs(ctx context.Context, sto *stored.Stored, m control.Msg, stageDir string) (func(), error) {
	src := m.FromKept
	if !sbx.IsKeptID(src.ID) || src.Base == "" || m.Template == "" || m.Session == "" {
		return nil, errors.New("wake-stored fromKept: a kept checkpoint id, its base, the template and session are required")
	}
	b.mu.Lock()
	kept := b.kept
	b.mu.Unlock()
	if kept == nil {
		return nil, errors.New("wake-stored fromKept: this host keeps no host snapshots")
	}
	release, _, err := kept.Fetch(ctx, sbx.StoredKept{
		KeptID: src.ID, Team: m.Team, Template: m.Template, Base: src.Base, StoredFormat: src.StoredFormat, Epoch: 1,
	}, stageDir)
	if err != nil {
		return nil, err
	}
	a := sbx.KeptAdoption{
		KeptID: src.ID, Owner: sbx.Owner{Team: m.Team, Session: m.Session}, ID: m.ID, Template: m.Template, Epoch: m.Epoch,
		IdleAfter: keptIdleAfter(src.IdleAfterMs, b.defaultIdle), PauseOnTimeout: src.PauseOnTimeout,
		TTLSeconds: src.TTLSeconds, CreatedByToken: src.CreatedByToken, AllowPublicTraffic: src.AllowPublicTraffic,
		Arch: hostArch(), MaxFormat: stored.CheckpointFormatVersion,
	}
	if src.CreatedMs > 0 {
		a.Created = time.UnixMilli(src.CreatedMs)
	}
	if src.PausedAtMs > 0 {
		a.PausedAt = time.UnixMilli(src.PausedAtMs)
	}
	if m.ExpiresMs > 0 {
		a.Expires = time.UnixMilli(m.ExpiresMs)
	}
	if err := sbx.PrepareKeptAdoption(stageDir, a); err != nil {
		release()
		return nil, err
	}
	// The sandbox's own head, claimed for this wake (it has none, or one an earlier such move left with no chain), and
	// its keys of this epoch: the adopted checkpoint goes up under them as a whole chain.
	keys, err := DecodeStoredKeys(m.ID, m.Epoch, m.Keys)
	if err == nil {
		err = sto.ClaimFresh(ctx, stored.Ref{Team: m.Team, ID: m.ID, Template: m.Template, Base: m.Base}, m.Epoch, m.Nonce, keys)
	}
	if err != nil {
		release()
		return nil, err
	}
	return release, nil
}
