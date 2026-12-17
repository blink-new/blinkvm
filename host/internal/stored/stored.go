// Package stored keeps a paused sandbox alive past its host (architecture section 4.13, issue 70): it uploads the
// sandbox's state to the object store as a chain of deltas built from its local checkpoints, and another host fetches
// that chain to wake it.
//
// Each sandbox has one object in the bucket that changes, its head: the epoch, its holder (the host and the wake's own
// random value), the committed chain and the deleted mark. Every change to the head is a single conditional write on
// its ETag, and heads are never deleted. The head is the only authority for the epoch, which only grows: the
// controller raises it each time it wakes the sandbox on another host, and the new host writes the raised epoch and
// itself as holder into the head before it fetches. An upload commits by writing the longer chain into the head while
// the head still names this host's epoch and holder, so once a wake has raised the epoch, nothing the old host uploads
// can replace the state the new host wakes (ErrFenced), and a fetch always returns the highest epoch's newest
// committed chain. Upload objects are named after their digest. The owner's delete raises the epoch too and sets the
// mark only over a lower epoch, so a stale copy can never mark the sandbox deleted; a fetch refuses a marked sandbox.
//
// The rule for a copy: it counts once its head write succeeded. Until then this host keeps its local copy and the
// reflinked base of its next delta, so nothing committed is ever lost and nothing uncommitted is ever relied on.
//
// The sandbox manager calls Checkpointed with the sandbox's lock held (sbx.StateStore), so it only queues work and
// returns without waiting for an upload or the object store: Checkpointed copies the checkpoint by reflink into
// incoming/ and returns, and the uploader takes it in under its own lock. Forget and Delete are called without the
// sandbox's lock and synchronize on the sandbox's store lock.
//
// State on the host, under Options.Root/.stored/<sandbox id>/:
//
//	state.json            the sandbox's reference, epoch and holder value, its committed chain, the pending and next
//	                      checkpoints (each by its directory) and the delta in flight (durable.ReplaceSynced)
//	incoming/<e-g-n>/     checkpoint copies as Checkpointed made them, each with <e-g-n>.json beside it; the pending
//	                      and next checkpoints stay here, named by state.json
//	base-<seq>/           a reflink copy of the checkpoint upload seq ended at: the base of the next delta
//	delta/                the delta being built, or in flight
//
// A checkpoint is taken in by writing state.json to name its directory, after the copy is synced, and nothing is
// renamed for it, so a crash at any point leaves either the old or the new state. An upload commits in three durable
// steps, each safe to crash after: the delta in flight is written to state.json before the head is written; once the
// head holds it, the pending checkpoint's directory becomes base-<seq>; then state.json takes the longer chain and
// drops the older base. A restart finds the delta in flight and writes the head again, which finds its own earlier
// write when that landed.
package stored

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/durable"
	"github.com/blink-new/blinkvm/host/internal/sbx"
)

// Ref names a sandbox's stored state: the manager's sbx.StoredRef.
type Ref = sbx.StoredRef

// Stored is the store's half of the interface agreed with the sandbox manager on issue 70.
var _ sbx.StateStore = (*Stored)(nil)

// A restart asks the store which paused checkpoints it has in hand (the manager's storeKnower).
var _ interface {
	Knows(id string, gen, n int64) bool
	HasState(id string) bool
} = (*Stored)(nil)

// Delta is one upload in a sandbox's chain.
type Delta struct {
	// Seq numbers the sandbox's uploads; a chain's deltas apply in Seq order.
	Seq    int64  `json:"seq"`
	Key    string `json:"key"`
	Digest string `json:"digest"`
	Bytes  int64  `json:"bytes"`
	// RawBytes is the delta's uncompressed payload size in bytes (blink-store's blob.raw_bytes: vmstate, mem runs,
	// disk runs, and lists). 0 on legacy deltas written before this field existed.
	RawBytes int64 `json:"rawBytes,omitempty"`
	// CkGen and CkN are what the checkpoint said about itself (its record's gen and checkpointUnixNano): which of two
	// copies is newer is decided by these, never by a file's time.
	CkGen int64 `json:"ckGen"`
	CkN   int64 `json:"ckN"`
	// Kid names the key the stored delta is sealed under (issue 602).
	Kid string `json:"kid,omitempty"`
}

// Newer reports whether a checkpoint (gen, n) is newer than the one this delta ends at.
func (d Delta) Newer(gen, n int64) bool { return gen > d.CkGen || (gen == d.CkGen && n > d.CkN) }

// Head is a sandbox's head object in the bucket.
type Head struct {
	Epoch int64 `json:"epoch"`
	// Holder and Nonce name who holds the sandbox at Epoch: the host, and the random value of the wake (or create)
	// that gave it the sandbox. Two hosts told the same epoch never take each other's write for their own.
	Holder  string  `json:"holder,omitempty"`
	Nonce   string  `json:"nonce,omitempty"`
	Chain   []Delta `json:"chain"`
	Deleted bool    `json:"deleted,omitempty"`
	// Base names the base the chain is built over (its first delta's), written with the chain in the same conditional
	// write: a wake reads it from here, so a chain is never applied over a base other than its own, whatever the
	// controller last heard. A head written before it has none, and the wake's ref names the base.
	Base string `json:"base,omitempty"`
}

// EmptyBasePrefix starts the name of an empty base (a chain that starts from sparse files holding nothing, which every
// host makes alike). A head whose chain is over one keeps that chain under baseChain in the bucket, never under chain:
// a daemon from before empty bases reads chain alone, finds nothing stored and refuses the wake before it writes the
// head (its raise answers ErrNothingStored), where it would otherwise apply the deltas over its own golden and wake
// the sandbox with that golden's bytes wherever the checkpoint had holes.
const EmptyBasePrefix = "z1."

// headWire is a head as the bucket holds it (Head's JSON).
type headWire struct {
	Epoch     int64   `json:"epoch"`
	Holder    string  `json:"holder,omitempty"`
	Nonce     string  `json:"nonce,omitempty"`
	Chain     []Delta `json:"chain"`
	BaseChain []Delta `json:"baseChain,omitempty"`
	Deleted   bool    `json:"deleted,omitempty"`
	Base      string  `json:"base,omitempty"`
}

// MarshalJSON writes a chain over an empty base under baseChain (EmptyBasePrefix) and every other under chain.
func (h Head) MarshalJSON() ([]byte, error) {
	w := headWire{Epoch: h.Epoch, Holder: h.Holder, Nonce: h.Nonce, Chain: h.Chain, Deleted: h.Deleted, Base: h.Base}
	if strings.HasPrefix(h.Base, EmptyBasePrefix) {
		w.Chain, w.BaseChain = []Delta{}, h.Chain
	}
	return json.Marshal(w)
}

// UnmarshalJSON reads the chain from baseChain when the head has one there, else from chain.
func (h *Head) UnmarshalJSON(b []byte) error {
	var w headWire
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	*h = Head{Epoch: w.Epoch, Holder: w.Holder, Nonce: w.Nonce, Chain: w.Chain, Deleted: w.Deleted, Base: w.Base}
	if len(w.BaseChain) > 0 {
		h.Chain = w.BaseChain
	}
	return nil
}

// BaseMarkName starts the file an upload adds to its checkpoint when Options.MarkBase is set, holding the name of the
// base its chain is over: "stored-base.<gen>-<n>", named for the checkpoint (its record's gen and checkpoint number,
// as the head's delta names them), so every delta of a chain leaves its own mark in the fetched checkpoint. It
// travels inside the delta, which the controller's signature covers, so a fetch learns from each delta which base it
// was built over and refuses to replay the chain over any other.
const BaseMarkName = "stored-base"

// baseMarkOf is the mark file of the checkpoint (gen, n).
func baseMarkOf(gen, n int64) string { return fmt.Sprintf("%s.%d-%d", BaseMarkName, gen, n) }

// Backend is the object store and the delta tool (blink-store in production, a fake in tests).
type Backend interface {
	// MakeDelta writes into out the delta of the checkpoint directory cur over prev, and returns its digest and size.
	MakeDelta(ctx context.Context, cur, prev, out string) (digest string, bytes int64, err error)
	// AttachSignature writes the controller's signature into the delta in dir.
	AttachSignature(ctx context.Context, dir, token string) error
	// Put uploads the delta in dir as upload seq of the sandbox and returns its key. The key names the delta's digest
	// as well as seq, so a host whose lease ended and the host that woke the sandbox never overwrite each other's
	// upload of the same seq.
	// Every stored frame is sealed under key (issue 602).
	Put(ctx context.Context, r Ref, seq int64, digest, dir string, key Key) (objectKey string, err error)
	// Fetch builds the sandbox's checkpoint in out from the chain on top of the base golden in base, verifying every
	// delta's signature for the sandbox's trust domain and that each delta is the one the chain's digest names; it
	// refuses a sandbox marked deleted.
	// The chain's deltas open only with the keys named by their kids.
	Fetch(ctx context.Context, r Ref, chain []Delta, keys []Key, base, out string) error
	// GetHead reads the sandbox's head and its ETag ("" when it has none).
	GetHead(ctx context.Context, r Ref) (h Head, etag string, err error)
	// PutHead writes the head only if it still holds etag ("": only if it has none), as one conditional write; false
	// means the precondition failed. An error leaves the outcome unknown: read the head again.
	PutHead(ctx context.Context, r Ref, h Head, etag string) (ok bool, err error)
}

// Controller is what this host asks of the controller.
type Controller interface {
	// Sign returns the controller's signature for a delta's digest, for the sandbox's trust domain.
	Sign(ctx context.Context, r Ref, digest string) (token string, err error)
	// Keys asks for the sandbox's keys for its epoch (stored-keys-request, after a restart lost them); the controller
	// answers only the host that holds the sandbox's lease at that epoch.
	Keys(ctx context.Context, r Ref, epoch int64) ([]Key, error)
	// Stored reports the sandbox's committed chain after an upload (for routing and the meter); the head in the bucket
	// is the record, so a failed report does not undo the upload.
	Stored(ctx context.Context, r Ref, epoch int64, chain []Delta, bytes int64) error
	// Incomplete reports the sandboxes an interruption's final round could not save.
	Incomplete(ctx context.Context, refs []Ref)
}

// Checkpointable is a sandbox the manager may checkpoint: only these take part.
type Checkpointable struct {
	Ref Ref
	// Active is a running VM (it is checkpointed on the cadence); otherwise the sandbox is local already.
	Active bool
	// Written: the VM wrote memory or disk since its last checkpoint.
	Written    bool
	LastActive time.Time
	// CheckpointEvery is the per-sandbox periodic checkpoint cadence (< 0 disables periodic checkpoints, 0 uses
	// Options.Every, > 0 uses this exact duration).
	CheckpointEvery time.Duration
	// LastCheckpoint is when this sandbox was last checkpointed (zero when never checkpointed).
	LastCheckpoint time.Time
	// Created is when this sandbox started (used to schedule the first periodic checkpoint when LastCheckpoint is zero).
	Created time.Time
}

// Manager is what this package asks of the sandbox manager (host/internal/sbx).
type Manager interface {
	Checkpointables() []Checkpointable
	// Checkpoint writes a running sandbox's checkpoint; the manager then calls Stored.Checkpointed with it.
	Checkpoint(ctx context.Context, team, id string) error
	// ReserveDisk holds disk for a fetch through the same admission a create or a wake goes through.
	ReserveDisk(bytes int64) (release func(), err error)
	// Moved says this host's copy no longer counts (a newer epoch owns the sandbox, or another holder at the same
	// epoch): end it as moved, never as the owner's delete. epoch is the head's.
	Moved(ctx context.Context, team, id string, epoch int64)
}

// Options configures the package.
type Options struct {
	// HostID names this host in the heads it holds.
	HostID string
	// Root is the local root of the sandbox manager (the state lives in Root/.stored).
	Root string
	// Every is the default cadence of running checkpoints and upload rounds (60 seconds by default, issue 118).
	Every time.Duration
	// PollEvery is how often Run wakes to check per-sandbox checkpoint cadences (default min(Every, 10s)).
	PollEvery  time.Duration
	Backend    Backend
	Controller Controller
	Manager    Manager
	// Readers are the backends of this host's read buckets, by bucket name: other buckets of its residency, where other
	// regions' hosts store. A sandbox woken from one of them keeps its chain there (state ChainBucket): every read and
	// write of its stored state goes to that backend, never to Backend. A Controller that implements BucketReporter is
	// told the bucket with each such chain it is sent.
	Readers map[string]Backend
	// BaseDir returns the directory of the base a sandbox's chain starts from (the one r.Base names).
	BaseDir func(r Ref) (string, error)
	// StartBase names the base a new chain of r's sandbox starts from, from its template (r.Base may name the chain it
	// replaces) and the directory of the chain's first checkpoint; nil keeps r.Base. The name stays the chain's for its
	// life: every later delta is over the checkpoint before it, never over a base again, so a chain never changes base.
	StartBase func(r Ref, ckDir string) (string, error)
	// KeepsBase reports whether a chain over base may grow. One that may not (a base no host can wake any more) starts a
	// new chain over StartBase at its next upload, which replaces the old chain in the head. Nil keeps every chain.
	KeepsBase func(base string) bool
	// FetchBytes is the disk a fetch of chain over base reserves (Manager.ReserveDisk) before it writes anything: at
	// least all it may write, the expanded checkpoint included. Nil reserves the chain's own bytes.
	FetchBytes func(base string, chain []Delta) int64
	// FullUpload admits an upload that starts a chain over a base, which carries the whole checkpoint in src (the
	// delta tool builds it in memory): it returns a release, called once the delta is put, or an error that leaves the
	// checkpoint pending for a later round. With wait false it answers at once (ErrFullUploadBusy while another full
	// upload runs). stop ends the admitted upload's work (its delta tool is killed; ErrFullUploadPreempted) and leaves
	// the checkpoint pending: the host calls it when a create or a wake needs the memory the upload holds. Nil admits
	// every one.
	FullUpload func(ctx context.Context, src string, wait bool, stop func()) (release func(), err error)
	// DeltaDisk is the data disk an upload that starts a chain may write for its delta of the checkpoint in src (at most
	// the checkpoint's allocated bytes): it is held (Manager.ReserveDisk) before the delta is built and given back once
	// the upload ends. Nil holds nothing.
	DeltaDisk func(src string) int64
	// MarkBase adds the base a chain is over to every checkpoint it uploads (BaseMarkName), and has a fetch refuse a
	// chain that names another base than the one it is replayed over, or none: a chain is never woken over a base it was
	// not built over, whatever the head or the controller says.
	MarkBase bool
	// Copy copies a checkpoint directory (a reflink on the host); tests may replace it.
	Copy func(src, dst string) error
	Now  func() time.Time
}

// DefaultEvery is the default cadence for running sandboxes (60 seconds, issue 118).
const DefaultEvery = 60 * time.Second

// CollectMinAge is the youngest object the collection may delete (blink-store state-collect --min-age-hours). A head
// only ever names objects put within the same upload call as its write (resumeInflight puts a late delta again under
// a new upload number), so it never names an object the collection may take.
const CollectMinAge = 24 * time.Hour

// Stored uploads and fetches sandboxes' state.
type Stored struct {
	o  Options
	mu sync.Mutex
	// per sandbox id: one upload, fetch or delete at a time (a buffered slot, so an upload can give up waiting)
	busy map[string]chan struct{}
	// meta guards incarn, bgSync and every write of state.json, and is never held across a copy or a call to the store.
	meta sync.Mutex
	// incarn counts each time a sandbox's state on this host was forgotten or replaced by a fetch: a state loaded
	// before that may no longer be saved.
	incarn map[string]int64
	// bgSync tracks asynchronous base-<seq> durable.SyncTree goroutines spawned by FetchHeldTimed so upload/drop
	// synchronize cleanly with them without stalling the wake critical path. syncedInc records incarnations whose
	// background sync already completed in this process so upload clears BaseUnsynced without a background state.json rewrite.
	bgSync    map[string]*bgSyncEntry
	syncedInc map[string]int64
	// keys are the sandboxes' keys this host holds, in memory only (issue 602).
	kmu  sync.Mutex
	keys map[string]*keyset
	// keptGone are kept checkpoints whose delete found no copy here (ForgetKeptKeys), under kmu: keys of the same team
	// that come after it (stored-keys outrun by the delete) are dropped for keptGoneFor.
	keptGone map[string]keptTombstone
	// tooLarge are the sandboxes whose full upload can never fit this host's memory (ErrCheckpointTooLarge, under mu):
	// reported in the host's state, logged once each, and cleared once one goes up or the sandbox leaves.
	tooLarge map[string]bool
}

// errForgotten is an upload whose sandbox's state was forgotten (or fetched anew) while it ran.
var errForgotten = errors.New("the sandbox's state on this host was forgotten while it was uploaded")

// ErrDeleted is a fetch of a sandbox its owner deleted.
var ErrDeleted = errors.New("the sandbox was deleted")

// ErrStale is a wake or delete the head refuses: its epoch is not above the head's (or another holder took that
// epoch). A StaleError carries the head's epoch, so the controller continues from the head's number.
var ErrStale = errors.New("the head is at this epoch or a newer one")

// StaleError is ErrStale with the head's epoch.
type StaleError struct{ Epoch int64 }

func (e StaleError) Error() string {
	return fmt.Sprintf("%v (the head is at epoch %d)", ErrStale, e.Epoch)
}
func (e StaleError) Is(target error) bool { return target == ErrStale }

// ErrNothingStored is a wake of a sandbox with no committed upload.
var ErrNothingStored = errors.New("nothing of the sandbox is stored")

// ErrFenced is an upload refused because a newer epoch owns the sandbox: it was woken on another host.
var ErrFenced = errors.New("a newer epoch owns the sandbox")

// ErrFullUploadBusy is an upload that starts a chain, asked not to wait, while another such upload runs on this host
// (Options.FullUpload): it stays pending, and a round tries it again after the others.
var ErrFullUploadBusy = errors.New("another full upload runs on this host")

// ErrNotAdmitted is a wake this host refused before touching the head: nothing is claimed, and the controller places
// the wake elsewhere. Only a refusal a resend cannot change is one (ErrBaseNotServed); anything that may pass later
// (room, disk) is checked after the claim and refused like any failed fetch, which the controller fences.
var ErrNotAdmitted = errors.New("stored_wake_not_admitted")

// ErrBaseNotServed is a wake of a chain over a base this host cannot make (Options.BaseDir refuses the base the head
// names): the ErrNotAdmitted refusal.
var ErrBaseNotServed = errors.New("stored_base_not_served")

// ErrCheckpointTooLarge is a full upload this host's memory can never hold (Options.FullUpload): blink-store builds the
// whole checkpoint's delta in memory, so a checkpoint whose upload needs more than the host has in all is never stored
// from here, and its sandbox cannot be recovered on another host (as before stored checkpoints). It stays pending, is
// logged once, and the host reports it (TooLarge) until it fits or leaves.
var ErrCheckpointTooLarge = errors.New("stored_checkpoint_too_large")

// ErrFullUploadPreempted is a full upload stopped because a create or a wake needed the memory it held
// (Options.FullUpload's stop): its checkpoint stays pending, and a later round sends it.
var ErrFullUploadPreempted = errors.New("a create or a wake took the full upload's memory")

// errFullDeferred is an upload that would start a chain, in a round's pass of incremental uploads: it goes once every
// other sandbox's incremental delta has.
var errFullDeferred = errors.New("a full upload waits for the incremental ones")

// errSandboxBusy is an upload asked not to wait while another upload of the same sandbox runs: a round passes over it
// and comes back to it after every other sandbox.
var errSandboxBusy = errors.New("another upload of this sandbox runs")

type state struct {
	Ref Ref `json:"ref"`
	// Epoch is the sandbox's epoch on this host: its uploads commit under it, while the head names this host with
	// Nonce.
	Epoch int64   `json:"epoch"`
	Nonce string  `json:"nonce"`
	Chain []Delta `json:"chain"`
	// Pending is the checkpoint the next upload sends (or the one in flight sends), if any.
	Pending *ck `json:"pending,omitempty"`
	// Inflight is the delta put in the bucket, not yet known to be committed in the head.
	Inflight *Delta `json:"inflight,omitempty"`
	// Next is a checkpoint that came while a delta was in flight; it becomes pending once that delta is committed.
	Next *ck `json:"next,omitempty"`
	// PutSeq is the highest upload number this host has put objects under (saved before each put), so no number is
	// put twice: an object put by an earlier attempt may be old enough for the collection to take.
	PutSeq int64 `json:"putSeq,omitempty"`
	// Restart says the delta in flight starts a new chain over NewBase: committed, it replaces Chain in the head (a
	// first upload, or a chain whose base KeepsBase refuses), and NewBase becomes Ref.Base.
	Restart bool   `json:"restart,omitempty"`
	NewBase string `json:"newBase,omitempty"`
	// Fixed says the chain is over Ref.Base as given, never StartBase's (UploadDir: a kept checkpoint, named for the
	// base it was kept over), and that this host's state goes once the head holds it: nothing grows such a chain.
	Fixed bool `json:"fixed,omitempty"`
	// ChainBucket names the bucket the sandbox's chain and head are in when it is not this host's own: a chain another
	// region's host stored, woken here from one of this host's read buckets (FetchHeldTimedFrom). A chain never changes
	// bucket: every upload, head write, delete and check of this sandbox goes to that bucket (backendFor), so its head
	// fences every host that holds it, as within one bucket, and each report names the bucket (reportStored).
	ChainBucket string `json:"chainBucket,omitempty"`
	// BaseUnsynced records that base-<seq> was reflinked during FetchHeldTimed while durable.SyncTree runs
	// asynchronously in the background. Cleared once background sync completes; if a power-loss/crash interrupts the
	// sync before it finishes, the next upload starts a clean full delta over StartBase rather than diffing an unsynced base.
	BaseUnsynced bool `json:"baseUnsynced,omitempty"`
	// inc is the incarnation the state was loaded at (not saved).
	inc int64
}

type bgSyncEntry struct {
	inc  int64
	done chan struct{}
}

// ck is a checkpoint taken in: its epoch, what its record said about itself, and its directory under the sandbox's.
type ck struct {
	Epoch int64  `json:"epoch"`
	CkGen int64  `json:"ckGen"`
	CkN   int64  `json:"ckN"`
	Dir   string `json:"dir"`
}

func (c *ck) newer(gen, n int64) bool { return gen > c.CkGen || (gen == c.CkGen && n > c.CkN) }

// incoming is what Checkpointed writes beside each copy.
type incoming struct {
	Ref   Ref   `json:"ref"`
	Epoch int64 `json:"epoch"`
	Gen   int64 `json:"gen"`
	N     int64 `json:"n"`
	Fixed bool  `json:"fixed,omitempty"`
	name  string
}

func (s *Stored) base(id string, seq int64) string {
	return filepath.Join(s.dir(id), fmt.Sprintf("base-%d", seq))
}

func (s *Stored) baseSynced(id string, seq int64) string {
	return filepath.Join(s.dir(id), fmt.Sprintf("base-%d.synced", seq))
}

// New opens the state under o.Root.
func New(o Options) (*Stored, error) {
	if o.Every <= 0 {
		o.Every = DefaultEvery
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Copy == nil {
		o.Copy = CopyDir
	}
	if err := os.MkdirAll(filepath.Join(o.Root, ".stored"), 0o750); err != nil {
		return nil, err
	}
	if err := durable.SyncDir(o.Root); err != nil {
		return nil, err
	}
	s := &Stored{
		o: o, busy: map[string]chan struct{}{}, incarn: map[string]int64{},
		bgSync: map[string]*bgSyncEntry{}, keys: map[string]*keyset{},
	}
	// Nothing runs yet: what an earlier daemon left half done goes (copies it was making, and state it set aside).
	s.emptyTrash()
	ents, _ := os.ReadDir(filepath.Join(o.Root, ".stored"))
	for _, e := range ents {
		if e.IsDir() && e.Name() != ".trash" {
			s.clearIncomplete(e.Name())
		}
	}
	return s, nil
}

func (s *Stored) trash() string { return filepath.Join(s.o.Root, ".stored", ".trash") }

func (s *Stored) emptyTrash() {
	ents, _ := os.ReadDir(s.trash())
	for _, e := range ents {
		_ = os.RemoveAll(filepath.Join(s.trash(), e.Name()))
	}
}

// clearIncomplete removes copies Checkpointed did not finish (a temporary directory, or a record without its copy).
func (s *Stored) clearIncomplete(id string) {
	inc := filepath.Join(s.dir(id), "incoming")
	ents, _ := os.ReadDir(inc)
	names := map[string]bool{}
	for _, e := range ents {
		names[e.Name()] = true
	}
	for name := range names {
		switch {
		case strings.Contains(name, ".tmp-"):
			_ = os.RemoveAll(filepath.Join(inc, name))
		case strings.HasSuffix(name, ".json") && !names[strings.TrimSuffix(name, ".json")]:
			_ = os.Remove(filepath.Join(inc, name))
		case !strings.HasSuffix(name, ".json") && !names[name+".json"]:
			_ = os.RemoveAll(filepath.Join(inc, name))
		}
	}
}

// waitSync waits for any background base-<seq> sync started by FetchHeldTimed for id to finish.
func (s *Stored) waitSync(id string) {
	s.meta.Lock()
	bg := s.bgSync[id]
	s.meta.Unlock()
	if bg != nil {
		<-bg.done
	}
}

// WaitBackgroundSync waits until all in-flight asynchronous base-<seq> syncs have finished.
func (s *Stored) WaitBackgroundSync() {
	for {
		s.meta.Lock()
		var chans []chan struct{}
		for _, bg := range s.bgSync {
			chans = append(chans, bg.done)
		}
		s.meta.Unlock()
		if len(chans) == 0 {
			return
		}
		for _, ch := range chans {
			<-ch
		}
	}
}

// startBaseSync runs durable.SyncTree(baseDir) and directory syncs asynchronously off the wake critical path, writes
// a durable sibling marker base-<seq>.synced outside baseDir once complete, and records the synced incarnation in
// memory (syncedInc) so subsequent uploads verify durability without blocking FetchHeldTimed.
func (s *Stored) startBaseSync(id string, inc int64, dir, baseDir string, seq int64) {
	entry := &bgSyncEntry{inc: inc, done: make(chan struct{})}
	s.meta.Lock()
	if s.incarn[id] != inc {
		s.meta.Unlock()
		close(entry.done)
		return
	}
	if s.bgSync == nil {
		s.bgSync = map[string]*bgSyncEntry{}
	}
	s.bgSync[id] = entry
	s.meta.Unlock()
	go func() {
		defer func() {
			s.meta.Lock()
			if s.bgSync[id] == entry {
				delete(s.bgSync, id)
			}
			s.meta.Unlock()
			close(entry.done)
		}()
		s.meta.Lock()
		stale := s.incarn[id] != inc
		s.meta.Unlock()
		if stale {
			return
		}
		if err := durable.SyncTree(baseDir); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				log.Printf("stored %s: background base sync: %v", id, err)
			}
			return
		}
		if err := durable.SyncDir(dir); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				log.Printf("stored %s: background dir sync %s: %v", id, dir, err)
			}
			return
		}
		marker := s.baseSynced(id, seq)
		if err := durable.WriteSynced(marker, []byte("ok\n")); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				log.Printf("stored %s: background base synced marker: %v", id, err)
			}
			return
		}
		if err := durable.SyncDir(dir); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				log.Printf("stored %s: background marker dir sync %s: %v", id, dir, err)
			}
			return
		}
		s.meta.Lock()
		if s.incarn[id] == inc {
			if s.syncedInc == nil {
				s.syncedInc = map[string]int64{}
			}
			s.syncedInc[id] = inc
		}
		s.meta.Unlock()
	}()
}

// drop sets this host's state of a sandbox aside at once (a later round removes it): a state loaded before can no
// longer be saved.
func (s *Stored) drop(id string) error {
	// Where the chain is, read from the state about to go: on a host that reads other buckets an unreadable state is
	// kept, since nothing else could say later where its head is.
	st, _, err := s.load(id)
	if err != nil {
		if len(s.o.Readers) > 0 {
			return fmt.Errorf("stored %s: its state cannot be read to keep its chain's bucket: %w", id, err)
		}
		return s.dropKeeping(id, "")
	}
	bucket := ""
	if st != nil {
		bucket = st.ChainBucket
	}
	return s.dropKeeping(id, bucket)
}

// dropKeeping drops sandbox id's stored state (drop), keeping bucket, the bucket its chain is in when not this host's
// own, as a hint first: a later end of the sandbox here (Delete with no state left, after a refused upload or a move)
// still marks that bucket's head, never this host's own. The state goes only once the hint is on disk.
func (s *Stored) dropKeeping(id, bucket string) error {
	if bucket != "" {
		if err := s.keepChainBucketHint(id, bucket); err != nil {
			return fmt.Errorf("stored %s: keeping its chain's bucket before its state goes: %w", id, err)
		}
	}
	s.forgetKeys(id)
	s.noteTooLarge(id, false)
	s.meta.Lock()
	s.incarn[id]++
	delete(s.syncedInc, id)
	bg := s.bgSync[id]
	s.meta.Unlock()
	if bg != nil {
		<-bg.done
	}
	s.meta.Lock()
	defer s.meta.Unlock()
	if err := os.MkdirAll(s.trash(), 0o750); err != nil {
		return err
	}
	err := os.Rename(s.dir(id), filepath.Join(s.trash(), id+"-"+newNonce()[:12]))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Both directory entries reach the disk before this returns, also when the state was already gone (an earlier
	// call may have renamed it and failed before its sync): a crash must never bring the state back.
	if err := durable.SyncDir(s.trash()); err != nil {
		return err
	}
	return durable.SyncDir(filepath.Join(s.o.Root, ".stored"))
}

func (s *Stored) dir(id string) string { return filepath.Join(s.o.Root, ".stored", id) }

// noteTooLarge marks or clears a sandbox whose full upload never fits this host's memory; it reports whether marking
// it was news (the first time, to log once).
func (s *Stored) noteTooLarge(id string, too bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !too {
		delete(s.tooLarge, id)
		return false
	}
	if s.tooLarge[id] {
		return false
	}
	if s.tooLarge == nil {
		s.tooLarge = map[string]bool{}
	}
	s.tooLarge[id] = true
	return true
}

// TooLarge lists the sandboxes whose full upload never fits this host's memory (ErrCheckpointTooLarge), for the host's
// state report: the deep health shows each as not recoverable.
func (s *Stored) TooLarge() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.tooLarge))
	for id := range s.tooLarge {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (s *Stored) slot(id string) chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.busy[id]
	if m == nil {
		m = make(chan struct{}, 1)
		s.busy[id] = m
	}
	return m
}

func (s *Stored) lock(id string) func() {
	m := s.slot(id)
	m <- struct{}{}
	return func() { <-m }
}

// tryLock is lock that never waits: errSandboxBusy while the sandbox's lock is held.
func (s *Stored) tryLock(id string) (func(), error) {
	m := s.slot(id)
	select {
	case m <- struct{}{}:
		return func() { <-m }, nil
	default:
		return nil, errSandboxBusy
	}
}

// lockCtx is lock that gives up when ctx ends: an interruption's flush never waits past its deadline behind a long
// upload of the same sandbox.
func (s *Stored) lockCtx(ctx context.Context, id string) (func(), error) {
	m := s.slot(id)
	select {
	case m <- struct{}{}:
		return func() { <-m }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// load reads the sandbox's state with the incarnation it belongs to; with no state.json it returns nil and that
// incarnation.
func (s *Stored) load(id string) (*state, int64, error) {
	s.meta.Lock()
	defer s.meta.Unlock()
	inc := s.incarn[id]
	b, err := os.ReadFile(filepath.Join(s.dir(id), "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, inc, nil
	}
	if err != nil {
		return nil, inc, err
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, inc, fmt.Errorf("stored %s: state: %w", id, err)
	}
	st.inc = inc
	return &st, inc, nil
}

// save writes the state, unless the sandbox's state was forgotten or fetched anew since it was loaded.
func (s *Stored) save(id string, st *state) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	s.meta.Lock()
	defer s.meta.Unlock()
	if s.incarn[id] != st.inc {
		return errForgotten
	}
	return replaceSynced(filepath.Join(s.dir(id), "state.json"), b)
}

// replaceSynced is durable.ReplaceSynced, replaced in tests to fail a state write after its rename.
var replaceSynced = durable.ReplaceSynced

// Checkpointed takes a sandbox's new checkpoint (dir, whose record says epoch, gen and n): it copies dir by reflink
// into incoming/ and returns, without waiting for an upload or the store, since the manager holds the sandbox's lock.
// The next upload round takes the copy in, replacing an older checkpoint that has not gone up yet; one of a lower
// epoch than this host's, or not newer than what it has, is dropped there. A sandbox created here starts at epoch 1;
// a later epoch comes to this host only through Fetch.
func (s *Stored) Checkpointed(ctx context.Context, r Ref, epoch, gen, n int64, dir string) error {
	return s.checkpointed(r, epoch, gen, n, dir, false)
}

// checkpointed is Checkpointed; fixed marks a chain over r.Base as given (UploadDir).
func (s *Stored) checkpointed(r Ref, epoch, gen, n int64, dir string, fixed bool) error {
	name := fmt.Sprintf("e%d-g%d-n%d", epoch, gen, n)
	s.meta.Lock()
	inc := filepath.Join(s.dir(r.ID), "incoming")
	err := os.MkdirAll(inc, 0o750)
	if err == nil {
		// The directories' entries reach the disk too, or a crash could lose the copy with them. Synced on every call,
		// never only when this call created them: an earlier call may have created them and failed before its sync.
		for _, d := range []string{filepath.Join(s.o.Root, ".stored"), s.dir(r.ID)} {
			if err = durable.SyncDir(d); err != nil {
				break
			}
		}
	}
	s.meta.Unlock()
	if err != nil {
		return err
	}
	dst := filepath.Join(inc, name)
	if _, err := os.Stat(dst); err == nil {
		// This checkpoint is here already; its entry is synced again, since the call that made it may have failed
		// before its sync.
		return durable.SyncDir(inc)
	}
	tmp := dst + ".tmp-" + newNonce()[:12]
	if err := s.o.Copy(dir, tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return fmt.Errorf("stored %s: copy: %w", r.ID, err)
	}
	// The copy and its record reach the disk before this returns, since the checkpoint's own directory may go once it
	// has (with reflinked files, the data is on disk already and a sync writes their metadata).
	if err := durable.SyncTree(tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	b, err := json.Marshal(incoming{Ref: r, Epoch: epoch, Gen: gen, N: n, Fixed: fixed})
	if err != nil {
		return err
	}
	if err := durable.ReplaceSynced(dst+".json", b); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	return durable.SyncDir(inc)
}

// incomingOf lists the sandbox's complete copies in incoming/, oldest first.
func (s *Stored) incomingOf(id string) []incoming {
	inc := filepath.Join(s.dir(id), "incoming")
	ents, _ := os.ReadDir(inc)
	var out []incoming
	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok {
			continue
		}
		if st, err := os.Stat(filepath.Join(inc, name)); err != nil || !st.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(inc, e.Name()))
		if err != nil {
			continue
		}
		var c incoming
		if json.Unmarshal(b, &c) != nil {
			continue
		}
		c.name = name
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Epoch != b.Epoch {
			return a.Epoch < b.Epoch
		}
		if a.Gen != b.Gen {
			return a.Gen < b.Gen
		}
		return a.N < b.N
	})
	return out
}

// ingest takes the newest usable copy in incoming/ into the state, as the pending checkpoint, or as the next one while
// a delta is in flight; copies it does not take go. The copy is synced before state.json names it, and nothing is
// renamed, so a crash leaves the old state or the new.
func (s *Stored) ingest(id string, st *state, inc int64) (*state, error) {
	all := s.incomingOf(id)
	named := map[string]bool{}
	if st != nil {
		for _, c := range []*ck{st.Pending, st.Next} {
			if c != nil {
				named[c.Dir] = true
			}
		}
	}
	var best *incoming
	var discard []string
	for i := range all {
		c := &all[i]
		if named["incoming/"+c.name] {
			continue
		}
		if st == nil && c.Epoch != 1 {
			log.Printf("stored %s: a checkpoint at epoch %d has no stored state on this host (a wake fetches it first)", id, c.Epoch)
			discard = append(discard, c.name)
			continue
		}
		epoch := int64(1)
		if st != nil {
			epoch = st.Epoch
		}
		usable := c.Epoch == epoch
		if usable && st != nil {
			if len(st.Chain) > 0 && !st.Chain[len(st.Chain)-1].Newer(c.Gen, c.N) {
				usable = false // the store already holds this checkpoint or a newer one
			}
			if st.Pending != nil && !st.Pending.newer(c.Gen, c.N) {
				usable = false
			}
			if st.Inflight != nil && st.Next != nil && !st.Next.newer(c.Gen, c.N) {
				usable = false
			}
		}
		if !usable {
			discard = append(discard, c.name)
			continue
		}
		if best != nil {
			discard = append(discard, best.name)
		}
		best = c
	}
	remove := func(names ...string) {
		for _, name := range names {
			_ = os.RemoveAll(filepath.Join(s.dir(id), "incoming", name))
			_ = os.Remove(filepath.Join(s.dir(id), "incoming", name+".json"))
		}
	}
	if best == nil {
		remove(discard...)
		return st, nil
	}
	if st == nil {
		st = &state{Ref: best.Ref, Epoch: 1, Nonce: newNonce(), inc: inc}
	}
	st.Fixed = st.Fixed || best.Fixed
	if err := durable.SyncTree(filepath.Join(s.dir(id), "incoming", best.name)); err != nil {
		return st, err
	}
	taken := &ck{Epoch: best.Epoch, CkGen: best.Gen, CkN: best.N, Dir: "incoming/" + best.name}
	var old *ck
	if st.Inflight != nil {
		old, st.Next = st.Next, taken
	} else {
		old, st.Pending = st.Pending, taken
	}
	// A chain's base is fixed when it starts (Upload): a later checkpoint's ref names the template's base, which a
	// chain started before (by a daemon upgraded since) may not be over.
	ref := best.Ref
	if len(st.Chain) > 0 || (st.Inflight != nil && st.Restart) {
		ref.Base = st.Ref.Base
	}
	st.Ref = ref
	if err := s.save(id, st); err != nil {
		return st, err
	}
	if old != nil {
		discard = append(discard, strings.TrimPrefix(old.Dir, "incoming/"))
	}
	remove(discard...)
	return st, nil
}

// Pending lists the sandboxes with a checkpoint not yet committed: taken in, in flight, or still in incoming/.
func (s *Stored) Pending() []Ref {
	ents, _ := os.ReadDir(filepath.Join(s.o.Root, ".stored"))
	var out []Ref
	for _, e := range ents {
		if !e.IsDir() || e.Name() == ".trash" {
			continue
		}
		st, _, err := s.load(e.Name())
		if err == nil && st != nil && (st.Pending != nil || st.Inflight != nil || st.Next != nil) {
			out = append(out, st.Ref)
		} else if in := s.incomingOf(e.Name()); len(in) > 0 {
			out = append(out, in[len(in)-1].Ref)
		}
	}
	return out
}

// Holds says whether the store holds sandbox id's checkpoint (gen, n) as its newest, with nothing of the sandbox waiting
// to go up: its committed chain ends at that checkpoint, and none is taken in, in flight or still in incoming/. A
// paused sandbox saved on the host at that checkpoint can then be restored on another host with nothing lost.
// HoldsIn is Holds with the bucket the chain is in ("" for this host's own), both from one load of the state; readable
// is false when the state cannot be read, and then neither says anything.
func (s *Stored) HoldsIn(id string, gen, n int64) (holds bool, bucket string, readable bool) {
	st, _, err := s.load(id)
	if err != nil {
		return false, "", false
	}
	if st == nil || st.Pending != nil || st.Inflight != nil || st.Next != nil || len(st.Chain) == 0 {
		return false, "", true
	}
	if len(s.incomingOf(id)) > 0 {
		return false, st.ChainBucket, true
	}
	last := st.Chain[len(st.Chain)-1]
	return last.CkGen == gen && last.CkN == n, st.ChainBucket, true
}

func (s *Stored) Holds(id string, gen, n int64) bool {
	st, _, err := s.load(id)
	if err != nil || st == nil || st.Pending != nil || st.Inflight != nil || st.Next != nil || len(st.Chain) == 0 {
		return false
	}
	if len(s.incomingOf(id)) > 0 {
		return false
	}
	last := st.Chain[len(st.Chain)-1]
	return last.CkGen == gen && last.CkN == n
}

// Knows says whether the store has sandbox id's checkpoint (gen, n), or a newer one, in hand: committed in its chain,
// taken in, in flight, or still in incoming/. A restarted daemon asks it of each paused sandbox it recovers: a
// checkpoint the store does not know was never given to it (by an older daemon that kept shaped sandboxes out of the
// store, issue 2059), and goes up now instead of staying on the host's disk alone.
func (s *Stored) Knows(id string, gen, n int64) bool {
	atOrAfter := func(g, k int64) bool { return g > gen || (g == gen && k >= n) }
	for _, in := range s.incomingOf(id) {
		if atOrAfter(in.Gen, in.N) {
			return true
		}
	}
	st, _, err := s.load(id)
	if err != nil || st == nil {
		return false
	}
	for _, c := range []*ck{st.Pending, st.Next} {
		if c != nil && atOrAfter(c.CkGen, c.CkN) {
			return true
		}
	}
	if st.Inflight != nil && atOrAfter(st.Inflight.CkGen, st.Inflight.CkN) {
		return true
	}
	for _, d := range st.Chain {
		if atOrAfter(d.CkGen, d.CkN) {
			return true
		}
	}
	return false
}

// HasState says whether this host's store keeps anything of sandbox id: a chain, a checkpoint taken in or in flight,
// or a copy in incoming/. A checkpoint given to a store with state goes up under that state's head; one given to a
// store with none starts a new head, which an existing head (on another host's word) would fence.
func (s *Stored) HasState(id string) bool {
	if len(s.incomingOf(id)) > 0 {
		return true
	}
	st, _, err := s.load(id)
	return err == nil && st != nil
}

// CommittedInfo returns the committed stored metadata (Ref, Epoch, cloned Chain, total Bytes) when Holds(id, gen, n)
// is true, or ok=false otherwise.
func (s *Stored) CommittedInfo(id string, gen, n int64) (Ref, int64, []Delta, int64, bool) {
	ref, epoch, chain, bytes, _, ok := s.committedInfoIn(id, gen, n)
	return ref, epoch, chain, bytes, ok
}

// committedInfoIn is CommittedInfo with the chain's bucket (ChainBucket), all read from one load of the state.
func (s *Stored) committedInfoIn(id string, gen, n int64) (Ref, int64, []Delta, int64, string, bool) {
	st, _, err := s.load(id)
	if err != nil || st == nil || st.Pending != nil || st.Inflight != nil || st.Next != nil || len(st.Chain) == 0 {
		return Ref{}, 0, nil, 0, "", false
	}
	if len(s.incomingOf(id)) > 0 {
		return Ref{}, 0, nil, 0, "", false
	}
	last := st.Chain[len(st.Chain)-1]
	if last.CkGen != gen || last.CkN != n {
		return Ref{}, 0, nil, 0, "", false
	}
	chain := append([]Delta(nil), st.Chain...)
	return st.Ref, st.Epoch, chain, ChainBytes(chain), st.ChainBucket, true
}

// ChainVerifier is an optional Backend extension that verifies a committed chain's delta metadata, signatures,
// digests, blob sizes, and readability live in object storage before a host evicts its local NVMe copy.
type ChainVerifier interface {
	VerifyChain(ctx context.Context, r Ref, chain []Delta, keys []Key) error
}

// A paused sandbox's owner pause waits for the store (the manager's pauseStorer).
var _ interface {
	StoreNow(ctx context.Context, id string, gen, n int64) (sbx.PausedCommit, error)
} = (*Stored)(nil)

// committedAtOrAfter is the committed chain when it ends at checkpoint (gen, n) or a newer one: the state that
// checkpoint holds is then in the bucket, whatever waits behind it.
func (s *Stored) committedAtOrAfter(id string, gen, n int64) (Ref, int64, []Delta, int64, string, bool) {
	st, _, err := s.load(id)
	if err != nil || st == nil || len(st.Chain) == 0 {
		return Ref{}, 0, nil, 0, "", false
	}
	last := st.Chain[len(st.Chain)-1]
	if last.Newer(gen, n) {
		return Ref{}, 0, nil, 0, "", false
	}
	chain := append([]Delta(nil), st.Chain...)
	return st.Ref, st.Epoch, chain, ChainBytes(chain), st.ChainBucket, true
}

// ReportHeld sends the controller the `stored` report of sandbox id's committed chain again when the store holds its
// checkpoint (gen, n) as its newest (Holds), and says whether it did. The host calls it for its paused sandboxes at each
// connect: a report the control connection lost, or one an older controller refused, is then never the only record of a
// chain the bucket holds, and the controller takes a repeat of a chain it has as a no-op. A send that fails is said.
func (s *Stored) ReportHeld(ctx context.Context, id string, gen, n int64) (bool, error) {
	ref, epoch, chain, bytes, bucket, ok := s.committedInfoIn(id, gen, n)
	if !ok || s.o.Controller == nil {
		return false, nil
	}
	if err := s.reportStored(ctx, ref, epoch, chain, bytes, bucket); err != nil {
		return false, err
	}
	return true, nil
}

// storeNowRetryMax bounds the wait between StoreNow's tries after a failed upload.
const storeNowRetryMax = 4 * time.Second

// StoreNow puts sandbox id's checkpoint (gen, n), which Checkpointed was given, in the bucket now, and returns the chain
// the head commits for it (or for a newer checkpoint of the sandbox): an owner's pause is answered only once the bucket
// holds what it paused. It waits for the sandbox's upload lock, a full upload's turn and its memory, as a round's
// waiting upload does, under the same background upload limits (only a drain's or an interruption's flush lifts them,
// for the whole host). A
// failed upload is tried again until ctx ends; one that can never go up from here (fenced, deleted, too large, or a
// checkpoint the store was never given) ends it at once. The checkpoint stays pending either way, for the rounds.
func (s *Stored) StoreNow(ctx context.Context, id string, gen, n int64) (sbx.PausedCommit, error) {
	wait := 250 * time.Millisecond
	idle := 0
	for {
		if ref, epoch, chain, bytes, bucket, ok := s.committedAtOrAfter(id, gen, n); ok {
			out := sbx.PausedCommit{Epoch: epoch, Base: ref.Base, Bytes: bytes, Bucket: bucket}
			for _, d := range chain {
				out.Chain = append(out.Chain, sbx.PausedDelta{Seq: d.Seq, Key: d.Key, Digest: d.Digest, Bytes: d.Bytes,
					CkGen: d.CkGen, CkN: d.CkN, Kid: d.Kid})
			}
			return out, nil
		}
		if !s.Knows(id, gen, n) {
			return sbx.PausedCommit{}, fmt.Errorf("stored %s: checkpoint %d-%d was never given to the store", id, gen, n)
		}
		err := s.uploadMoved(ctx, id, true, true, true)
		switch {
		case err == nil:
			// Nothing was left to go up, yet the chain does not hold it: once more after another upload's commit, then
			// it is said, never looped on.
			if idle++; idle > 2 {
				return sbx.PausedCommit{}, fmt.Errorf("stored %s: checkpoint %d-%d is not committed and nothing is pending", id, gen, n)
			}
			continue
		case errors.Is(err, ErrFenced):
			return sbx.PausedCommit{}, fmt.Errorf("%w: %w", sbx.ErrPauseFenced, err)
		case errors.Is(err, ErrCheckpointTooLarge):
			return sbx.PausedCommit{}, fmt.Errorf("%w: %w", sbx.ErrPauseUnstorable, err)
		case errors.Is(err, ErrDeleted), errors.Is(err, errForgotten):
			return sbx.PausedCommit{}, err
		case ctx.Err() != nil:
			return sbx.PausedCommit{}, err
		}
		idle = 0
		log.Printf("stored %s: paused checkpoint upload: %v (again in %s)", id, err, wait)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return sbx.PausedCommit{}, err
		}
		wait = min(2*wait, storeNowRetryMax)
	}
}

func deltasMatch(a, b []Delta) bool {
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

func hasAllChainKeys(keys []Key, chain []Delta) bool {
	if len(chain) == 0 {
		return true
	}
	have := make(map[string]bool, len(keys))
	for _, k := range keys {
		have[k.Kid] = true
	}
	for _, d := range chain {
		if d.Kid != "" && !have[d.Kid] {
			return false
		}
	}
	return true
}

// ReportCommitted checks CommittedInfo, verifies the head and chain live in object storage (existence, hash/digest,
// size, and readability), and synchronously sends a `stored` notification to the controller before a host evicts the
// local checkpoint. Returns ok=false if S3 no longer holds a verified readable copy of (gen, n) or if the control link
// send fails so eviction fails closed rather than dropping the only copy of a paused sandbox.
func (s *Stored) ReportCommitted(ctx context.Context, id string, gen, n int64) (Ref, int64, []Delta, int64, bool) {
	ref, epoch, chain, bytes, _, ok := s.ReportCommittedIn(ctx, id, gen, n)
	return ref, epoch, chain, bytes, ok
}

// ReportCommittedIn is ReportCommitted that also returns the bucket the chain is in ("" for this host's own), taken
// from the same state as the chain, so an eviction notice names the bucket that was checked.
func (s *Stored) ReportCommittedIn(ctx context.Context, id string, gen, n int64) (Ref, int64, []Delta, int64, string, bool) {
	ref, epoch, chain, bytes, bucket, ok := s.committedInfoIn(id, gen, n)
	if !ok {
		return Ref{}, 0, nil, 0, "", false
	}
	// The chain's own bucket: a chain woken from a read bucket is checked, and reported, there.
	be, err := s.backendOf(id, bucket)
	if err != nil {
		log.Printf("stored %s: pre-evict check skipped (skipping eviction): %v", id, err)
		return Ref{}, 0, nil, 0, "", false
	}
	if be != nil {
		head, etag, err := be.GetHead(ctx, ref)
		if err != nil || etag == "" {
			log.Printf("stored %s: pre-evict head read failed (skipping eviction): etag=%q err=%v", id, etag, err)
			return Ref{}, 0, nil, 0, "", false
		}
		if head.Deleted || head.Epoch != epoch || head.Base != ref.Base || !deltasMatch(head.Chain, chain) {
			log.Printf("stored %s: pre-evict head mismatch (skipping eviction): deleted=%v headEpoch=%d wantEpoch=%d headBase=%q wantBase=%q chainLen=%d/%d",
				id, head.Deleted, head.Epoch, epoch, head.Base, ref.Base, len(head.Chain), len(chain))
			return Ref{}, 0, nil, 0, "", false
		}
		if v, ok := be.(ChainVerifier); ok {
			keys := s.heldKeys(id)
			if !hasAllChainKeys(keys, chain) && s.o.Controller != nil {
				fetched, kerr := s.o.Controller.Keys(ctx, ref, epoch)
				if kerr != nil {
					log.Printf("stored %s: pre-evict key fetch failed (skipping eviction): %v", id, kerr)
					return Ref{}, 0, nil, 0, "", false
				}
				_ = s.SetKeys(ref, epoch, fetched)
				keys = s.heldKeys(id)
			}
			if err := v.VerifyChain(ctx, ref, chain, keys); err != nil {
				log.Printf("stored %s: pre-evict S3 chain verify failed (skipping eviction): %v", id, err)
				return Ref{}, 0, nil, 0, "", false
			}
		}
	}
	if s.o.Controller != nil {
		if err := s.reportStored(ctx, ref, epoch, chain, bytes, bucket); err != nil {
			log.Printf("stored %s: pre-evict report failed (skipping eviction): %v", id, err)
			return Ref{}, 0, nil, 0, "", false
		}
	}
	return ref, epoch, chain, bytes, bucket, true
}

// BucketReporter is an optional Controller extension: StoredIn reports a committed chain as Stored does, with the bucket
// it is in, for a chain kept in one of the host's read buckets (Options.Readers) rather than its own.
type BucketReporter interface {
	StoredIn(ctx context.Context, r Ref, epoch int64, chain []Delta, bytes int64, bucket string) error
}

// reportStored tells the controller a committed chain: with its bucket when that is not this host's own. A controller
// that cannot be told the bucket would record this host's own for it, so it is told nothing.
func (s *Stored) reportStored(ctx context.Context, r Ref, epoch int64, chain []Delta, bytes int64, bucket string) error {
	if bucket == "" {
		return s.o.Controller.Stored(ctx, r, epoch, chain, bytes)
	}
	br, ok := s.o.Controller.(BucketReporter)
	if !ok {
		return fmt.Errorf("stored %s: the controller link cannot name bucket %s for its chain", r.ID, bucket)
	}
	return br.StoredIn(ctx, r, epoch, chain, bytes, bucket)
}

func (s *Stored) chainBucketHintPath(id string) string {
	return filepath.Join(s.o.Root, ".stored", ".chain-bucket", id)
}

// keepChainBucketHint records, durably, the bucket a sandbox's chain is in for after its state goes (drop).
func (s *Stored) keepChainBucketHint(id, bucket string) error {
	p := s.chainBucketHintPath(id)
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(bucket); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	return durable.SyncDir(dir)
}

// chainBucketHint is the bucket keepChainBucketHint recorded for id: "" with no error when there is none, an error when
// it cannot be read or names no valid bucket (a caller then does not know where the chain is).
func (s *Stored) chainBucketHint(id string) (string, error) {
	b, err := os.ReadFile(s.chainBucketHintPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	bucket := strings.TrimSpace(string(b))
	if !validHintBucket(bucket) {
		return "", fmt.Errorf("stored %s: its chain-bucket hint names no valid bucket", id)
	}
	return bucket, nil
}

// validHintBucket says whether s is an S3 bucket name.
func validHintBucket(s string) bool {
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

func (s *Stored) clearChainBucketHint(id string) { _ = os.Remove(s.chainBucketHintPath(id)) }

// chainBucketForEnd is where sandbox id's chain is, for marking its head deleted: the state's bucket (ChainBucket, ""
// for this host's own), else the hint a dropped state left, else this host's own when neither says otherwise (a
// sandbox never stored, or whose chain is in this host's bucket). known is false when the state or the hint cannot be
// read: then nothing here says where the head is.
func (s *Stored) chainBucketForEnd(id string) (bucket string, known bool, err error) {
	st, _, lerr := s.load(id)
	if lerr == nil && st != nil {
		return st.ChainBucket, true, nil
	}
	hint, herr := s.chainBucketHint(id)
	if herr != nil {
		return "", false, herr
	}
	if hint != "" {
		return hint, true, nil
	}
	if lerr != nil {
		return "", false, lerr
	}
	return "", true, nil
}

// ChainBucket is the bucket sandbox id's chain is in when it is not this host's own (a chain woken from a read
// bucket), else "".
func (s *Stored) ChainBucket(id string) string {
	st, _, err := s.load(id)
	if err != nil || st == nil {
		return ""
	}
	return st.ChainBucket
}

// backendOf is the backend of bucket for sandbox id: this host's own for "", else that read bucket's. A chain in a
// bucket this host does not read has none: its stored state is never read from or written to another bucket.
func (s *Stored) backendOf(id, bucket string) (Backend, error) {
	if bucket == "" {
		return s.o.Backend, nil
	}
	if b := s.o.Readers[bucket]; b != nil {
		return b, nil
	}
	return nil, fmt.Errorf("stored %s: its chain is in bucket %s, which this host does not read", id, bucket)
}

// backendFor is the backend of st's chain (backendOf its ChainBucket).
func (s *Stored) backendFor(id string, st *state) (Backend, error) {
	if st == nil {
		return s.o.Backend, nil
	}
	return s.backendOf(id, st.ChainBucket)
}

// Upload sends one sandbox's pending checkpoint: its delta over the last committed checkpoint (or the base golden),
// signed, put in the bucket, and committed in the head. Only then does the pending checkpoint become the base of the
// next delta. A failure before the head holds it leaves the pending checkpoint and the committed chain as they were;
// a delta in flight from before a crash is committed first. ErrFenced and ErrDeleted mean this host's state of the
// sandbox is gone.
func (s *Stored) Upload(ctx context.Context, id string) error { return s.upload(ctx, id, true, true) }

// upload is Upload; with wait false it waits for nothing: not for the sandbox's lock (errSandboxBusy) and not for the
// turn of an upload that starts a chain (ErrFullUploadBusy). With full false it sends no delta that starts a chain
// (errFullDeferred), and commits only what goes up incrementally.
func (s *Stored) upload(ctx context.Context, id string, wait, full bool) error {
	return s.uploadMoved(ctx, id, wait, full, false)
}

// uploadMoved is upload; with asyncMoved, the manager hears of a newer epoch owning the sandbox (Manager.Moved, which
// takes the sandbox's lock) on its own goroutine, so a caller that holds an operation on the sandbox (an owner's pause
// waiting for StoreNow) gets ErrFenced at once instead of waiting on itself.
func (s *Stored) uploadMoved(ctx context.Context, id string, wait, full, asyncMoved bool) error {
	var moved func()
	defer func() {
		if moved != nil {
			if asyncMoved {
				go moved()
			} else {
				moved()
			}
		}
	}()
	var unlock func()
	var err error
	if wait {
		unlock, err = s.lockCtx(ctx, id)
	} else {
		unlock, err = s.tryLock(id)
	}
	if err != nil {
		return fmt.Errorf("stored %s: %w", id, err)
	}
	defer unlock()
	s.waitSync(id)
	st, inc, err := s.load(id)
	if err != nil {
		return err
	}
	if st, err = s.ingest(id, st, inc); err != nil || st == nil {
		return err
	}
	if st.Inflight != nil {
		// A whole first delta in flight is read and sealed again in memory: it goes with the full uploads.
		if st.Restart && !full {
			return errFullDeferred
		}
		// A delta in flight from before (a crash, a refused head write) commits first; the checkpoint that waited
		// behind it in next/ then goes up in this same call, so a flush that reports nothing left means nothing is.
		if err := s.resumeInflight(ctx, id, st, wait); err != nil {
			return err
		}
		var err error
		if moved, err = s.commit(ctx, id, st); err != nil {
			return err
		}
	}
	if err := s.promote(id, st); err != nil {
		return err
	}
	if st.Pending == nil {
		return nil
	}
	// The epoch's key before anything is built: without it nothing can be sealed, and the checkpoint waits.
	ukey, err := s.uploadKey(ctx, st)
	if err != nil {
		return fmt.Errorf("stored %s: %w", id, err)
	}
	d := s.dir(id)
	var prev string
	// If this sandbox was fetched with deferred base-<seq> sync, verify that base-<seq> is power-loss durable before
	// diffing: trust it only when startBaseSync completed in this process (syncedInc == inc) or when the durable
	// sibling marker base-<seq>.synced (written only after SyncTree(baseDir) + SyncDir(d)) exists alongside baseDir.
	// Otherwise (hard power loss before SyncTree finished), fall back to a clean full delta over StartBase.
	baseMissing := false
	if len(st.Chain) > 0 && st.BaseUnsynced {
		s.meta.Lock()
		syncedAt, hasSynced := s.syncedInc[id]
		alreadySynced := hasSynced && syncedAt == inc
		s.meta.Unlock()
		if alreadySynced {
			st.BaseUnsynced = false
		} else {
			lastSeq := st.Chain[len(st.Chain)-1].Seq
			_, merr := os.Stat(s.baseSynced(id, lastSeq))
			_, berr := os.Stat(s.base(id, lastSeq))
			if merr == nil && berr == nil {
				st.BaseUnsynced = false
			} else if merr != nil && !errors.Is(merr, os.ErrNotExist) {
				return merr
			} else if berr != nil && !errors.Is(berr, os.ErrNotExist) {
				return berr
			} else {
				baseMissing = true
			}
		}
	}
	// A first upload starts the chain over its base; so does one whose chain is over a base no host can wake any more
	// (KeepsBase) or whose unsynced base-<seq> was lost on crash (baseMissing), which replaces that chain. Every other
	// is over the checkpoint before it.
	restart := len(st.Chain) == 0 || baseMissing || (s.o.KeepsBase != nil && !s.o.KeepsBase(st.Ref.Base))
	if restart && !full {
		return errFullDeferred
	}
	newBase := ""
	// work is the context of what the upload builds and puts: a full upload's ends when a create or a wake takes the
	// memory it holds (FullUpload's stop), and releaseFull gives that memory back once the delta is put.
	work, releaseFull := ctx, func() {}
	if restart {
		newBase = st.Ref.Base
		if s.o.StartBase != nil && !st.Fixed {
			if newBase, err = s.o.StartBase(st.Ref, filepath.Join(d, st.Pending.Dir)); err != nil {
				return fmt.Errorf("stored %s: base: %w", id, err)
			}
		}
		r := st.Ref
		r.Base = newBase
		if prev, err = s.o.BaseDir(r); err != nil {
			return err
		}
		// The whole checkpoint goes up: it waits for its turn, and for the memory the delta tool needs to build it.
		if s.o.FullUpload != nil {
			fctx, stop := context.WithCancelCause(ctx)
			defer stop(nil)
			release, err := s.o.FullUpload(ctx, filepath.Join(d, st.Pending.Dir), wait, func() { stop(ErrFullUploadPreempted) })
			if err != nil {
				if errors.Is(err, ErrCheckpointTooLarge) && s.noteTooLarge(id, true) {
					log.Printf("error: stored %s: %v: its sandbox is not recoverable on another host until a checkpoint fits", id, err)
				}
				return fmt.Errorf("stored %s: %w", id, err)
			}
			s.noteTooLarge(id, false)
			releaseFull = sync.OnceFunc(release)
			defer releaseFull()
			work = fctx
		}
		if len(st.Chain) > 0 {
			log.Printf("stored %s: its chain over base %q starts again over %q", id, st.Ref.Base, newBase)
		}
	} else {
		prev = s.base(id, st.Chain[len(st.Chain)-1].Seq)
	}
	if s.o.MarkBase {
		chainBase := st.Ref.Base
		if restart {
			chainBase = newBase
		}
		if err := markBase(filepath.Join(d, st.Pending.Dir), chainBase, st.Pending.CkGen, st.Pending.CkN); err != nil {
			return fmt.Errorf("stored %s: base mark: %w", id, err)
		}
	}
	out := filepath.Join(d, "delta")
	_ = os.RemoveAll(out)
	// A whole first delta is written to the data disk: the disk it may take is held first, through the manager's
	// admission, so first uploads never take space reserved for other sandboxes. A delta that never reaches the in-flight
	// record (a build, signing, sync or put that failed) is removed on the way out, so failed uploads leave nothing behind.
	if restart && s.o.DeltaDisk != nil && s.o.Manager != nil {
		if want := s.o.DeltaDisk(filepath.Join(d, st.Pending.Dir)); want > 0 {
			releaseDisk, err := s.o.Manager.ReserveDisk(want)
			if err != nil {
				return fmt.Errorf("stored %s: disk for a full upload: %w", id, err)
			}
			defer releaseDisk()
		}
	}
	recorded := false
	defer func() {
		if !recorded {
			_ = os.RemoveAll(out)
		}
	}()
	var digest string
	var bytes, rawBytes int64
	if rb, ok := s.o.Backend.(rawDeltaBackend); ok {
		digest, bytes, rawBytes, err = rb.MakeDeltaRaw(work, filepath.Join(d, st.Pending.Dir), prev, out)
	} else {
		digest, bytes, err = s.o.Backend.MakeDelta(work, filepath.Join(d, st.Pending.Dir), prev, out)
	}
	if err != nil {
		return fmt.Errorf("stored %s: delta: %w", id, preempted(work, err))
	}
	token, err := s.o.Controller.Sign(work, st.Ref, digest)
	if err != nil {
		return fmt.Errorf("stored %s: sign: %w", id, preempted(work, err))
	}
	if err := s.o.Backend.AttachSignature(work, out, token); err != nil {
		return fmt.Errorf("stored %s: signature: %w", id, preempted(work, err))
	}
	seq, err := s.nextSeq(id, st)
	if err != nil {
		return err
	}
	// The delta is on disk before the state names it in flight: a late head write puts it again from here.
	if err := durable.SyncTree(out); err != nil {
		return err
	}
	if err := durable.SyncDir(d); err != nil {
		return err
	}
	be, err := s.backendFor(id, st)
	if err != nil {
		return err
	}
	key, err := be.Put(work, st.Ref, seq, digest, out, ukey)
	if err != nil {
		return fmt.Errorf("stored %s: put: %w", id, preempted(work, err))
	}
	// Put: what the delta tool held is free again, and the commit below needs none of it.
	releaseFull()
	st.Inflight = &Delta{Seq: seq, Key: key, Digest: digest, Bytes: bytes, RawBytes: rawBytes,
		CkGen: st.Pending.CkGen, CkN: st.Pending.CkN, Kid: ukey.Kid}
	st.Restart, st.NewBase = restart, newBase
	if err := s.save(id, st); err != nil {
		// The state on disk names the delta in flight once its rename happened, even if the directory flush after it
		// failed: the delta then stays, for the next round to put again (resumeInflight). Removing it would leave a
		// state naming a delta that is gone, and every later round would stall on it.
		if errors.Is(err, durable.ErrRenamedUnsynced) {
			recorded = true
		}
		return err
	}
	// In flight now: the delta stays for a late head write to put again (resumeInflight).
	recorded = true
	moved, err = s.commit(ctx, id, st)
	return err
}

// resumeInflight prepares a delta left in flight by an earlier call (a crash, a failed head write) for its head write.
// If the head names it already (that write landed and its answer was lost), the commit finds it. Otherwise the delta
// is put again under a new upload number, so the head write that follows names an object written moments before, in
// this call. An object put by an earlier call may already be old enough for the collection (blink-store
// state-collect) to take between its read of the head and its delete, so it is never named; nothing here reads a
// clock. The delta is still in delta/: it goes only once the head holds it.
func (s *Stored) resumeInflight(ctx context.Context, id string, st *state, wait bool) error {
	be, err := s.backendFor(id, st)
	if err != nil {
		return err
	}
	h, etag, err := be.GetHead(ctx, st.Ref)
	if err != nil {
		return err
	}
	if etag != "" && h.Epoch == st.Epoch && h.Holder == s.o.HostID && h.Nonce == st.Nonce && len(h.Chain) > 0 &&
		h.Chain[len(h.Chain)-1].Key == st.Inflight.Key {
		return nil
	}
	ukey, err := s.uploadKey(ctx, st)
	if err != nil {
		return fmt.Errorf("stored %s: %w", id, err)
	}
	// A whole first delta is read and sealed again in memory: it waits for its turn like the upload that built it, and
	// stops like it when a create or a wake takes its memory.
	work := ctx
	if st.Restart && s.o.FullUpload != nil {
		fctx, stop := context.WithCancelCause(ctx)
		defer stop(nil)
		release, err := s.o.FullUpload(ctx, filepath.Join(s.dir(id), "delta"), wait, func() { stop(ErrFullUploadPreempted) })
		if err != nil {
			return fmt.Errorf("stored %s: %w", id, err)
		}
		defer release()
		work = fctx
	}
	seq, err := s.nextSeq(id, st)
	if err != nil {
		return err
	}
	key, err := be.Put(work, st.Ref, seq, st.Inflight.Digest, filepath.Join(s.dir(id), "delta"), ukey)
	if err != nil {
		return fmt.Errorf("stored %s: put again: %w", id, preempted(work, err))
	}
	st.Inflight.Seq, st.Inflight.Key, st.Inflight.Kid = seq, key, ukey.Kid
	return s.save(id, st)
}

// preempted is err, or ErrFullUploadPreempted when the full upload's work context was stopped for a create or a wake.
func preempted(work context.Context, err error) error {
	if errors.Is(context.Cause(work), ErrFullUploadPreempted) {
		return fmt.Errorf("%w: %v", ErrFullUploadPreempted, err)
	}
	return err
}

// nextSeq takes a new upload number, above every number in the chain, in flight or put before, and saves it before
// anything is put under it. Each epoch has its own range (epoch << 32 and up), so a holder's numbers are above every
// number a holder of a lower epoch may have put objects under: no object name is ever put twice, on any host.
func (s *Stored) nextSeq(id string, st *state) (int64, error) {
	seq := st.PutSeq
	if floor := st.Epoch << 32; seq < floor {
		seq = floor
	}
	if len(st.Chain) > 0 && st.Chain[len(st.Chain)-1].Seq > seq {
		seq = st.Chain[len(st.Chain)-1].Seq
	}
	if st.Inflight != nil && st.Inflight.Seq > seq {
		seq = st.Inflight.Seq
	}
	seq++
	st.PutSeq = seq
	return seq, s.save(id, st)
}

// promote makes the checkpoint that came while a delta was in flight the pending one, once nothing is in flight: a
// change of state.json alone.
func (s *Stored) promote(id string, st *state) error {
	if st.Inflight != nil || st.Pending != nil || st.Next == nil {
		return nil
	}
	st.Pending, st.Next = st.Next, nil
	return s.save(id, st)
}

// commit writes the chain with the delta in flight into the head, and once the head holds it, makes the pending
// checkpoint the base of the next delta and reports the chain to the controller. On ErrFenced it returns a callback so
// Upload notifies Manager.Moved after releasing s.lock(id) (Moved calls back into Forget).
func (s *Stored) commit(ctx context.Context, id string, st *state) (func(), error) {
	next := *st.Inflight
	chain := append(append([]Delta(nil), st.Chain...), next)
	base := st.Ref.Base
	if st.Restart {
		chain = []Delta{next}
		base = st.NewBase
	}
	if epoch, err := s.commitHead(ctx, st, chain, base); err != nil {
		var moved func()
		if errors.Is(err, ErrFenced) || errors.Is(err, ErrDeleted) {
			// Nothing of this host's copy can be committed any more: its state goes, and a newer epoch's host owns
			// the sandbox. Its chain's bucket is the one this state already names.
			_ = s.dropKeeping(id, st.ChainBucket)
			if errors.Is(err, ErrFenced) {
				team, headEpoch := st.Ref.Team, epoch
				moved = func() { s.o.Manager.Moved(ctx, team, id, headEpoch) }
			}
		}
		return moved, fmt.Errorf("stored %s: not committed: %w", id, err)
	}
	d := s.dir(id)
	nb := s.base(id, next.Seq)
	if _, err := os.Stat(nb); errors.Is(err, os.ErrNotExist) {
		if err := os.Rename(filepath.Join(d, st.Pending.Dir), nb); err != nil {
			return nil, fmt.Errorf("stored %s: base: %w", id, err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("stored %s: base: %w", id, err)
	}
	// Synced on every call, also when the base was already there (an earlier call may have renamed it and failed
	// before its sync): the state names the base only once its entry is on disk.
	if err := durable.SyncDir(d); err != nil {
		return nil, err
	}
	var older []string
	for _, c := range st.Chain {
		older = append(older, s.base(id, c.Seq), s.baseSynced(id, c.Seq))
	}
	sent := st.Pending.Dir
	st.Chain, st.Pending, st.Inflight = chain, nil, nil
	if st.Restart {
		st.Ref.Base = st.NewBase
	}
	st.Restart, st.NewBase, st.BaseUnsynced = false, "", false
	if err := s.save(id, st); err != nil {
		return nil, err
	}
	_ = os.RemoveAll(filepath.Join(d, "delta"))
	_ = os.Remove(filepath.Join(d, sent+".json"))
	if err := s.promote(id, st); err != nil {
		return nil, err
	}
	for _, o := range older {
		_ = os.RemoveAll(o)
	}
	if err := s.reportStored(ctx, st.Ref, st.Epoch, chain, ChainBytes(chain), st.ChainBucket); err != nil {
		log.Printf("stored %s: report: %v", id, err)
	}
	if st.Fixed {
		// A kept checkpoint's chain never grows: once the head holds it, this host's copy of it and its keys go.
		if err := s.drop(id); err != nil {
			log.Printf("stored %s: dropping the stored state of a kept checkpoint: %v", id, err)
		}
	}
	return nil, nil
}

func sameChain(a, b []Delta) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Seq != b[i].Seq || a[i].Digest != b[i].Digest {
			return false
		}
	}
	return true
}

// commitHead writes chain into the head while the head still names this host's epoch and holder, as a conditional
// write on the head it read. It returns nil once the head holds chain, including when an earlier try's write landed
// and its answer was lost (the head's newest delta is then exactly the object this host wrote, under this host as
// holder), and ErrFenced with the head's epoch when a newer epoch or another holder owns the sandbox. Only a sandbox
// created here at epoch 1 may create its head; a head is never deleted, so a missing one at a later epoch is a fault.
func (s *Stored) commitHead(ctx context.Context, st *state, chain []Delta, base string) (int64, error) {
	mine := Head{Epoch: st.Epoch, Holder: s.o.HostID, Nonce: st.Nonce, Chain: chain, Base: base}
	// The head in the chain's own bucket (a read bucket's for a chain woken from one): the one every holder of the
	// sandbox raises and commits under.
	be, err := s.backendFor(st.Ref.ID, st)
	if err != nil {
		return 0, err
	}
	for try := 0; try < 4; try++ {
		h, etag, err := be.GetHead(ctx, st.Ref)
		if err != nil {
			return 0, err
		}
		if etag == "" {
			if st.Epoch != 1 || len(st.Chain) > 0 {
				return 0, fmt.Errorf("the head is missing at epoch %d", st.Epoch)
			}
		} else {
			switch {
			case h.Deleted:
				return h.Epoch, ErrDeleted
			case h.Epoch > st.Epoch:
				return h.Epoch, ErrFenced
			case h.Epoch < st.Epoch:
				return h.Epoch, fmt.Errorf("the head is at epoch %d, below this host's %d", h.Epoch, st.Epoch)
			case h.Holder != s.o.HostID || h.Nonce != st.Nonce:
				// Another holder at this epoch (a wake sent twice): its copy counts, this one does not.
				return h.Epoch, ErrFenced
			case len(h.Chain) > 0 && h.Chain[len(h.Chain)-1].Key == chain[len(chain)-1].Key && sameChain(h.Chain, chain):
				return h.Epoch, nil // this host's own write, whose answer was lost
			case !sameChain(h.Chain, st.Chain):
				return h.Epoch, fmt.Errorf("the head holds another chain at epoch %d", h.Epoch)
			}
		}
		ok, err := be.PutHead(ctx, st.Ref, mine, etag)
		if errors.Is(err, ErrWriteRefused) {
			return 0, err // no grant for it now: the upload is tried again, never taken for a lost race
		}
		if err != nil {
			continue // the write may have landed: read the head again
		}
		if ok {
			return st.Epoch, nil
		}
	}
	return 0, errors.New("the head kept changing")
}

// Round uploads every pending checkpoint, newest activity first; it returns the sandboxes still pending.
func (s *Stored) Round(ctx context.Context, order []Ref) []Ref {
	s.emptyTrash()
	seen := map[string]bool{}
	var mu sync.Mutex
	var left, busy, full []Ref
	one := func(r Ref, wait, allowFull bool) {
		if ctx.Err() != nil {
			mu.Lock()
			left = append(left, r)
			mu.Unlock()
			return
		}
		err := s.upload(ctx, r.ID, wait, allowFull)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case err == nil:
		case errors.Is(err, errFullDeferred):
			full = append(full, r)
		case !wait && (errors.Is(err, ErrFullUploadBusy) || errors.Is(err, errSandboxBusy)):
			busy = append(busy, r)
		default:
			// A checkpoint too large for this host was logged once when it was first found (upload): it stays pending
			// and in the interruption's report, without a line every round.
			if !errors.Is(err, ErrCheckpointTooLarge) {
				log.Printf("stored: %v", err)
			}
			if !errors.Is(err, ErrFenced) && !errors.Is(err, ErrDeleted) && !errors.Is(err, errForgotten) {
				left = append(left, r)
			}
		}
	}
	// Every incremental delta goes before any full upload (a whole checkpoint, which may take the rest of an
	// interruption's two minutes), and no full upload holds one up: those that need not wait go first; those whose
	// sandbox another upload holds then each wait for their own sandbox, in parallel with the full uploads, so none
	// waits behind a full upload or another's sandbox. Full uploads run one at a time on the host: one that would wait
	// for its turn is passed over first and tried again after the others, waiting (never past the round's deadline).
	take := func(l *[]Ref) []Ref {
		mu.Lock()
		defer mu.Unlock()
		out := *l
		*l = nil
		return out
	}
	fullUploads := func() {
		for _, r := range take(&full) {
			one(r, false, true)
		}
		for _, r := range take(&busy) {
			one(r, true, true)
		}
	}
	for _, r := range append(order, s.Pending()...) {
		if seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		one(r, false, false)
	}
	var wg sync.WaitGroup
	for _, r := range take(&busy) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			one(r, true, false)
		}()
	}
	fullUploads()
	wg.Wait()
	// Those that waited for their sandbox and found a full upload to send.
	fullUploads()
	return left
}

// Tick runs one upload round for pending event-driven checkpoints (customer pause, Spot interruption flush, or
// evacuation). Periodic live checkpoints of running sandboxes are removed; running boxes are checkpointed only on
// explicit events such as customer pause or a Spot interruption notice (FlushWithFailed).
func (s *Stored) Tick(ctx context.Context) []Ref {
	cs := s.o.Manager.Checkpointables()
	sort.Slice(cs, func(i, j int) bool { return cs[i].LastActive.After(cs[j].LastActive) })
	order := make([]Ref, 0, len(cs))
	for _, c := range cs {
		order = append(order, c.Ref)
	}
	return s.Round(ctx, order)
}

// Run ticks on the poll cadence until ctx ends.
func (s *Stored) Run(ctx context.Context) {
	poll := s.o.PollEvery
	if poll <= 0 {
		poll = s.o.Every
		if poll > 10*time.Second {
			poll = 10 * time.Second
		}
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Tick(ctx)
		}
	}
}

// Flush is the interruption notice or a drain: every running sandbox is checkpointed, most recently active first,
// and everything pending goes up before the deadline; the controller is told what could not.
func (s *Stored) Flush(ctx context.Context, deadline time.Time) []Ref {
	return s.FlushWithFailed(ctx, deadline, nil)
}

// BeginFlush lifts background upload throttling on the backend (when supported) during urgent
// Spot-interruption or drain flushes. The returned function is idempotent.
func (s *Stored) BeginFlush() func() {
	if s == nil {
		return func() {}
	}
	if u, ok := s.o.Backend.(interface{ BeginFlush() func() }); ok {
		return u.BeginFlush()
	}
	return func() {}
}

// FlushWithFailed runs Flush and merges any pre-failed sandboxes (for example warm/paused sandboxes that failed to
// move to local before uploading) into the single stored-incomplete report to the controller.
func (s *Stored) FlushWithFailed(ctx context.Context, deadline time.Time, preFailed []Ref) []Ref {
	defer s.BeginFlush()()
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	cs := s.o.Manager.Checkpointables()
	sort.Slice(cs, func(i, j int) bool { return cs[i].LastActive.After(cs[j].LastActive) })
	var order []Ref
	failed := append([]Ref(nil), preFailed...)
	for _, c := range cs {
		if c.Active {
			if ctx.Err() != nil {
				failed = append(failed, c.Ref)
			} else if err := s.o.Manager.Checkpoint(ctx, c.Ref.Team, c.Ref.ID); err != nil {
				log.Printf("stored: flush: checkpoint %s: %v", c.Ref.ID, err)
				if !errors.Is(err, sbx.ErrPaused) && !errors.Is(err, sbx.ErrNoDataPlane) && !errors.Is(err, sbx.ErrNotFound) {
					failed = append(failed, c.Ref)
				}
			}
		}
		order = append(order, c.Ref)
	}
	left := s.Round(ctx, order)
	if len(failed) > 0 {
		seen := make(map[string]bool, len(left))
		for _, r := range left {
			seen[r.ID] = true
		}
		for _, r := range failed {
			if !seen[r.ID] {
				seen[r.ID] = true
				left = append(left, r)
			}
		}
	}
	if len(left) > 0 {
		s.o.Controller.Incomplete(context.WithoutCancel(ctx), left)
	}
	return left
}

// Fetch wakes a sandbox on this host for the controller's wake at epoch, whose random value is nonce: it writes the
// epoch, with this host and nonce as holder, into the head first (a conditional write), so nothing a host with a lower
// epoch, or another host told the same epoch, can commit after it. It then builds in out the checkpoint the head's
// chain ends at, and returns the head. A head at this epoch under another holder or at a higher one (a StaleError
// with the head's epoch), a deleted mark (ErrDeleted) or no chain (ErrNothingStored) is refused. The download's disk
// is reserved through the manager's admission first. On success this host takes the sandbox's stored state over at
// epoch: its committed chain is the one fetched, and its base is a copy of out. keys are the keys the controller sent
// with the wake (issue 602): those of every delta in the head's chain, and this epoch's own key for later uploads.
func (s *Stored) Fetch(ctx context.Context, r Ref, epoch int64, nonce string, keys []Key, out string) (Head, error) {
	h, release, err := s.FetchHeld(ctx, r, epoch, nonce, keys, out)
	if release != nil {
		release()
	}
	return h, err
}

// FetchHeld is Fetch that keeps the disk it reserved until the caller calls release (once the fetched checkpoint is
// adopted, where the trust domain's quota books it, or given up), so what it wrote counts against the host the whole
// time. On an error nothing stays reserved and release is nil.
// FetchTimings records per-stage wall durations (ms) and payload size for a single FetchHeld call.
type FetchTimings struct {
	PrecheckHeadMs int64
	RaiseMs        int64
	RaiseTries     int64
	FetchMs        int64
	PostHeadMs     int64
	CopySyncMs     int64
	TotalMs        int64
	BlobBytes      int64
	ChainLen       int64
	// Staged says the wake used a checkpoint built ahead of its claim (Prefetch) and downloaded nothing.
	Staged bool
}

func (s *Stored) FetchHeld(ctx context.Context, r Ref, epoch int64, nonce string, keys []Key, out string) (_ Head, release func(), err error) {
	h, rel, _, err := s.FetchHeldTimed(ctx, r, epoch, nonce, keys, out)
	return h, rel, err
}

func (s *Stored) FetchHeldTimed(ctx context.Context, r Ref, epoch int64, nonce string, keys []Key, out string) (_ Head, release func(), timings FetchTimings, err error) {
	return s.fetchHeldTimed(ctx, "", r, epoch, nonce, keys, out, nil)
}

// FetchHeldTimedFrom is FetchHeldTimed for a chain in bucket: one of this host's read buckets (Options.Readers, a chain
// another region's host stored in its region's bucket), or this host's own for "". The wake raises the head in that
// bucket, as any wake raises its chain's head, and the adopted state keeps the bucket (ChainBucket): the chain stays
// there for good, its later uploads and head writes included. A bucket this host does not read is refused before
// anything is read or claimed (ErrNotAdmitted).
func (s *Stored) FetchHeldTimedFrom(ctx context.Context, bucket string, r Ref, epoch int64, nonce string, keys []Key, out string) (_ Head, release func(), timings FetchTimings, err error) {
	return s.fetchHeldTimed(ctx, bucket, r, epoch, nonce, keys, out, nil)
}

// FetchStagedTimed is FetchHeldTimed given a checkpoint built ahead of the claim (Prefetch). When the head it claims
// names the same chain over the same base, the wake moves that checkpoint into out and takes over the disk it holds
// instead of downloading; otherwise it downloads as FetchHeldTimed does. Either way staged is used up: its directory is
// moved or removed, and its disk is handed on or given back.
func (s *Stored) FetchStagedTimed(ctx context.Context, r Ref, epoch int64, nonce string, keys []Key, out string, staged *Staged) (_ Head, release func(), timings FetchTimings, err error) {
	return s.fetchHeldTimed(ctx, "", r, epoch, nonce, keys, out, staged)
}

// FetchStagedTimedFrom is FetchStagedTimed for a chain in bucket (FetchHeldTimedFrom): a staged checkpoint is used only
// when it was built from that same bucket (PrefetchFrom).
func (s *Stored) FetchStagedTimedFrom(ctx context.Context, bucket string, r Ref, epoch int64, nonce string, keys []Key, out string, staged *Staged) (_ Head, release func(), timings FetchTimings, err error) {
	return s.fetchHeldTimed(ctx, bucket, r, epoch, nonce, keys, out, staged)
}

func (s *Stored) fetchHeldTimed(ctx context.Context, bucket string, r Ref, epoch int64, nonce string, keys []Key, out string, staged *Staged) (_ Head, release func(), timings FetchTimings, err error) {
	// Whatever path this takes, a staged checkpoint it did not use goes (a nil one, or one taken below, is a no-op).
	defer staged.Drop()
	src, err := s.backendOf(r.ID, bucket)
	if err != nil {
		return Head{}, nil, timings, fmt.Errorf("%w: %v", ErrNotAdmitted, err)
	}
	srcBucket := bucket
	defer s.lock(r.ID)()
	tAll := time.Now()
	defer func() { timings.TotalMs = time.Since(tAll).Milliseconds() }()
	if nonce == "" {
		return Head{}, nil, timings, errors.New("a wake needs its own random value")
	}
	// The base the head names is checked before the head is written: a host that cannot make it (another template
	// version during a rolling release) claims nothing (ErrNotAdmitted), and the wake goes elsewhere with no fence. A
	// resend cannot change that answer. Room and disk, which may free up, are checked after the claim, so a refusal
	// for them is fenced like any failed fetch.
	t0 := time.Now()
	preHead, preEtag, preErr := src.GetHead(ctx, r)
	if preErr == nil && preEtag != "" && !preHead.Deleted && len(preHead.Chain) > 0 {
		// The chain's objects' presigned GETs (A128) are asked for now, so they arrive while the head is written.
		prepareChainReads(ctx, src, r, preHead.Chain)
		pre := r
		if preHead.Base != "" {
			pre.Base = preHead.Base
		}
		if _, berr := s.o.BaseDir(pre); berr != nil {
			timings.PrecheckHeadMs = time.Since(t0).Milliseconds()
			return Head{}, nil, timings, fmt.Errorf("%w: %w: %v", ErrNotAdmitted, ErrBaseNotServed, berr)
		}
	}
	timings.PrecheckHeadMs = time.Since(t0).Milliseconds()
	t1 := time.Now()
	h, tries, err := s.raiseFrom(ctx, src, r, epoch, nonce, preHead, preEtag, preErr == nil)
	timings.RaiseMs = time.Since(t1).Milliseconds()
	timings.RaiseTries = int64(tries)
	if err != nil {
		return Head{}, nil, timings, err
	}
	// The chain's own base, as its head names it; a head from before it named one leaves the wake's.
	if h.Base != "" {
		r.Base = h.Base
	}
	timings.BlobBytes = ChainBytes(h.Chain)
	timings.ChainLen = int64(len(h.Chain))
	base, err := s.o.BaseDir(r)
	if err != nil {
		return Head{}, nil, timings, err
	}
	t2 := time.Now()
	var held func()
	// The chain just claimed was built here ahead of the claim (Prefetch), over the same base and with its marks already
	// checked: it is moved into out, and its disk reservation becomes this wake's. Nothing is downloaded.
	if staged.matches(srcBucket, r.Base, h.Chain) && os.Rename(staged.Dir, out) == nil {
		held = staged.take()
		timings.Staged = true
	} else {
		// Another chain (the owner ran it since) or none staged: what was staged goes before this wake reserves its own.
		staged.Drop()
		held, err = s.o.Manager.ReserveDisk(s.fetchWant(r.Base, h.Chain))
		if err != nil {
			return Head{}, nil, timings, err
		}
	}
	defer func() {
		if err != nil {
			held()
		}
	}()
	if !timings.Staged {
		var fetchErr error
		if ff, ok := src.(fastFetcher); ok {
			fetchErr = ff.FetchVerifiedHead(ctx, r, h.Chain, keys, base, out)
		} else {
			fetchErr = src.Fetch(ctx, r, h.Chain, keys, base, out)
		}
		if fetchErr != nil {
			timings.FetchMs = time.Since(t2).Milliseconds()
			_ = os.RemoveAll(out)
			return Head{}, nil, timings, fetchErr
		}
		// The chain names the base it was built over: replayed over any other, the checkpoint would hold that base's
		// bytes wherever its own had none, so it is refused before anything adopts it.
		if s.o.MarkBase {
			if err := checkBaseMarks(out, r.Base, h.Chain); err != nil {
				timings.FetchMs = time.Since(t2).Milliseconds()
				_ = os.RemoveAll(out)
				return Head{}, nil, timings, fmt.Errorf("stored %s: %w", r.ID, err)
			}
		}
	}
	timings.FetchMs = time.Since(t2).Milliseconds()
	// The head again, after the download: a newer wake or the owner's delete may have come while it ran. The sandbox
	// is this host's only while the head still names this wake, unchanged.
	t3 := time.Now()
	now, etag, err := src.GetHead(ctx, r)
	timings.PostHeadMs = time.Since(t3).Milliseconds()
	switch {
	case err != nil:
		_ = os.RemoveAll(out)
		return Head{}, nil, timings, err
	case etag == "":
		_ = os.RemoveAll(out)
		return Head{}, nil, timings, errNoHead
	case now.Deleted:
		_ = os.RemoveAll(out)
		return Head{}, nil, timings, ErrDeleted
	case now.Epoch != epoch || now.Holder != s.o.HostID || now.Nonce != nonce || !sameChain(now.Chain, h.Chain):
		_ = os.RemoveAll(out)
		return Head{}, nil, timings, StaleError{now.Epoch}
	}
	t4 := time.Now()
	cleanupStaged := func() {
		_ = s.drop(r.ID)
		_ = os.RemoveAll(out)
	}
	if err := s.drop(r.ID); err != nil {
		cleanupStaged()
		return Head{}, nil, timings, err
	}
	_, inc, err := s.load(r.ID)
	if err != nil {
		cleanupStaged()
		return Head{}, nil, timings, err
	}
	d := s.dir(r.ID)
	if err := os.MkdirAll(d, 0o750); err != nil {
		cleanupStaged()
		return Head{}, nil, timings, err
	}
	lastSeq := h.Chain[len(h.Chain)-1].Seq
	baseDir := s.base(r.ID, lastSeq)
	if err := s.o.Copy(out, baseDir); err != nil {
		cleanupStaged()
		return Head{}, nil, timings, err
	}
	// S3 already durably holds h.Chain: save state.json and sync the .stored parent directory synchronously (<1 ms) so
	// the sandbox entry and state.json survive power loss, while running durable.SyncTree(baseDir) + base-<seq>.synced
	// asynchronously off the wake critical path.
	s.clearChainBucketHint(r.ID)
	if err := s.save(r.ID, &state{Ref: r, Epoch: epoch, Nonce: nonce, Chain: append([]Delta(nil), h.Chain...), ChainBucket: srcBucket, BaseUnsynced: true, inc: inc}); err != nil {
		cleanupStaged()
		return Head{}, nil, timings, err
	}
	if err := durable.SyncDir(filepath.Join(s.o.Root, ".stored")); err != nil {
		cleanupStaged()
		return Head{}, nil, timings, err
	}
	timings.CopySyncMs = time.Since(t4).Milliseconds()
	// The keys of the chain, and this epoch's own key for the uploads to come, held in memory only.
	if err := s.SetKeys(r, epoch, keys); err != nil {
		cleanupStaged()
		return Head{}, nil, timings, err
	}
	s.startBaseSync(r.ID, inc, d, baseDir, lastSeq)
	return h, held, timings, nil
}

// Staged is a checkpoint built ahead of its wake (Prefetch): the head it was built from and the base it was replayed
// over, in Dir, holding the disk it reserved until a wake takes it over (FetchStagedTimed) or it is dropped.
type Staged struct {
	Dir  string
	Head Head
	Base string
	// Bucket is the bucket the checkpoint was built from (PrefetchFrom): "" for this host's own.
	Bucket string

	release func()
}

// matches says whether the staged checkpoint is the one a wake that claimed chain over base in bucket would build.
func (st *Staged) matches(bucket, base string, chain []Delta) bool {
	return st != nil && st.Dir != "" && st.Bucket == bucket && st.Base == base && sameChain(st.Head.Chain, chain)
}

// take hands the staged checkpoint's disk reservation to the caller: the directory is the caller's from now on, and
// Drop no longer touches either.
func (st *Staged) take() func() {
	rel := st.release
	st.release, st.Dir = nil, ""
	if rel == nil {
		return func() {}
	}
	return rel
}

// ReleaseReservation releases the disk reservation held during Prefetch while keeping the staged directory on disk.
// Used for long-lived staged-for-resume checkpoints whose bytes are already reflected in filesystem free space and
// accounted under the host's LRU staging budget, so they do not double-count against in-flight disk reservations.
func (st *Staged) ReleaseReservation() {
	if st == nil || st.release == nil {
		return
	}
	st.release()
	st.release = nil
}

// Drop removes the staged checkpoint and gives its disk back. Nil-safe, and a second call does nothing.
func (st *Staged) Drop() {
	if st == nil {
		return
	}
	if st.Dir != "" {
		_ = os.RemoveAll(st.Dir)
		st.Dir = ""
	}
	if st.release != nil {
		st.release()
		st.release = nil
	}
}

// Prefetch builds in out the checkpoint r's head names now, as a wake's download would, but writes nothing to the head:
// nothing is claimed, so the sandbox stays its owner's and any wake may still come (a move's first phase). The disk is
// reserved through the manager's admission and held until the result is used (FetchStagedTimed) or dropped. A head that
// is deleted, names no chain, or names a base this host cannot make is refused as a wake's precheck refuses it. It takes
// no lock of the sandbox's: it touches only out.
func (s *Stored) Prefetch(ctx context.Context, r Ref, keys []Key, out string) (_ *Staged, err error) {
	return s.PrefetchFrom(ctx, "", r, keys, out)
}

// PrefetchFrom is Prefetch for a chain in bucket: one of this host's read buckets, or its own for "" (as
// FetchHeldTimedFrom). A bucket this host does not read is refused before anything is read (ErrNotAdmitted).
func (s *Stored) PrefetchFrom(ctx context.Context, bucket string, r Ref, keys []Key, out string) (*Staged, error) {
	return s.PrefetchFromWithAdmit(ctx, bucket, r, keys, out, false, nil)
}

// PrefetchFromWithAdmit is PrefetchFrom that calls admit(wantBytes) after reading the head and estimating the fetch
// size, before reserving disk through Manager.ReserveDisk or writing any files to out. In-flight downloads always hold
// a Manager.ReserveDisk reservation so VM admission cannot over-commit bytes the download is about to write; callers
// of long-lived staged-for-resume entries release that reservation via Staged.ReleaseReservation once committed on disk.
func (s *Stored) PrefetchFromWithAdmit(
	ctx context.Context,
	bucket string,
	r Ref,
	keys []Key,
	out string,
	_ bool,
	admit func(wantBytes int64) error,
) (_ *Staged, err error) {
	src, err := s.backendOf(r.ID, bucket)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotAdmitted, err)
	}
	h, etag, err := src.GetHead(ctx, r)
	switch {
	case err != nil:
		return nil, err
	case etag == "":
		return nil, errNoHead
	case h.Deleted:
		return nil, ErrDeleted
	case len(h.Chain) == 0:
		return nil, ErrNothingStored
	}
	prepareChainReads(ctx, src, r, h.Chain)
	if h.Base != "" {
		r.Base = h.Base
	}
	base, err := s.o.BaseDir(r)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %v", ErrNotAdmitted, ErrBaseNotServed, err)
	}
	want := s.fetchWant(r.Base, h.Chain)
	if admit != nil {
		if err := admit(want); err != nil {
			return nil, err
		}
	}
	held, err := s.o.Manager.ReserveDisk(want)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			held()
			_ = os.RemoveAll(out)
		}
	}()
	if ff, ok := src.(fastFetcher); ok {
		err = ff.FetchVerifiedHead(ctx, r, h.Chain, keys, base, out)
	} else {
		err = src.Fetch(ctx, r, h.Chain, keys, base, out)
	}
	if err != nil {
		return nil, err
	}
	if s.o.MarkBase {
		if err = checkBaseMarks(out, r.Base, h.Chain); err != nil {
			return nil, fmt.Errorf("stored %s: %w", r.ID, err)
		}
	}
	return &Staged{Dir: out, Head: h, Base: r.Base, Bucket: bucket, release: held}, nil
}

// markBase writes the name of the base a chain is over into a checkpoint directory about to go up, as the mark of that
// checkpoint (gen, n; baseMarkOf). Any other mark in the directory goes first: a delta carries its own mark only.
func markBase(dir, base string, gen, n int64) error {
	if base == "" {
		return errors.New("the chain names no base")
	}
	if err := removeBaseMarks(dir); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, baseMarkOf(gen, n)), []byte(base), 0o600)
}

// removeBaseMarks removes every base mark in dir.
func removeBaseMarks(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), BaseMarkName) {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// ErrBaseMismatch is a fetched chain built over another base than the one it was replayed over, or naming none.
var ErrBaseMismatch = errors.New("stored_base_mismatch")

// checkBaseMarks checks the base every delta of a fetched chain names (each leaves its own mark, baseMarkOf of its
// checkpoint) against base, the one the chain was replayed over: a delta that names another base, or none, refuses
// the whole chain. Then the marks go, since none is a file of the checkpoint itself.
func checkBaseMarks(dir, base string, chain []Delta) error {
	seen := map[string]bool{}
	for _, d := range chain {
		name := baseMarkOf(d.CkGen, d.CkN)
		// Two deltas naming one checkpoint would read one mark for both: a chain that says so is malformed.
		if seen[name] {
			return fmt.Errorf("%w: deltas of the chain name the same checkpoint (gen %d, %d)", ErrBaseMismatch, d.CkGen, d.CkN)
		}
		seen[name] = true
		b, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: delta %d names no base (it was not uploaded by a host that marks its base), so the chain is not woken over %q", ErrBaseMismatch, d.Seq, base)
		}
		if err != nil {
			return err
		}
		if got := string(b); got != base {
			return fmt.Errorf("%w: delta %d was built over %q, not %q", ErrBaseMismatch, d.Seq, got, base)
		}
	}
	return removeBaseMarks(dir)
}

// errNoHead is a head that is not there: never stored, or lost. A wake never creates one, so a lost head is never
// replaced by an empty one.
var errNoHead = fmt.Errorf("%w: the store has no head for the sandbox", ErrNothingStored)

// raise writes epoch, with this host and nonce as holder, into the sandbox's head unless it is there already, and
// returns the head.
// fetchWant is the disk a fetch of chain over base holds (Options.FetchBytes, else the chain's own bytes).
func (s *Stored) fetchWant(base string, chain []Delta) int64 {
	if s.o.FetchBytes != nil {
		return s.o.FetchBytes(base, chain)
	}
	return ChainBytes(chain)
}

func (s *Stored) raise(ctx context.Context, r Ref, epoch int64, nonce string) (Head, error) {
	h, _, err := s.raiseFrom(ctx, s.o.Backend, r, epoch, nonce, Head{}, "", false)
	return h, err
}

func (s *Stored) raiseFrom(ctx context.Context, b Backend, r Ref, epoch int64, nonce string, initial Head, initialETag string, hasInitial bool) (Head, int, error) {
	for try := 0; try < 4; try++ {
		var (
			h    Head
			etag string
			err  error
		)
		if try == 0 && hasInitial {
			h, etag = initial, initialETag
		} else {
			h, etag, err = b.GetHead(ctx, r)
			if err != nil {
				return Head{}, try + 1, err
			}
		}
		switch {
		case etag == "":
			return Head{}, try + 1, errNoHead
		case h.Deleted:
			return Head{}, try + 1, ErrDeleted
		case h.Epoch > epoch:
			return Head{}, try + 1, StaleError{h.Epoch}
		case h.Epoch == epoch && (h.Holder != s.o.HostID || h.Nonce != nonce):
			return Head{}, try + 1, StaleError{h.Epoch}
		case len(h.Chain) == 0:
			return Head{}, try + 1, ErrNothingStored
		case h.Epoch == epoch:
			return h, try + 1, nil // this host's own raise, from an earlier try
		}
		h.Epoch, h.Holder, h.Nonce = epoch, s.o.HostID, nonce
		ok, err := b.PutHead(ctx, r, h, etag)
		if err == nil && ok {
			return h, try + 1, nil
		}
		if errors.Is(err, ErrWriteRefused) {
			return Head{}, try + 1, err
		}
	}
	return Head{}, 4, errors.New("the head kept changing")
}

// Forget drops this host's stored state and keys of a sandbox when its stored epoch is at or below maxEpoch: a copy
// that moved to another host, or that ended for any reason but its owner's delete, cannot wipe a newer epoch already
// fetched onto this host. The object store is not touched.
func (s *Stored) Forget(ctx context.Context, r Ref, maxEpoch int64) error {
	defer s.lock(r.ID)()
	st, _, err := s.load(r.ID)
	if err != nil {
		return err
	}
	if st != nil {
		if st.Epoch > maxEpoch {
			return nil
		}
		return s.dropKeeping(r.ID, st.ChainBucket)
	}
	// No state.json yet (a freshly created sandbox at epoch 1 with incoming copies or keys, or already forgotten):
	// never wipe if a newer incoming checkpoint or higher-epoch keyset already exists.
	for _, in := range s.incomingOf(r.ID) {
		if in.Epoch > maxEpoch {
			return nil
		}
	}
	s.kmu.Lock()
	held := s.keys[r.ID]
	newerKeys := held != nil && held.epoch > maxEpoch
	s.kmu.Unlock()
	if newerKeys {
		return nil
	}
	return s.drop(r.ID)
}

// Delete is the owner's delete, at the epoch the controller raised for it: the head's deleted mark is set only over a
// lower epoch, so a stale copy's end can never mark the sandbox deleted (a StaleError carries the head's epoch). Any
// host may run it, the sandbox's own or not. This host's state of the sandbox goes after the mark.
//
// It is the sandbox manager's own end here (an owner delete or an expiry), a best-effort mark: the controller sends its
// own delete for both, to a host of the chain's bucket. Its reads with the instance role are not counted as role reads
// (A128), and once S3 refuses them (part B), it leaves the head to the controller's delete and only drops this host's
// copy and keys (Forget), as a mark would have.
func (s *Stored) Delete(ctx context.Context, r Ref, epoch int64) error {
	err := s.deleteHead(withOwnEnd(ctx), r, epoch)
	switch {
	case errors.Is(err, errEndLeftToController):
		log.Printf("stored %s: ended here; S3 refuses this host's role its head, so the controller's delete marks it", r.ID)
		return s.Forget(ctx, r, epoch-1)
	case errors.Is(err, ErrWriteRefused):
		// No grant for the mark (the controller has heard the end, or not yet heard this host's sandboxes): the
		// controller's own delete marks the head with its presigned write, as with scoped reads above.
		log.Printf("stored %s: ended here; no write grant for its head's delete mark (%v), so the controller's delete marks it", r.ID, err)
		return s.Forget(ctx, r, epoch-1)
	}
	return err
}

// DeleteDirected is the controller's head delete sent to this host, a host of the chain's bucket: as Delete. On a host
// that reads no other bucket, an unreadable state or hint does not stop it: the head is in this host's own bucket, the
// one the controller chose it for, as before read buckets.
func (s *Stored) DeleteDirected(ctx context.Context, r Ref, epoch int64) error {
	return s.deleteHead(ctx, r, epoch)
}

// deleteHead marks the head of r's chain deleted at epoch in the chain's bucket (chainBucketForEnd): a sandbox this host
// woke from a read bucket is marked there, never in this host's own bucket, where it has no head. Its state then goes;
// the bucket hint stays for a repeat of the end (the manager's own end after the controller's). A host that reads
// other buckets, with nothing readable saying where the chain is, marks no head: the controller's delete reaches a host
// of the chain's bucket. A host that reads none marks its own bucket's, as before read buckets.
func (s *Stored) deleteHead(ctx context.Context, r Ref, epoch int64) error {
	defer s.lock(r.ID)()
	bucket, known, err := s.chainBucketForEnd(r.ID)
	if !known {
		if len(s.o.Readers) > 0 {
			return fmt.Errorf("stored %s: where its chain is cannot be read (%v): its head is left to a host of its bucket", r.ID, err)
		}
		bucket = ""
	}
	be, err := s.backendOf(r.ID, bucket)
	if err != nil {
		return err
	}
	if err := s.markDeleted(ctx, be, r, epoch); err != nil {
		return err
	}
	return s.dropKeeping(r.ID, bucket)
}

func (s *Stored) markDeleted(ctx context.Context, be Backend, r Ref, epoch int64) error {
	for try := 0; try < 4; try++ {
		h, etag, err := be.GetHead(ctx, r)
		if err != nil {
			return err
		}
		if etag == "" && ownEnd(ctx) {
			// No head: a sandbox never stored. Its own end here has nothing to mark and asks for no write grant; the
			// controller's delete marks the head should a late upload ever write one.
			return nil
		}
		if etag == "" && epoch < 2 {
			// The owner's delete always raises the epoch, so it is at least 2; a delete at epoch 1 with no head is a
			// copy that was never stored ending, not the owner's.
			return StaleError{0}
		}
		if etag != "" {
			switch {
			case h.Deleted && h.Epoch == epoch:
				return nil // this delete, from an earlier try
			case h.Deleted:
				return ErrDeleted
			case h.Epoch >= epoch:
				return StaleError{h.Epoch}
			}
		}
		h.Epoch, h.Holder, h.Nonce, h.Deleted = epoch, "", "", true
		ok, err := be.PutHead(ctx, r, h, etag)
		if err == nil && ok {
			return nil
		}
		if errors.Is(err, ErrWriteRefused) {
			return err
		}
	}
	return errors.New("the head kept changing")
}

func newNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// Chain returns the sandbox's committed chain on this host.
func (s *Stored) Chain(id string) []Delta {
	st, _, err := s.load(id)
	if err != nil || st == nil {
		return nil
	}
	return st.Chain
}

// ChainBytes is a chain's stored size: what the meter reports as stored_gib (blink-store delta-chain-bytes).
func ChainBytes(chain []Delta) int64 {
	var n int64
	for _, d := range chain {
		n += d.Bytes
	}
	return n
}
