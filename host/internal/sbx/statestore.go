package sbx

import (
	"context"
	"time"
)

// StoredRef names a sandbox's state in the object store (host/internal/stored, issue 70): its owner's team, its id,
// its template, and the base golden its chain of deltas starts from.
type StoredRef struct {
	Team     string `json:"team"`
	ID       string `json:"id"`
	Template string `json:"template"`
	// Base is the base golden the chain starts from (its image id); a host wakes the chain only on that base.
	Base string `json:"base"`
}

// StoredCandidate is one sandbox the stored-state uploader may checkpoint or upload (mirrors stored.Checkpointable
// without creating an import cycle between sbx and stored).
type StoredCandidate struct {
	Ref        StoredRef
	Active     bool
	Written    bool
	LastActive time.Time
	// CheckpointEvery is the per-sandbox periodic checkpoint cadence (< 0 disables periodic checkpoints, 0 uses the
	// store default, > 0 uses this exact duration).
	CheckpointEvery time.Duration
	// LastCheckpoint is when the sandbox's newest checkpoint was written (zero if never checkpointed).
	LastCheckpoint time.Time
	// Created is when the sandbox was created (used to schedule its first periodic checkpoint).
	Created time.Time
}

// StateStore is the store's half of a paused sandbox surviving its host, as the manager calls it (agreed on
// issue 70). host/internal/stored implements it.
//
// Checkpointed is called with the sandbox's lock held, so it only queues work and returns without waiting for an upload
// or for the object store. Forget and Delete are called without the lock.
type StateStore interface {
	// Checkpointed takes the sandbox's new checkpoint in dir, after every successful move to local and running
	// checkpoint, at the copy's epoch and the checkpoint record's gen and checkpoint time (n). The store copies dir by
	// reflink before it returns, so dir may go once it has. A sandbox created on this host starts at epoch 1; a later
	// epoch reaches a host only through a wake from the store.
	Checkpointed(ctx context.Context, ref StoredRef, epoch, gen, n int64, dir string) error
	// Forget drops this host's stored state and keys of the sandbox when its stored epoch is at or below maxEpoch: a
	// copy that moved, a conflict stop, or a drop after a lost lease cannot wipe a newer epoch already fetched onto
	// this host. The object store is not touched.
	Forget(ctx context.Context, ref StoredRef, maxEpoch int64) error
	// Delete is the owner's delete, at the epoch the controller raised for it: the store marks the sandbox deleted
	// only over a lower epoch (otherwise it returns stored.StaleError with the store's epoch), then drops this host's
	// state. Any host may run it. Only the owner's delete calls it.
	Delete(ctx context.Context, ref StoredRef, epoch int64) error
}

// PausedCommit is the chain the store committed for a paused sandbox's checkpoint: what the host's answer to its
// owner's pause names, so the controller records the sandbox as stored before it answers the owner, whatever happens
// to the host's own `stored` report on its control connection.
type PausedCommit struct {
	Epoch int64
	// Base is the base the chain is over.
	Base  string
	Chain []PausedDelta
	// Bytes is the chain's stored bytes.
	Bytes int64
	// Bucket is the bucket the chain is in when it is not the host's own ("" for the host's own).
	Bucket string
}

// PausedDelta is one delta of a PausedCommit's chain, as the host's `stored` report names it.
type PausedDelta struct {
	Seq    int64
	Key    string
	Digest string
	Bytes  int64
	CkGen  int64
	CkN    int64
	Kid    string
}

// pauseStorer is a StateStore that puts a paused sandbox's checkpoint (gen, n) in the bucket now, waiting for its
// head, and answers the chain it committed (stored.Stored.StoreNow): an owner's pause is answered only once the store
// holds it, so a host that dies after the answer never takes the paused sandbox with it.
type pauseStorer interface {
	StoreNow(ctx context.Context, id string, gen, n int64) (PausedCommit, error)
	// Knows says whether the store has checkpoint (gen, n), or a newer one, in hand (stored.Stored.Knows): a copy it
	// was given and took. One it did not take (a copy that failed) is given again.
	Knows(id string, gen, n int64) bool
}

// storeKnower is a StateStore that can say whether it has a sandbox's checkpoint (gen, n), or a newer one, in hand
// (stored.Stored.Knows), and whether it keeps any state of the sandbox (HasState). A restart asks it of each paused
// sandbox it recovers (recheckRecoveredStored): a checkpoint the store does not know was never given to it, by an older
// daemon that kept shaped sandboxes out of the store (issue 2059), and goes up in its turn (recoveredStoreDue). A store
// that cannot say keeps the rule from before: a recovered paused sandbox was given.
type storeKnower interface {
	Knows(id string, gen, n int64) bool
	HasState(id string) bool
}
