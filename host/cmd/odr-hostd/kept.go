package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

// keptKeysWait is how long a restore from the store waits for its kept checkpoint's keys: stored-keys comes over the
// control socket and the create over the host link, so the create may come first.
const keptKeysWait = 5 * time.Second

// keptStore keeps this host's kept checkpoints in the object store (sbx.KeptStore): each new one goes up in the
// background as one full upload over its own empty base (stored.UploadDir); the controller hears kept-stored once the
// head holds it, or kept-unstorable once when it never can (no keys, too large). A restore from the store reads the
// head and builds its chain read-only (stored.FetchKept).
type keptStore struct {
	sto  *stored.Stored
	m    keptManager
	send func(context.Context, control.Msg) error
	// keysWait bounds a restore's wait for its keys (keptKeysWait).
	keysWait time.Duration
	// reads, when set, are the GETs the controller pushed for a host snapshot's restore or adoption here (A128).
	reads func(ctx context.Context, team, id string) *stored.Reads

	mu sync.Mutex
	// unsent are kept-stored and kept-unstorable words the controller has not taken (sent while disconnected): sent
	// again on connect.
	unsent map[string]control.Msg
	wg     sync.WaitGroup
}

// keptManager is what keptStore asks of the sandbox manager.
type keptManager interface {
	KeptUploadDir(id string) (sbx.KeptMetadata, string, func(), error)
	MarkKeptStored(team, id string, storedBytes int64) bool
	MarkKeptUnstorable(team, id, reason string) bool
	UnstoredKept() []control.KeptReport
	TakeLostKept() []control.KeptReport
}

func newKeptStore(sto *stored.Stored, m keptManager, send func(context.Context, control.Msg) error) *keptStore {
	return &keptStore{sto: sto, m: m, send: send, keysWait: keptKeysWait, unsent: map[string]control.Msg{}}
}

func keptRef(meta sbx.KeptMetadata) stored.Ref {
	return stored.Ref{Team: meta.Team, ID: meta.ID, Template: meta.Template, Base: meta.Base}
}

// Kept starts storing a new kept checkpoint.
func (k *keptStore) Kept(meta sbx.KeptMetadata) {
	k.wg.Add(1)
	go func() {
		defer k.wg.Done()
		k.upload(context.Background(), meta.ID)
	}()
}

// Resume starts storing every kept checkpoint the store does not hold yet (after a restart: its pending upload state
// is on disk, its keys were in memory only, and are asked for again).
func (k *keptStore) Resume(ctx context.Context) {
	k.resumeLost(ctx)
	unstored := map[string]bool{}
	for _, r := range k.m.UnstoredKept() {
		unstored[r.ID] = true
		k.wg.Add(1)
		go func(id string) {
			defer k.wg.Done()
			k.upload(ctx, id)
		}(r.ID)
	}
	// A pending upload whose copy went (a delete the restart cut short) goes too: nothing would ever report it.
	for _, r := range k.sto.Pending() {
		if sbx.IsKeptID(r.ID) && !unstored[r.ID] {
			if err := k.sto.Forget(ctx, r, 1); err != nil {
				log.Printf("error: kept checkpoint %s: dropping an upload whose copy went: %v", r.ID, err)
			}
		}
	}
}

// resumeLost reports kept-lost for the unstored copies the restart removed: they went with it.
func (k *keptStore) resumeLost(ctx context.Context) {
	for _, r := range k.m.TakeLostKept() {
		k.word(ctx, control.Msg{Type: "kept-lost", ID: r.ID, Team: r.Team})
	}
}

// upload stages kept checkpoint id and uploads it. A failure that may pass leaves it pending for the stored rounds; a
// permanent one is reported once, and what was pending of it goes.
func (k *keptStore) upload(ctx context.Context, id string) {
	meta, dir, cleanup, err := k.m.KeptUploadDir(id)
	if err != nil {
		if !errors.Is(err, sbx.ErrKeptNotFound) {
			log.Printf("error: kept checkpoint %s: staging its upload: %v", id, err)
		}
		return
	}
	err = k.sto.UploadDir(ctx, keptRef(meta), dir, nil)
	cleanup()
	switch {
	case err == nil:
	case errors.Is(err, stored.ErrNoKeys):
		k.unstorableOnce(ctx, meta.Team, meta.ID, "no_keys", err)
	case errors.Is(err, stored.ErrCheckpointTooLarge):
		k.unstorableOnce(ctx, meta.Team, meta.ID, "too_large", err)
	default:
		log.Printf("kept checkpoint %s: upload: %v (the stored rounds try it again)", id, err)
	}
}

// unstorableOnce gives up storing a kept checkpoint: what is pending of its upload goes, its local copy stays the only
// one, and the controller hears kept-unstorable once (the mark is on disk, so no restart or drain says more of it).
func (k *keptStore) unstorableOnce(ctx context.Context, team, id, reason string, err error) {
	if ferr := k.sto.Forget(context.WithoutCancel(ctx), stored.Ref{Team: team, ID: id}, 1); ferr != nil {
		log.Printf("error: kept checkpoint %s: dropping its pending upload: %v", id, ferr)
	}
	if !k.m.MarkKeptUnstorable(team, id, reason) {
		return
	}
	log.Printf("kept checkpoint %s is kept on this host only: %v", id, err)
	k.word(context.WithoutCancel(ctx), control.Msg{Type: "kept-unstorable", ID: id, Team: team, Reason: reason})
}

// refused gives up a kept checkpoint whose keys the controller refused to a key request (a stored round's included),
// in the background: what is pending of it goes once the upload that asked lets go of it.
func (k *keptStore) refused(team, id string, err error) {
	k.wg.Add(1)
	go func() {
		defer k.wg.Done()
		k.unstorableOnce(context.Background(), team, id, "no_keys", err)
	}()
}

// word sends a kept checkpoint's word to the controller; one that could not be sent is sent again on the next connect.
func (k *keptStore) word(ctx context.Context, msg control.Msg) error {
	if err := k.send(ctx, msg); err != nil {
		log.Printf("kept checkpoint %s: %s: %v (sent again on the next connect)", msg.ID, msg.Type, err)
		k.mu.Lock()
		k.unsent[msg.ID] = msg
		k.mu.Unlock()
		return err
	}
	return nil
}

// committed records that the head holds a kept checkpoint's chain of bytes: the local copy is a cache from now on, and
// the inventory says stored with that size (the controller's readiness and billing follow it, so it is exactly the
// head's). kept-stored reports it at once.
func (k *keptStore) committed(ctx context.Context, r stored.Ref, epoch int64, chain []control.StoredDelta, bytes int64) error {
	k.m.MarkKeptStored(r.Team, r.ID, bytes)
	return k.word(ctx, control.Msg{Type: "kept-stored", ID: r.ID, Team: r.Team, Epoch: epoch, Base: r.Base, Chain: chain, Bytes: bytes})
}

// Connected sends the kept words a disconnect kept from the controller.
func (k *keptStore) Connected(ctx context.Context) {
	k.mu.Lock()
	msgs := make([]control.Msg, 0, len(k.unsent))
	for _, m := range k.unsent {
		msgs = append(msgs, m)
	}
	k.mu.Unlock()
	for _, m := range msgs {
		if err := k.send(ctx, m); err != nil {
			return
		}
		k.mu.Lock()
		if cur, ok := k.unsent[m.ID]; ok && cur.Type == m.Type && cur.Bytes == m.Bytes {
			delete(k.unsent, m.ID)
		}
		k.mu.Unlock()
	}
}

// Dropped drops what is pending of a kept checkpoint's upload once its local copy went; the store's copy stays.
func (k *keptStore) Dropped(team, id string) {
	k.mu.Lock()
	delete(k.unsent, id)
	k.mu.Unlock()
	k.wg.Add(1)
	go func() {
		defer k.wg.Done()
		if err := k.sto.Forget(context.Background(), stored.Ref{Team: team, ID: id}, 1); err != nil {
			log.Printf("error: kept checkpoint %s: dropping its pending upload: %v", id, err)
		}
	}()
}

// ForgetKeys ends the team's keys for kept checkpoint id once its delete left no copy here (stored.ForgetKeptKeys).
func (k *keptStore) ForgetKeys(team, id string) {
	k.sto.ForgetKeptKeys(team, id)
}

// Fetch builds a stored kept checkpoint read-only into out from the chain its head holds at src.Epoch, once its keys are
// here (stored-keys).
func (k *keptStore) Fetch(ctx context.Context, src sbx.StoredKept, out string) (func(), int64, error) {
	if !k.waitKeys(ctx, src.KeptID) {
		return nil, 0, fmt.Errorf("%w: no keys for kept checkpoint %s arrived", sbx.ErrStoredUnavailable, src.KeptID)
	}
	epoch := src.Epoch
	if epoch == 0 {
		epoch = 1
	}
	ref := stored.Ref{Team: src.Team, ID: src.KeptID, Template: src.Template, Base: src.Base}
	if k.reads != nil {
		// Only the snapshot's own GETs: a wake's for the sandbox it adopts the snapshot as are not for these objects.
		ctx = stored.WithReads(ctx, k.reads(ctx, src.Team, src.KeptID))
	}
	release, storedBytes, err := k.sto.FetchKept(ctx, ref, epoch, nil, out)
	if err != nil {
		return nil, 0, keptFetchError(err)
	}
	return release, storedBytes, nil
}

// waitKeys waits up to keysWait for kept checkpoint id's keys.
func (k *keptStore) waitKeys(ctx context.Context, id string) bool {
	deadline := time.Now().Add(k.keysWait)
	for {
		if k.sto.HoldsKeptKeys(id) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// keptFetchError is a failed fetch of a stored kept checkpoint as the controller hears it: a base this host cannot make
// or a chain over another is kept_incompatible (another host may), no head (nothing stored) is kept_not_found, no disk
// is disk_full, and anything else, an unreadable store included, the store's (stored_unavailable).
func keptFetchError(err error) error {
	switch {
	case errors.Is(err, stored.ErrBaseNotServed), errors.Is(err, stored.ErrBaseMismatch):
		return fmt.Errorf("%w: %v", sbx.ErrKeptIncompatible, err)
	case errors.Is(err, stored.ErrNothingStored), strings.Contains(err.Error(), "NoSuchKey"):
		return fmt.Errorf("%w: %v", sbx.ErrKeptNotFound, err)
	case errors.Is(err, sbx.ErrDiskFull):
		return err
	default:
		return fmt.Errorf("%w: %v", sbx.ErrStoredUnavailable, err)
	}
}

// waitKeptStored holds a drained host's power-off, until deadline, while a kept checkpoint whose local copy is the only
// one may still be stored, running a stored round each pass (round nil: nothing can store it). Every one still
// unstored then, or that never can be (hopeless), is reported kept-lost: it goes with the host. It returns those.
func waitKeptStored(ctx context.Context, deadline time.Time, every time.Duration, unstored func() []control.KeptReport,
	hopeless func(id string) bool, round func(ctx context.Context), send func(context.Context, control.Msg) error) []control.KeptReport {
	waiting := func() bool {
		for _, k := range unstored() {
			if hopeless == nil || !hopeless(k.ID) {
				return true
			}
		}
		return false
	}
	for round != nil && ctx.Err() == nil && time.Now().Before(deadline) && waiting() {
		rctx, cancel := context.WithDeadline(ctx, deadline)
		round(rctx)
		cancel()
		wait := min(every, time.Until(deadline))
		if wait <= 0 || !waiting() {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	lost := unstored()
	for _, k := range lost {
		log.Printf("kept checkpoint %s is lost with the host: it was not stored before the power-off", k.ID)
		if err := send(context.WithoutCancel(ctx), control.Msg{Type: "kept-lost", ID: k.ID, Team: k.Team}); err != nil {
			log.Printf("error: kept checkpoint %s: reporting it lost: %v", k.ID, err)
		}
	}
	return lost
}

// drainKept runs before a drained host powers off: every kept checkpoint whose local copy is the only one is uploaded
// if it can be, until the flush deadline, and every one left (a host without the store keeps all of them) is reported
// kept-lost.
func drainKept(ctx context.Context, sandboxes *sbx.Manager, sto *stored.Stored, kept *keptStore, send func(context.Context, control.Msg) error) []control.KeptReport {
	if sandboxes == nil {
		return nil
	}
	// A round uploads those still to be stored; one given up (kept-unstorable) is not tried again.
	var round func(context.Context)
	if sto != nil && kept != nil {
		defer sto.BeginFlush()()
		round = func(ctx context.Context) {
			for _, r := range sandboxes.UnstoredKept() {
				if ctx.Err() == nil {
					kept.upload(ctx, r.ID)
				}
			}
		}
	}
	// Every copy the store does not hold goes with the host and is reported lost, a given-up one included; only those
	// still to be stored hold the power-off.
	return waitKeptStored(ctx, time.Now().Add(defaultStoredFlushTimeout), 5*time.Second, sandboxes.KeptOnlyHere, sandboxes.KeptGivenUp, round, send)
}

// keptStoredOf is the hello's keptStored: a host stores its kept checkpoints and restores them from the store only with
// stored state on and sandboxes to keep (the controller sends keeps and stored restores only to such a host).
func keptStoredOf(storedState bool, sandboxes *sbx.Manager) bool {
	return storedState && sandboxes != nil
}
