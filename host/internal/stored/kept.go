package stored

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/blink-new/blinkvm/host/internal/durable"
)

// ErrNoKeys is a kept checkpoint's upload the controller refused its epoch's key for (ErrKeysRefused): the controller
// sends stored-keys before the keep, and a host it gives none keeps the checkpoint on its own disk only.
var ErrNoKeys = errors.New("stored_no_keys")

// ErrKeysRefused is the controller's definitive answer to a key request (Controller.Keys): it has no keys to give for
// the ID, or refuses this host them. Anything else (no answer, a link that is down, the controller's keys unavailable
// for now) may pass, and the request is made again.
var ErrKeysRefused = errors.New("stored_keys_refused")

// ChainFetcher is a Backend that builds a chain read-only: no lease, and no refusal of a head marked deleted. A kept
// checkpoint's chain is one: no wake claims it and no owner's delete marks it, and hosts never delete it.
type ChainFetcher interface {
	FetchChain(ctx context.Context, r Ref, chain []Delta, keys []Key, base, out string) error
}

// UploadDir stores dir, a checkpoint made outside any sandbox's life (a kept checkpoint), as r.ID's whole chain at
// epoch 1: one full upload over the empty base r.Base as given (never StartBase's), through the path, memory guard and
// turn a sandbox's first upload takes. keys, when given, are taken first, as stored-keys would be. Without the epoch's
// own key, held or asked for, it is queued all the same unless the controller refused the key for good (ErrNoKeys):
// a key request that may pass, like any other failure that may, leaves the checkpoint pending, and the normal rounds
// ask and send it. Once the head holds it, the controller hears Stored and this host's state of
// r.ID goes: nothing grows the chain. A head that holds it already (an upload whose report a restart cut short) is
// reported again, with nothing uploaded.
func (s *Stored) UploadDir(ctx context.Context, r Ref, dir string, keys []Key) error {
	if r.Base == "" {
		return fmt.Errorf("stored %s: a kept checkpoint's upload names no base", r.ID)
	}
	if h, etag, err := s.o.Backend.GetHead(ctx, r); err == nil && etag != "" && h.Epoch == 1 && len(h.Chain) > 0 {
		if err := s.Forget(ctx, r, 1); err != nil {
			return err
		}
		if h.Base != "" {
			r.Base = h.Base
		}
		return s.o.Controller.Stored(ctx, r, h.Epoch, h.Chain, ChainBytes(h.Chain))
	}
	if len(keys) > 0 {
		if err := s.SetKeys(r, 1, keys); err != nil {
			return err
		}
	}
	_, kerr := s.uploadKey(ctx, &state{Ref: r, Epoch: 1})
	if errors.Is(kerr, ErrKeysRefused) {
		return fmt.Errorf("stored %s: %w: %w", r.ID, ErrNoKeys, kerr)
	}
	if err := s.checkpointed(r, 1, 1, 1, dir, true); err != nil {
		return err
	}
	if kerr != nil {
		return fmt.Errorf("stored %s: %w (pending: the rounds ask again)", r.ID, kerr)
	}
	return s.upload(ctx, r.ID, true, true)
}

// FetchChain builds in out the checkpoint chain ends at, over the empty base r.Base, read-only: no lease is claimed and
// no head is read or written, nothing of r.ID's stored state is kept on this host, and a head marked deleted is not
// refused. keys nil uses the keys this host holds for r.ID (stored-keys). The base is checked as a wake checks it: a
// base this host cannot make refuses before anything is written (ErrBaseNotServed), and a chain whose marks name
// another base is refused after (ErrBaseMismatch). The disk the fetch may write is held through the manager's
// admission until release; on an error nothing stays held or written.
func (s *Stored) FetchChain(ctx context.Context, r Ref, chain []Delta, keys []Key, out string) (release func(), err error) {
	if len(chain) == 0 {
		return nil, ErrNothingStored
	}
	f, ok := s.o.Backend.(ChainFetcher)
	if !ok {
		return nil, errors.New("the store cannot fetch a chain read-only")
	}
	base, err := s.o.BaseDir(r)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBaseNotServed, err)
	}
	if keys == nil {
		keys = s.heldKeys(r.ID)
	}
	held, err := s.o.Manager.ReserveDisk(s.fetchWant(r.Base, chain))
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			held()
			_ = os.RemoveAll(out)
		}
	}()
	if err = f.FetchChain(ctx, r, chain, keys, base, out); err != nil {
		return nil, err
	}
	if s.o.MarkBase {
		if err = checkBaseMarks(out, r.Base, chain); err != nil {
			return nil, fmt.Errorf("stored %s: %w", r.ID, err)
		}
	}
	return held, nil
}

// ErrStoreUnreadable is a kept checkpoint's head the store could not be asked for: another try may read it.
var ErrStoreUnreadable = errors.New("stored_unavailable: the store could not be read")

// FetchKept builds kept checkpoint r.ID in out from the chain its head holds at epoch, read-only as FetchChain is: the
// head is read, never written, and no lease is claimed. No head, or none at epoch with a chain, is ErrNothingStored; a
// head the store could not be asked for is ErrStoreUnreadable. The head's own base, when it names one, is the one the
// chain is built over. storedBytes is the chain's size in the store.
func (s *Stored) FetchKept(ctx context.Context, r Ref, epoch int64, keys []Key, out string) (release func(), storedBytes int64, err error) {
	h, etag, err := s.o.Backend.GetHead(ctx, r)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrStoreUnreadable, err)
	}
	if etag == "" || len(h.Chain) == 0 {
		return nil, 0, errNoHead
	}
	if h.Epoch != epoch {
		return nil, 0, fmt.Errorf("%w: the head is at epoch %d, not %d", ErrNothingStored, h.Epoch, epoch)
	}
	prepareChainReads(ctx, s.o.Backend, r, h.Chain)
	if h.Base != "" {
		r.Base = h.Base
	}
	release, err = s.FetchChain(ctx, r, h.Chain, keys, out)
	if err != nil {
		return nil, 0, err
	}
	return release, ChainBytes(h.Chain), nil
}

// ErrHasHead refuses to start a sandbox's chain afresh (ClaimFresh) under a head that holds a chain, or a deleted one.
var ErrHasHead = errors.New("has_head: the sandbox has a head in the store already")

// ClaimFresh starts sandbox r's stored state on this host at epoch, with nonce, and no chain: the move of a sandbox
// whose only copy is a host snapshot's chain (A87), which is adopted as the sandbox and stored under its own id. Its
// head is claimed for this host at epoch, holding no chain, where it has none, or where it has one at a lower epoch
// that holds no chain (an earlier such move that never stored); any other head (a chain this host cannot see, or a
// deleted sandbox) is refused with ErrHasHead and nothing is written. The keys of epoch are then taken (SetKeys), and
// the first checkpoint given (Checkpointed) goes up as a whole chain under that head.
func (s *Stored) ClaimFresh(ctx context.Context, r Ref, epoch int64, nonce string, keys []Key) error {
	if epoch < 1 || nonce == "" {
		return errors.New("stored: a fresh claim needs an epoch and a nonce")
	}
	unlock, err := s.lockCtx(ctx, r.ID)
	if err != nil {
		return err
	}
	defer unlock()
	st, inc, err := s.load(r.ID)
	if err != nil {
		return err
	}
	if st != nil {
		return fmt.Errorf("%w: this host holds stored state of %s", ErrHasHead, r.ID)
	}
	if len(s.incomingOf(r.ID)) > 0 {
		return fmt.Errorf("%w: this host holds a checkpoint of %s to store", ErrHasHead, r.ID)
	}
	// The state's folder, made and synced before the head is claimed (as Checkpointed makes it).
	s.meta.Lock()
	err = os.MkdirAll(s.dir(r.ID), 0o750)
	if err == nil {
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
	mine := Head{Epoch: epoch, Holder: s.o.HostID, Nonce: nonce, Chain: []Delta{}}
	for try := 0; try < 4; try++ {
		h, etag, err := s.o.Backend.GetHead(ctx, r)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrStoreUnreadable, err)
		}
		// This claim's own write, whose answer was lost: it holds.
		own := etag != "" && !h.Deleted && len(h.Chain) == 0 && h.Epoch == epoch && h.Holder == s.o.HostID && h.Nonce == nonce
		if !own {
			if etag != "" && (h.Deleted || len(h.Chain) > 0 || h.Epoch >= epoch) {
				return fmt.Errorf("%w: %s at epoch %d (deleted %v, %d deltas)", ErrHasHead, r.ID, h.Epoch, h.Deleted, len(h.Chain))
			}
			ok, err := s.o.Backend.PutHead(ctx, r, mine, etag)
			if errors.Is(err, ErrWriteRefused) {
				return err
			}
			if err != nil || !ok {
				continue // the write may have landed, or the head changed under us: read it again
			}
		}
		// Saved at the incarnation it was read at: a Forget of the sandbox on this host before (an earlier attempt)
		// leaves its incarnation raised, which a state saved without it would be refused under.
		if err := s.save(r.ID, &state{Ref: r, Epoch: epoch, Nonce: nonce, inc: inc}); err != nil {
			return err
		}
		return s.SetKeys(r, epoch, keys)
	}
	return errors.New("stored: the head kept changing")
}

// keptGoneFor is how long a kept checkpoint's delete here drops its team's keys that come after it: stored-keys comes
// over the control socket and the delete over the host link, so a restore's late keys can follow the delete.
const keptGoneFor = time.Hour

// keptTombstone is a kept checkpoint deleted here with no copy: its team, and when.
type keptTombstone struct {
	team string
	at   time.Time
}

// ForgetKeptKeys ends the team's keys for kept checkpoint id on this host once the checkpoint's delete left no copy
// here (the controller erased its keys first, so no grant of them follows): the keys held now go, and the team's keys
// for it that come later (stored-keys outrun by the delete) are dropped for keptGoneFor. Its stored state, if any, goes
// with the copy (Forget). Another team's keys and state stay. It reports whether keys went here.
func (s *Stored) ForgetKeptKeys(team, id string) bool {
	defer s.lock(id)()
	st, _, _ := s.load(id)
	if st != nil && st.Ref.Team != team {
		return false
	}
	s.kmu.Lock()
	defer s.kmu.Unlock()
	held := s.keys[id]
	if held != nil && held.team != team {
		return false
	}
	now := time.Now()
	for k, g := range s.keptGone {
		if now.Sub(g.at) >= keptGoneFor {
			delete(s.keptGone, k)
		}
	}
	if s.keptGone == nil {
		s.keptGone = map[string]keptTombstone{}
	}
	s.keptGone[id] = keptTombstone{team: team, at: now}
	// The checkpoint is deleted and its keys are the team's: they go whether or not its stored state is still here (a
	// pending upload's goes with Forget) or could be read.
	if held == nil {
		return false
	}
	delete(s.keys, id)
	return true
}

// HoldsKeptKeys says whether this host holds the key of kept checkpoint id's epoch 1 (stored-keys came for it).
func (s *Stored) HoldsKeptKeys(id string) bool {
	s.kmu.Lock()
	defer s.kmu.Unlock()
	held := s.keys[id]
	if held == nil || held.epoch != 1 {
		return false
	}
	for _, k := range held.keys {
		if k.Sandbox == id && k.Epoch == 1 {
			return true
		}
	}
	return false
}
