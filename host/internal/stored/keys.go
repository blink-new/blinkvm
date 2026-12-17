package stored

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Key is one of a sandbox's keys (issue 602): the key of one epoch's uploads. Every stored frame of that epoch's
// deltas is sealed under it. The controller holds a sandbox's keys, sends a host only the ones it needs, and only
// while that host holds the sandbox's lease, and erases them all with the sandbox. A host keeps keys in memory only.
type Key struct {
	Kid string
	// Sandbox is the sandbox whose own key this is. A fork or a named snapshot also holds copies of its parent's keys
	// (issue 602), which name the parent: they open the parent's deltas its chain reads, and never seal an upload.
	Sandbox string
	Epoch   int64
	Secret  [32]byte
}

// KidOf is a key's id: the first 16 hex digits of SHA-256("blink-store key id" ‖ key).
func KidOf(secret [32]byte) string {
	h := sha256.New()
	h.Write([]byte("blink-store key id"))
	h.Write(secret[:])
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// NewKey makes a sandbox's key of an epoch from its secret, with its id.
func NewKey(sandbox string, epoch int64, secret [32]byte) Key {
	return Key{Kid: KidOf(secret), Sandbox: sandbox, Epoch: epoch, Secret: secret}
}

// String names a key without revealing it.
func (k Key) String() string { return "key " + k.Kid }

// line is the key as blink-store reads it from a file descriptor.
func (k Key) line() string { return k.Kid + " " + hex.EncodeToString(k.Secret[:]) + "\n" }

func keyLines(keys []Key) string {
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k.line())
	}
	return b.String()
}

// errNoKey is an upload whose epoch's key this host does not hold: the controller sends it only to the lease holder.
var errNoKey = errors.New("this host holds no key for the sandbox's epoch")

// keyset is what a host holds of one sandbox's keys: the epoch it holds the lease at, and the keys it was given.
type keyset struct {
	epoch int64
	// team is the team of the message that started the set (ForgetKeptKeys forgets only its own team's).
	team string
	keys map[string]Key
}

// SetKeys takes keys the controller sent for a sandbox (stored-keys on create or adopt, or with wake-stored) at the
// epoch of the lease they come with. Keys follow the lease, never the request: they are taken only at exactly the
// epoch this host holds the sandbox at (its stored state's, or 1 for a sandbox created here with no state yet; a wake
// to a later epoch saves its state first, in Fetch). A message for any other epoch, older or newer, is dropped, so a
// host that lost the lease cannot take a later epoch's key from a late or misrouted message. One of the sandbox's own
// keys of an epoch above the message's is refused; copies of a parent's keys (a fork's) carry the parent's epochs and
// are taken as they are.
func (s *Stored) SetKeys(r Ref, epoch int64, keys []Key) error {
	for _, k := range keys {
		if k.Kid != KidOf(k.Secret) {
			return fmt.Errorf("stored %s: key %s is not its own id", r.ID, k.Kid)
		}
		if k.Sandbox == "" {
			return fmt.Errorf("stored %s: key %s names no sandbox", r.ID, k.Kid)
		}
		if k.Sandbox == r.ID && k.Epoch > epoch {
			return fmt.Errorf("stored %s: key %s is of epoch %d, above the message's %d", r.ID, k.Kid, k.Epoch, epoch)
		}
	}
	st, _, err := s.load(r.ID)
	if err != nil {
		return err
	}
	if st != nil && st.Ref.Team != r.Team {
		return fmt.Errorf("stored %s: key team %q does not match stored team %q", r.ID, r.Team, st.Ref.Team)
	}
	own := int64(1)
	if st != nil {
		own = st.Epoch
	}
	if epoch != own {
		return nil // another lease's keys: dropped
	}
	s.kmu.Lock()
	defer s.kmu.Unlock()
	if g, ok := s.keptGone[r.ID]; ok && g.team == r.Team && time.Since(g.at) < keptGoneFor {
		return nil // keys of a kept checkpoint deleted here already: dropped
	}
	held := s.keys[r.ID]
	if held == nil || epoch > held.epoch {
		held = &keyset{epoch: epoch, team: r.Team, keys: map[string]Key{}}
		s.keys[r.ID] = held
	}
	for _, k := range keys {
		held.keys[k.Kid] = k
	}
	return nil
}

func (s *Stored) forgetKeys(id string) {
	s.kmu.Lock()
	delete(s.keys, id)
	s.kmu.Unlock()
}

// uploadKey is the key of the sandbox's epoch on this host. Without it, the host asks the controller (a daemon that
// restarted lost its keys), which answers only the lease holder.
func (s *Stored) uploadKey(ctx context.Context, st *state) (Key, error) {
	find := func() (Key, bool) {
		s.kmu.Lock()
		defer s.kmu.Unlock()
		if held := s.keys[st.Ref.ID]; held != nil && held.epoch == st.Epoch {
			for _, k := range held.keys {
				// Only the sandbox's own key of its epoch seals an upload, never a copy of a parent's.
				if k.Sandbox == st.Ref.ID && k.Epoch == st.Epoch {
					return k, true
				}
			}
		}
		return Key{}, false
	}
	if k, ok := find(); ok {
		return k, nil
	}
	keys, err := s.o.Controller.Keys(ctx, st.Ref, st.Epoch)
	if err != nil {
		return Key{}, fmt.Errorf("%w: %w", errNoKey, err)
	}
	if err := s.SetKeys(st.Ref, st.Epoch, keys); err != nil {
		return Key{}, err
	}
	if k, ok := find(); ok {
		return k, nil
	}
	if len(keys) > 0 {
		// The controller answered, with none of the epoch's own: it has none to give.
		return Key{}, fmt.Errorf("%w: %w: the controller's answer holds none of the epoch's own", errNoKey, ErrKeysRefused)
	}
	return Key{}, errNoKey
}

// heldKeys is every key this host holds for the sandbox.
func (s *Stored) heldKeys(id string) []Key {
	s.kmu.Lock()
	defer s.kmu.Unlock()
	var out []Key
	if held := s.keys[id]; held != nil {
		for _, k := range held.keys {
			out = append(out, k)
		}
	}
	return out
}

// KeyEpoch is the epoch of the keys this host holds for id (its lease's), or 0 when it holds none: what a write grant
// request names (A106).
func (s *Stored) KeyEpoch(id string) int64 {
	s.kmu.Lock()
	defer s.kmu.Unlock()
	if held := s.keys[id]; held != nil {
		return held.epoch
	}
	return 0
}
