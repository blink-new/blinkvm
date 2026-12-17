package stored

import (
	"context"
	"errors"
	"testing"
)

// Holds names only the checkpoint the store holds as it is: committed, the chain's newest, with nothing of the sandbox
// waiting to go up. A paused sandbox saved at that checkpoint may then be restored on another host (issue 995).
func TestHoldsNamesOnlyACommittedCheckpointWithNothingWaiting(t *testing.T) {
	ctx := context.Background()
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: newMemBackend(), Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := Ref{Team: "acme", ID: "sb-h", Template: "default", Base: "z"}
	if s.Holds("sb-h", 1, 5) {
		t.Fatal("holds a sandbox it never stored")
	}
	if err := s.Checkpointed(ctx, r, 1, 1, 5, writeCheckpoint(t, t.TempDir(), "sb-h", 1)); err != nil {
		t.Fatal(err)
	}
	if s.Holds("sb-h", 1, 5) {
		t.Fatal("holds a checkpoint still waiting to go up")
	}
	if err := s.Upload(ctx, "sb-h"); err != nil {
		t.Fatal(err)
	}
	if !s.Holds("sb-h", 1, 5) {
		t.Fatal("does not hold the checkpoint it committed")
	}
	if s.Holds("sb-h", 1, 6) || s.Holds("sb-h", 2, 5) {
		t.Fatal("holds a checkpoint it never took")
	}
	// A newer checkpoint taken in: the committed one is no longer the sandbox as it is.
	if err := s.Checkpointed(ctx, r, 1, 1, 6, writeCheckpoint(t, t.TempDir(), "sb-h", 2)); err != nil {
		t.Fatal(err)
	}
	if s.Holds("sb-h", 1, 5) || s.Holds("sb-h", 1, 6) {
		t.Fatal("holds a checkpoint while a newer one waits to go up")
	}
}

// Knows names every checkpoint the store has in hand, or a newer one: taken in, in flight or committed. A restarted
// daemon offers the store each paused sandbox's checkpoint it does not know, which an older daemon never gave it (a
// shaped sandbox before issue 2059).
func TestKnowsNamesACheckpointTakenInOrCommittedAndNoOther(t *testing.T) {
	ctx := context.Background()
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: newMemBackend(), Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := Ref{Team: "acme", ID: "sb-k", Template: "default~4c4096m", Base: "z"}
	if s.Knows("sb-k", 1, 5) || s.HasState("sb-k") {
		t.Fatal("knows a sandbox it was never given")
	}
	if err := s.Checkpointed(ctx, r, 1, 1, 5, writeCheckpoint(t, t.TempDir(), "sb-k", 1)); err != nil {
		t.Fatal(err)
	}
	if !s.Knows("sb-k", 1, 5) || !s.Knows("sb-k", 1, 4) || !s.HasState("sb-k") {
		t.Fatal("does not know a checkpoint it took in")
	}
	if s.Knows("sb-k", 1, 6) || s.Knows("sb-k", 2, 1) {
		t.Fatal("knows a checkpoint newer than any it took in")
	}
	if err := s.Upload(ctx, "sb-k"); err != nil {
		t.Fatal(err)
	}
	if !s.Knows("sb-k", 1, 5) {
		t.Fatal("does not know the checkpoint it committed")
	}
	if s.Knows("sb-k", 1, 6) || s.Knows("sb-other", 1, 5) || s.HasState("sb-other") {
		t.Fatal("knows a checkpoint it never took")
	}
	// A newer checkpoint than its chain's: not known, over the state it keeps (it goes up as the chain's next delta).
	if s.Knows("sb-k", 2, 1) || !s.HasState("sb-k") {
		t.Fatal("a checkpoint newer than its committed chain")
	}
}

// A87: ClaimFresh starts a sandbox's chain on this host at an epoch where the sandbox has no head, or a head of a lower
// epoch that holds no chain (an earlier such move that never stored); a head with a chain, a deleted one or one at the
// epoch or above is refused, and nothing is written. Its first checkpoint then goes up under the claimed head.
func TestClaimFreshStartsAChainOnlyWhereNoneIsStored(t *testing.T) {
	ctx := context.Background()
	backend := newMemBackend()
	mk := func(host string) *Stored {
		s, err := newStoredT(t, Options{
			HostID: host, Root: t.TempDir(), Backend: backend, Controller: &orderController{}, Manager: &cadenceManager{},
			BaseDir: func(Ref) (string, error) { return "", nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	r := Ref{Team: "acme", ID: "sb-fresh", Template: "default~4c4096m", Base: "z"}
	a, b, c := mk("host-a"), mk("host-b"), mk("host-c")
	// An earlier move claimed the head at epoch 2 and never stored: a later move raises it.
	if err := a.ClaimFresh(ctx, r, 2, "n2", nil); err != nil {
		t.Fatal(err)
	}
	if err := a.ClaimFresh(ctx, r, 3, "n3", nil); !errors.Is(err, ErrHasHead) {
		t.Fatalf("a second claim where this host holds the sandbox's state: %v", err)
	}
	if err := b.ClaimFresh(ctx, r, 2, "n2b", nil); !errors.Is(err, ErrHasHead) {
		t.Fatalf("a claim at the head's own epoch: %v", err)
	}
	if err := b.ClaimFresh(ctx, r, 3, "n3", nil); err != nil {
		t.Fatalf("a claim over an empty head of a lower epoch: %v", err)
	}
	h, _, err := backend.GetHead(ctx, r)
	if err != nil || h.Epoch != 3 || h.Holder != "host-b" || h.Nonce != "n3" || len(h.Chain) != 0 {
		t.Fatalf("the claimed head: %+v %v", h, err)
	}
	// Its first checkpoint goes up as the chain under that head.
	if err := b.Checkpointed(ctx, r, 3, 1, 5, writeCheckpoint(t, t.TempDir(), "sb-fresh", 1)); err != nil {
		t.Fatal(err)
	}
	if err := b.Upload(ctx, "sb-fresh"); err != nil {
		t.Fatalf("the first upload under the claimed head: %v", err)
	}
	if h, _, _ := backend.GetHead(ctx, r); h.Epoch != 3 || len(h.Chain) != 1 {
		t.Fatalf("the head after the upload: %+v", h)
	}
	// A head with a chain is never claimed again, even above its epoch.
	if err := c.ClaimFresh(ctx, r, 9, "n9", nil); !errors.Is(err, ErrHasHead) {
		t.Fatalf("a claim over a stored chain: %v", err)
	}
	if h, _, _ := backend.GetHead(ctx, r); h.Epoch != 3 || h.Holder != "host-b" {
		t.Fatalf("a refused claim wrote the head: %+v", h)
	}
}

// ClaimFresh after this host forgot the sandbox (an earlier attempt that failed after its claim) raises its own empty
// claim; a claim whose write landed but whose answer was lost holds; a deleted head is refused.
func TestClaimFreshAfterAForgetALostAnswerAndADeletedHead(t *testing.T) {
	ctx := context.Background()
	backend := newMemBackend()
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: backend, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := Ref{Team: "acme", ID: "sb-again", Template: "default~4c4096m", Base: "z"}
	if err := s.ClaimFresh(ctx, r, 2, "n2", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Forget(ctx, r, 2); err != nil {
		t.Fatal(err)
	}
	if err := s.ClaimFresh(ctx, r, 3, "n3", nil); err != nil {
		t.Fatalf("a claim after this host forgot the sandbox: %v", err)
	}
	if h, _, _ := backend.GetHead(ctx, r); h.Epoch != 3 || h.Nonce != "n3" {
		t.Fatalf("the raised claim: %+v", h)
	}
	// A claim whose write landed (its answer lost): the same claim again holds.
	lost := Ref{Team: "acme", ID: "sb-lost", Template: "default", Base: "z"}
	if ok, err := backend.PutHead(ctx, lost, Head{Epoch: 4, Holder: "host-a", Nonce: "n4", Chain: []Delta{}}, ""); err != nil || !ok {
		t.Fatalf("seed: %v %v", ok, err)
	}
	if err := s.ClaimFresh(ctx, lost, 4, "n4", nil); err != nil {
		t.Fatalf("a claim whose own write landed: %v", err)
	}
	// A deleted head is never claimed.
	gone := Ref{Team: "acme", ID: "sb-gone", Template: "default", Base: "z"}
	if ok, err := backend.PutHead(ctx, gone, Head{Epoch: 2, Holder: "host-b", Nonce: "nb", Chain: []Delta{}, Deleted: true}, ""); err != nil || !ok {
		t.Fatalf("seed: %v %v", ok, err)
	}
	if err := s.ClaimFresh(ctx, gone, 5, "n5", nil); !errors.Is(err, ErrHasHead) {
		t.Fatalf("a claim over a deleted head: %v", err)
	}
}
