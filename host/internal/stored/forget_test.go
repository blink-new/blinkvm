package stored

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestForgetEpochFenced(t *testing.T) {
	ctx := t.Context()
	s, err := newStoredT(t, Options{HostID: "h1", Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	r := Ref{Team: "t1", ID: "sb-fenced"}
	if err := os.MkdirAll(s.dir(r.ID), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := s.save(r.ID, &state{Ref: r, Epoch: 3, Nonce: "n3"}); err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	secret[0] = 7
	k3 := NewKey(r.ID, 3, secret)
	if err := s.SetKeys(r, 3, []Key{k3}); err != nil {
		t.Fatal(err)
	}
	// Stale Forget calls below epoch 3 leave both .stored/<id> and epoch-3 keys intact.
	for _, stale := range []int64{0, 1, 2} {
		if err := s.Forget(ctx, r, stale); err != nil {
			t.Fatalf("Forget(maxEpoch=%d): %v", stale, err)
		}
		st, _, err := s.load(r.ID)
		if err != nil || st == nil || st.Epoch != 3 {
			t.Fatalf("Forget(maxEpoch=%d) disturbed state: st=%+v err=%v", stale, st, err)
		}
		if got := len(s.heldKeys(r.ID)); got != 1 {
			t.Fatalf("Forget(maxEpoch=%d) dropped epoch-3 keys", stale)
		}
	}
	// Forget at epoch 3 drops both stored state and keys.
	if err := s.Forget(ctx, r, 3); err != nil {
		t.Fatalf("Forget(maxEpoch=3): %v", err)
	}
	if st, _, err := s.load(r.ID); err != nil || st != nil {
		t.Fatalf("Forget(maxEpoch=3) left state: st=%+v err=%v", st, err)
	}
	if got := len(s.heldKeys(r.ID)); got != 0 {
		t.Fatalf("Forget(maxEpoch=3) left %d keys", got)
	}
}

type fencedHeadBackend struct {
	Backend
	head Head
}

func (b fencedHeadBackend) Put(context.Context, Ref, int64, string, string, Key) (string, error) {
	return "k2", nil
}

func (b fencedHeadBackend) GetHead(context.Context, Ref) (Head, string, error) {
	return b.head, "etag-2", nil
}

type movedForgetManager struct {
	Manager
	onMoved func(ctx context.Context, team, id string, epoch int64)
}

func (m movedForgetManager) Moved(ctx context.Context, team, id string, epoch int64) {
	m.onMoved(ctx, team, id, epoch)
}

func TestUploadFencedMovedDoesNotDeadlockForget(t *testing.T) {
	ctx := t.Context()
	r := Ref{Team: "t1", ID: "sb-upload-fence"}
	var s *Stored
	called := make(chan struct{})
	var err error
	s, err = newStoredT(t, Options{
		HostID:  "h1",
		Root:    t.TempDir(),
		Backend: fencedHeadBackend{head: Head{Epoch: 2, Holder: "h2", Nonce: "n2"}},
		Manager: movedForgetManager{onMoved: func(ctx context.Context, _ string, _ string, _ int64) {
			if ferr := s.Forget(ctx, r, 1); ferr != nil {
				t.Errorf("Forget from Moved failed: %v", ferr)
			}
			close(called)
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(s.dir(r.ID), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := s.save(r.ID, &state{
		Ref:      r,
		Epoch:    1,
		Nonce:    "n1",
		Inflight: &Delta{Seq: 1, Key: "k1"},
	}); err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	secret[0] = 1
	if err := s.SetKeys(r, 1, []Key{NewKey(r.ID, 1, secret)}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- s.Upload(ctx, r.ID)
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrFenced) {
			t.Fatalf("Upload returned %v, want ErrFenced", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Upload deadlocked calling Forget from Manager.Moved")
	}
	<-called
}
