package stored

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// An interruption's flush sends every sandbox's incremental delta before any full upload (a whole checkpoint, which
// may take the rest of the two minutes), whatever the order it was given, and no full upload holds one up: one whose
// sandbox another upload holds waits for its own sandbox alone, beside the full upload, and goes as soon as it can.
func TestAFlushSendsEveryIncrementalDeltaBeforeAnyFullUpload(t *testing.T) {
	ctx := context.Background()
	mem := newMemBackend()
	ctrl := &orderController{}
	var mu sync.Mutex
	var fulls int
	blocking := false
	blocked := false
	committed := func(id string) bool {
		ctrl.mu.Lock()
		defer ctrl.mu.Unlock()
		for _, got := range ctrl.ids {
			if got == id {
				return true
			}
		}
		return false
	}
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: mem, Controller: ctrl, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
		FullUpload: func(context.Context, string, bool, func()) (func(), error) {
			mu.Lock()
			fulls++
			block := blocking
			mu.Unlock()
			// The full upload takes long: sb-c's last delta must go up meanwhile, not after it.
			if block {
				deadline := time.Now().Add(3 * time.Second)
				for !committed("sb-c") {
					if time.Now().After(deadline) {
						mu.Lock()
						blocked = true
						mu.Unlock()
						break
					}
					time.Sleep(time.Millisecond)
				}
			}
			return func() {}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ck := t.TempDir()
	ref := func(id string) Ref { return Ref{Team: "acme", ID: id, Template: "default", Base: "z"} }
	a, b, c := ref("sb-a"), ref("sb-b"), ref("sb-c")
	// sb-b and sb-c have chains; sb-a has none yet.
	for _, r := range []Ref{b, c} {
		if err := s.Checkpointed(ctx, r, 1, 1, 1, writeCheckpoint(t, ck, r.ID, 1)); err != nil {
			t.Fatal(err)
		}
		if err := s.Upload(ctx, r.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Checkpointed(ctx, a, 1, 1, 1, writeCheckpoint(t, ck, "sb-a", 1)); err != nil {
		t.Fatal(err)
	}
	for _, r := range []Ref{b, c} {
		if err := s.Checkpointed(ctx, r, 1, 2, 2, writeCheckpoint(t, ck, r.ID, 2)); err != nil {
			t.Fatal(err)
		}
	}
	ctrl.mu.Lock()
	ctrl.ids = nil
	ctrl.mu.Unlock()
	mu.Lock()
	fulls, blocking = 0, true
	mu.Unlock()
	// Another upload of sb-c holds its sandbox for a moment.
	unlock := s.lock("sb-c")
	go func() {
		time.Sleep(100 * time.Millisecond)
		unlock()
	}()
	fctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if left := s.Round(fctx, []Ref{a, b, c}); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
	ctrl.mu.Lock()
	order := strings.Join(ctrl.ids, ",")
	ctrl.mu.Unlock()
	if order != "sb-b,sb-c,sb-a" {
		t.Fatalf("committed in order %s, want both incremental deltas before sb-a's full upload", order)
	}
	mu.Lock()
	defer mu.Unlock()
	if fulls != 1 || blocked {
		t.Fatalf("%d full uploads admitted (want 1); the full upload held up an incremental delta: %v", fulls, blocked)
	}
}

// slowBackend is memBackend whose delta tool runs until its context ends, as blink-store building a large checkpoint.
type slowBackend struct {
	*memBackend
	started chan struct{}
	slow    bool
}

func (b *slowBackend) MakeDelta(ctx context.Context, cur, prev, out string) (string, int64, error) {
	if b.slow {
		close(b.started)
		<-ctx.Done()
		return "", 0, ctx.Err()
	}
	return b.memBackend.MakeDelta(ctx, cur, prev, out)
}

// A full upload whose memory a create or a wake takes stops at once (FullUpload's stop ends its delta tool): it fails
// with ErrFullUploadPreempted, leaves no delta behind and its checkpoint pending, and a later round sends it.
func TestAStoppedFullUploadStaysPendingForALaterRound(t *testing.T) {
	ctx := context.Background()
	be := &slowBackend{memBackend: newMemBackend(), started: make(chan struct{}), slow: true}
	var mu sync.Mutex
	var stop func()
	root := t.TempDir()
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: root, Backend: be, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
		FullUpload: func(_ context.Context, _ string, _ bool, st func()) (func(), error) {
			mu.Lock()
			stop = st
			mu.Unlock()
			return func() {}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := Ref{Team: "acme", ID: "sb-1", Template: "default", Base: "z"}
	if err := s.Checkpointed(ctx, r, 1, 1, 1, writeCheckpoint(t, t.TempDir(), "sb-1", 1)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Upload(ctx, "sb-1") }()
	<-be.started
	mu.Lock()
	stop()
	mu.Unlock()
	select {
	case err := <-done:
		if !errors.Is(err, ErrFullUploadPreempted) {
			t.Fatalf("a stopped full upload: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the full upload did not stop")
	}
	if _, err := os.Stat(filepath.Join(root, ".stored", "sb-1", "delta")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a stopped upload left its delta: %v", err)
	}
	if p := s.Pending(); len(p) != 1 || p[0].ID != "sb-1" {
		t.Fatalf("pending after the stop: %v", p)
	}
	be.slow = false
	if err := s.Upload(ctx, "sb-1"); err != nil {
		t.Fatalf("the next round: %v", err)
	}
	if h, _, _ := be.GetHead(ctx, r); len(h.Chain) != 1 {
		t.Fatalf("head after the next round: %+v", h)
	}
}

// A sandbox whose full upload the host can never hold (ErrCheckpointTooLarge) stays pending and is named by TooLarge,
// for the host's state report; once a checkpoint of it goes up, or it leaves, it is named no more.
func TestACheckpointTooLargeToUploadIsNamed(t *testing.T) {
	ctx := context.Background()
	tooLarge := true
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: newMemBackend(), Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
		FullUpload: func(context.Context, string, bool, func()) (func(), error) {
			if tooLarge {
				return nil, fmt.Errorf("%w: it needs 19 GiB, the host has 16", ErrCheckpointTooLarge)
			}
			return func() {}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := Ref{Team: "acme", ID: "sb-big", Template: "default", Base: "z"}
	if err := s.Checkpointed(ctx, r, 1, 1, 1, writeCheckpoint(t, t.TempDir(), "sb-big", 1)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.Upload(ctx, "sb-big"); !errors.Is(err, ErrCheckpointTooLarge) {
			t.Fatalf("upload: %v, want ErrCheckpointTooLarge", err)
		}
	}
	if got := s.TooLarge(); len(got) != 1 || got[0] != "sb-big" {
		t.Fatalf("too large: %v", got)
	}
	// Rounds keep it pending and in their report, logging it no more.
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	for range 3 {
		if left := s.Round(ctx, nil); len(left) != 1 || left[0].ID != "sb-big" {
			t.Fatalf("a round's report: %v", left)
		}
	}
	if n := strings.Count(logs.String(), "stored_checkpoint_too_large"); n != 0 {
		t.Fatalf("rounds logged the too-large checkpoint %d times: %s", n, logs.String())
	}
	if p := s.Pending(); len(p) != 1 {
		t.Fatalf("pending: %v", p)
	}
	tooLarge = false
	if err := s.Upload(ctx, "sb-big"); err != nil {
		t.Fatal(err)
	}
	if got := s.TooLarge(); len(got) != 0 {
		t.Fatalf("named after it went up: %v", got)
	}
}
