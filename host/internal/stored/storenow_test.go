package stored

import (
	"context"
	"testing"
	"time"
)

// StoreNow puts a paused sandbox's checkpoint in the bucket before it returns, and answers the chain the head commits:
// the chain an owner's pause answer names, so the controller records it before the owner hears the sandbox paused.
func TestStoreNowCommitsThePausedCheckpointAndAnswersItsChain(t *testing.T) {
	ctx := context.Background()
	ctl := &orderController{}
	be := newMemBackend()
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: be, Controller: ctl, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := Ref{Team: "acme", ID: "sb-p", Template: "default~4c4096m", Base: "z"}
	if err := s.Checkpointed(ctx, r, 1, 1, 5, writeCheckpoint(t, t.TempDir(), "sb-p", 1)); err != nil {
		t.Fatal(err)
	}
	c, err := s.StoreNow(ctx, "sb-p", 1, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Holds("sb-p", 1, 5) {
		t.Fatal("StoreNow returned before the store held the checkpoint")
	}
	head, _, err := be.GetHead(ctx, r)
	if err != nil || len(head.Chain) != 1 || head.Chain[0].CkN != 5 {
		t.Fatalf("the bucket's head is %+v (%v), want the paused checkpoint", head, err)
	}
	if c.Epoch != 1 || len(c.Chain) != 1 || c.Chain[0].CkN != 5 || c.Chain[0].Key != head.Chain[0].Key || c.Base == "" {
		t.Fatalf("answered %+v, want the head's chain", c)
	}
	// A repeat answers the same chain without another upload.
	again, err := s.StoreNow(ctx, "sb-p", 1, 5)
	if err != nil || len(again.Chain) != 1 || again.Chain[0] != c.Chain[0] {
		t.Fatalf("repeat: %+v, %v", again, err)
	}
}

// A checkpoint the store was never given is said at once, never waited on.
func TestStoreNowRefusesACheckpointItWasNeverGiven(t *testing.T) {
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: newMemBackend(), Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.StoreNow(ctx, "sb-none", 1, 1); err == nil || ctx.Err() != nil {
		t.Fatalf("StoreNow of a checkpoint never given: %v (ctx %v)", err, ctx.Err())
	}
}

// Prod Dec 17 (#12): a paused sandbox's head was in the bucket while the controller's directory said stored: false, so
// its host's death would have been answered no_checkpoint. ReportHeld sends the committed chain's `stored` report again
// (the host does it for every paused sandbox at each connect); a checkpoint not committed yet sends nothing.
func TestReportHeldSendsTheCommittedChainAgain(t *testing.T) {
	ctx := context.Background()
	ctl := &orderController{}
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: newMemBackend(), Controller: ctl, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := Ref{Team: "acme", ID: "sb-r", Template: "default", Base: "z"}
	if err := s.Checkpointed(ctx, r, 1, 1, 7, writeCheckpoint(t, t.TempDir(), "sb-r", 1)); err != nil {
		t.Fatal(err)
	}
	if sent, err := s.ReportHeld(ctx, "sb-r", 1, 7); sent || err != nil {
		t.Fatalf("reported a checkpoint not committed yet: %v, %v", sent, err)
	}
	if err := s.Upload(ctx, "sb-r"); err != nil {
		t.Fatal(err)
	}
	ctl.mu.Lock()
	before := len(ctl.ids)
	ctl.mu.Unlock()
	if sent, err := s.ReportHeld(ctx, "sb-r", 1, 7); !sent || err != nil {
		t.Fatalf("ReportHeld of a committed chain: %v, %v", sent, err)
	}
	ctl.mu.Lock()
	after := len(ctl.ids)
	ctl.mu.Unlock()
	if after != before+1 {
		t.Fatalf("%d stored reports after ReportHeld, want %d", after, before+1)
	}
	if sent, _ := s.ReportHeld(ctx, "sb-r", 1, 8); sent {
		t.Fatal("reported a checkpoint the store does not hold as the sandbox's newest")
	}
}
