package stored

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/durable"
)

// The state that names a delta in flight is renamed into place, then its directory flush fails: the state on disk
// names the delta, so the delta stays, and the next round puts it again and commits it. Removing it would leave a state
// naming a delta that is gone, and every later round would stall on it.
func TestADeltaNamedByAStateWhoseFlushFailedStaysAndGoesUpNextRound(t *testing.T) {
	ctx := context.Background()
	be := newMemBackend()
	root := t.TempDir()
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: root, Backend: be, Controller: simController{}, Manager: &reserveManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ref := Ref{Team: "acme", ID: "sb-1", Template: "default", Base: "z"}
	if err := s.Checkpointed(ctx, ref, 1, 1, 1, writeCheckpoint(t, t.TempDir(), "sb-1", 1)); err != nil {
		t.Fatal(err)
	}
	real := replaceSynced
	failed := false
	replaceSynced = func(path string, b []byte) error {
		if !failed && strings.HasSuffix(path, "state.json") && bytes.Contains(b, []byte(`"inflight"`)) {
			failed = true
			if err := real(path, b); err != nil {
				return err
			}
			return fmt.Errorf("%w: injected flush failure", durable.ErrRenamedUnsynced)
		}
		return real(path, b)
	}
	defer func() { replaceSynced = real }()
	if err := s.Upload(ctx, "sb-1"); err == nil || !errors.Is(err, durable.ErrRenamedUnsynced) {
		t.Fatalf("first upload: %v, want the injected flush failure", err)
	}
	if !failed {
		t.Fatal("the state naming the delta in flight was never written")
	}
	if _, err := os.Stat(filepath.Join(s.dir("sb-1"), "delta")); err != nil {
		t.Fatalf("the delta the state names is gone: %v", err)
	}
	// The next round puts it again and commits it: the head names it.
	if err := s.Upload(ctx, "sb-1"); err != nil {
		t.Fatalf("next round: %v", err)
	}
	h, _, err := be.GetHead(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Chain) != 1 {
		t.Fatalf("head chain %+v, want the one delta", h.Chain)
	}
}
