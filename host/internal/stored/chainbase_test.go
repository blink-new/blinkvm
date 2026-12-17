package stored

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// baseController records the base of every chain the store reports.
type baseController struct {
	simController
	mu     sync.Mutex
	bases  []string
	chains [][]Delta
}

func (c *baseController) Stored(_ context.Context, r Ref, _ int64, chain []Delta, _ int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bases = append(c.bases, r.Base)
	c.chains = append(c.chains, append([]Delta(nil), chain...))
	return nil
}

func (c *baseController) last() (string, []Delta) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bases[len(c.bases)-1], c.chains[len(c.chains)-1]
}

// A chain's base is named when it starts (StartBase, from its first checkpoint) and is the chain's for its life: a
// later checkpoint whose ref names another template base (the daemon was upgraded since) grows the chain over the
// checkpoint before it, and the store keeps reporting the chain's own base. A chain over a base no host can wake any
// more (KeepsBase) starts again over a new base at its next upload, which replaces the old chain in the head.
func TestAChainKeepsItsBaseAndALegacyChainStartsAgain(t *testing.T) {
	ctx := context.Background()
	mem := newMemBackend()
	ctrl := &baseController{}
	root := t.TempDir()
	var asked []string
	var askedMu sync.Mutex
	opts := Options{
		HostID:     "host-a",
		Root:       root,
		Backend:    mem,
		Controller: ctrl,
		Manager:    &cadenceManager{},
		BaseDir: func(r Ref) (string, error) {
			askedMu.Lock()
			asked = append(asked, r.Base)
			askedMu.Unlock()
			return "", nil
		},
		StartBase: func(r Ref, ckDir string) (string, error) {
			if _, err := os.Stat(filepath.Join(ckDir, "data.txt")); err != nil {
				return "", err
			}
			return "z1." + r.Template + ".sized", nil
		},
		KeepsBase: func(base string) bool { return strings.HasSuffix(base, ".sized") },
	}
	checkpoint := func(s *Stored, base string, gen int64) {
		t.Helper()
		dir := filepath.Join(root, "ck", base, string(rune('a'+gen)))
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "data.txt"), []byte(dir), 0o600); err != nil {
			t.Fatal(err)
		}
		r := Ref{Team: "acme", ID: "sb-1", Template: "default", Base: base}
		if err := s.Checkpointed(ctx, r, 1, gen, gen, dir); err != nil {
			t.Fatal(err)
		}
		if err := s.Upload(ctx, r.ID); err != nil {
			t.Fatal(err)
		}
	}

	// A host from before empty bases: its chain starts over the golden it names.
	old := opts
	old.StartBase, old.KeepsBase = nil, nil
	legacy, err := newStoredT(t, old)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint(legacy, "golden-v1", 1)
	checkpoint(legacy, "golden-v1", 2)
	if base, chain := ctrl.last(); base != "golden-v1" || len(chain) != 2 {
		t.Fatalf("legacy chain: base %q, %d deltas", base, len(chain))
	}

	// The daemon is upgraded: the next upload starts the chain again over an empty base, replacing the legacy chain.
	s, err := newStoredT(t, opts)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint(s, "z1.v1", 3)
	base, chain := ctrl.last()
	if base != "z1.default.sized" || len(chain) != 1 {
		t.Fatalf("restarted chain: base %q, %d deltas", base, len(chain))
	}
	if h, _, _ := mem.GetHead(ctx, Ref{ID: "sb-1"}); len(h.Chain) != 1 || h.Chain[0].Key != chain[0].Key {
		t.Fatalf("the head holds %+v, want the new chain alone", h.Chain)
	}
	if got := asked[len(asked)-1]; got != "z1.default.sized" {
		t.Fatalf("the restarted chain's delta was over base %q", got)
	}

	// A later checkpoint names another template base: the chain grows over the checkpoint before it and keeps its own.
	n := len(asked)
	checkpoint(s, "z1.v2", 4)
	base, chain = ctrl.last()
	if base != "z1.default.sized" || len(chain) != 2 {
		t.Fatalf("grown chain: base %q, %d deltas", base, len(chain))
	}
	if len(asked) != n {
		t.Fatalf("a growing chain asked for a base again: %v", asked[n:])
	}
	// The state on disk says the same after a restart.
	again, err := newStoredT(t, opts)
	if err != nil {
		t.Fatal(err)
	}
	st, _, err := again.load("sb-1")
	if err != nil || st == nil || st.Ref.Base != "z1.default.sized" || st.Restart || st.NewBase != "" {
		t.Fatalf("state after restart: %+v %v", st, err)
	}
}
