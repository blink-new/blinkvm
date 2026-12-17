package stored

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// legacyHead is the head as a daemon from before empty bases reads it (main's Head): chain alone.
type legacyHead struct {
	Epoch   int64   `json:"epoch"`
	Holder  string  `json:"holder,omitempty"`
	Nonce   string  `json:"nonce,omitempty"`
	Chain   []Delta `json:"chain"`
	Deleted bool    `json:"deleted,omitempty"`
}

// A chain over an empty base is written under baseChain: a daemon that reads chain alone finds nothing stored, and its
// raise answers ErrNothingStored before it writes the head (len(h.Chain) == 0 is checked ahead of PutHead), so it never
// applies the chain over its own golden. Every other chain stays under chain, and a head written either way reads back
// whole.
func TestAChainOverAnEmptyBaseIsHiddenFromDaemonsThatReadChainAlone(t *testing.T) {
	chain := []Delta{{Seq: 1, Key: "state/acme/sb-1/r1-aa", Digest: "aa", Bytes: 9, CkGen: 1, CkN: 1, Kid: "k1"}}
	h := Head{Epoch: 2, Holder: "host-a", Nonce: "n", Chain: chain, Base: "z1.default.4096.8192"}
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"chain":[]`) || !strings.Contains(string(b), `"baseChain":[`) {
		t.Fatalf("an empty base's chain: %s", b)
	}
	var old legacyHead
	if err := json.Unmarshal(b, &old); err != nil {
		t.Fatal(err)
	}
	if len(old.Chain) != 0 {
		t.Fatalf("a daemon reading chain alone sees %d deltas", len(old.Chain))
	}
	var back Head
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, h) {
		t.Fatalf("read back %+v, want %+v", back, h)
	}

	// A chain over a host's own golden (or a head naming no base) stays under chain, where every daemon reads it.
	for _, base := range []string{"", "golden-v1"} {
		lh := Head{Epoch: 1, Holder: "host-a", Nonce: "n", Chain: chain, Base: base}
		b, err := json.Marshal(lh)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "baseChain") {
			t.Fatalf("base %q: %s", base, b)
		}
		var old legacyHead
		if err := json.Unmarshal(b, &old); err != nil || len(old.Chain) != 1 {
			t.Fatalf("base %q: an older daemon reads %d deltas (%v)", base, len(old.Chain), err)
		}
		var back Head
		if err := json.Unmarshal(b, &back); err != nil || !reflect.DeepEqual(back, lh) {
			t.Fatalf("base %q: read back %+v (%v)", base, back, err)
		}
	}

	// A head written before baseChain, with its empty base's chain under chain, still reads whole.
	var early Head
	if err := json.Unmarshal([]byte(`{"epoch":1,"chain":[{"seq":1,"key":"k","digest":"d"}],"base":"z1.default.1.2"}`), &early); err != nil ||
		len(early.Chain) != 1 || early.Base != "z1.default.1.2" {
		t.Fatalf("an early head: %+v %v", early, err)
	}
}

// markBackend is memBackend that also carries the base marks a checkpoint holds (as blink-store carries a checkpoint's
// small files inside its delta, under the controller's signature, and writes each delta's into the fetched checkpoint
// in turn), and keeps heads as the bucket does, as JSON.
type markBackend struct {
	*memBackend
	mu    sync.Mutex
	marks map[string]map[string][]byte
}

func newMarkBackend() *markBackend {
	return &markBackend{memBackend: newMemBackend(), marks: map[string]map[string][]byte{}}
}

// marksIn are the base marks in dir, by name.
func marksIn(dir string) map[string][]byte {
	out := map[string][]byte{}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), BaseMarkName) {
			if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil {
				out[e.Name()] = b
			}
		}
	}
	return out
}

func (b *markBackend) MakeDelta(ctx context.Context, cur, prev, out string) (string, int64, error) {
	digest, n, err := b.memBackend.MakeDelta(ctx, cur, prev, out)
	if err != nil {
		return "", 0, err
	}
	for name, mark := range marksIn(cur) {
		if err := os.WriteFile(filepath.Join(out, name), mark, 0o600); err != nil {
			return "", 0, err
		}
		digest += "-" + strings.NewReplacer(".", "", "-", "").Replace(name+string(mark))
	}
	return digest, n, nil
}

func (b *markBackend) Put(ctx context.Context, r Ref, seq int64, digest, dir string, key Key) (string, error) {
	k, err := b.memBackend.Put(ctx, r, seq, digest, dir, key)
	if err != nil {
		return "", err
	}
	if m := marksIn(dir); len(m) > 0 {
		b.mu.Lock()
		b.marks[k] = m
		b.mu.Unlock()
	}
	return k, nil
}

func (b *markBackend) Fetch(ctx context.Context, r Ref, chain []Delta, keys []Key, base, out string) error {
	if err := b.memBackend.Fetch(ctx, r, chain, keys, base, out); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, d := range chain {
		for name, mark := range b.marks[d.Key] {
			if err := os.WriteFile(filepath.Join(out, name), mark, 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *markBackend) PutHead(ctx context.Context, r Ref, h Head, etag string) (bool, error) {
	raw, err := json.Marshal(h)
	if err != nil {
		return false, err
	}
	var stored Head
	if err := json.Unmarshal(raw, &stored); err != nil {
		return false, err
	}
	return b.memBackend.PutHead(ctx, r, stored, etag)
}

// Every upload names the base its chain is over inside the delta (MarkBase), and a fetch replays the chain only over
// that base: it refuses one built over another base than the one it was replayed over (a head that lost its base,
// with a controller naming another), and one that names none, and the mark never reaches the checkpoint it adopts.
func TestAFetchReplaysAChainOnlyOverTheBaseItWasBuiltOver(t *testing.T) {
	ctx := context.Background()
	be := newMarkBackend()
	noBase := func(Ref) (string, error) { return "", nil }
	newHost := func(id string, mark bool) (*Stored, string) {
		root := t.TempDir()
		s, err := newStoredT(t, Options{
			HostID: id, Root: root, Backend: be, Controller: &baseController{}, Manager: &cadenceManager{},
			BaseDir:   noBase,
			StartBase: func(Ref, string) (string, error) { return "z1.default.4096.8192", nil },
			KeepsBase: func(b string) bool { return strings.HasPrefix(b, EmptyBasePrefix) },
			MarkBase:  mark,
		})
		if err != nil {
			t.Fatal(err)
		}
		return s, root
	}
	a, _ := newHost("host-a", true)
	ref := Ref{Team: "acme", ID: "sb-1", Template: "default", Base: "z1.default"}
	if err := a.Checkpointed(ctx, ref, 1, 1, 1, writeCheckpoint(t, t.TempDir(), "sb-1", 1)); err != nil {
		t.Fatal(err)
	}
	if err := a.Upload(ctx, "sb-1"); err != nil {
		t.Fatal(err)
	}
	h, _, _ := be.GetHead(ctx, ref)
	if len(h.Chain) != 1 || h.Base != "z1.default.4096.8192" {
		t.Fatalf("head: %+v", h)
	}
	be.mu.Lock()
	mark := string(be.marks[h.Chain[0].Key][baseMarkOf(1, 1)])
	be.mu.Unlock()
	if mark != "z1.default.4096.8192" {
		t.Fatalf("the delta names base %q", mark)
	}

	// Another host wakes it: the chain names the base the head names, so it is replayed, and the mark is gone.
	b, bRoot := newHost("host-b", true)
	keysAt := func(epoch int64) []Key {
		k, _ := simController{}.Keys(ctx, ref, epoch)
		return k
	}
	out := filepath.Join(bRoot, "out")
	if _, err := b.Fetch(ctx, ref, 2, "nonce-b", keysAt(2), out); err != nil {
		t.Fatalf("a wake over the chain's own base: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out, "data.txt")); err != nil {
		t.Fatalf("the fetched checkpoint: %v", err)
	}
	if m := marksIn(out); len(m) != 0 {
		t.Fatalf("base marks reached the fetched checkpoint: %v", m)
	}

	// The head loses its base (written by a writer that did not keep it) and the controller names another empty base:
	// the chain is not replayed over it.
	cur, etag, _ := be.GetHead(ctx, ref)
	lost := cur
	lost.Base = ""
	if ok, err := be.PutHead(ctx, ref, lost, etag); !ok || err != nil {
		t.Fatalf("head without its base: %v %v", ok, err)
	}
	c, cRoot := newHost("host-c", true)
	other := ref
	other.Base = "z1.default.2048.8192"
	outC := filepath.Join(cRoot, "out")
	if _, err := c.Fetch(ctx, other, 3, "nonce-c", keysAt(3), outC); !errors.Is(err, ErrBaseMismatch) {
		t.Fatalf("a chain replayed over another base: %v", err)
	}
	if _, err := os.Stat(outC); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused fetch left its checkpoint: %v", err)
	}

	// A chain uploaded by a host that marks no base names none: a host that checks refuses it.
	e, _ := newHost("host-e", false)
	ref2 := Ref{Team: "acme", ID: "sb-2", Template: "default", Base: "z1.default"}
	if err := e.Checkpointed(ctx, ref2, 1, 1, 1, writeCheckpoint(t, t.TempDir(), "sb-2", 1)); err != nil {
		t.Fatal(err)
	}
	if err := e.Upload(ctx, "sb-2"); err != nil {
		t.Fatal(err)
	}
	d, dRoot := newHost("host-d", true)
	if _, err := d.Fetch(ctx, ref2, 2, "nonce-d", keysAt(2), filepath.Join(dRoot, "out")); !errors.Is(err, ErrBaseMismatch) {
		t.Fatalf("a chain naming no base: %v", err)
	}
}

// noDisk is a manager whose disk has no room for any fetch.
type noDisk struct{ cadenceManager }

func (*noDisk) ReserveDisk(int64) (func(), error) { return nil, errors.New("disk_full") }

// Only the base is checked before the head is written; the disk a fetch writes, which may free up, is reserved after the
// claim. A host with no disk for the fetch claims the head and refuses with an error that is no ErrNotAdmitted, so the
// controller fences it as any failed fetch (a resend can never start a copy the controller has placed elsewhere); one
// with room holds the disk until the adoption.
func TestAWakeReservesItsDiskAfterTheClaim(t *testing.T) {
	ctx := context.Background()
	be := newMarkBackend()
	a, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: be, Controller: &baseController{}, Manager: &cadenceManager{},
		BaseDir:   func(Ref) (string, error) { return "", nil },
		StartBase: func(Ref, string) (string, error) { return "z1.default.4096.8192", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ref := Ref{Team: "acme", ID: "sb-1", Template: "default", Base: "z1.default"}
	if err := a.Checkpointed(ctx, ref, 1, 1, 1, writeCheckpoint(t, t.TempDir(), "sb-1", 1)); err != nil {
		t.Fatal(err)
	}
	if err := a.Upload(ctx, "sb-1"); err != nil {
		t.Fatal(err)
	}
	keysAt := func(epoch int64) []Key {
		k, _ := simController{}.Keys(ctx, ref, epoch)
		return k
	}
	headIs := func(epoch int64, holder string) {
		t.Helper()
		h, _, _ := be.GetHead(ctx, ref)
		if h.Epoch != epoch || h.Holder != holder {
			t.Fatalf("head at epoch %d held by %s, want %d by %s", h.Epoch, h.Holder, epoch, holder)
		}
	}
	full, err := newStoredT(t, Options{
		HostID: "host-full", Root: t.TempDir(), Backend: be, Controller: &baseController{}, Manager: &noDisk{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = full.FetchHeld(ctx, ref, 2, "n-full", keysAt(2), filepath.Join(t.TempDir(), "out"))
	if err == nil || errors.Is(err, ErrNotAdmitted) {
		t.Fatalf("a wake with no disk for the fetch: %v, want a refusal after the claim", err)
	}
	headIs(2, "host-full")
	rm := &reserveManager{}
	ok, err := newStoredT(t, Options{
		HostID: "host-ok", Root: t.TempDir(), Backend: be, Controller: &baseController{}, Manager: rm,
		BaseDir:    func(Ref) (string, error) { return "", nil },
		FetchBytes: func(string, []Delta) int64 { return 1000 },
	})
	if err != nil {
		t.Fatal(err)
	}
	_, release, err := ok.FetchHeld(ctx, ref, 3, "n-ok", keysAt(3), filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatalf("a wake with room: %v", err)
	}
	headIs(3, "host-ok")
	if rm.now() != 1000 {
		t.Fatalf("the fetch holds %d bytes, want 1000", rm.now())
	}
	release()
	if rm.now() != 0 {
		t.Fatalf("%d bytes held after release", rm.now())
	}
}

// Every delta of a chain names the base it was built over, and a fetch checks each one: a chain whose earlier delta
// names another base, or none, is refused even when its last delta names the right one, and what was fetched goes.
func TestAFetchChecksEveryDeltasBase(t *testing.T) {
	ctx := context.Background()
	be := newMarkBackend()
	a, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: be, Controller: &baseController{}, Manager: &cadenceManager{},
		BaseDir:   func(Ref) (string, error) { return "", nil },
		StartBase: func(Ref, string) (string, error) { return "z1.default.4096.8192", nil },
		KeepsBase: func(b string) bool { return strings.HasPrefix(b, EmptyBasePrefix) },
		MarkBase:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ref := Ref{Team: "acme", ID: "sb-1", Template: "default", Base: "z1.default"}
	ck := t.TempDir()
	for gen := int64(1); gen <= 2; gen++ {
		if err := a.Checkpointed(ctx, ref, 1, gen, gen, writeCheckpoint(t, ck, "sb-1", gen)); err != nil {
			t.Fatal(err)
		}
		if err := a.Upload(ctx, "sb-1"); err != nil {
			t.Fatal(err)
		}
	}
	h, _, _ := be.GetHead(ctx, ref)
	if len(h.Chain) != 2 {
		t.Fatalf("chain: %+v", h.Chain)
	}
	be.mu.Lock()
	for i, d := range h.Chain {
		if got := string(be.marks[d.Key][baseMarkOf(d.CkGen, d.CkN)]); got != "z1.default.4096.8192" || len(be.marks[d.Key]) != 1 {
			t.Fatalf("delta %d carries marks %v, want its own naming the chain's base", i, be.marks[d.Key])
		}
	}
	be.mu.Unlock()
	keysAt := func(epoch int64) []Key {
		k, _ := simController{}.Keys(ctx, ref, epoch)
		return k
	}
	wake := func(host string, epoch int64) error {
		t.Helper()
		b, err := newStoredT(t, Options{
			HostID: host, Root: t.TempDir(), Backend: be, Controller: &baseController{}, Manager: &cadenceManager{},
			BaseDir: func(Ref) (string, error) { return "", nil }, MarkBase: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(t.TempDir(), "out")
		_, err = b.Fetch(ctx, ref, epoch, "n-"+host, keysAt(epoch), out)
		if err != nil {
			if _, serr := os.Stat(out); !errors.Is(serr, os.ErrNotExist) {
				t.Fatalf("a refused fetch left its checkpoint: %v", serr)
			}
		}
		return err
	}
	if err := wake("host-b", 2); err != nil {
		t.Fatalf("every delta over the chain's base: %v", err)
	}
	// The first delta names another base: refused, though the last names the right one.
	first := h.Chain[0]
	be.mu.Lock()
	be.marks[first.Key] = map[string][]byte{baseMarkOf(first.CkGen, first.CkN): []byte("z1.default.2048.8192")}
	be.mu.Unlock()
	if err := wake("host-c", 3); !errors.Is(err, ErrBaseMismatch) {
		t.Fatalf("an earlier delta over another base: %v, want ErrBaseMismatch", err)
	}
	// It names none.
	be.mu.Lock()
	delete(be.marks, first.Key)
	be.mu.Unlock()
	if err := wake("host-d", 4); !errors.Is(err, ErrBaseMismatch) {
		t.Fatalf("an earlier delta naming no base: %v, want ErrBaseMismatch", err)
	}
	// A head whose two deltas name the same checkpoint would read the second's mark for both: refused.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, baseMarkOf(2, 2)), []byte("z1.default.4096.8192"), 0o600); err != nil {
		t.Fatal(err)
	}
	dup := []Delta{{Seq: 1, CkGen: 2, CkN: 2}, {Seq: 2, CkGen: 2, CkN: 2}}
	if err := checkBaseMarks(dir, "z1.default.4096.8192", dup); !errors.Is(err, ErrBaseMismatch) {
		t.Fatalf("two deltas naming one checkpoint: %v, want ErrBaseMismatch", err)
	}
}
