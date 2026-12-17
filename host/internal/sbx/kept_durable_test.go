package sbx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// fakeKeptStore records what a host asks of the store, and fetches from a folder as the store would build it.
type fakeKeptStore struct {
	mu      sync.Mutex
	kept    []string
	dropped []string
	// forgot is each ForgetKeys, as team/id.
	forgot  []string
	fetches int
	// from is the checkpoint a fetch builds (a staged upload); fetchErr refuses every fetch.
	from     string
	fetchErr error
}

func (f *fakeKeptStore) Kept(meta KeptMetadata) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kept = append(f.kept, meta.ID)
}

func (f *fakeKeptStore) Dropped(_, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropped = append(f.dropped, id)
}

func (f *fakeKeptStore) ForgetKeys(team, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgot = append(f.forgot, team+"/"+id)
}

func (f *fakeKeptStore) forgotten() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.forgot...)
}

func (f *fakeKeptStore) Fetch(ctx context.Context, src StoredKept, out string) (func(), int64, error) {
	release, err := f.fetch(ctx, src, out)
	return release, fakeStoredBytes, err
}

// fakeStoredBytes is the size of the fake store's chain (not the copy's own).
const fakeStoredBytes = 4321

func (f *fakeKeptStore) fetch(_ context.Context, _ StoredKept, out string) (func(), error) {
	f.mu.Lock()
	f.fetches++
	from, err := f.from, f.fetchErr
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(from)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if err := copyRegularFile(filepath.Join(from, e.Name()), filepath.Join(out, e.Name()), false); err != nil {
			return nil, err
		}
	}
	return func() {}, nil
}

func (f *fakeKeptStore) counts() (kept, dropped, fetches int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.kept), len(f.dropped), f.fetches
}

// P1-1: a kept checkpoint carries only the slot's network policy, so a keep of a sandbox with an egress policy (an
// allow-list, secret rules, AI access off, or one required and not in place) is refused rather than restored open.
func TestKeepRefusesAnEgressPolicyItCannotCarry(t *testing.T) {
	m, _, _ := newKeptTest(t, false)
	ctx := context.Background()
	parent := keptParent(t, m, CreateOptions{AllowVPC: true})
	s, err := m.get(me, parent.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.secretPolicyRequired = true
	s.mu.Unlock()
	if _, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", true, 0); !errors.Is(err, ErrKeepPolicy) {
		t.Fatalf("keep of a sandbox with an egress policy: %v", err)
	}
	rec := httptest.NewRecorder()
	failCtx(rec, ctx, ErrKeepPolicy)
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "keep_copies_secrets") {
		t.Fatalf("answer: %d %s", rec.Code, rec.Body.String())
	}
	if len(m.ListKept("")) != 0 {
		t.Fatal("a refused keep left a kept checkpoint")
	}
	// IP rules on the slot are a policy a kept checkpoint does not carry either.
	s.mu.Lock()
	s.secretPolicyRequired = false
	s.ipRules = IPRules{Deny: []string{"203.0.113.0/24"}}
	s.mu.Unlock()
	if _, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", true, 0); !errors.Is(err, ErrKeepPolicy) {
		t.Fatalf("keep of a sandbox with IP rules: %v", err)
	}
	// The slot's own policy travels with the copy and is the child's.
	s.mu.Lock()
	s.ipRules = IPRules{}
	s.mu.Unlock()
	meta, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", true, 0)
	if err != nil || !meta.AllowVPC {
		t.Fatalf("keep: %+v, %v", meta, err)
	}
	child, _, err := m.createFromKept(ctx, me, testKeptID, CheckpointCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := m.get(me, child.ID)
	if err != nil || !c.allowVPC || !c.clone.(*keptTestClone).vpc {
		t.Fatalf("the child lost the slot's policy: %v", err)
	}
}

// P1-2: a kept checkpoint restores without its template's golden (a team template's, evicted): its own shape, base and
// VMM decide, and its sandbox is counted at its shape from the reserve to the release, on every failure path too.
func TestKeptRestoresWithoutItsTemplatesGolden(t *testing.T) {
	m, rt, opts := newKeptTest(t, false)
	ctx := context.Background()
	parent := keptParent(t, m, CreateOptions{})
	if _, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", false, 0); err != nil {
		t.Fatal(err)
	}
	evicted := opts
	evicted.Sizes = map[string]Size{}
	other := New(rt, evicted, "h1")
	other.Recover()
	if other.sizeOf("t2") != (Size{}) {
		t.Fatal("the template is still sized")
	}
	rt.restoreErr = errors.New("restore failed")
	if _, _, err := other.createFromKept(ctx, me, testKeptID, CheckpointCreateOptions{}); err == nil {
		t.Fatal("a failed restore succeeded")
	}
	if other.Memory().CommittedMiB != 0 || other.Stats().Arriving != 0 {
		t.Fatalf("a failed restore leaked capacity: %+v %+v", other.Memory(), other.Stats())
	}
	rt.restoreErr = nil
	child, _, err := other.createFromKept(ctx, me, testKeptID, CheckpointCreateOptions{})
	if err != nil {
		t.Fatalf("restore without the golden: %v", err)
	}
	if res, err := other.Exec(ctx, me, child.ID, "read value"); err != nil || res.Output != "original" {
		t.Fatalf("read value = %+v, %v", res, err)
	}
	if got, want := other.Memory().CommittedMiB, 1+1/100+16; got != want {
		t.Fatalf("committed %d MiB, want the checkpoint's shape's %d", got, want)
	}
	if err := other.Destroy(me, child.ID); err != nil {
		t.Fatal(err)
	}
	if other.Memory().CommittedMiB != 0 || other.Stats().Live != 0 {
		t.Fatalf("the release did not match the reserve: %+v %+v", other.Memory(), other.Stats())
	}
}

// P1-3: a sandbox woken from its local checkpoint runs on this daemon's VMM, whatever wrote that checkpoint (an older
// Firecracker before an upgrade): the kept checkpoint taken from it after is stamped with the VMM that wrote it, and a
// host of that VMM restores it. A fork child, started by this daemon's VMM, is stamped with it too.
func TestAKeptCheckpointIsStampedWithTheVMMThatWroteIt(t *testing.T) {
	m, _, _ := newKeptTest(t, false)
	ctx := context.Background()
	parent := keptParent(t, m, CreateOptions{})
	moveSandboxToLocal(t, ctx, m, me, parent.ID)
	const upgraded = "vmm-v2/guest-v1"
	m.o.CheckpointVMM = upgraded
	fork, err := m.Fork(ctx, me, parent.ID, ForkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if f, err := m.get(me, fork.ID); err != nil || f.checkpointVMM != upgraded {
		t.Fatalf("fork child stamped %q, %v", f.checkpointVMM, err)
	}
	if _, err := m.Exec(ctx, me, parent.ID, "write value=after-upgrade"); err != nil {
		t.Fatal(err)
	}
	meta, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if meta.VMM != upgraded {
		t.Fatalf("stamped %q, want the VMM that ran the sandbox, %q", meta.VMM, upgraded)
	}
	if _, _, err := m.createFromKept(ctx, me, testKeptID, CheckpointCreateOptions{}); err != nil {
		t.Fatalf("restore on the VMM that wrote it: %v", err)
	}
}

// P1-5: on a host whose kept copies hold a shared disk budget, each copy books its exact bytes before it is made, a keep
// the budget cannot hold is refused, a restart books exactly what it booked again, and a delete gives back exactly
// that.
func TestJailedKeptCopiesBookExactlyWhatTheyGiveBack(t *testing.T) {
	m, rt, opts := newKeptTest(t, true)
	ctx := context.Background()
	const budget = int64(64 << 20)
	rt.disk = &testKeptBudget{left: budget}
	parent := keptParent(t, m, CreateOptions{})
	meta, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	left, taken := rt.disk.state()
	if taken <= 0 || taken != meta.BookedBytes || left != budget-taken {
		t.Fatalf("booked %d of %d (left %d), recorded %d", taken, budget, left, meta.BookedBytes)
	}
	rt.disk.mu.Lock()
	rt.disk.left = taken - 1
	rt.disk.mu.Unlock()
	if _, _, err := m.Keep(ctx, me, parent.ID, "h1-k0000000000000002", "second", false, 0); !errors.Is(err, ErrKeptFull) {
		t.Fatalf("a keep past the budget: %v", err)
	}
	if l, tk := rt.disk.state(); l != taken-1 || tk != taken || len(m.ListKept("")) != 1 {
		t.Fatalf("a refused keep changed the budget: left %d taken %d", l, tk)
	}
	// A restart: the budget starts again, and the copy books what it booked.
	rt.disk = &testKeptBudget{left: budget}
	restarted := New(rt, opts, "h1")
	restarted.Recover()
	if l, tk := rt.disk.state(); tk != taken || l != budget-taken {
		t.Fatalf("after a restart: left %d, taken %d, want %d taken", l, tk, taken)
	}
	if err := restarted.DeleteKept(me.Team, testKeptID); err != nil {
		t.Fatal(err)
	}
	if l, tk := rt.disk.state(); tk != 0 || l != budget {
		t.Fatalf("after the delete: left %d, taken %d", l, tk)
	}
}

// P1-6: a restart removes a kept copy only on proof it is none. One whose metadata cannot be read (an I/O error) stays
// with its files, out of every sweep and unlisted, and the next restart that reads it serves it again.
func TestARestartKeepsKeptCopiesItCannotRead(t *testing.T) {
	for _, jailed := range []bool{false, true} {
		t.Run(map[bool]string{false: "unjailed", true: "jailed"}[jailed], func(t *testing.T) {
			m, rt, opts := newKeptTest(t, jailed)
			ctx := context.Background()
			parent := keptParent(t, m, CreateOptions{})
			meta, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", false, 0)
			if err != nil {
				t.Fatal(err)
			}
			orig := readKeptMeta
			t.Cleanup(func() { readKeptMeta = orig })
			readKeptMeta = func(path string) ([]byte, error) {
				if strings.Contains(path, testKeptID) {
					return nil, &os.PathError{Op: "read", Path: path, Err: syscall.EIO}
				}
				return orig(path)
			}
			unread := New(rt, opts, "h1")
			unread.Recover()
			if len(unread.ListKept("")) != 0 {
				t.Fatal("an unreadable copy was served")
			}
			files := filepath.Join(rt.root, keptDirName, testKeptID, "mem")
			if jailed {
				files = filepath.Join(rt.root, ".test-domain", testKeptID, "mem")
				if _, err := os.Stat(filepath.Join(rt.root, keptMetaDir, testKeptID+".json")); err != nil {
					t.Fatalf("its metadata went: %v", err)
				}
			}
			if _, err := os.Stat(files); err != nil {
				t.Fatalf("a transient read error removed the copy: %v", err)
			}
			if !unread.referencesNamedCheckpoint(me.Team, testKeptID, namedCheckpointName, "") {
				t.Fatal("an unreadable copy is not kept from the sweeps")
			}
			if err := unread.adoptFetchedKept(t.TempDir(), meta); !errors.Is(err, ErrIDTaken) {
				t.Fatalf("a cache over an unreadable copy: %v", err)
			}
			readKeptMeta = orig
			again := New(rt, opts, "h1")
			again.Recover()
			if e := again.findKept(testKeptID); e == nil || e.src.Metadata.ID != meta.ID {
				t.Fatalf("the copy was not served once readable: %+v", again.ListKept(""))
			}
			if _, _, err := again.createFromKept(ctx, me, testKeptID, CheckpointCreateOptions{}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// P1-7: a keep that fails after its copy was made removes it and gives back what it booked; when that removal fails
// too, the copy stays under an entry only a delete sees, and the delete answers an error until its files are gone.
func TestAFailedKeepLeavesNothingChargedAndItsDeleteIsHonest(t *testing.T) {
	m, rt, _ := newKeptTest(t, true)
	ctx := context.Background()
	const budget = int64(64 << 20)
	rt.disk = &testKeptBudget{left: budget}
	parent := keptParent(t, m, CreateOptions{})
	origReplace, origRemove := replaceSynced, removeJailedKept
	t.Cleanup(func() { replaceSynced, removeJailedKept = origReplace, origRemove })
	replaceSynced = func(path string, b []byte) error {
		if strings.Contains(path, keptMetaDir) {
			return errors.New("metadata write failed")
		}
		return origReplace(path, b)
	}
	// The cleanup works: nothing stays.
	if _, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", false, 0); err == nil {
		t.Fatal("a keep whose metadata write failed succeeded")
	}
	if l, tk := rt.disk.state(); l != budget || tk != 0 {
		t.Fatalf("a cleaned-up keep left %d booked", tk)
	}
	if _, ok := rt.findNamedCheckpoint(me.Team, testKeptID); ok {
		t.Fatal("a cleaned-up keep left its files")
	}
	// The cleanup fails: the files and their booking stay, and only a delete that removes them is answered.
	removeFails := true
	removeJailedKept = func(l *vm.Local) error {
		if removeFails {
			return errors.New("remove failed")
		}
		return origRemove(l)
	}
	if _, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", false, 0); err == nil {
		t.Fatal("a failed keep succeeded")
	}
	_, booked := rt.disk.state()
	if booked == 0 || len(m.ListKept("")) != 0 {
		t.Fatalf("booked %d, listed %+v", booked, m.ListKept(""))
	}
	if err := m.DeleteKept(me.Team, testKeptID); err == nil {
		t.Fatal("a delete answered while the files could not be removed")
	}
	if _, tk := rt.disk.state(); tk != booked {
		t.Fatalf("a failed delete gave back its booking: %d", tk)
	}
	removeFails = false
	if err := m.DeleteKept(me.Team, testKeptID); err != nil {
		t.Fatal(err)
	}
	if l, tk := rt.disk.state(); l != budget || tk != 0 {
		t.Fatalf("after the delete: left %d, taken %d", l, tk)
	}
	if _, ok := rt.findNamedCheckpoint(me.Team, testKeptID); ok {
		t.Fatal("the delete left the files")
	}
	if err := m.DeleteKept(me.Team, testKeptID); err != nil {
		t.Fatalf("a second delete: %v", err)
	}
}

// A kept checkpoint's local copy is pinned until the store holds it; then it is a cache: its template's eviction drops
// it (and tells the store's state), never a copy that is the only one. Its stored mark survives a restart.
func TestKeptCacheDropsOnlyStoredCopies(t *testing.T) {
	m, rt, opts := newKeptTest(t, false)
	ks := &fakeKeptStore{}
	m.SetKeptStore(ks)
	ctx := context.Background()
	parent := keptParent(t, m, CreateOptions{})
	const pinned = "h1-k0000000000000002"
	for _, id := range []string{testKeptID, pinned} {
		if _, _, err := m.Keep(ctx, me, parent.ID, id, "named", false, 0); err != nil {
			t.Fatal(err)
		}
	}
	if kept, _, _ := ks.counts(); kept != 2 {
		t.Fatalf("the store heard of %d keeps", kept)
	}
	if got := m.UnstoredKept(); len(got) != 2 {
		t.Fatalf("unstored: %+v", got)
	}
	if !m.MarkKeptStored(me.Team, testKeptID, 777) || m.MarkKeptStored("other", pinned, 777) {
		t.Fatal("stored marks")
	}
	restarted := New(rt, opts, "h1")
	restarted.SetKeptStore(ks)
	restarted.Recover()
	if got := restarted.UnstoredKept(); len(got) != 1 || got[0].ID != pinned {
		t.Fatalf("unstored after a restart: %+v", got)
	}
	if n := restarted.dropStoredKeptOf("t2"); n != 1 {
		t.Fatalf("dropped %d", n)
	}
	if _, _, err := restarted.createFromKept(ctx, me, testKeptID, CheckpointCreateOptions{}); !errors.Is(err, ErrKeptNotFound) {
		t.Fatalf("restore of a dropped cache: %v", err)
	}
	if _, _, err := restarted.createFromKept(ctx, me, pinned, CheckpointCreateOptions{}); err != nil {
		t.Fatalf("the pinned copy: %v", err)
	}
	if _, dropped, _ := ks.counts(); dropped != 1 {
		t.Fatalf("the store heard of %d drops", dropped)
	}
	inv := restarted.KeptInventory()
	if len(inv.Kept) != 1 || inv.Kept[0].ID != pinned || inv.Kept[0].Stored {
		t.Fatalf("inventory: %+v", inv)
	}
}

// storedSource keeps a checkpoint on one host and stages it as its upload carries it, for a restore on another.
func storedSource(t *testing.T, jailed bool) (KeptMetadata, string) {
	t.Helper()
	src, _, _ := newKeptTest(t, jailed)
	parent := keptParent(t, src, CreateOptions{Workdir: "/work"})
	if _, _, err := src.Keep(context.Background(), me, parent.ID, testKeptID, "named", false, 0); err != nil {
		t.Fatal(err)
	}
	meta, dir, cleanup, err := src.KeptUploadDir(testKeptID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	if _, err := os.Stat(filepath.Join(dir, scratchName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the upload carries the scratch mark: %v", err)
	}
	var carried KeptMetadata
	body, err := os.ReadFile(filepath.Join(dir, keptMetaName))
	if err != nil || json.Unmarshal(body, &carried) != nil || carried.ID != testKeptID || carried.Stored || carried.BookedBytes != 0 {
		t.Fatalf("the upload's metadata: %s, %v", body, err)
	}
	return meta, dir
}

func fromStoredOf(meta KeptMetadata) StoredKept {
	return StoredKept{KeptID: meta.ID, Template: meta.Template, Base: meta.Base, Epoch: 1, VMM: meta.VMM, StoredFormat: meta.StoredFormat}
}

// A kept checkpoint restores on any host from the store: its chain is fetched once into scratch, becomes that host's
// cache (stored, so it may go), and the sandbox restores from it; the next restore uses the cache. A checkpoint of
// another VMM, format or template base is refused before anything is fetched, and the store's own refusals reach the
// controller as they are.
func TestCreateFromStoredFetchesOnceAndKeepsACache(t *testing.T) {
	for _, jailed := range []bool{false, true} {
		t.Run(map[bool]string{false: "unjailed", true: "jailed"}[jailed], func(t *testing.T) {
			meta, staged := storedSource(t, jailed)
			ctx := context.Background()
			rt := &keptTestRuntime{forkTestRuntime: newForkTestRuntime(t), jailed: jailed}
			_, _, opts := newKeptTest(t, jailed)
			dst := New(rt, opts, "h2")
			ks := &fakeKeptStore{from: staged}
			dst.SetKeptStore(ks)
			owner := Owner{Team: me.Team, Session: "restorer"}
			src := fromStoredOf(meta)
			for _, bad := range []func(*StoredKept){
				func(s *StoredKept) { s.StoredFormat = 2 },
				func(s *StoredKept) { s.Base = "z1.t2-v0.1.1" },
			} {
				other := src
				bad(&other)
				if _, _, err := dst.createFromStored(ctx, owner, other, CheckpointCreateOptions{}); !errors.Is(err, ErrKeptIncompatible) {
					t.Fatalf("an incompatible restore: %v", err)
				}
			}
			if _, _, fetches := ks.counts(); fetches != 0 {
				t.Fatalf("incompatible restores fetched %d times", fetches)
			}
			if _, _, err := dst.createFromStored(ctx, Owner{Team: "other", Session: "x"}, src, CheckpointCreateOptions{}); !errors.Is(err, ErrKeptIncompatible) {
				t.Fatalf("another team's restore: %v", err)
			}
			first, _, err := dst.createFromStored(ctx, owner, src, CheckpointCreateOptions{CreateOptions: CreateOptions{ID: "h2-0000000000000001"}})
			if err != nil {
				t.Fatal(err)
			}
			if first.KeptFrom != testKeptID || !strings.HasPrefix(first.ID, "h2-") {
				t.Fatalf("created %+v", first)
			}
			if res, err := dst.Exec(ctx, owner, first.ID, "read value"); err != nil || res.Output != "original" {
				t.Fatalf("read value = %+v, %v", res, err)
			}
			s, err := dst.get(owner, first.ID)
			if err != nil || s.workdir != "/work" {
				t.Fatalf("the child's workdir: %v", err)
			}
			inv := dst.KeptInventory()
			if len(inv.Kept) != 1 || inv.Kept[0].ID != testKeptID || !inv.Kept[0].Stored {
				t.Fatalf("the cache: %+v", inv)
			}
			if _, _, err := dst.createFromStored(ctx, owner, src, CheckpointCreateOptions{}); err != nil {
				t.Fatal(err)
			}
			if _, _, fetches := ks.counts(); fetches != 2 { // the other team's fetch, and the first restore's
				t.Fatalf("fetched %d times", fetches)
			}
			// A cache that is not intact is none: fromKept answers kept_not_found, and fromStored fetches it again.
			cache := filepath.Join(rt.root, keptDirName, testKeptID, "mem")
			if jailed {
				cache = filepath.Join(rt.root, ".test-domain", testKeptID, "mem")
			}
			if err := os.Remove(cache); err != nil {
				t.Fatal(err)
			}
			if _, _, err := dst.createFromKept(ctx, owner, testKeptID, CheckpointCreateOptions{}); !errors.Is(err, ErrKeptNotFound) {
				t.Fatalf("a restore from a cache that is not intact: %v", err)
			}
			if _, _, err := dst.createFromStored(ctx, owner, src, CheckpointCreateOptions{}); err != nil {
				t.Fatalf("a restore from the store over a cache that is not intact: %v", err)
			}
			if _, _, fetches := ks.counts(); fetches != 3 {
				t.Fatalf("fetched %d times", fetches)
			}
			if n := dst.dropStoredKeptOf(meta.Template); n != 1 {
				t.Fatalf("dropped %d caches", n)
			}
			ks.mu.Lock()
			ks.fetchErr = fmt.Errorf("%w: the bucket timed out", ErrStoredUnavailable)
			ks.mu.Unlock()
			_, _, err = dst.createFromStored(ctx, owner, src, CheckpointCreateOptions{})
			if !errors.Is(err, ErrStoredUnavailable) {
				t.Fatalf("an unreachable store: %v", err)
			}
			rec := httptest.NewRecorder()
			failCtx(rec, ctx, err)
			if rec.Code != 503 || !strings.Contains(rec.Body.String(), "stored_unavailable") {
				t.Fatalf("answer: %d %s", rec.Code, rec.Body.String())
			}
			if len(dst.ListKept("")) != 0 {
				t.Fatalf("a failed fetch left a cache: %+v", dst.ListKept(""))
			}
			if entries, _ := os.ReadDir(filepath.Join(rt.root, keptStageDir)); len(entries) != 0 {
				t.Fatalf("scratch left behind: %d", len(entries))
			}
			if jailed {
				// No room for the restore's copy on this host: disk_full, and the controller tries the next host.
				ks.mu.Lock()
				ks.fetchErr = nil
				ks.mu.Unlock()
				rt.disk = &testKeptBudget{}
				if _, _, err := dst.createFromStored(ctx, owner, src, CheckpointCreateOptions{}); !errors.Is(err, ErrDiskFull) {
					t.Fatalf("a restore with no room for its copy: %v", err)
				}
			}
		})
	}
}

// A kept checkpoint's ID is the controller's, sandbox-style: any host's prefix, "-k" and 16 hex digits, never a
// sandbox's ID and never a path.
func TestKeptIDsAreTheControllers(t *testing.T) {
	for id, want := range map[string]bool{
		"h1-k0000000000000001":                         true,
		"other-host_2-kabcdef0123456789":               true,
		"h1-0000000000000001":                          false,
		"kh1-0000000000000001":                         false,
		"h1-k000000000000001":                          false,
		"h1-kABCDEF0123456789":                         false,
		"../h1-k0000000000000001":                      false,
		"-k0000000000000001":                           false,
		"h1/x-k0000000000000001":                       false,
		strings.Repeat("a", 63) + "-k0000000000000001": false,
	} {
		if IsKeptID(id) != want {
			t.Errorf("IsKeptID(%q) = %v", id, !want)
		}
	}
}

// A carried create's fromStored is {keptId, template, base, epoch: 1, vmm, storedFormat}: the restoring host reads the
// chain from the head. No head answers kept_not_found (404), an unreadable store stored_unavailable (503), another
// epoch is refused, and only the controller may ask.
func TestFromStoredCreatesReadTheHead(t *testing.T) {
	meta, staged := storedSource(t, false)
	rt := &keptTestRuntime{forkTestRuntime: newForkTestRuntime(t)}
	_, _, opts := newKeptTest(t, false)
	dst := New(rt, opts, "h2")
	ks := &fakeKeptStore{from: staged, fetchErr: fmt.Errorf("%w: the store has no head for it", ErrKeptNotFound)}
	dst.SetKeptStore(ks)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := (&Server{M: dst, Tokens: v}).Handler()
	call := func(body string, carried bool, want int, code string) string {
		t.Helper()
		grant := signToken(priv, Claims{Team: me.Team, Session: me.Session, Scope: "sandbox:v2", Exp: time.Now().Add(time.Minute).Unix(),
			Carried: carried, Scopes: []string{"create"}, TokenKid: "k1", Sandboxes: &SandboxScope{Kind: "*"}})
		req := httptest.NewRequest("POST", "/v1/sandboxes", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+grant)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		got := rec.Body.String()
		if rec.Code != want || !strings.Contains(got, code) {
			t.Fatalf("%s: %d %s, want %d %q", body, rec.Code, got, want, code)
		}
		return got
	}
	from := func(epoch int) string {
		return fmt.Sprintf(`{"id":"h2-0000000000000100","ttlSeconds":60,"fromStored":{"keptId":%q,"template":%q,"base":%q,"epoch":%d,"vmm":%q,"storedFormat":%d}}`,
			meta.ID, meta.Template, meta.Base, epoch, meta.VMM, meta.StoredFormat)
	}
	call(from(1), false, 403, "kept_controller_only")
	call(from(1), true, 404, "kept_not_found")
	call(from(2), true, 400, "")
	ks.mu.Lock()
	ks.fetchErr = fmt.Errorf("%w: the head could not be read", ErrStoredUnavailable)
	ks.mu.Unlock()
	call(from(1), true, 503, "stored_unavailable")
	del := func() {
		t.Helper()
		grant := signToken(priv, Claims{Team: me.Team, Session: me.Session, Scope: "sandbox:v2", Exp: time.Now().Add(time.Minute).Unix(),
			Carried: true, Scopes: []string{"lifecycle"}, TokenKid: "k1", Sandboxes: &SandboxScope{Kind: "*"}})
		req := httptest.NewRequest("DELETE", "/v1/kept/"+testKeptID, nil)
		req.Header.Set("Authorization", "Bearer "+grant)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != 204 {
			t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
		}
	}
	// A restore that made no copy leaves only the keys it was sent: the checkpoint's delete here forgets them, and drops
	// nothing.
	del()
	if forgot := ks.forgotten(); len(forgot) != 1 || forgot[0] != me.Team+"/"+testKeptID {
		t.Fatalf("keys forgotten after a restore that made no copy: %v", forgot)
	}
	if _, dropped, _ := ks.counts(); dropped != 0 {
		t.Fatalf("the store heard of %d drops with no copy here", dropped)
	}
	ks.mu.Lock()
	ks.fetchErr = nil
	ks.mu.Unlock()
	got := call(from(1), true, 201, `"keptFrom":"`+testKeptID+`"`)
	if !strings.Contains(got, `"id":"h2-0000000000000100"`) {
		t.Fatalf("create: %s", got)
	}
	if inv := dst.KeptInventory(); len(inv.Kept) != 1 || !inv.Kept[0].Stored || !inv.Kept[0].Cache || inv.Kept[0].StoredBytes != fakeStoredBytes {
		t.Fatalf("the cache: %+v", inv)
	}
	// A delete reaches the cache on whichever host holds it: gone at once, and again (it is retried).
	del()
	del()
	if inv := dst.KeptInventory(); len(inv.Kept) != 0 {
		t.Fatalf("after the delete: %+v", inv)
	}
	if _, dropped, _ := ks.counts(); dropped != 1 {
		t.Fatalf("the store heard of %d drops", dropped)
	}
	// Each delete that left no copy here ended the team's keys: the one that dropped the cache, and its repeat.
	if forgot := ks.forgotten(); len(forgot) != 3 || forgot[1] != me.Team+"/"+testKeptID || forgot[2] != forgot[1] {
		t.Fatalf("keys forgotten: %v", forgot)
	}
}

// Identity: a keep takes only its own host's exact kept-ID form, "<host id>-k<16 lowercase hex>", never a prefix
// match: another host's kept ID is refused, and on a host named h1-k2 a sandbox ID is no kept ID.
func TestAKeepTakesOnlyItsHostsExactKeptID(t *testing.T) {
	rt := &keptTestRuntime{forkTestRuntime: newForkTestRuntime(t)}
	_, _, opts := newKeptTest(t, false)
	m := New(rt, opts, "h1-k2")
	ctx := context.Background()
	parent := keptParent(t, m, CreateOptions{})
	if IsKeptID(parent.ID) {
		t.Fatalf("sandbox %s reads as a kept ID", parent.ID)
	}
	for _, id := range []string{"h1-k0000000000000001", "h2-k0000000000000001", "h1-k2-k000000000000001", "h1-k2-kABCDEF0123456789", parent.ID} {
		if _, _, err := m.Keep(ctx, me, parent.ID, id, "named", false, 0); !errors.Is(err, ErrBadID) {
			t.Fatalf("keep as %s: %v", id, err)
		}
	}
	if _, _, err := m.Keep(ctx, me, parent.ID, "h1-k2-k0000000000000001", "named", false, 0); err != nil {
		t.Fatal(err)
	}
}

// Keep: the controller read the sandbox's network under its lock at netOp; a network change the host applied above it
// refuses the keep with 409 network_changed, and a keep at or above it answers the network the copy was frozen with.
func TestAKeepIsFencedByTheNetworkLockAndAnswersItsNetwork(t *testing.T) {
	m, _, _ := newKeptTest(t, false)
	ctx := context.Background()
	parent := keptParent(t, m, CreateOptions{})
	if err := m.SetNetworkOp(me, parent.ID, false, true, nil, 7); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", false, 6); !errors.Is(err, ErrNetworkChanged) {
		t.Fatalf("a keep under an older lock: %v", err)
	}
	rec := httptest.NewRecorder()
	failCtx(rec, ctx, ErrNetworkChanged)
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), `"code":"network_changed"`) {
		t.Fatalf("answer: %d %s", rec.Code, rec.Body.String())
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	grant := signToken(priv, Claims{Team: me.Team, Session: me.Session, Scope: "sandbox:v2", Exp: time.Now().Add(time.Minute).Unix(),
		Carried: true, Scopes: []string{"fork"}, TokenKid: "k1", Sandboxes: &SandboxScope{Kind: "*"}})
	keep := func(netOp int) (int, string) {
		req := httptest.NewRequest("POST", "/v1/sandboxes/"+parent.ID+"/keep",
			strings.NewReader(fmt.Sprintf(`{"id":%q,"name":"named","netOp":%d}`, testKeptID, netOp)))
		req.Header.Set("Authorization", "Bearer "+grant)
		rec := httptest.NewRecorder()
		(&Server{M: m, Tokens: v}).Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	if code, body := keep(6); code != 409 || !strings.Contains(body, "network_changed") {
		t.Fatalf("keep under an older lock: %d %s", code, body)
	}
	code, body := keep(7)
	if code != 202 || !strings.Contains(body, `"network":{"allowVpc":true,"mode":"open"}`) || !strings.Contains(body, `"storedFormat":1`) {
		t.Fatalf("keep: %d %s", code, body)
	}
}

// Keep: a kept checkpoint gets exactly one word. One given up (kept-unstorable) is marked once, on disk, and is no
// longer one to store: no restart uploads it again and no drain reports it lost.
func TestAKeptCheckpointIsGivenUpOnce(t *testing.T) {
	m, rt, opts := newKeptTest(t, false)
	ctx := context.Background()
	parent := keptParent(t, m, CreateOptions{})
	if _, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", false, 0); err != nil {
		t.Fatal(err)
	}
	if !m.MarkKeptUnstorable(me.Team, testKeptID, "no_keys") || m.MarkKeptUnstorable(me.Team, testKeptID, "no_keys") {
		t.Fatal("given up more than once")
	}
	if got := m.UnstoredKept(); len(got) != 0 {
		t.Fatalf("still to store: %+v", got)
	}
	restarted := New(rt, opts, "h1")
	restarted.Recover()
	if got := restarted.UnstoredKept(); len(got) != 0 || restarted.MarkKeptUnstorable(me.Team, testKeptID, "no_keys") {
		t.Fatalf("after a restart: %+v", got)
	}
	inv := restarted.KeptInventory()
	if len(inv.Kept) != 1 || inv.Kept[0].Stored {
		t.Fatalf("inventory: %+v", inv)
	}
	// It goes with the host all the same: a drain reports it lost without waiting for it.
	if here := restarted.KeptOnlyHere(); len(here) != 1 || !restarted.KeptGivenUp(testKeptID) {
		t.Fatalf("only here: %+v", here)
	}
}

// P2-3: a restart that removes a copy the store does not hold (a file every checkpoint has is gone) reports it lost,
// once; a removed copy the store holds is no loss.
func TestARestartReportsTheUnstoredCopiesItRemovesLost(t *testing.T) {
	m, rt, opts := newKeptTest(t, false)
	ctx := context.Background()
	parent := keptParent(t, m, CreateOptions{})
	const stored = "h1-k0000000000000002"
	for _, id := range []string{testKeptID, stored} {
		if _, _, err := m.Keep(ctx, me, parent.ID, id, "named", false, 0); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(rt.root, keptDirName, id, "mem")); err != nil {
			t.Fatal(err)
		}
	}
	if !m.MarkKeptUnstorable(me.Team, testKeptID, "no_keys") || !m.MarkKeptStored(me.Team, stored, 9) {
		t.Fatal("marks")
	}
	restarted := New(rt, opts, "h1")
	restarted.Recover()
	if lost := restarted.TakeLostKept(); len(lost) != 1 || lost[0].ID != testKeptID || lost[0].Team != me.Team {
		t.Fatalf("lost: %+v", lost)
	}
	if lost := restarted.TakeLostKept(); len(lost) != 0 {
		t.Fatalf("lost again: %+v", lost)
	}
	if len(restarted.ListKept("")) != 0 {
		t.Fatalf("listed: %+v", restarted.ListKept(""))
	}
}

// Inventory and billing: each copy reports its own size (never billed), whether its chain is stored, and the chain's
// size in the store once it is (what billing counts); a restore's copy is marked cache. The source copy's stored size
// survives a restart.
func TestTheInventoryCarriesStoredBytesAndCaches(t *testing.T) {
	m, rt, opts := newKeptTest(t, false)
	ctx := context.Background()
	parent := keptParent(t, m, CreateOptions{})
	_, local, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	wire := func(mgr *Manager) string {
		b, err := json.Marshal(control.Msg{Type: "state", KeptInventory: mgr.KeptInventory()})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := wire(m); !strings.Contains(got, `"stored":false`) || strings.Contains(got, "storedBytes") || strings.Contains(got, "cache") {
		t.Fatalf("before it is stored: %s", got)
	}
	const chain = 777
	if !m.MarkKeptStored(me.Team, testKeptID, chain) {
		t.Fatal("not marked")
	}
	restarted := New(rt, opts, "h1")
	restarted.Recover()
	got := wire(restarted)
	if !strings.Contains(got, fmt.Sprintf(`"bytes":%d,"stored":true,"storedBytes":%d}`, local, chain)) || strings.Contains(got, "cache") {
		t.Fatalf("stored: %s", got)
	}
}

// P2-1: a kept copy restores wherever a wake of a sandbox's checkpoint would run it: a host whose VMM or guest-agent
// build changed since (another build mark) restores it from its local copy and from the store, and stamps the restored
// sandbox with its own build; the copy keeps the build that wrote it as a record.
func TestAKeptCopyRestoresOnAnotherBuild(t *testing.T) {
	m, rt, opts := newKeptTest(t, false)
	ctx := context.Background()
	parent := keptParent(t, m, CreateOptions{})
	meta, _, err := m.Keep(ctx, me, parent.ID, testKeptID, "named", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	const rolled = "vmm-v2/guest-v9"
	if meta.VMM == rolled {
		t.Fatal("the copy was kept under the new build")
	}
	next := opts
	next.CheckpointVMM = rolled
	after := New(rt, next, "h1")
	after.Recover()
	child, _, err := after.createFromKept(ctx, me, testKeptID, CheckpointCreateOptions{})
	if err != nil {
		t.Fatalf("a restore after a build roll: %v", err)
	}
	if s, err := after.get(me, child.ID); err != nil || s.checkpointVMM != rolled {
		t.Fatalf("the restored sandbox is not stamped with this host's build: %v", err)
	}
	if e := after.findKept(testKeptID); e == nil || e.src.Metadata.VMM != meta.VMM {
		t.Fatal("the copy's recorded build changed")
	}
	// From the store, on another host of the new build.
	_, staged := storedSource(t, false)
	drt := &keptTestRuntime{forkTestRuntime: newForkTestRuntime(t)}
	dst := New(drt, next, "h2")
	dst.SetKeptStore(&fakeKeptStore{from: staged})
	src := fromStoredOf(meta)
	if _, _, err := dst.createFromStored(ctx, Owner{Team: me.Team, Session: "x"}, src, CheckpointCreateOptions{}); err != nil {
		t.Fatalf("a restore from the store on another build: %v", err)
	}
}

// A stored kept checkpoint over an older z1. template .version (e.g. z1.sandbox-default:2.<mem>.<disk>) restores
// cleanly on a host running a newer .version (z1.sandbox-default:3), while an unrelated template family is refused
// before any fetch.
func TestCreateFromStoredAcceptsCrossVersionSameTemplate(t *testing.T) {
	for _, jailed := range []bool{false, true} {
		t.Run(map[bool]string{false: "unjailed", true: "jailed"}[jailed], func(t *testing.T) {
			ctx := context.Background()
			srcBase, srcRt, srcOpts := newKeptTest(t, jailed)
			_ = srcBase
			srcOpts.BaseOf = func(string) string { return "z1.sandbox-default:2" }
			srcMgr := New(srcRt, srcOpts, "h1")
			parent := keptParent(t, srcMgr, CreateOptions{Workdir: "/work"})
			if _, _, err := srcMgr.Keep(ctx, me, parent.ID, testKeptID, "named", false, 0); err != nil {
				t.Fatal(err)
			}
			meta, staged, cleanup, err := srcMgr.KeptUploadDir(testKeptID)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(cleanup)

			_, _, dstOpts := newKeptTest(t, jailed)
			dstOpts.BaseOf = func(string) string { return "z1.sandbox-default:3" }
			dstRt := &keptTestRuntime{forkTestRuntime: newForkTestRuntime(t), jailed: jailed}
			dst := New(dstRt, dstOpts, "h2")
			ks := &fakeKeptStore{from: staged}
			dst.SetKeptStore(ks)
			owner := Owner{Team: me.Team, Session: "restorer"}
			src := fromStoredOf(meta)

			// Unrelated template family is still refused before any fetch.
			otherFamily := src
			otherFamily.Base = "z1.code-interpreter-v1:blinkvm-2c.1.1"
			if _, _, err := dst.createFromStored(ctx, owner, otherFamily, CheckpointCreateOptions{}); !errors.Is(err, ErrKeptIncompatible) {
				t.Fatalf("different template family: %v, want ErrKeptIncompatible", err)
			}
			if _, _, fetches := ks.counts(); fetches != 0 {
				t.Fatalf("different template family fetched %d times", fetches)
			}

			// Same template family across :2 -> :3 restores and reads original state.
			restored, _, err := dst.createFromStored(ctx, owner, src, CheckpointCreateOptions{CreateOptions: CreateOptions{ID: "h2-0000000000000002"}})
			if err != nil {
				t.Fatalf("cross-version kept restore (:2 -> :3) failed: %v", err)
			}
			if res, err := dst.Exec(ctx, owner, restored.ID, "read value"); err != nil || res.Output != "original" {
				t.Fatalf("read value after cross-version kept restore = %+v, %v", res, err)
			}
		})
	}
}
