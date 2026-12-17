package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// writeRecordAs writes rec under name in dir, marked so a test can tell which record a copy was served under.
func writeRecordAs(t *testing.T, dir, name string, rec localRecord, mark string, gen, n int64) {
	t.Helper()
	rec.Gen, rec.CheckpointN = gen, n
	rec.Env = map[string]string{"MARK": mark}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A copy fetched from the store holds every record name its chain's checkpoints had: a running checkpoint's
// sandbox.json.retired and a checkpoint of the sandbox moved to local's sandbox.json, in either order. It is served
// under the newest by what each record says about itself, the others go, and so does another host's wake.json.
func TestAFetchedCopyServesUnderItsNewestRecord(t *testing.T) {
	a := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := a.goLocal()
	src, err := readRecord(c.LocalDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		older, newer string
		rolledBack   bool
	}{
		{"running then moved to local", retiredName, recordName, false},
		{"local then running", recordName, retiredName, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootB := t.TempDir()
			b := newIdleHarness(t, rootB, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
			dir := filepath.Join(rootB, ".fetch")
			copyTree(t, c.LocalDir(), dir)
			for _, n := range []string{recordName, retiredName, wakingName} {
				_ = os.Remove(filepath.Join(dir, n))
			}
			writeRecordAs(t, dir, tc.older, src, "old", src.Gen, src.CheckpointN)
			writeRecordAs(t, dir, tc.newer, src, "new", src.Gen, src.CheckpointN+1)
			if err := os.WriteFile(filepath.Join(dir, wakeName), []byte(`{"pid":1}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := b.m.AdoptLocal(me, id, dir, 3); err != nil {
				t.Fatal(err)
			}
			final := filepath.Join(rootB, id)
			rec, err := readRecord(final)
			if err != nil || rec.Env["MARK"] != "new" || rec.Epoch != 3 {
				t.Fatalf("served under %+v (%v), want the newer record at epoch 3", rec.Env, err)
			}
			for _, gone := range []string{retiredName, wakingName, wakeName} {
				if _, err := os.Lstat(filepath.Join(final, gone)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s is still beside the record (%v)", gone, err)
				}
			}
			rolled := false
			for _, e := range rec.Events {
				rolled = rolled || e.Type == "rolled_back"
			}
			if rolled != tc.rolledBack {
				t.Fatalf("rolled_back event %v, want %v", rolled, tc.rolledBack)
			}
			if b.state(id) != StateLocal {
				t.Fatalf("after the adoption: %s", b.state(id))
			}
		})
	}
	// A record file there but unreadable refuses the copy.
	rootC := t.TempDir()
	cc := newIdleHarness(t, rootC, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	dir := filepath.Join(rootC, ".fetch")
	copyTree(t, c.LocalDir(), dir)
	if err := os.WriteFile(filepath.Join(dir, retiredName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cc.m.AdoptLocal(me, id, dir, 3); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("an unreadable record: %v", err)
	}
}

// importingRuntime is a shared (jailed) host's runtime for AdoptLocal: it counts the kept checkpoints it makes of
// fetched copies and the ones it is told to remove again.
type importingRuntime struct {
	*idleRuntime
	imported, undone atomic.Int32
	recoverErr       error
}

func (r *importingRuntime) RestoreFor(ctx context.Context, _, template, id string, _ bool) (Clone, error) {
	return r.Restore(ctx, template, id)
}
func (r *importingRuntime) Shared() bool { return true }
func (r *importingRuntime) RecoverFor(team, dir string) (Clone, error) {
	if r.recoverErr != nil {
		return nil, r.recoverErr
	}
	c, err := r.Recover(dir)
	if err != nil {
		return nil, err
	}
	return teamClone{c.(*idleClone), team}, nil
}
func (r *importingRuntime) ImportStored(_, _, _ string) (func() error, error) {
	r.imported.Add(1)
	return func() error { r.undone.Add(1); return nil }, nil
}

type teamClone struct {
	*idleClone
	team string
}

func (c teamClone) Team() string { return c.team }

// On a jailed host a fetched copy becomes a kept checkpoint in its team's domain before it is served; an adoption that
// fails after that removes it again, and one that succeeds keeps it.
func TestAFailedJailedAdoptionRemovesItsKeptCheckpoint(t *testing.T) {
	a := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := a.goLocal()
	for _, fail := range []bool{true, false} {
		root := t.TempDir()
		rt := &importingRuntime{idleRuntime: &idleRuntime{t: t, root: root}}
		if fail {
			rt.recoverErr = errors.New("the kept checkpoint cannot be loaded")
		}
		m := New(rt, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 4}, "h1")
		dir := filepath.Join(root, ".fetch")
		copyTree(t, c.LocalDir(), dir)
		err := m.AdoptLocal(me, id, dir, 3)
		if fail != (err != nil) {
			t.Fatalf("fail=%v: adoption %v", fail, err)
		}
		if rt.imported.Load() != 1 {
			t.Fatalf("fail=%v: %d imports", fail, rt.imported.Load())
		}
		want := int32(0)
		if fail {
			want = 1
		}
		if rt.undone.Load() != want {
			t.Fatalf("fail=%v: kept checkpoint removed %d times, want %d", fail, rt.undone.Load(), want)
		}
		if m.rootLock != nil {
			m.rootLock()
		}
	}
}
