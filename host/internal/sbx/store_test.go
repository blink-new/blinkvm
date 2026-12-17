package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

// fakeStore records what the manager tells it.
type fakeStore struct {
	mu        sync.Mutex
	got       []storedCall
	dirs      []string
	forgot    []string
	forgotMax []int64
	// deleted are the owners' deletes, as id@epoch; refuse makes Delete refuse them (a stale epoch).
	deleted  []string
	refuse   error
	onForget func(StoredRef, int64)
	onDelete func(StoredRef, int64)
}

// storedCall is one Checkpointed call.
type storedCall struct {
	ref           StoredRef
	epoch, gen, n int64
}

func (f *fakeStore) Checkpointed(_ context.Context, ref StoredRef, epoch, gen, n int64, dir string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got, f.dirs = append(f.got, storedCall{ref, epoch, gen, n}), append(f.dirs, dir)
	return nil
}

func (f *fakeStore) Forget(_ context.Context, ref StoredRef, maxEpoch int64) error {
	f.mu.Lock()
	hook := f.onForget
	f.forgot = append(f.forgot, ref.ID)
	f.forgotMax = append(f.forgotMax, maxEpoch)
	f.mu.Unlock()
	if hook != nil {
		hook(ref, maxEpoch)
	}
	return nil
}

func (f *fakeStore) Delete(_ context.Context, ref StoredRef, epoch int64) error {
	f.mu.Lock()
	hook := f.onDelete
	refuse := f.refuse
	f.deleted = append(f.deleted, fmt.Sprintf("%s@%d", ref.ID, epoch))
	f.mu.Unlock()
	if hook != nil {
		hook(ref, epoch)
	}
	return refuse
}

func (f *fakeStore) last() (storedCall, string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.got) == 0 {
		return storedCall{}, "", 0
	}
	return f.got[len(f.got)-1], f.dirs[len(f.dirs)-1], len(f.got)
}

// copyTree copies a checkpoint directory, as a fetch from the store writes one.
func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o750)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), b, 0o640)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Issue 70: the store is told of every new durable checkpoint, a move to local and a running checkpoint alike, with
// a directory whose record is that checkpoint; and of the owner's delete.
func TestTheStoreIsToldOfEveryCheckpointAndEveryDelete(t *testing.T) {
	st := &fakeStore{}
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	id, _ := h.create()
	if err := h.m.Pause(context.Background(), me, id); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(61 * time.Second)
	h.step()
	ref, dir, n := st.last()
	if n != 1 || ref.ref.ID != id || ref.gen != 1 || ref.epoch != 1 {
		t.Fatalf("after a paused move to local: %d calls, %+v", n, ref)
	}
	if rec, err := readRecord(dir); err != nil || rec.ID != id || rec.Gen != 1 {
		t.Fatalf("the directory told: %+v %v", rec, err)
	}
	if err := h.m.Resume(context.Background(), me, id); err != nil {
		t.Fatal(err)
	}
	done, _, err := h.m.Use(context.Background(), me, id)
	if err != nil {
		t.Fatal(err)
	}
	done()
	if _, err := h.m.Checkpoint(context.Background(), me, id); err != nil {
		t.Fatal(err)
	}
	if ref, dir, n := st.last(); n != 2 || ref.gen != 2 {
		t.Fatalf("after a running checkpoint: %d calls, %+v (%s)", n, ref, dir)
	}
	if err := h.m.Destroy(me, id); err != nil {
		t.Fatal(err)
	}
	// Its owner's delete asks the store's head to mark it deleted one epoch above this host's copy.
	if len(st.deleted) != 1 || st.deleted[0] != id+"@2" || len(st.forgot) != 0 {
		t.Fatalf("deleted %v, forgot %v", st.deleted, st.forgot)
	}
}

// Issue 70: a sandbox fetched from the store is served as local on another host at the epoch given, kept in its
// record; its first call wakes it like any wake. A copy for another owner, one with a higher epoch than the one given,
// one already held here and one its owner deleted here are refused, and the fetched directory stays.
func TestAFetchedSandboxIsAdoptedAndWakes(t *testing.T) {
	a := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := a.goLocal()
	rootB := t.TempDir()
	b := newIdleHarness(t, rootB, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	fetch := func(name string) string {
		dir := filepath.Join(rootB, name)
		copyTree(t, c.LocalDir(), dir)
		return dir
	}
	if err := b.m.AdoptLocal(Owner{Team: "other", Session: "s"}, id, fetch(".fetch-1"), 3); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("another owner's copy: %v", err)
	}
	if err := b.m.AdoptLocal(me, id, filepath.Join(t.TempDir(), "x"), 3); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("a directory outside the local root: %v", err)
	}
	if err := b.m.AdoptLocal(me, id, fetch(".fetch-1"), 3); err != nil {
		t.Fatal(err)
	}
	if b.state(id) != StateLocal {
		t.Fatalf("after the adoption: %s", b.state(id))
	}
	if rec, err := readRecord(filepath.Join(rootB, id)); err != nil || rec.Epoch != 3 || rec.Gen != 1 {
		t.Fatalf("its record: %+v %v", rec, err)
	}
	if err := b.m.AdoptLocal(me, id, fetch(".fetch-2"), 3); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("a sandbox already held here at the same epoch: %v", err)
	}
	if _, err := os.Stat(filepath.Join(rootB, ".fetch-2")); err != nil {
		t.Fatal("a refused fetch's directory went")
	}
	atThree := filepath.Join(t.TempDir(), "at-3")
	copyTree(t, filepath.Join(rootB, id), atThree) // the copy at epoch 3, before its wake retires its record
	done, _, err := b.m.Use(context.Background(), me, id)
	if err != nil {
		t.Fatalf("its first call: %v", err)
	}
	done()
	if b.state(id) != StateActive {
		t.Fatalf("after its first call: %s", b.state(id))
	}
	// A copy whose epoch is above the one given is never taken back to a lower one.
	rootC := t.TempDir()
	cc := newIdleHarness(t, rootC, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	dir := filepath.Join(rootC, ".fetch")
	copyTree(t, atThree, dir)
	if err := cc.m.AdoptLocal(me, id, dir, 2); !errors.Is(err, ErrAdoptRefused) || !strings.Contains(err.Error(), "epoch 3") {
		t.Fatalf("a copy at epoch 3 adopted at 2: %v", err)
	}
	// One live here with no checkpoint (a create under its ID on this host).
	rootD := t.TempDir()
	d := newIdleHarness(t, rootD, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	if _, err := d.m.CreateAs(context.Background(), me, "t2", false, id); err != nil {
		t.Fatal(err)
	}
	dirD := filepath.Join(rootD, ".fetch")
	copyTree(t, atThree, dirD)
	rewriteEpoch(t, dirD, 1)
	// At its own epoch (1): a copy live here at an epoch the adoption does not pass is refused.
	if err := d.m.AdoptLocal(me, id, dirD, 1); !errors.Is(err, ErrAdoptRefused) || !strings.Contains(err.Error(), "is live") {
		t.Fatalf("a sandbox live here: %v", err)
	}
	// One its owner deleted here.
	if err := markIDDeleted(rootC, id); err != nil {
		t.Fatal(err)
	}
	if err := cc.m.AdoptLocal(me, id, dir, 5); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("a sandbox deleted here: %v", err)
	}
}

// Issue 70: CheckpointAll, for a Spot interruption notice, writes every sandbox's state: an active one writes a
// running checkpoint, a warm one moves to local, a paused local one already noted to the store has nothing to write,
// and an idle memory-pressure local spill (not yet noted to the store) IS queued for S3 upload.
func TestCheckpointAllWritesEverySandbox(t *testing.T) {
	st := &fakeStore{}
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	pausedLocal, pc := h.create()
	pc.sid = pausedLocal
	if err := h.m.Pause(context.Background(), me, pausedLocal); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(61 * time.Second)
	h.step()
	if pc.locals.Load() != 1 {
		t.Fatalf("pausedLocal locals = %d, want 1", pc.locals.Load())
	}
	// An idle memory-pressure spill stays local on NVMe without notifying the store until a Spot flush.
	spilledLocal, _ := h.goLocal()
	_, _, before := st.last()
	if before != 1 {
		t.Fatalf("expected only customer-paused local box to notify store before CheckpointAll, got %d", before)
	}
	active, ac := h.create()
	ac.sid = active
	warm, wc := h.create()
	wc.sid = warm
	h.warmUp(warm, wc)
	written, failed := h.m.CheckpointAll(context.Background())
	if written != 3 || failed != 0 {
		t.Fatalf("written %d, failed %d (want 3: active + warm + unnoted spilledLocal)", written, failed)
	}
	if h.state(warm) != StateLocal || h.state(active) != StateActive || h.state(spilledLocal) != StateLocal {
		t.Fatalf("after: warm %s, active %s, spilledLocal %s", h.state(warm), h.state(active), h.state(spilledLocal))
	}
	if _, _, n := st.last(); n != before+3 {
		t.Fatalf("the store was told of %d checkpoints, want %d", n-before, 3)
	}
}

// Issue 70: the controller's stop of a sandbox another host owns removes its copies here but never tells the store to
// delete it: the stored state may be its only copy now. Only this host's stored state goes (Forget); only its owner's
// delete reaches the store's object.
func TestAStopForAnotherHostNeverDeletesTheStoredState(t *testing.T) {
	st := &fakeStore{}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	h.m.EnableLeases()
	id, c := h.goLocal()
	h.m.Stop([]string{id}, nil)
	if h.state(id) != "gone" {
		t.Fatalf("after the stop: %s", h.state(id))
	}
	if _, err := os.Stat(c.LocalDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("its copy here stays: %v", err)
	}
	if len(st.deleted) != 0 || len(st.forgot) != 1 || st.forgot[0] != id {
		t.Fatalf("the store was told: deleted %v, forgot %v", st.deleted, st.forgot)
	}
}

// rewriteEpoch sets the epoch in a fetched copy's record.
func rewriteEpoch(t *testing.T, dir string, epoch int64) {
	t.Helper()
	rec, err := readRecord(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec.Epoch = epoch
	b, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(dir, recordName), b, 0o640); err != nil {
		t.Fatal(err)
	}
}

// Issue 70, the review of #568: a lifetime's end is its owner's delete (Delete); a lost lease drops
// only this host's stored state (Forget); a Delete the store refuses as stale is reported, so the controller sends the
// delete to the host the head names.
func TestTheStoreHearsEachEndAsWhatItIs(t *testing.T) {
	st := &fakeStore{}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	expired, _ := h.goLocal()
	if err := h.m.Expire(me, expired, h.now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	h.m.expire()
	lost, _ := h.goLocal()
	if s, err := h.m.get(me, lost); err == nil {
		h.m.takeAndEnd(s, endNoLease)
	}
	if len(st.deleted) != 1 || st.deleted[0] != expired+"@2" || len(st.forgot) != 1 || st.forgot[0] != lost {
		t.Fatalf("deleted %v, forgot %v", st.deleted, st.forgot)
	}
	var refused []string
	h.m.o.OnDeleteRefused = func(ref StoredRef, err error) { refused = append(refused, ref.ID+": "+err.Error()) }
	st.refuse = errors.New("the head is at this epoch or a newer one (the head is at epoch 5)")
	moved, _ := h.goLocal()
	if err := h.m.Destroy(me, moved); err != nil {
		t.Fatal(err)
	}
	if len(refused) != 1 || !strings.HasPrefix(refused[0], moved+": ") {
		t.Fatalf("refused deletes reported: %v", refused)
	}
}

// Issues 70 and 495: a sandbox adopted from the store seeds nextGen from every copy on disk (including a stale
// quarantined copy from an earlier epoch, which never blocks adopting the higher-epoch copy), keeps generations
// monotonic across a late-failed running checkpoint and a backward clock step, and on an owner's delete flushes .spent
// before dropping the delete mark while still reporting a stale refusal from the store.
func TestAnAdoptedSandboxKeepsMonotonicGenerationsAndReportsStaleDeleteAfterSpent(t *testing.T) {
	ctx := context.Background()
	a := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, ca := a.goLocal()
	atOne := filepath.Join(t.TempDir(), "at-1")
	copyTree(t, ca.LocalDir(), atOne)

	st := &fakeStore{}
	rootB := t.TempDir()
	b := newIdleHarness(t, rootB, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	// A stale quarantined copy from epoch 1 at generation 4 must neither block adopting epoch 3 at generation 1 nor
	// let a later checkpoint reuse generation 4.
	qdir := filepath.Join(rootB, quarantine.Folder, "old-1000")
	copyTree(t, atOne, qdir)
	qrec, err := readRecord(qdir)
	if err != nil {
		t.Fatal(err)
	}
	qrec.Epoch, qrec.Gen = 1, 4
	qb, _ := json.Marshal(qrec)
	if err := os.WriteFile(filepath.Join(qdir, recordName), qb, 0o640); err != nil {
		t.Fatal(err)
	}
	fetch := filepath.Join(rootB, ".fetch-1")
	copyTree(t, atOne, fetch)
	if err := b.m.AdoptLocal(me, id, fetch, 3); err != nil {
		t.Fatalf("adopting epoch 3 over a stale quarantined epoch 1 copy: %v", err)
	}
	done, _, err := b.m.Use(ctx, me, id)
	if err != nil {
		t.Fatal(err)
	}
	done()
	s, err := b.m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	ic := s.clone.(*idleClone)
	s.mu.Unlock()
	// A running checkpoint that fails late takes generation 5 (above the quarantined 4) and never notifies the store.
	ic.failLate.Store(true)
	if _, err := b.m.Checkpoint(ctx, me, id); err == nil {
		t.Fatal("the running checkpoint did not fail")
	}
	ic.failLate.Store(false)
	if _, _, n := st.last(); n != 0 {
		t.Fatalf("a failed running checkpoint notified the store (%d calls)", n)
	}
	// After a backward clock step, a durable move to local (Spot flush or customer pause) advances to generation 6
	// (never reusing 5) at epoch 3 and notifies the store.
	b.advance(-time.Hour)
	s.mu.Lock()
	if err := s.clone.Pause(ctx); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	s.idle.state = StateWarm
	b.m.toLocalForStore(ctx, s)
	local := s.idle.state == StateLocal
	s.mu.Unlock()
	if !local {
		t.Fatalf("the move failed: %s", b.state(id))
	}
	call, _, n := st.last()
	if n != 1 || call.epoch != 3 || call.gen != 6 {
		t.Fatalf("after move to local: %d calls, %+v (want epoch 3, gen 6)", n, call)
	}
	// Remove the quarantined copy so the owner's delete removes the last copy, flushes .spent, drops .deleted,
	// asks the store to delete at epoch 4, and reports a stale refusal.
	if err := os.RemoveAll(qdir); err != nil {
		t.Fatal(err)
	}
	var refused []string
	b.m.o.OnDeleteRefused = func(ref StoredRef, err error) { refused = append(refused, ref.ID+": "+err.Error()) }
	st.refuse = errors.New("the head is at epoch 5")
	if err := b.m.Destroy(me, id); err != nil {
		t.Fatal(err)
	}
	if len(st.deleted) != 1 || st.deleted[0] != id+"@4" || len(refused) != 1 {
		t.Fatalf("deleted %v, refused %v", st.deleted, refused)
	}
	if idMarkedDeleted(rootB, id) {
		t.Fatal("the delete mark stands after the last copy went")
	}
	spent, err := os.ReadFile(filepath.Join(rootB, spentName))
	if err != nil || !strings.Contains(string(spent), id+"\n") {
		t.Fatalf("the spent file: %q %v", spent, err)
	}
	b.m.closeAll()
	b2 := newIdleHarness(t, rootB, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	b2.m.Recover()
	if _, err := b2.m.CreateAs(ctx, me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("a replayed create after restart: %v", err)
	}
}

func TestExpireRefusedDeleteDoesNotTriggerOnDeleteRefused(t *testing.T) {
	staleErr := errors.New("the head is at this epoch or a newer one (the head is at epoch 5)")
	var refused []string
	st := &fakeStore{refuse: staleErr}
	h := newIdleHarness(t, t.TempDir(), Options{
		Idle:       30 * time.Second,
		LocalAfter: 60 * time.Second,
		Store:      st,
		OnDeleteRefused: func(ref StoredRef, err error) {
			refused = append(refused, ref.ID)
		},
	})
	expired, ec := h.goLocal()
	if err := h.m.Expire(me, expired, h.now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	h.m.expire()
	if _, err := os.Stat(ec.LocalDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired local checkpoint stays: %v", err)
	}
	if len(st.deleted) != 1 || st.deleted[0] != expired+"@2" {
		t.Fatalf("after expire: deleted %v, want [%s@2]", st.deleted, expired)
	}
	if len(refused) != 0 {
		t.Fatalf("expire fired OnDeleteRefused: %v", refused)
	}
	destroyed, _ := h.goLocal()
	if err := h.m.Destroy(me, destroyed); err != nil {
		t.Fatal(err)
	}
	if len(st.deleted) != 2 || st.deleted[1] != destroyed+"@2" {
		t.Fatalf("after Destroy: deleted %v", st.deleted)
	}
	if len(refused) != 1 || refused[0] != destroyed {
		t.Fatalf("Destroy did not fire OnDeleteRefused: %v", refused)
	}
}

func TestAdoptLocalReplacingStaleCopySkipsForget(t *testing.T) {
	st := &fakeStore{}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	id, c := h.goLocal()
	fetched := filepath.Join(root, ".fetch-replace")
	copyTree(t, c.LocalDir(), fetched)
	if err := h.m.AdoptLocal(me, id, fetched, 3); err != nil {
		t.Fatal(err)
	}
	if len(st.forgot) != 0 || len(st.deleted) != 0 {
		t.Fatalf("replacing a stale local copy touched the store: forgot %v, deleted %v", st.forgot, st.deleted)
	}
}

func TestAdoptLocalWaitsForInFlightForgetBarrier(t *testing.T) {
	for _, tc := range []struct {
		name string
		why  endReason
		run  func(m *Manager, s *sandbox)
	}{
		{name: "endMoved", why: endMovedReason, run: func(m *Manager, s *sandbox) { m.endMoved(s, 2, true) }},
		{name: "endNoLease", why: endNoLease, run: func(m *Manager, s *sandbox) { m.end(s, endNoLease) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inForget := make(chan struct{})
			releaseForget := make(chan struct{})
			var forgetDone atomic.Bool
			var publishedBeforeForget atomic.Bool
			st := &fakeStore{
				onForget: func(_ StoredRef, maxEpoch int64) {
					if maxEpoch != 1 {
						t.Errorf("Forget maxEpoch = %d, want 1", maxEpoch)
					}
					close(inForget)
					<-releaseForget
					forgetDone.Store(true)
				},
			}
			root := t.TempDir()
			h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
			id, c := h.goLocal()
			fetched := filepath.Join(root, ".fetch-barrier")
			copyTree(t, c.LocalDir(), fetched)
			h.m.OnAdded(func(addedID string) {
				if addedID == id && !forgetDone.Load() {
					publishedBeforeForget.Store(true)
				}
			})
			s, err := h.m.get(me, id)
			if err != nil {
				t.Fatalf("get failed: %v", err)
			}
			s.mu.Lock()
			endCh, ok := h.m.takeFor(s, tc.why, true)
			if ok {
				s.gone = true
			}
			s.mu.Unlock()
			if !ok {
				t.Fatal("takeFor failed")
			}
			endDone := make(chan struct{})
			go func() {
				defer close(endDone)
				defer h.m.finishEnding(s.id, endCh, true)
				tc.run(h.m, s)
			}()
			<-inForget
			adoptErr := make(chan error, 1)
			go func() {
				adoptErr <- h.m.AdoptLocal(me, id, fetched, 3)
			}()
			select {
			case err := <-adoptErr:
				t.Fatalf("AdoptLocal returned before Store.Forget finished: %v", err)
			case <-time.After(40 * time.Millisecond):
			}
			close(releaseForget)
			<-endDone
			if err := <-adoptErr; err != nil {
				t.Fatalf("AdoptLocal failed after Store.Forget finished: %v", err)
			}
			if publishedBeforeForget.Load() {
				t.Fatal("AdoptLocal published the new epoch before Store.Forget finished")
			}
			if h.state(id) != StateLocal {
				t.Fatalf("state after adoption: %s", h.state(id))
			}
		})
	}
}

func TestAdoptLocalAbortsWhenConcurrentMovedRaisesFloor(t *testing.T) {
	a := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := a.goLocal()
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	fetched := filepath.Join(root, ".fetch-moved")
	copyTree(t, c.LocalDir(), fetched)
	h.m.beforeAdoptPublish = func() {
		h.m.Moved(context.Background(), me.Team, id, 4) // raises floor to 5
	}
	if err := h.m.AdoptLocal(me, id, fetched, 3); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("AdoptLocal at epoch 3 after Moved at 4: %v, want ErrAdoptRefused", err)
	}
	if h.state(id) != "gone" {
		t.Fatalf("stale epoch was installed in m.live: %s", h.state(id))
	}
	if _, err := os.Stat(filepath.Join(root, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("aborted adopted copy stays on disk: %v", err)
	}
	if got, bad := epochFloor(root, id); bad || got != 5 {
		t.Fatalf("epoch floor is %d (unreadable=%v), want 5", got, bad)
	}
}

func TestAdoptLocalRemovesEndingBeforePublishAndLeavesDirUntouchedOnDestroyRace(t *testing.T) {
	inDelete := make(chan struct{})
	releaseDelete := make(chan struct{})
	st := &fakeStore{}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})

	// 1. Both .ended/<id> and m.endings[id] are already cleared when AdoptLocal publishes m.live[id].
	id, c := h.goLocal()
	saved := filepath.Join(t.TempDir(), "saved")
	copyTree(t, c.LocalDir(), saved)
	s, err := h.m.get(me, id)
	if err != nil || !h.m.takeAndEnd(s, endNoLease) {
		t.Fatalf("take failed: %v", err)
	}
	var endingFilePresent, endingMemPresent atomic.Bool
	h.m.OnAdded(func(addedID string) {
		if addedID != id {
			return
		}
		if _, err := os.Stat(filepath.Join(root, endedDir, id)); !errors.Is(err, os.ErrNotExist) {
			endingFilePresent.Store(true)
		}
		h.m.mu.Lock()
		_, inMem := h.m.endings[id]
		h.m.mu.Unlock()
		endingMemPresent.Store(inMem)
	})
	fetched := filepath.Join(root, ".fetch-ended")
	copyTree(t, saved, fetched)
	if err := h.m.AdoptLocal(me, id, fetched, 3); err != nil {
		t.Fatal(err)
	}
	if endingFilePresent.Load() || endingMemPresent.Load() {
		t.Fatalf("ending remained visible on publish: file=%v mem=%v", endingFilePresent.Load(), endingMemPresent.Load())
	}

	// Recover also clears a leftover ending when a live checkpoint is recovered.
	h.m.keepEnding(id, me, "no_lease", "leftover before restart")
	h.m.closeAll()
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	if n := h2.m.Recover(); n != 1 {
		t.Fatalf("recovered %d, want 1", n)
	}
	h2.m.mu.Lock()
	_, leftoverMem := h2.m.endings[id]
	h2.m.mu.Unlock()
	if leftoverMem {
		t.Fatal("Recover left m.endings entry for recovered sandbox")
	}
	if _, err := os.Stat(filepath.Join(root, endedDir, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Recover left .ended file for recovered sandbox: %v", err)
	}

	// 2. A concurrent Destroy in flight blocks AdoptLocal until finished and leaves the fetched dir untouched.
	root2 := t.TempDir()
	hDestroy := newIdleHarness(t, root2, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	id2, c2 := hDestroy.goLocal()
	dir := filepath.Join(root2, ".fetch-destroy")
	copyTree(t, c2.LocalDir(), dir)
	origRecord, err := os.ReadFile(filepath.Join(dir, recordName))
	if err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	st.onDelete = func(ref StoredRef, _ int64) {
		if ref.ID == id2 {
			close(inDelete)
			<-releaseDelete
		}
	}
	st.mu.Unlock()
	destroyErr := make(chan error, 1)
	go func() {
		destroyErr <- hDestroy.m.Destroy(me, id2)
	}()
	<-inDelete
	adoptErr := make(chan error, 1)
	go func() {
		adoptErr <- hDestroy.m.AdoptLocal(me, id2, dir, 5)
	}()
	select {
	case err := <-adoptErr:
		t.Fatalf("AdoptLocal returned before concurrent Destroy completed: %v", err)
	case <-time.After(40 * time.Millisecond):
	}
	close(releaseDelete)
	if err := <-destroyErr; err != nil {
		t.Fatalf("Destroy failed: %v", err)
	}
	if err := <-adoptErr; !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("AdoptLocal after concurrent Destroy: %v, want ErrAdoptRefused", err)
	}
	// The dot-prefixed staging dir must not have kept .deleted/<id2> on disk (mayHoldCopy skips dot dirs).
	if idMarkedDeleted(root2, id2) {
		t.Fatal("dot-prefixed staging directory retained .deleted mark")
	}
	gotRecord, err := os.ReadFile(filepath.Join(dir, recordName))
	if err != nil {
		t.Fatalf("fetched dir record missing after refused AdoptLocal: %v", err)
	}
	if !bytes.Equal(gotRecord, origRecord) {
		t.Fatalf("fetched dir record mutated: got %s, want %s", gotRecord, origRecord)
	}
	if _, err := os.Stat(filepath.Join(root2, id2)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused adopted dir appeared at live path: %v", err)
	}
	if items, _ := quarantine.List(root2); len(items) != 0 {
		t.Fatalf("refused fetched dir was quarantined: %+v", items)
	}

	// Across a restart (no in-memory ownerDeleted), a quarantined copy still retains .deleted and blocks AdoptLocal.
	root3 := t.TempDir()
	hQ := newIdleHarness(t, root3, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	qcopy := filepath.Join(root3, quarantine.Folder, id2+"-1000")
	copyTree(t, dir, qcopy)
	if err := markIDDeleted(root3, id2); err != nil {
		t.Fatal(err)
	}
	dropMarkIfUnused(root3, id2)
	if !idMarkedDeleted(root3, id2) {
		t.Fatal("quarantined copy did not retain .deleted mark")
	}
	dir3 := filepath.Join(root3, ".fetch-destroy-q")
	copyTree(t, dir, dir3)
	if err := hQ.m.AdoptLocal(me, id2, dir3, 5); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("AdoptLocal with durable delete mark retained by quarantine: %v, want ErrAdoptRefused", err)
	}
	if _, err := os.Stat(filepath.Join(dir3, recordName)); err != nil {
		t.Fatalf("fetched dir record missing after quarantined-mark refusal: %v", err)
	}
}

func TestDeleteSupersededOrdersByEpochBeforeGen(t *testing.T) {
	root := t.TempDir()
	writeCopy := func(name string, epoch, gen int64) string {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(localRecord{ID: "h1-0123456789abcdef", Team: me.Team, Session: me.Session, Epoch: epoch, Gen: gen})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, recordName), b, 0o640); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	oldEpoch := writeCopy("old-epoch", 1, 5)
	newEpoch := writeCopy("new-epoch", 3, 1)
	if err := deleteSuperseded(newEpoch, oldEpoch); !errors.Is(err, errNotSuperseded) {
		t.Fatalf("epoch 1 gen 5 superseded epoch 3 gen 1: %v, want errNotSuperseded", err)
	}
	if _, err := os.Stat(newEpoch); err != nil {
		t.Fatalf("higher-epoch checkpoint removed: %v", err)
	}
	if err := deleteSuperseded(oldEpoch, newEpoch); err != nil {
		t.Fatalf("epoch 3 gen 1 did not supersede epoch 1 gen 5: %v", err)
	}
	if _, err := os.Stat(oldEpoch); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lower-epoch checkpoint remained: %v", err)
	}
}

func TestEndUnsavedSkipsMovedSandboxWithFloorAboveOne(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id := "h1-fedcba9876543210"
	h.m.markLive(&sandbox{id: id, owner: me})
	if err := raiseEpochFloor(root, id, 2); err != nil {
		t.Fatal(err)
	}
	h.m.endUnsaved(root, indexCopies(root), nil)
	if _, err := os.Stat(filepath.Join(root, liveDir, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".live marker stayed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, endedDir, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("spurious .ended record written: %v", err)
	}
	if _, err := h.m.get(me, id); err != ErrNotFound {
		t.Fatalf("get returned %v, want plain ErrNotFound", err)
	}
}

func TestFinishEndingOnlyDeletesOwnBarrierAndAdoptLocalChecksEndingUnderLock(t *testing.T) {
	src := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := src.goLocal()
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})

	// finishEnding with a stale channel closes that channel without clearing or closing a newer barrier for the same ID.
	ch1 := make(chan struct{})
	ch2 := make(chan struct{})
	h.m.mu.Lock()
	h.m.endingID = map[string]chan struct{}{id: ch2}
	h.m.mu.Unlock()
	h.m.finishEnding(id, ch1, false)
	select {
	case <-ch1:
	default:
		t.Fatal("finishEnding did not close its own channel ch1")
	}
	h.m.mu.Lock()
	cur := h.m.endingID[id]
	h.m.mu.Unlock()
	if cur != ch2 {
		t.Fatalf("finishEnding cleared a newer barrier: got %v, want ch2", cur)
	}
	select {
	case <-ch2:
		t.Fatal("finishEnding closed a newer barrier ch2")
	default:
	}

	// AdoptLocal blocks when endingID[id] is occupied even with m.live[id] == nil.
	fetched := filepath.Join(root, ".fetch-ending")
	copyTree(t, c.LocalDir(), fetched)
	done := make(chan error, 1)
	go func() {
		done <- h.m.AdoptLocal(me, id, fetched, 2)
	}()
	select {
	case err := <-done:
		t.Fatalf("AdoptLocal passed active endingID barrier: %v", err)
	case <-time.After(40 * time.Millisecond):
	}
	h.m.finishEnding(id, ch2, false)
	if err := <-done; err != nil {
		t.Fatalf("AdoptLocal failed once endingID cleared: %v", err)
	}

	// If endingID[id] appears before publish, AdoptLocal refuses and reverts the rename back to staging dir.
	root2 := t.TempDir()
	h2 := newIdleHarness(t, root2, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	staged := filepath.Join(root2, ".fetch-ending-publish")
	copyTree(t, c.LocalDir(), staged)
	publishCh := make(chan struct{})
	h2.m.beforeAdoptPublish = func() {
		h2.m.mu.Lock()
		h2.m.endingID = map[string]chan struct{}{id: publishCh}
		h2.m.mu.Unlock()
	}
	if err := h2.m.AdoptLocal(me, id, staged, 3); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("AdoptLocal with endingID at publish: %v, want ErrAdoptRefused", err)
	}
	if _, err := os.Stat(filepath.Join(root2, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("live path stayed after endingID publish abort: %v", err)
	}
	if _, err := os.Stat(staged); err != nil {
		t.Fatalf("staging dir was not restored after endingID publish abort: %v", err)
	}
	close(publishCh)
}

func TestEndersRespectSandboxLockAgainstDestroyMark(t *testing.T) {
	st := &fakeStore{}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	h.m.EnableLeases()
	id, _ := h.goLocal()
	s, err := h.m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	s.epoch.Store(2)
	if err := h.m.Expire(me, id, h.now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}

	// Hold s.mu as Destroy does across markIDDeleted and takeFor; concurrent enders must wait and then lose.
	s.mu.Lock()
	if err := markIDDeleted(root, id); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	start := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}
	start(func() { h.m.Moved(context.Background(), me.Team, id, 3) })
	start(func() { h.m.Stop([]string{id}, map[string]int{id: 4}) })
	start(func() { h.m.Leases(h.now.Add(time.Hour), map[string]int{id: 5}) })
	start(func() { h.m.expire() })
	start(func() { h.m.takeAndEnd(s, endNoLease) })
	start(func() { h.m.takeAndEnd(s, endVMOnly) })
	time.Sleep(40 * time.Millisecond)

	ch, taken := h.m.takeFor(s, endOwner, true)
	if !taken {
		s.mu.Unlock()
		t.Fatal("a concurrent ender took s while s.mu was held")
	}
	s.gone = true
	s.mu.Unlock()
	h.m.end(s, endOwner)
	h.m.finishEnding(id, ch, true)
	wg.Wait()

	if idMarkedDeleted(root, id) {
		t.Fatal(".deleted mark remained orphaned after owner delete")
	}
	if len(st.deleted) != 1 || st.deleted[0] != id+"@3" {
		t.Fatalf("expected owner delete at epoch 3, got deleted=%v forgot=%v", st.deleted, st.forgot)
	}
	if len(st.forgot) != 0 {
		t.Fatalf("losing ender still called Forget: %v", st.forgot)
	}
}

func TestAdoptLocalDrainsBeforeCloseAllReleasesRootLockAndRevertsRename(t *testing.T) {
	src := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := src.goLocal()
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	h.m.keepEnding(id, me, "no_lease", "prior ending")

	var released atomic.Bool
	h.m.mu.Lock()
	origRelease := h.m.rootLock
	h.m.rootLock = func() {
		released.Store(true)
		if origRelease != nil {
			origRelease()
		}
	}
	h.m.mu.Unlock()

	closeDone := make(chan struct{})
	h.m.beforeAdoptPublish = func() {
		go func() {
			h.m.closeAll()
			close(closeDone)
		}()
		time.Sleep(40 * time.Millisecond)
		if released.Load() {
			t.Error("closeAll released rootLock while AdoptLocal was in its filesystem phase")
		}
	}
	staged := filepath.Join(root, ".fetch-stop")
	copyTree(t, c.LocalDir(), staged)
	if err := h.m.AdoptLocal(me, id, staged, 3); !errors.Is(err, ErrStopping) {
		t.Fatalf("AdoptLocal during closeAll: %v, want ErrStopping", err)
	}
	<-closeDone
	if !released.Load() {
		t.Fatal("closeAll did not release rootLock after AdoptLocal returned")
	}
	if _, err := os.Stat(filepath.Join(root, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("servable dir remained at live path after ErrStopping: %v", err)
	}
	if _, err := os.Stat(staged); err != nil {
		t.Fatalf("staging dir was not restored after ErrStopping: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, endedDir, id)); err != nil {
		t.Fatalf("old ending file was erased even though AdoptLocal aborted: %v", err)
	}

	// Aborting because m.live[id] is occupied at publish also restores staging dir and keeps .ended/<id>.
	root2 := t.TempDir()
	h2 := newIdleHarness(t, root2, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	h2.m.keepEnding(id, me, "no_lease", "prior ending")
	h2.m.beforeAdoptPublish = func() {
		h2.m.mu.Lock()
		h2.m.live[id] = &sandbox{id: id, owner: me}
		h2.m.mu.Unlock()
	}
	staged2 := filepath.Join(root2, ".fetch-live-race")
	copyTree(t, c.LocalDir(), staged2)
	if err := h2.m.AdoptLocal(me, id, staged2, 3); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("AdoptLocal with occupied m.live at publish: %v, want ErrAdoptRefused", err)
	}
	if _, err := os.Stat(filepath.Join(root2, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("servable dir remained after m.live collision: %v", err)
	}
	if _, err := os.Stat(staged2); err != nil {
		t.Fatalf("staging dir was not restored after m.live collision: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root2, endedDir, id)); err != nil {
		t.Fatalf("old ending file was erased after m.live collision: %v", err)
	}
}

func TestEpochFloorFailsClosedAndRaiseSyncsExistingDir(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	saved := filepath.Join(t.TempDir(), "saved")
	copyTree(t, c.LocalDir(), saved)

	if floor, bad := epochFloor(root, id); floor != 0 || bad {
		t.Fatalf("missing floor = (%d, %v), want (0, false)", floor, bad)
	}
	// raiseEpochFloor syncs both root and .epochs even when the stored floor is already >= requested.
	if err := raiseEpochFloor(root, id, 5); err != nil {
		t.Fatal(err)
	}
	var synced []string
	origSyncDir := syncDir
	syncDir = func(dir string) error {
		synced = append(synced, dir)
		return origSyncDir(dir)
	}
	t.Cleanup(func() { syncDir = origSyncDir })
	if err := raiseEpochFloor(root, id, 3); err != nil {
		t.Fatalf("raiseEpochFloor below existing: %v", err)
	}
	wantRoot, wantEpochs := false, false
	for _, d := range synced {
		wantRoot = wantRoot || d == root
		wantEpochs = wantEpochs || d == filepath.Join(root, epochsDir)
	}
	if !wantRoot || !wantEpochs {
		t.Fatalf("raiseEpochFloor skipped directory sync on existing floor: synced %v", synced)
	}
	syncDir = origSyncDir

	for _, tc := range []struct {
		name  string
		write func(p string)
	}{
		{name: "corrupt", write: func(p string) {
			if err := os.WriteFile(p, []byte("corrupt"), 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "read-error-dir", write: func(p string) {
			if err := os.MkdirAll(p, 0o750); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := t.TempDir()
			if err := os.MkdirAll(filepath.Join(r, epochsDir), 0o750); err != nil {
				t.Fatal(err)
			}
			tc.write(filepath.Join(r, epochsDir, id))
			if floor, bad := epochFloor(r, id); floor != 0 || !bad {
				t.Fatalf("epochFloor = (%d, %v), want (0, true)", floor, bad)
			}
			if err := raiseEpochFloor(r, id, 2); err == nil {
				t.Fatal("raiseEpochFloor succeeded over unreadable floor")
			}
			cp := filepath.Join(r, id)
			copyTree(t, saved, cp)
			var reasons []deleteReason
			recFn := func(_ string, why deleteReason) { reasons = append(reasons, why) }
			prev := onDeleteCheckpoint.Swap(&recFn)
			err := deleteMoved(r, cp, id)
			onDeleteCheckpoint.Store(prev)
			if !errors.Is(err, errNotMoved) {
				t.Fatalf("deleteMoved on unreadable floor = %v, want errNotMoved", err)
			}
			if len(reasons) != 1 || reasons[0] != movedRefused {
				t.Fatalf("deleteMoved recorded %v, want [movedRefused]", reasons)
			}
			if _, err := os.Stat(cp); err != nil {
				t.Fatalf("deleteMoved deleted copy with unreadable floor: %v", err)
			}
			staged := filepath.Join(r, ".fetch-unreadable")
			copyTree(t, saved, staged)
			hm := newIdleHarness(t, r, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
			if err := hm.m.AdoptLocal(me, id, staged, 9); !errors.Is(err, ErrAdoptRefused) {
				t.Fatalf("AdoptLocal on unreadable floor = %v, want ErrAdoptRefused", err)
			}
			// Recover quarantines instead of permanently deleting or serving the checkpoint.
			if n := hm.m.Recover(); n != 0 {
				t.Fatalf("Recover served %d sandboxes with unreadable floor, want 0", n)
			}
			items, err := quarantine.List(r)
			if err != nil || len(items) != 1 {
				t.Fatalf("Recover did not quarantine copy with unreadable floor: items=%+v err=%v", items, err)
			}
		})
	}
}

func TestAdoptLocalSyncsTreeBeforeRecordAndReturnsSyncDirError(t *testing.T) {
	src := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := src.goLocal()
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	staged := filepath.Join(root, ".fetch-sync")
	copyTree(t, c.LocalDir(), staged)

	var order []string
	origTree, origReplace, origDir := syncTree, replaceSynced, syncDir
	t.Cleanup(func() {
		syncTree = origTree
		replaceSynced = origReplace
		syncDir = origDir
	})
	syncTree = func(dir string) error {
		if dir == staged {
			order = append(order, "syncTree")
		}
		return origTree(dir)
	}
	replaceSynced = func(path string, b []byte) error {
		if path == filepath.Join(staged, recordName) {
			order = append(order, "replaceRecord")
		}
		return origReplace(path, b)
	}
	if err := h.m.AdoptLocal(me, id, staged, 3); err != nil {
		t.Fatalf("AdoptLocal: %v", err)
	}
	if len(order) != 2 || order[0] != "syncTree" || order[1] != "replaceRecord" {
		t.Fatalf("durability call order = %v, want [syncTree replaceRecord]", order)
	}

	root2 := t.TempDir()
	h2 := newIdleHarness(t, root2, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	staged2 := filepath.Join(root2, ".fetch-sync-err")
	copyTree(t, c.LocalDir(), staged2)
	boom := errors.New("injected root sync failure")
	syncDir = func(dir string) error {
		if dir == root2 {
			if _, err := os.Stat(filepath.Join(root2, id)); err == nil {
				return boom
			}
		}
		return origDir(dir)
	}
	if err := h2.m.AdoptLocal(me, id, staged2, 3); !errors.Is(err, boom) {
		t.Fatalf("AdoptLocal syncDir(root) error = %v, want %v", err, boom)
	}
	if _, err := os.Stat(filepath.Join(root2, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("live path stayed after syncDir(root) failure: %v", err)
	}
	if _, err := os.Stat(staged2); err != nil {
		t.Fatalf("staging dir was not restored after syncDir(root) failure: %v", err)
	}
}

func TestStopRaisesFloorWhenSandboxNotLive(t *testing.T) {
	src := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := src.goLocal()
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	h.m.EnableLeases()

	// Without a positive conflict epoch, Stop on an absent sandbox leaves no floor.
	h.m.Stop([]string{id}, nil)
	h.m.Stop([]string{id}, map[string]int{id: 0})
	if floor, bad := epochFloor(root, id); floor != 0 || bad {
		t.Fatalf("floor without epoch = (%d, %v), want (0, false)", floor, bad)
	}

	// With epoch 4, Stop persists the floor even though the sandbox is not live.
	h.m.Stop([]string{id}, map[string]int{id: 4})
	if floor, bad := epochFloor(root, id); floor != 4 || bad {
		t.Fatalf("floor after Stop = (%d, %v), want (4, false)", floor, bad)
	}
	staged := filepath.Join(root, ".fetch-after-stop")
	copyTree(t, c.LocalDir(), staged)
	if err := h.m.AdoptLocal(me, id, staged, 3); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("AdoptLocal below Stop floor = %v, want ErrAdoptRefused", err)
	}
	if err := h.m.AdoptLocal(me, id, staged, 4); err != nil {
		t.Fatalf("AdoptLocal at Stop floor = %v", err)
	}
}

func TestAdoptLocalClaimsIDAndDestroyWaitsAcrossReplacement(t *testing.T) {
	st := &fakeStore{}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	id, c := h.goLocal()
	staged := filepath.Join(root, ".fetch-claim")
	copyTree(t, c.LocalDir(), staged)

	inPublish := make(chan struct{})
	releasePublish := make(chan struct{})
	h.m.beforeAdoptPublish = func() {
		close(inPublish)
		<-releasePublish
	}
	adoptErr := make(chan error, 1)
	go func() {
		adoptErr <- h.m.AdoptLocal(me, id, staged, 3)
	}()
	<-inPublish

	if _, err := h.m.CreateAs(context.Background(), me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("CreateAs during AdoptLocal: %v, want ErrIDTaken", err)
	}
	extra, err := h.rt.Restore(context.Background(), "t2", h.m.newID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.register(me, "t2", extra, "new", id); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("register during AdoptLocal: %v, want ErrIDTaken", err)
	}
	destroyErr := make(chan error, 1)
	go func() {
		destroyErr <- h.m.Destroy(me, id)
	}()
	select {
	case err := <-destroyErr:
		t.Fatalf("Destroy returned early during AdoptLocal replacement: %v", err)
	case <-time.After(40 * time.Millisecond):
	}
	close(releasePublish)
	if err := <-adoptErr; err != nil {
		t.Fatalf("AdoptLocal failed: %v", err)
	}
	if err := <-destroyErr; err != nil {
		t.Fatalf("Destroy after AdoptLocal replacement failed: %v", err)
	}
	if h.state(id) != "gone" {
		t.Fatalf("sandbox remained live after Destroy raced AdoptLocal: %s", h.state(id))
	}
	if len(st.deleted) != 1 || st.deleted[0] != id+"@4" {
		t.Fatalf("expected Store.Delete at adopted epoch+1 (%s@4), got %v", id, st.deleted)
	}

	// AdoptLocal refuses an ID currently claimed by an in-flight CreateAs.
	root2 := t.TempDir()
	h2 := newIdleHarness(t, root2, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	staged2 := filepath.Join(root2, ".fetch-claimed")
	src := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id2, c2 := src.goLocal()
	copyTree(t, c2.LocalDir(), staged2)
	h2.m.mu.Lock()
	h2.m.claimed = map[string]bool{id2: true}
	h2.m.mu.Unlock()
	if err := h2.m.AdoptLocal(me, id2, staged2, 2); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("AdoptLocal while CreateAs holds claim: %v, want ErrAdoptRefused", err)
	}
}

func TestAdoptLocalRejectsNonDotStagingDir(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	nonDot := filepath.Join(root, "staging-nodot")
	copyTree(t, c.LocalDir(), nonDot)
	if err := h.m.AdoptLocal(me, id, nonDot, 3); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("AdoptLocal with non-dot dir: %v, want ErrAdoptRefused", err)
	}
	if _, err := os.Stat(filepath.Join(nonDot, recordName)); err != nil {
		t.Fatalf("non-dot staging dir was modified: %v", err)
	}
	if h.state(id) != StateLocal {
		t.Fatalf("live copy was disturbed by rejected non-dot staging dir: %s", h.state(id))
	}
}

func TestMayHoldCopyAndIndexCopiesSkipDotDirsButKeepQuarantine(t *testing.T) {
	root := t.TempDir()
	id := "h1-0123456789abcdef"
	b, _ := json.Marshal(localRecord{ID: id, Team: me.Team, Session: me.Session, Epoch: 3, Gen: 1})
	stage := filepath.Join(root, ".fetch-stage")
	if err := os.MkdirAll(stage, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, recordName), b, 0o640); err != nil {
		t.Fatal(err)
	}
	corruptStage := filepath.Join(root, ".fetch-corrupt")
	if err := os.MkdirAll(corruptStage, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptStage, recordName), []byte("{bad"), 0o640); err != nil {
		t.Fatal(err)
	}
	if mayHoldCopy(root, id) {
		t.Fatal("mayHoldCopy counted dot-prefixed staging directories")
	}
	idx := indexCopies(root)
	if len(idx.recs) != 0 || len(idx.unreadable) != 0 {
		t.Fatalf("indexCopies scanned dot-prefixed staging directories: recs=%+v unreadable=%+v", idx.recs, idx.unreadable)
	}
	qdir := filepath.Join(root, quarantine.Folder, id+"-1000")
	if err := os.MkdirAll(qdir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(qdir, recordName), b, 0o640); err != nil {
		t.Fatal(err)
	}
	if !mayHoldCopy(root, id) {
		t.Fatal("mayHoldCopy missed quarantined copy")
	}
	idx = indexCopies(root)
	if !idx.holds(id, id) {
		t.Fatal("indexCopies missed quarantined copy")
	}
}

func TestFinishMovesOrdersRetiredAndWakingRecordsAndSupersedeKeepsNonSuperseded(t *testing.T) {
	writeRec := func(root, name, file string, epoch, gen int64) string {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(localRecord{ID: "h1-0123456789abcdef", Team: me.Team, Session: me.Session, Epoch: epoch, Gen: gen})
		if err := os.WriteFile(filepath.Join(dir, file), b, 0o640); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	for _, aside := range []string{retiredName, wakingName} {
		t.Run("newer-"+aside, func(t *testing.T) {
			root := t.TempDir()
			writeRec(root, "sb", aside, 3, 1)
			writeRec(root, "sb.new", recordName, 1, 5)
			blocked := map[string]bool{}
			finishMoves(root, blocked)
			if _, err := os.Stat(filepath.Join(root, "sb", aside)); err != nil {
				t.Fatalf("newer %s checkpoint was lost: %v", aside, err)
			}
			if _, err := os.Stat(filepath.Join(root, "sb.new")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("older sb.new remained beside newer %s: %v", aside, err)
			}
			if items, _ := quarantine.List(root); len(items) != 0 {
				t.Fatalf("unexpected quarantine entries: %+v", items)
			}
		})
	}
	t.Run("tie-retired", func(t *testing.T) {
		root := t.TempDir()
		writeRec(root, "sb", retiredName, 3, 1)
		writeRec(root, "sb.new", recordName, 3, 1)
		finishMoves(root, map[string]bool{})
		if _, err := os.Stat(filepath.Join(root, "sb", retiredName)); err != nil {
			t.Fatalf("retired checkpoint was removed on tie: %v", err)
		}
		if _, err := os.Stat(filepath.Join(root, "sb.new")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("tied sb.new was not quarantined: %v", err)
		}
	})
	t.Run("supersede-refused-not-quarantined", func(t *testing.T) {
		root := t.TempDir()
		writeRec(root, "newer", recordName, 3, 1)
		older := writeRec(root, "older", recordName, 1, 5)
		blocked := map[string]bool{}
		if supersede(root, "newer", older, blocked) {
			t.Fatal("supersede succeeded when replacement was older")
		}
		if blocked["newer"] {
			t.Fatal("supersede marked newer checkpoint blocked on errNotSuperseded")
		}
		if _, err := os.Stat(filepath.Join(root, "newer", recordName)); err != nil {
			t.Fatalf("newer checkpoint was removed on errNotSuperseded: %v", err)
		}
		if items, _ := quarantine.List(root); len(items) != 0 {
			t.Fatalf("newer checkpoint was quarantined on errNotSuperseded: %+v", items)
		}
	})
}

func TestAdoptLocalRefusesUnknownTemplateWithoutMutatingDisk(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	staged := filepath.Join(root, ".fetch-unknown-tpl")
	copyTree(t, c.LocalDir(), staged)
	rec, err := readRecord(staged)
	if err != nil {
		t.Fatal(err)
	}
	rec.Template = "unconfigured"
	origRecord, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged, recordName), origRecord, 0o640); err != nil {
		t.Fatal(err)
	}

	// On a host holding an older live copy, refusal happens before ending it or mutating disk state.
	if err := h.m.AdoptLocal(me, id, staged, 3); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("AdoptLocal with unknown template: %v, want ErrAdoptRefused", err)
	}
	if h.state(id) != StateLocal {
		t.Fatalf("existing live copy was disturbed: %s", h.state(id))
	}
	if floor, bad := epochFloor(root, id); floor != 0 || bad {
		t.Fatalf("epoch floor mutated on unknown template: (%d, %v)", floor, bad)
	}
	if got, err := os.ReadFile(filepath.Join(staged, recordName)); err != nil || !bytes.Equal(got, origRecord) {
		t.Fatalf("staging record mutated: got %q err %v", got, err)
	}
	if items, _ := quarantine.List(root); len(items) != 0 {
		t.Fatalf("unexpected quarantine entries: %+v", items)
	}

	// On a fresh host with no live copy, refusal must not strand <root>/<id> or raise the floor.
	root2 := t.TempDir()
	h2 := newIdleHarness(t, root2, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	staged2 := filepath.Join(root2, ".fetch-unknown-tpl")
	copyTree(t, staged, staged2)
	if err := h2.m.AdoptLocal(me, id, staged2, 3); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("AdoptLocal on fresh host with unknown template: %v, want ErrAdoptRefused", err)
	}
	if _, err := os.Stat(filepath.Join(root2, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("<root>/<id> was stranded on disk: %v", err)
	}
	if floor, bad := epochFloor(root2, id); floor != 0 || bad {
		t.Fatalf("epoch floor mutated on fresh host: (%d, %v)", floor, bad)
	}
	if got, err := os.ReadFile(filepath.Join(staged2, recordName)); err != nil || !bytes.Equal(got, origRecord) {
		t.Fatalf("fresh-host staging record mutated: got %q err %v", got, err)
	}
	if items, _ := quarantine.List(root2); len(items) != 0 {
		t.Fatalf("unexpected quarantine entries on fresh host: %+v", items)
	}
}

func TestRecoverStopsLiveVMMBeforeHandlingEpochFlooredCopy(t *testing.T) {
	t.Run("stops-stale-vmm-before-delete", func(t *testing.T) {
		procs := newFakeProcs(t)
		root := t.TempDir()
		h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
		id, c := h.goLocal()
		c.pid = 4242
		procs.set(4242, 7)
		if err := writeWake(c.dir, c); err != nil {
			t.Fatal(err)
		}
		if err := raiseEpochFloor(root, id, 2); err != nil {
			t.Fatal(err)
		}
		if n := recoverOn(t, root); n != 0 {
			t.Fatalf("Recover served %d stale sandboxes, want 0", n)
		}
		if procs.kills() != 1 {
			t.Fatalf("stale VMM kills = %d, want 1", procs.kills())
		}
		if _, err := os.Stat(c.dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale checkpoint stayed after stopping VMM: %v", err)
		}
		if items, _ := quarantine.List(root); len(items) != 0 {
			t.Fatalf("unexpected quarantine entries: %+v", items)
		}
	})

	t.Run("stops-vmm-before-quarantining-unreadable-floor", func(t *testing.T) {
		procs := newFakeProcs(t)
		root := t.TempDir()
		h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
		id, c := h.goLocal()
		c.pid = 4243
		procs.set(4243, 8)
		if err := writeWake(c.dir, c); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, epochsDir), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, epochsDir, id), []byte("corrupt"), 0o640); err != nil {
			t.Fatal(err)
		}
		if n := recoverOn(t, root); n != 0 {
			t.Fatalf("Recover served %d sandboxes with unreadable floor, want 0", n)
		}
		if procs.kills() != 1 {
			t.Fatalf("VMM kills on unreadable floor = %d, want 1", procs.kills())
		}
		items, err := quarantine.List(root)
		if err != nil || len(items) != 1 {
			t.Fatalf("quarantine items = %+v err = %v, want 1 item", items, err)
		}
	})

	t.Run("quarantines-when-stale-vmm-cannot-be-stopped", func(t *testing.T) {
		procs := newFakeProcs(t)
		root := t.TempDir()
		h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
		id, c := h.goLocal()
		c.pid = 4244
		procs.set(4244, 9)
		if err := writeWake(c.dir, c); err != nil {
			t.Fatal(err)
		}
		if err := raiseEpochFloor(root, id, 2); err != nil {
			t.Fatal(err)
		}
		prev := killProc
		t.Cleanup(func() { killProc = prev })
		killProc = func(int, uint64) error { return errors.New("operation not permitted") }
		if n := recoverOn(t, root); n != 0 {
			t.Fatalf("Recover served %d stale sandboxes, want 0", n)
		}
		items, err := quarantine.List(root)
		if err != nil || len(items) != 1 || !strings.Contains(items[0].Reason, "could not be stopped") {
			t.Fatalf("quarantine items = %+v err = %v, want 1 item with stop-failure reason", items, err)
		}
		if _, err := os.Stat(filepath.Join(items[0].Path(), recordName)); err != nil {
			t.Fatalf("quarantined checkpoint record missing: %v", err)
		}
	})
}

func TestAdoptLocalTeamTemplateWithoutGolden(t *testing.T) {
	tpl := "u" + strings.Repeat("a", 32)
	wantSize := Size{VCPUs: 2, MemMiB: 2048}

	// Build a valid local checkpoint directory for team template `tpl` with matching shape (2 vCPU / 2048 MiB).
	makeFetched := func(t *testing.T, root, id string, vcpus, memMiB int) string {
		t.Helper()
		dir := filepath.Join(root, ".fetch-"+id)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(filepath.Join(dir, "mem"))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(int64(memMiB) << 20); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		rec := localRecord{
			ID:       id,
			Team:     me.Team,
			Session:  me.Session,
			Template: tpl,
			Epoch:    1,
			Gen:      1,
			VCPUs:    vcpus,
			MemMiB:   memMiB,
			Paused:   true,
			Expires:  time.Now().Add(time.Hour).UTC(),
		}
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, recordName), b, 0o640); err != nil {
			t.Fatal(err)
		}
		metaBytes, err := json.Marshal(JailedMeta{Jailed: true, Team: me.Team, VM: id})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "local.json"), metaBytes, 0o640); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	root := t.TempDir()
	rt := &teamTemplateRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(root, true),
		made:              map[string]string{},
		block:             make(chan struct{}),
	}
	rt.keptByID["vm_tt_ok"] = me.Team
	rt.keptByID["vm_tt_bad"] = me.Team
	m := New(rt, Options{
		Max:           8,
		Idle:          -1,
		KeepLocalRoom: true,
		Sizes:         map[string]Size{"default": {VCPUs: 1, MemMiB: 256}},
		TeamTemplates: &TeamTemplatesConfig{Dir: t.TempDir(), Size: wantSize, MaxTemplates: 4},
	}, "jh")
	if m.knows(tpl) {
		t.Fatalf("expected golden %s not to be prepared on target", tpl)
	}
	// Size lookup still returns TeamTemplateSize so RoomForWake enforces real capacity even after golden eviction.
	if got := m.SizeOf(tpl); got != wantSize {
		t.Fatalf("SizeOf(%s) = %+v, want %+v", tpl, got, wantSize)
	}
	// Matching shape adopts cleanly without the golden prepared.
	fetchedOK := makeFetched(t, root, "vm_tt_ok", 2, 2048)
	if err := m.AdoptLocal(me, "vm_tt_ok", fetchedOK, 2); err != nil {
		t.Fatalf("AdoptLocal matching team template without golden failed: %v", err)
	}
	// Mismatching shape is refused with ErrAdoptRefused.
	fetchedBad := makeFetched(t, root, "vm_tt_bad", 4, 4096)
	if err := m.AdoptLocal(me, "vm_tt_bad", fetchedBad, 2); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("AdoptLocal mismatched shape err = %v, want ErrAdoptRefused", err)
	}
}
