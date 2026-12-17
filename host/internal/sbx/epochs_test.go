package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Issue 70 (the fence, findings 1, 12 and 13): a copy the controller says is stale ends as moved: it goes from this
// host, the store is never told to forget it, and the host never serves it again below the epoch the other host
// holds. A stop at an epoch this copy already has is late and ignored; a lease renews only a copy at its epoch.
func TestAStaleCopyEndsAsMovedAndIsNeverServedAgain(t *testing.T) {
	st := &fakeStore{}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	h.m.EnableLeases()
	// A late stop: the copy here is at epoch 1 already.
	a, ca := h.goLocal()
	keep := filepath.Join(t.TempDir(), "a")
	copyTree(t, ca.LocalDir(), keep)
	h.m.Stop([]string{a}, map[string]int{a: 1})
	if h.state(a) != StateLocal {
		t.Fatalf("a stop at this copy's own epoch ended it: %s", h.state(a))
	}
	// A stop from a host at epoch 3.
	h.m.Stop([]string{a}, map[string]int{a: 3})
	if h.state(a) != "gone" || len(st.deleted) != 0 {
		t.Fatalf("after the stop: %s, deleted %v", h.state(a), st.deleted)
	}
	if _, err := os.Stat(ca.LocalDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the stale copy stays: %v", err)
	}
	if got, bad := epochFloor(root, a); bad || got != 3 {
		t.Fatalf("the floor is %d (unreadable=%v)", got, bad)
	}
	// Nothing of it is live here now: only the floor refuses a copy below it, and one at it is adopted.
	below := filepath.Join(root, ".fetch-a")
	copyTree(t, keep, below)
	if err := h.m.AdoptLocal(me, a, below, 2); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("an adoption below the floor: %v", err)
	}
	if err := h.m.AdoptLocal(me, a, below, 3); err != nil {
		t.Fatalf("an adoption at the floor: %v", err)
	}
	// A lease at a higher epoch ends a copy; one at its own epoch renews it; one below it does not.
	b, _ := h.goLocal()
	c, _ := h.goLocal()
	d, _ := h.goLocal()
	until := h.now.Add(time.Hour)
	h.m.Leases(until, map[string]int{b: 2, c: 1, d: 0})
	waitFor(t, func() bool { return h.state(b) == "gone" })
	lease := func(id string) time.Time {
		s, err := h.m.get(me, id)
		if err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.leaseUntil
	}
	if !lease(c).Equal(until) {
		t.Fatalf("the lease at the copy's own epoch was not renewed")
	}
	// A copy below the floor is not served by a restart: it goes as moved.
	cs, _ := h.m.get(me, c)
	cs.mu.Lock()
	cdir := checkpointDirOf(cs)
	cs.mu.Unlock()
	if err := raiseEpochFloor(root, c, 2); err != nil {
		t.Fatal(err)
	}
	h.m.closeAll()
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	h2.m.Recover()
	if h2.state(c) != "gone" {
		t.Fatalf("a copy below its floor is served after a restart: %s", h2.state(c))
	}
	if _, err := os.Stat(cdir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the stale copy stays: %v", err)
	}
	if h2.state(d) != StateLocal {
		t.Fatalf("a copy with no floor: %s", h2.state(d))
	}
}

// Issue 70 (finding 12): a sandbox that moved away and comes back is adopted over its older copy here, which ends as
// moved; an adoption below the floor is refused.
func TestASandboxComingBackReplacesItsOlderCopy(t *testing.T) {
	st := &fakeStore{}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	id, c := h.goLocal()
	fetched := filepath.Join(root, ".fetch")
	copyTree(t, c.LocalDir(), fetched)
	again := filepath.Join(root, ".fetch2")
	copyTree(t, c.LocalDir(), again)
	if err := h.m.AdoptLocal(me, id, fetched, 3); err != nil {
		t.Fatalf("the adoption over an older copy: %v", err)
	}
	s, err := h.m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	epoch := s.epoch.Load()
	if epoch != 3 || len(st.deleted) != 0 {
		t.Fatalf("after the adoption: epoch %d, deleted %v", epoch, st.deleted)
	}
	if got, bad := epochFloor(root, id); bad || got != 3 {
		t.Fatalf("the floor is %d (unreadable=%v)", got, bad)
	}
	done, _, err := h.m.Use(context.Background(), me, id)
	if err != nil {
		t.Fatalf("its first call: %v", err)
	}
	done()
	// Another fetch at a lower epoch is refused, and stays.
	if err := h.m.AdoptLocal(me, id, again, 2); !errors.Is(err, ErrAdoptRefused) {
		t.Fatalf("an adoption below the floor: %v", err)
	}
}

// The store's head says this host's copy no longer counts (Manager.Moved): a holder at the same epoch or a newer one
// ends it as moved, never as its owner's delete, and the host never serves it again at that epoch; a notice below
// this copy's epoch is left alone; a notice for a sandbox not here raises its floor all the same.
func TestTheStoresMovedNoticeEndsTheCopyAsMoved(t *testing.T) {
	st := &fakeStore{}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	ctx := context.Background()
	a, _ := h.goLocal()
	s, _ := h.m.get(me, a)
	s.epoch.Store(3)
	h.m.Moved(ctx, me.Team, a, 2)
	if h.state(a) != StateLocal {
		t.Fatalf("a notice below the copy's epoch ended it: %s", h.state(a))
	}
	h.m.Moved(ctx, "another-team", a, 3)
	if h.state(a) != StateLocal {
		t.Fatalf("a notice naming another team ended it: %s", h.state(a))
	}
	h.m.Moved(ctx, me.Team, a, 3) // another holder at the same epoch
	if h.state(a) != "gone" || len(st.deleted) != 0 || len(st.forgot) != 1 {
		t.Fatalf("after the notice: %s, deleted %v, forgot %v", h.state(a), st.deleted, st.forgot)
	}
	if got, bad := epochFloor(root, a); bad || got != 4 {
		t.Fatalf("the floor is %d (unreadable=%v), want 4", got, bad)
	}
	h.m.Moved(ctx, me.Team, "h1-elsewhere", 5)
	if got, bad := epochFloor(root, "h1-elsewhere"); bad || got != 6 {
		t.Fatalf("the floor of a sandbox not here is %d (unreadable=%v), want 6", got, bad)
	}
}

// A sandbox created on this host starts at epoch 1, in memory and in its record.
func TestACreatedSandboxStartsAtEpochOne(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	s, _ := h.m.get(me, id)
	rec, err := readRecord(c.LocalDir())
	if err != nil || s.epoch.Load() != 1 || rec.Epoch != 1 {
		t.Fatalf("epoch %d, record %+v %v", s.epoch.Load(), rec.Epoch, err)
	}
}

// Issues 70 and 495: a sandbox moved to another host never gets a host_stopped or set_aside ending after a restart,
// and a sandbox that previously got an ending here clears it when adopted back at a newer epoch.
func TestMovedAndStaleCopiesLeaveNoEndingsAndReturningSandboxClearsOldEnding(t *testing.T) {
	st := &fakeStore{}
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Store: st})
	h.m.EnableLeases()

	// 1. An active sandbox (with a .live marker and no checkpoint) ended as moved must not become host_stopped on restart.
	liveMoved, _ := h.create()
	h.m.Stop([]string{liveMoved}, map[string]int{liveMoved: 2})

	// 2. A local sandbox below its epoch floor deleted during Recover must not get a set_aside ending.
	stale, _ := h.goLocal()
	if err := raiseEpochFloor(root, stale, 2); err != nil {
		t.Fatal(err)
	}

	// 3. A sandbox that got a no_lease ending here and returns via AdoptLocal at a higher epoch clears its old ending.
	returning, rc := h.goLocal()
	saved := filepath.Join(t.TempDir(), "returning")
	copyTree(t, rc.LocalDir(), saved)
	if s, err := h.m.get(me, returning); err == nil {
		h.m.takeAndEnd(s, endNoLease)
	}
	if _, err := h.m.get(me, returning); func() bool { e, ok := errEnded(err); return !ok || e.Code != "no_lease" }() {
		t.Fatalf("setup: expected no_lease ending, got %v", err)
	}
	fetched := filepath.Join(root, ".fetch-returning")
	copyTree(t, saved, fetched)
	if err := h.m.AdoptLocal(me, returning, fetched, 3); err != nil {
		t.Fatalf("re-adopting after no_lease: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, endedDir, returning)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale ending file kept after adoption: %v", err)
	}
	h.m.Stop([]string{returning}, map[string]int{returning: 4})
	if _, err := h.m.get(me, returning); err != ErrNotFound {
		t.Fatalf("after moving away again, got %v (want plain ErrNotFound)", err)
	}

	// Restart and verify none of liveMoved, stale, or returning got a spurious ending.
	h.m.closeAll()
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	h2.m.Recover()
	for _, id := range []string{liveMoved, stale, returning} {
		_, err := h2.m.get(me, id)
		if e, ok := errEnded(err); ok {
			t.Fatalf("%s got spurious ending %q after restart: %v", id, e.Code, err)
		}
		if err != ErrNotFound {
			t.Fatalf("%s after restart: %v, want ErrNotFound", id, err)
		}
	}
}
