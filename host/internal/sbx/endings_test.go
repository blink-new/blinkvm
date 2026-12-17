package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

// Issue 495: a sandbox that ends without its owner's delete tells its owner why, and keeps telling after a restart:
// the lease sweep's quarantine (no_lease), a stop that could not move a sandbox without a checkpoint (host_stopped),
// and a VM that ended with no checkpoint (vm_ended). Another owner still gets a bare not found, and the ID is never
// taken again.
func TestASandboxThatEndedWithoutItsOwnersDeleteSaysWhy(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	ended := func(m *Manager, id, code string) {
		t.Helper()
		_, err := m.get(me, id)
		e, ok := errEnded(err)
		if !ok || e.Code != code || !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: %v", id, err)
		}
		if _, err := m.get(Owner{Team: "other", Session: "s"}, id); err != ErrNotFound {
			t.Fatalf("another owner of %s: %v", id, err)
		}
	}
	// The lease sweep quarantines a local sandbox's checkpoint.
	lease, _ := h.goLocal()
	if s, err := h.m.get(me, lease); err == nil {
		h.m.takeAndEnd(s, endNoLease)
	}
	ended(h.m, lease, "no_lease")
	// A VM that ends with no checkpoint.
	died, c := h.create()
	c.sid = died
	c.kill()
	waitFor(t, func() bool { _, err := h.m.get(me, died); return err != nil })
	ended(h.m, died, "vm_ended")
	// A stop that cannot move a sandbox without a checkpoint.
	lost, lc := h.create()
	lc.sid = lost
	lc.failLocal.Store(true)
	h.m.closeAll()
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	h2.m.Recover()
	for id, code := range map[string]string{lease: "no_lease", died: "vm_ended", lost: "host_stopped"} {
		ended(h2.m, id, code)
	}
	// The API's answer, and the ID is not taken again.
	_, err := h2.m.get(me, lost)
	rr := httptest.NewRecorder()
	fail(rr, err)
	if rr.Code != http.StatusNotFound || !strings.Contains(rr.Body.String(), `"code":"sandbox_ended"`) ||
		!strings.Contains(rr.Body.String(), `"reason":"host_stopped"`) {
		t.Fatalf("the answer: %d %s", rr.Code, rr.Body.String())
	}
	if _, err := h2.m.CreateAs(context.Background(), me, "t2", false, lost); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("a create under an ended sandbox's ID: %v", err)
	}
	// Old endings go at the next start.
	h3 := newIdleHarness(t, root, Options{})
	h3.now = h2.now.Add(endingsFor + time.Hour)
	h3.m.Recover()
	if _, err := h3.m.get(me, lost); err != ErrNotFound {
		t.Fatalf("an ending past its time: %v", err)
	}
}

// Issue 495: the IDs controller-carried creates took survive a restart, so a replayed create under one is refused even
// once its sandbox and every mark are gone.
func TestTakenIDsSurviveARestart(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id := "h1-" + fmt.Sprintf("%016x", 0xabc)
	if _, err := h.m.CreateAs(context.Background(), me, "t2", false, id); err != nil {
		t.Fatal(err)
	}
	if err := h.m.Destroy(me, id); err != nil {
		t.Fatal(err)
	}
	h.m.closeAll()
	if _, err := os.Stat(filepath.Join(root, spentName)); err != nil {
		t.Fatal(err)
	}
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	h2.m.Recover()
	if idMarkedDeleted(root, id) {
		t.Fatal("setup: the delete mark stands")
	}
	if _, err := h2.m.CreateAs(context.Background(), me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("a replayed create after a restart: %v", err)
	}
}

// Issue 495, the review of PR 567: the two endings that answered a bare 404, the 7-day limit, and the spent ID.
// A sandbox the restart scan sets aside says so (set_aside); one that ran with no checkpoint when the daemon crashed
// says so too (host_stopped, from its create's marker); an ending older than 7 days is no longer answered and the
// manager's tick drops it from disk, while its ID stays taken for good; a delete mark goes only after its ID is
// flushed into the spent file.
func TestTheRestartGivesEveryUnservedSandboxAnEnding(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	aside, c := h.goLocal()
	// A record beside a wake in progress: the scan sets the only copy aside.
	b, err := os.ReadFile(filepath.Join(c.LocalDir(), recordName))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.LocalDir(), wakingName), b, 0o640); err != nil {
		t.Fatal(err)
	}
	crashed, _ := h.create() // running, no checkpoint
	crash := snapshot(t, root)
	h2 := newIdleHarness(t, crash, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	if n := h2.m.Recover(); n != 0 {
		t.Fatalf("the restart served %d", n)
	}
	for id, code := range map[string]string{aside: "set_aside", crashed: "host_stopped"} {
		_, err := h2.m.get(me, id)
		if e, ok := errEnded(err); !ok || e.Code != code {
			t.Fatalf("%s: %v, want %s", id, err, code)
		}
	}
	if ents, _ := os.ReadDir(filepath.Join(crash, liveDir)); len(ents) != 0 {
		t.Fatalf("create markers left after the restart: %v", ents)
	}
	// Eight days on, neither is answered and the tick drops them from disk, while both IDs stay taken.
	h2.advance(8 * 24 * time.Hour)
	if _, err := h2.m.get(me, aside); err != ErrNotFound {
		t.Fatalf("an ending older than 7 days: %v", err)
	}
	h2.m.expire()
	if _, err := os.Stat(filepath.Join(crash, endedDir, aside)); !os.IsNotExist(err) {
		t.Fatalf("an ending older than 7 days stays on disk: %v", err)
	}
	// The ID is never taken again, after its ending stops being answered too: a quarantined copy may still name it.
	if _, err := h2.m.CreateAs(context.Background(), me, "t2", false, aside); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("a create under an ended sandbox's ID, 8 days on: %v", err)
	}
	if h2.m.rootLock != nil {
		h2.m.rootLock() // the first daemon is gone
	}
	h3 := newIdleHarness(t, crash, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	h3.now = h2.now
	h3.m.Recover()
	if _, err := h3.m.CreateAs(context.Background(), me, "t2", false, crashed); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("after a restart, a create under an ended sandbox's ID: %v", err)
	}
}

func TestADeleteMarkGoesOnlyAfterItsIDIsSpent(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, _ := h.goLocal()
	if err := h.m.Destroy(me, id); err != nil {
		t.Fatal(err)
	}
	if idMarkedDeleted(root, id) {
		t.Fatal("the mark stands after the last copy went")
	}
	b, err := os.ReadFile(filepath.Join(root, spentName))
	if err != nil || !strings.Contains(string(b), id+"\n") {
		t.Fatalf("the spent file: %q %v", b, err)
	}
}

// The follow-ups to PR 567's review (issue 495): a torn record of another sandbox never blocks a host_stopped ending;
// an ID whose delete a restart finishes is taken at once; a restart puts back a checkpoint a failed move left at
// <id>.old; and a copy whose owner's delete an older daemon began gets no "an operator can restore it" ending.
func TestTheRestartFollowUpsOfIssue495(t *testing.T) {
	ctx := context.Background()
	opts := Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second}
	t.Run("a torn record elsewhere", func(t *testing.T) {
		root := t.TempDir()
		h := newIdleHarness(t, root, opts)
		_, c := h.goLocal()
		torn := filepath.Join(root, "torn")
		if err := os.MkdirAll(torn, 0o750); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(c.LocalDir(), recordName))
		_ = os.WriteFile(filepath.Join(torn, recordName), b[:len(b)/2], 0o640)
		crashed, _ := h.create()
		h2 := newIdleHarness(t, snapshot(t, root), opts)
		h2.m.Recover()
		if _, err := h2.m.get(me, crashed); !isEnded(err, "host_stopped") {
			t.Fatalf("with another sandbox's record torn: %v", err)
		}
	})
	t.Run("a delete the restart finishes", func(t *testing.T) {
		root := t.TempDir()
		h := newIdleHarness(t, root, opts)
		id, _ := h.goLocal()
		crash := snapshot(t, root)
		if err := markIDDeleted(crash, id); err != nil { // the delete's mark was flushed, then the daemon crashed
			t.Fatal(err)
		}
		h2 := newIdleHarness(t, crash, opts)
		h2.m.Recover()
		if idMarkedDeleted(crash, id) {
			t.Fatal("the restart did not finish the delete")
		}
		if _, err := h2.m.get(me, id); err != ErrNotFound {
			t.Fatalf("a sandbox its owner deleted: %v, want a bare not found (no ending)", err)
		}
		if _, err := h2.m.CreateAs(ctx, me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
			t.Fatalf("a replayed create after the restart finished the delete: %v", err)
		}
	})
	t.Run("a checkpoint at <id>.old", func(t *testing.T) {
		root := t.TempDir()
		h := newIdleHarness(t, root, opts)
		id, c := h.goLocal()
		crash := snapshot(t, root)
		dir := filepath.Join(crash, filepath.Base(c.LocalDir()))
		if err := os.Rename(dir, dir+".old"); err != nil {
			t.Fatal(err)
		}
		h2 := newIdleHarness(t, crash, opts)
		if n := h2.m.Recover(); n != 1 {
			t.Fatalf("the restart served %d, want the checkpoint put back", n)
		}
		if _, err := h2.m.get(me, id); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("its own torn record", func(t *testing.T) {
		root := t.TempDir()
		h := newIdleHarness(t, root, opts)
		saved, c := h.goLocal()
		cloneName := filepath.Base(c.LocalDir())
		if cloneName == saved {
			t.Fatalf("setup: expected clone dir %q to differ from sandbox ID %q", cloneName, saved)
		}
		crashed, _ := h.create()
		crash := snapshot(t, root)
		recPath := filepath.Join(crash, cloneName, recordName)
		b, err := os.ReadFile(recPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(recPath, b[:len(b)/2], 0o640); err != nil {
			t.Fatal(err)
		}
		// Backwards compatibility with older .live markers: owner-only JSON still gets host_stopped; empty is ignored.
		legacyID := "h1-00000000000000d1"
		emptyID := "h1-00000000000000d2"
		ownerJSON, _ := json.Marshal(me)
		if err := os.WriteFile(filepath.Join(crash, liveDir, legacyID), ownerJSON, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(crash, liveDir, emptyID), nil, 0o640); err != nil {
			t.Fatal(err)
		}
		h2 := newIdleHarness(t, crash, opts)
		t.Cleanup(func() { h2.m.closeAll() })
		h2.m.Recover()
		if _, err := h2.m.get(me, saved); err != ErrNotFound {
			t.Fatalf("with its own record torn: %v, want bare ErrNotFound", err)
		}
		if _, err := h2.m.get(me, crashed); !isEnded(err, "host_stopped") {
			t.Fatalf("unrelated sandbox beside torn record: %v, want host_stopped", err)
		}
		if _, err := h2.m.get(me, legacyID); !isEnded(err, "host_stopped") {
			t.Fatalf("legacy owner-only live marker: %v, want host_stopped", err)
		}
		if _, err := h2.m.get(me, emptyID); err != ErrNotFound {
			t.Fatalf("empty live marker: %v, want bare ErrNotFound", err)
		}
	})
	t.Run("a woken checkpoint at <id>.old", func(t *testing.T) {
		newFakeProcs(t)
		root := t.TempDir()
		h := newIdleHarness(t, root, opts)
		id, c := h.goLocal()
		crash := snapshot(t, root)
		dir := filepath.Join(crash, filepath.Base(c.LocalDir()))
		wake, _ := json.Marshal(wakeInfo{PID: 42, Start: 1, Boot: "boot-1"})
		if err := os.WriteFile(filepath.Join(dir, wakeName), wake, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(dir, recordName), filepath.Join(dir, retiredName)); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(dir, dir+".old"); err != nil {
			t.Fatal(err)
		}
		h2 := newIdleHarness(t, crash, opts)
		t.Cleanup(func() { h2.m.closeAll() })
		if n := h2.m.Recover(); n != 1 {
			t.Fatalf("the restart served %d, want the retired checkpoint put back", n)
		}
		s, err := h2.m.get(me, id)
		if err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		events := append([]Event(nil), s.events...)
		s.mu.Unlock()
		if !slices.ContainsFunc(events, func(e Event) bool { return e.Type == "rolled_back" }) {
			t.Fatalf("restored retired <id>.old missing rolled_back event: %+v", events)
		}
	})
	t.Run("a delete an older daemon began", func(t *testing.T) {
		root := t.TempDir()
		h := newIdleHarness(t, root, opts)
		id, c := h.goLocal()
		crash := snapshot(t, root)
		_ = os.WriteFile(filepath.Join(crash, filepath.Base(c.LocalDir()), deletedName), nil, 0o640)
		h2 := newIdleHarness(t, crash, opts)
		h2.m.Recover()
		if _, err := h2.m.get(me, id); err != ErrNotFound {
			t.Fatalf("a sandbox its owner deleted: %v, want a bare not found", err)
		}
		if _, err := h2.m.CreateAs(ctx, me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
			t.Fatalf("replayed create after legacy delete in memory: %v, want ErrIDTaken", err)
		}
		h2.m.closeAll()
		h3 := newIdleHarness(t, crash, opts)
		t.Cleanup(func() { h3.m.closeAll() })
		h3.m.Recover()
		if _, err := h3.m.CreateAs(ctx, me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
			t.Fatalf("replayed create after legacy delete and restart: %v, want ErrIDTaken", err)
		}
	})
}

func TestVMOnlyEndHasNoBareNotFoundGap(t *testing.T) {
	opts := Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second}
	for range 10 {
		root := t.TempDir()
		h := newIdleHarness(t, root, opts)
		id, c := h.create()
		c.sid = id
		errCh := make(chan error, 1)
		go func() {
			for {
				if _, err := h.m.get(me, id); err != nil {
					errCh <- err
					return
				}
			}
		}()
		c.kill()
		if err := <-errCh; !isEnded(err, "vm_ended") {
			h.m.closeAll()
			t.Fatalf("observed %v immediately after VM exit, want vm_ended without a bare 404 gap", err)
		}
		h.m.closeAll()
	}
}

func TestCreateAsRefusedWhileEndIsInFlight(t *testing.T) {
	ctx := context.Background()
	opts := Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second}
	for _, tc := range []struct {
		name     string
		why      endReason
		wantCode string
	}{
		{name: "owner delete", why: endOwner},
		{name: "lease drop", why: endNoLease, wantCode: "no_lease"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			h := newIdleHarness(t, root, opts)
			t.Cleanup(func() { h.m.closeAll() })
			id, _ := h.create() // direct Create does not populate m.spent upfront
			s, err := h.m.get(me, id)
			if err != nil {
				t.Fatal(err)
			}
			// Hold s.mu across takeFor (as takeAndEnd does) and keep it held so end pauses before touching disk.
			s.mu.Lock()
			endCh, taken := h.m.takeFor(s, tc.why, true)
			if !taken {
				s.mu.Unlock()
				t.Fatal("takeFor returned false")
			}
			s.gone = true
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer h.m.finishEnding(s.id, endCh, true)
				h.m.end(s, tc.why)
			}()
			_, getErr := h.m.get(me, id)
			if tc.wantCode == "" {
				if getErr != ErrNotFound {
					s.mu.Unlock()
					<-done
					t.Fatalf("owner delete while end paused: %v, want bare ErrNotFound", getErr)
				}
			} else if !isEnded(getErr, tc.wantCode) {
				s.mu.Unlock()
				<-done
				t.Fatalf("%s while end paused: %v, want %s", tc.name, getErr, tc.wantCode)
			}
			if idMarkedDeleted(root, id) {
				s.mu.Unlock()
				<-done
				t.Fatal("setup: delete mark already written while s.mu was held")
			}
			_, createErr := h.m.CreateAs(ctx, me, "t2", false, id)
			s.mu.Unlock()
			<-done
			if !errors.Is(createErr, ErrIDTaken) {
				t.Fatalf("CreateAs while end was in flight: %v, want ErrIDTaken", createErr)
			}
		})
	}
}

func TestDeletedIDsCannotBeReusedAcrossSurvivingMarkAndUnmarkedDelete(t *testing.T) {
	ctx := context.Background()
	opts := Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second}
	t.Run("surviving delete mark removed live after Recover", func(t *testing.T) {
		root := t.TempDir()
		h := newIdleHarness(t, root, opts)
		id, c := h.goLocal()
		crash := snapshot(t, root)
		if _, err := quarantine.Move(crash, filepath.Base(c.LocalDir()), layer, "kept for test"); err != nil {
			t.Fatal(err)
		}
		if err := markIDDeleted(crash, id); err != nil {
			t.Fatal(err)
		}
		h2 := newIdleHarness(t, crash, opts)
		t.Cleanup(func() { h2.m.closeAll() })
		h2.m.Recover()
		if !idMarkedDeleted(crash, id) {
			t.Fatal("setup: delete mark should stay while the quarantined copy exists")
		}
		// Simulate odr-hostd quarantine remove dropping the quarantined item and its delete mark while h2 runs.
		items, err := quarantine.List(crash)
		if err != nil || len(items) == 0 {
			t.Fatalf("quarantine.List: %v (%d items)", err, len(items))
		}
		for _, it := range items {
			if err := os.RemoveAll(it.Path()); err != nil {
				t.Fatal(err)
			}
		}
		dropMarkIfUnused(crash, id)
		if idMarkedDeleted(crash, id) {
			t.Fatal("setup: delete mark remained after removing quarantined copy")
		}
		if _, err := h2.m.CreateAs(ctx, me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
			t.Fatalf("CreateAs after surviving delete mark was dropped live: %v, want ErrIDTaken", err)
		}
	})
	t.Run("unmarked owner delete stays spent across restart", func(t *testing.T) {
		root := t.TempDir()
		h := newIdleHarness(t, root, opts)
		id, _ := h.goLocal()
		s, err := h.m.get(me, id)
		if err != nil {
			t.Fatal(err)
		}
		fail := func(string) error { return errors.New("mark blocked") }
		prev := failMark.Swap(&fail)
		t.Cleanup(func() { failMark.Store(prev) })
		if !h.m.takeAndEnd(s, endOwner) {
			t.Fatal("takeAndEnd returned false")
		}
		failMark.Store(prev)
		if idMarkedDeleted(root, id) {
			t.Fatal("setup: delete mark unexpectedly succeeded")
		}
		if _, err := h.m.CreateAs(ctx, me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
			t.Fatalf("CreateAs after unmarked owner delete: %v, want ErrIDTaken", err)
		}
		h.m.closeAll()
		h2 := newIdleHarness(t, root, opts)
		t.Cleanup(func() { h2.m.closeAll() })
		h2.m.Recover()
		if _, err := h2.m.CreateAs(ctx, me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
			t.Fatalf("CreateAs after unmarked owner delete and restart: %v, want ErrIDTaken", err)
		}
	})
}

func TestEndedCreateAsIDSurvivesSpentEvictionAndRestart(t *testing.T) {
	root := t.TempDir()
	opts := Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second}
	me := Owner{Team: "t1"}
	ctx := context.Background()
	h := newIdleHarness(t, root, opts)
	id := "h1-000000000000cafe"
	if _, err := h.m.CreateAs(ctx, me, "t2", false, id); err != nil {
		t.Fatal(err)
	}
	if err := h.m.Destroy(me, id); err != nil {
		t.Fatal(err)
	}
	// Overflow the FIFO spentOrder ring past maxSpentIDs; id was queued during CreateAs and must stay refused.
	h.m.mu.Lock()
	for i := 0; i < maxSpentIDs+16; i++ {
		h.m.spend(fmt.Sprintf("h1-%016x", i+1))
	}
	h.m.mu.Unlock()
	if _, err := h.m.CreateAs(ctx, me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("CreateAs after overflowing spentOrder: %v, want ErrIDTaken", err)
	}
	h.m.closeAll()

	// Append duplicate lines past 2*maxSpentIDs so loadSpentLocked compacts without dropping id.
	var extra strings.Builder
	for i := 0; i < maxSpentIDs+32; i++ {
		fmt.Fprintf(&extra, "h1-%016x\n", i+1)
	}
	for i := 0; i < maxSpentIDs+32; i++ {
		fmt.Fprintf(&extra, "h1-%016x\n", i+1)
	}
	f, err := os.OpenFile(filepath.Join(root, spentName), os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(extra.String()); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	h2 := newIdleHarness(t, root, opts)
	t.Cleanup(func() { h2.m.closeAll() })
	h2.m.Recover()
	if _, err := h2.m.CreateAs(ctx, me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("CreateAs after restart with compacted spent file: %v, want ErrIDTaken", err)
	}
	// Also verify loaded IDs are not queued back into spentOrder for eviction.
	h2.m.mu.Lock()
	for i := 0; i < maxSpentIDs+16; i++ {
		h2.m.spend(fmt.Sprintf("h1-%016x", 0x100000+i))
	}
	h2.m.mu.Unlock()
	if _, err := h2.m.CreateAs(ctx, me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("CreateAs after restart and spentOrder overflow: %v, want ErrIDTaken", err)
	}
}

func TestCloseAllClearsLiveBeforeWaitEndingsReturns(t *testing.T) {
	root := t.TempDir()
	opts := Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second}
	me := Owner{Team: "t1"}
	h := newIdleHarness(t, root, opts)
	id := "h1-000000000000beef"
	if _, err := h.m.CreateAs(context.Background(), me, "t2", false, id); err != nil {
		t.Fatal(err)
	}
	s, err := h.m.get(me, id)
	if err != nil {
		t.Fatal(err)
	}
	// Hold m.ending at 1 so waitEndings blocks inside closeAll, then confirm m.live is already empty.
	h.m.mu.Lock()
	h.m.ending = 1
	h.m.endingDone = make(chan struct{})
	h.m.mu.Unlock()
	done := make(chan struct{})
	go func() {
		h.m.closeAll()
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.m.mu.Lock()
		n := len(h.m.live)
		h.m.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			h.m.finishEnding("", nil, true)
			t.Fatal("m.live remained populated while closeAll waited in waitEndings")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if ch, ok := h.m.takeFor(s, endOwner, true); ok {
		h.m.finishEnding(s.id, ch, true)
		t.Fatal("takeFor succeeded while closeAll waited in waitEndings")
	}
	h.m.finishEnding("", nil, true)
	<-done
}

func isEnded(err error, code string) bool {
	e, ok := errEnded(err)
	return ok && e.Code == code
}
