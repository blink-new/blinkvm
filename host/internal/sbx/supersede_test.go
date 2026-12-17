package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

// Issue 495: a checkpoint is deleted as superseded only when the copy said to supersede it holds a newer record of the
// same sandbox. A wrong label, an older or equal copy, another sandbox's copy or an unreadable record deletes nothing.
func TestASupersededDeleteChecksTheNewerCopy(t *testing.T) {
	root := t.TempDir()
	mk := func(name, file string, rec localRecord) string {
		t.Helper()
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if file != "" {
			b, _ := json.Marshal(rec)
			if rec.ID == "torn" {
				b = b[:len(b)/2]
			}
			if err := os.WriteFile(filepath.Join(dir, file), b, 0o640); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	old := func() string { return mk("h1-a", recordName, localRecord{ID: "h1-a", Gen: 3, CheckpointN: 30}) }
	for _, c := range []struct {
		name string
		by   string
	}{
		{"an older copy", mk("by-older", recordName, localRecord{ID: "h1-a", Gen: 2, CheckpointN: 40})},
		{"the same copy", mk("by-same", recordName, localRecord{ID: "h1-a", Gen: 3, CheckpointN: 30})},
		{"another sandbox's copy", mk("by-other", recordName, localRecord{ID: "h1-b", Gen: 9, CheckpointN: 90})},
		{"an unreadable record", mk("by-torn", recordName, localRecord{ID: "torn", Gen: 9})},
		{"no record", mk("by-none", "", localRecord{})},
		{"a missing directory", filepath.Join(root, "gone")},
	} {
		dir := old()
		if err := deleteSuperseded(dir, c.by); !errors.Is(err, errNotSuperseded) {
			t.Fatalf("superseded by %s: %v", c.name, err)
		}
		if _, err := os.Lstat(dir); err != nil {
			t.Fatalf("superseded by %s: the copy went", c.name)
		}
	}
	// A newer generation, or the same generation written later, under any of a record's names, supersedes.
	for _, by := range []string{
		mk("by-newer", recordName, localRecord{ID: "h1-a", Gen: 4, CheckpointN: 10}),
		mk("by-later", retiredName, localRecord{ID: "h1-a", Gen: 3, CheckpointN: 31}),
	} {
		dir := old()
		if err := deleteSuperseded(dir, by); err != nil {
			t.Fatalf("superseded by %s: %v", filepath.Base(by), err)
		}
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("superseded by %s: the older copy stays", filepath.Base(by))
		}
	}
	// deleteCheckpoint takes only its owner's delete.
	if err := deleteCheckpoint(old(), superseded); !errors.Is(err, errNoReason) {
		t.Fatalf("deleteCheckpoint with superseded: %v", err)
	}
}

// A failed move marks its copy scratch, flushing the marker before it removes the copy's record: a crash between
// leaves <id>.new with both. The restart never finishes that move: the sandbox is served at its own checkpoint, and
// the copy is set aside, never superseding anything.
func TestAScratchMarkedCopyWithARecordFinishesNoMove(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	b, err := os.ReadFile(filepath.Join(c.dir, recordName))
	if err != nil {
		t.Fatal(err)
	}
	var rec localRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	rec.Gen++
	nb, _ := json.Marshal(rec)
	tmp := c.dir + ".new"
	if err := os.MkdirAll(tmp, 0o750); err != nil {
		t.Fatal(err)
	}
	for f, data := range map[string][]byte{recordName: nb, "local.json": []byte("{}"), scratchName: nil} {
		if err := os.WriteFile(filepath.Join(tmp, f), data, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if err := deleteSuperseded(c.dir, tmp); !errors.Is(err, errNotSuperseded) {
		t.Fatalf("a scratch-marked copy superseded the checkpoint: %v", err)
	}
	if n := recoverOn(t, root); n != 1 {
		t.Fatalf("the restart served %d, want 1", n)
	}
	got, err := readRecord(c.dir)
	if err != nil || got.ID != id || got.Gen != rec.Gen-1 {
		t.Fatalf("served %+v %v, want %s at generation %d", got, err, id, rec.Gen-1)
	}
	if _, err := os.Lstat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the scratch-marked copy stays in place: %v", err)
	}
	items, _ := quarantine.List(root)
	if len(items) != 1 || items[0].Name != filepath.Base(tmp) {
		t.Fatalf("quarantine: %+v, want the scratch-marked copy", items)
	}
}

// A sandbox's VM dies after its owner checkpointed it while it ran: that newest checkpoint becomes the one it holds,
// so its next wake loads it, never the older one it woke from.
func TestAVMThatDiesAfterARunningCheckpointWakesFromIt(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	if err := h.m.Resume(ctx, me, id); err != nil && !errors.Is(err, ErrNotPaused) {
		t.Fatal(err)
	}
	if done, _, err := h.m.Use(ctx, me, id); err == nil {
		done()
	}
	if _, err := h.m.Checkpoint(ctx, me, id); err != nil {
		t.Fatal(err)
	}
	s, _ := h.m.get(me, id)
	s.mu.Lock()
	gen := s.gen
	s.mu.Unlock()
	c.kill()
	for i := 0; i < 2500 && h.state(id) != StateLocal; i++ {
		time.Sleep(2 * time.Millisecond)
	}
	if h.state(id) != StateLocal {
		t.Fatalf("after its VM died: %s", h.state(id))
	}
	c.mu2.Lock()
	dir, pending := c.dir, c.ofRecord
	c.mu2.Unlock()
	rec, err := readRecord(dir)
	if err != nil || rec.Gen != gen || pending != "" {
		t.Fatalf("its next wake loads %s (%+v, %v), and %q waits; want generation %d", filepath.Base(dir), rec.Gen, err,
			filepath.Base(pending), gen)
	}
}

// Issue 495, the clock step: a running checkpoint fails after its record is durable (its agent did not reconnect),
// the host's clock steps back, and the sandbox moves to local. The move's copy is the newest state: its generation
// is above the failed checkpoint's, so the restart serves it and never decides by the wall clock.
func TestALateFailedRunningCheckpointAndAClockStepNeverOutrankTheMove(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	if done, _, err := h.m.Use(ctx, me, id); err == nil {
		done()
	}
	c.failLate.Store(true)
	if _, err := h.m.Checkpoint(ctx, me, id); err == nil {
		t.Fatal("the running checkpoint did not fail")
	}
	c.failLate.Store(false)
	h.advance(-time.Hour) // the clock steps back
	s, _ := h.m.get(me, id)
	s.mu.Lock()
	if err := s.clone.Pause(ctx); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	s.idle.state = StateWarm
	h.m.toLocal(ctx, s)
	local, gen, at := s.idle.state == StateLocal, s.gen, s.checkpointN
	s.mu.Unlock()
	if !local {
		t.Fatalf("the move failed: %s", h.state(id))
	}
	if n := recoverOn(t, root); n != 1 {
		t.Fatalf("the restart served %d", n)
	}
	// The move's own copy, by its generation and its time: under the old code both copies shared the generation.
	got, err := readRecord(filepath.Join(root, filepath.Base(c.LocalDir())))
	if err != nil || got.Gen != gen || got.CheckpointN != at {
		t.Fatalf("the restart serves %d at %d (%v), want the move's copy at generation %d, %d", got.Gen, got.CheckpointN,
			err, gen, at)
	}
}

// A move sets the woken checkpoint aside (<id>.old), its rename into place fails, and so does putting the old one
// back; then the VM dies. The rollback puts the checkpoint back under its name, so the sandbox is local at it.
func TestARollbackPutsBackACheckpointAFailedMoveSetAside(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	if done, _, err := h.m.Use(ctx, me, id); err == nil {
		done()
	}
	c.mu2.Lock()
	c.failStep = 5
	c.mu2.Unlock()
	s, _ := h.m.get(me, id)
	s.mu.Lock()
	_ = s.clone.Pause(ctx)
	s.idle.state = StateWarm
	h.m.toLocal(ctx, s)
	s.mu.Unlock()
	if _, err := os.Stat(c.LocalDir()); !os.IsNotExist(err) {
		t.Fatalf("the move left its checkpoint in place: %v", err)
	}
	c.kill()
	for i := 0; i < 2500 && h.state(id) != StateLocal; i++ {
		time.Sleep(2 * time.Millisecond)
	}
	s.mu.Lock()
	gen := s.gen
	s.mu.Unlock()
	if rec, err := readRecord(c.LocalDir()); h.state(id) != StateLocal || err != nil || rec.Gen != gen {
		t.Fatalf("after the VM died: %s, %+v %v (want generation %d)", h.state(id), rec, err, gen)
	}
}
