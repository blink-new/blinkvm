package sbx

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// P0 Dec 17: a failed store never ends a sandbox, and never leaves its only copy on this disk without another try. A
// sandbox its lifetime paused (onTimeout "pause") whose checkpoint the store does not take stays paused here, and its
// local checkpoint is offered again in the store's turn until the store takes it.
func TestALifetimePauseTheStoreDoesNotTakeStaysAndIsOfferedAgain(t *testing.T) {
	ctx := context.Background()
	r := newPauseRig(t, Options{})
	r.st.failCopies.Store(100) // every copy fails: S3 refusing the host's writes, a full disk
	r.s.mu.Lock()
	r.s.pauseOnTimeout = true
	r.s.expires = r.m.clock().Add(-time.Second)
	r.s.mu.Unlock()
	r.m.expire()
	waitFor(t, func() bool { return r.st.copies.Load() >= 1 }) // the lifetime pause's own offer, refused
	if got := r.state(); got != StatePaused {
		t.Fatalf("state after the refused store = %q, want paused", got)
	}
	// LocalAfter: its paused checkpoint moves to local disk and is offered again, and refused again.
	r.s.mu.Lock()
	if err := r.m.toLocal(ctx, r.s); err != nil {
		r.s.mu.Unlock()
		t.Fatalf("to local: %v", err)
	}
	noted, unstored, local := r.s.storeNoted, r.s.unstoredAt, r.s.idle.state == StateLocal
	r.s.mu.Unlock()
	if noted || !local {
		t.Fatalf("after the refused local offer: storeNoted %v, local %v", noted, local)
	}
	if unstored.IsZero() {
		t.Fatal("a paused sandbox the store did not take is never offered to it again")
	}
	if got := r.state(); got != StatePaused {
		t.Fatalf("state after the second refusal = %q, want paused", got)
	}
	// Its turn comes (within the upload spread): the idle step offers it again; the store takes it this time.
	r.st.failCopies.Store(0)
	r.s.mu.Lock()
	later := r.m.clock().Add(leaseBackUploadSpread + time.Minute)
	act := r.m.decide(ctx, r.s, later, false, 30*time.Second, true)
	if act == idleStoreLocal {
		r.m.noteCheckpointed(r.s)
	}
	noted = r.s.storeNoted
	r.s.mu.Unlock()
	if act != idleStoreLocal || !noted {
		t.Fatalf("its turn: action %v, storeNoted %v; want idleStoreLocal and the store holding it", act, noted)
	}
	if got := r.state(); got != StatePaused {
		t.Fatalf("state once stored = %q, want paused", got)
	}
}

// A sandbox whose lifetime ends with onTimeout "delete" ends as asked, and says so apart from a pause: a store error
// logged with it (its end's best-effort delete mark) is never its cause.
func TestALifetimeEndIsToldApartFromAPause(t *testing.T) {
	r := newPauseRig(t, Options{})
	r.st.failCopies.Store(100)
	r.s.mu.Lock()
	r.s.expires = r.m.clock().Add(-time.Second)
	r.s.mu.Unlock()
	logs := captureLogs(t)
	r.m.expire()
	if got := r.state(); got != "gone" {
		t.Fatalf("an onTimeout delete sandbox after its lifetime: %q, want gone", got)
	}
	if out := logs.String(); !strings.Contains(out, "lifetime over, ended (onTimeout delete)") {
		t.Fatalf("the end's log does not say why: %q", out)
	}
}

// Lead's P0 proof: an autoPause sandbox (onTimeout "pause") whose lifetime ends while every store step fails (its paused
// checkpoint, the store's copy) and while its controller is away (its lease lapsed: a deploy restarting the controller)
// is paused, never ended: every later lifetime pass leaves it paused, nothing logs a plain "lifetime over", and once
// the store works again it holds the sandbox, which resumes.
func TestAnAutoPauseSandboxWhoseStoreFailsIsPausedNeverEnded(t *testing.T) {
	ctx := context.Background()
	r := newPauseRig(t, Options{Controlled: true})
	r.m.EnableLeases()
	r.m.Leases(r.m.clock().Add(time.Hour), map[string]int{r.id: 1})
	logs := captureLogs(t)
	pausedCheckpointFail.Store(r.pc, errors.New("checkpoint: no space left on device"))
	t.Cleanup(func() { pausedCheckpointFail.Delete(r.pc) })
	r.st.failCopies.Store(1000)
	// The controller goes away (its leases stop) and the lease runs out: the sweep pauses the sandbox for its lease.
	r.s.mu.Lock()
	r.s.leaseUntil = r.m.clock().Add(-time.Second)
	r.s.pauseOnTimeout = true
	r.s.expires = r.m.clock().Add(-time.Second)
	r.s.mu.Unlock()
	r.m.sweep(ctx)
	for range 5 {
		r.m.expire()
		r.m.sweep(ctx)
		time.Sleep(20 * time.Millisecond)
	}
	if got := r.state(); got != StatePaused {
		t.Fatalf("state after its lifetime with every store step failing = %q, want paused", got)
	}
	r.s.mu.Lock()
	owner, gone := userPaused(r.s), r.s.gone
	r.s.mu.Unlock()
	if !owner || gone {
		t.Fatalf("after its lifetime: paused by its lifetime %v, gone %v; want paused, not gone", owner, gone)
	}
	out := logs.String()
	if !strings.Contains(out, "lifetime over, paused") || strings.Contains(out, "lifetime over, ended") ||
		strings.Contains(out, ": lifetime over\n") {
		t.Fatalf("lifetime logs: %q; want only \"lifetime over, paused\"", out)
	}
	// The store works again: the sandbox's checkpoint goes to disk at LocalAfter and the store takes it.
	pausedCheckpointFail.Delete(r.pc)
	r.st.failCopies.Store(0)
	r.m.Leases(r.m.clock().Add(time.Hour), map[string]int{r.id: 1})
	r.s.mu.Lock()
	err := r.m.toLocal(ctx, r.s)
	noted := r.s.storeNoted
	r.s.mu.Unlock()
	if err != nil || !noted {
		t.Fatalf("to local once the store works: %v, storeNoted %v", err, noted)
	}
	if err := r.m.Resume(ctx, me, r.id); err != nil {
		t.Fatalf("resume after the failed stores: %v", err)
	}
}

// A kill-on-timeout sandbox's lifetime end on a host with a controller writes nothing to the store (no delete mark, so
// no write grant asked for a sandbox the controller has already ended): only this host's stored state of it goes.
func TestAKillOnTimeoutEndUnderAControllerWritesNoStore(t *testing.T) {
	r := newPauseRig(t, Options{Controlled: true})
	r.s.mu.Lock()
	r.s.expires = r.m.clock().Add(-time.Second)
	r.s.mu.Unlock()
	r.m.expire()
	if got := r.state(); got != "gone" {
		t.Fatalf("a kill-on-timeout sandbox after its lifetime: %q, want gone", got)
	}
	r.st.fakeStore.mu.Lock()
	deleted, forgot := append([]string(nil), r.st.fakeStore.deleted...), append([]string(nil), r.st.fakeStore.forgot...)
	r.st.fakeStore.mu.Unlock()
	if len(deleted) != 0 || len(forgot) != 1 || forgot[0] != r.id {
		t.Fatalf("store at the end: deletes %v, forgets %v; want no delete mark and this host's state forgotten", deleted, forgot)
	}
}

// Review P1 (#2553): a sandbox paused and stored once, resumed, and paused again by its lifetime, whose new checkpoint
// the store does not take, is offered to the store again and written by a Spot flush: the store's copy of its first
// pause never stands for what it did after its resume.
func TestResumedSandboxSecondPauseRefusedStoreIsOfferedAgain(t *testing.T) {
	ctx := context.Background()
	r := newPauseRig(t, Options{})
	if p, err := r.m.PauseStored(ctx, me, r.id); err != nil || p.Stored == nil {
		t.Fatalf("first pause: %+v, %v; want stored", p, err)
	}
	if err := r.m.Resume(ctx, me, r.id); err != nil {
		t.Fatalf("resume: %v", err)
	}
	r.st.failCopies.Store(100)
	before := r.st.copies.Load()
	r.s.mu.Lock()
	r.s.pauseOnTimeout = true
	r.s.expires = r.m.clock().Add(-time.Second)
	r.s.mu.Unlock()
	r.m.expire()
	waitFor(t, func() bool { return r.st.copies.Load() > before })
	r.s.mu.Lock()
	if err := r.m.toLocal(ctx, r.s); err != nil {
		r.s.mu.Unlock()
		t.Fatalf("to local: %v", err)
	}
	gen, noted, unstored := r.s.gen, r.s.storeNoted, r.s.unstoredAt
	r.s.mu.Unlock()
	if noted || unstored.IsZero() {
		t.Fatalf("second pause's checkpoint (gen %d) refused by the store: storeNoted %v, unstoredAt %v; want not noted and offered again",
			gen, noted, unstored)
	}
	// The store works again: its turn offers it, and a Spot flush writes it too.
	r.st.failCopies.Store(0)
	r.s.mu.Lock()
	act := r.m.decide(ctx, r.s, r.m.clock().Add(leaseBackUploadSpread+time.Minute), false, 30*time.Second, true)
	r.s.mu.Unlock()
	if act != idleStoreLocal {
		t.Fatalf("its turn: %v, want idleStoreLocal", act)
	}
	if ok, tried := r.m.checkpointOne(ctx, r.s); !ok || !tried {
		t.Fatalf("Spot flush of the paused sandbox: ok %v tried %v; want its checkpoint given to the store", ok, tried)
	}
	if c, _, _ := r.st.last(); c.ref.ID != r.id || c.gen != gen {
		t.Fatalf("the store's newest copy is gen %d of %s, want gen %d", c.gen, c.ref.ID, gen)
	}
}
