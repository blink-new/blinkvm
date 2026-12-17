package sbx

import (
	"context"
	"testing"
	"time"
)

type auditPauseGate struct {
	Clone
	started chan struct{}
	release chan struct{}
}

func (c *auditPauseGate) Pause(ctx context.Context) error {
	close(c.started)
	<-c.release
	return c.Clone.Pause(ctx)
}

func TestAuditExpiryKeepsASandboxWhoseTimeoutWasExtended(t *testing.T) {
	// https://github.com/blink-new/blinkvm/issues/937
	ctx := context.Background()
	m := New(&fakeRuntime{}, Options{Max: 4}, "h-audit")
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	victim, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	blocker, _, err := m.CreateWithOptions(ctx, me, "t2", false, CreateOptions{PauseOnTimeout: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{victim.ID, blocker.ID} {
		if err := m.Expire(me, id, now.Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	s, _ := m.get(me, blocker.ID)
	gate := &auditPauseGate{Clone: s.clone, started: make(chan struct{}), release: make(chan struct{})}
	s.clone = gate
	done := make(chan struct{})
	go func() { m.expire(); close(done) }()
	select {
	case <-gate.started:
	case <-time.After(5 * time.Second):
		t.Fatal("expiry did not reach its pause phase")
	}
	// expire has already collected the delete-on-timeout victim and is waiting on another sandbox's pause.
	// The host accepts the extension before it takes the victim for deletion.
	_, at, _, extendErr := m.ExtendRev(me, victim.ID, now.Add(time.Hour))
	close(gate.release)
	<-done
	if extendErr != nil || !at.Equal(now.Add(time.Hour)) {
		t.Fatalf("extension was not accepted: %v %v", at, extendErr)
	}
	if _, err := m.Exec(ctx, me, victim.ID, "true"); err != nil {
		t.Fatalf("the successfully extended sandbox was deleted: %v", err)
	}
}

// https://github.com/blink-new/blinkvm/issues/1099: a paused sandbox has no running lifetime (as on E2B). It is never
// ended at the deadline it had before the pause, and its resume starts a new lifetime of the same length.
func TestPausedSandboxOutlivesItsPrePauseDeadline(t *testing.T) {
	ctx := context.Background()
	m := New(&fakeRuntime{}, Options{Max: 4}, "h-audit")
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	sb, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Expire(me, sb.ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, me, sb.ID); err != nil {
		t.Fatal(err)
	}
	s, _ := m.get(me, sb.ID)
	if !s.expires.IsZero() {
		t.Fatalf("a pause kept the deadline %v", s.expires)
	}
	now = now.Add(time.Hour)
	m.expire()
	if _, err := m.get(me, sb.ID); err != nil {
		t.Fatalf("the paused sandbox was ended at its old deadline: %v", err)
	}
	if _, at, _, _, err := m.ResumeFor(ctx, me, sb.ID, 0, false); err != nil || at == nil || !at.Equal(now.Add(time.Minute)) {
		t.Fatalf("the resume did not start a new lifetime of the old length: %v %v", at, err)
	}
	if _, err := m.Exec(ctx, me, sb.ID, "true"); err != nil {
		t.Fatalf("the resumed sandbox does not run: %v", err)
	}
}

// A record paused before the rule above still holds its deadline: expiry drops it instead of ending the sandbox, while
// a sandbox paused only by a lapsed lease keeps its running lifetime and ends at its deadline.
func TestExpiryDropsAPausedSandboxsOldDeadlineButEndsALeasePausedOne(t *testing.T) {
	ctx := context.Background()
	m := New(&fakeRuntime{}, Options{Max: 4}, "h-audit")
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	kept, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{kept.ID, lease.ID} {
		s, _ := m.get(me, id)
		s.mu.Lock()
		s.paused = true
		s.leasePaused = id == lease.ID
		s.expires = now.Add(-time.Second)
		s.ttl = time.Minute
		s.mu.Unlock()
	}
	m.expire()
	s, err := m.get(me, kept.ID)
	if err != nil {
		t.Fatalf("the paused sandbox was ended at its old deadline: %v", err)
	}
	s.mu.Lock()
	cleared := s.expires.IsZero()
	s.mu.Unlock()
	if !cleared {
		t.Fatal("the paused sandbox still holds its old deadline")
	}
	if _, err := m.get(me, lease.ID); err == nil {
		t.Fatal("a sandbox paused only by its lease outlived its deadline")
	}
}

// https://github.com/blink-new/blinkvm/issues/1132: a sandbox its owner paused is kept for the paused retention (30
// days by default, the controller's setting otherwise), then ended with its checkpoint, as a lifetime ends.
func TestPausedSandboxEndsWhenThePausedRetentionRunsOut(t *testing.T) {
	ctx := context.Background()
	m := New(&fakeRuntime{}, Options{Max: 4}, "h-audit")
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	sb, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	pausedAt := now
	if err := m.Pause(ctx, me, sb.ID); err != nil {
		t.Fatal(err)
	}
	info, err := auditInfo(m, sb.ID)
	if err != nil || info.PausedUntil == nil || !info.PausedUntil.Equal(pausedAt.Add(DefaultPausedRetention)) {
		t.Fatalf("the paused sandbox does not report its retention end: %v %v", info.PausedUntil, err)
	}
	now = pausedAt.Add(DefaultPausedRetention - time.Minute)
	m.expire()
	if _, err := m.get(me, sb.ID); err != nil {
		t.Fatalf("the paused sandbox ended before its retention ran out: %v", err)
	}
	// The controller's setting applies to sandboxes already paused.
	m.SetPausedRetention(24 * time.Hour)
	m.expire()
	if _, err := m.get(me, sb.ID); err == nil {
		t.Fatal("the paused sandbox outlived its retention")
	}
}

// A resume ends the paused retention: the running sandbox reports none, and a record paused before pauses were timed
// starts its retention when this host first sees it.
func TestResumeEndsThePausedRetentionAndUntimedPausesStartNow(t *testing.T) {
	ctx := context.Background()
	m := New(&fakeRuntime{}, Options{Max: 4}, "h-audit")
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	sb, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, me, sb.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.Resume(ctx, me, sb.ID); err != nil {
		t.Fatal(err)
	}
	if info, _ := auditInfo(m, sb.ID); info.PausedUntil != nil {
		t.Fatalf("a running sandbox reports a paused retention: %v", info.PausedUntil)
	}
	s, _ := m.get(me, sb.ID)
	s.mu.Lock()
	s.paused, s.pausedAt = true, time.Time{}
	s.mu.Unlock()
	now = now.Add(time.Hour)
	m.expire()
	if info, _ := auditInfo(m, sb.ID); info.PausedUntil == nil || !info.PausedUntil.Equal(now.Add(DefaultPausedRetention)) {
		t.Fatalf("an untimed pause did not start its retention now: %v", info.PausedUntil)
	}
}

func auditInfo(m *Manager, id string) (Info, error) {
	s, err := m.get(me, id)
	if err != nil {
		return Info{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return m.infoOf(s), nil
}

// A host with a controller ends no paused sandbox for its retention until the controller has named the retention, from
// construction on (before Recover, Run and EnableLeases): a restart never applies the 30-day default to a longer
// setting (issue 1132).
func TestPausedRetentionWaitsForTheControllersSetting(t *testing.T) {
	ctx := context.Background()
	// Controlled from construction, as odr-hostd with a controller URL is: its expiry loop runs before EnableLeases.
	m := New(&fakeRuntime{}, Options{Max: 4, Controlled: true}, "h-audit")
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	sb, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(ctx, me, sb.ID); err != nil {
		t.Fatal(err)
	}
	now = now.Add(DefaultPausedRetention + time.Hour)
	m.expire()
	if info, err := auditInfo(m, sb.ID); err != nil || info.PausedUntil != nil {
		t.Fatalf("the default retention applied before the controller named one: %v %v", info.PausedUntil, err)
	}
	m.SetPausedRetention(DefaultPausedRetention)
	m.expire()
	if _, err := m.get(me, sb.ID); err == nil {
		t.Fatal("the paused sandbox outlived the retention the controller named")
	}
}

// https://github.com/blink-new/blinkvm/issues/1133: a recovery that runs a sandbox its owner had paused gives it a
// running lifetime of its last length; one that keeps it paused starts its paused retention then.
func TestRecoverAPausedRecordGivesItALifetimeOrAFreshRetention(t *testing.T) {
	ctx := context.Background()
	for _, activate := range []bool{true, false} {
		m := New(&fakeRuntime{}, Options{Max: 4}, "h-audit")
		now := time.Unix(1_800_000_000, 0)
		m.now = func() time.Time { return now }
		sb, err := m.Create(ctx, me, "t2", false)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Expire(me, sb.ID, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if err := m.Pause(ctx, me, sb.ID); err != nil {
			t.Fatal(err)
		}
		now = now.Add(10 * 24 * time.Hour)
		info, err := m.RecoverAdopted(ctx, me, sb.ID, RecoverOptions{HostID: "h-audit", Epoch: 1, Activate: activate})
		if err != nil {
			t.Fatal(err)
		}
		if activate {
			if info.Paused || info.Expires == nil || !info.Expires.Equal(now.Add(time.Minute)) {
				t.Fatalf("a recovery that runs it gave it no lifetime of its last length: paused %v, expires %v", info.Paused, info.Expires)
			}
			continue
		}
		if !info.Paused || info.PausedUntil == nil || !info.PausedUntil.Equal(now.Add(DefaultPausedRetention)) {
			t.Fatalf("a recovery that keeps it paused did not start its retention then: paused %v, until %v", info.Paused, info.PausedUntil)
		}
	}
}
