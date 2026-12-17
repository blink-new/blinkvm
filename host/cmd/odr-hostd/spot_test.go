package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/secretproxy"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

func TestSpotWatcherIMDSv2PollingAndTriggerHook(t *testing.T) {
	var tokenCalls atomic.Int32
	var actionCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest/api/token":
			n := tokenCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("tok-" + string(rune('0'+n))))
		case "/latest/meta-data/spot/instance-action":
			n := actionCalls.Add(1)
			if n == 1 {
				// Simulate expired token -> watcher refreshes token.
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if n == 2 {
				// Normal operation: no notice yet.
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"action":"terminate","time":"2026-12-10T18:02:00Z"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	gotCh := make(chan SpotNotice, 2)
	w := &SpotWatcher{
		BaseURL:      srv.URL,
		PollInterval: 15 * time.Millisecond,
		Client:       srv.Client(),
		OnInterrupt: func(n SpotNotice) {
			gotCh <- n
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go w.Run(ctx)

	select {
	case n := <-gotCh:
		if n.Action != "terminate" || n.Time.Format(time.RFC3339) != "2026-12-10T18:02:00Z" {
			t.Fatalf("unexpected SpotNotice: %+v", n)
		}
		if tokenCalls.Load() < 2 {
			t.Fatalf("expected IMDSv2 token refresh after 401, got %d token calls", tokenCalls.Load())
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for IMDSv2 SpotNotice")
	}

	// Test deterministic Trigger() simulation hook without IMDS.
	hookCh := make(chan SpotNotice, 1)
	sim := &SpotWatcher{
		BaseURL:      "http://127.0.0.1:1", // unreachable on purpose
		PollInterval: time.Hour,
		OnInterrupt: func(n SpotNotice) {
			hookCh <- n
		},
	}
	simCtx, simCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer simCancel()
	go sim.Run(simCtx)
	want := SpotNotice{Action: "terminate", Time: time.Date(2026, 12, 10, 19, 0, 0, 0, time.UTC)}
	if !sim.Trigger(want) {
		t.Fatal("first Trigger() returned false")
	}
	if sim.Trigger(want) {
		t.Fatal("second Trigger() should be ignored (at-most-once)")
	}
	select {
	case n := <-hookCh:
		if n.Action != want.Action || !n.Time.Equal(want.Time) {
			t.Fatalf("Trigger() returned %+v, want %+v", n, want)
		}
	case <-simCtx.Done():
		t.Fatal("timed out waiting for Trigger() SpotNotice")
	}
}

func findHostInfo(t *testing.T, m *sbx.Manager, o sbx.Owner, id string) sbx.Info {
	t.Helper()
	for _, info := range m.List(o) {
		if info.ID == id {
			return info
		}
	}
	t.Fatalf("sandbox %s not found in manager", id)
	return sbx.Info{}
}

func TestSpotInterruptionFlushesMarksInterruptedAndRecoversOnHostB(t *testing.T) {
	ctx := context.Background()
	bucket := newAESBucket(t)
	var muA sync.Mutex
	var sentA []control.Msg
	var bridgeA *storedBridge
	mgrA, stoA, brA, _ := makeTestHost(t, "host-a", bucket, func(m control.Msg) {
		muA.Lock()
		sentA = append(sentA, m)
		muA.Unlock()
		switch m.Type {
		case "sign-image":
			go bridgeA.HandleMessage(ctx, control.Msg{
				Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:min(16, len(m.Manifest))],
			})
		case "stored-keys-request":
			_, e1 := wireKeyEntry(m.ID, 1, 0xA1)
			go bridgeA.HandleMessage(ctx, control.Msg{
				Type: "stored-keys", ReqID: m.ReqID, Team: m.Team, ID: m.ID, Epoch: m.Epoch,
				Keys: []control.KeyEntry{e1},
			})
		}
	})
	bridgeA = brA

	// Host B with Recover hook wired (as in serve.go).
	var muB sync.Mutex
	var sentB []control.Msg
	var bridgeB *storedBridge
	localRootB := filepath.Join(t.TempDir(), "local-b")
	if err := os.MkdirAll(localRootB, 0o750); err != nil {
		t.Fatal(err)
	}
	rtB := &testLocalRuntime{root: localRootB}
	mgrB := sbx.New(rtB, sbx.Options{Max: 8, LocalRootLocked: true}, "host-b")
	mgrB.EnableLeases()
	blinkB := &stored.BlinkStore{Bin: "blink-store", Bucket: "test-bucket", Region: "us-east-1"}
	wokenCh := make(chan control.Msg, 1)
	bridgeB = newStoredBridge(storedBridgeOptions{
		HostID: "host-b",
		Blink:  blinkB,
		Send: func(_ context.Context, m control.Msg) error {
			m = wireRoundTrip(t, m)
			muB.Lock()
			sentB = append(sentB, m)
			muB.Unlock()
			switch m.Type {
			case "stored-keys-request":
				_, e1 := wireKeyEntry(m.ID, 1, 0xA1)
				_, e2 := wireKeyEntry(m.ID, 2, 0xB2)
				go bridgeB.HandleMessage(ctx, control.Msg{
					Type: "stored-keys", ReqID: m.ReqID, Team: m.Team, ID: m.ID, Epoch: m.Epoch,
					Keys: []control.KeyEntry{e1, e2},
				})
			case "woken":
				wokenCh <- m
			}
			return nil
		},
		Adopt:             mgrB.AdoptLocal,
		Recover:           mgrB.RecoverAdopted,
		ApplySecretPolicy: mgrB.ApplySecretPolicy,
		HasSecretProxy:    mgrB.HasSecretProxy,
		EvictLocal:        mgrB.MovedReleased,
		DeleteLocal:       mgrB.DeleteLocal,
		HasLive:           mgrB.HasLive,
		LocalRoot:         localRootB,
		ReqTimeout:        3 * time.Second,
	})
	stoB, err := stored.New(stored.Options{
		HostID:     "host-b",
		Root:       localRootB,
		Backend:    bucket,
		Controller: bridgeB,
		Manager:    sbxStoreAdapter{mgrB},
		BaseDir:    func(stored.Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridgeB.SetStore(stoB)
	mgrB.SetStore(stoB, func(string) string { return "sandbox-default:1" })

	// Seed a sandbox on Host A with custom checkpoint config and initial payload.
	owner := sbx.Owner{Team: "acme", Session: "ses_1"}
	id := "hA-spot1"
	stage := filepath.Join(mgrA.LocalRoot(), ".seed-"+id)
	if err := os.MkdirAll(stage, 0o750); err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(map[string]any{
		"id": id, "team": owner.Team, "session": owner.Session, "template": "default",
		"created": time.Now().UTC(), "gen": 1, "checkpointUnixNano": time.Now().UnixNano(),
		"epoch": 1, "checkpointSeconds": 30, "autoRecover": true, "checkpointRev": 1,
	})
	if err := os.WriteFile(filepath.Join(stage, "sandbox.json"), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "mem.bin"), []byte("final-spot-state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mgrA.AdoptLocal(owner, id, stage, 1); err != nil {
		t.Fatalf("AdoptLocal on Host A: %v", err)
	}
	// Seed checkpoint into Host A's stored queue (as happens when a local/running checkpoint runs).
	if err := stoA.Checkpointed(ctx, stored.Ref{Team: owner.Team, ID: id}, 1, 1, 1, filepath.Join(mgrA.LocalRoot(), id)); err != nil {
		t.Fatalf("Host A Checkpointed: %v", err)
	}

	// Simulate 2-minute Spot interruption notice on Host A!
	var reported atomic.Int32
	notice := SpotNotice{Action: "terminate", Time: time.Date(2026, 12, 10, 18, 2, 0, 0, time.UTC)}
	flushAndMarkInterrupted(
		ctx,
		time.Now().Add(5*time.Second),
		notice,
		mgrA,
		stoA,
		func(_ context.Context, m control.Msg) error {
			muA.Lock()
			sentA = append(sentA, wireRoundTrip(t, m))
			muA.Unlock()
			return nil
		},
		func() { reported.Add(1) },
	)

	// Verify Host A marked the sandbox interrupted, reported state, and sent spot-interrupted frame.
	infoA := findHostInfo(t, mgrA, owner, id)
	if infoA.State != sbx.StateInterrupted {
		t.Fatalf("Host A state = %q, want interrupted", infoA.State)
	}
	if reported.Load() < 1 {
		t.Fatalf("expected ReportNow to be called after MarkInterrupted")
	}
	muA.Lock()
	var spotStates []string
	for _, m := range sentA {
		if m.Type == "spot-interrupted" && m.NoticeTime == notice.Time.Format(time.RFC3339) {
			spotStates = append(spotStates, m.State)
		}
	}
	muA.Unlock()
	if len(spotStates) < 2 || spotStates[0] != "flushing" || spotStates[len(spotStates)-1] != sbx.StateInterrupted {
		t.Fatalf("Host A spot-interrupted states = %v, want [flushing ... interrupted]", spotStates)
	}

	// Verify final encrypted checkpoint is committed in S3 bucket!
	head, _, err := bucket.GetHead(ctx, stored.Ref{Team: owner.Team, ID: id})
	if err != nil || len(head.Chain) == 0 {
		t.Fatalf("expected committed checkpoint head in bucket, got head=%+v err=%v", head, err)
	}

	// First verify RequireSecretPolicy without SecretPolicy fails closed on wake-stored.
	_, e1 := wireKeyEntry(id, 1, 0xA1)
	_, e2 := wireKeyEntry(id, 2, 0xB2)
	bridgeB.HandleMessage(ctx, control.Msg{
		Type:                "wake-stored",
		ReqID:               "rec-denied",
		Team:                owner.Team,
		ID:                  id,
		Session:             owner.Session,
		Epoch:               2,
		Nonce:               "nonce-rec-denied",
		Recover:             true,
		RequireSecretPolicy: true,
		Keys:                []control.KeyEntry{e1, e2},
	})
	select {
	case denied := <-wokenCh:
		if denied.Error == "" {
			t.Fatalf("expected wake-stored without required secret policy to reply with error, got %+v", denied)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for fail-closed woken reply")
	}

	wantExpires := time.Now().Add(45 * time.Minute).Truncate(time.Second)
	bridgeB.HandleMessage(ctx, control.Msg{
		Type:      "wake-stored",
		ReqID:     "rec-1",
		Team:      owner.Team,
		ID:        id,
		Session:   owner.Session,
		Epoch:     2,
		Nonce:     "nonce-rec-1",
		Recover:   true,
		ExpiresMs: wantExpires.UnixMilli(),
		Keys:      []control.KeyEntry{e1, e2},
	})

	select {
	case woken := <-wokenCh:
		if woken.Error != "" {
			t.Fatalf("Host B wake-stored recover failed: %+v", woken)
		}
		if woken.Paused == nil || *woken.Paused {
			t.Fatalf("expected woken.Paused=false on recovery, got %+v", woken)
		}
		if woken.State != sbx.StateActive {
			t.Fatalf("expected woken.State=active on recovery, got %+v", woken)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Host B woken reply")
	}

	// Verify Host B holds the recovered sandbox with restored bytes and periodic checkpoints disabled.
	infoB := findHostInfo(t, mgrB, owner, id)
	if infoB.State != sbx.StateActive || infoB.CheckpointSeconds != 0 || !infoB.AutoRecover || !infoB.Expires.Equal(wantExpires) {
		t.Fatalf("Host B recovered info mismatch: %+v (want expires %v)", infoB, wantExpires)
	}
	raw, err := os.ReadFile(filepath.Join(mgrB.LocalRoot(), id, "mem.bin"))
	if err != nil || string(raw) != "final-spot-state" {
		t.Fatalf("Host B restored payload = %q (err=%v), want final-spot-state", string(raw), err)
	}
}

func TestValidateIMDSBaseURLAndImmediate401Retry(t *testing.T) {
	for _, okURL := range []string{
		"http://169.254.169.254",
		"http://127.0.0.1:18080",
		"http://localhost:18080",
		"http://[::1]:18080",
	} {
		if got := validateIMDSBaseURL(okURL); got != okURL {
			t.Fatalf("validateIMDSBaseURL(%q) = %q, want %q", okURL, got, okURL)
		}
	}
	for _, badURL := range []string{
		"http://169.254.170.2",
		"https://example.com",
		"file:///etc/passwd",
		"http://10.0.0.1",
	} {
		if got := validateIMDSBaseURL(badURL); got != defaultIMDSBaseURL {
			t.Fatalf("validateIMDSBaseURL(%q) = %q, want fallback %q", badURL, got, defaultIMDSBaseURL)
		}
	}

	var calls atomic.Int32
	var firstPollUnixNano atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest/api/token" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("fresh-tok"))
			return
		}
		if calls.Add(1) == 1 {
			firstPollUnixNano.Store(time.Now().UnixNano())
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"action":"terminate","time":"2026-12-10T18:02:00Z"}`))
	}))
	defer srv.Close()

	got := make(chan SpotNotice, 1)
	w := &SpotWatcher{
		BaseURL:      srv.URL,
		PollInterval: 300 * time.Millisecond,
		Client:       srv.Client(),
		OnInterrupt:  func(n SpotNotice) { got <- n },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go w.Run(ctx)
	select {
	case n := <-got:
		if n.Action != "terminate" {
			t.Fatalf("unexpected notice: %+v", n)
		}
		retryElapsed := time.Since(time.Unix(0, firstPollUnixNano.Load()))
		if retryElapsed >= 250*time.Millisecond {
			t.Fatalf("401 retry took %v (want immediate retry well below PollInterval 300ms)", retryElapsed)
		}
	case <-ctx.Done():
		t.Fatal("expected immediate retry after IMDSv2 401 without waiting PollInterval")
	}
}

func TestWakeStoredSecretPolicyPreValidationAndPostAdoptCleanup(t *testing.T) {
	ctx := context.Background()
	bucket := newAESBucket(t)
	owner := sbx.Owner{Team: "acme", Session: "ses_1"}

	// Seed a checkpoint whose localRecord carries secretPolicyRequired=true into S3 via Host A.
	var bridgeA *storedBridge
	mgrA, stoA, brA, _ := makeTestHost(t, "host-a", bucket, func(m control.Msg) {
		switch m.Type {
		case "sign-image":
			go bridgeA.HandleMessage(ctx, control.Msg{
				Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:min(16, len(m.Manifest))],
			})
		case "stored-keys-request":
			_, e1 := wireKeyEntry(m.ID, 1, 0xC1)
			go bridgeA.HandleMessage(ctx, control.Msg{
				Type: "stored-keys", ReqID: m.ReqID, Team: m.Team, ID: m.ID, Epoch: m.Epoch,
				Keys: []control.KeyEntry{e1},
			})
		}
	})
	bridgeA = brA

	id := "hA-sec1"
	stageA := filepath.Join(mgrA.LocalRoot(), ".seed-"+id)
	if err := os.MkdirAll(stageA, 0o750); err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(map[string]any{
		"id": id, "team": owner.Team, "session": owner.Session, "template": "default",
		"created": time.Now().UTC(), "gen": 1, "checkpointUnixNano": time.Now().UnixNano(),
		"epoch": 1, "secretPolicyRequired": true,
	})
	if err := os.WriteFile(filepath.Join(stageA, "sandbox.json"), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageA, "mem.bin"), []byte("secret-vm"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mgrA.AdoptLocal(owner, id, stageA, 1); err != nil {
		t.Fatalf("AdoptLocal on Host A: %v", err)
	}
	if err := stoA.Checkpointed(ctx, stored.Ref{Team: owner.Team, ID: id}, 1, 1, 1, filepath.Join(mgrA.LocalRoot(), id)); err != nil {
		t.Fatalf("Checkpointed: %v", err)
	}
	if err := stoA.Flush(ctx, time.Now().Add(5*time.Second)); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	// Host B without secret proxy: pre-fetch rejects invalid policy AND rejects valid policy when HasSecretProxy=false
	// before sto.Fetch or Adopt ever runs.
	localRootB := filepath.Join(t.TempDir(), "local-b")
	if err := os.MkdirAll(localRootB, 0o750); err != nil {
		t.Fatal(err)
	}
	mgrB := sbx.New(&testLocalRuntime{root: localRootB}, sbx.Options{Max: 8, LocalRootLocked: true}, "host-b")
	mgrB.EnableLeases()
	wokenCh := make(chan control.Msg, 4)
	var adoptCalls atomic.Int32
	var deleteCalls atomic.Int32
	var bridgeB *storedBridge
	bridgeB = newStoredBridge(storedBridgeOptions{
		HostID: "host-b",
		Blink:  &stored.BlinkStore{Bin: "blink-store", Bucket: "test-bucket", Region: "us-east-1"},
		Send: func(_ context.Context, m control.Msg) error {
			m = wireRoundTrip(t, m)
			if m.Type == "woken" {
				wokenCh <- m
			}
			return nil
		},
		Adopt: func(o sbx.Owner, sid, dir string, epoch int64) error {
			adoptCalls.Add(1)
			return mgrB.AdoptLocal(o, sid, dir, epoch)
		},
		Recover:           mgrB.RecoverAdopted,
		ApplySecretPolicy: mgrB.ApplySecretPolicy,
		HasSecretProxy:    mgrB.HasSecretProxy,
		EvictLocal: func(ctx context.Context, team, sid string, epoch int64) bool {
			deleteCalls.Add(1)
			return mgrB.MovedReleased(ctx, team, sid, epoch)
		},
		DeleteLocal: mgrB.DeleteLocal,
		HasLive:     mgrB.HasLive,
		LocalRoot:   localRootB,
		ReqTimeout:  3 * time.Second,
	})
	stoB, err := stored.New(stored.Options{
		HostID: "host-b", Root: localRootB, Backend: bucket,
		Controller: bridgeB, Manager: sbxStoreAdapter{mgrB},
		BaseDir: func(stored.Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridgeB.SetStore(stoB)
	mgrB.SetStore(stoB, func(string) string { return "sandbox-default:1" })

	_, e1 := wireKeyEntry(id, 1, 0xC1)
	_, e2 := wireKeyEntry(id, 2, 0xD2)

	// 1. Invalid SecretPolicy fails before Fetch/Adopt.
	bridgeB.HandleMessage(ctx, control.Msg{
		Type: "wake-stored", ReqID: "bad-pol", Team: owner.Team, ID: id, Session: owner.Session,
		Epoch: 2, Nonce: "n-bad-pol", Recover: true, RequireSecretPolicy: true,
		SecretPolicy: &secretproxy.Policy{SandboxID: id, Mode: "invalid-mode"},
		Keys:         []control.KeyEntry{e1, e2},
	})
	if w := <-wokenCh; w.Error == "" {
		t.Fatalf("expected error for invalid secret policy, got %+v", w)
	}
	if adoptCalls.Load() != 0 {
		t.Fatalf("adopt was called %d times on invalid policy, want 0", adoptCalls.Load())
	}

	// 2. Valid SecretPolicy on host with HasSecretProxy=false fails before Fetch/Adopt.
	bridgeB.HandleMessage(ctx, control.Msg{
		Type: "wake-stored", ReqID: "no-proxy", Team: owner.Team, ID: id, Session: owner.Session,
		Epoch: 2, Nonce: "n-no-proxy", Recover: true, RequireSecretPolicy: true,
		SecretPolicy: &secretproxy.Policy{SandboxID: id, Mode: secretproxy.ModeOpen},
		Keys:         []control.KeyEntry{e1, e2},
	})
	if w := <-wokenCh; w.Error == "" {
		t.Fatalf("expected error when host lacks secret proxy, got %+v", w)
	}
	if adoptCalls.Load() != 0 {
		t.Fatalf("adopt was called %d times when host lacks secret proxy, want 0", adoptCalls.Load())
	}

	// 3. Post-adopt failure (checkpoint's localRecord has secretPolicyRequired=true while message omits policy):
	// RecoverAdopted returns ErrSecretPolicyRequired, bridge calls DeleteLocal and removes sandbox from m.live.
	bridgeB.HandleMessage(ctx, control.Msg{
		Type: "wake-stored", ReqID: "post-adopt", Team: owner.Team, ID: id, Session: owner.Session,
		Epoch: 2, Nonce: "n-post-adopt", Recover: true,
		Keys: []control.KeyEntry{e1, e2},
	})
	if w := <-wokenCh; w.Error == "" {
		t.Fatalf("expected fail-closed error on secretPolicyRequired checkpoint, got %+v", w)
	}
	if adoptCalls.Load() != 1 || deleteCalls.Load() != 1 {
		t.Fatalf("adoptCalls=%d deleteCalls=%d, want 1 and 1", adoptCalls.Load(), deleteCalls.Load())
	}
	if mgrB.HasLive(owner.Team, id) {
		t.Fatal("sandbox remained in m.live after post-adopt secret policy failure")
	}

	// 4. Non-recover wake-stored whose post-adopt applySecretPolicy fails also cleans up via DeleteLocal.
	localRootC := filepath.Join(t.TempDir(), "local-c")
	if err := os.MkdirAll(localRootC, 0o750); err != nil {
		t.Fatal(err)
	}
	mgrC := sbx.New(&testLocalRuntime{root: localRootC}, sbx.Options{Max: 8, LocalRootLocked: true}, "host-c")
	mgrC.EnableLeases()
	wokenC := make(chan control.Msg, 2)
	var delC atomic.Int32
	bridgeC := newStoredBridge(storedBridgeOptions{
		HostID: "host-c",
		Blink:  &stored.BlinkStore{Bin: "blink-store", Bucket: "test-bucket", Region: "us-east-1"},
		Send: func(_ context.Context, m control.Msg) error {
			if m.Type == "woken" {
				wokenC <- wireRoundTrip(t, m)
			}
			return nil
		},
		Adopt:   mgrC.AdoptLocal,
		Recover: mgrC.RecoverAdopted,
		ApplySecretPolicy: func(context.Context, string, secretproxy.Policy) (secretproxy.PolicySummary, error) {
			return secretproxy.PolicySummary{}, errors.New("nftables apply failed")
		},
		HasSecretProxy: func() bool { return true },
		EvictLocal: func(ctx context.Context, team, sid string, epoch int64) bool {
			delC.Add(1)
			return mgrC.MovedReleased(ctx, team, sid, epoch)
		},
		DeleteLocal: mgrC.DeleteLocal,
		HasLive:     mgrC.HasLive,
		LocalRoot:   localRootC,
		ReqTimeout:  3 * time.Second,
	})
	stoC, err := stored.New(stored.Options{
		HostID: "host-c", Root: localRootC, Backend: bucket,
		Controller: bridgeC, Manager: sbxStoreAdapter{mgrC},
		BaseDir: func(stored.Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridgeC.SetStore(stoC)
	mgrC.SetStore(stoC, func(string) string { return "sandbox-default:1" })

	_, e3 := wireKeyEntry(id, 3, 0xE3)
	bridgeC.HandleMessage(ctx, control.Msg{
		Type: "wake-stored", ReqID: "non-rec-fail", Team: owner.Team, ID: id, Session: owner.Session,
		Epoch: 3, Nonce: "n-non-rec-fail", Recover: false, RequireSecretPolicy: true,
		SecretPolicy: &secretproxy.Policy{SandboxID: id, Mode: secretproxy.ModeOpen},
		Keys:         []control.KeyEntry{e1, e2, e3},
	})
	if w := <-wokenC; w.Error == "" {
		t.Fatalf("expected error on non-recover applySecretPolicy failure, got %+v", w)
	}
	if delC.Load() != 1 || mgrC.HasLive(owner.Team, id) {
		t.Fatalf("delC=%d HasLive=%v, want 1 and false", delC.Load(), mgrC.HasLive(owner.Team, id))
	}
	// Shared S3 checkpoint must remain intact (not tombstoned) so another healthy host can still recover it.
	head, _, err := bucket.GetHead(ctx, stored.Ref{Team: owner.Team, ID: id})
	if err != nil || head.Deleted {
		t.Fatalf("S3 head after post-adopt eviction = %+v (err=%v), want non-deleted checkpoint", head, err)
	}
}
