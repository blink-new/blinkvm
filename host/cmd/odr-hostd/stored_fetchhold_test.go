package main

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

// countingAdapter is the store's manager adapter with the disk it holds counted.
type countingAdapter struct {
	sbxStoreAdapter
	mu   sync.Mutex
	held int64
}

func (a *countingAdapter) ReserveDisk(n int64) (func(), error) {
	release, err := a.sbxStoreAdapter.ReserveDisk(n)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.held += n
	a.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			release()
			a.mu.Lock()
			a.held -= n
			a.mu.Unlock()
		})
	}, nil
}

func (a *countingAdapter) now() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.held
}

// A wake from the store gives back the disk its fetch held once the adoption has booked the fetched checkpoint, before
// the sandbox is activated: activation admits its own disk and must never see the fetch's hold beside the adopted copy.
func TestAWakeGivesBackItsFetchHoldBeforeActivation(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	sbxID := "hA-sbx1"
	ref := stored.Ref{Team: "acme", ID: sbxID, Template: "default", Base: "sandbox-default:1"}
	_, k1Wire := wireKeyEntry(sbxID, 1, 0x11)
	_, k2Wire := wireKeyEntry(sbxID, 2, 0x22)

	// Host A uploads the sandbox's checkpoint.
	var bridgeA *storedBridge
	mgrA, stoA, bA, _ := makeTestHost(t, "hA", bucket, func(m control.Msg) {
		if m.Type == "sign-image" {
			bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:16]}))
		}
	})
	bridgeA = bA
	seedLiveLocal(t, mgrA, "acme", sbxID, "ses_1", 1, "payload")
	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "stored-keys", ID: sbxID, Team: "acme", Epoch: 1, Keys: []control.KeyEntry{k1Wire}}))
	ck := filepath.Join(t.TempDir(), "ck-a1")
	writePlainLocalCheckpoint(t, ck, "acme", sbxID, "ses_1", 1, "payload")
	if err := stoA.Checkpointed(ctx, ref, 1, 1, 100, ck); err != nil {
		t.Fatal(err)
	}
	if err := stoA.Upload(ctx, sbxID); err != nil {
		t.Fatal(err)
	}

	// Host B wakes it: its fetch holds 1 MiB; the recover (activation) step sees what is still held then.
	localRoot := filepath.Join(t.TempDir(), "local")
	if err := os.MkdirAll(localRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	mgrB := sbx.New(&testLocalRuntime{root: localRoot}, sbx.Options{Max: 8, LocalRootLocked: true}, "hB")
	mgrB.EnableLeases()
	adapter := &countingAdapter{sbxStoreAdapter: sbxStoreAdapter{mgrB}}
	woken := make(chan control.Msg, 2)
	var heldAtActivation int64 = -1
	bridgeB := newStoredBridge(storedBridgeOptions{
		HostID: "hB",
		Blink:  &stored.BlinkStore{Bin: "blink-store", Bucket: "test-bucket", Region: "us-east-1"},
		Send: func(_ context.Context, m control.Msg) error {
			if m.Type == "woken" {
				woken <- m
			}
			return nil
		},
		Adopt: mgrB.AdoptLocal,
		Recover: func(ctx context.Context, o sbx.Owner, id string, opts sbx.RecoverOptions) (sbx.Info, error) {
			heldAtActivation = adapter.now()
			return mgrB.RecoverAdopted(ctx, o, id, opts)
		},
		DeleteLocal: mgrB.DeleteLocal,
		HasLive:     mgrB.HasLive,
		LocalRoot:   localRoot,
		ReqTimeout:  3 * time.Second,
	})
	stoB, err := stored.New(stored.Options{
		HostID: "hB", Root: localRoot, Backend: bucket, Controller: bridgeB, Manager: adapter,
		BaseDir:    func(stored.Ref) (string, error) { return "", nil },
		FetchBytes: func(string, []stored.Delta) int64 { return 1 << 20 },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridgeB.SetStore(stoB)
	mgrB.SetStore(stoB, func(string) string { return "sandbox-default:1" })
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "wake-stored", ReqID: "wake-2", ID: sbxID, Team: "acme", Session: "ses_1", Template: "default",
		Base: "sandbox-default:1", Epoch: 2, Nonce: "nonce-2", Recover: true,
		Keys: []control.KeyEntry{k1Wire, k2Wire},
	}))
	var w control.Msg
	select {
	case w = <-woken:
	case <-time.After(5 * time.Second):
		t.Fatal("no woken reply")
	}
	if w.Error != "" {
		t.Fatalf("wake: %+v", w)
	}
	if heldAtActivation != 0 {
		t.Fatalf("activation saw %d bytes still held by the fetch, want 0", heldAtActivation)
	}
	if adapter.now() != 0 {
		t.Fatalf("%d bytes held after the wake", adapter.now())
	}
}

// A recovery wake whose sandbox cannot be activated on the target (no vCPUs or memory for its VM) is refused, the
// adopted copy gone, as never admitted: the target holds nothing of it, so the controller recovers it on another host
// at once with no fence to wait for (odr-hostd sends no stop proof). A resend of that wake gets the same answer. Only
// a sandbox whose lifetime ended with onTimeout: "pause" comes back paused, as a success.
func TestARecoveryThatCannotActivateIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name    string
		recover func(*sbx.Manager) func(context.Context, sbx.Owner, string, sbx.RecoverOptions) (sbx.Info, error)
		paused  bool
		// lingers: the failed VM's VMM outlived its kill, so the host cannot prove it holds nothing.
		lingers bool
	}{
		{name: "no room", recover: func(*sbx.Manager) func(context.Context, sbx.Owner, string, sbx.RecoverOptions) (sbx.Info, error) {
			return func(context.Context, sbx.Owner, string, sbx.RecoverOptions) (sbx.Info, error) {
				return sbx.Info{Paused: true}, sbx.ErrHostFull
			}
		}},
		{name: "no room, its VMM lingering", lingers: true, recover: func(*sbx.Manager) func(context.Context, sbx.Owner, string, sbx.RecoverOptions) (sbx.Info, error) {
			return func(context.Context, sbx.Owner, string, sbx.RecoverOptions) (sbx.Info, error) {
				return sbx.Info{Paused: true}, sbx.ErrHostFull
			}
		}},
		{name: "paused on timeout", paused: true, recover: func(*sbx.Manager) func(context.Context, sbx.Owner, string, sbx.RecoverOptions) (sbx.Info, error) {
			return func(context.Context, sbx.Owner, string, sbx.RecoverOptions) (sbx.Info, error) {
				return sbx.Info{Paused: true, State: sbx.StateLocal}, nil
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			bucket := newAESBucket(t)
			sbxID := "hA-sbx1"
			ref := stored.Ref{Team: "acme", ID: sbxID, Template: "default", Base: "sandbox-default:1"}
			_, k1Wire := wireKeyEntry(sbxID, 1, 0x11)
			_, k2Wire := wireKeyEntry(sbxID, 2, 0x22)
			var bridgeA *storedBridge
			mgrA, stoA, bA, _ := makeTestHost(t, "hA", bucket, func(m control.Msg) {
				if m.Type == "sign-image" {
					bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:16]}))
				}
			})
			bridgeA = bA
			seedLiveLocal(t, mgrA, "acme", sbxID, "ses_1", 1, "payload")
			bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "stored-keys", ID: sbxID, Team: "acme", Epoch: 1, Keys: []control.KeyEntry{k1Wire}}))
			ck := filepath.Join(t.TempDir(), "ck-a1")
			writePlainLocalCheckpoint(t, ck, "acme", sbxID, "ses_1", 1, "payload")
			if err := stoA.Checkpointed(ctx, ref, 1, 1, 100, ck); err != nil {
				t.Fatal(err)
			}
			if err := stoA.Upload(ctx, sbxID); err != nil {
				t.Fatal(err)
			}
			localRoot := filepath.Join(t.TempDir(), "local")
			if err := os.MkdirAll(localRoot, 0o750); err != nil {
				t.Fatal(err)
			}
			mgrB := sbx.New(&testLocalRuntime{root: localRoot}, sbx.Options{Max: 8, LocalRootLocked: true}, "hB")
			mgrB.EnableLeases()
			woken := make(chan control.Msg, 2)
			bridgeB := newStoredBridge(storedBridgeOptions{
				HostID: "hB",
				Blink:  &stored.BlinkStore{Bin: "blink-store", Bucket: "test-bucket", Region: "us-east-1"},
				Send: func(_ context.Context, m control.Msg) error {
					if m.Type == "woken" {
						woken <- m
					}
					return nil
				},
				Adopt:      mgrB.AdoptLocal,
				Recover:    tc.recover(mgrB),
				EvictLocal: mgrB.MovedReleased,
				Released: func(id string, epoch int64) (int64, bool) {
					floor, ok := mgrB.Released(id, epoch)
					return floor, ok && !tc.lingers
				},
				DeleteLocal: mgrB.DeleteLocal,
				HasLive:     mgrB.HasLive,
				LocalRoot:   localRoot,
				ReqTimeout:  3 * time.Second,
			})
			stoB, err := stored.New(stored.Options{
				HostID: "hB", Root: localRoot, Backend: bucket, Controller: bridgeB, Manager: sbxStoreAdapter{mgrB},
				BaseDir: func(stored.Ref) (string, error) { return "", nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			bridgeB.SetStore(stoB)
			mgrB.SetStore(stoB, func(string) string { return "sandbox-default:1" })
			bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
				Type: "wake-stored", ReqID: "wake-2", ID: sbxID, Team: "acme", Session: "ses_1", Template: "default",
				Base: "sandbox-default:1", Epoch: 2, Nonce: "nonce-2", Recover: true,
				Keys: []control.KeyEntry{k1Wire, k2Wire},
			}))
			var w control.Msg
			select {
			case w = <-woken:
			case <-time.After(5 * time.Second):
				t.Fatal("no woken reply")
			}
			if tc.paused {
				if w.Error != "" || w.Paused == nil || !*w.Paused {
					t.Fatalf("a sandbox paused at the end of its lifetime = %+v, want a paused success", w)
				}
				return
			}
			if tc.lingers {
				// Not provably gone: a plain error, which the controller fences; never "never admitted".
				if w.Error == "" || w.NotAdmitted {
					t.Fatalf("a refusal whose VMM lingers = %+v, want a plain error", w)
				}
				return
			}
			if w.Error == "" || !w.NotAdmitted || w.Epoch != 2 || w.Nonce != "nonce-2" {
				t.Fatalf("a recovery with no room to activate = %+v, want a refusal the controller moves on from", w)
			}
			if mgrB.HasLive("acme", sbxID) {
				t.Fatal("the refused recovery left its adopted copy")
			}
			bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
				Type: "wake-stored", ReqID: "wake-2b", ID: sbxID, Team: "acme", Session: "ses_1", Template: "default",
				Base: "sandbox-default:1", Epoch: 2, Nonce: "nonce-2", Recover: true,
				Keys: []control.KeyEntry{k1Wire, k2Wire},
			}))
			select {
			case w = <-woken:
			case <-time.After(5 * time.Second):
				t.Fatal("no reply to the resend")
			}
			if !w.NotAdmitted || w.ReqID != "wake-2b" {
				t.Fatalf("a resend of the refused wake = %+v, want the same refusal", w)
			}
		})
	}
}
