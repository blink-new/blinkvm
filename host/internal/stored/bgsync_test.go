package stored

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func bgTestKey(id string, epoch int64) Key {
	var raw [32]byte
	for i := range raw {
		raw[i] = byte(epoch) + byte(i)
	}
	return NewKey(id, epoch, raw)
}

func TestFetchHeldTimedDefersBaseSyncAndUploadWaits(t *testing.T) {
	ctx := context.Background()
	be := newMemBackend()
	r := Ref{Team: "acme", ID: "sb-bg-1", Template: "default", Base: "z1.v1"}

	// Host A uploads checkpoint 1.
	hostA, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: be, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	k1 := bgTestKey(r.ID, 1)
	if err := hostA.SetKeys(r, 1, []Key{k1}); err != nil {
		t.Fatal(err)
	}
	if err := hostA.Checkpointed(ctx, r, 1, 1, 1, writeCheckpoint(t, t.TempDir(), r.ID, 1)); err != nil {
		t.Fatal(err)
	}
	if err := hostA.Upload(ctx, r.ID); err != nil {
		t.Fatal(err)
	}

	// Host B fetches at epoch 2: FetchHeldTimed writes state.json with BaseUnsynced=true and syncs base-<seq> asynchronously.
	rootB := t.TempDir()
	hostB, err := newStoredT(t, Options{
		HostID: "host-b", Root: rootB, Backend: be, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	k2 := bgTestKey(r.ID, 2)
	outDir := filepath.Join(t.TempDir(), "fetched")
	h, release, _, err := hostB.FetchHeldTimed(ctx, r, 2, "nonce-2", []Key{k1, k2}, outDir)
	if err != nil {
		t.Fatalf("FetchHeldTimed: %v", err)
	}
	release()
	if len(h.Chain) != 1 {
		t.Fatalf("fetched chain len = %d, want 1", len(h.Chain))
	}

	// Wait for background sync to record completion in memory without rewriting state.json.
	hostB.WaitBackgroundSync()

	// Next checkpoint on Host B uploads incrementally (chain length 2, not restarted) and clears BaseUnsynced on save.
	if err := hostB.Checkpointed(ctx, r, 2, 2, 1, writeCheckpoint(t, t.TempDir(), r.ID, 2)); err != nil {
		t.Fatal(err)
	}
	if err := hostB.Upload(ctx, r.ID); err != nil {
		t.Fatalf("incremental Upload after FetchHeldTimed: %v", err)
	}
	st, _, err := hostB.load(r.ID)
	if err != nil || st == nil {
		t.Fatalf("load after Upload: %+v %v", st, err)
	}
	if st.BaseUnsynced {
		t.Fatal("expected BaseUnsynced=false after Upload")
	}
	headAfter, _, err := be.GetHead(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(headAfter.Chain) != 2 {
		t.Fatalf("chain len after incremental upload = %d, want 2 (base sync preserved incremental chain)", len(headAfter.Chain))
	}
}

func TestPersistedBaseUnsyncedRestartPreservesChainAndMissingBaseFallsBack(t *testing.T) {
	ctx := context.Background()
	be := newMemBackend()
	r := Ref{Team: "acme", ID: "sb-bg-crash", Template: "default", Base: "z1.v1"}

	// Host A uploads checkpoint 1.
	hostA, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: be, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	k1 := bgTestKey(r.ID, 1)
	if err := hostA.SetKeys(r, 1, []Key{k1}); err != nil {
		t.Fatal(err)
	}
	if err := hostA.Checkpointed(ctx, r, 1, 1, 1, writeCheckpoint(t, t.TempDir(), r.ID, 1)); err != nil {
		t.Fatal(err)
	}
	if err := hostA.Upload(ctx, r.ID); err != nil {
		t.Fatal(err)
	}

	// Host B fetches at epoch 2.
	rootB := t.TempDir()
	hostB, err := newStoredT(t, Options{
		HostID: "host-b", Root: rootB, Backend: be, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	k2 := bgTestKey(r.ID, 2)
	_, release, _, err := hostB.FetchHeldTimed(ctx, r, 2, "nonce-2", []Key{k1, k2}, filepath.Join(t.TempDir(), "fetched"))
	if err != nil {
		t.Fatalf("FetchHeldTimed: %v", err)
	}
	release()
	hostB.WaitBackgroundSync()

	// Case 1: Daemon restarts while state.json still has BaseUnsynced=true and base-<seq> is intact on disk:
	// restarted Host B syncs base-<seq> and uploads incrementally (preserving committed chain, len 2).
	hostB2, err := newStoredT(t, Options{
		HostID: "host-b", Root: rootB, Backend: be, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := hostB2.SetKeys(r, 2, []Key{k1, k2}); err != nil {
		t.Fatal(err)
	}
	if err := hostB2.Checkpointed(ctx, r, 2, 2, 1, writeCheckpoint(t, t.TempDir(), r.ID, 2)); err != nil {
		t.Fatal(err)
	}
	if err := hostB2.Upload(ctx, r.ID); err != nil {
		t.Fatalf("Upload after daemon restart with intact base: %v", err)
	}
	headInc, _, err := be.GetHead(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(headInc.Chain) != 2 {
		t.Fatalf("chain len after restart with intact base = %d, want 2 (incremental chain preserved)", len(headInc.Chain))
	}

	// Case 2: Simulate hard power loss BEFORE startBaseSync wrote base-<seq>.synced (base-<seq> directory still exists
	// on disk, possibly zero-filled/unsynced, but sibling .synced marker is absent): upload MUST NOT trust base-<seq>
	// and must fall back cleanly to a full delta over StartBase (chain len 1, BaseUnsynced cleared).
	rootC := t.TempDir()
	hostC, err := newStoredT(t, Options{
		HostID: "host-c", Root: rootC, Backend: be, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	k3 := bgTestKey(r.ID, 3)
	h3, relC, _, err := hostC.FetchHeldTimed(ctx, r, 3, "nonce-3", []Key{k1, k2, k3}, filepath.Join(t.TempDir(), "fetched-c"))
	if err != nil {
		t.Fatalf("FetchHeldTimed C: %v", err)
	}
	relC()
	hostC.WaitBackgroundSync()
	lastSeq := h3.Chain[len(h3.Chain)-1].Seq
	if _, err := os.Stat(hostC.baseSynced(r.ID, lastSeq)); err != nil {
		t.Fatalf("expected base-%d.synced marker after WaitBackgroundSync: %v", lastSeq, err)
	}
	// Remove ONLY the .synced marker while keeping base-<seq> on disk to simulate power loss mid-SyncTree.
	if err := os.Remove(hostC.baseSynced(r.ID, lastSeq)); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(rootC, ".stored", r.ID, "state.json")
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var st state
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if !st.BaseUnsynced {
		t.Fatal("expected state.json on disk to retain BaseUnsynced=true")
	}

	hostC2, err := newStoredT(t, Options{
		HostID: "host-c", Root: rootC, Backend: be, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := hostC2.SetKeys(r, 3, []Key{k1, k2, k3}); err != nil {
		t.Fatal(err)
	}
	if err := hostC2.Checkpointed(ctx, r, 3, 3, 1, writeCheckpoint(t, t.TempDir(), r.ID, 3)); err != nil {
		t.Fatal(err)
	}
	if err := hostC2.Upload(ctx, r.ID); err != nil {
		t.Fatalf("Upload after simulated power-loss without .synced marker: %v", err)
	}
	headAfter, _, err := be.GetHead(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(headAfter.Chain) != 1 {
		t.Fatalf("chain len without .synced marker = %d, want 1 (clean full delta over StartBase)", len(headAfter.Chain))
	}
	stAfter, _, err := hostC2.load(r.ID)
	if err != nil || stAfter == nil {
		t.Fatal(err)
	}
	if stAfter.BaseUnsynced {
		t.Fatal("expected BaseUnsynced=false after clean full delta upload")
	}
}

func TestForgetSynchronizesWithInFlightBaseSync(t *testing.T) {
	ctx := context.Background()
	be := newMemBackend()
	r := Ref{Team: "acme", ID: "sb-bg-forget", Template: "default", Base: "z1.v1"}

	hostA, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: be, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	k1 := bgTestKey(r.ID, 1)
	if err := hostA.SetKeys(r, 1, []Key{k1}); err != nil {
		t.Fatal(err)
	}
	if err := hostA.Checkpointed(ctx, r, 1, 1, 1, writeCheckpoint(t, t.TempDir(), r.ID, 1)); err != nil {
		t.Fatal(err)
	}
	if err := hostA.Upload(ctx, r.ID); err != nil {
		t.Fatal(err)
	}

	hostB, err := newStoredT(t, Options{
		HostID: "host-b", Root: t.TempDir(), Backend: be, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	k2 := bgTestKey(r.ID, 2)
	_, release, _, err := hostB.FetchHeldTimed(ctx, r, 2, "nonce-2", []Key{k1, k2}, filepath.Join(t.TempDir(), "fetched"))
	if err != nil {
		t.Fatalf("FetchHeldTimed: %v", err)
	}
	release()

	// Immediately forget while startBaseSync is racing in the background.
	if err := hostB.Forget(ctx, r, 2); err != nil {
		t.Fatalf("Forget during in-flight background sync: %v", err)
	}
	hostB.WaitBackgroundSync()
	st, _, err := hostB.load(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st != nil {
		t.Fatalf("state survived Forget during background sync: %+v", st)
	}
}
