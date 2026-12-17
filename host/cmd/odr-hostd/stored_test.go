package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

// aesBucket is an on-disk object-store Backend that seals every stored delta with real AES-256-GCM bound to
// (team, sandbox, seq, digest), mirroring engine/store/src/seal.rs, while local checkpoints remain unencrypted.
type aesBucket struct {
	mu   sync.Mutex
	root string
	// heads holds each sandbox's head object and ETag.
	heads map[string]struct {
		h    stored.Head
		etag string
	}
	etagN      int
	getHeadErr error
}

func (b *aesBucket) setGetHeadErr(err error) {
	b.mu.Lock()
	b.getHeadErr = err
	b.mu.Unlock()
}

func newAESBucket(t *testing.T) *aesBucket {
	t.Helper()
	return &aesBucket{
		root: filepath.Join(t.TempDir(), "s3-bucket"),
		heads: map[string]struct {
			h    stored.Head
			etag string
		}{},
	}
}

func aesNonce(seq int64, digest string) []byte {
	h := sha256.New()
	h.Write([]byte("blink-store nonce v1\x00"))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(seq))
	h.Write(b[:])
	h.Write([]byte(digest))
	return h.Sum(nil)[:12]
}

func aesAAD(team, id string, seq int64, digest string) []byte {
	var buf bytes.Buffer
	buf.WriteString("blink-store/v1\x00state/")
	buf.WriteString(team)
	buf.WriteByte(0)
	buf.WriteString(id)
	buf.WriteByte(0)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(seq))
	buf.Write(b[:])
	buf.WriteString(digest)
	return buf.Bytes()
}

type plainDeltaBundle struct {
	Files map[string][]byte `json:"files"`
	Sig   string            `json:"sig,omitempty"`
}

type storedDeltaMeta struct {
	Alg    string `json:"alg"`
	Kid    string `json:"kid"`
	Digest string `json:"digest"`
	Sig    string `json:"sig"`
}

func (b *aesBucket) MakeDelta(_ context.Context, cur, _, out string) (string, int64, error) {
	if err := os.MkdirAll(out, 0o750); err != nil {
		return "", 0, err
	}
	files := map[string][]byte{}
	ents, err := os.ReadDir(cur)
	if err != nil {
		return "", 0, err
	}
	var total int64
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(cur, e.Name()))
		if err != nil {
			return "", 0, err
		}
		files[e.Name()] = data
		total += int64(len(data))
	}
	raw, err := json.Marshal(plainDeltaBundle{Files: files})
	if err != nil {
		return "", 0, err
	}
	if err := os.WriteFile(filepath.Join(out, "plain.json"), raw, 0o600); err != nil {
		return "", 0, err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), total, nil
}

func (b *aesBucket) AttachSignature(_ context.Context, dir, token string) error {
	if token == "" {
		return errors.New("empty signature token")
	}
	return os.WriteFile(filepath.Join(dir, "sig.txt"), []byte(token), 0o600)
}

func (b *aesBucket) Put(_ context.Context, r stored.Ref, seq int64, digest, dir string, key stored.Key) (string, error) {
	if key.Kid != stored.KidOf(key.Secret) {
		return "", errors.New("key kid mismatch")
	}
	plain, err := os.ReadFile(filepath.Join(dir, "plain.json"))
	if err != nil {
		return "", err
	}
	sig, err := os.ReadFile(filepath.Join(dir, "sig.txt"))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key.Secret[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, aesNonce(seq, digest), plain, aesAAD(r.Team, r.ID, seq, digest))
	objKey := fmt.Sprintf("state/%s/%s/r%d-%s", r.Team, r.ID, seq, digest[:32])
	objDir := filepath.Join(b.root, filepath.FromSlash(objKey))
	if err := os.MkdirAll(objDir, 0o750); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(objDir, "blob.enc"), ct, 0o600); err != nil {
		return "", err
	}
	meta, _ := json.Marshal(storedDeltaMeta{
		Alg:    "aes-256-gcm",
		Kid:    key.Kid,
		Digest: digest,
		Sig:    string(sig),
	})
	if err := os.WriteFile(filepath.Join(objDir, "delta.json"), meta, 0o600); err != nil {
		return "", err
	}
	return objKey, nil
}

func (b *aesBucket) Fetch(_ context.Context, r stored.Ref, chain []stored.Delta, keys []stored.Key, _, out string) error {
	if len(chain) == 0 {
		return stored.ErrNothingStored
	}
	byKid := map[string]stored.Key{}
	for _, k := range keys {
		byKid[k.Kid] = k
	}
	merged := map[string][]byte{}
	for _, d := range chain {
		objDir := filepath.Join(b.root, filepath.FromSlash(d.Key))
		metaRaw, err := os.ReadFile(filepath.Join(objDir, "delta.json"))
		if err != nil {
			return fmt.Errorf("read delta.json %s: %w", d.Key, err)
		}
		var meta storedDeltaMeta
		if err := json.Unmarshal(metaRaw, &meta); err != nil {
			return err
		}
		k, ok := byKid[meta.Kid]
		if !ok {
			return fmt.Errorf("no key %s for delta %s (keys follow the sandbox's lease)", meta.Kid, d.Key)
		}
		ct, err := os.ReadFile(filepath.Join(objDir, "blob.enc"))
		if err != nil {
			return err
		}
		block, err := aes.NewCipher(k.Secret[:])
		if err != nil {
			return err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return err
		}
		// Associated data binds to the delta's own team & sandbox path (from object key state/<team>/<sandbox>/...).
		parts := strings.Split(d.Key, "/")
		if len(parts) < 4 {
			return fmt.Errorf("malformed object key %q", d.Key)
		}
		aadTeam, aadSandbox := parts[1], parts[2]
		plain, err := gcm.Open(nil, aesNonce(d.Seq, d.Digest), ct, aesAAD(aadTeam, aadSandbox, d.Seq, d.Digest))
		if err != nil {
			return fmt.Errorf("decrypt delta %s failed: %w", d.Key, err)
		}
		var bundle plainDeltaBundle
		if err := json.Unmarshal(plain, &bundle); err != nil {
			return err
		}
		for name, data := range bundle.Files {
			merged[name] = data
		}
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	names := make([]string, 0, len(merged))
	for n := range merged {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(out, n), merged[n], 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (b *aesBucket) GetHead(_ context.Context, r stored.Ref) (stored.Head, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.getHeadErr != nil {
		return stored.Head{}, "", b.getHeadErr
	}
	cur, ok := b.heads[r.ID]
	if !ok {
		return stored.Head{}, "", nil
	}
	cp := cur.h
	cp.Chain = append([]stored.Delta(nil), cur.h.Chain...)
	return cp, cur.etag, nil
}

func (b *aesBucket) PutHead(_ context.Context, r stored.Ref, h stored.Head, etag string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cur, ok := b.heads[r.ID]
	if etag == "" && ok {
		return false, nil
	}
	if etag != "" && (!ok || cur.etag != etag) {
		return false, nil
	}
	b.etagN++
	cp := h
	cp.Chain = append([]stored.Delta(nil), h.Chain...)
	b.heads[r.ID] = struct {
		h    stored.Head
		etag string
	}{h: cp, etag: fmt.Sprintf("etag-%d", b.etagN)}
	return true, nil
}

func (b *aesBucket) rawBytesUnder(prefix string) ([]byte, error) {
	var all []byte
	err := filepath.Walk(filepath.Join(b.root, filepath.FromSlash(prefix)), func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		all = append(all, raw...)
		return nil
	})
	return all, err
}

// testLocalRuntime is a minimal sbx.Runtime + sbx.Recoverer for testing AdoptLocal and DeleteLocal without KVM.
type testLocalRuntime struct {
	root string
}

func (r *testLocalRuntime) Restore(_ context.Context, _, _ string) (sbx.Clone, error) {
	return &testLocalClone{}, nil
}
func (r *testLocalRuntime) Templates() []string { return []string{"default"} }
func (r *testLocalRuntime) LocalRoot() string   { return r.root }
func (r *testLocalRuntime) Recover(dir string) (sbx.Clone, error) {
	return &testLocalClone{dir: dir}, nil
}

type testLocalClone struct{ dir string }

func (c *testLocalClone) Activate(context.Context) error                   { return nil }
func (c *testLocalClone) Exec(context.Context, string) (sbx.Result, error) { return sbx.Result{}, nil }
func (c *testLocalClone) Pause(context.Context) error                      { return nil }
func (c *testLocalClone) Resume(context.Context) error                     { return nil }
func (c *testLocalClone) Destroy() error                                   { return nil }
func (c *testLocalClone) LocalDir() string                                 { return c.dir }
func (c *testLocalClone) CheckpointDir() string                            { return c.dir }
func (c *testLocalClone) ToLocal(context.Context, []byte) error            { return nil }
func (c *testLocalClone) FromLocal(context.Context) error                  { return nil }

func wireKeyEntry(sandbox string, epoch int64, fill byte) (stored.Key, control.KeyEntry) {
	var sec [32]byte
	for i := range sec {
		sec[i] = fill
	}
	k := stored.NewKey(sandbox, epoch, sec)
	return k, control.KeyEntry{
		KID:     k.Kid,
		Sandbox: sandbox,
		Epoch:   epoch,
		Key:     hex.EncodeToString(sec[:]),
	}
}

// wireRoundTrip marshals and unmarshals through JSON to prove wire-format parity with the TypeScript controller.
func wireRoundTrip(t *testing.T, m control.Msg) control.Msg {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal %s: %v", m.Type, err)
	}
	var out control.Msg
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal %s: %v", m.Type, err)
	}
	return out
}

func makeTestHost(t *testing.T, hostID string, bucket *aesBucket, onSend func(control.Msg)) (*sbx.Manager, *stored.Stored, *storedBridge, *stored.BlinkStore) {
	t.Helper()
	localRoot := filepath.Join(t.TempDir(), "local")
	if err := os.MkdirAll(localRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	rt := &testLocalRuntime{root: localRoot}
	mgr := sbx.New(rt, sbx.Options{Max: 8, LocalRootLocked: true}, hostID)
	mgr.EnableLeases()
	blink := &stored.BlinkStore{Bin: "blink-store", Bucket: "test-bucket", Region: "us-east-1"}
	var bridge *storedBridge
	bridge = newStoredBridge(storedBridgeOptions{
		Blink: blink,
		Send: func(_ context.Context, m control.Msg) error {
			onSend(wireRoundTrip(t, m))
			return nil
		},
		Adopt:       mgr.AdoptLocal,
		DeleteLocal: mgr.DeleteLocal,
		Pause:       mgr.PauseAdopted,
		Released:    mgr.Released,
		HasLive:     mgr.HasLive,
		LocalRoot:   localRoot,
		ReqTimeout:  3 * time.Second,
	})
	sto, err := stored.New(stored.Options{
		HostID:     hostID,
		Root:       localRoot,
		Backend:    bucket,
		Controller: bridge,
		Manager:    sbxStoreAdapter{mgr},
		BaseDir:    func(stored.Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridge.SetStore(sto)
	mgr.SetStore(sto, func(string) string { return "sandbox-default:1" })
	return mgr, sto, bridge, blink
}

func writePlainLocalCheckpoint(t *testing.T, dir, team, id, session string, epoch int64, payload string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(map[string]any{
		"id": id, "team": team, "session": session, "template": "default",
		"created": time.Now().UTC(), "gen": 1, "checkpointUnixNano": time.Now().UnixNano(), "epoch": epoch,
	})
	if err := os.WriteFile(filepath.Join(dir, "sandbox.json"), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mem.bin"), []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
}

func seedLiveLocal(t *testing.T, mgr *sbx.Manager, team, id, session string, epoch int64, payload string) {
	t.Helper()
	stage := filepath.Join(mgr.LocalRoot(), ".seed-"+id)
	writePlainLocalCheckpoint(t, stage, team, id, session, epoch, payload)
	if err := mgr.AdoptLocal(sbx.Owner{Team: team, Session: session}, id, stage, epoch); err != nil {
		t.Fatalf("seedLiveLocal %s: %v", id, err)
	}
}

func TestDecodeStoredKeysValidationAndRedaction(t *testing.T) {
	_, valid := wireKeyEntry("hA-sbx1", 1, 0x77)
	_, parentHigher := wireKeyEntry("hA-parent", 5, 0x66)
	keys, err := DecodeStoredKeys("hA-sbx1", 2, []control.KeyEntry{valid, parentHigher})
	if err != nil || len(keys) != 2 || keys[0].Sandbox != "hA-sbx1" || keys[0].Epoch != 1 || keys[0].Kid != valid.KID {
		t.Fatalf("valid keys failed: keys=%+v err=%v", keys, err)
	}
	_, futureOwn := wireKeyEntry("hA-sbx1", 3, 0x88)
	_, dupOwnEpoch := wireKeyEntry("hA-sbx1", 1, 0x89)
	cases := []struct {
		name    string
		entries []control.KeyEntry
	}{
		{"missing sandbox", []control.KeyEntry{{KID: valid.KID, Epoch: 1, Key: valid.Key}}},
		{"zero epoch", []control.KeyEntry{{KID: valid.KID, Sandbox: "hA-sbx1", Epoch: 0, Key: valid.Key}}},
		{"short key", []control.KeyEntry{{KID: valid.KID, Sandbox: "hA-sbx1", Epoch: 1, Key: "deadbeef"}}},
		{"bad hex", []control.KeyEntry{{KID: valid.KID, Sandbox: "hA-sbx1", Epoch: 1, Key: strings.Repeat("zz", 32)}}},
		{"wrong kid", []control.KeyEntry{{KID: "0000000000000000", Sandbox: "hA-sbx1", Epoch: 1, Key: valid.Key}}},
		{"future own epoch", []control.KeyEntry{futureOwn}},
		{"duplicate kid", []control.KeyEntry{valid, valid}},
		{"duplicate own epoch", []control.KeyEntry{valid, dupOwnEpoch}},
	}
	for _, tc := range cases {
		_, err := DecodeStoredKeys("hA-sbx1", 2, tc.entries)
		if err == nil {
			t.Fatalf("%s: expected error, got nil", tc.name)
		}
		if strings.Contains(err.Error(), valid.Key) || strings.Contains(err.Error(), futureOwn.Key) {
			t.Fatalf("%s: error leaked key bytes: %v", tc.name, err)
		}
	}
}

func TestHostdStoredKeysEndToEndCiphertextCrossHostWakeDeleteAndFork(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)

	// Wire up Host A and Host B with a simulated controller router.
	var (
		mu             sync.Mutex
		controllerKeys = map[string][]control.KeyEntry{}
		leaseOwner     = map[string]struct {
			host  string
			epoch int64
		}{}
		storedReports = []control.Msg{}
		wokenCh       = make(chan control.Msg, 16)
		bridges       = map[string]*storedBridge{}
	)

	handleHostToController := func(hostID string, m control.Msg) {
		switch m.Type {
		case "sign-image":
			bridges[hostID].HandleMessage(ctx, wireRoundTrip(t, control.Msg{
				Type:  "image-signature",
				ID:    m.ID,
				Token: "img1.signed." + m.Manifest[:16],
			}))
		case "stored-keys-request":
			mu.Lock()
			owner, ok := leaseOwner[m.ID]
			ks := append([]control.KeyEntry(nil), controllerKeys[m.ID]...)
			mu.Unlock()
			if !ok || owner.host != hostID || owner.epoch != m.Epoch {
				bridges[hostID].HandleMessage(ctx, wireRoundTrip(t, control.Msg{
					Type:  "stored-keys",
					ReqID: m.ReqID,
					ID:    m.ID,
					Epoch: m.Epoch,
					Error: "this host does not hold the sandbox's lease at that epoch",
				}))
				return
			}
			bridges[hostID].HandleMessage(ctx, wireRoundTrip(t, control.Msg{
				Type:  "stored-keys",
				ReqID: m.ReqID,
				ID:    m.ID,
				Team:  m.Team,
				Epoch: m.Epoch,
				Keys:  ks,
			}))
		case "stored":
			mu.Lock()
			storedReports = append(storedReports, m)
			mu.Unlock()
		case "woken":
			wokenCh <- m
		}
	}

	mgrA, stoA, bridgeA, blinkA := makeTestHost(t, "hA", bucket, func(m control.Msg) { handleHostToController("hA", m) })
	mgrB, stoB, bridgeB, blinkB := makeTestHost(t, "hB", bucket, func(m control.Msg) { handleHostToController("hB", m) })
	bridges["hA"], bridges["hB"] = bridgeA, bridgeB

	// (f) Shared image keys stay separate from per-sandbox checkpoint keys.
	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys",
		Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys",
		Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))
	if len(blinkA.PublicKeys) != 1 || len(blinkB.PublicKeys) != 1 {
		t.Fatalf("image-keys not installed: A=%v B=%v", blinkA.PublicKeys, blinkB.PublicKeys)
	}

	// (a) Host A creates sandbox hA-sbx1 with a plaintext local checkpoint, receives stored-keys, uploads sealed delta.
	const secretPayload = "SECRET_GUEST_MEMORY_PAYLOAD_ALPHA"
	sbxID := "hA-sbx1"
	ref := stored.Ref{Team: "acme", ID: sbxID, Template: "default", Base: "sandbox-default:1"}
	k1, k1Wire := wireKeyEntry(sbxID, 1, 0x11)
	mu.Lock()
	controllerKeys[sbxID] = []control.KeyEntry{k1Wire}
	leaseOwner[sbxID] = struct {
		host  string
		epoch int64
	}{"hA", 1}
	mu.Unlock()

	seedLiveLocal(t, mgrA, "acme", sbxID, "ses_1", 1, secretPayload)
	// Deliver stored-keys over wire JSON to Host A.
	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type:  "stored-keys",
		ID:    sbxID,
		Team:  "acme",
		Epoch: 1,
		Keys:  []control.KeyEntry{k1Wire},
	}))

	// Write unencrypted local checkpoint on Host A (preserving fast local wake), notify Checkpointed, and upload.
	localCkA := filepath.Join(t.TempDir(), "ck-a1")
	writePlainLocalCheckpoint(t, localCkA, "acme", sbxID, "ses_1", 1, secretPayload)
	if err := stoA.Checkpointed(ctx, ref, 1, 1, 100, localCkA); err != nil {
		t.Fatalf("Checkpointed A: %v", err)
	}
	if err := stoA.Upload(ctx, sbxID); err != nil {
		t.Fatalf("Upload A: %v", err)
	}

	// Verify local checkpoint stays unencrypted plaintext while stored bytes on disk/S3 are unreadable ciphertext.
	localBytes, err := os.ReadFile(filepath.Join(localCkA, "mem.bin"))
	if err != nil || !bytes.Contains(localBytes, []byte(secretPayload)) {
		t.Fatalf("local checkpoint should stay unencrypted plaintext")
	}
	rawStored, err := bucket.rawBytesUnder("state/acme/" + sbxID)
	if err != nil {
		t.Fatalf("walk bucket: %v", err)
	}
	if bytes.Contains(rawStored, []byte(secretPayload)) {
		t.Fatalf("stored checkpoint bytes on disk/S3 leaked plaintext secret!")
	}
	if bytes.Contains(rawStored, []byte("sandbox.json")) {
		t.Fatalf("stored checkpoint metadata leaked checkpoint filename!")
	}
	// Direct fetch with no keys or wrong key MUST fail.
	head1, _, _ := bucket.GetHead(ctx, ref)
	if len(head1.Chain) != 1 || head1.Chain[0].Kid != k1.Kid {
		t.Fatalf("head chain unexpected: %+v", head1.Chain)
	}
	if err := bucket.Fetch(ctx, ref, head1.Chain, nil, "", filepath.Join(t.TempDir(), "nokey")); err == nil {
		t.Fatal("stored delta decrypted without a key")
	}
	wrongKey, _ := wireKeyEntry(sbxID, 1, 0x99)
	if err := bucket.Fetch(ctx, ref, head1.Chain, []stored.Key{wrongKey}, "", filepath.Join(t.TempDir(), "wrongkey")); err == nil {
		t.Fatal("stored delta decrypted with wrong key")
	}

	// (b) Cross-host wake: controller raises epoch to 2, mints k2, delivers wake-stored [k1, k2] to Host B.
	k2, k2Wire := wireKeyEntry(sbxID, 2, 0x22)
	mu.Lock()
	controllerKeys[sbxID] = []control.KeyEntry{k1Wire, k2Wire}
	leaseOwner[sbxID] = struct {
		host  string
		epoch int64
	}{"hB", 2}
	mu.Unlock()

	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type:     "wake-stored",
		ReqID:    "wake-e2",
		ID:       sbxID,
		Team:     "acme",
		Session:  "ses_1",
		Template: "default",
		Base:     "sandbox-default:1",
		Epoch:    2,
		Nonce:    "nonce-e2",
		Keys:     []control.KeyEntry{k1Wire, k2Wire},
	}))
	var woken control.Msg
	select {
	case woken = <-wokenCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for woken reply from Host B")
	}
	if woken.Error != "" || woken.HeadEpoch != 2 || woken.ID != sbxID {
		t.Fatalf("Host B wake-stored failed: %+v", woken)
	}

	// Verify Host B adopted the decrypted plaintext local checkpoint at epoch 2.
	restoredMem, err := os.ReadFile(filepath.Join(mgrB.LocalRoot(), sbxID, "mem.bin"))
	if err != nil || string(restoredMem) != secretPayload {
		t.Fatalf("Host B restored payload mismatch: got %q (%v)", string(restoredMem), err)
	}
	if got := mgrB.All(); len(got) != 1 || got[0].ID != sbxID || got[0].State != sbx.StateLocal {
		t.Fatalf("Host B did not adopt local sandbox: %+v", got)
	}

	// Host B uploads a new checkpoint at epoch 2 -> sealed under k2 (NOT k1!).
	const epoch2Payload = "POST_WAKE_EPOCH2_SECRET"
	localCkB := filepath.Join(t.TempDir(), "ck-b2")
	writePlainLocalCheckpoint(t, localCkB, "acme", sbxID, "ses_1", 2, epoch2Payload)
	if err := stoB.Checkpointed(ctx, ref, 2, 2, 200, localCkB); err != nil {
		t.Fatalf("Checkpointed B: %v", err)
	}
	if err := stoB.Upload(ctx, sbxID); err != nil {
		t.Fatalf("Upload B: %v", err)
	}
	head2, _, _ := bucket.GetHead(ctx, ref)
	if len(head2.Chain) != 2 || head2.Chain[1].Kid != k2.Kid {
		t.Fatalf("epoch 2 upload was not sealed under k2: %+v", head2.Chain)
	}

	// Stale Host A (still at epoch 1) drops any misrouted epoch-2 stored-keys and cannot decrypt Host B's epoch-2 delta.
	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type:  "stored-keys",
		ID:    sbxID,
		Team:  "acme",
		Epoch: 2,
		Keys:  []control.KeyEntry{k1Wire, k2Wire},
	}))
	if err := bucket.Fetch(ctx, ref, head2.Chain, []stored.Key{k1}, "", filepath.Join(t.TempDir(), "stale-a")); err == nil {
		t.Fatal("stale Host A decrypted epoch-2 upload with epoch-1 key only")
	}

	// (c) Delete erases SandboxKeys FIRST -> controller removes keys and sends delete {epoch: 3} -> wake/decrypt fails immediately.
	mu.Lock()
	delete(controllerKeys, sbxID)
	delete(leaseOwner, sbxID)
	mu.Unlock()
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type:     "delete",
		ID:       sbxID,
		Team:     "acme",
		Template: "default",
		Base:     "sandbox-default:1",
		Epoch:    3,
	}))
	// Wait briefly for async handleDelete to mark head deleted and drop local copy.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		h, _, _ := bucket.GetHead(ctx, ref)
		if h.Deleted && len(mgrB.All()) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	hAfterDel, _, _ := bucket.GetHead(ctx, ref)
	if !hAfterDel.Deleted || hAfterDel.Epoch != 3 {
		t.Fatalf("head not marked deleted at epoch 3: %+v", hAfterDel)
	}
	if len(mgrB.All()) != 0 {
		t.Fatalf("Host B still lists deleted sandbox: %+v", mgrB.All())
	}
	// Even with raw ciphertext still on disk (before GC), waking without the erased key fails immediately.
	if err := bucket.Fetch(ctx, ref, head2.Chain, nil, "", filepath.Join(t.TempDir(), "after-erase")); err == nil {
		t.Fatal("decrypt succeeded after key erasure")
	}
	// Attempting wake-stored on Host B after delete also fails (both ErrDeleted and missing keys).
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type:     "wake-stored",
		ReqID:    "wake-after-del",
		ID:       sbxID,
		Team:     "acme",
		Session:  "ses_1",
		Template: "default",
		Base:     "sandbox-default:1",
		Epoch:    4,
		Nonce:    "nonce-e4",
		Keys:     nil,
	}))
	select {
	case rep := <-wokenCh:
		if rep.Error == "" {
			t.Fatalf("wake-stored after delete should fail, got %+v", rep)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for refused woken after delete")
	}

	// (d) Forked child keys carry sandbox: parentId and CANNOT seal uploads for the child.
	parentID, childID, childNoOwnID := "hA-parent", "hB-child", "hB-child-no-own"
	_, p1Wire := wireKeyEntry(parentID, 1, 0x31)
	_, p2Wire := wireKeyEntry(parentID, 2, 0x32)
	c1, c1Wire := wireKeyEntry(childID, 1, 0x41)

	// Missing sandbox label on wire must be rejected.
	if _, err := DecodeStoredKeys(childID, 1, []control.KeyEntry{{KID: c1Wire.KID, Epoch: 1, Key: c1Wire.Key}}); err == nil {
		t.Fatal("DecodeStoredKeys accepted a key without sandbox label")
	}

	seedLiveLocal(t, mgrB, "acme", childID, "ses_1", 1, "CHILD_FORK_SECRET_DATA")
	// Child receives parent keys (epochs 1 & 2, sandbox: parentId) + its own key (epoch 1, sandbox: childId).
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type:  "stored-keys",
		ID:    childID,
		Team:  "acme",
		Epoch: 1,
		Keys:  []control.KeyEntry{p1Wire, p2Wire, c1Wire},
	}))
	childRef := stored.Ref{Team: "acme", ID: childID, Template: "default", Base: "sandbox-default:1"}
	childCk := filepath.Join(t.TempDir(), "ck-child")
	writePlainLocalCheckpoint(t, childCk, "acme", childID, "ses_1", 1, "CHILD_FORK_SECRET_DATA")
	if err := stoB.Checkpointed(ctx, childRef, 1, 1, 300, childCk); err != nil {
		t.Fatalf("Checkpointed child: %v", err)
	}
	if err := stoB.Upload(ctx, childID); err != nil {
		t.Fatalf("Upload child: %v", err)
	}
	childHead, _, _ := bucket.GetHead(ctx, childRef)
	if len(childHead.Chain) != 1 || childHead.Chain[0].Kid != c1.Kid {
		t.Fatalf("fork child sealed upload under %+v, want child own key %s (never parent key)", childHead.Chain, c1.Kid)
	}

	seedLiveLocal(t, mgrB, "acme", childNoOwnID, "ses_1", 1, "SHOULD_NOT_UPLOAD_UNDER_PARENT_KEY")
	// A fork child holding ONLY parent keys (sandbox: parentId) MUST refuse to seal uploads.
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type:  "stored-keys",
		ID:    childNoOwnID,
		Team:  "acme",
		Epoch: 1,
		Keys:  []control.KeyEntry{p1Wire, p2Wire},
	}))
	noOwnRef := stored.Ref{Team: "acme", ID: childNoOwnID, Template: "default", Base: "sandbox-default:1"}
	noOwnCk := filepath.Join(t.TempDir(), "ck-no-own")
	writePlainLocalCheckpoint(t, noOwnCk, "acme", childNoOwnID, "ses_1", 1, "SHOULD_NOT_UPLOAD_UNDER_PARENT_KEY")
	if err := stoB.Checkpointed(ctx, noOwnRef, 1, 1, 301, noOwnCk); err != nil {
		t.Fatalf("Checkpointed childNoOwn: %v", err)
	}
	if err := stoB.Upload(ctx, childNoOwnID); err == nil {
		t.Fatal("fork child sealed an upload using only parent keys!")
	}

	// (e) Daemon restart key recovery: fresh stored.Stored (empty in-memory keys) requests keys via stored-keys-request.
	restartID := "hA-restart"
	restartRef := stored.Ref{Team: "acme", ID: restartID, Template: "default", Base: "sandbox-default:1"}
	rk1, rk1Wire := wireKeyEntry(restartID, 1, 0x55)
	mu.Lock()
	controllerKeys[restartID] = []control.KeyEntry{rk1Wire}
	leaseOwner[restartID] = struct {
		host  string
		epoch int64
	}{"hA", 1}
	mu.Unlock()
	restartCk := filepath.Join(t.TempDir(), "ck-restart")
	writePlainLocalCheckpoint(t, restartCk, "acme", restartID, "ses_1", 1, "AFTER_DAEMON_RESTART_SECRET")
	// Notice: no proactive stored-keys pushed to Host A! Upload must fetch via stored-keys-request.
	if err := stoA.Checkpointed(ctx, restartRef, 1, 1, 400, restartCk); err != nil {
		t.Fatalf("Checkpointed restart: %v", err)
	}
	if err := stoA.Upload(ctx, restartID); err != nil {
		t.Fatalf("Upload after restart via stored-keys-request failed: %v", err)
	}
	rHead, _, _ := bucket.GetHead(ctx, restartRef)
	if len(rHead.Chain) != 1 || rHead.Chain[0].Kid != rk1.Kid {
		t.Fatalf("restart upload head unexpected: %+v", rHead.Chain)
	}

	// Verify stored reports reached the controller.
	mu.Lock()
	nReports := len(storedReports)
	mu.Unlock()
	if nReports < 3 {
		t.Fatalf("expected stored reports for uploads, got %d", nReports)
	}
	bridgeA.Wait()
	bridgeB.Wait()
}

func TestStoredBridgeHardening(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	mgr, sto, bridge, _ := makeTestHost(t, "h1", bucket, func(m control.Msg) {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	bridge.reqTimeout = 5 * time.Second

	// 1. Unknown non-empty reqId stored-keys reply is dropped without caching keys.
	sbxID := "h1-drop"
	seedLiveLocal(t, mgr, "acme", sbxID, "ses_1", 1, "DATA")
	_, k1Wire := wireKeyEntry(sbxID, 1, 0x12)
	bridge.HandleMessage(ctx, control.Msg{
		Type:  "stored-keys",
		ReqID: "keys-unknown-999",
		ID:    sbxID,
		Team:  "acme",
		Epoch: 1,
		Keys:  []control.KeyEntry{k1Wire},
	})
	ck := filepath.Join(t.TempDir(), "ck-drop")
	writePlainLocalCheckpoint(t, ck, "acme", sbxID, "ses_1", 1, "DATA")
	if err := sto.Checkpointed(ctx, stored.Ref{Team: "acme", ID: sbxID, Template: "default", Base: "sandbox-default:1"}, 1, 1, 10, ck); err != nil {
		t.Fatal(err)
	}
	// Cancel the Keys lookup triggered by Upload because no key should have been cached from unknown reqId.
	uctx, ucancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer ucancel()
	if err := sto.Upload(uctx, sbxID); err == nil {
		t.Fatal("expected Upload to miss key after unknown-reqId stored-keys drop")
	}

	// 2. Unsolicited stored-keys push for a sandbox not live on mgr is dropped.
	ghostID := "h1-ghost"
	_, ghostWire := wireKeyEntry(ghostID, 1, 0x13)
	bridge.HandleMessage(ctx, control.Msg{
		Type:  "stored-keys",
		ID:    ghostID,
		Team:  "acme",
		Epoch: 1,
		Keys:  []control.KeyEntry{ghostWire},
	})
	gck := filepath.Join(t.TempDir(), "ck-ghost")
	writePlainLocalCheckpoint(t, gck, "acme", ghostID, "ses_1", 1, "DATA")
	if err := sto.Checkpointed(ctx, stored.Ref{Team: "acme", ID: ghostID, Template: "default", Base: "sandbox-default:1"}, 1, 1, 11, gck); err != nil {
		t.Fatal(err)
	}
	gctx, gcancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer gcancel()
	if err := sto.Upload(gctx, ghostID); err == nil {
		t.Fatal("expected Upload to miss key for non-live sandbox push")
	}

	// 3. stored.SetKeys refuses team mismatch against persisted state.json.
	if err := sto.SetKeys(stored.Ref{Team: "evil", ID: sbxID}, 1, nil); err == nil {
		t.Fatal("expected SetKeys to reject mismatched team")
	}

	// 4. Unsafe ID, team, or nonce rejected in handleWakeStored.
	for _, bad := range []control.Msg{
		{Type: "wake-stored", ReqID: "b1", ID: "../escape", Team: "acme", Epoch: 2, Nonce: "n1"},
		{Type: "wake-stored", ReqID: "b2", ID: ".hidden", Team: "acme", Epoch: 2, Nonce: "n1"},
		{Type: "wake-stored", ReqID: "b3", ID: "ok-id", Team: "a/b", Epoch: 2, Nonce: "n1"},
		{Type: "wake-stored", ReqID: "b4", ID: "ok-id", Team: "acme", Epoch: 2, Nonce: "../n"},
	} {
		bridge.HandleMessage(ctx, bad)
	}
	bridge.Wait()
	mu.Lock()
	badReplies := 0
	for _, m := range sent {
		if m.Type == "woken" && strings.HasPrefix(m.ReqID, "b") && m.Error != "" {
			badReplies++
		}
	}
	mu.Unlock()
	if badReplies != 4 {
		t.Fatalf("expected 4 woken errors for unsafe tokens, got %d", badReplies)
	}

	// 5. handleDelete skips DeleteLocal when sto.Delete returns StaleError.
	staleID := "h1-stale"
	seedLiveLocal(t, mgr, "acme", staleID, "ses_1", 3, "LIVE_E3")
	staleRef := stored.Ref{Team: "acme", ID: staleID, Template: "default", Base: "sandbox-default:1"}
	if _, err := bucket.PutHead(ctx, staleRef, stored.Head{Epoch: 3, Holder: "h1", Nonce: "n3"}, ""); err != nil {
		t.Fatal(err)
	}
	bridge.HandleMessage(ctx, control.Msg{Type: "delete", ID: staleID, Team: "acme", Template: "default", Base: "sandbox-default:1", Epoch: 2})
	bridge.HandleMessage(ctx, control.Msg{Type: "delete", ID: staleID, Team: "acme", Template: "default", Base: "sandbox-default:1", Epoch: 0})
	bridge.Wait()
	if !mgr.HasLive("acme", staleID) {
		t.Fatal("handleDelete removed live epoch-3 sandbox on stale/invalid delete")
	}

	// 6. Concurrent storedBridge.Keys calls deduplicate and CancelPending aborts Keys and Sign immediately.
	reqCh := make(chan control.Msg, 8)
	dedupBridge := newStoredBridge(storedBridgeOptions{
		Send: func(_ context.Context, m control.Msg) error {
			reqCh <- m
			return nil
		},
		ReqTimeout: 10 * time.Second,
	})
	ref := stored.Ref{Team: "acme", ID: "h1-dedup"}
	errCh := make(chan error, 3)
	go func() { _, err := dedupBridge.Keys(ctx, ref, 1); errCh <- err }()
	go func() { _, err := dedupBridge.Keys(ctx, ref, 1); errCh <- err }()
	go func() { _, err := dedupBridge.Sign(ctx, ref, strings.Repeat("a", 64)); errCh <- err }()
	seenTypes := map[string]int{}
	for len(seenTypes) < 2 {
		m := <-reqCh
		seenTypes[m.Type]++
	}
	time.Sleep(30 * time.Millisecond)
	close(reqCh)
	for m := range reqCh {
		seenTypes[m.Type]++
	}
	if seenTypes["stored-keys-request"] != 1 {
		t.Fatalf("expected 1 deduplicated stored-keys-request, got %d", seenTypes["stored-keys-request"])
	}
	start := time.Now()
	dedupBridge.CancelPending(errors.New("reconnected"))
	for i := 0; i < 3; i++ {
		if err := <-errCh; err == nil || !strings.Contains(err.Error(), "reconnected") {
			t.Fatalf("waiter %d expected reconnect cancel error, got %v", i, err)
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("CancelPending took too long: %s", elapsed)
	}

	// 7. replyStoredDisabled answers wake-stored and delete explicitly when stored state is off.
	var disabled []control.Msg
	sendRec := func(_ context.Context, m control.Msg) error {
		disabled = append(disabled, m)
		return nil
	}
	if !replyStoredDisabled(ctx, sendRec, control.Msg{Type: "wake-stored", ReqID: "w1", ID: "s1", Epoch: 2}) {
		t.Fatal("expected wake-stored handled")
	}
	if !replyStoredDisabled(ctx, sendRec, control.Msg{Type: "delete", ReqID: "d1", ID: "s1", Epoch: 2}) {
		t.Fatal("expected delete handled")
	}
	if replyStoredDisabled(ctx, sendRec, control.Msg{Type: "drain"}) {
		t.Fatal("unexpectedly handled drain")
	}
	if len(disabled) != 2 || disabled[0].Type != "woken" || disabled[0].Error == "" || disabled[1].Type != "deleted" || disabled[1].Error == "" {
		t.Fatalf("unexpected disabled replies: %+v", disabled)
	}
}

func TestStoredBridgeSerializesWakeAndDeletePerID(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	sbxID := "h1-ser"
	ref := stored.Ref{Team: "acme", ID: sbxID, Template: "default", Base: "sandbox-default:1"}
	_, k1Wire := wireKeyEntry(sbxID, 1, 0x21)
	_, k2Wire := wireKeyEntry(sbxID, 2, 0x22)
	var bridgeA *storedBridge
	var mgrA *sbx.Manager
	var stoA *stored.Stored
	mgrA, stoA, bridgeA, _ = makeTestHost(t, "hA", bucket, func(m control.Msg) {
		if m.Type == "sign-image" {
			bridgeA.HandleMessage(ctx, control.Msg{Type: "image-signature", ID: m.ID, Token: "img1.sig." + m.Manifest[:16]})
		}
	})
	seedLiveLocal(t, mgrA, "acme", sbxID, "ses_1", 1, "PAYLOAD")
	bridgeA.HandleMessage(ctx, control.Msg{Type: "stored-keys", ID: sbxID, Team: "acme", Epoch: 1, Keys: []control.KeyEntry{k1Wire}})
	ck := filepath.Join(t.TempDir(), "ck-ser")
	writePlainLocalCheckpoint(t, ck, "acme", sbxID, "ses_1", 1, "PAYLOAD")
	if err := stoA.Checkpointed(ctx, ref, 1, 1, 10, ck); err != nil {
		t.Fatal(err)
	}
	if err := stoA.Upload(ctx, sbxID); err != nil {
		t.Fatal(err)
	}

	var inFlight, maxOverlap atomic.Int32
	adoptEntered := make(chan struct{})
	releaseAdopt := make(chan struct{})
	mgrB, _, bridgeB, _ := makeTestHost(t, "hB", bucket, func(control.Msg) {})
	origAdopt := bridgeB.adopt
	bridgeB.adopt = func(o sbx.Owner, id, dir string, epoch int64) error {
		if n := inFlight.Add(1); n > maxOverlap.Load() {
			maxOverlap.Store(n)
		}
		defer inFlight.Add(-1)
		close(adoptEntered)
		<-releaseAdopt
		return origAdopt(o, id, dir, epoch)
	}
	origDelete := bridgeB.deleteLocal
	bridgeB.deleteLocal = func(team, id string) error {
		if n := inFlight.Add(1); n > maxOverlap.Load() {
			maxOverlap.Store(n)
		}
		defer inFlight.Add(-1)
		return origDelete(team, id)
	}

	bridgeB.HandleMessage(ctx, control.Msg{
		Type: "wake-stored", ReqID: "w-ser", ID: sbxID, Team: "acme", Session: "ses_1",
		Template: "default", Base: "sandbox-default:1", Epoch: 2, Nonce: "n-ser",
		Keys: []control.KeyEntry{k1Wire, k2Wire},
	})
	<-adoptEntered
	bridgeB.HandleMessage(ctx, control.Msg{
		Type: "delete", ID: sbxID, Team: "acme", Template: "default", Base: "sandbox-default:1", Epoch: 3,
	})
	time.Sleep(40 * time.Millisecond)
	close(releaseAdopt)
	bridgeB.Wait()
	if maxOverlap.Load() != 1 {
		t.Fatalf("wake-stored and delete overlapped on same sandbox ID: maxOverlap=%d", maxOverlap.Load())
	}
	if mgrB.HasLive("acme", sbxID) {
		t.Fatal("sandbox stayed live after serialized delete")
	}
}

func TestDrainFlusherDeduplicatesAndBlocksPowerOff(t *testing.T) {
	var runs atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	f := newDrainFlusher(t.Context(), 5*time.Second, &wg, func(ctx context.Context, _ time.Time) {
		if runs.Add(1) == 1 {
			close(started)
		}
		<-release
	})
	f.Trigger()
	<-started
	f.Trigger()
	f.Trigger()

	poweredOff := make(chan struct{})
	go func() {
		f.Wait()
		close(poweredOff)
	}()
	select {
	case <-poweredOff:
		t.Fatal("Wait returned before active flush finished")
	case <-time.After(40 * time.Millisecond):
	}
	close(release)
	select {
	case <-poweredOff:
	case <-time.After(2 * time.Second):
		t.Fatal("Wait did not unblock after flush finished")
	}
	wg.Wait()
	if runs.Load() != 1 {
		t.Fatalf("expected exactly 1 flush run, got %d", runs.Load())
	}
}

func TestStartControlDispatchDrainsRepliesDuringShutdownWithoutNewHandlers(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	clientCtx, cancelClient := context.WithCancel(t.Context())
	defer cancelClient()

	in := make(chan control.Msg, 16)
	sent := make(chan control.Msg, 16)
	blink := &stored.BlinkStore{Bin: "blink-store", Bucket: "b", Region: "us-east-1"}
	bridge := newStoredBridge(storedBridgeOptions{
		Blink: blink,
		Send: func(_ context.Context, m control.Msg) error {
			sent <- m
			return nil
		},
		ReqTimeout: 5 * time.Second,
	})

	var normalCalls atomic.Int32
	normalDone, done := startControlDispatch(ctx, clientCtx, in, func(m control.Msg) {
		normalCalls.Add(1)
		bridge.HandleMessage(clientCtx, m)
	}, func(m control.Msg) {
		bridge.HandleReply(m)
	})

	// Cancel main ctx (shutdown starts): normalDone must close and stop launching new handlers.
	cancel()
	select {
	case <-normalDone:
	case <-time.After(time.Second):
		t.Fatal("normalDone did not close after ctx cancel")
	}

	// Sending wake-stored/delete/drain after ctx cancel must NOT invoke onNormal or launch bridge handlers.
	in <- control.Msg{Type: "wake-stored", ReqID: "w-shut", ID: "h1-s", Team: "acme", Epoch: 2, Nonce: "n"}
	in <- control.Msg{Type: "delete", ID: "h1-s", Team: "acme", Epoch: 3}
	in <- control.Msg{Type: "drain"}
	in <- control.Msg{Type: "image-keys", Keys: []control.KeyEntry{{KID: "k1", PublicKey: "pub-1"}}}

	// Start Sign and Keys (simulating sto.Flush running during shutdown) and verify their replies drain via client.In.
	ref := stored.Ref{Team: "acme", ID: "h1-flush"}
	sigErrCh := make(chan error, 1)
	sigTokCh := make(chan string, 1)
	go func() {
		tok, err := bridge.Sign(clientCtx, ref, strings.Repeat("a", 64))
		sigTokCh <- tok
		sigErrCh <- err
	}()
	keysErrCh := make(chan error, 1)
	go func() {
		_, err := bridge.Keys(clientCtx, ref, 1)
		keysErrCh <- err
	}()

	_, k1Wire := wireKeyEntry("h1-flush", 1, 0x33)
	for i := 0; i < 2; i++ {
		select {
		case req := <-sent:
			switch req.Type {
			case "sign-image":
				in <- control.Msg{Type: "image-signature", ID: req.ID, Token: "img1.shutdown-ok"}
			case "stored-keys-request":
				in <- control.Msg{Type: "stored-keys", ReqID: req.ReqID, ID: "h1-flush", Team: "acme", Epoch: 1, Keys: []control.KeyEntry{k1Wire}}
			default:
				t.Fatalf("unexpected outbound request during shutdown: %+v", req)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for Sign/Keys outbound requests")
		}
	}

	if err := <-sigErrCh; err != nil {
		t.Fatalf("Sign during shutdown failed: %v", err)
	}
	if tok := <-sigTokCh; tok != "img1.shutdown-ok" {
		t.Fatalf("Sign token during shutdown = %q, want img1.shutdown-ok", tok)
	}
	if err := <-keysErrCh; err != nil {
		t.Fatalf("Keys during shutdown failed: %v", err)
	}
	if normalCalls.Load() != 0 {
		t.Fatalf("expected 0 normal handler calls after ctx cancel, got %d", normalCalls.Load())
	}

	cancelClient()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("dispatch did not exit after clientCtx cancel")
	}
}

func TestStoredBridgeKeysDeletesInflightWhenLastCallerCancels(t *testing.T) {
	reqCh := make(chan control.Msg, 4)
	bridge := newStoredBridge(storedBridgeOptions{
		Send: func(_ context.Context, m control.Msg) error {
			reqCh <- m
			return nil
		},
		ReqTimeout: 5 * time.Second,
	})
	ref := stored.Ref{Team: "acme", ID: "h1-cancel"}

	c1, cancel1 := context.WithCancel(t.Context())
	err1Ch := make(chan error, 1)
	go func() {
		_, err := bridge.Keys(c1, ref, 1)
		err1Ch <- err
	}()
	req1 := <-reqCh
	cancel1()
	if err := <-err1Ch; !errors.Is(err, context.Canceled) {
		t.Fatalf("first Keys call: got %v, want context.Canceled", err)
	}
	// b.keyInflight must already be cleared under b.mu so an immediate second caller starts a fresh flight.
	bridge.mu.Lock()
	leftInflight := len(bridge.keyInflight)
	bridge.mu.Unlock()
	if leftInflight != 0 {
		t.Fatalf("expected keyInflight empty after last caller canceled, got %d", leftInflight)
	}

	_, k1Wire := wireKeyEntry("h1-cancel", 1, 0x44)
	err2Ch := make(chan error, 1)
	go func() {
		_, err := bridge.Keys(t.Context(), ref, 1)
		err2Ch <- err
	}()
	req2 := <-reqCh
	if req2.ReqID == req1.ReqID {
		t.Fatalf("expected fresh stored-keys-request reqId, got same %q", req2.ReqID)
	}
	bridge.HandleMessage(t.Context(), control.Msg{
		Type: "stored-keys", ReqID: req2.ReqID, ID: "h1-cancel", Team: "acme", Epoch: 1, Keys: []control.KeyEntry{k1Wire},
	})
	if err := <-err2Ch; err != nil {
		t.Fatalf("second Keys call after cancel failed: %v", err)
	}
}

type flushTestClone struct {
	testLocalClone
	toLocalErr   error
	runningCalls atomic.Int32
}

func (c *flushTestClone) ToLocal(_ context.Context, _ []byte) error {
	return c.toLocalErr
}

func (c *flushTestClone) CheckpointRunning(_ context.Context, _ []byte) error {
	c.runningCalls.Add(1)
	return nil
}

type flushTestRuntime struct {
	root   string
	clones []*flushTestClone
	idx    int
}

func (r *flushTestRuntime) Restore(context.Context, string, string) (sbx.Clone, error) {
	c := r.clones[r.idx]
	r.idx++
	return c, nil
}
func (r *flushTestRuntime) Templates() []string { return []string{"default"} }
func (r *flushTestRuntime) LocalRoot() string   { return r.root }

func TestCheckpointAllAndFlushSingleCheckpointsActiveAndReportsFailedWarmMove(t *testing.T) {
	ctx := t.Context()
	root := filepath.Join(t.TempDir(), "local")
	if err := os.MkdirAll(root, 0o750); err != nil {
		t.Fatal(err)
	}
	activeClone := &flushTestClone{}
	pausedFailClone := &flushTestClone{toLocalErr: errors.New("disk full")}
	rt := &flushTestRuntime{root: root, clones: []*flushTestClone{activeClone, pausedFailClone}}
	mgr := sbx.New(rt, sbx.Options{Max: 4, LocalRootLocked: true}, "h1")
	owner := sbx.Owner{Team: "acme", Session: "ses_1"}
	const actID = "h1-0000000000000001"
	const warmFailID = "h1-0000000000000002"
	if _, err := mgr.CreateAs(ctx, owner, "default", false, actID); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CreateAs(ctx, owner, "default", false, warmFailID); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Pause(ctx, owner, warmFailID); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var incompleteIDs []string
	bridge := newStoredBridge(storedBridgeOptions{
		Send: func(_ context.Context, m control.Msg) error {
			if m.Type == "stored-incomplete" {
				mu.Lock()
				incompleteIDs = append(incompleteIDs, m.IDs...)
				mu.Unlock()
			}
			return nil
		},
		ReqTimeout: 2 * time.Second,
	})
	sto, err := stored.New(stored.Options{
		HostID:     "h1",
		Root:       root,
		Backend:    newAESBucket(t),
		Controller: bridge,
		Manager:    sbxStoreAdapter{mgr},
		BaseDir:    func(stored.Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridge.SetStore(sto)
	mgr.SetStore(sto, func(string) string { return "sandbox-default:1" })

	checkpointAllAndFlush(ctx, time.Now().Add(3*time.Second), mgr, sto)

	if got := activeClone.runningCalls.Load(); got != 1 {
		t.Fatalf("expected active sandbox checkpointed exactly once, got %d", got)
	}
	mu.Lock()
	gotIncomplete := append([]string(nil), incompleteIDs...)
	mu.Unlock()
	if !slices.Contains(gotIncomplete, warmFailID) {
		t.Fatalf("expected failed warm/paused move %s in stored-incomplete, got %v", warmFailID, gotIncomplete)
	}
}

func TestHandleDeleteReplies(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	replies := make(chan control.Msg, 16)
	mgr, sto, bridge, _ := makeTestHost(t, "h1", bucket, func(m control.Msg) {
		if m.Type == "deleted" {
			replies <- m
		}
	})
	nextReply := func(label string) control.Msg {
		t.Helper()
		select {
		case m := <-replies:
			return m
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: timed out waiting for deleted reply", label)
			return control.Msg{}
		}
	}

	// 1. stored.Delete success -> emits deleted with Epoch > 0, no Error, AlreadyDeleted false, and deletes local copy.
	okID := "h1-del-ok"
	okRef := stored.Ref{Team: "acme", ID: okID, Template: "default", Base: "sandbox-default:1"}
	seedLiveLocal(t, mgr, "acme", okID, "ses_1", 1, "DEL_OK")
	if _, err := bucket.PutHead(ctx, okRef, stored.Head{Epoch: 1, Holder: "h1", Nonce: "n1"}, ""); err != nil {
		t.Fatal(err)
	}
	bridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "delete", ReqID: "del-ok", ID: okID, Team: "acme", Template: "default", Base: "sandbox-default:1", Epoch: 2,
	}))
	rep := nextReply("success")
	if rep.ReqID != "del-ok" || rep.ID != okID || rep.Epoch != 2 || rep.AlreadyDeleted || rep.HeadEpoch != 0 || rep.Error != "" {
		t.Fatalf("unexpected success reply: %+v", rep)
	}
	if mgr.HasLive("acme", okID) {
		t.Fatalf("expected %s removed locally after delete success", okID)
	}
	hOk, _, _ := bucket.GetHead(ctx, okRef)
	if !hOk.Deleted || hOk.Epoch != 2 {
		t.Fatalf("head not marked deleted at epoch 2: %+v", hOk)
	}

	// 2. stored.ErrDeleted -> emits deleted with AlreadyDeleted: true and no Error.
	bridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "delete", ReqID: "del-already", ID: okID, Team: "acme", Template: "default", Base: "sandbox-default:1", Epoch: 5,
	}))
	rep = nextReply("alreadyDeleted")
	if rep.ReqID != "del-already" || rep.ID != okID || rep.Epoch != 5 || !rep.AlreadyDeleted || rep.Error != "" {
		t.Fatalf("unexpected alreadyDeleted reply: %+v", rep)
	}

	// 3. stored.StaleError -> emits deleted with HeadEpoch and Error, and skips DeleteLocal.
	staleID := "h1-del-stale"
	staleRef := stored.Ref{Team: "acme", ID: staleID, Template: "default", Base: "sandbox-default:1"}
	seedLiveLocal(t, mgr, "acme", staleID, "ses_1", 4, "LIVE_E4")
	if _, err := bucket.PutHead(ctx, staleRef, stored.Head{Epoch: 4, Holder: "h1", Nonce: "n4"}, ""); err != nil {
		t.Fatal(err)
	}
	bridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "delete", ReqID: "del-stale", ID: staleID, Team: "acme", Template: "default", Base: "sandbox-default:1", Epoch: 3,
	}))
	rep = nextReply("stale")
	if rep.ReqID != "del-stale" || rep.ID != staleID || rep.Epoch != 3 || rep.HeadEpoch != 4 || rep.AlreadyDeleted || rep.Error == "" {
		t.Fatalf("unexpected stale reply: %+v", rep)
	}
	if !mgr.HasLive("acme", staleID) {
		t.Fatalf("stale delete unexpectedly removed live sandbox %s", staleID)
	}

	// 4. Transient stored.Delete error -> emits deleted with Error and skips DeleteLocal.
	transientID := "h1-del-transient"
	seedLiveLocal(t, mgr, "acme", transientID, "ses_1", 1, "LIVE_TRANSIENT")
	bucket.setGetHeadErr(errors.New("s3 unavailable"))
	bridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "delete", ReqID: "del-err", ID: transientID, Team: "acme", Template: "default", Base: "sandbox-default:1", Epoch: 2,
	}))
	rep = nextReply("transient")
	bucket.setGetHeadErr(nil)
	if rep.ReqID != "del-err" || rep.ID != transientID || rep.Epoch != 2 || rep.HeadEpoch != 0 || rep.AlreadyDeleted || !strings.Contains(rep.Error, "s3 unavailable") {
		t.Fatalf("unexpected transient error reply: %+v", rep)
	}
	if !mgr.HasLive("acme", transientID) {
		t.Fatalf("transient store error unexpectedly removed live sandbox %s", transientID)
	}

	// 5. DeleteLocal failure -> emits deleted with Error (without AlreadyDeleted).
	localErrReplies := make(chan control.Msg, 4)
	localErrBridge := newStoredBridge(storedBridgeOptions{
		Send: func(_ context.Context, m control.Msg) error {
			if m.Type == "deleted" {
				localErrReplies <- wireRoundTrip(t, m)
			}
			return nil
		},
		DeleteLocal: func(_, _ string) error { return errors.New("local unlink failed") },
		ReqTimeout:  2 * time.Second,
	})
	localErrBridge.SetStore(sto)
	localErrID := "h1-del-local-err"
	localErrBridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "delete", ReqID: "del-local-err", ID: localErrID, Team: "acme", Template: "default", Base: "sandbox-default:1", Epoch: 2,
	}))
	select {
	case rep = <-localErrReplies:
	case <-time.After(3 * time.Second):
		t.Fatal("localErr: timed out waiting for deleted reply")
	}
	if rep.ReqID != "del-local-err" || rep.ID != localErrID || rep.Epoch != 2 || rep.AlreadyDeleted || !strings.Contains(rep.Error, "local unlink failed") {
		t.Fatalf("unexpected deleteLocal error reply: %+v", rep)
	}

	// 6. Invalid delete arguments -> emits deleted error reply.
	bridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "delete", ReqID: "del-invalid", ID: okID, Team: "acme", Epoch: 0,
	}))
	rep = nextReply("invalid")
	if rep.ReqID != "del-invalid" || rep.ID != okID || rep.Epoch != 0 || rep.AlreadyDeleted || rep.Error == "" {
		t.Fatalf("unexpected invalid delete reply: %+v", rep)
	}

	bridge.Wait()
	localErrBridge.Wait()
}

// TestDrainingHostWakeStoredAnswers: a draining host says a wake was never admitted only when no attempt of that exact
// wake began here and it holds no copy; a repeat of a wake it completed gets the same success again.
func TestDrainingHostWakeStoredAnswers(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	mgr, _, bridge, _ := makeTestHost(t, "h1", bucket, func(m control.Msg) {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	bridge.admitNew = func() (func(), bool) { return nil, false }
	last := func() control.Msg {
		bridge.Wait()
		mu.Lock()
		defer mu.Unlock()
		for i := len(sent) - 1; i >= 0; i-- {
			if sent[i].Type == "woken" {
				return sent[i]
			}
		}
		t.Fatal("no woken reply")
		return control.Msg{}
	}
	wake := func(id string, epoch int64, nonce string) control.Msg {
		_, k := wireKeyEntry(id, epoch, 0x21)
		return control.Msg{Type: "wake-stored", ReqID: "r-" + nonce, ID: id, Team: "acme", Session: "ses_1",
			Template: "default", Base: "sandbox-default:1", Epoch: epoch, Nonce: nonce, Keys: []control.KeyEntry{k}}
	}

	// Never seen here: never admitted.
	bridge.HandleMessage(ctx, wake("h1-new", 2, "n1"))
	if r := last(); !r.NotAdmitted || r.Error == "" || r.Nonce != "n1" || r.Epoch != 2 {
		t.Fatalf("fresh wake on a draining host = %+v, want notAdmitted for epoch 2 nonce n1", r)
	}
	// An attempt of this exact wake began here before: a plain error, so the controller fences.
	bridge.noteWakeAttempt("h1-began", wakeAttempt{epoch: 3, nonce: "n2"})
	bridge.HandleMessage(ctx, wake("h1-began", 3, "n2"))
	if r := last(); r.NotAdmitted || r.Error == "" {
		t.Fatalf("repeat of a begun wake = %+v, want a plain error", r)
	}
	// It completed and the sandbox is here: the same success again, whatever the drain.
	seedLiveLocal(t, mgr, "acme", "h1-done", "ses_1", 4, "DATA")
	paused := true
	bridge.noteWakeAttempt("h1-done", wakeAttempt{epoch: 4, nonce: "n3", done: &control.Msg{
		Type: "woken", ID: "h1-done", Epoch: 4, Nonce: "n3", HeadEpoch: 4, Paused: &paused, State: "local"}})
	bridge.HandleMessage(ctx, wake("h1-done", 4, "n3"))
	if r := last(); r.Error != "" || r.NotAdmitted || r.HeadEpoch != 4 || r.ReqID != "r-n3" {
		t.Fatalf("repeat of a completed wake = %+v, want its success again", r)
	}
	// A different wake of a sandbox the host holds: a plain error.
	bridge.HandleMessage(ctx, wake("h1-done", 5, "n4"))
	if r := last(); r.NotAdmitted || r.Error == "" {
		t.Fatalf("another wake of a held sandbox = %+v, want a plain error", r)
	}
}

// A host with no room for a stored sandbox's wake beside what it keeps answers the wake as never admitted, before any
// fetch, so the controller places it elsewhere (issue 1290).
func TestWakeStoredWithNoRoomIsNeverAdmittedBeforeTheFetch(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	_, _, bridge, _ := makeTestHost(t, "h1", bucket, func(m control.Msg) {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	var askedID, asked string
	room := false
	bridge.roomForWake = func(id, template string) bool { askedID, asked = id, template; return room }
	bucket.setGetHeadErr(errors.New("the store was read")) // any fetch would answer this instead
	_, k := wireKeyEntry("h1-full", 2, 0x21)
	wake := func(reqID string) control.Msg {
		t.Helper()
		bridge.HandleMessage(ctx, control.Msg{Type: "wake-stored", ReqID: reqID, ID: "h1-full", Team: "acme",
			Session: "ses_1", Template: "default", Base: "sandbox-default:1", Epoch: 2, Nonce: "n1",
			Keys: []control.KeyEntry{k}})
		bridge.Wait()
		mu.Lock()
		defer mu.Unlock()
		for i := len(sent) - 1; i >= 0; i-- {
			if sent[i].Type == "woken" && sent[i].ReqID == reqID {
				return sent[i]
			}
		}
		t.Fatalf("no reply to %s", reqID)
		return control.Msg{}
	}
	r := wake("r-full")
	if !r.NotAdmitted || !strings.Contains(r.Error, "host_full") || r.Epoch != 2 || r.Nonce != "n1" {
		t.Fatalf("a wake with no room = %+v, want notAdmitted host_full for epoch 2 nonce n1", r)
	}
	if askedID != "h1-full" || asked != "default" {
		t.Fatalf("the room was asked for %q of template %q, want h1-full of default", askedID, asked)
	}
	if strings.Contains(r.Error, "the store was read") {
		t.Fatalf("the wake read the store before it was refused: %s", r.Error)
	}
	// A resend of the same wake after room frees gets the same answer, and fetches nothing: the refusal raised the
	// sandbox's epoch floor here, so a copy fetched now would be refused anyway (issue 1305).
	room = true
	again := wake("r-again")
	if !again.NotAdmitted || !strings.Contains(again.Error, "host_full") || strings.Contains(again.Error, "the store was read") {
		t.Fatalf("a resend after room freed = %+v, want the refusal again with no fetch", again)
	}
}

// A wake naming a stored-state bucket this host does not read is refused as never admitted, before anything is read or
// claimed, so the controller places it on a host that reads it; one naming the host's own bucket is an ordinary wake.
func TestWakeStoredFromABucketTheHostDoesNotReadIsNeverAdmitted(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	_, _, bridge, _ := makeTestHost(t, "h1", bucket, func(m control.Msg) {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	bucket.setGetHeadErr(errors.New("the store was read")) // any fetch would answer this instead
	_, k := wireKeyEntry("h1-other", 2, 0x22)
	bridge.HandleMessage(ctx, control.Msg{Type: "wake-stored", ReqID: "r-other", ID: "h1-other", Team: "acme",
		Session: "ses_1", Template: "default", Base: "sandbox-default:1", Epoch: 2, Nonce: "n1", Bucket: "some-other-bucket",
		Keys: []control.KeyEntry{k}})
	bridge.Wait()
	mu.Lock()
	defer mu.Unlock()
	var r control.Msg
	for i := len(sent) - 1; i >= 0; i-- {
		if sent[i].Type == "woken" && sent[i].ReqID == "r-other" {
			r = sent[i]
			break
		}
	}
	if !r.NotAdmitted || !strings.Contains(r.Error, "does not read stored-state bucket") || r.Epoch != 2 || r.Nonce != "n1" {
		t.Fatalf("a wake from an unread bucket = %+v, want notAdmitted for epoch 2 nonce n1", r)
	}
	if strings.Contains(r.Error, "the store was read") {
		t.Fatalf("the wake read the store before it was refused: %s", r.Error)
	}
}

// A move's first phase (prefetch-stored) from a bucket the host does not read is refused before anything is read, as
// its wake would be: the controller stages the chain only on a host that reads its bucket.
func TestPrefetchStoredFromABucketTheHostDoesNotReadIsRefused(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	_, _, bridge, _ := makeTestHost(t, "h1", bucket, func(m control.Msg) {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	bucket.setGetHeadErr(errors.New("the store was read")) // any read would answer this instead
	_, k := wireKeyEntry("h1-pf", 2, 0x23)
	bridge.HandleMessage(ctx, control.Msg{Type: "prefetch-stored", ReqID: "r-pf", ID: "h1-pf", Team: "acme",
		Template: "default", Base: "sandbox-default:1", Epoch: 2, Nonce: "n-pf", Bucket: "some-other-bucket",
		Keys: []control.KeyEntry{k}})
	bridge.Wait()
	mu.Lock()
	defer mu.Unlock()
	var r control.Msg
	for i := len(sent) - 1; i >= 0; i-- {
		if sent[i].Type == "prefetched" && sent[i].ReqID == "r-pf" {
			r = sent[i]
			break
		}
	}
	if !strings.Contains(r.Error, "does not read stored-state bucket") || strings.Contains(r.Error, "the store was read") {
		t.Fatalf("a prefetch from an unread bucket = %+v, want a refusal before any read", r)
	}
}

// A move from a host snapshot (fromKept) naming another bucket, even one this host reads, is refused as never admitted
// before anything is read or claimed: the snapshot is read from this host's own bucket and the sandbox stored there, so
// its chain would not be in the bucket the wake names.
func TestWakeStoredFromKeptNamingAnotherBucketIsRefused(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	mgr, _, bridge, _ := makeTestHost(t, "hB", bucket, func(m control.Msg) {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	bridge.readers = map[string]*stored.BlinkStore{"east-bucket": {Bin: "blink-store", Bucket: "east-bucket", Region: "us-east-2"}}
	bucket.setGetHeadErr(errors.New("the store was read")) // any read would answer this instead
	const boxID = "hA-00000000000000ab"
	_, k := wireKeyEntry(boxID, 2, 0x44)
	bridge.HandleMessage(ctx, control.Msg{Type: "wake-stored", ReqID: "r-kb", ID: boxID, Team: "acme", Session: "ses_1",
		Template: "default", Base: "z1.default-v1.4096.8192", Epoch: 2, Nonce: "n-kb", Keys: []control.KeyEntry{k},
		KeepPaused: true, Bucket: "east-bucket", FromKept: &control.KeptSource{ID: testKeptID, Base: "z1.default-v1.4096.8192", StoredFormat: 1}})
	bridge.Wait()
	mu.Lock()
	defer mu.Unlock()
	var r control.Msg
	for i := len(sent) - 1; i >= 0; i-- {
		if sent[i].Type == "woken" && sent[i].ReqID == "r-kb" {
			r = sent[i]
			break
		}
	}
	if !r.NotAdmitted || !strings.Contains(r.Error, "host's own bucket") || strings.Contains(r.Error, "the store was read") || mgr.HasLive("acme", boxID) {
		t.Fatalf("a fromKept wake naming a read bucket = %+v, want a refusal before any read", r)
	}
}

// A chain kept in a read bucket is reported with that bucket (StoredIn), so the controller never records it under the
// host's own; an eviction notice names it too. A chain in the host's own bucket is reported as before, with none.
func TestStoredReportsAndEvictionNoticesNameAReadBucket(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	_, _, bridge, _ := makeTestHost(t, "h1", bucket, func(m control.Msg) {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	ref := stored.Ref{Team: "acme", ID: "h1-cross", Template: "default", Base: "sandbox-default:1"}
	chain := []stored.Delta{{Seq: 1, Key: "state/acme/h1-cross/r1-d", Digest: "d", Bytes: 10}}
	if err := bridge.StoredIn(ctx, ref, 2, chain, 10, "east-bucket"); err != nil {
		t.Fatal(err)
	}
	if err := bridge.StoredIn(ctx, ref, 2, chain, 10, ""); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	var reports []control.Msg
	for _, m := range sent {
		if m.Type == "stored" && m.ID == "h1-cross" {
			reports = append(reports, m)
		}
	}
	mu.Unlock()
	if len(reports) != 2 || reports[0].Bucket != "east-bucket" || reports[1].Bucket != "" || reports[0].Epoch != 2 || len(reports[0].Chain) != 1 {
		t.Fatalf("stored reports = %+v, want one naming east-bucket, then one naming none", reports)
	}
	if m := evictedControlMsg(sbx.EvictedSandbox{Team: "acme", ID: "h1-cross", Epoch: 2, Bucket: "east-bucket"}); m.Bucket != "east-bucket" {
		t.Fatalf("eviction notice bucket = %q, want east-bucket", m.Bucket)
	}
}

func TestStoredReadBucketsSkipTheOwnBucketRepeatsAndInvalidEntries(t *testing.T) {
	sc := &StoredConfig{Bucket: "own-bucket", Region: "us-west-2", ReadBuckets: []StoredBucketRef{
		{Bucket: "east-bucket", Region: "us-east-2"},
		{Bucket: "own-bucket", Region: "us-west-2"},
		{Bucket: "east-bucket", Region: "us-east-2"},
		{Bucket: "Bad_Bucket", Region: "us-east-2"},
		{Bucket: "no-region-bucket", Region: ""},
		{Bucket: " eu-bucket ", Region: " eu-central-1 "},
	}}
	got := sc.readBuckets()
	want := []StoredBucketRef{{Bucket: "east-bucket", Region: "us-east-2"}, {Bucket: "eu-bucket", Region: "eu-central-1"}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("readBuckets() = %+v, want %+v", got, want)
	}
	if (*StoredConfig)(nil).readBuckets() != nil {
		t.Fatal("a nil config reads no other bucket")
	}
	c := ServeConfig{SandboxAPI: &SandboxAPIConfig{Stored: sc}}
	if h := helloStoredReadBuckets(c, true); len(h) != 2 || h[0] != "east-bucket" || h[1] != "eu-bucket" {
		t.Fatalf("hello read buckets = %v, want [east-bucket eu-bucket]", h)
	}
	if h := helloStoredReadBuckets(c, false); h != nil {
		t.Fatalf("hello read buckets without the store = %v, want none", h)
	}
}

func TestPausedRoomMinutesDefaultsToTen(t *testing.T) {
	zero, neg, five := 0, -1, 5
	for _, c := range []struct {
		a    *SandboxAPIConfig
		want int
	}{{nil, 10}, {&SandboxAPIConfig{}, 10}, {&SandboxAPIConfig{PausedRoomMinutes: &neg}, 10},
		{&SandboxAPIConfig{PausedRoomMinutes: &zero}, 0}, {&SandboxAPIConfig{PausedRoomMinutes: &five}, 5}} {
		if got := pausedRoomMinutes(c.a); got != c.want {
			t.Fatalf("pausedRoomMinutes(%+v) = %d, want %d", c.a, got, c.want)
		}
	}
}

func TestStoredConfigUseNativeS3(t *testing.T) {
	tr, fa := true, false
	for _, c := range []struct {
		sc   *StoredConfig
		want bool
	}{
		{nil, true},
		{&StoredConfig{}, true},
		{&StoredConfig{NativeS3: &tr}, true},
		{&StoredConfig{NativeS3: &fa}, false},
	} {
		if got := c.sc.useNativeS3(); got != c.want {
			t.Fatalf("(%+v).useNativeS3() = %v, want %v", c.sc, got, c.want)
		}
	}
}
