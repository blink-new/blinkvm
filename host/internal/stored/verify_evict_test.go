package stored

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/zeebo/blake3"
)

func TestVerifyChainLiveS3SizeHashAndReadability(t *testing.T) {
	f := newFakeS3Server(t)
	ctx := context.Background()
	const bucket = "test-bucket"
	ref := Ref{Team: "team-v", ID: "sbx-verify-1", Base: "z1.default.1.1"}
	prefix := "state/" + ref.Team
	domain := Domain(ref.Team)
	key, rawKey := testKeyOf(0x42)

	framePlain := []byte("hello-checkpoint-frame-data")
	frameHash := blake3.Sum256(framePlain)
	blobHash := blake3.Sum256(framePlain)

	wd := wireDelta{
		Version: 1,
		Kind:    "base",
		Base:    ref.Base,
		Blob: wireBlob{
			Codec:       "raw",
			Bytes:       uint64(len(framePlain)),
			RawBytes:    uint64(len(framePlain)),
			Blake3:      hex.EncodeToString(blobHash[:]),
			Frames:      []uint32{uint32(len(framePlain))},
			FrameHashes: []string{hex.EncodeToString(frameHash[:])},
		},
		Mem:  wirePart{Size: 4096, Runs: [][2]uint64{}},
		Disk: wirePart{Size: 4096, Runs: [][2]uint64{}},
		Files: []wireNamedFile{
			{Name: "meta.json", Bytes: 2},
		},
	}
	digest, err := wd.digest()
	if err != nil {
		t.Fatal(err)
	}
	var seed [32]byte
	seed[0] = 0x77
	sig, pubB64 := testSignDelta(t, seed, domain, ref.ID, digest)

	tbl := wireSealedTable{
		Names:       []string{"meta.json"},
		FrameHashes: []string{hex.EncodeToString(frameHash[:])},
		Blake3:      hex.EncodeToString(blobHash[:]),
	}
	tblPlain, err := json.Marshal(tbl)
	if err != nil {
		t.Fatal(err)
	}
	sealedFrame := testSealFrame(t, rawKey, prefix, ref.ID, 1, digest, 0, framePlain)
	sealedTable := testSealFrame(t, rawKey, prefix, ref.ID, 1, digest, 1, tblPlain)
	blobData := append(append([]byte(nil), sealedFrame...), sealedTable...)

	wireOnS3 := wd
	wireOnS3.Files = []wireNamedFile{{Name: "", Bytes: 2}}
	wireOnS3.Blob.FrameHashes = nil
	wireOnS3.Blob.Blake3 = ""
	wireOnS3.Sig = &sig
	wireOnS3.Enc = &wireEnc{Alg: fastSealAlg, Kid: key.Kid, NamesBytes: uint64(len(sealedTable))}
	deltaJSON, err := json.Marshal(wireOnS3)
	if err != nil {
		t.Fatal(err)
	}

	dKey := taggedObjectKey(ref, 1, digest, "delta.json")
	bKey := taggedObjectKey(ref, 1, digest, "blob")
	f.putRaw(bucket, dKey, deltaJSON)
	f.putRaw(bucket, bKey, blobData)

	bs := &BlinkStore{
		Bucket:     bucket,
		Region:     "us-west-2",
		NativeS3:   true,
		PublicKeys: []string{pubB64},
		Endpoint:   f.srv.URL,
		Env: func(context.Context) ([]string, error) {
			return []string{"AWS_ACCESS_KEY_ID=AKIAFAKE", "AWS_SECRET_ACCESS_KEY=SECRETFAKE", "AWS_SESSION_TOKEN=TOK"}, nil
		},
	}
	chain := []Delta{{Seq: 1, Key: bKey, Digest: digest, Bytes: int64(len(blobData)), CkGen: 1, CkN: 100, Kid: key.Kid}}

	// 1. Valid head + signed sealed delta + exact blob size passes.
	if err := bs.VerifyChain(ctx, ref, chain, []Key{key}); err != nil {
		t.Fatalf("VerifyChain(valid) = %v, want nil", err)
	}

	// 2. Truncated blob fails size verification.
	f.putRaw(bucket, bKey, blobData[:len(blobData)-1])
	if err := bs.VerifyChain(ctx, ref, chain, []Key{key}); err == nil {
		t.Fatal("VerifyChain(truncated blob) = nil, want error")
	}

	// 3. Oversized blob fails exact size verification.
	f.putRaw(bucket, bKey, append(append([]byte(nil), blobData...), 0x00))
	if err := bs.VerifyChain(ctx, ref, chain, []Key{key}); err == nil {
		t.Fatal("VerifyChain(oversized blob) = nil, want error")
	}

	// 4. Missing blob fails.
	f.mu.Lock()
	delete(f.objs, bucket+"/"+bKey)
	f.mu.Unlock()
	if err := bs.VerifyChain(ctx, ref, chain, []Key{key}); err == nil {
		t.Fatal("VerifyChain(missing blob) = nil, want error")
	}

	// 5. Restore blob, corrupt recorded digest -> fails digest check.
	f.putRaw(bucket, bKey, blobData)
	badChain := []Delta{{Seq: 1, Key: bKey, Digest: "0000000000000000" + digest[16:], Bytes: int64(len(blobData)), CkGen: 1, CkN: 100, Kid: key.Kid}}
	if err := bs.VerifyChain(ctx, ref, badChain, []Key{key}); err == nil {
		t.Fatal("VerifyChain(wrong digest) = nil, want error")
	}
}

type fakeVerifyBackend struct {
	head     Head
	etag     string
	headErr  error
	verifyFn func(context.Context, Ref, []Delta, []Key) error
}

func (f *fakeVerifyBackend) MakeDelta(context.Context, string, string, string) (string, int64, error) {
	return "", 0, nil
}
func (f *fakeVerifyBackend) AttachSignature(context.Context, string, string) error { return nil }
func (f *fakeVerifyBackend) Put(context.Context, Ref, int64, string, string, Key) (string, error) {
	return "", nil
}
func (f *fakeVerifyBackend) Fetch(context.Context, Ref, []Delta, []Key, string, string) error {
	return nil
}
func (f *fakeVerifyBackend) GetHead(context.Context, Ref) (Head, string, error) {
	return f.head, f.etag, f.headErr
}
func (f *fakeVerifyBackend) PutHead(context.Context, Ref, Head, string) (bool, error) {
	return true, nil
}
func (f *fakeVerifyBackend) VerifyChain(ctx context.Context, r Ref, chain []Delta, keys []Key) error {
	if f.verifyFn != nil {
		return f.verifyFn(ctx, r, chain, keys)
	}
	return nil
}

type fakeVerifyController struct {
	storedCalls int
	keys        []Key
}

func (c *fakeVerifyController) Sign(context.Context, Ref, string) (string, error) { return "", nil }
func (c *fakeVerifyController) Keys(context.Context, Ref, int64) ([]Key, error)   { return c.keys, nil }
func (c *fakeVerifyController) Stored(context.Context, Ref, int64, []Delta, int64) error {
	c.storedCalls++
	return nil
}
func (c *fakeVerifyController) Incomplete(context.Context, []Ref) {}

func TestReportCommittedFailsClosedWhenLiveS3Disagrees(t *testing.T) {
	root := t.TempDir()
	ref := Ref{Team: "team-v", ID: "sbx-rc-1", Base: "z1.default.1.1"}
	key, _ := testKeyOf(0x11)
	chain := []Delta{{Seq: 1, Key: "k1", Digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Bytes: 123, CkGen: 2, CkN: 555, Kid: key.Kid}}
	bk := &fakeVerifyBackend{
		head: Head{Epoch: 1, Base: ref.Base, Chain: chain},
		etag: `"e1"`,
	}
	ctrl := &fakeVerifyController{keys: []Key{key}}
	st, err := newStoredT(t, Options{Root: root, Backend: bk, Controller: ctrl})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, ".stored", ref.ID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(state{Ref: ref, Epoch: 1, Chain: chain})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	// Missing head in S3 fails closed.
	bk.etag = ""
	if _, _, _, _, ok := st.ReportCommitted(ctx, ref.ID, 2, 555); ok {
		t.Fatal("ReportCommitted(missing head) = true, want false")
	}

	// Deleted head fails closed.
	bk.etag = `"e1"`
	bk.head.Deleted = true
	if _, _, _, _, ok := st.ReportCommitted(ctx, ref.ID, 2, 555); ok {
		t.Fatal("ReportCommitted(deleted head) = true, want false")
	}

	// Chain verification failure fails closed.
	bk.head.Deleted = false
	bk.verifyFn = func(context.Context, Ref, []Delta, []Key) error { return errS3NotFound }
	if _, _, _, _, ok := st.ReportCommitted(ctx, ref.ID, 2, 555); ok {
		t.Fatal("ReportCommitted(verify error) = true, want false")
	}
	if ctrl.storedCalls != 0 {
		t.Fatalf("Controller.Stored called %d times on failed verifications, want 0", ctrl.storedCalls)
	}

	// Valid head + VerifyChain succeeds and notifies controller.
	bk.verifyFn = nil
	if _, _, _, _, ok := st.ReportCommitted(ctx, ref.ID, 2, 555); !ok {
		t.Fatal("ReportCommitted(valid) = false, want true")
	}
	if ctrl.storedCalls != 1 {
		t.Fatalf("Controller.Stored calls = %d, want 1", ctrl.storedCalls)
	}
}
