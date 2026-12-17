package stored

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/zeebo/blake3"
)

func testSealFrame(t *testing.T, keyBytes []byte, prefix, name string, seq uint64, digest string, frame uint32, plain []byte) []byte {
	t.Helper()
	blk, err := aes.NewCipher(keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	var seqBuf [8]byte
	var frameBuf [4]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	binary.BigEndian.PutUint32(frameBuf[:], frame)
	nh := blake3.New()
	_, _ = nh.Write([]byte("blink-store nonce v1\x00"))
	_, _ = nh.Write(seqBuf[:])
	_, _ = nh.Write(frameBuf[:])
	_, _ = nh.Write([]byte(digest))
	nonce := nh.Sum(nil)[:12]
	aad := append([]byte("blink-store/v1\x00"), prefix...)
	aad = append(aad, 0)
	aad = append(aad, name...)
	aad = append(aad, 0)
	aad = append(aad, seqBuf[:]...)
	aad = append(aad, frameBuf[:]...)
	aad = append(aad, digest...)
	return aead.Seal(nil, nonce, plain, aad)
}

func testSignDelta(t *testing.T, seed [32]byte, domain, imageName, digest string) (token string, pubB64 string) {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	pubB64 = base64.RawURLEncoding.EncodeToString(pub)
	kid := pubB64[:16]
	claims := wireSigClaims{
		Kid:      kid,
		Domain:   domain,
		Image:    imageName,
		Manifest: digest,
		Iat:      1_797_000_000,
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	body := fastSigPrefix + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sig := ed25519.Sign(priv, []byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(sig), pubB64
}

func testKeyOf(seed byte) (Key, []byte) {
	var raw [32]byte
	for i := range raw {
		raw[i] = seed
	}
	return NewKey("sbx-fast-1", 1, raw), raw[:]
}

type fakeS3Obj struct {
	data []byte
	etag string
}

type fakeS3Server struct {
	mu           sync.Mutex
	objs         map[string]fakeS3Obj
	rangeBytesBy map[string]int64
	seq          int
	getCnt       atomic.Int64
	putCnt       atomic.Int64
	rangeN       atomic.Int64
	failPut      int // fail first N puts with 503
	srv          *httptest.Server
}

func newFakeS3Server(t *testing.T) *fakeS3Server {
	t.Helper()
	f := &fakeS3Server{objs: map[string]fakeS3Obj{}, rangeBytesBy: map[string]int64{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			http.Error(w, "missing sigv4", http.StatusForbidden)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/")
		switch r.Method {
		case http.MethodHead:
			f.mu.Lock()
			obj, ok := f.objs[key]
			f.mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("ETag", obj.etag)
			w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			f.getCnt.Add(1)
			f.mu.Lock()
			obj, ok := f.objs[key]
			f.mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("ETag", obj.etag)
			if rng := r.Header.Get("Range"); rng != "" {
				f.rangeN.Add(1)
				spec := strings.TrimPrefix(rng, "bytes=")
				loStr, hiStr, ok := strings.Cut(spec, "-")
				if !ok {
					http.Error(w, "bad range", http.StatusRequestedRangeNotSatisfiable)
					return
				}
				var lo, hi int
				if loStr == "" {
					// RFC 9110 suffix-byte-range-spec: bytes=-N
					suffix, err := strconv.Atoi(hiStr)
					if err != nil || suffix <= 0 || len(obj.data) == 0 {
						http.Error(w, "bad suffix range", http.StatusRequestedRangeNotSatisfiable)
						return
					}
					if suffix > len(obj.data) {
						suffix = len(obj.data)
					}
					lo = len(obj.data) - suffix
					hi = len(obj.data) - 1
				} else {
					lo, _ = strconv.Atoi(loStr)
					if hiStr == "" {
						hi = len(obj.data) - 1
					} else {
						hi, _ = strconv.Atoi(hiStr)
					}
				}
				if lo < 0 || hi >= len(obj.data) || lo > hi {
					http.Error(w, "range oob", http.StatusRequestedRangeNotSatisfiable)
					return
				}
				part := obj.data[lo : hi+1]
				f.mu.Lock()
				f.rangeBytesBy[key] += int64(len(part))
				f.mu.Unlock()
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", lo, hi, len(obj.data)))
				w.Header().Set("Content-Length", strconv.Itoa(len(part)))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(part)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(obj.data)
		case http.MethodPut:
			f.putCnt.Add(1)
			body, _ := io.ReadAll(r.Body)
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.failPut > 0 {
				f.failPut--
				http.Error(w, "slow down", http.StatusServiceUnavailable)
				return
			}
			cur, exists := f.objs[key]
			if r.Header.Get("If-None-Match") == "*" && exists {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			if im := r.Header.Get("If-Match"); im != "" {
				if !exists || cur.etag != im {
					w.WriteHeader(http.StatusPreconditionFailed)
					return
				}
			}
			f.seq++
			et := fmt.Sprintf(`"et-%d"`, f.seq)
			f.objs[key] = fakeS3Obj{data: body, etag: et}
			w.Header().Set("ETag", et)
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeS3Server) putRaw(bucket, key string, data []byte) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	et := fmt.Sprintf(`"et-%d"`, f.seq)
	f.objs[bucket+"/"+key] = fakeS3Obj{data: append([]byte(nil), data...), etag: et}
	return et
}

func TestFastS3SignatureVectorMatchesRust(t *testing.T) {
	// Exact vector from engine/store/src/sign.rs::tests::vector
	var seed [32]byte
	for i := range seed {
		seed[i] = 7
	}
	token, pubB64 := testSignDelta(t, seed, "t:team_1", "ci-4cpu", "4f0c1d2e3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5")
	if pubB64[:16] != "6kpsY-KcUgq-9VB7" {
		t.Fatalf("kid = %q, want 6kpsY-KcUgq-9VB7", pubB64[:16])
	}
	imgKeys, err := parseImagePublicKeys([]string{pubB64})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyDeltaSignature(token, imgKeys, "t:team_1", "ci-4cpu", "4f0c1d2e3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5"); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if err := verifyDeltaSignature(token, imgKeys, "t:other", "ci-4cpu", "4f0c1d2e3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5"); err == nil {
		t.Fatal("wrong domain accepted")
	}
	if err := verifyDeltaSignature(token, imgKeys, "t:team_1", "other", "4f0c1d2e3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5"); err == nil {
		t.Fatal("wrong image accepted")
	}
	if err := verifyDeltaSignature(token, imgKeys, "t:team_1", "ci-4cpu", "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("wrong digest accepted")
	}
	// Shared key-ID vector from engine/store/src/seal.rs::tests::a_key_id_is_the_shared_vector
	k1, _ := testKeyOf(1)
	if k1.Kid != "955bdacebb26fd68" {
		t.Fatalf("kid_of([1;32]) = %q, want 955bdacebb26fd68", k1.Kid)
	}
}

func TestFastS3HeadAndSealedStreamingFetchRoundTrip(t *testing.T) {
	srv := newFakeS3Server(t)
	ctx := context.Background()
	r := Ref{Team: "blink", ID: "sbx-fast-1", Base: "z1"}
	k, kRaw := testKeyOf(9)
	var signSeed [32]byte
	for i := range signSeed {
		signSeed[i] = 42
	}

	// Prepare base directory: 2.5 MiB mem + 1 MiB rootfs.ext4.
	baseDir := t.TempDir()
	baseMem := bytes.Repeat([]byte{0xAA}, (2<<20)+(512<<10))
	baseDisk := bytes.Repeat([]byte{0x55}, 1<<20)
	if err := os.WriteFile(filepath.Join(baseDir, fastCKMem), baseMem, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, fastCKDisk), baseDisk, 0o640); err != nil {
		t.Fatal(err)
	}

	// Build a multi-frame (> 2 MiB raw so >= 3 frames) sealed + zstd delta with vmstate, named file, mem runs, disk runs.
	wantState := []byte("vmstate-header-bytes-1234567890")
	wantNote := []byte("z1")
	memRun1 := bytes.Repeat([]byte{0x11}, 1<<20+4096) // crosses 1 MiB frame boundary
	memRun2 := bytes.Repeat([]byte{0x22}, 512<<10)
	diskRun1 := bytes.Repeat([]byte{0x33}, 512<<10)

	var rawBuf bytes.Buffer
	rawBuf.Write(wantState)
	rawBuf.Write(wantNote)
	rawBuf.Write(memRun1)
	rawBuf.Write(memRun2)
	rawBuf.Write(diskRun1)
	raw := rawBuf.Bytes()

	zenc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer zenc.Close()

	var plainFrames [][]byte
	var frameLens []uint32
	var frameHashes []string
	var plainAll bytes.Buffer
	for off := 0; off < len(raw); off += fastFrameBytes {
		end := min(off+fastFrameBytes, len(raw))
		comp := zenc.EncodeAll(raw[off:end], nil)
		plainFrames = append(plainFrames, comp)
		frameLens = append(frameLens, uint32(len(comp)))
		frameHashes = append(frameHashes, fastFrameHashHex(comp))
		plainAll.Write(comp)
	}
	blobSum := blake3.Sum256(plainAll.Bytes())

	d := wireDelta{
		Version:    1,
		Kind:       "sandbox-state",
		Parent:     "base-manifest",
		Base:       "base-manifest",
		StateBytes: uint64(len(wantState)),
		Mem: wirePart{
			Size:  uint64(len(baseMem)),
			Runs:  [][2]uint64{{4096, uint64(len(memRun1))}, {uint64(2 << 20), uint64(len(memRun2))}},
			Bytes: uint64(len(memRun1) + len(memRun2)),
		},
		Disk: wirePart{
			Size:  uint64(len(baseDisk)),
			Runs:  [][2]uint64{{4096, uint64(len(diskRun1))}},
			Bytes: uint64(len(diskRun1)),
		},
		Blob: wireBlob{
			Blake3:      hex.EncodeToString(blobSum[:]),
			Bytes:       uint64(plainAll.Len()),
			RawBytes:    uint64(len(raw)),
			Codec:       "zstd:3",
			Frames:      frameLens,
			FrameHashes: frameHashes,
		},
		Files: []wireNamedFile{{Name: baseMarkOf(1, 1), Bytes: uint64(len(wantNote))}},
	}
	digest, err := d.digest()
	if err != nil {
		t.Fatal(err)
	}
	sigTok, pubB64 := testSignDelta(t, signSeed, Domain(r.Team), r.ID, digest)

	// Seal frames + sealed table exactly as engine/store/src/delta.rs::seal_delta does.
	prefix := "state/" + r.Team
	var sealedBlob bytes.Buffer
	for i, pf := range plainFrames {
		sealedBlob.Write(testSealFrame(t, kRaw, prefix, r.ID, 1, digest, uint32(i), pf))
	}
	tblRaw, err := json.Marshal(wireSealedTable{
		Names:       []string{baseMarkOf(1, 1)},
		FrameHashes: frameHashes,
		Blake3:      d.Blob.Blake3,
	})
	if err != nil {
		t.Fatal(err)
	}
	sealedTbl := testSealFrame(t, kRaw, prefix, r.ID, 1, digest, uint32(len(plainFrames)), tblRaw)
	sealedBlob.Write(sealedTbl)

	uploadedDelta := d
	uploadedDelta.Files = []wireNamedFile{{Name: "", Bytes: uint64(len(wantNote))}}
	uploadedDelta.Blob.Blake3 = ""
	uploadedDelta.Blob.FrameHashes = nil
	uploadedDelta.Sig = &sigTok
	uploadedDelta.Enc = &wireEnc{Alg: fastSealAlg, Kid: k.Kid, NamesBytes: uint64(len(sealedTbl))}
	deltaJSON, err := json.Marshal(uploadedDelta)
	if err != nil {
		t.Fatal(err)
	}

	const bucket = "test-bucket"
	srv.putRaw(bucket, taggedObjectKey(r, 1, digest, "delta.json"), deltaJSON)
	srv.putRaw(bucket, taggedObjectKey(r, 1, digest, "blob"), sealedBlob.Bytes())

	bs := &BlinkStore{
		Bucket:     bucket,
		Region:     "us-east-2",
		PublicKeys: []string{pubB64},
		NativeS3:   true,
		Endpoint:   srv.srv.URL,
		Env: func(context.Context) ([]string, error) {
			return []string{"AWS_ACCESS_KEY_ID=AKIA", "AWS_SECRET_ACCESS_KEY=SECRET", "AWS_SESSION_TOKEN=TOK"}, nil
		},
	}

	// HeadGet on absent head returns empty etag.
	if _, et, err := bs.GetHead(ctx, r); err != nil || et != "" {
		t.Fatalf("absent GetHead = (%q, %v), want empty/nil", et, err)
	}
	// PutHead --if-absent retries 503 and succeeds.
	srv.failPut = 1
	h0 := Head{Epoch: 1, Base: "z1", Chain: []Delta{{Seq: 1, Digest: digest, Bytes: int64(sealedBlob.Len()), CkGen: 1, CkN: 1, Kid: k.Kid}}}
	if ok, err := bs.PutHead(ctx, r, h0, ""); err != nil || !ok {
		t.Fatalf("PutHead absent = (%v, %v), want true/nil", ok, err)
	}
	// Duplicate --if-absent fails with ok=false, err=nil.
	if ok, err := bs.PutHead(ctx, r, h0, ""); err != nil || ok {
		t.Fatalf("duplicate PutHead absent = (%v, %v), want false/nil", ok, err)
	}
	gotH, gotET, err := bs.GetHead(ctx, r)
	if err != nil || gotET == "" || gotH.Epoch != 1 {
		t.Fatalf("GetHead = (%+v, %q, %v)", gotH, gotET, err)
	}

	// Fetch reconstructs vmstate, named file, mem, and rootfs.ext4 byte-for-byte.
	outDir := t.TempDir()
	if err := bs.Fetch(ctx, r, h0.Chain, []Key{k}, baseDir, outDir); err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	gotState, err := os.ReadFile(filepath.Join(outDir, fastCKState))
	if err != nil || !bytes.Equal(gotState, wantState) {
		t.Fatalf("vmstate mismatch: %v", err)
	}
	gotMark, err := os.ReadFile(filepath.Join(outDir, baseMarkOf(1, 1)))
	if err != nil || !bytes.Equal(gotMark, wantNote) {
		t.Fatalf("named file mismatch: %v", err)
	}
	gotMem, err := os.ReadFile(filepath.Join(outDir, fastCKMem))
	if err != nil {
		t.Fatal(err)
	}
	wantMem := append([]byte(nil), baseMem...)
	copy(wantMem[4096:], memRun1)
	copy(wantMem[2<<20:], memRun2)
	if !bytes.Equal(gotMem, wantMem) {
		t.Fatal("reconstructed mem does not match expected bytes")
	}
	gotDisk, err := os.ReadFile(filepath.Join(outDir, fastCKDisk))
	if err != nil {
		t.Fatal(err)
	}
	wantDisk := append([]byte(nil), baseDisk...)
	copy(wantDisk[4096:], diskRun1)
	if !bytes.Equal(gotDisk, wantDisk) {
		t.Fatal("reconstructed rootfs.ext4 does not match expected bytes")
	}

	// Wrong sandbox key fails closed.
	wrongKey, _ := testKeyOf(77)
	if err := bs.Fetch(ctx, r, h0.Chain, []Key{wrongKey}, baseDir, t.TempDir()); err == nil {
		t.Fatal("Fetch succeeded with wrong key")
	}
	// Corrupted blob frame fails closed.
	corrupt := append([]byte(nil), sealedBlob.Bytes()...)
	corrupt[0] ^= 0xff
	srv.putRaw(bucket, taggedObjectKey(r, 1, digest, "blob"), corrupt)
	if err := bs.Fetch(ctx, r, h0.Chain, []Key{k}, baseDir, t.TempDir()); err == nil {
		t.Fatal("Fetch succeeded with corrupted blob frame")
	}
	// Restore blob, mark head deleted: Fetch refuses with ErrDeleted, FetchChain still reads.
	srv.putRaw(bucket, taggedObjectKey(r, 1, digest, "blob"), sealedBlob.Bytes())
	hDel := h0
	hDel.Epoch = 2
	hDel.Deleted = true
	if ok, err := bs.PutHead(ctx, r, hDel, gotET); err != nil || !ok {
		t.Fatalf("mark deleted PutHead = (%v, %v)", ok, err)
	}
	if err := bs.Fetch(ctx, r, h0.Chain, []Key{k}, baseDir, t.TempDir()); !errors.Is(err, ErrDeleted) {
		t.Fatalf("Fetch on deleted head = %v, want ErrDeleted", err)
	}
	if err := bs.FetchChain(ctx, r, h0.Chain, []Key{k}, baseDir, t.TempDir()); err != nil {
		t.Fatalf("FetchChain on deleted head failed: %v", err)
	}
}

func TestFastS3PackedCheckpointAndZstdOutputBound(t *testing.T) {
	srv := newFakeS3Server(t)
	ctx := context.Background()
	r := Ref{Team: "blink", ID: "sbx-pack-1", Base: "z1"}
	var signSeed [32]byte
	for i := range signSeed {
		signSeed[i] = 55
	}

	baseDir := t.TempDir()
	baseMem := bytes.Repeat([]byte{0x10}, 1<<20)
	baseDisk := bytes.Repeat([]byte{0x20}, 1<<20)
	if err := os.WriteFile(filepath.Join(baseDir, fastCKMem), baseMem, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, fastCKDisk), baseDisk, 0o640); err != nil {
		t.Fatal(err)
	}

	zenc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer zenc.Close()

	// 1. Packed checkpoint (no per-sandbox delta.json; lives in state/<team>/pack/r1.json + pack/r1.blob at offset 64).
	wantState := []byte("packed-vmstate")
	memRun := bytes.Repeat([]byte{0xAB}, 4096)
	raw := append(append([]byte(nil), wantState...), memRun...)
	comp := zenc.EncodeAll(raw, nil)
	blobSum := blake3.Sum256(comp)
	d := wireDelta{
		Version:    1,
		Kind:       "sandbox-state",
		Parent:     "base-manifest",
		Base:       "base-manifest",
		StateBytes: uint64(len(wantState)),
		Mem:        wirePart{Size: uint64(len(baseMem)), Runs: [][2]uint64{{4096, uint64(len(memRun))}}, Bytes: uint64(len(memRun))},
		Disk:       wirePart{Size: uint64(len(baseDisk)), Runs: [][2]uint64{}, Bytes: 0},
		Blob: wireBlob{
			Blake3:      hex.EncodeToString(blobSum[:]),
			Bytes:       uint64(len(comp)),
			RawBytes:    uint64(len(raw)),
			Codec:       "zstd:3",
			Frames:      []uint32{uint32(len(comp))},
			FrameHashes: []string{fastFrameHashHex(comp)},
		},
	}
	digest, err := d.digest()
	if err != nil {
		t.Fatal(err)
	}
	sigTok, pubB64 := testSignDelta(t, signSeed, Domain(r.Team), r.ID, digest)
	packBlobKey := "state/blink/pack/r1.blob"
	packBlobData := append(bytes.Repeat([]byte{0xFF}, 64), comp...)
	d.Pack = &wirePackRef{Key: packBlobKey, Offset: 64, Length: uint64(len(comp))}
	d.Sig = &sigTok
	packIdxRaw, err := json.Marshal(map[string]wireDelta{r.ID: d})
	if err != nil {
		t.Fatal(err)
	}

	const bucket = "test-bucket"
	srv.putRaw(bucket, "state/blink/pack/r1.json", packIdxRaw)
	srv.putRaw(bucket, packBlobKey, packBlobData)

	bs := &BlinkStore{
		Bucket:     bucket,
		Region:     "us-east-2",
		PublicKeys: []string{pubB64},
		NativeS3:   true,
		Endpoint:   srv.srv.URL,
		Env: func(context.Context) ([]string, error) {
			return []string{"AWS_ACCESS_KEY_ID=AKIA", "AWS_SECRET_ACCESS_KEY=SECRET"}, nil
		},
	}
	outDir := t.TempDir()
	chain := []Delta{{Seq: 1, Digest: digest, Bytes: int64(len(comp)), CkGen: 1, CkN: 1}}
	if err := bs.FetchChain(ctx, r, chain, nil, baseDir, outDir); err != nil {
		t.Fatalf("packed FetchChain failed: %v", err)
	}
	gotState, err := os.ReadFile(filepath.Join(outDir, fastCKState))
	if err != nil || !bytes.Equal(gotState, wantState) {
		t.Fatalf("packed vmstate mismatch: %v", err)
	}
	gotMem, err := os.ReadFile(filepath.Join(outDir, fastCKMem))
	if err != nil || !bytes.Equal(gotMem[4096:8192], memRun) {
		t.Fatalf("packed mem run mismatch: %v", err)
	}

	// 2. Zstd frame expanding beyond 1 MiB (2 MiB of zeros) is rejected by the decoder's 1 MiB output bound.
	bombComp := zenc.EncodeAll(make([]byte, 2<<20), nil)
	bombSum := blake3.Sum256(bombComp)
	rBomb := Ref{Team: "blink", ID: "sbx-bomb-1", Base: "z1"}
	dBomb := wireDelta{
		Version:    1,
		Kind:       "sandbox-state",
		Parent:     "base-manifest",
		Base:       "base-manifest",
		StateBytes: 16,
		Mem:        wirePart{Size: uint64(len(baseMem)), Runs: [][2]uint64{}, Bytes: 0},
		Disk:       wirePart{Size: uint64(len(baseDisk)), Runs: [][2]uint64{}, Bytes: 0},
		Blob: wireBlob{
			Blake3:      hex.EncodeToString(bombSum[:]),
			Bytes:       uint64(len(bombComp)),
			RawBytes:    16,
			Codec:       "zstd:3",
			Frames:      []uint32{uint32(len(bombComp))},
			FrameHashes: []string{fastFrameHashHex(bombComp)},
		},
	}
	bombDigest, err := dBomb.digest()
	if err != nil {
		t.Fatal(err)
	}
	bombSig, _ := testSignDelta(t, signSeed, Domain(rBomb.Team), rBomb.ID, bombDigest)
	dBomb.Sig = &bombSig
	bombDeltaJSON, err := json.Marshal(dBomb)
	if err != nil {
		t.Fatal(err)
	}
	srv.putRaw(bucket, taggedObjectKey(rBomb, 1, bombDigest, "delta.json"), bombDeltaJSON)
	srv.putRaw(bucket, taggedObjectKey(rBomb, 1, bombDigest, "blob"), bombComp)
	err = bs.FetchChain(ctx, rBomb, []Delta{{Seq: 1, Digest: bombDigest, Bytes: int64(len(bombComp)), CkGen: 1, CkN: 1}}, nil, baseDir, t.TempDir())
	if err == nil || !errors.Is(err, zstd.ErrDecoderSizeExceeded) {
		t.Fatalf("2 MiB zstd frame: got err=%v, want zstd.ErrDecoderSizeExceeded", err)
	}
}

type countingHeadBackend struct {
	mu           sync.Mutex
	head         Head
	etag         string
	getCount     int
	putCount     int
	putFalseOnce bool
	putErrOnce   bool
}

func (c *countingHeadBackend) MakeDelta(context.Context, string, string, string) (string, int64, error) {
	return "", 0, nil
}
func (c *countingHeadBackend) AttachSignature(context.Context, string, string) error { return nil }
func (c *countingHeadBackend) Put(context.Context, Ref, int64, string, string, Key) (string, error) {
	return "", nil
}
func (c *countingHeadBackend) Fetch(context.Context, Ref, []Delta, []Key, string, string) error {
	return nil
}
func (c *countingHeadBackend) GetHead(context.Context, Ref) (Head, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.getCount++
	return c.head, c.etag, nil
}
func (c *countingHeadBackend) PutHead(_ context.Context, _ Ref, h Head, etag string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.putCount++
	if c.putErrOnce {
		c.putErrOnce = false
		c.head = h // simulate write that landed on S3 despite transport error
		c.etag = `"et-landed"`
		return false, errors.New("transient reset")
	}
	if c.putFalseOnce {
		c.putFalseOnce = false
		return false, nil
	}
	if etag != c.etag {
		return false, nil
	}
	c.head = h
	c.etag = fmt.Sprintf(`"et-%d"`, c.putCount)
	return true, nil
}

func TestRaiseFrom_SucceedsInOnePutWithoutExtraGetHeadAndRetriesOnRaceOrError(t *testing.T) {
	ctx := context.Background()
	r := Ref{Team: "blink", ID: "sbx-raise", Base: "z1"}
	baseChain := []Delta{{Seq: 1, Digest: strings.Repeat("a", 64), Bytes: 128, CkGen: 1, CkN: 1}}

	// 1. Happy path with pre-fetched head: 0 extra GetHead calls, 1 PutHead call, tries=1.
	b1 := &countingHeadBackend{
		head: Head{Epoch: 1, Base: "z1", Chain: baseChain},
		etag: `"et-0"`,
	}
	s1, err := newStoredT(t, Options{HostID: "h-new", Root: t.TempDir(), Backend: b1})
	if err != nil {
		t.Fatal(err)
	}
	h, tries, err := s1.raiseFrom(ctx, s1.o.Backend, r, 2, "nonce-1", b1.head, b1.etag, true)
	if err != nil || tries != 1 || h.Epoch != 2 || h.Holder != "h-new" || h.Nonce != "nonce-1" {
		t.Fatalf("happy raiseFrom = (%+v, tries=%d, err=%v)", h, tries, err)
	}
	if b1.getCount != 0 || b1.putCount != 1 {
		t.Fatalf("happy counts: gets=%d puts=%d, want 0/1", b1.getCount, b1.putCount)
	}

	// 2. Conditional PutHead returns ok=false once -> retries with fresh GetHead and succeeds on try 2.
	b2 := &countingHeadBackend{
		head:         Head{Epoch: 1, Base: "z1", Chain: baseChain},
		etag:         `"et-0"`,
		putFalseOnce: true,
	}
	s2, err := newStoredT(t, Options{HostID: "h-new", Root: t.TempDir(), Backend: b2})
	if err != nil {
		t.Fatal(err)
	}
	h2, tries2, err := s2.raiseFrom(ctx, s2.o.Backend, r, 2, "nonce-2", b2.head, b2.etag, true)
	if err != nil || tries2 != 2 || h2.Epoch != 2 {
		t.Fatalf("retry-false raiseFrom = (%+v, tries=%d, err=%v)", h2, tries2, err)
	}
	if b2.getCount != 1 || b2.putCount != 2 {
		t.Fatalf("retry-false counts: gets=%d puts=%d, want 1/2", b2.getCount, b2.putCount)
	}

	// 3. PutHead returns transient error after write actually landed -> try 2 GetHead recognizes own raise!
	b3 := &countingHeadBackend{
		head:       Head{Epoch: 1, Base: "z1", Chain: baseChain},
		etag:       `"et-0"`,
		putErrOnce: true,
	}
	s3, err := newStoredT(t, Options{HostID: "h-new", Root: t.TempDir(), Backend: b3})
	if err != nil {
		t.Fatal(err)
	}
	h3, tries3, err := s3.raiseFrom(ctx, s3.o.Backend, r, 2, "nonce-3", b3.head, b3.etag, true)
	if err != nil || tries3 != 2 || h3.Epoch != 2 || h3.Nonce != "nonce-3" {
		t.Fatalf("retry-err-landed raiseFrom = (%+v, tries=%d, err=%v)", h3, tries3, err)
	}
	if b3.getCount != 1 || b3.putCount != 1 {
		t.Fatalf("retry-err-landed counts: gets=%d puts=%d, want 1/1", b3.getCount, b3.putCount)
	}
}

// buildTestSealedDelta creates and uploads a valid signed + sealed delta object pair (delta.json + blob) to srv.
func buildTestSealedDelta(
	t *testing.T,
	srv *fakeS3Server,
	bucket string,
	r Ref,
	seq int64,
	k Key,
	kRaw []byte,
	signSeed [32]byte,
	stateBytes []byte,
	namedFiles []struct {
		name string
		data []byte
	},
	memSize uint64,
	memRuns []struct {
		off  uint64
		data []byte
	},
	diskSize uint64,
	diskRuns []struct {
		off  uint64
		data []byte
	},
) (Delta, string, int) {
	t.Helper()
	var rawBuf bytes.Buffer
	rawBuf.Write(stateBytes)
	var wireFiles []wireNamedFile
	var sealedNames []string
	for _, nf := range namedFiles {
		rawBuf.Write(nf.data)
		wireFiles = append(wireFiles, wireNamedFile{Name: nf.name, Bytes: uint64(len(nf.data))})
		sealedNames = append(sealedNames, nf.name)
	}
	var memPart wirePart
	memPart.Size = memSize
	for _, mr := range memRuns {
		rawBuf.Write(mr.data)
		memPart.Runs = append(memPart.Runs, [2]uint64{mr.off, uint64(len(mr.data))})
		memPart.Bytes += uint64(len(mr.data))
	}
	var diskPart wirePart
	diskPart.Size = diskSize
	for _, dr := range diskRuns {
		rawBuf.Write(dr.data)
		diskPart.Runs = append(diskPart.Runs, [2]uint64{dr.off, uint64(len(dr.data))})
		diskPart.Bytes += uint64(len(dr.data))
	}
	raw := rawBuf.Bytes()

	zenc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer zenc.Close()
	var plainFrames [][]byte
	var frameLens []uint32
	var frameHashes []string
	var plainAll bytes.Buffer
	for off := 0; off < len(raw); off += fastFrameBytes {
		end := min(off+fastFrameBytes, len(raw))
		comp := zenc.EncodeAll(raw[off:end], nil)
		plainFrames = append(plainFrames, comp)
		frameLens = append(frameLens, uint32(len(comp)))
		frameHashes = append(frameHashes, fastFrameHashHex(comp))
		plainAll.Write(comp)
	}
	blobSum := blake3.Sum256(plainAll.Bytes())

	d := wireDelta{
		Version:    1,
		Kind:       "sandbox-state",
		Parent:     "base-manifest",
		Base:       "base-manifest",
		StateBytes: uint64(len(stateBytes)),
		Mem:        memPart,
		Disk:       diskPart,
		Blob: wireBlob{
			Blake3:      hex.EncodeToString(blobSum[:]),
			Bytes:       uint64(plainAll.Len()),
			RawBytes:    uint64(len(raw)),
			Codec:       "zstd:3",
			Frames:      frameLens,
			FrameHashes: frameHashes,
		},
		Files: wireFiles,
	}
	digest, err := d.digest()
	if err != nil {
		t.Fatal(err)
	}
	sigTok, pubB64 := testSignDelta(t, signSeed, Domain(r.Team), r.ID, digest)

	prefix := "state/" + r.Team
	var sealedBlob bytes.Buffer
	for i, pf := range plainFrames {
		sealedBlob.Write(testSealFrame(t, kRaw, prefix, r.ID, uint64(seq), digest, uint32(i), pf))
	}
	tblRaw, err := json.Marshal(wireSealedTable{
		Names:       sealedNames,
		FrameHashes: frameHashes,
		Blake3:      d.Blob.Blake3,
	})
	if err != nil {
		t.Fatal(err)
	}
	sealedTbl := testSealFrame(t, kRaw, prefix, r.ID, uint64(seq), digest, uint32(len(plainFrames)), tblRaw)
	sealedBlob.Write(sealedTbl)

	uploadedDelta := d
	uploadedDelta.Files = make([]wireNamedFile, len(wireFiles))
	for i, wf := range wireFiles {
		uploadedDelta.Files[i] = wireNamedFile{Name: "", Bytes: wf.Bytes}
	}
	uploadedDelta.Blob.Blake3 = ""
	uploadedDelta.Blob.FrameHashes = nil
	uploadedDelta.Sig = &sigTok
	uploadedDelta.Enc = &wireEnc{Alg: fastSealAlg, Kid: k.Kid, NamesBytes: uint64(len(sealedTbl))}
	deltaJSON, err := json.Marshal(uploadedDelta)
	if err != nil {
		t.Fatal(err)
	}
	srv.putRaw(bucket, taggedObjectKey(r, seq, digest, "delta.json"), deltaJSON)
	srv.putRaw(bucket, taggedObjectKey(r, seq, digest, "blob"), sealedBlob.Bytes())
	return Delta{
		Seq:    seq,
		Digest: digest,
		Bytes:  int64(sealedBlob.Len()),
		CkGen:  1,
		CkN:    seq,
		Kid:    k.Kid,
	}, pubB64, len(plainFrames)
}

func TestFastS3CredsCachedAndSpeculativeSealedTable(t *testing.T) {
	srv := newFakeS3Server(t)
	ctx := context.Background()
	r := Ref{Team: "blink", ID: "sbx-spec-1", Base: "z1"}
	k, kRaw := testKeyOf(17)
	var signSeed [32]byte
	for i := range signSeed {
		signSeed[i] = 19
	}

	baseDir := t.TempDir()
	baseMem := bytes.Repeat([]byte{0x01}, 3<<20)
	baseDisk := bytes.Repeat([]byte{0x02}, 1<<20)
	if err := os.WriteFile(filepath.Join(baseDir, fastCKMem), baseMem, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, fastCKDisk), baseDisk, 0o640); err != nil {
		t.Fatal(err)
	}

	const bucket = "test-bucket"
	// Case 1: normal sealed table (<= 64 KiB) hits speculative suffix GET; Env called once per fastPull.
	delta1, pubB64, _ := buildTestSealedDelta(
		t, srv, bucket, r, 1, k, kRaw, signSeed,
		[]byte("vmstate-v1"),
		[]struct {
			name string
			data []byte
		}{{name: baseMarkOf(1, 1), data: []byte("z1")}},
		uint64(len(baseMem)),
		[]struct {
			off  uint64
			data []byte
		}{{off: 0, data: bytes.Repeat([]byte{0xAB}, 2<<20)}},
		uint64(len(baseDisk)),
		[]struct {
			off  uint64
			data []byte
		}{{off: 4096, data: bytes.Repeat([]byte{0xCD}, 64<<10)}},
	)

	var envCalls atomic.Int64
	bs := &BlinkStore{
		Bucket:     bucket,
		Region:     "us-east-2",
		PublicKeys: []string{pubB64},
		NativeS3:   true,
		Endpoint:   srv.srv.URL,
		Env: func(context.Context) ([]string, error) {
			envCalls.Add(1)
			return []string{"AWS_ACCESS_KEY_ID=AKIA", "AWS_SECRET_ACCESS_KEY=SECRET", "AWS_SESSION_TOKEN=TOK"}, nil
		},
	}
	h := Head{Epoch: 1, Base: "z1", Chain: []Delta{delta1}}
	if ok, err := bs.PutHead(ctx, r, h, ""); err != nil || !ok {
		t.Fatalf("PutHead: ok=%v err=%v", ok, err)
	}
	envCalls.Store(0)
	srv.rangeN.Store(0)

	out1 := t.TempDir()
	if err := bs.FetchVerifiedHead(ctx, r, h.Chain, []Key{k}, baseDir, out1); err != nil {
		t.Fatalf("FetchVerifiedHead: %v", err)
	}
	if got := envCalls.Load(); got != 1 {
		t.Fatalf("Env called %d times during FetchVerifiedHead, want 1 (cached signer)", got)
	}
	// Speculative suffix GET (1) + 1 streaming batch GET = 2 range GETs total (no extra round-trip for table).
	if got := srv.rangeN.Load(); got != 2 {
		t.Fatalf("range GET count = %d, want 2 (1 speculative suffix + 1 batch)", got)
	}
	gotMem, err := os.ReadFile(filepath.Join(out1, fastCKMem))
	if err != nil {
		t.Fatal(err)
	}
	wantMem := append([]byte(nil), baseMem...)
	copy(wantMem[0:], bytes.Repeat([]byte{0xAB}, 2<<20))
	if !bytes.Equal(gotMem, wantMem) {
		t.Fatal("mem mismatch on speculative suffix hit")
	}

	// Case 2: oversized sealed table (> 64 KiB) falls back cleanly to exact range GET and succeeds.
	var manyFiles []struct {
		name string
		data []byte
	}
	for i := 0; i < 1200; i++ {
		manyFiles = append(manyFiles, struct {
			name string
			data []byte
		}{name: fmt.Sprintf("extra-long-named-file-padding-for-oversized-sealed-table-%04d.txt", i), data: []byte("x")})
	}
	deltaBig, _, _ := buildTestSealedDelta(
		t, srv, bucket, r, 2, k, kRaw, signSeed,
		[]byte("vmstate-big"),
		manyFiles,
		uint64(len(baseMem)),
		[]struct {
			off  uint64
			data []byte
		}{{off: 0, data: bytes.Repeat([]byte{0xEF}, 4096)}},
		uint64(len(baseDisk)),
		nil,
	)
	outBig := t.TempDir()
	if err := bs.FetchVerifiedHead(ctx, r, []Delta{deltaBig}, []Key{k}, baseDir, outBig); err != nil {
		t.Fatalf("FetchVerifiedHead with >64KiB sealed table failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(outBig, fastCKState)); err != nil || string(got) != "vmstate-big" {
		t.Fatalf("vmstate after oversized table fallback = %q, %v", string(got), err)
	}
}

func TestFastS3MultiRoundParallelChainAndDeadFrameElision(t *testing.T) {
	srv := newFakeS3Server(t)
	ctx := context.Background()
	r := Ref{Team: "blink", ID: "sbx-chain-1", Base: "z1"}
	k, kRaw := testKeyOf(23)
	var signSeed [32]byte
	for i := range signSeed {
		signSeed[i] = 29
	}

	baseDir := t.TempDir()
	const memSize = 5 << 20
	const diskSize = 2 << 20
	baseMem := bytes.Repeat([]byte{0x10}, memSize)
	baseDisk := bytes.Repeat([]byte{0x20}, diskSize)
	if err := os.WriteFile(filepath.Join(baseDir, fastCKMem), baseMem, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, fastCKDisk), baseDisk, 0o640); err != nil {
		t.Fatal(err)
	}

	// Use incompressible pseudo-random payloads so each 1 MiB frame is large and spans distinct S3 batches.
	pseudo := func(seed byte, n int) []byte {
		b := make([]byte, n)
		x := uint32(seed) + 1
		for i := range b {
			x = x*1664525 + 1013904223
			b[i] = byte(x >> 24)
		}
		return b
	}

	const bucket = "test-bucket"
	// Round 1: writes 4 MiB of mem at [0, 4MiB) (5 frames with vmstate+mark+disk) and 1 MiB disk at [0, 1MiB).
	r1Mem := pseudo(1, 4<<20)
	r1Disk := pseudo(2, 1<<20)
	d1, pubB64, _ := buildTestSealedDelta(
		t, srv, bucket, r, 1, k, kRaw, signSeed,
		[]byte("vmstate-r1"),
		[]struct {
			name string
			data []byte
		}{{name: "note-a", data: []byte("from-r1")}, {name: "note-b", data: []byte("stay-r1")}},
		memSize,
		[]struct {
			off  uint64
			data []byte
		}{{off: 0, data: r1Mem}},
		diskSize,
		[]struct {
			off  uint64
			data []byte
		}{{off: 0, data: r1Disk}},
	)

	// Round 2: completely overwrites mem [0, 3MiB) (killing round 1's early mem frames) + partially overwrites disk [256KiB, 768KiB).
	r2Mem := pseudo(3, 3<<20)
	r2Disk := pseudo(4, 512<<10)
	d2, _, _ := buildTestSealedDelta(
		t, srv, bucket, r, 2, k, kRaw, signSeed,
		[]byte("vmstate-r2"),
		[]struct {
			name string
			data []byte
		}{{name: "note-a", data: []byte("from-r2")}},
		memSize,
		[]struct {
			off  uint64
			data []byte
		}{{off: 0, data: r2Mem}},
		diskSize,
		[]struct {
			off  uint64
			data []byte
		}{{off: 256 << 10, data: r2Disk}},
	)

	// Round 3: updates vmstate, adds note-c, writes mem [4MiB, 4MiB+64KiB), writes disk [1MiB, 1.5MiB).
	r3Mem := pseudo(5, 64<<10)
	r3Disk := pseudo(6, 512<<10)
	d3, _, _ := buildTestSealedDelta(
		t, srv, bucket, r, 3, k, kRaw, signSeed,
		[]byte("vmstate-r3-final"),
		[]struct {
			name string
			data []byte
		}{{name: "note-c", data: []byte("from-r3")}},
		memSize,
		[]struct {
			off  uint64
			data []byte
		}{{off: 4 << 20, data: r3Mem}},
		diskSize,
		[]struct {
			off  uint64
			data []byte
		}{{off: 1 << 20, data: r3Disk}},
	)

	bs := &BlinkStore{
		Bucket:     bucket,
		Region:     "us-east-2",
		PublicKeys: []string{pubB64},
		NativeS3:   true,
		Endpoint:   srv.srv.URL,
		Env: func(context.Context) ([]string, error) {
			return []string{"AWS_ACCESS_KEY_ID=AKIA", "AWS_SECRET_ACCESS_KEY=SECRET"}, nil
		},
	}

	outDir := t.TempDir()
	if err := bs.FetchVerifiedHead(ctx, r, []Delta{d1, d2, d3}, []Key{k}, baseDir, outDir); err != nil {
		t.Fatalf("multi-round FetchVerifiedHead failed: %v", err)
	}

	// Verify vmstate, all named files (latest wins for note-a, preserved note-b, added note-c), mem, and rootfs.ext4.
	if got, err := os.ReadFile(filepath.Join(outDir, fastCKState)); err != nil || string(got) != "vmstate-r3-final" {
		t.Fatalf("vmstate = %q, %v", string(got), err)
	}
	for name, want := range map[string]string{
		"note-a": "from-r2",
		"note-b": "stay-r1",
		"note-c": "from-r3",
	} {
		if got, err := os.ReadFile(filepath.Join(outDir, name)); err != nil || string(got) != want {
			t.Fatalf("named file %s = %q (%v), want %q", name, string(got), err, want)
		}
	}

	wantMem := append([]byte(nil), baseMem...)
	copy(wantMem[0:], r1Mem)
	copy(wantMem[0:], r2Mem)
	copy(wantMem[4<<20:], r3Mem)
	gotMem, err := os.ReadFile(filepath.Join(outDir, fastCKMem))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotMem, wantMem) {
		t.Fatal("multi-round parallel chain mem mismatch")
	}

	wantDisk := append([]byte(nil), baseDisk...)
	copy(wantDisk[0:], r1Disk)
	copy(wantDisk[256<<10:], r2Disk)
	copy(wantDisk[1<<20:], r3Disk)
	gotDisk, err := os.ReadFile(filepath.Join(outDir, fastCKDisk))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotDisk, wantDisk) {
		t.Fatal("multi-round parallel chain rootfs.ext4 mismatch")
	}

	// Verify dead-frame elision: round 1 had 5 MiB of incompressible payload (5 frames), of which ~2 MiB
	// (frames 1 & 2, fully covered by round 2's mem [0, 3MiB)) must have been skipped.
	r1BlobFullKey := bucket + "/" + taggedObjectKey(r, 1, d1.Digest, "blob")
	srv.mu.Lock()
	r1Fetched := srv.rangeBytesBy[r1BlobFullKey]
	r1Total := int64(len(srv.objs[r1BlobFullKey].data))
	srv.mu.Unlock()
	if r1Fetched >= r1Total-int64(fastFrameBytes) {
		t.Fatalf("expected round 1 dead frames to be skipped: fetched %d bytes of %d total", r1Fetched, r1Total)
	}
}
