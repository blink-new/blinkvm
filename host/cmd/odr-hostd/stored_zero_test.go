package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

// A stored chain starts from an empty base that every host makes alike from the sizes its name carries: sparse files of
// the first checkpoint's memory and disk sizes, holding nothing (never the host's own golden, whose memory is another
// boot's). No golden is needed, so a team template's sandbox has one too.
func TestZeroBaseIsEmptyAndNamedForTheFirstCheckpointsSizes(t *testing.T) {
	ck := t.TempDir()
	for name, size := range map[string]int64{"mem": 64 << 20, "rootfs.ext4": 128 << 20, "vmstate": 4096} {
		f, err := os.Create(filepath.Join(ck, name))
		if err != nil {
			t.Fatal(err)
		}
		// The checkpoint holds data; the base must not.
		if _, err := f.WriteAt([]byte("sandbox"), size-7); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	name, err := startZeroBase("z1.v7", ck)
	if err != nil {
		t.Fatal(err)
	}
	if want := "z1.v7.67108864.134217728"; name != want {
		t.Fatalf("base %q, want %q", name, want)
	}
	mem, disk, ok := zeroBaseSizes(name, "z1.v7")
	if !ok || mem != 64<<20 || disk != 128<<20 {
		t.Fatalf("sizes %d %d %v", mem, disk, ok)
	}
	// Another template version's chain, a host golden's (a chain from before empty bases) and a name without sizes wake
	// here never; absurd sizes from a wake's ref make no files.
	for _, bad := range []struct{ base, tmpl string }{
		{name, "z1.v8"},
		{"v7", "z1.v7"},
		{"z1.v7", "z1.v7"},
		{"z1.v7.0.1", "z1.v7"},
		{"z1.v7.1.99999999999999999", "z1.v7"},
		{"z1.v7.-1.5", "z1.v7"},
	} {
		if _, _, ok := zeroBaseSizes(bad.base, bad.tmpl); ok {
			t.Fatalf("base %q took for %q", bad.base, bad.tmpl)
		}
	}
	// A template name with dots keeps its sizes at the end.
	if m, d, ok := zeroBaseSizes("z1.team.a.b.10.20", "z1.team.a.b"); !ok || m != 10 || d != 20 {
		t.Fatalf("dotted template: %d %d %v", m, d, ok)
	}
	root := filepath.Join(t.TempDir(), ".stored-zero")
	dir, err := zeroBase(root, mem, disk)
	if err != nil {
		t.Fatal(err)
	}
	for f, size := range map[string]int64{"mem": 64 << 20, "rootfs.ext4": 128 << 20} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if st.Size() != size {
			t.Fatalf("%s is %d bytes, want %d", f, st.Size(), size)
		}
		if blocks := st.Sys().(*syscall.Stat_t).Blocks; blocks != 0 {
			t.Fatalf("%s holds %d blocks, want none (sparse)", f, blocks)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "vmstate")); !os.IsNotExist(err) {
		t.Fatal("the base carries a VMM state")
	}
	// Made once: the same sizes give the same folder; other sizes another.
	again, err := zeroBase(root, mem, disk)
	if err != nil || again != dir {
		t.Fatalf("second call: %s %v, want %s", again, err, dir)
	}
	other, err := zeroBase(root, 32<<20, disk)
	if err != nil || other == dir {
		t.Fatalf("other sizes got %s (%v)", other, err)
	}
	if ents, _ := os.ReadDir(root); len(ents) != 2 {
		t.Fatalf("%d entries under the root, want 2 (no temporary folder left)", len(ents))
	}
}

// A first upload (a delta over an empty base) carries a sandbox's whole checkpoint, built in memory by blink-store:
// one at a time per host, never past the host's free memory, and one asked not to wait answers at once.
func TestOneFullUploadAtATimeWithinFreeMemory(t *testing.T) {
	ck := t.TempDir()
	// 4 MiB of data in a file of 64 MiB: only the data counts.
	f, err := os.Create(filepath.Join(ck, "mem"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, 4<<20), 60<<20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if got := allocatedBytes(ck); got < 4<<20 || got > 8<<20 {
		t.Fatalf("allocated %d bytes, want about 4 MiB", got)
	}
	free := int64(64 << 20)
	g := &fullUploads{slot: make(chan struct{}, 1), reserve: 16 << 20,
		memAvailable: func() (int64, bool) { return free, true }}

	// One at a time: while one holds the way, one that will not wait is busy, and one that waits ends with its context.
	var running, most atomic.Int32
	done := make(chan struct{})
	for range 4 {
		go func() {
			release, err := g.Admit(context.Background(), ck, true, nil)
			if err == nil {
				n := running.Add(1)
				for {
					m := most.Load()
					if n <= m || most.CompareAndSwap(m, n) {
						break
					}
				}
				time.Sleep(20 * time.Millisecond)
				running.Add(-1)
				release()
			}
			done <- struct{}{}
		}()
	}
	for range 4 {
		<-done
	}
	if most.Load() != 1 {
		t.Fatalf("%d full uploads at once, want 1", most.Load())
	}
	held, err := g.Admit(context.Background(), ck, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Admit(context.Background(), ck, false, nil); !errors.Is(err, stored.ErrFullUploadBusy) {
		t.Fatalf("a full upload that will not wait: %v, want ErrFullUploadBusy", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := g.Admit(ctx, ck, true, nil); err == nil {
		t.Fatal("a full upload ran past a held way")
	}
	held()
	held() // a second release does nothing

	// Past the host's free memory (3 x 4 MiB + 16 MiB reserve > 20 MiB free): it waits for a later round, and the way
	// stays free.
	free = 20 << 20
	if _, err := g.Admit(context.Background(), ck, true, nil); !errors.Is(err, errFullUploadMemory) {
		t.Fatalf("over free memory: %v, want errFullUploadMemory", err)
	}
	free = 64 << 20
	release, err := g.Admit(context.Background(), ck, false, nil)
	if err != nil {
		t.Fatalf("after memory freed: %v", err)
	}
	release()
}

// A full upload holds its memory in the sandbox memory guard's count for its whole life (fullUploads.reserveMem), as a
// VM's memory is, so no create or wake is admitted into it: one the guard has no room for waits for a later round and
// leaves the way free, and the memory goes back with the upload.
func TestAFullUploadHoldsItsMemoryInTheSandboxesCount(t *testing.T) {
	ck := t.TempDir()
	f, err := os.Create(filepath.Join(ck, "mem"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, 4<<20), 60<<20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	var held, asked atomic.Int64
	room := true
	var preempt func()
	g := &fullUploads{slot: make(chan struct{}, 1), reserve: 16 << 20,
		memAvailable: func() (int64, bool) { return 1 << 30, true },
		reserveMem: func(mib int, cancel func()) (func(), error) {
			asked.Store(int64(mib))
			if !room {
				return nil, errors.New("host_full")
			}
			preempt = cancel
			held.Add(int64(mib))
			return func() { held.Add(-int64(mib)) }, nil
		}}
	var stopped atomic.Int32
	release, err := g.Admit(context.Background(), ck, true, func() { stopped.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	// A create or a wake that needs the memory stops the upload through the stop it was admitted with.
	preempt()
	if stopped.Load() != 1 {
		t.Fatal("the memory guard's cancel did not stop the upload")
	}
	// Three times the checkpoint's 4 MiB of data (allocated blocks may round it up a little).
	if n := held.Load(); n < 12 || n > 24 {
		t.Fatalf("the upload holds %d MiB, want about 12", n)
	}
	release()
	release()
	if n := held.Load(); n != 0 {
		t.Fatalf("%d MiB held after the upload ended", n)
	}
	room = false
	if _, err := g.Admit(context.Background(), ck, true, nil); !errors.Is(err, errFullUploadMemory) {
		t.Fatalf("with no room in the sandboxes' memory: %v, want errFullUploadMemory", err)
	}
	if asked.Load() == 0 {
		t.Fatal("the guard was not asked")
	}
	room = true
	if release, err := g.Admit(context.Background(), ck, false, nil); err != nil {
		t.Fatalf("the way stays free after a refusal: %v", err)
	} else {
		release()
	}
}

// With makeRoom (the sandbox manager's ReserveMemMakingRoom), a full upload short of the sandboxes' memory or of the
// host's free memory asks it to make room before it gives up (issue 2059): it is handed the hold's size and how far
// free memory falls short, the plain free-memory refusal no longer comes first, and a refusal still leaves the way
// free and the checkpoint pending.
func TestAFullUploadMakesRoomBeforeItWaits(t *testing.T) {
	ck := t.TempDir()
	f, err := os.Create(filepath.Join(ck, "mem"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, 4<<20), 60<<20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	free := int64(20 << 20) // below 3 x 4 MiB + the 16 MiB reserve
	var askedMiB, shortMiB atomic.Int64
	room := true
	var held atomic.Int64
	g := &fullUploads{slot: make(chan struct{}, 1), reserve: 16 << 20,
		memAvailable: func() (int64, bool) { return free, true },
		reserveMem: func(int, func()) (func(), error) {
			t.Fatal("reserveMem was used beside makeRoom")
			return nil, nil
		},
		makeRoom: func(ctx context.Context, mib int, physShort func() int, cancel func()) (func(), error) {
			askedMiB.Store(int64(mib))
			shortMiB.Store(int64(physShort()))
			if !room {
				return nil, errors.New("host_full")
			}
			free = 64 << 20 // ready clones ended
			if s := physShort(); s != 0 {
				t.Errorf("free memory still short by %d MiB after room was made", s)
			}
			held.Add(int64(mib))
			return func() { held.Add(-int64(mib)) }, nil
		}}
	release, err := g.Admit(context.Background(), ck, true, nil)
	if err != nil {
		t.Fatalf("a full upload room can be made for: %v", err)
	}
	if n := askedMiB.Load(); n < 12 || n > 24 {
		t.Fatalf("asked for %d MiB, want about 12 (3 x 4 MiB)", n)
	}
	// 3 x 4 MiB + 16 MiB reserve = 28 MiB needed, 20 MiB free: about 8 MiB short.
	if s := shortMiB.Load(); s < 8 || s > 20 {
		t.Fatalf("free memory short by %d MiB, want about 8", s)
	}
	release()
	release()
	if held.Load() != 0 {
		t.Fatalf("%d MiB held after the upload ended", held.Load())
	}
	room, free = false, 20<<20
	if _, err := g.Admit(context.Background(), ck, true, nil); !errors.Is(err, errFullUploadMemory) {
		t.Fatalf("no room even past every ready clone: %v, want errFullUploadMemory", err)
	}
	if _, err := g.Admit(context.Background(), ck, false, nil); errors.Is(err, stored.ErrFullUploadBusy) {
		t.Fatal("a refused upload kept the way")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	room = true
	g.makeRoom = func(ctx context.Context, _ int, _ func() int, _ func()) (func(), error) { return nil, ctx.Err() }
	if _, err := g.Admit(ctx, ck, false, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("an upload whose round ended: %v, want context.Canceled", err)
	}
}

// A template's stored chains start from an empty base named for its version: the configured one, else the one its
// image published. A team's own template is named for its content. A configured template whose version file was not
// fetched gets none: a chain named for its bare name would be one no peer that knows the version wakes.
func TestAStoredBaseNeedsTheTemplatesVersion(t *testing.T) {
	baseOf := storedBaseOf(map[string]string{"pinned": "p1"}, map[string]string{"default": "blink-sandbox-default:7"})
	team := "u0123456789abcdef0123456789abcdef"
	for tpl, want := range map[string]string{
		"default": "z1.blink-sandbox-default:7",
		"pinned":  "z1.p1",
		team:      "z1." + team,
		"python":  "",
		// A shaped template is its base's version at that shape; one of a base of unknown version has none.
		"default~4c8192m": "z1.blink-sandbox-default:7~4c8192m",
		"python~2c4096m":  "",
	} {
		if got := baseOf(tpl); got != want {
			t.Errorf("template %q: base %q, want %q", tpl, got, want)
		}
	}
	// Its sandboxes are not woken here either: no chain names a base this host can make for it.
	if _, _, ok := zeroBaseSizes("z1.python.4096.8192", baseOf("python")); ok {
		t.Fatal("a chain of a template of unknown version was accepted")
	}
	// A shaped template's chain is over an empty base named for it, sizes appended.
	if mem, disk, ok := zeroBaseSizes("z1.blink-sandbox-default:7~4c8192m.8589934592.17179869184", baseOf("default~4c8192m")); !ok ||
		mem != 8<<30 || disk != 16<<30 {
		t.Fatalf("a shaped template's chain: %d %d %v", mem, disk, ok)
	}
}

// A fetch holds the whole checkpoint its chain ends at (as large as the empty base its name sizes) and the largest of
// its deltas, never the sum of them all: blink-store streams each delta into the same files, so a long chain of a
// sandbox that fits needs no more room than a short one.
func TestAFetchHoldsTheExpandedCheckpointAndItsLargestDelta(t *testing.T) {
	// Legacy chains without RawBytes fall back to full mem + disk + largest.
	chain := []stored.Delta{{Seq: 1, Bytes: 1 << 30}, {Seq: 2, Bytes: 3 << 30}, {Seq: 3, Bytes: 2 << 30}}
	if got, want := storedFetchBytes("z1.default:7.4294967296.8589934592", chain), int64(4<<30+8<<30+3<<30); got != want {
		t.Fatalf("a legacy fetch over an empty base holds %d bytes, want %d", got, want)
	}
	if got, want := storedFetchBytes("golden-v1", chain), stored.ChainBytes(chain); got != want {
		t.Fatalf("over another base: %d, want the chain's %d", got, want)
	}
	// A chain recording exact RawBytes reserves min(sum(RawBytes), mem+disk) + 64 MiB slack + largest:
	// a highly compressible 60 GiB fill (60 MiB compressed) still reserves the full 60 GiB uncompressed payload.
	const slack = int64(64) << 20
	compBomb := []stored.Delta{{Seq: 1, Bytes: 60 << 20, RawBytes: 60 << 30}}
	if got, want := storedFetchBytes("z1.default:7.2147483648.68719476736", compBomb), int64(60<<30)+slack+int64(60<<20); got != want {
		t.Fatalf("compressible 60 GiB chain reserves %d bytes, want %d", got, want)
	}
	// A sparse checkpoint with 3 GiB raw over a 22 GiB disk reserves 3 GiB + slack + largest, not 24 GiB.
	sparseChain := []stored.Delta{
		{Seq: 1, Bytes: 600 << 20, RawBytes: 2 << 30},
		{Seq: 2, Bytes: 200 << 20, RawBytes: 1 << 30},
	}
	if got, want := storedFetchBytes("z1.default:7.2147483648.23622320128", sparseChain), int64(3<<30)+slack+int64(600<<20); got != want {
		t.Fatalf("sparse raw_bytes chain reserves %d bytes, want %d", got, want)
	}
	// A mixed chain where any delta lacks RawBytes falls back safely to mem + disk + largest.
	mixed := []stored.Delta{{Seq: 1, Bytes: 600 << 20, RawBytes: 2 << 30}, {Seq: 2, Bytes: 200 << 20}}
	if got, want := storedFetchBytes("z1.default:7.2147483648.23622320128", mixed), int64(2<<30+22<<30+600<<20); got != want {
		t.Fatalf("mixed legacy/new chain reserves %d bytes, want %d", got, want)
	}
}

// A wake of a chain over a base this host cannot make (another template version during a rolling release) is refused
// before the head is touched: nothing is claimed, so any other host can take the next wake, and the reply says the wake
// was never admitted, so the controller places it elsewhere without fencing this host.
func TestAWakeOverABaseTheHostCannotMakeClaimsNothing(t *testing.T) {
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
	localRoot := t.TempDir()
	sto, err := stored.New(stored.Options{
		HostID: "h1", Root: localRoot, Backend: bucket, Controller: bridge, Manager: sbxStoreAdapter{mgr},
		BaseDir: func(r stored.Ref) (string, error) {
			if _, _, ok := zeroBaseSizes(r.Base, "z1.default:13"); !ok {
				return "", errors.New("not this host's template version")
			}
			return "", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	bridge.SetStore(sto)
	ref := stored.Ref{Team: "acme", ID: "h0-old", Template: "default", Base: "z1.python:12"}
	if ok, err := bucket.PutHead(ctx, ref, stored.Head{Epoch: 1, Holder: "h0", Nonce: "n0", Base: "z1.python:12.4096.8192",
		Chain: []stored.Delta{{Seq: 1, Key: "state/acme/h0-old/r1-x", Digest: "x", Bytes: 1}}}, ""); !ok || err != nil {
		t.Fatalf("head: %v %v", ok, err)
	}
	_, k := wireKeyEntry("h0-old", 2, 0x21)
	bridge.HandleMessage(ctx, control.Msg{Type: "wake-stored", ReqID: "r-1", ID: "h0-old", Team: "acme", Session: "ses_1",
		Template: "default", Base: "z1.python:12", Epoch: 2, Nonce: "n1", Keys: []control.KeyEntry{k}})
	bridge.Wait()
	mu.Lock()
	var reply control.Msg
	for _, m := range sent {
		if m.Type == "woken" {
			reply = m
		}
	}
	mu.Unlock()
	if !reply.NotAdmitted || !strings.Contains(reply.Error, "stored_base_not_served") || reply.Epoch != 2 || reply.Nonce != "n1" {
		t.Fatalf("a wake over another template version's base = %+v, want never admitted", reply)
	}
	h, etag, _ := bucket.GetHead(ctx, ref)
	if h.Epoch != 1 || h.Holder != "h0" || h.Nonce != "n0" {
		t.Fatalf("the refused wake claimed the head: %+v", h)
	}
	// A late resend of that same wake gets the same refusal, even once the head names a base this host could make:
	// the controller took the refusal and may have woken the sandbox elsewhere.
	h.Base = "z1.default:13.4096.8192"
	if ok, err := bucket.PutHead(ctx, ref, h, etag); !ok || err != nil {
		t.Fatalf("head: %v %v", ok, err)
	}
	bridge.HandleMessage(ctx, control.Msg{Type: "wake-stored", ReqID: "r-2", ID: "h0-old", Team: "acme", Session: "ses_1",
		Template: "default", Base: "z1.python:12", Epoch: 2, Nonce: "n1", Keys: []control.KeyEntry{k}})
	bridge.Wait()
	mu.Lock()
	reply = control.Msg{}
	for _, m := range sent {
		if m.Type == "woken" {
			reply = m
		}
	}
	mu.Unlock()
	if !reply.NotAdmitted || reply.ReqID != "r-2" || !strings.Contains(reply.Error, "stored_base_not_served") {
		t.Fatalf("a resend of the refused wake = %+v, want the same refusal", reply)
	}
	if h, _, _ := bucket.GetHead(ctx, ref); h.Epoch != 1 || h.Holder != "h0" {
		t.Fatalf("the resend claimed the head: %+v", h)
	}
}

// A z1. empty-base chain created on an older template .version (e.g. sandbox-default:2 or
// code-interpreter-v1:blinkvm-2c) wakes, adopts and boots cleanly on a host running a newer .version
// (sandbox-default:3 or code-interpreter-v1:blinkvm-4) when shape matches, and continues uploading incrementally.
func TestCrossVersionZeroBaseSizesAndWakeAdoptsAndBootsGuest(t *testing.T) {
	// 1. zeroBaseSizes accepts same-template .version bumps and rejects unrelated families or shapes.
	for _, okCase := range []struct {
		base, tmpl string
		wantM      int64
		wantD      int64
	}{
		{"z1.sandbox-default:2.2147483648.23916904448", "z1.sandbox-default:3", 2147483648, 23916904448},
		{"z1.sandbox-default:1.2147483648.23916904448", "z1.sandbox-default:3", 2147483648, 23916904448},
		{"z1.code-interpreter-v1:blinkvm-2c.2147483648.25999441920", "z1.code-interpreter-v1:blinkvm-4", 2147483648, 25999441920},
		{"z1.sandbox-default:2~4c4096m.4294967296.23916904448", "z1.sandbox-default:3~4c4096m", 4294967296, 23916904448},
		{"z1.sandbox-default:2.1.4096.8192", "z1.sandbox-default:2.2", 4096, 8192},
	} {
		m, d, ok := zeroBaseSizes(okCase.base, okCase.tmpl)
		if !ok || m != okCase.wantM || d != okCase.wantD {
			t.Fatalf("zeroBaseSizes(%q, %q) = (%d, %d, %v), want (%d, %d, true)", okCase.base, okCase.tmpl, m, d, ok, okCase.wantM, okCase.wantD)
		}
	}
	for _, badCase := range []struct{ base, tmpl string }{
		{"z1.sandbox-default:2.4096.8192", "z1.code-interpreter-v1:blinkvm-4"},
		{"z1.sandbox-default:2~4c4096m.4096.8192", "z1.sandbox-default:3~2c2048m"},
		{"z1.sandbox-default:2.4096.8192", ""},
		{"z1.v7.4096.8192", "z1.v8"},
		{"sandbox-default:2.4096.8192", "z1.sandbox-default:3"},
		{"z1.sandbox-default:3.+5.+7", "z1.sandbox-default:3"},
		{"z1.sandbox-default:3.0005.7", "z1.sandbox-default:3"},
		{"z1.v7.junk.5.7", "z1.v7"},
		{"z1.v7.1.2.4096.8192", "z1.v7"},
	} {
		if _, _, ok := zeroBaseSizes(badCase.base, badCase.tmpl); ok {
			t.Fatalf("zeroBaseSizes(%q, %q) accepted incompatible base", badCase.base, badCase.tmpl)
		}
	}

	// 2. End-to-end 2-host wake & guest-boot proof: Host A (sandbox-default:2) uploads z1. chain, Host B
	//    (sandbox-default:3) wakes, adopts over empty sparse base, boots guest and reads v2 payload intact.
	ctx := t.Context()
	bucket := newAESBucket(t)
	const sbxID = "hA-crossver01"
	const payload = "V2_GUEST_STATE_INTACT_ON_V3_HOST"
	_, k1Wire := wireKeyEntry(sbxID, 1, 0x31)
	_, k2Wire := wireKeyEntry(sbxID, 2, 0x32)
	var (
		mu      sync.Mutex
		sentB   []control.Msg
		bridgeA *storedBridge
		bridgeB *storedBridge
	)
	replyKeys := func(bridge **storedBridge, keys []control.KeyEntry) func(control.Msg) {
		return func(m control.Msg) {
			switch m.Type {
			case "sign-image":
				go (*bridge).HandleMessage(ctx, wireRoundTrip(t, control.Msg{
					Type:  "image-signature",
					ID:    m.ID,
					Token: "img1.signed." + m.Manifest[:min(16, len(m.Manifest))],
				}))
			case "stored-keys-request":
				go (*bridge).HandleMessage(ctx, wireRoundTrip(t, control.Msg{
					Type:  "stored-keys",
					ReqID: m.ReqID,
					ID:    m.ID,
					Team:  m.Team,
					Epoch: m.Epoch,
					Keys:  keys,
				}))
			}
		}
	}
	var mgrA, mgrB *sbx.Manager
	mgrA, _, bridgeA, _ = makeTestHost(t, "hA", bucket, replyKeys(&bridgeA, []control.KeyEntry{k1Wire}))
	mgrB, _, bridgeB, _ = makeTestHost(t, "hB", bucket, func(m control.Msg) {
		mu.Lock()
		sentB = append(sentB, m)
		mu.Unlock()
		replyKeys(&bridgeB, []control.KeyEntry{k1Wire, k2Wire})(m)
	})
	baseA := storedBaseOf(nil, map[string]string{"default": "sandbox-default:2"})
	baseB := storedBaseOf(nil, map[string]string{"default": "sandbox-default:3"})
	zeroRootA := filepath.Join(t.TempDir(), ".stored-zero")
	zeroRootB := filepath.Join(t.TempDir(), ".stored-zero")

	makeBaseDir := func(zeroRoot string, baseOf func(string) string) func(stored.Ref) (string, error) {
		return func(r stored.Ref) (string, error) {
			mem, disk, ok := zeroBaseSizes(r.Base, baseOf(r.Template))
			if !ok {
				return "", fmt.Errorf("stored %s: base %q not compatible with %q", r.ID, r.Base, baseOf(r.Template))
			}
			return zeroBase(zeroRoot, mem, disk)
		}
	}
	stoA, err := stored.New(stored.Options{
		HostID: "hA", Root: t.TempDir(), Backend: bucket, Controller: bridgeA, Manager: sbxStoreAdapter{mgrA},
		BaseDir:   makeBaseDir(zeroRootA, baseA),
		StartBase: func(r stored.Ref, ckDir string) (string, error) { return startZeroBase(baseA(r.Template), ckDir) },
		KeepsBase: func(b string) bool { _, _, ok := parseZeroBase(b); return ok },
	})
	if err != nil {
		t.Fatal(err)
	}
	stoB, err := stored.New(stored.Options{
		HostID: "hB", Root: t.TempDir(), Backend: bucket, Controller: bridgeB, Manager: sbxStoreAdapter{mgrB},
		BaseDir:   makeBaseDir(zeroRootB, baseB),
		StartBase: func(r stored.Ref, ckDir string) (string, error) { return startZeroBase(baseB(r.Template), ckDir) },
		KeepsBase: func(b string) bool { _, _, ok := parseZeroBase(b); return ok },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridgeA.SetStore(stoA)
	bridgeB.SetStore(stoB)
	mgrA.SetStore(stoA, baseA)
	mgrB.SetStore(stoB, baseB)

	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "stored-keys", ID: sbxID, Team: "acme", Epoch: 1, Keys: []control.KeyEntry{k1Wire},
	}))

	// Write a checkpoint with mem + rootfs.ext4 (as Firecracker produces) and upload from Host A (:2).
	ckA := filepath.Join(t.TempDir(), "ck-v2")
	writePlainLocalCheckpoint(t, ckA, "acme", sbxID, "ses_1", 1, payload)
	if err := os.WriteFile(filepath.Join(ckA, "mem"), make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ckA, "rootfs.ext4"), []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	refA := stored.Ref{Team: "acme", ID: sbxID, Template: "default", Base: baseA("default")}
	if err := stoA.Checkpointed(ctx, refA, 1, 1, 10, ckA); err != nil {
		t.Fatalf("Checkpointed A: %v", err)
	}
	if err := stoA.Upload(ctx, sbxID); err != nil {
		t.Fatalf("Upload A: %v", err)
	}
	head1, _, err := bucket.GetHead(ctx, refA)
	if err != nil || !strings.HasPrefix(head1.Base, "z1.sandbox-default:2.") {
		t.Fatalf("head1 = %+v, err=%v; want z1.sandbox-default:2.<mem>.<disk>", head1, err)
	}

	// Host B (:3) wakes the :2 chain at epoch 2.
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "wake-stored", ReqID: "r-cross", ID: sbxID, Team: "acme", Session: "ses_1",
		Template: "default", Base: head1.Base, Epoch: 2, Nonce: "n-cross",
		Keys: []control.KeyEntry{k1Wire, k2Wire},
	}))
	bridgeB.Wait()
	mu.Lock()
	var reply control.Msg
	for _, m := range sentB {
		if m.Type == "woken" {
			reply = m
		}
	}
	mu.Unlock()
	if reply.NotAdmitted || reply.Error != "" || reply.Epoch != 2 || reply.HeadEpoch != 2 {
		t.Fatalf("Host B (:3) wake of :2 chain = %+v, want admitted success at epoch 2", reply)
	}

	// Verify Host B (:3) adopted the v2 checkpoint files (mem.bin + rootfs.ext4) intact before waking the guest.
	if gotMem, err := os.ReadFile(filepath.Join(mgrB.LocalRoot(), sbxID, "mem.bin")); err != nil || string(gotMem) != payload {
		t.Fatalf("Host B restored mem.bin = %q (%v), want %q", string(gotMem), err, payload)
	}
	if gotRootfs, err := os.ReadFile(filepath.Join(mgrB.LocalRoot(), sbxID, "rootfs.ext4")); err != nil || string(gotRootfs) != payload {
		t.Fatalf("Host B restored rootfs.ext4 = %q (%v), want %q", string(gotRootfs), err, payload)
	}

	// Verify the guest actually wakes/boots on Host B (:3) and enters StateActive.
	res, err := mgrB.Exec(ctx, sbx.Owner{Team: "acme", Session: "ses_1"}, sbxID, "true")
	if err != nil || res.Code != 0 {
		t.Fatalf("Exec on woken guest on Host B (:3): res=%+v err=%v", res, err)
	}
	if all := mgrB.All(); len(all) != 1 || all[0].ID != sbxID || all[0].State != sbx.StateActive {
		t.Fatalf("Host B live sandbox after wake = %+v, want StateActive", all)
	}

	// Subsequent checkpoint on Host B (:3) keeps growing the existing z1.sandbox-default:2 chain cleanly.
	ckB := filepath.Join(t.TempDir(), "ck-v2-on-v3")
	writePlainLocalCheckpoint(t, ckB, "acme", sbxID, "ses_1", 2, payload+"-after")
	if err := os.WriteFile(filepath.Join(ckB, "mem"), make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ckB, "rootfs.ext4"), []byte(payload+"-after"), 0o600); err != nil {
		t.Fatal(err)
	}
	refB := stored.Ref{Team: "acme", ID: sbxID, Template: "default", Base: baseB("default")}
	if err := stoB.Checkpointed(ctx, refB, 2, 2, 20, ckB); err != nil {
		t.Fatalf("Checkpointed B: %v", err)
	}
	if err := stoB.Upload(ctx, sbxID); err != nil {
		t.Fatalf("Upload B after cross-version wake: %v", err)
	}
	head2, _, err := bucket.GetHead(ctx, refB)
	if err != nil || head2.Epoch != 2 || len(head2.Chain) != 2 || head2.Base != head1.Base {
		t.Fatalf("head2 = %+v, err=%v; want epoch=2 len(Chain)=2 preserving base %q", head2, err, head1.Base)
	}
}

// The hello names, per template a host with the store serves, the base a stored chain must be over for it to wake it:
// the controller tries such a host first for a chain over that base. A template whose version is unknown is left out,
// and a host without the store names none.
func TestTheHelloNamesEachTemplatesStoredBase(t *testing.T) {
	dir := t.TempDir()
	rootfs := func(name, version string) string {
		p := filepath.Join(dir, name+".ext4")
		if version != "" {
			if err := os.WriteFile(p+".version", []byte(version+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return p
	}
	c := ServeConfig{
		SandboxAPI: &SandboxAPIConfig{Stored: &StoredConfig{Bucket: "b"}},
		Templates: map[string]TemplateSpec{
			"default": {Rootfs: rootfs("default", "blink-sandbox-default:12")},
			"python":  {Rootfs: rootfs("python", "")},
		},
	}
	got := helloStoredBases(c, true)
	if len(got) != 1 || got["default"] != "z1.blink-sandbox-default:12" {
		t.Fatalf("stored bases %v, want default's alone", got)
	}
	if helloStoredBases(c, false) != nil {
		t.Fatal("a host without the store named stored bases")
	}
	b, err := json.Marshal(control.Msg{Type: "hello", StoredBases: got})
	if err != nil || !strings.Contains(string(b), `"storedBases":{"default":"z1.blink-sandbox-default:12"}`) {
		t.Fatalf("hello on the wire: %s %v", b, err)
	}
}

// fullDisk is the manager adapter with no disk for any fetch.
type fullDisk struct{ sbxStoreAdapter }

func (fullDisk) ReserveDisk(int64) (func(), error) { return nil, sbx.ErrDiskFull }

// A host with no disk for a stored wake's fetch gives it up after claiming the head and holds nothing of it: it answers
// as never admitted, so the controller wakes it elsewhere above this epoch with no fence to wait for (odr-hostd sends no
// stop proof), and a resend of that same wake gets the same answer even once disk has freed, so it never starts a copy
// the controller has placed elsewhere.
func TestAWakeWithNoDiskForItsFetchIsGivenUp(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	mgr, mgrStore, bridge, _ := makeTestHost(t, "h1", bucket, func(m control.Msg) {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	sto, err := stored.New(stored.Options{
		HostID: "h1", Root: t.TempDir(), Backend: bucket, Controller: bridge, Manager: fullDisk{sbxStoreAdapter{mgr}},
		BaseDir: func(stored.Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridge.SetStore(sto)
	ref := stored.Ref{Team: "acme", ID: "h0-big", Template: "default", Base: "z1.default:12"}
	if ok, err := bucket.PutHead(ctx, ref, stored.Head{Epoch: 1, Holder: "h0", Nonce: "n0", Base: "z1.default:12.4096.8192",
		Chain: []stored.Delta{{Seq: 1, Key: "state/acme/h0-big/r1-x", Digest: "x", Bytes: 1}}}, ""); !ok || err != nil {
		t.Fatalf("head: %v %v", ok, err)
	}
	_, k := wireKeyEntry("h0-big", 2, 0x21)
	bridge.HandleMessage(ctx, control.Msg{Type: "wake-stored", ReqID: "r-1", ID: "h0-big", Team: "acme", Session: "ses_1",
		Template: "default", Base: "z1.default:12", Epoch: 2, Nonce: "n1", Keys: []control.KeyEntry{k}})
	bridge.Wait()
	mu.Lock()
	var reply control.Msg
	for _, m := range sent {
		if m.Type == "woken" {
			reply = m
		}
	}
	mu.Unlock()
	if !reply.NotAdmitted || reply.Error == "" || reply.Epoch != 2 || reply.Nonce != "n1" {
		t.Fatalf("a wake with no disk for its fetch = %+v, want it given up as never admitted", reply)
	}
	if h, _, _ := bucket.GetHead(ctx, ref); h.Epoch != 2 || h.Holder != "h1" {
		t.Fatalf("the head after a refusal past the claim: %+v, want it claimed at epoch 2", h)
	}
	// Disk frees, and the same wake arrives again: the same answer, nothing fetched.
	bridge.SetStore(mgrStore)
	bridge.HandleMessage(ctx, control.Msg{Type: "wake-stored", ReqID: "r-2", ID: "h0-big", Team: "acme", Session: "ses_1",
		Template: "default", Base: "z1.default:12", Epoch: 2, Nonce: "n1", Keys: []control.KeyEntry{k}})
	bridge.Wait()
	mu.Lock()
	for _, m := range sent {
		if m.Type == "woken" {
			reply = m
		}
	}
	mu.Unlock()
	if !reply.NotAdmitted || reply.ReqID != "r-2" {
		t.Fatalf("a resend once disk freed = %+v, want the same refusal", reply)
	}
	if mgr.HasLive("acme", "h0-big") {
		t.Fatal("the resend adopted the sandbox")
	}
}

// The hello names each template's VM shape (its size's vCPUs and memory), so the controller routes a recovery by the
// shape the template runs at, not the host's smallest size.
func TestTheHelloNamesEachTemplatesShape(t *testing.T) {
	c := ServeConfig{
		SandboxAPI: &SandboxAPIConfig{},
		Sizes:      map[string]control.SizeSpec{"small": {VCPUs: 2, MemMiB: 4096}, "big": {VCPUs: 4, MemMiB: 8192}},
		Templates:  map[string]TemplateSpec{"default": {Size: "big", Rootfs: "/srv/templates/default.ext4"}},
	}
	got := helloTemplateSizes(c)
	if len(got) != 1 || got["default"] != (control.SizeSpec{VCPUs: 4, MemMiB: 8192}) {
		t.Fatalf("template shapes %v, want default at 4/8192", got)
	}
	if helloTemplateSizes(ServeConfig{Sizes: c.Sizes, Templates: c.Templates}) != nil {
		t.Fatal("a host without the sandbox API named template shapes")
	}
}

// A checkpoint whose full upload needs more than the host has in all (3 times its data and the reserve) is refused at
// once with stored.ErrCheckpointTooLarge, without taking the way, so the host can name it as not recoverable; one that
// fits the host's total goes on to the usual checks.
func TestAFullUploadTheHostCanNeverHoldIsNamedTooLarge(t *testing.T) {
	ck := t.TempDir()
	f, err := os.Create(filepath.Join(ck, "mem"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, 4<<20), 60<<20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	total := int64(16 << 20)
	g := &fullUploads{slot: make(chan struct{}, 1), reserve: 8 << 20,
		memAvailable: func() (int64, bool) { return 1 << 30, true },
		memTotal:     func() (int64, bool) { return total, true }}
	if _, err := g.Admit(context.Background(), ck, true, nil); !errors.Is(err, stored.ErrCheckpointTooLarge) {
		t.Fatalf("3 x 4 MiB + 8 MiB on a 16 MiB host: %v, want ErrCheckpointTooLarge", err)
	}
	if len(g.slot) != 0 {
		t.Fatal("a refused upload took the way")
	}
	total = 1 << 30
	release, err := g.Admit(context.Background(), ck, true, nil)
	if err != nil {
		t.Fatalf("on a host it fits: %v", err)
	}
	release()
	// On a host shared with CI, the sandboxes' budget may hold less than the host has: 12 MiB never fits in 8.
	g.maxHold = func() int { return 8 }
	if _, err := g.Admit(context.Background(), ck, true, nil); !errors.Is(err, stored.ErrCheckpointTooLarge) ||
		!strings.Contains(err.Error(), "memory budget") {
		t.Fatalf("3 x 4 MiB within a budget of 8 MiB: %v, want ErrCheckpointTooLarge", err)
	}
	g.maxHold = func() int { return 64 }
	if release, err := g.Admit(context.Background(), ck, true, nil); err != nil {
		t.Fatalf("within a budget of 64 MiB: %v", err)
	} else {
		release()
	}
}

// A stop is acknowledged with an epoch-bound "stopped" once it has taken effect (the floor on disk, nothing of the
// sandbox live, ending, adopting or lingering), which completes the controller's fence of this host; a repeat after
// the copy is gone is acknowledged too. A copy at or above the stop's epoch is left alone and not acknowledged.
func TestAStopIsAcknowledgedOnceItHasTakenEffect(t *testing.T) {
	bucket := newAESBucket(t)
	mgr, _, _, _ := makeTestHost(t, "h1", bucket, func(control.Msg) {})
	seedLiveLocal(t, mgr, "acme", "h1-old", "ses_1", 1, "DATA")
	acks := stopAndAck(mgr, []string{"h1-old"}, map[string]int{"h1-old": 2})
	if len(acks) != 1 || acks[0].Type != "stopped" || acks[0].ID != "h1-old" || acks[0].Epoch != 2 {
		t.Fatalf("acks for a stop that ended the copy: %+v", acks)
	}
	if mgr.HasLive("acme", "h1-old") {
		t.Fatal("the stopped copy is still live")
	}
	// The controller resends the stop: the copy is gone, so the repeat is acknowledged as well.
	if acks := stopAndAck(mgr, []string{"h1-old"}, map[string]int{"h1-old": 2}); len(acks) != 1 {
		t.Fatalf("acks for a repeated stop: %+v", acks)
	}
	// A copy at the stop's epoch (woken here there since) is not stopped, and not acknowledged.
	seedLiveLocal(t, mgr, "acme", "h1-new", "ses_1", 3, "DATA")
	if acks := stopAndAck(mgr, []string{"h1-new"}, map[string]int{"h1-new": 3}); len(acks) != 0 {
		t.Fatalf("acks for a stop below a live copy: %+v", acks)
	}
	if !mgr.HasLive("acme", "h1-new") {
		t.Fatal("a copy at the stop's epoch was ended")
	}
}

// A wake's retry whose fetch fails after a stop has taken the first copy out of the live map, while that copy still
// tears down, is a plain error: the controller would otherwise take it as the stop's proof and wake the sandbox
// elsewhere while the first VM runs. Once the copy is gone, the refusal is never admitted and names the floor the stop
// set, so the controller can hold it against its fence as it does a stopped.
func TestAWakeRefusedAfterAStopCarriesTheStopsProof(t *testing.T) {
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
	sto, err := stored.New(stored.Options{
		HostID: "h1", Root: t.TempDir(), Backend: bucket, Controller: bridge, Manager: fullDisk{sbxStoreAdapter{mgr}},
		BaseDir: func(stored.Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridge.SetStore(sto)
	ref := stored.Ref{Team: "acme", ID: "h0-race", Template: "default", Base: "z1.default:12"}
	if ok, err := bucket.PutHead(ctx, ref, stored.Head{Epoch: 1, Holder: "h0", Nonce: "n0", Base: "z1.default:12.4096.8192",
		Chain: []stored.Delta{{Seq: 1, Key: "state/acme/h0-race/r1-x", Digest: "x", Bytes: 1}}}, ""); !ok || err != nil {
		t.Fatalf("head: %v %v", ok, err)
	}
	// The controller gave the wake up and stopped this host at 5.
	stopAndAck(mgr, []string{"h0-race"}, map[string]int{"h0-race": 5})
	// The stopped copy still tears down: no proof yet.
	var ending atomic.Bool
	ending.Store(true)
	bridge.released = func(id string, epoch int64) (int64, bool) {
		if ending.Load() {
			return 0, false
		}
		return mgr.Released(id, epoch)
	}
	_, k := wireKeyEntry("h0-race", 2, 0x21)
	wake := func(req string) control.Msg {
		bridge.HandleMessage(ctx, control.Msg{Type: "wake-stored", ReqID: req, ID: "h0-race", Team: "acme", Session: "ses_1",
			Template: "default", Base: "z1.default:12", Epoch: 2, Nonce: "n1", Keys: []control.KeyEntry{k}})
		bridge.Wait()
		mu.Lock()
		defer mu.Unlock()
		for i := len(sent) - 1; i >= 0; i-- {
			if sent[i].Type == "woken" && sent[i].ReqID == req {
				return sent[i]
			}
		}
		t.Fatalf("no woken reply to %s", req)
		return control.Msg{}
	}
	if r := wake("r-1"); r.NotAdmitted || r.Error == "" || r.StoppedEpoch != 0 {
		t.Fatalf("a refusal while the stopped copy tears down = %+v, want a plain error", r)
	}
	ending.Store(false)
	if r := wake("r-2"); !r.NotAdmitted || r.StoppedEpoch != 5 || r.Epoch != 2 || r.Nonce != "n1" {
		t.Fatalf("a refusal once the copy is gone = %+v, want never admitted with the stop's floor 5", r)
	}
}

// A paused sandbox's move that keeps it paused (wake-stored keepPaused, a /recover of it) is adopted paused, as POST
// /pause leaves it, and answered so: its checkpoint may say it ran, and it must never wake on the next call there.
func TestAMoveThatKeepsASandboxPausedAdoptsItPaused(t *testing.T) {
	ctx := context.Background()
	bucket := newAESBucket(t)
	owner := sbx.Owner{Team: "acme", Session: "ses_1"}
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
	id := "hA-keep1"
	seedLiveLocal(t, mgrA, owner.Team, id, owner.Session, 1, "DATA")
	if err := stoA.Checkpointed(ctx, stored.Ref{Team: owner.Team, ID: id}, 1, 1, 1, filepath.Join(mgrA.LocalRoot(), id)); err != nil {
		t.Fatalf("Checkpointed: %v", err)
	}
	if left := stoA.Flush(ctx, time.Now().Add(5*time.Second)); len(left) != 0 {
		t.Fatalf("Flush left %v", left)
	}
	var (
		mu    sync.Mutex
		woken []control.Msg
	)
	mgrB, _, bridgeB, _ := makeTestHost(t, "host-b", bucket, func(m control.Msg) {
		if m.Type == "woken" {
			mu.Lock()
			woken = append(woken, m)
			mu.Unlock()
		}
	})
	_, e1 := wireKeyEntry(id, 1, 0xC1)
	_, e2 := wireKeyEntry(id, 2, 0xC2)
	bridgeB.HandleMessage(ctx, control.Msg{
		Type: "wake-stored", ReqID: "keep", Team: owner.Team, ID: id, Session: owner.Session,
		Epoch: 2, Nonce: "n-keep", KeepPaused: true, Keys: []control.KeyEntry{e1, e2},
	})
	bridgeB.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(woken) != 1 || woken[0].Error != "" || woken[0].Paused == nil || !*woken[0].Paused || woken[0].State != sbx.StatePaused {
		t.Fatalf("woken = %+v, want a success that says paused", woken)
	}
	var found bool
	for _, s := range mgrB.All() {
		if s.ID == id {
			found = true
			if !s.Paused || s.State != sbx.StatePaused {
				t.Fatalf("the moved sandbox on host B = %+v, want it paused", s.Info)
			}
		}
	}
	if !found {
		t.Fatal("the moved sandbox is not on host B")
	}
}

// The recovery of a sandbox its owner had paused (wake-stored recover with keepPaused) is recorded as recovered and
// left paused, as POST /pause leaves it: a Spot reclaim never undoes its owner's pause, nor runs it billed.
func TestARecoveryThatKeepsASandboxPausedAdoptsItPaused(t *testing.T) {
	ctx := context.Background()
	bucket := newAESBucket(t)
	owner := sbx.Owner{Team: "acme", Session: "ses_1"}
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
	id := "hA-keeprec1"
	seedLiveLocal(t, mgrA, owner.Team, id, owner.Session, 1, "DATA")
	if err := stoA.Checkpointed(ctx, stored.Ref{Team: owner.Team, ID: id}, 1, 1, 1, filepath.Join(mgrA.LocalRoot(), id)); err != nil {
		t.Fatalf("Checkpointed: %v", err)
	}
	if left := stoA.Flush(ctx, time.Now().Add(5*time.Second)); len(left) != 0 {
		t.Fatalf("Flush left %v", left)
	}
	var (
		mu    sync.Mutex
		woken []control.Msg
	)
	mgrB, _, bridgeB, _ := makeTestHost(t, "host-b", bucket, func(m control.Msg) {
		if m.Type == "woken" {
			mu.Lock()
			woken = append(woken, m)
			mu.Unlock()
		}
	})
	bridgeB.recover = mgrB.RecoverAdopted
	_, e1 := wireKeyEntry(id, 1, 0xC1)
	_, e2 := wireKeyEntry(id, 2, 0xC2)
	bridgeB.HandleMessage(ctx, control.Msg{
		Type: "wake-stored", ReqID: "keep-rec", Team: owner.Team, ID: id, Session: owner.Session,
		Epoch: 2, Nonce: "n-keep-rec", Recover: true, KeepPaused: true, Keys: []control.KeyEntry{e1, e2},
	})
	bridgeB.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(woken) != 1 || woken[0].Error != "" || woken[0].Paused == nil || !*woken[0].Paused || woken[0].State != sbx.StatePaused {
		t.Fatalf("woken = %+v, want a recovery that says paused", woken)
	}
	var found bool
	for _, s := range mgrB.All() {
		if s.ID != id {
			continue
		}
		found = true
		if !s.Paused || s.State != sbx.StatePaused {
			t.Fatalf("the recovered sandbox on host B = %+v, want it paused", s.Info)
		}
		recovered := false
		for _, e := range s.Events {
			recovered = recovered || e.Type == "sandbox.recovered"
		}
		if !recovered {
			t.Fatalf("the recovered sandbox's events = %+v, want sandbox.recovered", s.Events)
		}
	}
	if !found {
		t.Fatal("the recovered sandbox is not on host B")
	}
}
