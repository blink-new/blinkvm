package stored

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The rules for a sandbox's state in the store (issue 70), checked over seeded random histories of hosts that each run
// this package, a controller that fences with epochs, and a store whose calls fail, crash the daemon or lose their
// answers, with copies that fail half done. At every step:
//
//  1. nothing committed is lost: every wake serves exactly the newest chain the head holds, and the head never goes
//     back to an older copy (its epoch, its chain and the guest version the chain holds only grow);
//  2. nothing deleted returns: once the head is marked deleted it stays marked, and every wake is refused;
//  3. an older copy is never served: a host whose epoch was passed (a partitioned host that keeps uploading) never
//     changes the head, and ends its copy when it learns of the newer epoch;
//  4. no sandbox runs on two hosts: at most one live host holds each sandbox, and a woken sandbox ends on its old host.
//
// Each history ends with an interruption notice on every live host while nothing fails, which must leave every
// sandbox's newest state committed. The test fails when no sandbox moved between hosts. ODR_STORED_SEEDS sets how many
// seeds run (50 by default),
// ODR_STORED_SEED runs one again.
func TestTheStoreKeepsEverySandboxsNewestCommittedState(t *testing.T) {
	n, first := 50, int64(1)
	if v := os.Getenv("ODR_STORED_SEEDS"); v != "" {
		n, _ = strconv.Atoi(v)
	}
	if v := os.Getenv("ODR_STORED_SEED"); v != "" {
		first, _ = strconv.ParseInt(v, 10, 64)
		n = 1
	}
	if testing.Short() && n > 20 {
		n = 20
	}
	out := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(out) })
	var total tally
	for i := 0; i < n; i++ {
		seed := first + int64(i)
		var got tally
		if !t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) { got = storedHistory(t, seed, 150) }) {
			t.Logf("run it again with ODR_STORED_SEED=%d", seed)
			return
		}
		total.add(got)
	}
	t.Logf("%d seeds: %d sandboxes moved between hosts, %d head writes, %d copies on partitioned hosts ended as moved, "+
		"%d daemon crashes, %d deletes, %d sandboxes saved whole by a final notice, %d wakes continued from the head's "+
		"epoch, %d second wakes refused, %d deletes from stale copies refused, %d wakes refused after a newer one came "+
		"mid-download, %d wakes refused with the head gone, %d unnamed objects collected, %d deltas put under a new "+
		"number while the store held the same bytes under another, %d reads by a host that lost the lease refused", n,
		total.moved, total.commits, total.fenced, total.crashes, total.deletes, total.quiet, total.restarted,
		total.dupRefused, total.staleDeletes, total.overlapRefused, total.headGone, total.collected, total.reput,
		total.leaseRefused)
	if total.moved == 0 {
		t.Fatal("no sandbox moved between hosts: the test proved nothing about waking elsewhere")
	}
	if n >= 20 && (total.fenced == 0 || total.restarted == 0 || total.dupRefused == 0 || total.staleDeletes == 0 ||
		total.overlapRefused == 0 || total.headGone == 0 || total.leaseRefused == 0) {
		t.Fatal("a guard was never exercised: refused partitioned uploads, wakes continued from the head, second wakes " +
			"and stale deletes must each happen")
	}
}

type tally struct {
	moved, commits, fenced, crashes, deletes, quiet, restarted, dupRefused, staleDeletes, overlapRefused, headGone,
	collected, reput, leaseRefused int
}

func (t *tally) add(o tally) {
	t.moved += o.moved
	t.commits += o.commits
	t.fenced += o.fenced
	t.crashes += o.crashes
	t.deletes += o.deletes
	t.quiet += o.quiet
	t.restarted += o.restarted
	t.dupRefused += o.dupRefused
	t.staleDeletes += o.staleDeletes
	t.overlapRefused += o.overlapRefused
	t.headGone += o.headGone
	t.collected += o.collected
	t.reput += o.reput
	t.leaseRefused += o.leaseRefused
}

// crash is what a fake call panics with to end the daemon in the middle of an operation.
type crash struct{}

// --- a store whose calls fail ---------------------------------------------------------------------------------

type fakeHead struct {
	h    Head
	etag int
	at   time.Time // when it was last written
}

type fakeStore struct {
	rnd      *rand.Rand
	fail     float64                      // a call fails before it does anything
	lose     float64                      // a head write lands but its answer is lost
	die      float64                      // the daemon dies during the call, after its write lands
	objects  map[string]map[string]string // upload key -> the checkpoint's files
	putAt    map[string]time.Time         // upload key -> when it was last put
	kids     map[string]string            // upload key -> the id of the key its frames are sealed under
	now      func() time.Time
	reput    *int
	heads    map[string]*fakeHead
	midFetch func()
	midPut   func()
	// kidEpoch names the epoch of a sandbox's key; violation is the first broken rule a head write showed.
	kidEpoch  func(id, kid string) int64
	violation string
	headPuts  int
	crashes   *int
}

func (f *fakeStore) flaky(what string) error {
	if f.rnd.Float64() < f.fail {
		return fmt.Errorf("%s: injected failure", what)
	}
	return nil
}

func (f *fakeStore) maybeDie() {
	if f.rnd.Float64() < f.die {
		*f.crashes++
		panic(crash{})
	}
}

func readFiles(dir string) (map[string]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, e := range ents {
		if e.Type().IsRegular() {
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				return nil, err
			}
			m[e.Name()] = string(b)
		}
	}
	return m, nil
}

func writeFiles(dir string, m map[string]string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	for k, v := range m {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0o640); err != nil {
			return err
		}
	}
	return nil
}

func digestOf(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s=%s;", k, m[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// A fake delta holds the whole checkpoint (the chain arithmetic is blink-store's, tested there).
func (f *fakeStore) MakeDelta(_ context.Context, cur, _, out string) (string, int64, error) {
	if err := f.flaky("delta"); err != nil {
		return "", 0, err
	}
	m, err := readFiles(cur)
	if err != nil {
		return "", 0, err
	}
	if len(m) != 3 || versionOf(m) < 0 {
		return "", 0, fmt.Errorf("delta: the checkpoint in %s is incomplete", cur)
	}
	b, _ := json.Marshal(m)
	if err := writeFiles(out, map[string]string{"delta.json": string(b)}); err != nil {
		return "", 0, err
	}
	return digestOf(m), int64(len(b)), nil
}

func (f *fakeStore) AttachSignature(_ context.Context, dir, token string) error {
	return os.WriteFile(filepath.Join(dir, "sig"), []byte(token), 0o640)
}

func (f *fakeStore) Put(_ context.Context, r Ref, seq int64, digest, dir string, sealKey Key) (string, error) {
	if sealKey.Kid == "" || sealKey.Kid != KidOf(sealKey.Secret) {
		return "", errors.New("put: no key to seal under")
	}
	if err := f.flaky("put"); err != nil {
		return "", err
	}
	b, err := os.ReadFile(filepath.Join(dir, "delta.json"))
	if err != nil {
		return "", err
	}
	sig, err := os.ReadFile(filepath.Join(dir, "sig"))
	if err != nil {
		return "", err
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return "", err
	}
	if string(sig) != Domain(r.Team)+":"+digestOf(m) || digest != digestOf(m) {
		return "", errors.New("put: the signature or digest does not cover this delta")
	}
	if mid := f.midPut; mid != nil {
		// The collection runs while this put is on its way.
		f.midPut = nil
		mid()
	}
	key := fmt.Sprintf("state/%s/%s/r%d-%s", r.Team, r.ID, seq, digest[:tagHex])
	if old, ok := f.objects[key]; ok && digestOf(old) != digest {
		return "", fmt.Errorf("put: %s overwritten with another delta", key)
	} else if ok {
		return "", fmt.Errorf("put: %s written twice: a late delta must go up under a new upload number", key)
	}
	for k, m := range f.objects {
		if k != key && strings.HasPrefix(k, fmt.Sprintf("state/%s/%s/", r.Team, r.ID)) && digestOf(m) == digest {
			*f.reput++ // the same bytes under another number: a late delta put again, or an unchanged checkpoint
			break
		}
	}
	f.objects[key] = m
	f.putAt[key] = f.now()
	f.kids[key] = sealKey.Kid
	f.maybeDie()
	return key, nil
}

func (f *fakeStore) Fetch(_ context.Context, r Ref, chain []Delta, keys []Key, _, out string) error {
	if h := f.heads[r.ID]; h != nil && h.h.Deleted {
		return ErrDeleted
	}
	if mid := f.midFetch; mid != nil {
		// Something happens while this download runs (another wake, say).
		f.midFetch = nil
		mid()
	}
	if err := f.flaky("fetch"); err != nil {
		return err
	}
	// Every delta of the chain, in order, as delta-pull --digests reads them: each must be there and be the one the
	// chain names.
	held := map[string]bool{}
	for _, k := range keys {
		held[k.Kid] = k.Kid == KidOf(k.Secret)
	}
	var m map[string]string
	for _, d := range chain {
		got, ok := f.objects[d.Key]
		if !ok {
			return fmt.Errorf("fetch: %s is not in the store", d.Key)
		}
		// A sealed frame opens only under its own key: the chain must name it, and the host must hold it.
		if kid := f.kids[d.Key]; d.Kid != kid || !held[kid] {
			return fmt.Errorf("fetch: no key %s for %s (keys follow the lease)", kid, d.Key)
		}
		if digestOf(got) != d.Digest {
			return fmt.Errorf("fetch: %s is not the delta the chain names", d.Key)
		}
		m = got
	}
	return writeFiles(out, m)
}

// collect is blink-store state-collect with deleting on: it lists every upload object, then reads every head, and
// deletes the objects no live head names that are older than CollectMinAge, and, once its deleted mark is that old,
// every object of a sandbox its owner deleted that no live head names.
func (f *fakeStore) collect() int {
	listed := sortedIDs(f.objects)
	live, deleted := map[string]bool{}, map[string]bool{}
	for id, h := range f.heads {
		if h.h.Deleted && f.now().Sub(h.at) >= CollectMinAge {
			deleted[id] = true // its objects go once the deleted mark is a day old
			continue
		}
		for _, d := range h.h.Chain {
			live[d.Key] = true
		}
	}
	n := 0
	for _, k := range listed {
		parts := strings.Split(k, "/") // state/<team>/<id>/r<seq>-<digest>
		if live[k] || len(parts) < 4 {
			continue
		}
		if deleted[parts[2]] || f.now().Sub(f.putAt[k]) >= CollectMinAge {
			delete(f.objects, k)
			delete(f.putAt, k)
			n++
		}
	}
	return n
}

func cloneHead(h Head) Head {
	h.Chain = append([]Delta(nil), h.Chain...)
	return h
}

func (f *fakeStore) GetHead(_ context.Context, r Ref) (Head, string, error) {
	if err := f.flaky("head get"); err != nil {
		return Head{}, "", err
	}
	h := f.heads[r.ID]
	if h == nil {
		return Head{}, "", nil
	}
	return cloneHead(h.h), strconv.Itoa(h.etag), nil
}

func (f *fakeStore) PutHead(_ context.Context, r Ref, h Head, etag string) (bool, error) {
	if err := f.flaky("head put"); err != nil {
		return false, err
	}
	cur := f.heads[r.ID]
	if (etag == "" && cur != nil) || (etag != "" && (cur == nil || strconv.Itoa(cur.etag) != etag)) {
		return false, nil
	}
	// Every delta a head write adds is sealed under the key of the epoch that writes it, never an older one: a host
	// that lost the lease holds the older keys.
	if f.kidEpoch != nil && !h.Deleted {
		old := 0
		if cur != nil {
			old = len(cur.h.Chain)
		}
		for i := old; i < len(h.Chain); i++ {
			if ep := f.kidEpoch(r.ID, h.Chain[i].Kid); ep != h.Epoch && f.violation == "" {
				f.violation = fmt.Sprintf("%s: a delta committed at epoch %d is sealed under epoch %d's key", r.ID, h.Epoch, ep)
			}
		}
	}
	f.headPuts++
	f.heads[r.ID] = &fakeHead{h: cloneHead(h), etag: f.headPuts, at: f.now()}
	f.maybeDie()
	if f.rnd.Float64() < f.lose {
		return false, errors.New("head put: the answer was lost")
	}
	return true, nil
}

// --- the controller ---------------------------------------------------------------------------------------------

type fakeController struct{ reports int }

func (c *fakeController) Sign(_ context.Context, r Ref, digest string) (string, error) {
	return Domain(r.Team) + ":" + digest, nil
}

func (c *fakeController) Stored(context.Context, Ref, int64, []Delta, int64) error {
	c.reports++
	return nil
}

func (c *fakeController) Incomplete(context.Context, []Ref) {}

// hostCtl is the controller as one host sees it: keys go only to the host that holds the sandbox's lease at that
// epoch.
type hostCtl struct {
	*fakeController
	w    *world
	host string
}

func (c *hostCtl) Keys(_ context.Context, r Ref, epoch int64) ([]Key, error) {
	e := c.w.dir[r.ID]
	if e == nil || e.deleted || e.owner != c.host || e.epoch != epoch {
		return nil, fmt.Errorf("keys: %s does not hold %s's lease at epoch %d", c.host, r.ID, epoch)
	}
	return c.w.keysFor(r.ID, epoch), nil
}

// keyOf is the sandbox's key for an epoch, made the first time that epoch needs one.
func (w *world) keyOf(id string, epoch int64) Key {
	if w.keys[id] == nil {
		w.keys[id] = map[int64]Key{}
	}
	k, ok := w.keys[id][epoch]
	if !ok {
		var secret [32]byte
		for i := range secret {
			secret[i] = byte(w.rnd.Intn(256))
		}
		k = NewKey(id, epoch, secret)
		w.keys[id][epoch] = k
	}
	return k
}

// keysFor is what the controller sends the lease holder at epoch: every earlier epoch's key and that epoch's own.
func (w *world) keysFor(id string, epoch int64) []Key {
	w.keyOf(id, epoch)
	var out []Key
	for _, ep := range sortedEpochs(w.keys[id]) {
		if ep <= epoch {
			out = append(out, w.keys[id][ep])
		}
	}
	return out
}

// kidEpoch is the epoch of the key with this id, or 0.
func kidEpoch(m map[int64]Key, kid string) int64 {
	for ep, k := range m {
		if k.Kid == kid {
			return ep
		}
	}
	return 0
}

func sortedEpochs(m map[int64]Key) []int64 {
	out := make([]int64, 0, len(m))
	for ep := range m {
		out = append(out, ep)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// --- a host and its sandboxes -----------------------------------------------------------------------------------

type fakeSandbox struct {
	ref     Ref
	version int   // what the guest has written so far
	epoch   int64 // the sandbox's epoch on this host
	gen     int64 // the newest checkpoint's generation
	written bool
}

type fakeHost struct {
	name   string
	root   string
	s      *Stored
	sbx    map[string]*fakeSandbox
	ckDir  string
	moved  int // copies this host ended because a newer epoch owns them
	newSto func() *Stored
}

func (h *fakeHost) Checkpointables() []Checkpointable {
	var out []Checkpointable
	for _, id := range sortedIDs(h.sbx) {
		sb := h.sbx[id]
		out = append(out, Checkpointable{Ref: sb.ref, Active: true, Written: sb.written, LastActive: time.Unix(int64(sb.version), 0)})
	}
	return out
}

func (h *fakeHost) Checkpoint(ctx context.Context, _, id string) error {
	sb := h.sbx[id]
	if sb == nil {
		return errors.New("no such sandbox")
	}
	return h.checkpoint(ctx, sb)
}

func (h *fakeHost) ReserveDisk(int64) (func(), error) { return func() {}, nil }

func (h *fakeHost) Moved(_ context.Context, _, id string, epoch int64) {
	if sb := h.sbx[id]; sb != nil && sb.epoch <= epoch {
		delete(h.sbx, id)
		h.moved++
	}
}

func content(id string, version int) map[string]string {
	return map[string]string{"vmstate": fmt.Sprintf("%s state v%d", id, version), "mem": fmt.Sprintf("%s mem v%d", id, version),
		"rootfs.ext4": fmt.Sprintf("%s disk v%d", id, version)}
}

// versionOf reads the guest version a checkpoint's memory holds (-1 for anything else).
func versionOf(m map[string]string) int {
	f := strings.Fields(m["mem"])
	if len(f) != 3 || !strings.HasPrefix(f[2], "v") {
		return -1
	}
	v, err := strconv.Atoi(f[2][1:])
	if err != nil {
		return -1
	}
	return v
}

// checkpoint writes the sandbox's state into a fresh checkpoint directory and hands it to the store.
func (h *fakeHost) checkpoint(ctx context.Context, sb *fakeSandbox) error {
	sb.gen++
	sb.written = false
	dir := filepath.Join(h.ckDir, fmt.Sprintf("%s.e%d.g%d", sb.ref.ID, sb.epoch, sb.gen))
	if err := writeFiles(dir, content(sb.ref.ID, sb.version)); err != nil {
		return err
	}
	return h.s.Checkpointed(ctx, sb.ref, sb.epoch, sb.gen, 0, dir)
}

// run calls f as the daemon would; a crash inside it restarts the daemon from what is on disk.
func (h *fakeHost) run(f func()) (crashed bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(crash); !ok {
				panic(r)
			}
			h.s = h.newSto()
			crashed = true
		}
	}()
	f()
	return false
}

// flakyCopy copies a checkpoint and sometimes fails half done, as a full disk would, or the daemon dies half done.
func flakyCopy(rnd *rand.Rand, rate *float64, crashes *int) func(src, dst string) error {
	return func(src, dst string) error {
		if x := rnd.Float64(); x < *rate {
			_ = os.MkdirAll(dst, 0o750)
			_ = os.WriteFile(filepath.Join(dst, "mem"), []byte("half"), 0o640)
			if x < *rate/3 {
				*crashes++
				panic(crash{})
			}
			return errors.New("copy: injected failure")
		}
		return CopyDir(src, dst)
	}
}

// sortedIDs keeps a seed's history the same on every run: map order would change which random draws go where.
func sortedIDs[V any](m map[string]V) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// memTempDir is a temporary directory in memory where the machine has one: the histories sync thousands of small
// files, which a disk makes slow and memory makes fast, and what a sync guarantees is not what this test checks.
func memTempDir(t *testing.T) string {
	if st, err := os.Stat("/dev/shm"); err == nil && st.IsDir() {
		if d, err := os.MkdirTemp("/dev/shm", "stored-test-"); err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(d) })
			return d
		}
	}
	return t.TempDir()
}

// entry is the controller's directory row for a sandbox.
type entry struct {
	epoch   int64
	owner   string
	deleted bool
	lost    bool // ended with nothing committed
	ref     Ref
}

type world struct {
	t        *testing.T
	rnd      *rand.Rand
	ctx      context.Context
	tmp      string
	store    *fakeStore
	ctl      *fakeController
	keys     map[string]map[int64]Key // the controller's key records: sandbox -> epoch -> key
	dir      map[string]*entry
	hosts    map[string]*fakeHost
	zombies  []*fakeHost // partitioned hosts that keep running their uploader with a passed epoch
	history  []string
	tally    tally
	served   map[string]int // the newest guest version any wake served, per sandbox
	headSeen map[string]Head
	// overlapping is set while a wake runs inside another wake's download.
	overlapping bool
	headGone    map[string]bool
	now         time.Time
	nhosts      int
	copyFail    float64
	final       bool
}

func (w *world) logf(format string, a ...any) {
	w.history = append(w.history, fmt.Sprintf(format, a...))
}

func (w *world) fail(format string, a ...any) {
	w.t.Helper()
	tail := w.history
	if len(tail) > 60 {
		tail = tail[len(tail)-60:]
	}
	w.t.Fatalf("%s\nhistory (last %d steps):\n  %s", fmt.Sprintf(format, a...), len(tail), strings.Join(tail, "\n  "))
}

func (w *world) newHost(name string) *fakeHost {
	if name == "" {
		w.nhosts++
		name = fmt.Sprintf("h%d", w.nhosts)
	}
	root := filepath.Join(w.tmp, fmt.Sprintf("%s-%d", name, w.rnd.Intn(1<<30)))
	base := filepath.Join(root, "golden")
	_ = writeFiles(base, map[string]string{"mem": "base", "rootfs.ext4": "base", "vmstate": "base"})
	h := &fakeHost{name: name, root: root, sbx: map[string]*fakeSandbox{}, ckDir: filepath.Join(root, "ck")}
	h.newSto = func() *Stored {
		s, err := newStoredT(w.t, Options{HostID: name, Root: root, Backend: w.store, Controller: &hostCtl{w.ctl, w, name}, Manager: h, Copy: flakyCopy(w.rnd, &w.copyFail, &w.tally.crashes),
			Now:     func() time.Time { return w.now },
			BaseDir: func(Ref) (string, error) { return base, nil }})
		if err != nil {
			w.t.Fatal(err)
		}
		return s
	}
	h.s = h.newSto()
	w.hosts[name] = h
	return h
}

func storedHistory(t *testing.T, seed int64, steps int) tally {
	rnd := rand.New(rand.NewSource(seed))
	w := &world{t: t, rnd: rnd, ctx: context.Background(), tmp: memTempDir(t), ctl: &fakeController{}, keys: map[string]map[int64]Key{},
		dir: map[string]*entry{}, hosts: map[string]*fakeHost{}, served: map[string]int{}, headSeen: map[string]Head{},
		headGone: map[string]bool{}}
	w.copyFail = 0.05
	w.now = time.Unix(1_800_000_000, 0)
	w.store = &fakeStore{rnd: rnd, fail: 0.1, lose: 0.1, die: 0.03, objects: map[string]map[string]string{},
		putAt: map[string]time.Time{}, kids: map[string]string{}, now: func() time.Time { return w.now },
		reput: &w.tally.reput,
		heads: map[string]*fakeHead{}, crashes: &w.tally.crashes}
	w.store.kidEpoch = func(id, kid string) int64 { return kidEpoch(w.keys[id], kid) }
	w.newHost("a")
	w.newHost("b")
	nsbx := 0
	for step := 0; step < steps; step++ {
		// Time passes: minutes between steps, and now and then more than a day (a host down, a long partition), with
		// the collection running as it would on its schedule.
		w.now = w.now.Add(time.Duration(rnd.Intn(30)) * time.Minute)
		if rnd.Intn(15) == 0 {
			w.now = w.now.Add(30 * time.Hour)
			w.logf("a day and more passes")
		}
		if rnd.Intn(6) == 0 {
			collect := func() {
				n := w.store.collect()
				w.tally.collected += n
				w.logf("the collection deletes %d unnamed objects older than a day", n)
			}
			if rnd.Intn(2) == 0 {
				collect()
				w.check()
			} else {
				w.store.midPut = collect // during the next upload's put
			}
		}
		// Keep four sandboxes alive: a new one is created when one is deleted or lost.
		var ids []string
		for _, id := range sortedIDs(w.dir) {
			if e := w.dir[id]; !e.deleted && !e.lost {
				ids = append(ids, id)
			}
		}
		for len(ids) < 4 {
			nsbx++
			id := fmt.Sprintf("s%d", nsbx)
			names := sortedIDs(w.hosts)
			h := w.hosts[names[rnd.Intn(len(names))]]
			r := Ref{Team: fmt.Sprintf("team%d", nsbx%3), ID: id, Template: "default", Base: "golden-1"}
			h.sbx[id] = &fakeSandbox{ref: r, epoch: 1}
			w.dir[id] = &entry{epoch: 1, owner: h.name, ref: r}
			_ = h.s.SetKeys(r, 1, w.keysFor(id, 1)) // stored-keys on create
			ids = append(ids, id)
			w.logf("%s created on %s", id, h.name)
		}
		if len(w.zombies) > 0 && rnd.Intn(4) == 0 {
			w.zombieStep()
			w.check()
			continue
		}
		id := ids[rnd.Intn(len(ids))]
		e := w.dir[id]
		if e.deleted || e.lost {
			continue
		}
		h := w.hosts[e.owner]
		sb := h.sbx[id]
		switch op := rnd.Intn(16); {
		case op <= 3: // the guest writes
			sb.version++
			sb.written = true
			w.logf("%s writes v%d on %s", id, sb.version, h.name)
		case op <= 5: // it goes local, or a running checkpoint
			var err error
			crashed := h.run(func() { err = h.checkpoint(w.ctx, sb) })
			w.logf("%s checkpoint e%d g%d (v%d) on %s: crashed=%v err=%v", id, sb.epoch, sb.gen, sb.version, h.name, crashed, err)
		case op <= 9: // a cadence tick
			var left []Ref
			crashed := h.run(func() { left = h.s.Tick(w.ctx) })
			w.logf("tick on %s: crashed=%v, %d left", h.name, crashed, len(left))
		case op == 10: // the daemon restarts: only the disk is left
			h.s.WaitBackgroundSync()
			h.s = h.newSto()
			w.logf("%s restarts", h.name)
		case op == 11: // an interruption notice: a flush, then the host is gone
			var left []Ref
			crashed := h.run(func() { left = h.s.Flush(w.ctx, time.Now().Add(time.Minute)) })
			w.logf("%s gets an interruption notice: crashed=%v, %d left", h.name, crashed, len(left))
			w.moveAll(h)
		case op == 12: // sudden loss, or a partition: the host keeps running, cut off from the controller
			w.logf("%s is lost", h.name)
			w.moveAll(h)
			if rnd.Intn(2) == 0 {
				w.zombies = append(w.zombies, h)
				w.logf("%s keeps running, partitioned", h.name)
			}
		case op <= 14: // a confirmed stop: the controller moves one sandbox to another live host
			w.moveOne(h, id)
		default: // the owner deletes it: the controller raises the epoch for the delete and repeats it until it lands
			e.epoch++
			var err error
			for try := 0; try < 12; try++ {
				if h.run(func() { err = h.s.Delete(w.ctx, sb.ref, e.epoch) }) {
					err = errors.New("crashed")
				}
				if err == nil {
					break
				}
			}
			if err != nil {
				w.fail("%s: the owner's delete at epoch %d never landed: %v", id, e.epoch, err)
			}
			e.deleted = true
			delete(w.keys, id) // the owner's delete erases every key: no stored copy can be read again
			delete(h.sbx, id)
			w.tally.deletes++
			w.logf("%s deleted at epoch %d", id, e.epoch)
		}
		w.check()
	}
	w.quietNotice()
	w.tally.commits = w.store.headPuts
	return w.tally
}

// quietNotice ends the history with an interruption notice on every live host while nothing fails: each sandbox's
// newest state must then be committed, so the reclaim loses nothing, whatever the failures before left behind.
func (w *world) quietNotice() {
	w.store.fail, w.store.lose, w.store.die, w.copyFail = 0, 0, 0, 0
	w.final = true
	for _, name := range sortedIDs(w.hosts) {
		h := w.hosts[name]
		if left := h.s.Flush(w.ctx, time.Now().Add(time.Minute)); len(left) > 0 {
			w.fail("an interruption notice on %s with nothing failing left %d sandboxes unsaved", name, len(left))
		}
		for _, id := range sortedIDs(h.sbx) {
			sb, fh := h.sbx[id], w.store.heads[id]
			if fh == nil || len(fh.h.Chain) == 0 {
				w.fail("%s on %s: nothing committed after a notice with nothing failing", id, name)
			}
			w.tally.quiet++
			if v := versionOf(w.store.objects[fh.h.Chain[len(fh.h.Chain)-1].Key]); v != sb.version {
				w.fail("%s on %s: the head holds v%d after a notice with nothing failing, the guest wrote v%d", id, name, v, sb.version)
			}
		}
	}
	w.check()
}

// zombieStep runs a partitioned host's uploader: its guests keep writing and it keeps checkpointing and uploading,
// with the epoch it had.
func (w *world) zombieStep() {
	z := w.zombies[w.rnd.Intn(len(w.zombies))]
	before := map[string]Head{}
	for id, h := range w.store.heads {
		before[id] = cloneHead(h.h)
	}
	for _, id := range sortedIDs(z.sbx) {
		if sb := z.sbx[id]; w.rnd.Intn(2) == 0 {
			sb.version += 10 // the partitioned copy runs ahead of the woken one
			z.run(func() { _ = z.checkpoint(w.ctx, sb) })
		}
	}
	if ids := sortedIDs(z.sbx); len(ids) > 0 && w.rnd.Intn(3) == 0 {
		// A stale copy's end taken for the owner's delete (finding 1), at the only epoch that host knows: refused.
		sb := z.sbx[ids[w.rnd.Intn(len(ids))]]
		var err error
		z.run(func() { err = z.s.Delete(w.ctx, sb.ref, sb.epoch) })
		if errors.Is(err, ErrStale) {
			w.tally.staleDeletes++
		}
		w.logf("partitioned %s deletes %s at its epoch %d: %v", z.name, sb.ref.ID, sb.epoch, err)
	}
	// A partitioned host reads the bucket with the keys it still holds: whatever the new holder uploaded since the move
	// is sealed under a later epoch's key it was never sent, so it cannot be read.
	for _, id := range sortedIDs(z.sbx) {
		sb, fh := z.sbx[id], w.store.heads[id]
		held := z.s.heldKeys(id)
		for _, k := range held {
			if k.Epoch > sb.epoch {
				w.fail("partitioned host %s holds %s's key of epoch %d, above its own %d", z.name, id, k.Epoch, sb.epoch)
			}
		}
		if fh == nil || fh.h.Deleted || len(fh.h.Chain) == 0 || w.dir[id].owner == z.name {
			continue
		}
		if e := w.dir[id]; !e.deleted && w.rnd.Intn(2) == 0 {
			// A late or misrouted stored-keys message for the new holder's epoch reaches the old host: dropped.
			_ = z.s.SetKeys(sb.ref, e.epoch, w.keysFor(id, e.epoch))
			held = z.s.heldKeys(id)
		}
		newer := false
		for _, d := range fh.h.Chain {
			if kidEpoch(w.keys[id], d.Kid) > sb.epoch {
				newer = true
			}
		}
		if !newer {
			continue
		}
		if err := w.store.Fetch(w.ctx, sb.ref, fh.h.Chain, held, "", filepath.Join(z.root, "peek")); err == nil {
			w.fail("partitioned host %s read %s's uploads after the move", z.name, id)
		}
		w.tally.leaseRefused++
	}
	movedBefore := z.moved
	var left []Ref
	crashed := z.run(func() { left = z.s.Tick(w.ctx) })
	w.tally.fenced += z.moved - movedBefore
	w.logf("partitioned %s ticks: crashed=%v, %d left, %d copies ended as moved", z.name, crashed, len(left), z.moved-movedBefore)
	for _, id := range sortedIDs(w.store.heads) {
		h := w.store.heads[id]
		if w.dir[id].owner == z.name {
			continue
		}
		if w.dir[id].lost {
			// A sandbox recorded lost because nothing of it was stored when it was woken: a wake never creates a head
			// (a lost head must never be replaced by an empty one), so a partitioned old host's late first upload can
			// create one at epoch 1 and go on uploading. Nothing routes to it and nothing wakes it. The decided fence ends an unreachable
			// host's machine before any wake, so this host could not be running at all.
			continue
		}
		if b, ok := before[id]; !ok || b.Epoch != h.h.Epoch || !sameChain(b.Chain, h.h.Chain) || b.Deleted != h.h.Deleted {
			w.fail("partitioned host %s changed %s's head from %+v to %+v", z.name, id, before[id], h.h)
		}
	}
}

// moveAll ends a host and wakes each of its sandboxes on a new host.
func (w *world) moveAll(dead *fakeHost) {
	delete(w.hosts, dead.name)
	to := w.newHost("")
	for _, id := range sortedIDs(dead.sbx) {
		w.wake(id, dead.sbx[id], to)
	}
}

// moveOne is a confirmed stop: the old host stopped the sandbox and uploaded what it could; it wakes on another host.
func (w *world) moveOne(from *fakeHost, id string) {
	sb := from.sbx[id]
	var to *fakeHost
	for _, name := range sortedIDs(w.hosts) {
		if name != from.name {
			to = w.hosts[name]
			break
		}
	}
	if to == nil {
		to = w.newHost("")
	}
	crashed := from.run(func() {
		_ = from.checkpoint(w.ctx, sb)
		_ = from.s.Upload(w.ctx, id)
	})
	w.logf("%s stops on %s for a move: crashed=%v", id, from.name, crashed)
	delete(from.sbx, id)
	from.run(func() { _ = from.s.Forget(w.ctx, sb.ref, sb.epoch) })
	w.wake(id, sb, to)
}

// wake is the controller's wake-stored: the directory raises the epoch and moves ownership in one write, then the new
// host fetches.
func (w *world) wake(id string, old *fakeSandbox, to *fakeHost) {
	e := w.dir[id]
	if w.rnd.Intn(12) == 0 {
		// The directory lost its record and starts the sandbox again at 1 (finding 11): the head refuses the wake,
		// and the controller continues from the head's number.
		e.epoch = 0
		w.logf("%s's directory epoch restarts at 1", id)
	}
	e.epoch++
	e.owner = to.name
	nonce := fmt.Sprintf("w%d", w.rnd.Int63())
	out := filepath.Join(to.root, fmt.Sprintf("woken-%s", id))
	var (
		head Head
		err  error
	)
	if h := w.store.heads[id]; h != nil && len(h.h.Chain) > 0 && !h.h.Deleted && w.rnd.Intn(40) == 0 {
		// The head is gone (an operator's mistake, a bug elsewhere): the wake must refuse, and must never put an
		// empty head in its place (finding 2 of the review).
		delete(w.store.heads, id)
		w.headGone[id] = true
		var gerr error
		for try := 0; try < 12; try++ {
			if to.run(func() { _, gerr = to.s.Fetch(w.ctx, e.ref, e.epoch, nonce, w.keysFor(id, e.epoch), out) }) {
				gerr = errors.New("crashed")
			}
			if errors.Is(gerr, ErrNothingStored) {
				break
			}
		}
		if !errors.Is(gerr, ErrNothingStored) || w.store.heads[id] != nil {
			w.fail("%s: a wake with its head gone returned %v and left head %v", id, gerr, w.store.heads[id])
		}
		e.lost = true
		w.tally.headGone++
		w.logf("%s's head is gone; the wake on %s refused and wrote nothing", id, to.name)
		return
	}
	overlapped := false
	if !w.overlapping && w.rnd.Intn(6) == 0 {
		// This host's answer is lost while it downloads, and the controller wakes the sandbox on another host at the
		// next epoch (finding 1 of the review): when the download ends, this host must see the newer wake and refuse.
		w.store.midFetch = func() {
			overlapped, w.overlapping = true, true
			second := w.newHost("")
			w.logf("%s: %s's wake answer is lost mid-download; the controller wakes it on %s", id, to.name, second.name)
			w.wake(id, old, second)
			w.overlapping = false
		}
	}
	for try := 0; try < 12; try++ {
		_ = os.RemoveAll(out)
		if crashed := to.run(func() { head, err = to.s.Fetch(w.ctx, e.ref, e.epoch, nonce, w.keysFor(id, e.epoch), out) }); crashed {
			err = errors.New("crashed")
		}
		if overlapped {
			w.store.midFetch = nil
			if err == nil {
				w.fail("%s: %s's wake succeeded after a newer wake on %s took the sandbox", id, to.name, e.owner)
			}
			w.tally.overlapRefused++
			w.logf("%s: %s refused its own wake after the newer one: %v", id, to.name, err)
			return
		}
		var stale StaleError
		if errors.As(err, &stale) {
			w.logf("%s: the head refused epoch %d, it is at %d", id, e.epoch, stale.Epoch)
			e.epoch = stale.Epoch + 1
			w.tally.restarted++
			continue
		}
		if err == nil || errors.Is(err, ErrNothingStored) {
			break
		}
	}
	w.store.midFetch = nil
	if err == nil && w.rnd.Intn(4) == 0 {
		// The same wake sent again and routed to another host (finding 8): it must be refused, at the head's epoch.
		dup := w.newHost("")
		dnonce := fmt.Sprintf("w%d", w.rnd.Int63())
		var derr error
		var stale StaleError
		for try := 0; try < 12 && !errors.As(derr, &stale); try++ {
			if dup.run(func() {
				_, derr = dup.s.Fetch(w.ctx, e.ref, e.epoch, dnonce, w.keysFor(id, e.epoch), filepath.Join(dup.root, "dup"))
			}) {
				derr = errors.New("crashed")
			}
		}
		if !errors.As(derr, &stale) || stale.Epoch != e.epoch {
			w.fail("%s: a second wake at epoch %d on %s was not refused at the head's epoch: %v", id, e.epoch, dup.name, derr)
		}
		w.tally.dupRefused++
		w.logf("%s: a second wake at epoch %d on %s was refused", id, e.epoch, dup.name)
	}
	want := -1
	if h := w.store.heads[id]; h != nil && len(h.h.Chain) > 0 {
		want = versionOf(w.store.objects[h.h.Chain[len(h.h.Chain)-1].Key])
	}
	if errors.Is(err, ErrNothingStored) {
		if want >= 0 {
			w.fail("%s: the head holds v%d, yet the wake found nothing stored", id, want)
		}
		e.lost = true
		w.logf("%s had nothing committed (lost at v%d on its old host)", id, old.version)
		return
	}
	if err != nil {
		w.fail("%s: a wake at epoch %d failed: %v", id, e.epoch, err)
	}
	if h := w.store.heads[id]; h == nil || h.h.Epoch != e.epoch {
		w.fail("%s woke without its head raised to epoch %d", id, e.epoch)
	}
	m, _ := readFiles(out)
	got := versionOf(m)
	if got != want {
		w.fail("%s woke at v%d, the head's newest committed copy holds v%d", id, got, want)
	}
	if got < w.served[id] {
		w.fail("%s woke at v%d after an earlier wake served v%d", id, got, w.served[id])
	}
	w.served[id] = got
	if e.epoch > 1 && w.rnd.Intn(3) == 0 {
		// A late stored-keys message from the lease before: dropped, since keys follow the lease.
		_ = to.s.SetKeys(e.ref, e.epoch-1, w.keysFor(id, e.epoch-1))
		to.s.kmu.Lock()
		held := to.s.keys[id]
		to.s.kmu.Unlock()
		if held == nil || held.epoch != e.epoch {
			w.fail("%s: a stored-keys message from epoch %d replaced %s's keys at epoch %d", id, e.epoch-1, to.name, e.epoch)
		}
	}
	last := head.Chain[len(head.Chain)-1]
	to.sbx[id] = &fakeSandbox{ref: e.ref, version: got, epoch: e.epoch, gen: last.CkGen}
	w.tally.moved++
	w.logf("%s woke on %s at epoch %d, v%d (its old host had v%d)", id, to.name, e.epoch, got, old.version)
}

func (w *world) check() {
	w.t.Helper()
	if w.store.violation != "" {
		w.fail("%s", w.store.violation)
	}
	holders := map[string][]string{}
	for _, name := range sortedIDs(w.hosts) {
		for id := range w.hosts[name].sbx {
			holders[id] = append(holders[id], name)
		}
	}
	for _, id := range sortedIDs(w.dir) {
		e := w.dir[id]
		if len(holders[id]) > 1 {
			w.fail("%s is held by %v", id, holders[id])
		}
		if w.headGone[id] {
			continue // recorded lost when its head went; the wake that found it gone was checked there
		}
		fh := w.store.heads[id]
		prev, seen := w.headSeen[id]
		if fh == nil {
			if seen {
				w.fail("%s's head vanished", id)
			}
			continue
		}
		h := fh.h
		if h.Epoch > e.epoch {
			w.fail("%s's head is at epoch %d, past the directory's %d", id, h.Epoch, e.epoch)
		}
		if seen {
			if h.Epoch < prev.Epoch {
				w.fail("%s's head went back from epoch %d to %d", id, prev.Epoch, h.Epoch)
			}
			if prev.Deleted && !h.Deleted {
				w.fail("%s was deleted, and its head lost the mark", id)
			}
			if len(h.Chain) < len(prev.Chain) || !sameChain(h.Chain[:len(prev.Chain)], prev.Chain) {
				w.fail("%s's head chain went from %v to %v: committed deltas were dropped", id, prev.Chain, h.Chain)
			}

		}
		if len(h.Chain) > 0 && !h.Deleted { // a deleted sandbox's objects may be collected: its key is erased
			last := h.Chain[len(h.Chain)-1]
			m, ok := w.store.objects[last.Key]
			if !ok || digestOf(m) != last.Digest {
				w.fail("%s: the head names %s, which the store does not hold as committed", id, last.Key)
			}
			if seen && len(prev.Chain) > 0 {
				pv := versionOf(w.store.objects[prev.Chain[len(prev.Chain)-1].Key])
				if v := versionOf(m); v < pv {
					w.fail("%s's head went back from v%d to v%d", id, pv, v)
				}
			}
		}
		if h.Deleted && !e.deleted {
			w.fail("%s's head is marked deleted, but its owner never deleted it", id)
		}
		if h.Deleted && (!prev.Deleted || w.final) {
			// Probed when the mark first appears, and again at the end, after every later crash and move.
			for _, name := range sortedIDs(w.hosts) {
				hh := w.hosts[name]
				probe := filepath.Join(hh.root, "probe-"+id)
				var err error
				hh.run(func() { _, err = hh.s.Fetch(w.ctx, e.ref, e.epoch+1, "probe", nil, probe) })
				if err == nil {
					w.fail("%s was deleted, yet %s woke it", id, name)
				}
				_ = os.RemoveAll(probe)
			}
		}
		w.headSeen[id] = cloneHead(h)
	}
}
