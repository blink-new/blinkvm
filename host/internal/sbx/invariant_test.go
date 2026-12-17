package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

// The rule for a sandbox's checkpoints (issue 418), checked over seeded random histories: a checkpoint directory is
// deleted only through deleteCheckpoint, only because its owner deleted the sandbox or a newer durable checkpoint of
// the same sandbox supersedes it, and after every restart each sandbox its owner did not delete is served at its
// newest whole checkpoint or is in the quarantine with it.
//
// ODR_INVARIANT_SEEDS sets how many seeds run (200 by default; the nightly run sets more), and ODR_INVARIANT_SEED
// runs one seed again: a failure prints it, with the history that led there, the root before and after each restart,
// and the history's operations as ODR_INVARIANT_SCRIPT. A seed alone may not replay a failure (goroutines' timing
// and map order steer the restart), so the script replays the same operations on the same sandboxes, over the seeds
// ODR_INVARIANT_SEEDS names, which vary every other draw.
func TestEveryRestartServesTheNewestCheckpointOrQuarantinesIt(t *testing.T) {
	n, first := 200, int64(1)
	if v := os.Getenv("ODR_INVARIANT_SEEDS"); v != "" {
		n, _ = strconv.Atoi(v)
	}
	if v := os.Getenv("ODR_INVARIANT_FIRST"); v != "" { // the first seed of a run split across workers
		first, _ = strconv.ParseInt(v, 10, 64)
	}
	if v := os.Getenv("ODR_INVARIANT_SEED"); v != "" {
		first, _ = strconv.ParseInt(v, 10, 64)
		n = 1
	}
	if testing.Short() && n > 20 {
		n = 20
	}
	if os.Getenv("ODR_INVARIANT_LOG") == "" {
		out := log.Writer()
		log.SetOutput(io.Discard)
		t.Cleanup(func() { log.SetOutput(out) })
	}
	for i := 0; i < n; i++ {
		seed := first + int64(i)
		if !t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) { runHistory(t, seed, 60, os.Getenv("ODR_INVARIANT_SCRIPT")) }) {
			t.Logf("run it again with ODR_INVARIANT_SEED=%d", seed)
			return
		}
	}
}

// A history's daemon and fake guests end with it. The nightly run plays 10,000 histories in one process: a daemon
// whose VM watchers, or a clone whose guest connection, outlive the history keep its sandboxes, clones and each
// client's 1 MiB read buffer until the process exits, and the runner killed the run partway (signal: killed, Dec 13
// to 17 2026).
func TestAHistorysDaemonAndFakeGuestsEndWithIt(t *testing.T) {
	var c *idleClone
	var freed atomic.Bool
	t.Run("history", func(t *testing.T) {
		h := newIdleHarness(t, t.TempDir(), invOptions)
		_, c = h.create() // its VM's watcher is armed
		runtime.AddCleanup(h.m, func(f *atomic.Bool) { f.Store(true) }, &freed)
	})
	if c == nil || c.mc == nil {
		t.Fatal("the history made no guest connection")
	}
	if c.mc.Err() == nil {
		t.Fatal("the clone's guest connection is still open after its history ended")
	}
	// A read on the guest's own end says io.ErrClosedPipe only once that end is closed (io.EOF when only the host's is).
	if _, err := c.pipe.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("the fake guest's end of the connection is still open after its history ended: %v", err)
	}
	for i := 0; i < 500 && !freed.Load(); i++ {
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
	if !freed.Load() {
		t.Fatal("the history's manager is still reachable 5 s after the history ended")
	}
}

// The history of issue 573 (seed 105 on CI), replayed: a delete's failure leaves an older running checkpoint in place
// for good, and a later daemon writes its newest running checkpoint beside it. Its newest is served or quarantined,
// over seeds that vary every other draw.
func TestTheIssue573HistoryKeepsTheNewestCheckpoint(t *testing.T) {
	if testing.Short() {
		t.Skip("a replayed history")
	}
	out := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(out) })
	const script = "19:-1,14:-1,20:4,24:-1,14:-1,0:-1,10:0,24:-1,24:-1,18:0,0:-1,10:1,0:-1,16:-1,0:-1,20:1,18:2,18:1," +
		"13:0,2:2,9:3,14:-1"
	for seed := int64(1); seed <= 8; seed++ {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) { runHistory(t, seed, 0, script) })
	}
}

// invModel is what the history made durable: each sandbox's newest checkpoint generation, and which sandboxes their
// owners deleted or set to expire.
type invModel struct {
	gen map[string]int64
	// durable is each sandbox's durable checkpoints, by generation, with each one's own time (CheckpointN): a
	// checkpoint is identified by what its record says on disk, never by the daemon's own count. gen is the newest.
	durable  map[string]map[int64]int64
	deleted  map[string]bool
	expiring map[string]bool
	// deleting is a delete called and not yet returned: its deletes are its owner's, but only a nil return makes the
	// sandbox deleted. pending is a wake whose VMM would not stop, until that VMM ends or a restart.
	deleting map[string]bool
	pending  map[string]bool
}

func (m invModel) copy() invModel {
	c := invModel{gen: map[string]int64{}, durable: map[string]map[int64]int64{}, deleted: map[string]bool{},
		expiring: map[string]bool{}, deleting: map[string]bool{}, pending: map[string]bool{}}
	for k, v := range m.gen {
		c.gen[k] = v
	}
	for k, v := range m.durable {
		c.durable[k] = maps.Clone(v)
	}
	for k, v := range m.deleted {
		c.deleted[k] = v
	}
	for k, v := range m.expiring {
		c.expiring[k] = v
	}
	for k, v := range m.deleting {
		c.deleting[k] = v
	}
	for k, v := range m.pending {
		c.pending[k] = v
	}
	return c
}

// world is one history: a daemon (h) on a local root, the model, and a crash armed at a later point.
type world struct {
	t     *testing.T
	seed  int64
	rnd   *rand.Rand
	procs *fakeProcs
	h     *idleHarness
	mu    sync.Mutex
	root  string
	m     invModel
	pid   int
	// crashIn counts down the crash points to an armed crash; crash is the root and model as it left them.
	crashIn int
	crash   *struct {
		root string
		m    invModel
	}
	ops []string
	// rec is each step's operation and the sandbox it picked (its index in created), for ODR_INVARIANT_SCRIPT; script
	// replays one; target is the current step's pick. trees are the root before and after each restart.
	rec      []string
	script   [][2]int
	scripted bool
	op       int // the step under way, or -1
	target   int
	created  []string
	trees    []string
	// hookRnd draws for the hooks the daemons' own goroutines call (a delete's order): their draws never shift the
	// history's.
	hookRnd *rand.Rand
	// pressure is the memory pressure the step sets (Options.MemoryLow).
	pressure bool
	// Failing file operations (a delete's mark, rename and removal): failOp fails the next one of its kind, and for
	// good (failGood) on that path from then on (stuck, by root-relative path); failRoot is the root they apply to.
	// marked are the IDs whose delete mark was written.
	failMu   sync.Mutex
	failOp   string
	failGood bool
	stuck    map[string]bool
	failRoot string
	marked   map[string]bool
	// badDir: one directory per history whose renames, moves and removals all fail for good, as a bad spot on a disk.
	badDir bool
	// unmoved are the root-relative names a quarantine move failed for: such a copy may stay in place, unserved.
	unmoved map[string]bool
	// noted are the directories a delete was noted for (onDeleteCheckpoint): only those may leave the root unquarantined.
	noted map[string]bool
	// torn maps each torn record's bytes (their sha256, hex) to the sandbox it named.
	torn map[string]string
}

var errInjected = errors.New("injected: input/output error")

// failHook can fail a delete's rename or removal (quarantine.FailHook).
func (w *world) failHook(op, path string) error {
	w.failMu.Lock()
	defer w.failMu.Unlock()
	rel, err := filepath.Rel(w.failRoot, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return nil // an earlier daemon's root
	}
	key := op + ":" + rel
	defer func() {
		if op == "move" && w.stuck[key] {
			w.unmoved[rel] = true
		}
	}()
	if w.stuck[key] {
		if op == "move" {
			w.unmoved[rel] = true
		}
		return errInjected
	}
	if op == "move" && w.failOp == "move" {
		w.unmoved[rel] = true
	}
	if w.failOp == "disk" && (op == "rename" || op == "move") {
		w.failOp = ""
		for _, o := range []string{"rename", "move", "remove"} {
			w.stuck[o+":"+rel] = true
			w.stuck[o+":"+rel+quarantine.Tombstone] = true
		}
		return errInjected
	}
	if w.failOp == op {
		w.failOp = ""
		if w.failGood {
			w.stuck[key] = true
		}
		return errInjected
	}
	return nil
}

// markHook can fail the writing of a delete mark, once.
func (w *world) markHook(id string) error {
	w.failMu.Lock()
	defer w.failMu.Unlock()
	if w.failOp == "mark" {
		w.failOp = ""
		return errInjected
	}
	w.marked[id] = true
	return nil
}

// shuffle orders a delete's copies at random.
func (w *world) shuffle(dirs []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hookRnd.Shuffle(len(dirs), func(i, j int) { dirs[i], dirs[j] = dirs[j], dirs[i] })
}

// copyNames reports whether any directory under the root, whatever its name, or any quarantined item, holds a
// record naming the ID.
func copyNames(root, id string) bool {
	var dirs []string
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		switch {
		case !e.IsDir() || e.Name() == deletedIDs:
		case e.Name() == quarantine.Folder:
			items, _ := os.ReadDir(filepath.Join(root, e.Name()))
			for _, it := range items {
				dirs = append(dirs, filepath.Join(root, e.Name(), it.Name()))
			}
		default:
			dirs = append(dirs, filepath.Join(root, e.Name()))
		}
	}
	for _, d := range dirs {
		if names, _ := recordNames(d, id); names {
			return true
		}
	}
	return false
}

// leftInPlace reports whether the sandbox's checkpoint of that generation stays in the root, unserved, under a name a
// quarantine move failed for (the disk refused it): never lost, and never served in place of a newer one.
func (w *world) leftInPlace(id string, gen int64) bool {
	w.failMu.Lock()
	defer w.failMu.Unlock()
	for rel := range w.unmoved {
		if rec, ok := anyRecord(filepath.Join(w.root, rel)); ok && rec.ID == id && rec.Gen == gen {
			return true
		}
	}
	return false
}

// checkMarks: a delete's mark stands while any copy of its sandbox remains anywhere (rule 1).
func (w *world) checkMarks() {
	w.mu.Lock()
	m := w.m.copy()
	w.mu.Unlock()
	w.failMu.Lock()
	marked := maps.Clone(w.marked)
	w.failMu.Unlock()
	for id := range m.deleted {
		if marked[id] && (copyNames(w.root, id) || w.tornCopy(id)) && !idMarkedDeleted(w.root, id) {
			w.failf("a copy of sandbox %s, which its owner deleted, remains and its mark is gone", id)
		}
	}
}

var invOptions = Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second}

func runHistory(t *testing.T, seed int64, steps int, script string) {
	w := &world{t: t, seed: seed, rnd: rand.New(rand.NewSource(seed)), hookRnd: rand.New(rand.NewSource(^seed)),
		procs: newFakeProcs(t), root: t.TempDir(), m: invModel{}.copy(), op: -1}
	if script != "" {
		for _, f := range strings.Split(script, ",") {
			var op, target int
			if _, err := fmt.Sscanf(f, "%d:%d", &op, &target); err != nil {
				t.Fatalf("ODR_INVARIANT_SCRIPT: %q: %v", f, err)
			}
			w.script = append(w.script, [2]int{op, target})
		}
		w.scripted, steps = true, len(w.script)
	}
	hook := w.deleting
	w.stuck, w.marked, w.failRoot, w.unmoved = map[string]bool{}, map[string]bool{}, w.root, map[string]bool{}
	w.noted, w.torn = map[string]bool{}, map[string]string{}
	fh, mh, sh := w.failHook, w.markHook, w.shuffle
	prev, workers := onDeleteCheckpoint.Swap(&hook), stopWorkers
	pf, pm, ps := quarantine.FailHook.Swap(&fh), failMark.Swap(&mh), deleteOrder.Swap(&sh)
	t.Cleanup(func() {
		onDeleteCheckpoint.Store(prev)
		stopWorkers = workers
		quarantine.FailHook.Store(pf)
		failMark.Store(pm)
		deleteOrder.Store(ps)
	})
	stopWorkers = 1 // a crash snapshot is one instant: the stop's moves run one at a time here
	w.h = newIdleHarness(t, w.root, invOptions)
	w.install(w.h)
	ctx := context.Background()
	for i := 0; i < steps && !t.Failed(); i++ {
		w.step(ctx)
		if w.crash == nil && !t.Failed() {
			w.checkLive() // the daemon as it serves: a local sandbox is at its newest checkpoint after every step
		}
		if w.crash != nil {
			c := w.crash
			w.crash, w.crashIn = nil, 0
			w.restart(c.root, c.m, "a crash inside the step")
		}
	}
	if !t.Failed() {
		w.restart(w.snapshot(), w.m.copy(), "the end of the history")
	}
}

func (w *world) install(h *idleHarness) {
	h.rt.pids = func() int {
		w.mu.Lock()
		w.pid++
		p := w.pid
		w.mu.Unlock()
		w.procs.set(p, uint64(p))
		return p
	}
	h.rt.point = w.point
	h.rt.onRecord = w.record
	h.m.o.MemoryLow = func() bool { return w.pressure }
	h.rt.onUndo = w.unrecord
}

// unrecord sees a move fail after its record reached the disk: its copy is marked scratch, never a checkpoint.
func (w *world) unrecord(b []byte) {
	var rec localRecord
	if json.Unmarshal(b, &rec) != nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.m.durable[rec.ID], rec.Gen)
	w.m.gen[rec.ID] = 0
	for g := range w.m.durable[rec.ID] {
		w.m.gen[rec.ID] = max(w.m.gen[rec.ID], g)
	}
}

func (w *world) failf(format string, a ...any) {
	w.t.Helper()
	if os.Getenv("ODR_INVARIANT_LOG") != "" {
		_ = filepath.WalkDir(w.root, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				if rec, ok := anyRecord(p); ok {
					rel, _ := filepath.Rel(w.root, p)
					w.t.Logf("on disk: %s -> %s gen %d", rel, rec.ID, rec.Gen)
				}
			}
			return nil
		})
	}
	w.t.Errorf("seed %d: %s\nhistory:\n  %s\nthe root at each restart:\n%s\nreplay its operations with ODR_INVARIANT_SCRIPT=%s",
		w.seed, fmt.Sprintf(format, a...), strings.Join(w.ops, "\n  "), strings.Join(w.trees, "\n"),
		strings.Join(w.replay(), ","))
}

// replay is the history's operations so far, with the step under way.
func (w *world) replay() []string {
	if w.op < 0 {
		return w.rec
	}
	return append(slices.Clip(w.rec), fmt.Sprintf("%d:%d", w.op, w.target))
}

func (w *world) log(format string, a ...any) { w.ops = append(w.ops, fmt.Sprintf(format, a...)) }

// point is a moment inside an operation where a crash may hit: an armed crash takes the root as it is now.
func (w *world) point() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pointLocked()
}

// pointLocked is point with w.mu held.
func (w *world) pointLocked() {
	if w.crashIn == 0 {
		return
	}
	w.crashIn--
	if w.crashIn == 0 && w.crash == nil {
		w.crash = &struct {
			root string
			m    invModel
		}{w.snapshot(), w.m.copy()}
	}
}

// record sees a sandbox's record reach the disk beside a new checkpoint.
func (w *world) record(b []byte) {
	var rec localRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		w.failf("a durable record does not parse: %v", err)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.m.pending[rec.ID] {
		w.failf("a checkpoint of sandbox %s was written from a VM whose wake did not finish (generation %d)", rec.ID, rec.Gen)
	}
	if w.m.durable[rec.ID] == nil {
		w.m.durable[rec.ID] = map[int64]int64{}
	}
	// A copy an operator removed, or whose record a step tore, is gone or unreadable: its generation may come again.
	if n, ok := w.m.durable[rec.ID][rec.Gen]; ok && n != rec.CheckpointN && !w.m.expiring[rec.ID] {
		w.failf("two checkpoints of sandbox %s share generation %d (times %d and %d)", rec.ID, rec.Gen, n, rec.CheckpointN)
	}
	w.m.durable[rec.ID][rec.Gen] = rec.CheckpointN
	if rec.Gen > w.m.gen[rec.ID] {
		w.m.gen[rec.ID] = rec.Gen
	}
}

// deleting checks each checkpoint delete against the model: only an owner-deleted sandbox's, or one a newer
// checkpoint supersedes.
func (w *world) deleting(dir string, why deleteReason) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if why == ownerDeleted || why == superseded || why == scratchOnly || why == movedAway {
		w.noted[dir] = true // a refused delete removes nothing, so it never accounts for a copy that went
		// By what the copy is, too: a restart may rename it first (a move's <id>.old put back under its name).
		if rec, ok := anyRecord(dir); ok {
			w.noted[fmt.Sprintf("%s gen %d at %d", rec.ID, rec.Gen, rec.CheckpointN)] = true
		}
	}
	if !strings.HasPrefix(dir, w.root+string(os.PathSeparator)) {
		return // an earlier daemon's root, left behind at its crash
	}
	if _, err := os.Lstat(dir); err != nil {
		return
	}
	switch why {
	case scratchOnly:
		if _, ok := anyRecord(dir); ok {
			w.failf("deleteScratch(%s) of a directory with a record", filepath.Base(dir))
		}
		return
	case movedAway:
		return // a stale copy below its epoch floor (deleteMoved checks that for itself)
	case movedRefused:
		if _, err := os.Lstat(dir); err != nil {
			w.failf("deleteMoved(%s) refused, yet the directory is gone", filepath.Base(dir))
		}
		return
	case supersedeRefused:
		// A superseded delete whose newer copy does not show it: nothing goes (deleteSuperseded).
		if _, err := os.Lstat(dir); err != nil {
			w.failf("deleteSuperseded(%s) refused, yet the directory is gone", filepath.Base(dir))
		}
		return
	case scratchRefused:
		// The refusal protects a copy with a record (one a failed quarantine move left in place): nothing goes.
		if _, err := os.Lstat(dir); err != nil {
			w.failf("deleteScratch(%s) refused, yet the directory is gone", filepath.Base(dir))
		}
		return
	}
	rec, ok := anyRecord(dir)
	if !ok {
		w.failf("deleteCheckpoint(%s) of a directory with no record", filepath.Base(dir))
		return
	}
	switch why {
	case ownerDeleted:
		if !w.m.deleted[rec.ID] && !w.m.deleting[rec.ID] && !w.m.expiring[rec.ID] {
			w.failf("deleteCheckpoint(%s, ownerDeleted) of sandbox %s, which its owner did not delete", filepath.Base(dir), rec.ID)
		}
		// A crash may hit partway through a delete: after its mark, before this copy goes.
		w.pointLocked()
	case superseded:
		if rec.Gen >= w.m.gen[rec.ID] {
			w.failf("deleteCheckpoint(%s, superseded) of sandbox %s at generation %d, and nothing newer is durable (newest %d)",
				filepath.Base(dir), rec.ID, rec.Gen, w.m.gen[rec.ID])
		}
	default:
		w.failf("deleteCheckpoint(%s) with reason %d", filepath.Base(dir), why)
	}
}

// anyRecord reads a checkpoint's record under any of its names.
func anyRecord(dir string) (localRecord, bool) {
	for _, f := range []string{recordName, retiredName, wakingName} {
		if rec, err := readRecordFile(dir, f); err == nil {
			return rec, true
		}
	}
	return localRecord{}, false
}

// live lists the served sandboxes with their state and clone.
func (w *world) live() []struct {
	id, state string
	c         *idleClone
} {
	var out []struct {
		id, state string
		c         *idleClone
	}
	for _, i := range w.h.m.List(me) {
		s, err := w.h.m.get(me, i.ID)
		if err != nil {
			continue
		}
		s.mu.Lock()
		c, _ := s.clone.(*idleClone)
		state := s.idle.state
		if state == "" {
			state = StateActive
		}
		if s.paused && state == StateActive {
			state = StateWarm // paused through the API: its VM holds still
		}
		s.mu.Unlock()
		if c == nil {
			continue
		}
		c.sid = i.ID
		out = append(out, struct {
			id, state string
			c         *idleClone
		}{i.ID, state, c})
	}
	return out
}

func (w *world) pick(ok func(state string) bool) (string, *idleClone, bool) {
	var ids []int
	l := w.live()
	for i, x := range l {
		if ok(x.state) {
			ids = append(ids, i)
		}
	}
	if len(ids) == 0 {
		return "", nil, false
	}
	if w.scripted {
		for _, i := range ids {
			if w.target >= 0 && w.target < len(w.created) && l[i].id == w.created[w.target] {
				return l[i].id, l[i].c, true
			}
		}
		w.log("(the script's sandbox %d is not in a state this step takes)", w.target)
		return "", nil, false
	}
	x := l[ids[w.rnd.Intn(len(ids))]]
	w.target = slices.Index(w.created, x.id)
	return x.id, x.c, true
}

func isLocal(s string) bool { return s == StateLocal }
func hasVM(s string) bool   { return s == StateActive || s == StateWarm }

// wake wakes a local sandbox through the API it answers to: Resume when it is paused, a call otherwise.
func (w *world) wake(ctx context.Context, id string) error {
	if err := w.h.m.Resume(ctx, me, id); err != ErrNotPaused {
		return err
	}
	done, _, err := w.h.m.Use(ctx, me, id)
	if err == nil {
		done()
	}
	return err
}

// settle waits for a VM's end to be handled (watchVM, armed at every create and wake): the sandbox is local again,
// or gone when it holds no checkpoint.
func (w *world) settle(id string) {
	for i := 0; i < 2500; i++ { // up to 5 s on a loaded machine: a snapshot must not race the rollback
		s, err := w.h.m.get(me, id)
		if err != nil {
			return
		}
		s.mu.Lock()
		done := s.gone || s.idle.state == StateLocal
		s.mu.Unlock()
		if done {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	if s, err := w.h.m.get(me, id); err == nil {
		s.mu.Lock()
		st, dir := s.idle.state, checkpointDirOf(s)
		s.mu.Unlock()
		w.failf("the end of the VM of %s was not handled in 5 s: state %q, checkpoint %q", id, st, filepath.Base(dir))
	}
}

func (w *world) step(ctx context.Context) {
	h := w.h
	op := 0
	w.target = -1
	if w.scripted {
		op, w.target = w.script[0][0], w.script[0][1]
		w.script = w.script[1:]
	} else {
		op = w.rnd.Intn(28)
	}
	w.op = op
	defer func() { w.rec, w.op = append(w.rec, fmt.Sprintf("%d:%d", op, w.target)), -1 }()
	switch op {
	case 26:
		// The host's clock steps back (an NTP step, a VM migration): nothing may be decided by it.
		back := time.Duration(1+w.rnd.Intn(3600)) * time.Second
		h.advance(-back)
		w.log("the clock steps back %s", back)
	case 27:
		// A running checkpoint that fails after its record is durable: its agent did not reconnect.
		id, c, ok := w.pick(func(s string) bool { return s == StateActive })
		if !ok {
			return
		}
		c.failLate.Store(true)
		_, err := h.m.Checkpoint(ctx, me, id)
		c.failLate.Store(false)
		w.log("checkpoint %s while it runs, failing after its record is durable: %v", id, err)
	case 25:
		// A record written in part (a torn write the disk kept): the copy is never served from it, and never lost.
		var names []string
		ents, _ := os.ReadDir(w.root)
		for _, e := range ents {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && exists(filepath.Join(w.root, e.Name(), recordName)) {
				names = append(names, e.Name())
			}
		}
		if len(names) == 0 {
			return
		}
		sort.Strings(names)
		if !w.scripted {
			w.target = w.rnd.Intn(len(names))
		}
		name := names[w.target%len(names)]
		p := filepath.Join(w.root, name, recordName)
		b, err := os.ReadFile(p)
		if err != nil || len(b) < 4 {
			return
		}
		if rec, ok := anyRecord(filepath.Join(w.root, name)); ok {
			w.mu.Lock()
			w.m.expiring[rec.ID] = true // its newest state is no longer readable: the rule keeps the copy, not the state
			w.mu.Unlock()
			w.torn[fmt.Sprintf("%x", sha256.Sum256(b[:len(b)/2]))] = rec.ID
		}
		_ = os.WriteFile(p, b[:len(b)/2], 0o640)
		w.log("the record of %s is torn", name)
	case 0, 1:
		if len(h.m.List(me)) >= 4 {
			return
		}
		c, err := h.m.Create(ctx, me, "t2", false)
		if err != nil {
			w.log("create: %v", err)
			return
		}
		w.created = append(w.created, c.ID)
		w.log("create %s", c.ID)
	case 2, 3:
		// Paused, then moved to local by the memory policy.
		id, _, ok := w.pick(hasVM)
		if !ok {
			return
		}
		err := h.m.Pause(ctx, me, id)
		h.advance(61 * time.Second)
		h.step()
		w.log("pause %s (%v) and step: %s", id, err, h.state(id))
	case 4, 5:
		id, _, ok := w.pick(isLocal)
		if !ok {
			return
		}
		w.log("wake %s: %v", id, w.wake(ctx, id))
	case 6:
		id, c, ok := w.pick(isLocal)
		if !ok {
			return
		}
		c.failRun.Store(true)
		err := w.wake(ctx, id)
		c.failRun.Store(false)
		w.log("wake %s whose resume fails: %v", id, err)
	case 7:
		id, c, ok := w.pick(isLocal)
		if !ok {
			return
		}
		c.runErr = fmt.Errorf("%w: a test", ErrWakeUncertain)
		err := w.wake(ctx, id)
		c.runErr = nil
		if errors.Is(err, ErrWakeUncertain) {
			w.mu.Lock()
			w.m.pending[id] = true
			w.mu.Unlock()
		}
		w.log("wake %s whose VMM will not stop: %v", id, err)
	case 8:
		id, c, ok := w.pick(isLocal)
		if !ok {
			return
		}
		c.runErr = ErrRanPausedAgain
		err := w.wake(ctx, id)
		c.runErr = nil
		w.log("wake %s that runs and loses its agent: %v", id, err)
	case 9:
		id, c, ok := w.pick(hasVM)
		if !ok {
			return
		}
		w.procs.drop(c.pid)
		c.kill()
		w.settle(id)
		w.mu.Lock()
		delete(w.m.pending, id) // its VMM ended
		w.mu.Unlock()
		w.log("the VM of %s dies: %s", id, h.state(id))
	case 10, 17:
		id, _, ok := w.pick(func(s string) bool { return s == StateActive })
		if !ok {
			return
		}
		_, err := h.m.Checkpoint(ctx, me, id)
		w.log("checkpoint %s while it runs: %v", id, err)
	case 18:
		// Its owner's checkpoint after a wake: newer than the one it woke from.
		id, _, ok := w.pick(isLocal)
		if !ok {
			return
		}
		err := w.wake(ctx, id)
		_, cerr := h.m.Checkpoint(ctx, me, id)
		w.log("wake %s (%v) and checkpoint it while it runs: %v", id, err, cerr)
	case 11:
		id, _, ok := w.pick(func(string) bool { return true })
		if !ok {
			return
		}
		w.mu.Lock()
		w.m.deleting[id] = true
		w.mu.Unlock()
		var err error
		if w.rnd.Intn(2) == 0 {
			err = h.m.Destroy(me, id)
			w.log("owner deletes %s: %v", id, err)
		} else {
			// What Stop does for a sandbox the controller names (it acts only with leases on).
			err = ErrNotFound
			if s, gerr := h.m.get(me, id); gerr == nil && h.m.takeAndEnd(s, endOwner) {
				err = nil
			}
			w.log("the controller stops %s by name: %v", id, err)
		}
		w.mu.Lock()
		delete(w.m.deleting, id)
		if err == nil { // only a delete that returned nil makes the sandbox deleted
			w.m.deleted[id] = true
			delete(w.m.pending, id)
		}
		w.mu.Unlock()
	case 12:
		id, _, ok := w.pick(func(string) bool { return true })
		if !ok {
			return
		}
		if err := h.m.Expire(me, id, h.m.clock().Add(-time.Second)); err != nil {
			w.log("the lifetime of %s cannot be set: %v", id, err)
			return
		}
		w.mu.Lock()
		w.m.expiring[id] = true // only once Expire returned nil
		w.mu.Unlock()
		h.m.expire()
		w.log("the lifetime of %s runs out: %s", id, h.state(id))
	case 13:
		id, _, ok := w.pick(func(string) bool { return true })
		if !ok {
			return
		}
		if s, err := h.m.get(me, id); err == nil {
			h.m.takeAndEnd(s, endNoLease)
		}
		w.log("the lease sweep drops %s", id)
	case 14:
		w.log("crash")
		w.restart(w.snapshot(), w.m.copy(), "a crash")
	case 15:
		w.mu.Lock()
		w.crashIn = 1 + w.rnd.Intn(6)
		w.log("a crash is armed %d points ahead", w.crashIn)
		w.mu.Unlock()
	case 19:
		// Memory pressure: the memory guard moves what it may to local.
		w.pressure = true
		h.m.relieve(ctx)
		h.advance(time.Second)
		h.step()
		w.pressure = false
		w.log("memory pressure")
	case 20:
		// A disk or a permission fails one step of a delete: its mark, its rename to a tombstone or its removal, once
		// or (rename, removal) for good on that path.
		ops := []string{"mark", "rename", "remove", "move", "disk"}
		// The script's target is the operation's index, plus 5 when it fails for good.
		if !w.scripted {
			w.target = w.rnd.Intn(len(ops))
		}
		op := ops[w.target%5]
		if op == "disk" {
			if w.badDir {
				op = "rename"
			}
			w.badDir = true
		}
		var good bool
		if w.scripted {
			good = (op == "rename" || op == "remove") && w.target >= 5
		} else if good = (op == "rename" || op == "remove") && w.rnd.Intn(2) == 0; good {
			w.target += 5
		}
		w.failMu.Lock()
		w.failOp, w.failGood = op, good
		w.failMu.Unlock()
		w.log("the next delete's %s fails (for good: %v)", op, good)
	case 21:
		// An operator removes a quarantined item; the delete mark of its sandbox goes with the last copy.
		items, _ := quarantine.List(w.root)
		if len(items) == 0 {
			return
		}
		it := items[w.rnd.Intn(len(items))]
		rec, ok := anyRecord(it.Path())
		w.mu.Lock()
		if ok && !w.m.deleted[rec.ID] && rec.Gen == w.m.gen[rec.ID] {
			w.m.expiring[rec.ID] = true // the operator removed its newest checkpoint: not the rule's to keep
		}
		w.mu.Unlock()
		err := RemoveQuarantined(it, "test")
		w.log("the operator removes quarantined %s (%s): %v", it.Name, rec.ID, err)
		if err == nil && ok && idMarkedDeleted(w.root, rec.ID) && !mayHoldCopy(w.root, rec.ID) {
			w.failf("the delete mark of %s stands after its last copy was removed", rec.ID)
		}
	case 22:
		// The controller replays a create under the ID of a sandbox whose delete mark stands.
		var ids []string
		w.mu.Lock()
		for id := range w.m.deleted {
			if idMarkedDeleted(w.root, id) {
				ids = append(ids, id)
			}
		}
		w.mu.Unlock()
		if len(ids) == 0 {
			return
		}
		sort.Strings(ids)
		id := ids[w.rnd.Intn(len(ids))]
		_, err := h.m.CreateAs(ctx, me, "t2", false, id)
		w.log("a replayed create under %s, still marked deleted: %v", id, err)
		if !errors.Is(err, ErrIDTaken) {
			w.failf("a create under %s, whose delete mark stands, was not refused: %v", id, err)
			if err == nil {
				_ = h.m.Destroy(me, id)
			}
		}
	case 23:
		// A move whose flush fails at one of its steps.
		id, c, ok := w.pick(hasVM)
		if !ok {
			return
		}
		c.mu2.Lock()
		c.failStep = 1 + w.rnd.Intn(6)
		step := c.failStep
		c.mu2.Unlock()
		err := h.m.Pause(ctx, me, id)
		h.advance(61 * time.Second)
		h.step()
		w.log("pause %s (%v) and a move whose flush fails at step %d: %s", id, err, step, h.state(id))
	case 24:
		// A stop whose moves stall past its budget: the daemon gives up on them and exits (systemd would kill it),
		// and the restart takes the root as they left it.
		w.log("planned stop with stalled moves")
		stall := make(chan struct{})
		h.rt.stall = stall
		// This daemon is done after the stop: its stalled worker reads these later, so they stay set.
		h.m.o.StopBudget, h.m.stopGrace, h.m.minMoveTime = 10*time.Millisecond, 10*time.Millisecond, 0
		t0 := time.Now()
		h.m.closeAll()
		// The snapshot is one instant: the stop's worker is held in the stalled move, or it finished.
		if time.Since(t0) >= 20*time.Millisecond {
			for i := 0; i < 500 && h.rt.stalled.Load() == 0; i++ {
				time.Sleep(time.Millisecond)
			}
		}
		w.restart(w.snapshot(), w.m.copy(), "a stop cut off at its deadline")
		close(stall) // the old daemon's moves run on, into its own root only
		h.m.mu.Lock()
		done := h.m.stopFinished
		h.m.mu.Unlock()
		<-done // before its root is cleaned up
	case 16:
		// A planned stop: warm and paused sandboxes go local, the rest end; the restart takes the same root.
		w.log("planned stop")
		h.m.closeAll()
		w.restart(w.snapshot(), w.m.copy(), "a planned stop")
	}
	if w.rnd.Intn(3) == 0 {
		w.h.advance(time.Duration(w.rnd.Intn(40)) * time.Second)
		w.h.step()
	}
}

// restart starts a daemon on root, as the crash or stop left it, and checks the rule.
func (w *world) restart(root string, m invModel, how string) {
	w.checkLive()
	m.pending = map[string]bool{} // the old daemon's VMMs are stopped by the restart or gone with it
	w.failMu.Lock()
	w.failRoot = root
	w.failMu.Unlock()
	// A delete a crash cut short: once its mark is on disk the restart finishes it; before, it never happened.
	for id := range m.deleting {
		if idMarkedDeleted(root, id) {
			m.deleted[id] = true
		}
	}
	m.deleting = map[string]bool{}
	// The old daemon's VMMs outlive it or not, at random (KillMode=mixed ends them; a host crash may not).
	w.procs.mu.Lock()
	for _, pid := range slices.Sorted(maps.Keys(w.procs.starts)) { // in order: the seed decides, not the map
		if w.rnd.Intn(2) == 0 {
			delete(w.procs.starts, pid)
		}
	}
	w.procs.mu.Unlock()
	w.mu.Lock()
	w.root, w.m = root, m
	w.mu.Unlock()
	now := w.h.m.clock()
	// The old daemon is gone: nothing it still holds reaches the new root or the model.
	w.h.rt.point, w.h.rt.onRecord = nil, nil
	h := newIdleHarness(w.t, root, invOptions)
	h.now = now
	w.install(h)
	w.h = h
	before, copies := tree(root), copiesUnder(root)
	served := h.m.Recover()
	// A copy with a record leaves only through a noted delete (deleteCheckpoint, deleteScratch) or into the
	// quarantine: never silently.
	after := copiesUnder(root)
	for key, paths := range copies {
		if _, kept := after[key]; kept {
			continue
		}
		w.mu.Lock()
		noted := w.noted[key] || slices.ContainsFunc(paths, func(p string) bool { return w.noted[p] })
		w.mu.Unlock()
		if !noted {
			w.failf("the restart removed %s (%v) without a delete through the rule", key, paths)
		}
	}
	w.log("restart after %s: %d served", how, served)
	w.trees = append(w.trees, fmt.Sprintf("  restart after %s (%d served), before:\n%s  after:\n%s", how, served, before,
		tree(root)))
	w.check()
	w.checkMarks()
}

// checkLive checks the daemon as it serves, before a restart clears what it holds: no sandbox is local with a pending
// wake (it would answer 503 until the restart), and each local one is at its newest checkpoint.
func (w *world) checkLive() {
	w.mu.Lock()
	m := w.m.copy()
	w.mu.Unlock()
	for _, i := range w.h.m.List(me) {
		s, err := w.h.m.get(me, i.ID)
		if err != nil {
			continue
		}
		s.mu.Lock()
		local, pending, gen, dir := s.idle.state == StateLocal, s.idle.wakePending, s.gen, checkpointDirOf(s)
		if c, ok := s.clone.(*idleClone); ok {
			c.mu2.Lock()
			dir = c.dir // what its next wake loads, as the runtime's local checkpoint (vmClone.local)
			c.mu2.Unlock()
		}
		s.mu.Unlock()
		// The checkpoint a local sandbox wakes from holds the generation it is served at: never an older one beside it.
		if rec, ok := anyRecord(dir); local && pending == "" && dir != "" && !m.expiring[i.ID] && (!ok || rec.Gen != gen) {
			w.failf("sandbox %s is local at generation %d, and the checkpoint it wakes from, %s, holds %d (read: %v)",
				i.ID, gen, filepath.Base(dir), rec.Gen, ok)
		}
		if local && pending != "" {
			w.failf("sandbox %s is local with its wake pending: it answers wake_pending until a restart", i.ID)
		}
		if local && !m.expiring[i.ID] && m.gen[i.ID] > 0 && gen != m.gen[i.ID] {
			w.failf("sandbox %s is local at generation %d, and its newest checkpoint is %d", i.ID, gen, m.gen[i.ID])
		}
	}
}

// check: every sandbox with a durable checkpoint that its owner did not delete is served at its newest checkpoint, or
// that checkpoint is in the quarantine; none its owner deleted is served.
func (w *world) check() {
	w.mu.Lock()
	m := w.m.copy()
	w.mu.Unlock()
	items, err := quarantine.List(w.root)
	if err != nil {
		w.failf("quarantine list: %v", err)
		return
	}
	held := map[string]map[int64]bool{}
	for _, it := range items {
		if rec, ok := anyRecord(it.Path()); ok {
			if held[rec.ID] == nil {
				held[rec.ID] = map[int64]bool{}
			}
			held[rec.ID][rec.Gen] = true
		}
	}
	for id, g := range m.gen {
		s, err := w.h.m.get(me, id)
		switch {
		case m.deleted[id]:
			if err == nil {
				w.failf("sandbox %s is served after its owner deleted it", id)
			}
		case m.expiring[id], g == 0: // set to expire, or no checkpoint was ever kept
		case err == nil:
			// What it is served from, by what that checkpoint's record says on disk.
			s.mu.Lock()
			dir := checkpointDirOf(s)
			s.mu.Unlock()
			rec, ok := anyRecord(dir)
			if !ok || rec.ID != id || rec.Gen != g || rec.CheckpointN != m.durable[id][g] {
				w.failf("sandbox %s is served from %s (%+v, read %v), and its newest checkpoint is generation %d of %d",
					id, filepath.Base(dir), rec, ok, g, m.durable[id][g])
			}
		case !held[id][g] && !w.leftInPlace(id, g):
			w.failf("sandbox %s is neither served nor in the quarantine at its newest checkpoint (generation %d)", id, g)
		}
	}
}

// snapshot copies the root as a crash at this moment leaves it. A crash stops every writer at one instant; a copy
// made file by file while a writer runs could pair a directory listed before a write with a record read after it,
// which no crash leaves. So the root is read until two reads in a row match, name for name and byte for byte: nothing
// changed between them, and the copy is the root as it stood at one instant.
func (w *world) snapshot() string {
	for try := 0; try < 100; try++ {
		a, aerr := readRoot(w.root)
		b, berr := readRoot(w.root)
		if aerr != nil || berr != nil || !slices.EqualFunc(a, b, func(x, y rootEntry) bool {
			return x.rel == y.rel && x.dir == y.dir && string(x.data) == string(y.data)
		}) {
			time.Sleep(time.Millisecond)
			continue
		}
		dst := w.t.TempDir()
		for _, e := range a {
			to := filepath.Join(dst, e.rel)
			var err error
			if e.dir {
				err = os.MkdirAll(to, 0o750)
			} else {
				err = os.WriteFile(to, e.data, 0o640)
			}
			if err != nil {
				w.failf("the crash snapshot: %v", err)
			}
		}
		return dst
	}
	w.failf("the root did not hold still for a crash snapshot in 100 tries")
	return w.t.TempDir()
}

// rootEntry is one directory or file under a root, as readRoot read it.
type rootEntry struct {
	rel  string
	dir  bool
	data []byte
}

// readRoot reads every directory and file under a root, in lexical order (the daemon's lock aside).
func readRoot(root string) ([]rootEntry, error) {
	var out []rootEntry
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		switch {
		case rel == ".", d.Name() == ".daemon.lock":
			return nil
		case d.IsDir():
			out = append(out, rootEntry{rel: rel, dir: true})
			return nil
		}
		b, err := os.ReadFile(p)
		out = append(out, rootEntry{rel: rel, data: b})
		return err
	})
	return out, err
}

// tree lists a root for a failure's report: each directory, each file with its size, and each record's sandbox,
// generation and checkpoint number.
func tree(root string) string {
	entries, err := readRoot(root)
	var b strings.Builder
	for _, e := range entries {
		if e.dir {
			fmt.Fprintf(&b, "    %s/\n", e.rel)
			continue
		}
		fmt.Fprintf(&b, "    %s %dB", e.rel, len(e.data))
		if n := filepath.Base(e.rel); n == recordName || n == retiredName || n == wakingName {
			var rec localRecord
			if json.Unmarshal(e.data, &rec) == nil {
				fmt.Fprintf(&b, " id=%s gen=%d n=%d", rec.ID, rec.Gen, rec.CheckpointN)
			}
		}
		b.WriteString("\n")
	}
	if err != nil {
		fmt.Fprintf(&b, "    (read: %v)\n", err)
	}
	return b.String()
}

// copiesUnder lists every directory under the root and in its quarantine by what its record says about itself
// (sandbox, generation, checkpoint number), or by its record's bytes when that cannot be read.
func copiesUnder(root string) map[string][]string {
	out := map[string][]string{}
	var dirs []string
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		switch {
		case !e.IsDir():
		case e.Name() == quarantine.Folder:
			items, _ := os.ReadDir(filepath.Join(root, e.Name()))
			for _, it := range items {
				dirs = append(dirs, filepath.Join(root, e.Name(), it.Name()))
			}
		case strings.HasPrefix(e.Name(), "."):
		default:
			dirs = append(dirs, filepath.Join(root, e.Name()))
		}
	}
	for _, d := range dirs {
		if strings.HasSuffix(d, quarantine.Tombstone) {
			continue
		}
		if rec, ok := anyRecord(d); ok {
			key := fmt.Sprintf("%s gen %d at %d", rec.ID, rec.Gen, rec.CheckpointN)
			out[key] = append(out[key], d)
		} else if b, err := os.ReadFile(filepath.Join(d, recordName)); err == nil {
			key := fmt.Sprintf("unreadable %x", sha256.Sum256(b)) // its bytes go with it into the quarantine
			out[key] = append(out[key], d)
		}
	}
	return out
}

// tornCopy reports whether a copy of the sandbox whose record a step tore remains under the root or in its
// quarantine.
func (w *world) tornCopy(id string) bool {
	for key := range copiesUnder(w.root) {
		if h, ok := strings.CutPrefix(key, "unreadable "); ok && w.torn[h] == id {
			return true
		}
	}
	return false
}
