package sbx

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

// The rule for a sandbox's checkpoints (issue 418): a checkpoint directory is deleted only
// through deleteCheckpoint, for exactly one of two reasons; every other path (a stop, a crash, a failed or uncertain
// wake, a rollback, a VM's death, the restart scan) may at most end a VM.
//
// A directory under the local root is one of:
//   - a checkpoint: <id> with a record (recordName), or one whose record a wake set aside (wakingName) or retired
//     after its VM ran (retiredName). It is the sandbox's newest whole state until a newer checkpoint supersedes it;
//   - scratch (scratchName): a running VM's memory that was never a whole checkpoint of record, a running
//     checkpoint or the copy a failed move kept. It is deleted with its VM, or at the next start;
//   - a copy of a sandbox its owner deleted: its ID is marked first (deletedIDs), and every directory whose record
//     names that ID is deleted, then and at every start, whatever the directory is called (an older daemon's per-
//     directory mark, deletedName, is still honoured).

// deleteReason is why a checkpoint directory may go.
type deleteReason int

const (
	// ownerDeleted: the sandbox's owner deleted it (through the API, the controller's Stop, its lifetime, or the
	// controller no longer listing it).
	ownerDeleted deleteReason = iota + 1
	// superseded: a newer checkpoint of the same sandbox is durable, and its record names the sandbox.
	superseded
	// scratchOnly is what deleteScratch reports to onDeleteCheckpoint: a directory marked scratch with no record.
	scratchOnly
	// scratchRefused is what deleteScratch reports when it refuses: no marker, or a record beside it.
	scratchRefused
	// supersedeRefused: a superseded delete refused, because the copy said to be newer is not (deleteSuperseded).
	supersedeRefused
	// movedAway: a stale copy of a sandbox another host now serves, below its epoch floor (deleteMoved); movedRefused:
	// such a delete refused, because the copy does not show itself stale.
	movedAway
	movedRefused
)

const (
	// scratchName marks a directory that is only a running VM's memory, never a checkpoint of record.
	scratchName = "scratch"
	// deletedName marks a checkpoint its owner deleted, flushed before the delete is answered.
	deletedName = recordName + ".deleted"
)

// onDeleteCheckpoint, set only by tests, sees every checkpoint delete with its reason, and every scratch delete and
// refusal.
// It is read atomically: a test's daemon left behind may still delete while the next test sets its own.
var onDeleteCheckpoint atomic.Pointer[func(dir string, why deleteReason)]

func noteDelete(dir string, why deleteReason) {
	if f := onDeleteCheckpoint.Load(); f != nil {
		(*f)(dir, why)
	}
}

// errNoReason refuses a checkpoint delete without one of the two reasons.
var errNoReason = errors.New("a checkpoint is deleted only when its owner deleted the sandbox or a newer one supersedes it")

// deleteCheckpoint deletes a checkpoint directory because its owner deleted the sandbox (ownerDeleted). A checkpoint a
// newer one supersedes goes through deleteSuperseded, which checks that claim for itself; any other reason is refused.
func deleteCheckpoint(dir string, why deleteReason) error {
	if why != ownerDeleted {
		if dir != "" {
			noteDelete(dir, why)
		}
		return fmt.Errorf("%s: %w", dir, errNoReason)
	}
	return removeCheckpoint(dir, why)
}

// errNotSuperseded refuses a superseded delete whose newer copy does not show it: both records must read, name the
// same sandbox, and the newer one must be newer.
var errNotSuperseded = errors.New("not superseded: the copy said to be newer does not hold a newer record of the same sandbox")

// recordNewer reports whether a is strictly newer than b, comparing epoch first, then generation, then checkpoint time.
func recordNewer(a, b localRecord) bool {
	ae, be := epochOf(a.Epoch), epochOf(b.Epoch)
	if ae != be {
		return ae > be
	}
	if a.Gen != b.Gen {
		return a.Gen > b.Gen
	}
	return a.CheckpointN > b.CheckpointN
}

// deleteSuperseded deletes dir because by, a durable checkpoint of the same sandbox, is newer (issue 495). It checks
// that for itself: both directories hold a readable record under any of its names, the two name the same sandbox,
// by is not scratch-marked, and by's is newer (by epoch, then generation, then checkpoint time). Otherwise it refuses
// and dir stays.
func deleteSuperseded(dir, by string) error {
	if dir == "" {
		return nil
	}
	old, okOld := readAnyRecord(dir)
	cur, okCur := readAnyRecord(by)
	// A scratch-marked copy is only a VM's memory, whatever record a crash left in it: it supersedes nothing.
	if !okOld || !okCur || exists(filepath.Join(by, scratchName)) || old.ID != cur.ID || !recordNewer(cur, old) {
		noteDelete(dir, supersedeRefused)
		return fmt.Errorf("%s by %s: %w", dir, by, errNotSuperseded)
	}
	return removeCheckpoint(dir, superseded)
}

// readAnyRecord reads a checkpoint's record under any of its names: the one it is served by, the one a wake retired,
// or a pending wake's.
func readAnyRecord(dir string) (localRecord, bool) {
	for _, f := range []string{recordName, retiredName, wakingName} {
		if rec, err := readRecordFile(dir, f); err == nil {
			return rec, true
		}
	}
	return localRecord{}, false
}

// removeCheckpoint is the one way a checkpoint directory is deleted (through a tombstone, quarantine.Delete), for a
// reason deleteCheckpoint or deleteSuperseded has checked.
func removeCheckpoint(dir string, why deleteReason) error {
	if dir == "" {
		return nil
	}
	noteDelete(dir, why)
	return quarantine.Delete(dir)
}

// errNotScratch refuses a scratch delete of a directory without the marker, or with a record beside it.
var errNotScratch = errors.New("not scratch: a directory is deleted as scratch only with the marker written at its creation and no record")

// deleteScratch deletes a scratch directory: a running VM's memory, never a checkpoint of record. It checks for
// itself: the directory holds the scratch marker and none of the record's names, or it refuses. A directory that is
// already gone is nothing to delete.
func deleteScratch(dir string) error {
	if dir == "" {
		return nil
	}
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	ok := exists(filepath.Join(dir, scratchName))
	for _, f := range []string{recordName, retiredName, wakingName} {
		ok = ok && !exists(filepath.Join(dir, f))
	}
	if !ok {
		noteDelete(dir, scratchRefused)
		return fmt.Errorf("%s: %w", dir, errNotScratch)
	}
	noteDelete(dir, scratchOnly)
	return quarantine.Delete(dir)
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// markScratch marks a directory as only a running VM's memory (a restart deletes it, never serves it), flushed,
// then drops its records.
func markScratch(dir string) error {
	if err := writeSynced(filepath.Join(dir, scratchName), nil); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dir, recordName))
	_ = os.Remove(filepath.Join(dir, "local.json"))
	return syncDir(dir)
}

// deletedIDs is the folder under the local root that holds one empty file per sandbox ID its owner deleted: the one
// durable mark of an owner's delete, written before anything goes. While it stands, no directory whose record names
// that ID is ever served: an owner's delete and every restart delete them all, found by reading their records, never
// from a list of names or suffixes.
const deletedIDs = ".deleted"

// markIDDeleted records, flushed, that a sandbox's owner deleted it.
func markIDDeleted(root, id string) error {
	if id == "" || strings.ContainsAny(id, `/\`) || strings.HasPrefix(id, ".") {
		return fmt.Errorf("sandbox id %q cannot be marked deleted", id)
	}
	if f := failMark.Load(); f != nil {
		if err := (*f)(id); err != nil {
			return err
		}
	}
	dir := filepath.Join(root, deletedIDs)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if err := syncDir(root); err != nil {
		return err
	}
	if err := writeSynced(filepath.Join(dir, id), nil); err != nil {
		return err
	}
	return syncDir(dir)
}

// idsDeleted are the sandbox IDs marked deleted under the local root.
func idsDeleted(root string) map[string]bool {
	ents, _ := os.ReadDir(filepath.Join(root, deletedIDs))
	out := map[string]bool{}
	for _, e := range ents {
		if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			out[e.Name()] = true
		}
	}
	return out
}

// idMarkedDeleted reports whether the sandbox ID's owner deleted it (its mark stands).
func idMarkedDeleted(root, id string) bool {
	if id == "" || strings.ContainsAny(id, `/\`) || strings.HasPrefix(id, ".") {
		return false
	}
	_, err := os.Lstat(filepath.Join(root, deletedIDs, id))
	return err == nil
}

// failMark, set only by tests, can fail the writing of a delete mark.
var failMark atomic.Pointer[func(id string) error]

// dropMarkIfUnused is the one way a delete mark goes. It lists every directory under the root, whatever its name
// (tombstones and the quarantine's items included), and drops the ID's mark only when none holds a record naming the
// ID. A directory or a record it cannot read could be a copy, so the mark stays.
func dropMarkIfUnused(root, id string) {
	if !idMarkedDeleted(root, id) || mayHoldCopy(root, id) {
		return
	}
	// The ID stays taken once the mark goes: it is in the spent file, flushed, first (a host crash could otherwise lose
	// both, and a replayed create would rebuild the deleted ID as an empty sandbox).
	if err := keepSpentDurable(root, id); err != nil {
		log.Printf("error: sandbox %s: its delete mark stays (its ID could not be kept as taken: %v)", id, err)
		return
	}
	_ = os.Remove(filepath.Join(root, deletedIDs, id))
}

// mayHoldCopy reports whether any directory under the root, or any quarantined item, holds a record naming the ID,
// or cannot be read well enough to tell.
func mayHoldCopy(root, id string) bool {
	ents, err := os.ReadDir(root)
	if err != nil {
		return true
	}
	var dirs []string
	for _, e := range ents {
		name := e.Name()
		switch {
		case !e.IsDir() || name == deletedIDs:
		case name == quarantine.Folder:
			items, err := os.ReadDir(filepath.Join(root, name))
			if err != nil {
				return true
			}
			for _, it := range items {
				if it.IsDir() {
					dirs = append(dirs, filepath.Join(root, name, it.Name()))
				}
			}
		case strings.HasPrefix(name, "."):
		default:
			dirs = append(dirs, filepath.Join(root, name))
		}
	}
	for _, d := range dirs {
		if names, unknown := recordNames(d, id); names || unknown {
			return true
		}
	}
	return false
}

// recordNames reports whether a directory's record, under any of its names, names the ID, or whether it cannot be
// told (the directory or a record unreadable, or a record torn).
func recordNames(dir, id string) (names, unknown bool) {
	if _, err := os.ReadDir(dir); err != nil {
		return false, true
	}
	for _, f := range []string{recordName, retiredName, wakingName} {
		if _, err := os.Lstat(filepath.Join(dir, f)); errors.Is(err, os.ErrNotExist) {
			continue
		}
		rec, err := readRecordFile(dir, f)
		if err != nil {
			unknown = true
			continue
		}
		if rec.ID == id {
			return true, false
		}
	}
	return false, unknown
}

// quarantineNaming reports whether a quarantined item under the root holds a record that names the sandbox ID.
func quarantineNaming(root, id string) bool {
	ents, _ := os.ReadDir(filepath.Join(root, quarantine.Folder))
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		if rec, ok := anyRecordOf(filepath.Join(root, quarantine.Folder, e.Name())); ok && rec.ID == id {
			return true
		}
	}
	return false
}

// CheckpointID is the sandbox ID a checkpoint directory's record names, under any of its names ("" for none).
func CheckpointID(dir string) string {
	if rec, ok := anyRecordOf(dir); ok {
		return rec.ID
	}
	return ""
}

// RemoveQuarantined removes a quarantined item for good (odr-hostd quarantine remove), and drops its sandbox's delete
// mark when that was the last copy.
func RemoveQuarantined(it quarantine.Item, by string) error {
	id := CheckpointID(it.Path())
	if err := quarantine.Remove(it, by); err != nil {
		return err
	}
	if id != "" {
		dropMarkIfUnused(it.Root, id)
	}
	return nil
}

// deleteOrder, set only by tests, orders the copies a delete goes through.
var deleteOrder atomic.Pointer[func([]string)]

func ordered(dirs []string) []string {
	if f := deleteOrder.Load(); f != nil {
		(*f)(dirs)
	}
	return dirs
}

// dirsNaming are the directories directly under the local root whose record, under any of its names, names the
// sandbox ID: every copy of that sandbox, whatever its directory is called. A torn record names nothing.
func dirsNaming(root, id string) []string {
	ents, _ := os.ReadDir(root)
	var out []string
	for _, e := range ents {
		name := e.Name()
		if !e.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, quarantine.Tombstone) {
			continue
		}
		dir := filepath.Join(root, name)
		if rec, ok := anyRecordOf(dir); ok && rec.ID == id {
			out = append(out, dir)
		}
	}
	return out
}

// copyIndex answers, for one start, "is there a newer copy of this sandbox anywhere under the root?" It lists every
// directory under the root, whatever its name (a move's, a running checkpoint's, a tombstone, the quarantine's items),
// and reads each one's record under any of its names.
type copyIndex struct {
	recs []copyRec
	// unreadable are the checkpoint names of directories, or records, that cannot be read: possibly newer copies.
	unreadable map[string]string
}

type copyRec struct {
	dir string
	rec localRecord
	// deleted: the directory carried its owner's delete marker (deletedName) when it was indexed.
	deleted bool
}

// indexCopies reads every directory under the root once.
func indexCopies(root string) *copyIndex {
	idx := &copyIndex{unreadable: map[string]string{}}
	add := func(dir, base string) {
		if _, err := os.ReadDir(dir); err != nil {
			idx.unreadable[base] = dir
			return
		}
		if exists(filepath.Join(dir, scratchName)) {
			return // only a VM's memory, whatever record a crash left in it (markScratch flushes the marker first)
		}
		for _, f := range []string{recordName, retiredName, wakingName} {
			if _, err := os.Lstat(filepath.Join(dir, f)); errors.Is(err, os.ErrNotExist) {
				continue
			}
			rec, err := readRecordFile(dir, f)
			if err != nil {
				idx.unreadable[base] = dir
				continue
			}
			idx.recs = append(idx.recs, copyRec{dir, rec, exists(filepath.Join(dir, deletedName))})
		}
	}
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		name := e.Name()
		switch {
		case !e.IsDir() || name == deletedIDs:
		case name == quarantine.Folder:
			items, _ := os.ReadDir(filepath.Join(root, name))
			for _, it := range items {
				if it.IsDir() {
					add(filepath.Join(root, name, it.Name()), copyBase(quarantineItemName(it.Name())))
				}
			}
		case strings.HasPrefix(name, "."):
		default:
			add(filepath.Join(root, name), copyBase(name))
		}
	}
	return idx
}

// holds reports whether any copy under the root or in its quarantine records the sandbox, or one under its checkpoint
// directory name (or sandbox ID, for older live markers without checkpointName) cannot be read.
func (idx *copyIndex) holds(id, checkpointName string) bool {
	for _, c := range idx.recs {
		if c.rec.ID == id {
			return true
		}
	}
	// Only a copy that cannot be read under the sandbox's own name: one torn record elsewhere says nothing about it.
	if checkpointName != "" {
		if _, ok := idx.unreadable[copyBase(checkpointName)]; ok {
			return true
		}
	}
	_, ok := idx.unreadable[id]
	return ok
}

// highestGen is the highest generation any copy of the sandbox under the root or in its quarantine records: a restart
// starts handing out generations above it (genHigh).
func (idx *copyIndex) highestGen(id string) int64 {
	var g int64
	for _, c := range idx.recs {
		if c.rec.ID == id {
			g = max(g, c.rec.Gen)
		}
	}
	return g
}

// newer reports a copy of rec's sandbox, other than dir, that is newer by its epoch, generation and checkpoint time, or
// a copy under dir's checkpoint name that cannot be read (it could be newer). Only when it says no may dir be served.
func (idx *copyIndex) newer(dir string, rec localRecord) (string, bool) {
	for _, c := range idx.recs {
		if c.dir == dir || c.rec.ID != rec.ID {
			continue
		}
		if recordNewer(c.rec, rec) {
			return c.dir, true
		}
	}
	if u, ok := idx.unreadable[copyBase(filepath.Base(dir))]; ok && u != dir {
		return u, true
	}
	return "", false
}

// copyBase is the checkpoint name a directory under the root belongs to, whatever it became: a move's copy, a
// running checkpoint or a tombstone.
func copyBase(name string) string {
	return checkpointNameOf(strings.TrimSuffix(name, quarantine.Tombstone))
}

// quarantineItemName is the name a quarantined item had under the root (its folder is <name>-<unix seconds>).
func quarantineItemName(item string) string {
	if i := strings.LastIndex(item, "-"); i > 0 {
		if _, err := strconv.ParseInt(item[i+1:], 10, 64); err == nil {
			return item[:i]
		}
	}
	return item
}
