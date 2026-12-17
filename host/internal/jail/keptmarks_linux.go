package jail

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/blink-new/blinkvm/host/internal/durable"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

// An owner's delete of a kept checkpoint is marked before anything goes (DeleteKept): one empty file per deleted keep
// in <local root>/.deleted, d<gid>~<entry>, flushed. Entries are never reused (NewKeptEntry), so a mark covers that
// one keep and never a later one. While it stands, a restart never adopts a copy whose record names that keep
// (wherever it is, a quarantined item's restore included); it finishes the delete instead. The mark goes only when no
// folder under the local root or its quarantine holds a copy of that keep, and every place that could hold one could
// be read: a copy that cannot be read keeps its mark (issue 418, as the sandbox layer has it).

// DeletedMarks is the folder under the local root that holds the marks of owners' deletes.
const DeletedMarks = ".deleted"

func markName(gid int, entry string) string { return "d" + strconv.Itoa(gid) + "~" + entry }

// markDeleted records, flushed, that the owner of domain gid deleted its kept checkpoint entry.
func markDeleted(localRoot string, gid int, entry string) error {
	if entry == "" || strings.HasPrefix(entry, ".") || strings.ContainsAny(entry, `/\`) {
		return fmt.Errorf("kept checkpoint %q cannot be marked deleted", entry)
	}
	if err := keptFailed("mark", entry); err != nil {
		return err
	}
	dir := filepath.Join(localRoot, DeletedMarks)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := durable.SyncDir(localRoot); err != nil {
		return err
	}
	if err := durable.WriteSynced(filepath.Join(dir, markName(gid, entry)), nil); err != nil {
		return err
	}
	return durable.SyncDir(dir)
}

// MarkedDeleted reports whether the owner of domain gid deleted its kept checkpoint entry (its mark stands).
func MarkedDeleted(localRoot string, gid int, entry string) bool {
	_, err := os.Lstat(filepath.Join(localRoot, DeletedMarks, markName(gid, entry)))
	return err == nil
}

// DeletedMark is one owner's delete still marked.
type DeletedMark struct {
	GID   int
	Entry string
}

// Marks lists the deletes still marked under the local root.
func Marks(localRoot string) []DeletedMark {
	ents, _ := os.ReadDir(filepath.Join(localRoot, DeletedMarks))
	var out []DeletedMark
	for _, e := range ents {
		d, entry, ok := strings.Cut(e.Name(), "~")
		gid, err := strconv.Atoi(strings.TrimPrefix(d, "d"))
		if ok && err == nil && strings.HasPrefix(d, "d") && entry != "" {
			out = append(out, DeletedMark{GID: gid, Entry: entry})
		}
	}
	return out
}

// DropMarkIfUnused is the one way a mark goes: only when no copy of the checkpoint could remain.
func DropMarkIfUnused(localRoot string, gid int, entry string) {
	if !MarkedDeleted(localRoot, gid, entry) || mayHoldCopy(localRoot, gid, entry) {
		return
	}
	_ = os.Remove(filepath.Join(localRoot, DeletedMarks, markName(gid, entry)))
	_ = durable.SyncDir(filepath.Join(localRoot, DeletedMarks))
}

// mayHoldCopy reports whether any domain folder or quarantined item under the local root may hold a copy of keep
// (gid, entry): a record naming it, a record under its name that cannot be read, a folder of its name without a
// readable record, a quarantined item it was, or a folder that cannot be read.
func mayHoldCopy(localRoot string, gid int, entry string) bool {
	top, err := os.ReadDir(localRoot)
	if err != nil {
		return true
	}
	for _, d := range top {
		name := d.Name()
		if name == DeletedMarks || !d.IsDir() {
			continue
		}
		if name == quarantine.Folder {
			items, err := os.ReadDir(filepath.Join(localRoot, name))
			if err != nil {
				return true
			}
			for _, it := range items {
				if !it.IsDir() || strings.HasSuffix(it.Name(), quarantine.Tombstone) {
					continue
				}
				dir := filepath.Join(localRoot, name, it.Name())
				// An item set aside without a readable record is known by the name it had.
				var meta struct {
					Name string `json:"name"`
				}
				b, err := os.ReadFile(filepath.Join(dir, quarantine.Meta))
				if err == nil {
					err = json.Unmarshal(b, &meta)
				}
				was := "d" + strconv.Itoa(gid) + "/" + entry
				if err != nil || meta.Name == was || meta.Name == was+RecordSuffix || treeNames(dir, gid, entry, 3) {
					return true
				}
			}
			continue
		}
		if treeNames(filepath.Join(localRoot, name), gid, entry, 1) {
			return true
		}
	}
	return false
}

// treeNames looks through dir, down to depth levels, for a record that names (gid, entry), a record under entry's name
// (or the name a quarantine carries it by) that cannot be read, or a folder called entry (or its tombstone) with no
// readable record beside it.
func treeNames(dir string, gid int, entry string, depth int) bool {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	records := map[string]bool{}
	carried := markName(gid, entry) // the name quarantine.Move carries d<gid>/<entry>.json by
	for _, e := range ents {
		if base, ok := strings.CutSuffix(e.Name(), RecordSuffix); ok && e.Name() != quarantine.Meta {
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			var r KeptRecord
			if err == nil {
				r, err = ParseKeptRecord(b)
			}
			if err != nil {
				if base == entry || base == carried {
					return true // a copy that cannot be read keeps its mark
				}
				continue
			}
			if r.GID == gid && r.Entry() == entry {
				return true
			}
			records[base] = true
		}
	}
	for _, e := range ents {
		n := strings.TrimSuffix(e.Name(), quarantine.Tombstone)
		if e.IsDir() && n == entry && !records[n] {
			return true
		}
		if e.IsDir() && depth > 1 && treeNames(filepath.Join(dir, e.Name()), gid, entry, depth-1) {
			return true
		}
	}
	return false
}
