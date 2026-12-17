package jail

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/durable"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

// A jailed VM's checkpoint kept after the VM ends lives in its trust domain's folder, <local root>/d<gid>/<entry>,
// beside its record <entry>.json. Each decision about one is made in one place (issue 418's rules, as the sandbox
// layer has them):
//   - its name: NewKeptEntry gives every keep an entry of its own, so no two keeps share a folder, a record or a
//     delete mark, and a keep never replaces a record (MoveKept refuses an entry that exists);
//   - its delete: DeleteKept, for the owner's delete, a restart that finishes one, and the operator's remove;
//   - what a restart does with it: PlanKept, from what it reads, apart from the calls that need root.

// KeptRecord is the daemon's record of a kept checkpoint, beside it in its domain's folder.
type KeptRecord struct {
	GID int `json:"gid"`
	// Team is the team that kept it: it is served only while the owner map gives domain GID to that team, so a map
	// restored from an older copy never hands one team's checkpoint to another. A record without one is never served.
	Team   string `json:"team,omitempty"`
	VM     string `json:"vm"`
	Name   string `json:"name"`
	VCPUs  int    `json:"vcpus"`
	MemMiB int    `json:"memMiB"`
	// Key is the entry the keep made (NewKeptEntry); a record from before it has none and is named <vm>-<name>.
	Key string `json:"key,omitempty"`
	// Gen orders the keeps of one VM's checkpoint name: a restart serves only the newest one (PlanKept).
	Gen int64 `json:"gen,omitempty"`
	// From is where the checkpoint was in its jail and Ino its folder's inode there, so a keep a crash interrupted is
	// finished only with that very folder (FinishKeep).
	From string `json:"from"`
	Ino  uint64 `json:"ino,omitempty"`
	// AllBlocks says the checkpoint books every block its files hold, shared or not (an import of a fetched checkpoint,
	// ImportKept, whose blocks are shared with the store's own copy): a restart adopts it the same way.
	AllBlocks bool `json:"allBlocks,omitempty"`
}

// Entry is the folder name the record belongs to.
func (r KeptRecord) Entry() string {
	if r.Key != "" {
		return r.Key
	}
	return r.VM + "-" + r.Name
}

// lineage is what one VM's checkpoint of one name is, across its keeps.
func (r KeptRecord) lineage() string { return strconv.Itoa(r.GID) + "/" + r.VM + "/" + r.Name }

// lineageHash is the part of a keep's entry that names its lineage (8 hex digits), so an entry whose record cannot be
// read still says which VM's checkpoint it is a keep of. Two lineages that share a hash only make a restart set aside
// more than it must (an older keep of one behind an unreadable newer one of the other), never serve an older keep.
func lineageHash(gid int, vm, name string) string {
	h := sha256.Sum256([]byte(strconv.Itoa(gid) + "/" + vm + "/" + name))
	return hex.EncodeToString(h[:4])
}

// EntryLineage is the lineage part of a keep's entry ("" for an entry NewKeptEntry did not give).
func EntryLineage(entry string) string {
	if !IsKeptEntry(entry) {
		return ""
	}
	return entry[1:9]
}

// EntryGen is the generation a keep's entry carries (0 for an entry NewKeptEntry did not give), so a keep whose record
// is torn or gone still says how new it is.
func EntryGen(entry string) int64 {
	if !IsKeptEntry(entry) {
		return 0
	}
	g, err := strconv.ParseUint(entry[9:25], 16, 63)
	if err != nil {
		return 0
	}
	return int64(g)
}

// Valid reports why a record cannot be served from domain gid's folder as entry ("" when it can).
func (r KeptRecord) Valid(gid int, entry string) string {
	switch {
	case r.GID != gid:
		return fmt.Sprintf("the record names trust domain %d, not %d", r.GID, gid)
	case r.Team == "":
		// No record from before teams were written is served: nothing could tell whose it is after a map is restored.
		return "the record names no team"
	case !ServableName(r.VM) || !ServableName(r.Name):
		return "the record names a VM or checkpoint name no served checkpoint can have"
	case r.Entry() != entry:
		return "the record names another entry"
	case r.Key != "" && (!IsKeptEntry(r.Key) || EntryLineage(r.Key) != lineageHash(r.GID, r.VM, r.Name) ||
		EntryGen(r.Key) != r.Gen):
		return "the record's key is not the one its keep of this VM's checkpoint was given"
	case r.VCPUs <= 0 || r.MemMiB <= 0:
		return "the record names no VM size"
	}
	return ""
}

// ParseKeptRecord reads a record.
func ParseKeptRecord(b []byte) (KeptRecord, error) {
	var r KeptRecord
	err := json.Unmarshal(b, &r)
	return r, err
}

// ServableName reports whether s can name a served checkpoint or the VM it came from: 1 to 128 of A-Z, a-z, 0-9, '_'
// and '-'. No tombstone (".deleting"), record (".json"), temporary or hidden name is one. The one rule for names:
// a checkpoint is refused at its making (NewCheckpoint) and its keep (Keep) under the same rule a restart adopts by.
func ServableName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// NewKeptEntry is the entry of a keep of domain gid's VM vm's checkpoint name at generation gen: "k", 8 hex digits of
// its lineage, 16 of its generation and 8 random ones, never another keep's (the generation alone is never repeated on
// a host; the random part keeps two hosts' keeps apart).
func NewKeptEntry(gid int, vm, name string, gen int64) string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // the kernel's random source does not fail
	}
	return fmt.Sprintf("k%s%016x%s", lineageHash(gid, vm, name), uint64(gen), hex.EncodeToString(b[:]))
}

// IsKeptEntry reports whether name is an entry NewKeptEntry gives.
func IsKeptEntry(name string) bool {
	if len(name) != 33 || name[0] != 'k' {
		return false
	}
	_, err := hex.DecodeString(name[1:])
	return err == nil && strings.ToLower(name) == name
}

// NextKeptGen is a generation later than every earlier keep's on this host: the clock in nanoseconds, never repeated,
// and never below a generation already on disk (SeenKeptGen at start), so a clock that steps back across a restart
// cannot make a later keep the older one.
func NextKeptGen() int64 {
	for {
		last := lastGen.Load()
		g := max(time.Now().UnixNano(), last+1)
		if lastGen.CompareAndSwap(last, g) {
			return g
		}
	}
}

// SeenKeptGen raises the next generation above g, a generation read from disk.
func SeenKeptGen(g int64) {
	for {
		last := lastGen.Load()
		if g <= last || lastGen.CompareAndSwap(last, g) {
			return
		}
	}
}

var lastGen atomic.Int64

// KeptFailHook, set only by tests, can fail the steps of a keep or a delete as a disk or a permission might:
// "record" (the record's write), "move" (the folder's move), "flush" (the folders' flush after the move), "mark" (a
// delete's mark), "record-remove" (a delete's record). quarantine.FailHook fails a delete's data.
var KeptFailHook atomic.Pointer[func(op, path string) error]

func keptFailed(op, path string) error {
	if f := KeptFailHook.Load(); f != nil {
		return (*f)(op, path)
	}
	return nil
}

// MoveKept moves folder fromName (under fromDir) to entry under toDir, its record first: written whole beside where
// it goes, never over a record or an entry that exists, then the folder moved without replacing anything. A crash
// between leaves the record and the folder still in its jail, which a restart finishes (FinishKeep); a move that
// fails takes back the record it wrote, and only that one. moved says the folder is at its new place, even when a
// flush after the move then failed: the caller must treat it as kept (and undo it whole if it reports the error).
func MoveKept(fromDir int, fromName string, toDir int, entry string, record []byte) (moved bool, err error) {
	var st unix.Stat_t
	for _, n := range []string{entry, entry + RecordSuffix} {
		if err := unix.Fstatat(toDir, n, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			return false, fmt.Errorf("keep as %s: %s exists: %w", entry, n, unix.EEXIST)
		} else if !errors.Is(err, unix.ENOENT) {
			return false, err
		}
	}
	ino, err := writeRecordNew(toDir, entry+RecordSuffix, record)
	if err != nil {
		return false, err
	}
	err = keptFailed("move", entry)
	if err == nil {
		err = unix.Renameat2(fromDir, fromName, toDir, entry, unix.RENAME_NOREPLACE)
	}
	if err != nil {
		// Only the record this call wrote: another one under that name is not ours to take.
		if unix.Fstatat(toDir, entry+RecordSuffix, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Ino == ino {
			_ = unix.Unlinkat(toDir, entry+RecordSuffix, 0)
			_ = unix.Fsync(toDir)
		}
		return false, fmt.Errorf("keep as %s: %w", entry, err)
	}
	if err := keptFailed("flush", entry); err != nil {
		return true, err
	}
	if err := unix.Fsync(toDir); err != nil {
		return true, err
	}
	return true, unix.Fsync(fromDir)
}

// writeRecordNew writes a record whole under name, on disk before it returns, refusing a name that exists (a link,
// never a rename over it). It returns the record's inode.
func writeRecordNew(dirfd int, name string, b []byte) (uint64, error) {
	if err := keptFailed("record", name); err != nil {
		return 0, err
	}
	tmp := name + ".tmp"
	_ = unix.Unlinkat(dirfd, tmp, 0)
	fd, err := unix.Openat(dirfd, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return 0, err
	}
	f := os.NewFile(uintptr(fd), tmp)
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	var st unix.Stat_t
	if err == nil {
		err = unix.Fstat(fd, &st)
	}
	f.Close()
	if err == nil {
		err = unix.Linkat(dirfd, tmp, dirfd, name, 0)
	}
	_ = unix.Unlinkat(dirfd, tmp, 0)
	if err == nil {
		err = unix.Fsync(dirfd)
	}
	if err != nil {
		return 0, fmt.Errorf("record %s: %w", name, err)
	}
	return st.Ino, nil
}

// DeleteKept is the one way a kept checkpoint goes: its owner's delete, a restart finishing one a crash cut short,
// and the operator's remove of one. The delete is marked first, on disk before anything goes; then the folder goes
// through a tombstone (quarantine.Delete), then the record; then the mark goes if no copy it covers could remain. A
// crash at any step leaves the mark, so the next start finishes it and never adopts a copy.
func DeleteKept(localRoot string, gid int, entry string) error {
	if err := markDeleted(localRoot, gid, entry); err != nil {
		return fmt.Errorf("mark kept checkpoint %s deleted: %w", entry, err)
	}
	dir := filepath.Join(localRoot, "d"+strconv.Itoa(gid))
	if err := quarantine.Delete(filepath.Join(dir, entry)); err != nil {
		return err
	}
	rec := filepath.Join(dir, entry+RecordSuffix)
	if err := keptFailed("record-remove", rec); err != nil {
		return err
	}
	if err := os.Remove(rec); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := durable.SyncDir(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	DropMarkIfUnused(localRoot, gid, entry)
	return nil
}

// KeptScan is what a restart reads under the local root, for PlanKept.
type KeptScan struct {
	// MapUsable: the owner map was read; Known: the trust domains it names; Teams: the team it gives each one.
	MapUsable bool
	Known     map[int]bool
	Teams     map[int]string
	// Top: every name directly under the local root, but the quarantine, the marks and the daemon's lock.
	Top []KeptTop
	// Marked: the deletes marked (markName); Quarantined: the newest generation of each checkpoint the quarantine
	// holds a copy of, by the lineage part of its entry (QuarantinedGens).
	Marked      map[string]bool
	Quarantined map[string]int64
	// Pinned: the keeps ("d<gid>/<entry>") a jail the restart could not clean still links a file of; PinAll: such a
	// jail could not be read through, so any keep may be. Either is set aside, never served to a VM the old one can
	// still write through.
	Pinned map[string]bool
	PinAll bool
}

// MaxGen is the highest generation the scan saw on disk, in an entry's name, so a restart's keeps come after it
// (SeenKeptGen) even when the clock stepped back.
func (s KeptScan) MaxGen() int64 {
	var g int64
	for _, t := range s.Top {
		for _, e := range t.Entries {
			g = max(g, EntryGen(strings.TrimSuffix(e.Name, RecordSuffix)))
		}
	}
	for _, q := range s.Quarantined {
		g = max(g, q)
	}
	return g
}

// KeptTop is one name under the local root, and for a domain's folder what is in it.
type KeptTop struct {
	Name    string
	IsDir   bool
	Entries []KeptEntryInfo
}

// KeptEntryInfo is one name in a domain's folder; for a record (<x>.json, a plain file) its parse, or why it failed.
type KeptEntryInfo struct {
	Name    string
	IsDir   bool
	Regular bool
	Rec     *KeptRecord
	RecErr  error
}

// KeptAction is one thing a restart does: "finish-delete" (DeleteKept), "finish-keep" (FinishKeep), "adopt", or
// "quarantine" Path (under the local root) with With.
type KeptAction struct {
	Op     string
	GID    int
	Entry  string
	Rec    KeptRecord
	Path   string
	With   []string
	Reason string
}

// PlanKept decides what a restart does with every name under the local root. It reads nothing and changes nothing:
//   - a record its owner deleted (its mark stands): the delete is finished, never adopted;
//   - a valid record without its folder: the keep a crash interrupted is finished (it is still in its jail);
//   - a valid record with its folder, the newest of its VM's checkpoint name here and in the quarantine: adopted;
//   - anything else (no record, an unreadable or foreign one, an older copy of a newer checkpoint, a domain the map
//     does not know, no usable map, any other name): quarantined, never deleted. A stray file goes alone, never with
//     the checkpoints beside it.
func PlanKept(s KeptScan) []KeptAction {
	var out []KeptAction
	q := func(path, reason string, with ...string) {
		out = append(out, KeptAction{Op: "quarantine", Path: path, With: with, Reason: reason})
	}
	for _, t := range s.Top {
		gid, err := strconv.Atoi(strings.TrimPrefix(t.Name, "d"))
		switch {
		case !s.MapUsable:
			q(t.Name, "the owner map is missing or unreadable")
			continue
		case err != nil || t.Name != "d"+strconv.Itoa(gid) || !t.IsDir:
			q(t.Name, "not a trust domain's folder")
			continue
		case !s.Known[gid]:
			q(t.Name, fmt.Sprintf("trust domain %d is not in the owner map", gid))
			continue
		}
		byName := map[string]KeptEntryInfo{}
		for _, e := range t.Entries {
			byName[e.Name] = e
		}
		done := map[string]bool{}
		type cand struct {
			entry string
			rec   KeptRecord
		}
		var cands []cand
		// A copy that cannot be served still outranks an older keep of its checkpoint: a keep's folder whose record is
		// torn, wrong or gone says by its name which checkpoint it is a copy of and how new (NewKeptEntry), and no
		// keep older than it is served. A record without its folder is no copy (finish-keep, or nothing to serve), and
		// a copy its owner deleted (marked) outranks nothing, here or in the quarantine (QuarantinedGens).
		unservable := map[string]int64{}
		blocks := func(entry string) {
			if h := EntryLineage(entry); h != "" && !s.Marked[markName(gid, entry)] {
				unservable[h] = max(unservable[h], EntryGen(entry))
			}
		}
		names := make([]string, 0, len(t.Entries))
		for _, e := range t.Entries {
			names = append(names, e.Name)
		}
		sort.Strings(names)
		for _, n := range names {
			e := byName[n]
			entry, ok := strings.CutSuffix(n, RecordSuffix)
			if !ok || !e.Regular {
				continue
			}
			done[n] = true
			data, hasData := byName[entry]
			hasData = hasData && data.IsDir
			if hasData {
				done[entry] = true
			}
			recPath, dataPath := t.Name+"/"+n, t.Name+"/"+entry
			why := ""
			if e.RecErr != nil || e.Rec == nil {
				why = fmt.Sprintf("unreadable record: %v", e.RecErr)
			} else if why = e.Rec.Valid(gid, entry); why == "" && e.Rec.Team != "" && e.Rec.Team != s.Teams[gid] {
				why = "the record names another team than the one the owner map gives its domain"
			}
			if why != "" {
				if hasData {
					blocks(entry)
					q(dataPath, why, recPath)
				} else {
					q(recPath, why)
				}
				continue
			}
			if s.Marked[markName(gid, entry)] {
				out = append(out, KeptAction{Op: "finish-delete", GID: gid, Entry: entry, Rec: *e.Rec})
				continue
			}
			if !hasData {
				out = append(out, KeptAction{Op: "finish-keep", GID: gid, Entry: entry, Rec: *e.Rec})
				continue
			}
			cands = append(cands, cand{entry, *e.Rec})
		}
		newest := map[string]int64{}
		for _, c := range cands {
			newest[c.rec.lineage()] = max(newest[c.rec.lineage()], c.rec.Gen)
		}
		for _, n := range names {
			if e := byName[n]; !done[n] && e.IsDir {
				blocks(n) // a keep's folder without a record
			}
		}
		for _, c := range cands {
			l, h := c.rec.lineage(), EntryLineage(c.entry)
			qg, inQ := s.Quarantined[h]
			ug, unread := unservable[h]
			switch {
			case s.PinAll || s.Pinned[t.Name+"/"+c.entry]:
				q(t.Name+"/"+c.entry, "a jail the restart could not clean may still reach its files",
					t.Name+"/"+c.entry+RecordSuffix)
			case c.rec.Gen < newest[l]:
				q(t.Name+"/"+c.entry, "a newer keep of this VM's checkpoint is here", t.Name+"/"+c.entry+RecordSuffix)
			case unread && ug >= c.rec.Gen:
				q(t.Name+"/"+c.entry, "a keep of this VM's checkpoint as new or newer is here, and cannot be served",
					t.Name+"/"+c.entry+RecordSuffix)
			case inQ && qg >= c.rec.Gen:
				q(t.Name+"/"+c.entry, "a keep of this VM's checkpoint as new or newer is in the quarantine",
					t.Name+"/"+c.entry+RecordSuffix)
			default:
				out = append(out, KeptAction{Op: "adopt", GID: gid, Entry: c.entry, Rec: c.rec})
			}
		}
		for _, n := range names {
			if !done[n] {
				q(t.Name+"/"+n, "no record")
			}
		}
	}
	return out
}

// QuarantinedGens reads the newest generation of each checkpoint the local root's quarantine holds a copy of, by the
// lineage part of its entry: a keep's folder (an item that is one, or one inside an item that is a domain's folder)
// counts by its name, whether its record is readable or not; a record alone is no copy and counts for nothing, and
// neither does a copy its owner deleted (marked), as in PlanKept.
func QuarantinedGens(localRoot string) map[string]int64 {
	out := map[string]int64{}
	var gid int
	note := func(entry string) {
		if h := EntryLineage(entry); h != "" && !MarkedDeleted(localRoot, gid, entry) {
			out[h] = max(out[h], EntryGen(entry))
		}
	}
	items, _ := quarantine.List(localRoot)
	for _, it := range items {
		if it.File {
			continue
		}
		gid, _ = strconv.Atoi(strings.TrimPrefix(strings.Split(filepath.ToSlash(it.Name), "/")[0], "d"))
		note(filepath.Base(it.Name))
		_ = filepath.WalkDir(it.Path(), func(p string, d os.DirEntry, err error) error {
			if err != nil || !d.IsDir() || p == it.Path() {
				return nil
			}
			if IsKeptEntry(d.Name()) {
				note(d.Name())
				return filepath.SkipDir
			}
			return nil
		})
	}
	return out
}

// FileID names a file on the host, so a kept checkpoint's file can be told apart from a jail's link to it.
type FileID struct{ Dev, Ino uint64 }

// Leftover is a jail a restart could not clean: a VMM of the daemon before still in its cgroup, or a file the wipe
// could not remove. Its slot is fenced (never handed out until a later clean succeeds), and Links are the files it
// still holds second names of, so no kept checkpoint it may still reach is served; LinksKnown is false when the jail
// could not be read through, and then no kept checkpoint is served until the clean succeeds or a restart.
type Leftover struct {
	ID         string // the jail's id (ID: "vm<slot>")
	Err        error
	Links      map[FileID]bool
	LinksKnown bool
}

// EndLeftovers ends what a daemon that stopped left running, before a new one looks at any kept checkpoint: every VM
// cgroup under the jails' parent is killed and removed, and every jail is wiped, so the second names a wake gave a
// kept checkpoint's files (its image links) are gone. No VM of a previous daemon is ever taken back. It returns how
// many jails it found and the ones it could not clean, which the caller fences (never the host: the other slots serve).
func EndLeftovers(c Config) (int, []Leftover) {
	c = c.withDefaults()
	ids := map[string]bool{}
	domains, _ := os.ReadDir(filepath.Join(c.CgroupFS, c.Cgroup))
	for _, d := range domains {
		if !d.IsDir() || !strings.HasPrefix(d.Name(), "d") {
			continue
		}
		vms, _ := os.ReadDir(filepath.Join(c.CgroupFS, c.Cgroup, d.Name()))
		for _, v := range vms {
			if v.IsDir() && strings.HasPrefix(v.Name(), "vm") {
				ids[v.Name()] = true
			}
		}
	}
	jails, _ := filepath.Glob(filepath.Join(c.Root, filepath.Base(c.VMM), "vm*", "root"))
	for _, d := range jails {
		ids[filepath.Base(filepath.Dir(d))] = true
	}
	var left []Leftover
	for id := range ids {
		if l, ok := CleanJail(c, id); !ok {
			left = append(left, l)
		}
	}
	sort.Slice(left, func(i, j int) bool { return left[i].ID < left[j].ID })
	return len(ids), left
}

// SlotMemBytes is what jail id's cgroups hold in memory now (memory.current, in every domain): a fenced slot's VMM
// that outlived its kill may hold its guest's memory until the slot is clean.
func SlotMemBytes(c Config, id string) int64 {
	c = c.withDefaults()
	var n int64
	cgs, _ := filepath.Glob(filepath.Join(c.CgroupFS, c.Cgroup, "d*", id, "memory.current"))
	for _, p := range cgs {
		if b, err := os.ReadFile(p); err == nil {
			if v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
				n += v
			}
		}
	}
	return n
}

// CleanJail ends what runs in jail id's cgroups (every domain's) and wipes the jail. ok false: what it could not do,
// and the files the jail still links.
func CleanJail(c Config, id string) (Leftover, bool) {
	c = c.withDefaults()
	var errs []error
	domains, _ := os.ReadDir(filepath.Join(c.CgroupFS, c.Cgroup))
	for _, d := range domains {
		if !d.IsDir() || !strings.HasPrefix(d.Name(), "d") {
			continue
		}
		cg := filepath.Join(c.CgroupFS, c.Cgroup, d.Name(), id)
		if _, err := os.Stat(cg); err != nil {
			continue
		}
		_ = os.WriteFile(filepath.Join(cg, "cgroup.kill"), []byte("1"), 0)
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if b, err := os.ReadFile(filepath.Join(cg, "cgroup.events")); err != nil || strings.Contains(string(b), "populated 0") {
				break
			}
		}
		if err := keptFailed("leftover-cgroup", cg); err != nil {
			errs = append(errs, err)
		} else if err := os.Remove(cg); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("cgroup %s: %w", cg, err))
		}
	}
	dir := filepath.Join(c.Root, filepath.Base(c.VMM), id, "root")
	if _, err := os.Lstat(dir); err == nil {
		if err := keptFailed("leftover-wipe", dir); err != nil {
			errs = append(errs, err)
		} else if err := (&Jail{cfg: c, Dir: dir}).wipe(false); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		return Leftover{ID: id}, true
	}
	l := Leftover{ID: id, Err: errors.Join(errs...), Links: map[FileID]bool{}, LinksKnown: true}
	if _, err := os.Lstat(dir); err == nil {
		l.LinksKnown = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			var st unix.Stat_t
			if d.Type().IsRegular() && unix.Lstat(p, &st) == nil && st.Nlink > 1 {
				l.Links[FileID{uint64(st.Dev), st.Ino}] = true
			}
			return nil
		}) == nil
	}
	return l, false
}

// RemoveQuarantinedKept removes a quarantined item of kept checkpoints for good (odr-hostd quarantine remove), and
// drops the delete mark of every keep it held, through the one way a mark goes. The keeps it held are read from the
// names (a keep's entry is its own name, record or not) and from any record inside.
func RemoveQuarantinedKept(it quarantine.Item, by string) error {
	held := KeepsIn(it)
	if err := quarantine.Remove(it, by); err != nil {
		return err
	}
	for _, k := range held {
		DropMarkIfUnused(it.Root, k.GID, k.Entry)
	}
	return nil
}

// HeldKeep is a keep a quarantined item holds: its domain and entry.
type HeldKeep struct {
	GID   int
	Entry string
}

// KeepsIn are the keeps quarantined item it holds, by name and by record: the item itself ("d<gid>/<entry>" or its
// record), or for a domain's folder ("d<gid>") the keeps inside it.
func KeepsIn(it quarantine.Item) []HeldKeep {
	seen := map[HeldKeep]bool{}
	var out []HeldKeep
	add := func(gid int, entry string) {
		k := HeldKeep{gid, entry}
		if gid > 0 && entry != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	parts := strings.Split(filepath.ToSlash(it.Name), "/")
	gid, _ := strconv.Atoi(strings.TrimPrefix(parts[0], "d"))
	if len(parts) == 2 {
		add(gid, strings.TrimSuffix(parts[1], RecordSuffix))
	}
	_ = filepath.WalkDir(it.Path(), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if len(parts) == 1 && p != it.Path() && filepath.Dir(p) == it.Path() && !strings.HasPrefix(d.Name(), "quarantine.") {
			add(gid, strings.TrimSuffix(d.Name(), RecordSuffix)) // the quarantine's own files are quarantine.*
		}
		if d.Type().IsRegular() && strings.HasSuffix(p, RecordSuffix) && filepath.Base(p) != quarantine.Meta {
			if b, err := os.ReadFile(p); err == nil {
				if r, err := ParseKeptRecord(b); err == nil {
					add(r.GID, r.Entry())
				}
			}
		}
		return nil
	})
	return out
}
