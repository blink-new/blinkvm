// Package quarantine is what a restart does with checkpoint data it cannot account for: it sets the data aside, never
// deletes it (issue 418). Every checkpoint root (the sandbox service's local root, the jails' local root) has its own
// .quarantine folder, so a move is a rename on one filesystem. An item keeps its data unchanged beside
// quarantine.json, still counts as used disk, is reported in the host's heartbeat, and leaves only through an
// operator's command (odr-hostd quarantine).
//
// A delete goes through a tombstone: the directory is renamed to <name>.deleting and the rename flushed before
// anything is removed, so a crash in the middle finishes the delete (Sweep) instead of leaving data a restart cannot
// account for.
package quarantine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/blink-new/blinkvm/host/internal/durable"
)

const (
	// Folder is the quarantine under a checkpoint root.
	Folder = ".quarantine"
	// Meta is the file beside an item's data that says what it is and why it was set aside.
	Meta = "quarantine.json"
	// Tombstone ends the name of a directory whose delete is under way.
	Tombstone = ".deleting"
	// lockName is the file the daemon holds locked while it serves a root: an operator's restore waits for it to stop.
	lockName = ".daemon.lock"
	// opLog records every operator action on a root's quarantine.
	opLog = "operator.log"
)

// Item is one set-aside directory (or file).
type Item struct {
	Layer  string    `json:"layer"` // sbx or vm: the code whose records the data holds
	Name   string    `json:"name"`  // its path under the root, such as <id> or d7/<entry>
	From   string    `json:"from"`  // its path before the move
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
	Bytes  int64     `json:"bytes"` // disk it holds (allocated blocks)
	// File: the data was a file, kept as <item>/<base name>.
	File bool `json:"file,omitempty"`
	// With are further paths under the root that moved with the data (a record kept beside its checkpoint folder),
	// kept in <item>/quarantine.with/ and put back by a restore.
	With []string `json:"with,omitempty"`
	// ID is the item's folder under the quarantine; Root the checkpoint root it belongs to.
	ID   string `json:"id"`
	Root string `json:"root"`
}

// withDir holds the paths that moved with an item's data.
const withDir = "quarantine.with"

// Move sets <root>/<name> aside with the reason, logs it at error level (checkpoint_quarantined), and returns the
// item. name may lie in a folder under the root (d7/<entry>). with are further paths under the root that go with it,
// such as a record kept beside the checkpoint folder; one that does not exist is skipped. The data is unchanged;
// quarantine.json goes beside it, and every step is flushed. The paths in with move into the data first, so a crash
// part way leaves them together, and the next scan moves them again.
func Move(root, name, layer, reason string, with ...string) (Item, error) {
	if !relOK(name) {
		return Item{}, fmt.Errorf("cannot quarantine %q", name)
	}
	if err := failed("move", filepath.Join(root, name)); err != nil {
		return Item{}, err
	}
	for _, w := range with {
		if !relOK(w) || w == name {
			return Item{}, fmt.Errorf("cannot quarantine %q with %q", name, w)
		}
	}
	for _, p := range append([]string{name}, with...) {
		if err := noLinks(root, filepath.Dir(p)); err != nil {
			return Item{}, err
		}
	}
	src := filepath.Join(root, name)
	fi, err := os.Lstat(src)
	if err != nil {
		return Item{}, err
	}
	q := filepath.Join(root, Folder)
	if err := os.MkdirAll(q, 0o750); err != nil {
		return Item{}, err
	}
	if err := durable.SyncDir(root); err != nil {
		return Item{}, err
	}
	now := time.Now()
	flat := strings.ReplaceAll(filepath.ToSlash(name), "/", "~")
	id := fmt.Sprintf("%s-%d", flat, now.Unix())
	for i := 1; exists(filepath.Join(q, id)); i++ {
		id = fmt.Sprintf("%s-%d.%d", flat, now.Unix(), i)
	}
	dst := filepath.Join(q, id)
	it := Item{Layer: layer, Name: name, From: src, Reason: reason, At: now.UTC(), File: !fi.IsDir(), ID: id, Root: root}
	// The data's own folder (or, for a file, the item's) holds the metadata and what moves with it.
	home := src
	if it.File {
		home = dst
		if err := os.Mkdir(dst, 0o750); err != nil {
			return Item{}, err
		}
	} else if prev, err := os.ReadFile(filepath.Join(src, Meta)); err == nil {
		// An earlier move a crash cut short: what it carried is already inside.
		var old Item
		if json.Unmarshal(prev, &old) == nil {
			it.With = append(it.With, old.With...)
		}
	}
	// What it carries is listed in quarantine.json before it moves, so a crash part way never leaves a carried file
	// the metadata does not name (a restore puts back what it lists, and refuses what it does not).
	listed := map[string]bool{}
	for _, w := range it.With {
		listed[w] = true
	}
	// Every carried path still at the root moves: one listed by a move a crash cut short too (it is still the
	// original, in place).
	var carry []string
	seen := map[string]bool{}
	for _, w := range append(append([]string{}, it.With...), with...) {
		if seen[w] || !exists(filepath.Join(root, w)) {
			continue
		}
		seen[w] = true
		carry = append(carry, w)
		if !listed[w] {
			listed[w] = true
			it.With = append(it.With, w)
		}
	}
	if len(carry) > 0 {
		b, _ := json.MarshalIndent(it, "", "  ")
		if err := durable.WriteSynced(filepath.Join(home, Meta), b); err != nil {
			return Item{}, err
		}
		if err := durable.SyncDir(home); err != nil {
			return Item{}, err
		}
	}
	for _, w := range carry {
		from := filepath.Join(root, w)
		if err := os.MkdirAll(filepath.Join(home, withDir), 0o750); err != nil {
			return Item{}, err
		}
		if err := os.Rename(from, filepath.Join(home, withDir, flatten(w))); err != nil {
			return Item{}, err
		}
		if err := durable.SyncDir(filepath.Join(home, withDir)); err != nil {
			return Item{}, err
		}
		if err := durable.SyncDir(filepath.Dir(from)); err != nil {
			return Item{}, err
		}
	}
	it.Bytes = usage(src)
	if it.File {
		it.Bytes += usage(dst)
	}
	b, _ := json.MarshalIndent(it, "", "  ")
	if err := durable.WriteSynced(filepath.Join(home, Meta), b); err != nil {
		return Item{}, err
	}
	if err := durable.SyncDir(home); err != nil {
		return Item{}, err
	}
	if it.File {
		if err := os.Rename(src, filepath.Join(dst, filepath.Base(name))); err != nil {
			return Item{}, err
		}
		if err := durable.SyncDir(dst); err != nil {
			return Item{}, err
		}
	} else if err := os.Rename(src, dst); err != nil {
		return Item{}, err
	}
	if err := durable.SyncDir(q); err != nil {
		return it, err
	}
	if err := durable.SyncDir(filepath.Dir(src)); err != nil {
		return it, err
	}
	log.Printf("error: checkpoint_quarantined layer=%s item=%s from=%s bytes=%d reason=%q", layer, id, src, it.Bytes, reason)
	return it, nil
}

// relOK says p is a path under a root that the quarantine may move: relative, inside it, and not the quarantine.
func relOK(p string) bool {
	if p == "" || filepath.IsAbs(p) || filepath.Clean(p) != p || p == "." {
		return false
	}
	first := strings.Split(filepath.ToSlash(p), "/")[0]
	return first != ".." && first != Folder
}

// noLinks refuses a path under root (its folders, as far as they exist) that passes through a symbolic link: the
// quarantine never reads or writes outside its root.
func noLinks(root, rel string) error {
	if rel == "." || rel == "" {
		return nil
	}
	p := root
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		p = filepath.Join(p, part)
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%s is not a folder under %s", p, root)
		}
	}
	return nil
}

// flatten names a carried path inside an item's quarantine.with.
func flatten(p string) string { return strings.ReplaceAll(filepath.ToSlash(p), "/", "~") }

// List returns the items under the roots' quarantines, oldest first. A root without one has none.
func List(roots ...string) ([]Item, error) {
	var out []Item
	for _, root := range roots {
		q := filepath.Join(root, Folder)
		ents, err := os.ReadDir(q)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return out, err
		}
		for _, e := range ents {
			if !e.IsDir() || strings.HasSuffix(e.Name(), Tombstone) {
				continue
			}
			out = append(out, read(root, e.Name()))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out, nil
}

// Totals counts the items under the roots' quarantines and the disk they hold, for the heartbeat.
func Totals(roots ...string) (items int, bytes int64) {
	l, _ := List(roots...)
	for _, it := range l {
		items++
		bytes += it.Bytes
	}
	return items, bytes
}

// read is the item <root>/.quarantine/<id>; one whose quarantine.json is missing or torn is still listed.
func read(root, id string) Item {
	dir := filepath.Join(root, Folder, id)
	it := Item{}
	b, err := os.ReadFile(filepath.Join(dir, Meta))
	if err != nil || json.Unmarshal(b, &it) != nil || it.Name == "" {
		it = Item{Name: id, Reason: "unknown: its quarantine.json cannot be read", Bytes: usage(dir)}
		if i := strings.LastIndexByte(id, '-'); i > 0 {
			it.Name = strings.ReplaceAll(id[:i], "~", "/") // <name>-<unix seconds>
		}
		if fi, err := os.Stat(dir); err == nil {
			it.At = fi.ModTime().UTC()
		}
	}
	it.ID, it.Root = id, root
	return it
}

// Path is where an item's data is: its folder, or the file in it.
func (it Item) Path() string {
	p := filepath.Join(it.Root, Folder, it.ID)
	if it.File {
		return filepath.Join(p, filepath.Base(it.Name))
	}
	return p
}

// Find returns the item called id under one of the roots.
func Find(id string, roots ...string) (Item, error) {
	if id == "" || strings.ContainsAny(id, `/\`) || id == "." || id == ".." {
		return Item{}, fmt.Errorf("no quarantined item %q", id)
	}
	for _, root := range roots {
		// Lstat: an item is a real folder, never a link to somewhere else.
		if fi, err := os.Lstat(filepath.Join(root, Folder, id)); err == nil && fi.IsDir() {
			return read(root, id), nil
		}
	}
	return Item{}, fmt.Errorf("no quarantined item %q", id)
}

// Restore puts an item's data, and what moved with it, back under its root, for the next start to adopt, under target
// ("" keeps the item's own name). It refuses while a daemon holds the root (Lock), or when any of its places is taken,
// before anything is written. prepare, when set, then runs: it may fix the item's records in place (its layer's
// restore, such as a missing owner). The data goes back first, still holding what moved with it: a crash part way
// leaves them together for the next scan.
func Restore(it Item, by, target string, prepare func(dir string) error) error {
	release, err := Lock(it.Root)
	if err != nil {
		return err
	}
	defer release()
	q := filepath.Join(it.Root, Folder)
	src := filepath.Join(q, it.ID)
	if err := noLinks(it.Root, filepath.Join(Folder, it.ID)); err != nil {
		return err
	}
	if fi, err := os.Lstat(src); err != nil || !fi.IsDir() {
		return fmt.Errorf("%s is not a quarantined item", src)
	}
	for _, w := range it.With {
		if fi, err := os.Lstat(filepath.Join(src, withDir, flatten(w))); err == nil && !fi.Mode().IsRegular() && !fi.IsDir() {
			return fmt.Errorf("%s carries a link, not data", it.ID)
		}
	}
	name := it.Name
	if target != "" {
		name = target
	}
	if !relOK(name) {
		return fmt.Errorf("cannot restore to %q", name)
	}
	dst := filepath.Join(it.Root, name)
	places := []string{name}
	for _, w := range it.With {
		// A carried file listed before a crash stopped its move is still the original, in place: no place to free.
		if exists(filepath.Join(src, withDir, flatten(w))) {
			places = append(places, w)
		}
	}
	for _, p := range places {
		if !relOK(p) {
			return fmt.Errorf("cannot restore to %q", p)
		}
		if err := noLinks(it.Root, filepath.Dir(p)); err != nil {
			return err
		}
		if exists(filepath.Join(it.Root, p)) {
			return fmt.Errorf("%s exists: remove or rename it first", filepath.Join(it.Root, p))
		}
	}
	if prepare != nil {
		if err := prepare(src); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	home := dst // where the metadata and what moved with it are, once the data is back
	if it.File {
		if err := os.Rename(filepath.Join(src, filepath.Base(it.Name)), dst); err != nil {
			return err
		}
		home = src
	} else if err := os.Rename(src, dst); err != nil {
		return err
	}
	if err := durable.SyncDir(filepath.Dir(dst)); err != nil {
		return err
	}
	_ = durable.SyncDir(q)
	for _, w := range it.With {
		to, from := filepath.Join(it.Root, w), filepath.Join(home, withDir, flatten(w))
		if _, err := os.Lstat(from); errors.Is(err, fs.ErrNotExist) {
			continue // listed before a crash stopped its move: it is still where it was
		}
		if err := os.MkdirAll(filepath.Dir(to), 0o750); err != nil {
			return err
		}
		if err := os.Rename(from, to); err != nil {
			return err
		}
		if err := durable.SyncDir(filepath.Dir(to)); err != nil {
			return err
		}
	}
	// Anything quarantine.json does not name stays, for the operator: a restore never deletes data.
	if err := os.Remove(filepath.Join(home, withDir)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s holds files quarantine.json does not name; they are left in place: %w",
			filepath.Join(home, withDir), err)
	}
	_ = os.Remove(filepath.Join(home, Meta))
	if it.File {
		_ = os.RemoveAll(src)
		_ = durable.SyncDir(q)
	} else if err := durable.SyncDir(home); err != nil {
		return err
	}
	Note(it.Root, fmt.Sprintf("restore item=%s to=%s by=%s", it.ID, dst, by))
	return nil
}

// Remove deletes an item for good (through a tombstone) and notes it.
func Remove(it Item, by string) error {
	if err := Delete(filepath.Join(it.Root, Folder, it.ID)); err != nil {
		return err
	}
	Note(it.Root, fmt.Sprintf("remove item=%s name=%s bytes=%d by=%s", it.ID, it.Name, it.Bytes, by))
	return nil
}

// Delete removes a directory through a tombstone: renamed to <dir>.deleting and flushed, then removed. A crash
// part way leaves the tombstone, which Sweep finishes. A directory that does not exist is already deleted.
func Delete(dir string) error {
	if dir == "" {
		return nil
	}
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	t := dir + Tombstone
	if err := removeAll(t); err != nil {
		return err
	}
	if err := failed("rename", dir); err != nil {
		return err
	}
	if err := os.Rename(dir, t); err != nil {
		return err
	}
	if err := durable.SyncDir(filepath.Dir(dir)); err != nil {
		return err
	}
	return removeAll(t)
}

// FailHook, set only by tests, can fail a delete's steps, "rename" (the directory to its tombstone) and "remove" (a
// tombstone's removal, in Delete and Sweep), and "move" (into the quarantine), as a disk or a permission might.
var FailHook atomic.Pointer[func(op, path string) error]

func failed(op, path string) error {
	if f := FailHook.Load(); f != nil {
		return (*f)(op, path)
	}
	return nil
}

func removeAll(p string) error {
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := failed("remove", p); err != nil {
		return err
	}
	return os.RemoveAll(p)
}

// Sweep finishes the deletes a crash cut short under a root and its quarantine.
func Sweep(root string) {
	for _, d := range []string{root, filepath.Join(root, Folder)} {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), Tombstone) {
				if err := removeAll(filepath.Join(d, e.Name())); err != nil {
					log.Printf("finishing the delete of %s: %v", filepath.Join(d, e.Name()), err)
				}
			}
		}
	}
}

// Lock takes the root's daemon lock, without waiting: the daemon holds it while it serves the root, and an operator's
// restore takes it so it never runs beside one. The returned function releases it.
func Lock(root string) (func(), error) {
	if err := os.MkdirAll(root, 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(root, lockName), os.O_RDWR|os.O_CREATE, 0o640)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("a daemon serves %s: stop it first (systemctl stop odr-hostd)", root)
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// Note records an operator's action in the root's quarantine log, flushed, and on standard error.
func Note(root, line string) {
	line = time.Now().UTC().Format(time.RFC3339) + " " + line
	fmt.Fprintln(os.Stderr, "quarantine:", line)
	q := filepath.Join(root, Folder)
	if err := os.MkdirAll(q, 0o750); err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(q, opLog), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line + "\n")
	_ = f.Sync()
	_ = f.Close()
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// usage is the disk a file or tree holds: its allocated blocks, so a sparse checkpoint counts what it really takes.
func usage(p string) int64 {
	var n int64
	_ = filepath.WalkDir(p, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			n += int64(st.Blocks) * 512
		} else {
			n += fi.Size()
		}
		return nil
	})
	return n
}
