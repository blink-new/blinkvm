package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/secretproxy"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// KeptStore keeps kept checkpoints in the object store (host/internal/stored through odr-hostd): the local copy is the
// first, and once the store holds it (MarkKeptStored) a cache any host may rebuild from the store.
type KeptStore interface {
	// Kept starts storing a new kept checkpoint in the background; it never blocks.
	Kept(meta KeptMetadata)
	// Dropped says a kept checkpoint's local copy went (deleted or evicted): what is pending of its upload goes. The
	// store's own copy is never deleted by a host. It never blocks.
	Dropped(team, id string)
	// ForgetKeys ends the team's keys for kept checkpoint id on this host once its delete left no copy here
	// (DeleteKept): those still held, and any that come after the delete. Another team's keys stay.
	ForgetKeys(team, id string)
	// Fetch builds src's checkpoint in out from the chain its head holds, read-only, and holds the disk it wrote until
	// release; storedBytes is the chain's size in the store. Its errors are this package's: ErrKeptNotFound (no head),
	// ErrKeptIncompatible, ErrStoredUnavailable (the store unreadable, or no keys came), ErrDiskFull.
	Fetch(ctx context.Context, src StoredKept, out string) (release func(), storedBytes int64, err error)
}

// StoredKept is a create's fromStored: a kept checkpoint in the store, whose chain the restoring host reads from its
// head at Epoch (1, the only epoch a kept checkpoint has). Team is the create's owner's, never the request's.
type StoredKept struct {
	KeptID       string `json:"keptId"`
	Template     string `json:"template"`
	Base         string `json:"base"`
	Epoch        int64  `json:"epoch,omitempty"`
	VMM          string `json:"vmm,omitempty"`
	StoredFormat int    `json:"storedFormat,omitempty"`
	Team         string `json:"-"`
}

// SetKeptStore connects the store that keeps this host's kept checkpoints and restores stored ones.
func (m *Manager) SetKeptStore(ks KeptStore) {
	m.keptMu.Lock()
	m.keptStore = ks
	m.keptMu.Unlock()
}

func (m *Manager) keptStoreOf() KeptStore {
	m.keptMu.Lock()
	defer m.keptMu.Unlock()
	return m.keptStore
}

// keptSize is the shape of a template this host knows only from kept checkpoints restored here.
func (m *Manager) keptSize(t string) Size {
	m.keptSizeMu.Lock()
	defer m.keptSizeMu.Unlock()
	return m.keptSizes[t]
}

// noteKeptSize remembers shape for template t when the host has no golden that sizes it, so its sandboxes are
// counted at their own shape at every reserve and release, whatever happens to the golden meanwhile.
func (m *Manager) noteKeptSize(t string, shape Size) {
	if m.sizeOf(t) != (Size{}) {
		return
	}
	m.keptSizeMu.Lock()
	defer m.keptSizeMu.Unlock()
	if m.keptSizes == nil {
		m.keptSizes = map[string]Size{}
	}
	if _, ok := m.keptSizes[t]; !ok {
		m.keptSizes[t] = shape
	}
}

// MarkKeptStored records that the store holds kept checkpoint id's chain of storedBytes (kept-stored): its local copy
// becomes a cache, and the inventory says stored with that size. It reports whether the host has the copy.
func (m *Manager) MarkKeptStored(team, id string, storedBytes int64) bool {
	return m.markKept(team, id, func(k *KeptMetadata) bool {
		if k.Stored && k.StoredBytes == storedBytes {
			return false
		}
		k.Stored, k.StoredBytes, k.Unstorable = true, storedBytes, ""
		return true
	})
}

// MarkKeptUnstorable records that the store never gets kept checkpoint id (kept-unstorable), for reason. It reports
// whether that is news: the controller hears it once, and no upload, restart or drain tries or reports it again.
func (m *Manager) MarkKeptUnstorable(team, id, reason string) bool {
	return m.markKept(team, id, func(k *KeptMetadata) bool {
		if k.Stored || k.Unstorable != "" {
			return false
		}
		k.Unstorable = reason
		return true
	})
}

// markKept changes a kept copy's metadata with change (which says whether it changed anything), on disk first. It
// reports whether it changed.
func (m *Manager) markKept(team, id string, change func(*KeptMetadata) bool) bool {
	e := m.findKept(id)
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.src == nil || e.broken || e.src.Metadata.Team != team {
		return false
	}
	src := *e.src
	if !change(&src.Metadata) {
		return false
	}
	if err := m.writeKeptMeta(src); err != nil {
		// Changed all the same: after a restart the upload finds the head holding it (or asks for its keys again).
		log.Printf("error: kept checkpoint %s: recording its stored state: %v", id, err)
	}
	m.keptMu.Lock()
	e.src.Metadata = src.Metadata
	m.keptMu.Unlock()
	return true
}

// KeptOnlyHere lists every kept copy whose checkpoint the store does not hold, given up (kept-unstorable) or still to
// be stored: each goes with the host when it powers off (kept-lost).
func (m *Manager) KeptOnlyHere() []control.KeptReport {
	var out []control.KeptReport
	for _, k := range m.ListKept("") {
		if !k.Stored {
			out = append(out, k.KeptReport)
		}
	}
	return out
}

// KeptGivenUp says whether the store never gets kept checkpoint id (kept-unstorable): nothing waits to store it.
func (m *Manager) KeptGivenUp(id string) bool {
	m.keptMu.Lock()
	defer m.keptMu.Unlock()
	e := m.kept[id]
	return e != nil && e.src != nil && e.src.Metadata.Unstorable != ""
}

// TakeLostKept returns, once, the kept copies a restart removed whose checkpoint the store did not hold (a file every
// checkpoint has was gone, or their trust domain kept none): each is reported kept-lost.
func (m *Manager) TakeLostKept() []control.KeptReport {
	m.keptMu.Lock()
	defer m.keptMu.Unlock()
	out := m.keptLost
	m.keptLost = nil
	return out
}

// UnstoredKept lists the kept checkpoints still to be stored: neither stored nor given up (kept-unstorable). Their
// local copy is the only one.
func (m *Manager) UnstoredKept() []control.KeptReport {
	m.keptMu.Lock()
	given := map[string]bool{}
	for id, e := range m.kept {
		if e.src != nil && e.src.Metadata.Unstorable != "" {
			given[id] = true
		}
	}
	m.keptMu.Unlock()
	var out []control.KeptReport
	for _, k := range m.ListKept("") {
		if !k.Stored && !given[k.ID] {
			out = append(out, k.KeptReport)
		}
	}
	return out
}

// KeptUploadDir stages kept checkpoint id for its upload: a reflinked copy of its files with its metadata as it
// travels (kept.json), which the store copies again. The copy itself stays free to be restored or deleted meanwhile.
// cleanup removes the stage.
func (m *Manager) KeptUploadDir(id string) (KeptMetadata, string, func(), error) {
	e := m.findKept(id)
	if e == nil {
		return KeptMetadata{}, "", nil, ErrKeptNotFound
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.src == nil || e.broken {
		return KeptMetadata{}, "", nil, ErrKeptNotFound
	}
	meta := e.src.Metadata
	parent, err := m.keptStage("upload-")
	if err != nil {
		return KeptMetadata{}, "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(parent) }
	dir := filepath.Join(parent, "ck")
	if err := cloneCheckpointForFork(e.src.path(), dir); err != nil {
		cleanup()
		return KeptMetadata{}, "", nil, err
	}
	_ = os.Remove(filepath.Join(dir, scratchName))
	body, err := json.Marshal(meta.carried())
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, keptMetaName), body, 0o600)
	}
	if err != nil {
		cleanup()
		return KeptMetadata{}, "", nil, err
	}
	return meta, dir, cleanup, nil
}

// keptStage is a new folder under the local root's kept stage (removed at every restart).
func (m *Manager) keptStage(prefix string) (string, error) {
	root := m.localRoot()
	if root == "" {
		return "", ErrForkUnsupported
	}
	stages := filepath.Join(root, keptStageDir)
	if err := os.MkdirAll(stages, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(stages, prefix)
}

// dropStoredKeptOf drops the cached kept checkpoints of template t: only those the store holds, never one whose local
// copy is the only one. It returns how many went.
func (m *Manager) dropStoredKeptOf(t string) int {
	m.keptMu.Lock()
	var ids []string
	for id, e := range m.kept {
		if e.src != nil && !e.broken && e.src.Metadata.Stored && e.src.Metadata.Template == t {
			ids = append(ids, id)
		}
	}
	m.keptMu.Unlock()
	n := 0
	for _, id := range ids {
		dropped, err := m.dropKept("", id, true)
		if err != nil {
			log.Printf("error: dropping cached kept checkpoint %s: %v", id, err)
		}
		if dropped {
			n++
		}
	}
	return n
}

// storedCompatible refuses, before anything is fetched, a stored kept checkpoint this host could not restore: in a
// stored format it cannot read, or over another base than its template's on this host. Another VMM build is no
// refusal: a restore runs it on this host's, as a wake does (src.VMM is a record).
func (m *Manager) storedCompatible(src StoredKept) error {
	if !m.readsStoredFormat(src.StoredFormat) {
		return fmt.Errorf("%w: stored format %d, this host reads up to %d", ErrKeptIncompatible, src.StoredFormat, m.o.CheckpointFormat)
	}
	base := m.baseOf(src.Template)
	if base == "" || (src.Base != base && !strings.HasPrefix(src.Base, base+".") && !StoredZeroBaseCompatible(src.Base, base)) {
		return fmt.Errorf("%w: base %q is not one of template %q on this host", ErrKeptIncompatible, src.Base, src.Template)
	}
	return nil
}

// readsStoredFormat says whether this host reads a kept checkpoint of stored format f: its own, or an older one.
func (m *Manager) readsStoredFormat(f int) bool {
	return f >= 0 && f <= m.o.CheckpointFormat
}

// createFromStored restores a sandbox from a kept checkpoint in the store, on any host: the local copy when this host
// has it intact, else the chain fetched read-only into a scratch folder, which becomes this host's cache of it.
func (m *Manager) createFromStored(ctx context.Context, o Owner, src StoredKept, opts CheckpointCreateOptions) (Created, secretproxy.PolicySummary, error) {
	src.Team = o.Team
	if src.Epoch == 0 {
		src.Epoch = 1
	}
	if !IsKeptID(src.KeptID) || src.Template == "" || src.Base == "" || src.Epoch != 1 {
		return Created{}, secretproxy.PolicySummary{}, fmt.Errorf("%w: fromStored needs keptId, template, base and epoch 1", ErrBadFork)
	}
	if m.findKept(src.KeptID) != nil {
		c, sum, err := m.createFromKept(ctx, o, src.KeptID, opts)
		if !errors.Is(err, ErrKeptNotFound) {
			return c, sum, err
		}
		// A copy of the team's that is not intact: the store holds the checkpoint, so it goes and is fetched again.
		if _, err := m.dropKept(o.Team, src.KeptID, false); err != nil {
			log.Printf("error: kept checkpoint %s: dropping a copy that is not intact: %v", src.KeptID, err)
		}
	}
	if err := m.storedCompatible(src); err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	ks := m.keptStoreOf()
	if ks == nil {
		return Created{}, secretproxy.PolicySummary{}, fmt.Errorf("%w: this host restores no kept checkpoint from the store", ErrKeptIncompatible)
	}
	done, ok := m.AdmitNew()
	if !ok {
		return Created{}, secretproxy.PolicySummary{}, ErrHostDraining
	}
	defer done()
	if err := m.checkTeam(o.Team); err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	parent, err := m.keptStage("fetch-")
	if err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	defer os.RemoveAll(parent)
	out := filepath.Join(parent, "ck")
	release, storedBytes, err := ks.Fetch(ctx, src, out)
	if err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	defer release()
	meta, err := readFetchedKept(out, src)
	if err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	meta.StoredBytes = storedBytes
	if err := m.adoptFetchedKept(out, meta); err != nil && !errors.Is(err, ErrIDTaken) {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	return m.createFromKept(ctx, o, src.KeptID, opts)
}

// readFetchedKept reads the metadata a fetched kept checkpoint carries (kept.json, signed with the chain) and checks it
// names the checkpoint the create asked for.
func readFetchedKept(dir string, src StoredKept) (KeptMetadata, error) {
	var meta KeptMetadata
	body, err := os.ReadFile(filepath.Join(dir, keptMetaName))
	if err != nil {
		return meta, fmt.Errorf("%w: the stored checkpoint carries no kept metadata: %v", ErrKeptIncompatible, err)
	}
	if err := json.Unmarshal(body, &meta); err != nil {
		return meta, fmt.Errorf("%w: the stored checkpoint's kept metadata: %v", ErrKeptIncompatible, err)
	}
	if meta.ID != src.KeptID || meta.Team != src.Team || meta.Template != src.Template || meta.Base != src.Base {
		return meta, fmt.Errorf("%w: the stored checkpoint is not kept checkpoint %s of template %q", ErrKeptIncompatible, src.KeptID, src.Template)
	}
	meta = meta.carried()
	meta.Stored, meta.Cache = true, true
	return meta, nil
}

// adoptFetchedKept makes a fetched kept checkpoint (dir, under the kept stage) this host's cache of it, as a keep makes
// a copy: in the team's trust domain on a jailed host, under the kept folder otherwise, booked and recorded stored.
// ErrIDTaken: the host has a copy already (another create fetched it meanwhile).
func (m *Manager) adoptFetchedKept(dir string, meta KeptMetadata) error {
	id := meta.ID
	root := m.localRoot()
	entry := &keptCheckpoint{}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	m.keptMu.Lock()
	if m.kept[id] != nil || m.keptHeld[id] {
		m.keptMu.Unlock()
		return ErrIDTaken
	}
	if m.kept == nil {
		m.kept = make(map[string]*keptCheckpoint)
	}
	m.kept[id] = entry
	m.keptMu.Unlock()
	defer func() {
		if entry.src == nil {
			m.keptMu.Lock()
			delete(m.kept, id)
			m.keptMu.Unlock()
		}
	}()
	want, err := checkpointBytes(dir)
	if err != nil {
		return fmt.Errorf("%w: the stored checkpoint: %v", ErrKeptIncompatible, err)
	}
	booked, err := m.bookKeptDisk(want)
	if err != nil {
		// No room for the cache here is no room for the restore: another host may have it.
		return fmt.Errorf("%w: %v", ErrDiskFull, err)
	}
	meta.BookedBytes = booked
	src := CheckpointSource{Metadata: meta}
	if importer, ok := m.rt.(jailedKeptRuntime); ok && m.isShared() {
		var kept vm.Local
		kept, err = importer.importFetchedCheckpoint(meta.Team, id, dir, meta.VCPUs, meta.MemMiB)
		if err == nil {
			src.Jailed = &kept
		}
		err = keepQuotaError(err)
	} else {
		kdir := filepath.Join(root, keptDirName)
		if err = makeKeptDir(root, kdir); err == nil {
			src.Dir = filepath.Join(kdir, id)
			err = os.Rename(dir, src.Dir)
		}
	}
	if err != nil {
		m.giveKeptDisk(booked)
		if errors.Is(err, ErrKeptFull) {
			err = fmt.Errorf("%w: %v", ErrDiskFull, err)
		}
		return err
	}
	bytes, err := checkpointBytes(src.path())
	if err == nil {
		err = m.saveKept(src)
	}
	if err != nil {
		if removeErr := m.removeKept(src); removeErr != nil {
			m.keptMu.Lock()
			entry.src, entry.bytes, entry.booked, entry.broken = &src, bytes, booked, true
			m.keptMu.Unlock()
			return errors.Join(err, removeErr)
		}
		m.giveKeptDisk(booked)
		return err
	}
	m.keptMu.Lock()
	entry.src, entry.bytes, entry.booked = &src, bytes, booked
	m.keptMu.Unlock()
	return nil
}
