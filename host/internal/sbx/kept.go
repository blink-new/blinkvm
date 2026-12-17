package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

var (
	ErrKeepSecrets = errors.New("keep_copies_secrets: this sandbox may still hold values from secrets")
	// ErrKeepPolicy is a keep of a sandbox with an egress policy (an allow-list, secret rules, AI access off): a kept
	// checkpoint carries only the slot's network policy, so a sandbox restored from it would run without the rest.
	ErrKeepPolicy       = errors.New("keep_copies_secrets: this sandbox has an egress policy a kept checkpoint cannot carry")
	ErrKeptFull         = errors.New("kept_full: no room for the kept checkpoint")
	ErrKeptIncompatible = errors.New("kept_incompatible: this host cannot restore the checkpoint")
	ErrKeptNotFound     = errors.New("kept_not_found: kept checkpoint not found")
	// ErrStoredUnavailable is a restore from the store that could not reach it: another try may.
	ErrStoredUnavailable = errors.New("stored_unavailable: the checkpoint store cannot be reached")
	// ErrNetworkChanged is a keep under a network lock (netOp) older than a network change the sandbox took since.
	ErrNetworkChanged = errors.New("network_changed: the sandbox took a newer network change than the keep's")
)

const (
	keptDirName  = "kept"
	keptMetaDir  = "kept-meta"
	keptMetaName = "kept.json"
	keptStageDir = ".kept-stage"
)

// KeptMetadata describes the VM state of a named checkpoint and its owner.
type KeptMetadata struct {
	ID           string           `json:"id"`
	Name         string           `json:"name"`
	Team         string           `json:"team"`
	SourceID     string           `json:"sourceId"`
	Template     string           `json:"template"`
	Base         string           `json:"base"`
	VMM          string           `json:"vmm"`
	StoredFormat int              `json:"storedFormat"`
	VCPUs        int              `json:"vcpus"`
	MemMiB       int              `json:"memMiB"`
	Shape        control.SizeSpec `json:"shape"`
	Arch         string           `json:"arch"`
	Workdir      string           `json:"workdir"`
	HadSecrets   bool             `json:"hadSecrets"`
	NetNone      bool             `json:"netNone"`
	AllowVPC     bool             `json:"allowVPC"`
	CreatedAt    time.Time        `json:"createdAt"`
	// Stored says the store holds the checkpoint (kept-stored): from then on this copy is a cache that may go.
	// StoredBytes is the size of its chain in the store, which billing counts (never the copy's own size).
	Stored      bool  `json:"stored,omitempty"`
	StoredBytes int64 `json:"storedBytes,omitempty"`
	// Cache marks a copy a restore fetched from the store, not the one its keep made.
	Cache bool `json:"cache,omitempty"`
	// Unstorable is why the store never gets the checkpoint (kept-unstorable, reported once): the copy stays the only
	// one, and nothing tries to store it again.
	Unstorable string `json:"unstorable,omitempty"`
	// BookedBytes is what the copy holds of the host's shared disk budget (a jailed host), booked again after a restart.
	BookedBytes int64 `json:"bookedBytes,omitempty"`
}

// carried is the metadata as the copy carries it to the store and other hosts: without what only this host's copy has.
func (k KeptMetadata) carried() KeptMetadata {
	k.Stored, k.StoredBytes, k.Cache, k.Unstorable, k.BookedBytes = false, 0, false, "", 0
	return k
}

// Network is the slot's network policy the copy was frozen with ({mode, allowVpc?}), which a restore of it gets.
func (k KeptMetadata) Network() map[string]any {
	net := map[string]any{"mode": "open"}
	if k.NetNone {
		net["mode"] = "none"
	}
	if k.AllowVPC {
		net["allowVpc"] = true
	}
	return net
}

// CheckpointSource supplies read-only VM state from a directory or a kept trust-domain checkpoint.
type CheckpointSource struct {
	Metadata KeptMetadata
	Dir      string
	Jailed   *vm.Local
}

func (s CheckpointSource) path() string {
	if s.Jailed != nil {
		return s.Jailed.Path()
	}
	return s.Dir
}

type keptCheckpoint struct {
	mu    sync.RWMutex
	src   *CheckpointSource
	bytes int64
	// booked is what the copy holds of the host's shared disk budget, given back exactly when its files go.
	booked int64
	// broken is a keep that failed and whose files could not be removed: only DeleteKept sees it, and removes them.
	broken bool
}

// KeptInfo is a named checkpoint's inventory entry.
type KeptInfo struct {
	control.KeptReport
	CreatedAt time.Time `json:"createdAt"`
}

type keptSnapshotter interface {
	checkpointForCopy(ctx context.Context, pausedInMemory, local bool, record []byte) (vm.Local, bool, error)
}

type checkpointRestorer interface {
	RestoreCheckpoint(ctx context.Context, id string, src CheckpointSource) (Clone, error)
}

type jailedKeptRuntime interface {
	importNamedCheckpoint(team, id string, src vm.Local) (vm.Local, error)
	// importFetchedCheckpoint takes a checkpoint fetched from the store (dir, written by this host) into team's trust
	// domain as kept checkpoint id.
	importFetchedCheckpoint(team, id, dir string, vcpus, memMiB int) (vm.Local, error)
	findNamedCheckpoint(team, id string) (vm.Local, bool)
}

// keptDiskBooker is a runtime whose kept checkpoints hold part of a shared disk budget (a jailed host's): each copy
// books its exact bytes before it is made and gives back exactly what it booked when its files go.
type keptDiskBooker interface {
	bookKeptDisk(bytes int64) (booked int64, ok bool)
	giveKeptDisk(bytes int64)
}

// keptIDSuffix is the length of a kept checkpoint ID's "-k<16 hex>" end.
const keptIDSuffix = 18

// IsKeptID reports whether id names a kept checkpoint of any host: the controller mints it sandbox-style,
// "<host id>-k<16 lowercase hex>" (at most 80 characters; a host id of letters, digits, '-' and '_'), which no sandbox
// ID ("<host id>-<16 hex>") can be. A restore from the store, and stored-keys, name other hosts' kept IDs.
func IsKeptID(id string) bool {
	if len(id) <= keptIDSuffix || len(id) > 80 || !validIDHex(id[len(id)-16:]) || id[len(id)-keptIDSuffix:len(id)-16] != "-k" {
		return false
	}
	for i := 0; i < len(id)-keptIDSuffix; i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return id[0] != '-' && id[0] != '_'
}

// ownKeptID reports whether id is this host's exact kept-ID form, "<this host's id>-k<16 lowercase hex>": the only form
// a keep here may take, never matched by prefix.
func (m *Manager) ownKeptID(id string) bool {
	hex, ok := strings.CutPrefix(id, m.prefix+"-k")
	return ok && validIDHex(hex)
}

func (m *Manager) keptBase(base, template, dir string) (string, error) {
	if base == "" {
		return "", fmt.Errorf("%w: template %q has no base version", ErrKeptIncompatible, template)
	}
	if m.o.CheckpointBase != nil {
		return m.o.CheckpointBase(base, dir)
	}
	return base, nil
}

// carriesEgressPolicy says whether s has an egress policy beyond its slot's mode and allowVpc (IP rules, an allow-list,
// secret rules, AI access off, or one required and not yet in place), which a kept checkpoint cannot carry; the caller
// holds s.mu.
func (m *Manager) carriesEgressPolicy(s *sandbox) bool {
	if s.secretPolicyRequired || !s.ipRules.Empty() {
		return true
	}
	proxy, _ := m.secretProxyState()
	if proxy == nil {
		return false
	}
	if proxy.HasPolicy(s.id) || proxy.IsAllowlist(s.id) {
		return true
	}
	_, ok := proxy.PolicySummary(s.id)
	return ok
}

// bookKeptDisk books n bytes of the host's shared disk budget for a kept copy: what it booked (0 on a host without
// one), or ErrKeptFull when the budget has no room.
func (m *Manager) bookKeptDisk(n int64) (int64, error) {
	b, ok := m.rt.(keptDiskBooker)
	if !ok || n <= 0 {
		return 0, nil
	}
	booked, ok := b.bookKeptDisk(n)
	if !ok {
		return 0, fmt.Errorf("%w: the host's disk budget has no %d MiB for it", ErrKeptFull, (n+(1<<20)-1)>>20)
	}
	return booked, nil
}

func (m *Manager) giveKeptDisk(n int64) {
	if b, ok := m.rt.(keptDiskBooker); ok && n > 0 {
		b.giveKeptDisk(n)
	}
}

// Keep copies the sandbox's current checkpoint into a named host artifact, under the controller's network lock netOp:
// a sandbox that took a newer network change since is refused (ErrNetworkChanged). A copy that holds the host's shared
// disk budget books its bytes first. The store, when there is one, is told of it (KeptStore.Kept) and stores it in the
// background.
func (m *Manager) Keep(ctx context.Context, o Owner, sourceID, id, name string, withSecrets bool, netOp int64) (KeptMetadata, int64, error) {
	if !m.ownKeptID(id) {
		return KeptMetadata{}, 0, ErrBadID
	}
	if strings.TrimSpace(name) == "" {
		return KeptMetadata{}, 0, errors.New("a checkpoint name is required")
	}
	parent, err := m.get(o, sourceID)
	if err != nil {
		return KeptMetadata{}, 0, err
	}
	entry := &keptCheckpoint{}
	entry.mu.Lock()
	m.keptMu.Lock()
	if m.kept[id] != nil || m.keptHeld[id] {
		m.keptMu.Unlock()
		entry.mu.Unlock()
		return KeptMetadata{}, 0, ErrIDTaken
	}
	if m.kept == nil {
		m.kept = make(map[string]*keptCheckpoint)
	}
	m.kept[id] = entry
	m.keptMu.Unlock()
	meta, bytes, err := m.keep(ctx, o, parent, entry, sourceID, id, name, withSecrets, netOp)
	if entry.src == nil {
		m.keptMu.Lock()
		delete(m.kept, id)
		m.keptMu.Unlock()
	}
	entry.mu.Unlock()
	if err != nil {
		return KeptMetadata{}, 0, err
	}
	if ks := m.keptStoreOf(); ks != nil {
		ks.Kept(meta)
	}
	return meta, bytes, nil
}

// keep is Keep under entry's lock.
func (m *Manager) keep(ctx context.Context, o Owner, parent *sandbox, entry *keptCheckpoint, sourceID, id, name string, withSecrets bool, netOp int64) (KeptMetadata, int64, error) {
	parent.mu.Lock()
	defer parent.mu.Unlock()
	if _, err := m.validateParentForForkLocked(parent, o.Team); err != nil {
		return KeptMetadata{}, 0, err
	}
	// The controller read the sandbox's network under its lock at netOp: a change applied here since would leave the
	// copy with a policy it never read.
	if parent.netOp > netOp {
		return KeptMetadata{}, 0, ErrNetworkChanged
	}
	if parent.hadSecrets && !withSecrets {
		return KeptMetadata{}, 0, ErrKeepSecrets
	}
	if m.carriesEgressPolicy(parent) {
		return KeptMetadata{}, 0, ErrKeepPolicy
	}
	snapshotter, ok := parent.clone.(keptSnapshotter)
	root := m.localRoot()
	if !ok || root == "" {
		return KeptMetadata{}, 0, ErrForkUnsupported
	}

	local := parent.idle.state == StateLocal
	paused := !local && (parent.paused || parent.idle.state == StateWarm)
	// As a fork: a clean checkpoint taken while the VM stayed paused is copied again, with no new one (ForkReusable).
	reusable := false
	if fr, ok := parent.clone.(interface{ ForkReusable() bool }); ok && paused {
		reusable = fr.ForkReusable()
	}
	var record []byte
	if !local && !reusable {
		m.mu.Lock()
		need, ok := m.diskTakesMoveLocked(parent)
		m.mu.Unlock()
		if !ok {
			return KeptMetadata{}, 0, ErrDiskFull
		}
		defer func() {
			m.mu.Lock()
			m.diskMoving -= need
			m.mu.Unlock()
		}()
		parent.gen, parent.checkpointN = m.nextGen(parent), m.clock().UnixNano()
		record = recordOf(parent)
	}
	snapshot, checkpointed, err := snapshotter.checkpointForCopy(ctx, paused, local, record)
	if checkpointed {
		m.noteCheckpointed(parent)
		parent.checkpointed.Store(true)
	}
	if err != nil {
		return KeptMetadata{}, 0, keepQuotaError(err)
	}
	baseMark := parent.checkpointBase
	if baseMark == "" {
		baseMark = m.baseOf(parent.template)
	}
	vmm := parent.checkpointVMM
	if vmm == "" {
		vmm = m.o.CheckpointVMM
	}
	if vmm == "" && m.o.CheckpointFormat != 0 {
		return KeptMetadata{}, 0, fmt.Errorf("%w: the host has no VMM build mark", ErrKeptIncompatible)
	}
	base, err := m.keptBase(baseMark, parent.template, snapshot.Path())
	if err != nil {
		return KeptMetadata{}, 0, err
	}
	meta := KeptMetadata{
		ID: id, Name: name, Team: o.Team, SourceID: sourceID, Template: parent.template,
		Base: base, VMM: vmm, StoredFormat: m.o.CheckpointFormat, Arch: m.o.CheckpointArch,
		VCPUs: snapshot.VCPUs, MemMiB: snapshot.MemMiB,
		Shape:   control.SizeSpec{VCPUs: snapshot.VCPUs, MemMiB: snapshot.MemMiB},
		Workdir: parent.workdir, HadSecrets: parent.hadSecrets,
		NetNone: parent.netNone, AllowVPC: parent.allowVPC, CreatedAt: m.clock().UTC(),
	}
	// Reflinked files use the existing blocks. Reserve room for the small files written by the copy.
	releaseDisk, err := m.ReserveDisk(diskSlackMiB << 20)
	if err != nil {
		return KeptMetadata{}, 0, err
	}
	defer releaseDisk()
	// The copy shares the checkpoint's blocks only until the sandbox writes over them: it books its whole size.
	want, err := checkpointBytes(snapshot.Path())
	if err != nil {
		return KeptMetadata{}, 0, err
	}
	booked, err := m.bookKeptDisk(want)
	if err != nil {
		return KeptMetadata{}, 0, err
	}
	meta.BookedBytes = booked
	src, err := m.copyKept(root, id, o.Team, snapshot, meta)
	if err != nil {
		m.giveKeptDisk(booked)
		return KeptMetadata{}, 0, err
	}
	bytes, err := checkpointBytes(src.path())
	if err == nil {
		err = m.saveKept(src)
	}
	if err != nil {
		if removeErr := m.removeKept(src); removeErr != nil {
			// Its files and what it booked stay, under an entry only a delete sees, which removes them and is answered
			// only once they are gone: never a delete answered while they are still charged.
			m.keptMu.Lock()
			entry.src, entry.bytes, entry.booked, entry.broken = &src, bytes, booked, true
			m.keptMu.Unlock()
			return KeptMetadata{}, 0, errors.Join(err, removeErr)
		}
		m.giveKeptDisk(booked)
		return KeptMetadata{}, 0, err
	}
	m.keptMu.Lock()
	entry.src, entry.bytes, entry.booked = &src, bytes, booked
	m.keptMu.Unlock()
	return meta, bytes, nil
}

// copyKept makes the kept copy of snapshot: in team's trust domain on a jailed host, under root's kept folder otherwise.
func (m *Manager) copyKept(root, id, team string, snapshot vm.Local, meta KeptMetadata) (CheckpointSource, error) {
	src := CheckpointSource{Metadata: meta}
	if snapshot.Team != 0 {
		importer, ok := m.rt.(jailedKeptRuntime)
		if !ok {
			return src, ErrForkUnsupported
		}
		kept, err := importer.importNamedCheckpoint(team, id, snapshot)
		if err != nil {
			return src, keepQuotaError(err)
		}
		src.Jailed = &kept
		return src, nil
	}
	dir := filepath.Join(root, keptDirName)
	if err := makeKeptDir(root, dir); err != nil {
		return src, err
	}
	src.Dir = filepath.Join(dir, id)
	return src, cloneCheckpointForFork(snapshot.Dir, src.Dir)
}

func keepQuotaError(err error) error {
	if errors.Is(err, unix.EDQUOT) {
		return fmt.Errorf("%w: %w", ErrKeptFull, err)
	}
	return err
}

func makeKeptDir(root, dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return syncDir(root)
}

// saveKept makes a new copy's files durable, then writes its metadata last: a copy without metadata is an
// unfinished keep.
func (m *Manager) saveKept(src CheckpointSource) error {
	if src.Jailed == nil {
		if err := syncTree(src.Dir); err != nil {
			return err
		}
		if err := syncDir(filepath.Dir(src.Dir)); err != nil {
			return err
		}
	}
	return m.writeKeptMeta(src)
}

// keptMetaPath is where src's metadata is: kept.json in its folder, or kept-meta/<id>.json for a jailed copy.
func (m *Manager) keptMetaPath(src CheckpointSource) string {
	if src.Jailed != nil {
		return filepath.Join(m.localRoot(), keptMetaDir, src.Metadata.ID+".json")
	}
	return filepath.Join(src.Dir, keptMetaName)
}

func (m *Manager) writeKeptMeta(src CheckpointSource) error {
	if src.Jailed != nil {
		root := m.localRoot()
		if err := makeKeptDir(root, filepath.Join(root, keptMetaDir)); err != nil {
			return err
		}
	}
	body, err := json.Marshal(src.Metadata)
	if err != nil {
		return err
	}
	return replaceSynced(m.keptMetaPath(src), body)
}

// removeAllKept and removeJailedKept remove a kept copy's files (replaced in tests to fail).
var (
	removeAllKept    = os.RemoveAll
	removeJailedKept = func(l *vm.Local) error { return l.Remove() }
)

func (m *Manager) removeKept(src CheckpointSource) error {
	if src.Jailed == nil {
		if err := removeAllKept(src.Dir); err != nil {
			return err
		}
		return syncDir(filepath.Dir(src.Dir))
	}
	if err := removeJailedKept(src.Jailed); err != nil {
		return err
	}
	dir := filepath.Join(m.localRoot(), keptMetaDir)
	return removeKeptMetadata(dir, src.Metadata.ID+".json")
}

func removeKeptMetadata(dir, name string) error {
	if err := os.Remove(filepath.Join(dir, name)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return syncDir(dir)
}

func (m *Manager) findKept(id string) *keptCheckpoint {
	m.keptMu.Lock()
	defer m.keptMu.Unlock()
	return m.kept[id]
}

// DeleteKept removes a team's named checkpoint once any restore using it has finished copying. A checkpoint not on
// this host is already deleted; one whose files cannot be removed is an error, and stays for the next try. The store's
// copy is never touched here. Once no copy is here, the store forgets the team's keys for it (ForgetKeys): those a
// restore that made no copy was sent (its keys came late, or the store could not be read), and any that come later.
func (m *Manager) DeleteKept(team, id string) error {
	_, err := m.dropKept(team, id, false)
	if err == nil && team != "" && IsKeptID(id) && m.findKept(id) == nil {
		if ks := m.keptStoreOf(); ks != nil {
			ks.ForgetKeys(team, id)
		}
	}
	return err
}

// dropKept removes a kept copy's files and gives back what it booked; with onlyStored it removes only a copy the store
// holds (a cache). It reports whether it removed one.
func (m *Manager) dropKept(team, id string, onlyStored bool) (bool, error) {
	e := m.findKept(id)
	if e == nil {
		return false, nil
	}
	e.mu.Lock()
	if e.src == nil || (team != "" && e.src.Metadata.Team != team) || (onlyStored && (e.broken || !e.src.Metadata.Stored)) {
		e.mu.Unlock()
		return false, nil
	}
	if err := m.removeKept(*e.src); err != nil {
		e.mu.Unlock()
		return false, err
	}
	team, booked := e.src.Metadata.Team, e.booked
	m.keptMu.Lock()
	e.src, e.booked = nil, 0
	if m.kept[id] == e {
		delete(m.kept, id)
	}
	m.keptMu.Unlock()
	e.mu.Unlock()
	m.giveKeptDisk(booked)
	m.mu.Lock()
	m.freedLocked()
	m.mu.Unlock()
	m.poke()
	if ks := m.keptStoreOf(); ks != nil {
		ks.Dropped(team, id)
	}
	return true, nil
}

// ListKept lists named checkpoints belonging to team (all teams when team is empty).
func (m *Manager) ListKept(team string) []KeptInfo {
	m.keptMu.Lock()
	defer m.keptMu.Unlock()
	out := make([]KeptInfo, 0, len(m.kept))
	for _, e := range m.kept {
		if e.src == nil || e.broken {
			continue
		}
		meta := e.src.Metadata
		if team == "" || meta.Team == team {
			r := control.KeptReport{ID: meta.ID, Team: meta.Team, Name: meta.Name, Bytes: e.bytes, Stored: meta.Stored,
				Cache: meta.Cache}
			if meta.Stored {
				r.StoredBytes = meta.StoredBytes
			}
			out = append(out, KeptInfo{KeptReport: r, CreatedAt: meta.CreatedAt})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// KeptInventory is the host's inventory of named checkpoints.
func (m *Manager) KeptInventory() *control.KeptInventory {
	if m == nil {
		return nil
	}
	entries := m.ListKept("")
	out := make([]control.KeptReport, 0, len(entries))
	for _, entry := range entries {
		out = append(out, entry.KeptReport)
	}
	return &control.KeptInventory{Kept: out}
}

func checkpointBytes(dir string) (int64, error) {
	var bytes int64
	for _, name := range checkpointCoreFiles {
		var st unix.Stat_t
		err := unix.Lstat(filepath.Join(dir, name), &st)
		if errors.Is(err, os.ErrNotExist) && !requiredCheckpointFile(name) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			return 0, fmt.Errorf("checkpoint file %s is not regular", name)
		}
		bytes += st.Blocks * 512
	}
	return bytes, nil
}

// readKeptMeta reads a kept copy's metadata at a restart (replaced in tests to fail).
var readKeptMeta = os.ReadFile

// recoverKept takes back the kept copies a restart finds. A copy goes only on proof it is not one: its metadata is
// missing (a keep that never finished: metadata is written last) or invalid, its trust domain keeps no such
// checkpoint, or a file every checkpoint has is gone. A copy that cannot be read (an I/O error) is never removed: it
// stays, unlisted and kept from every sweep, for the next restart.
func (m *Manager) recoverKept(root string) {
	if err := os.RemoveAll(filepath.Join(root, keptStageDir)); err != nil {
		log.Printf("error: removing staged kept checkpoints: %v", err)
	}
	hold := func(id string, err error) {
		log.Printf("error: kept checkpoint %s is kept but not served after a restart: %v", id, err)
		m.keptMu.Lock()
		if m.keptHeld == nil {
			m.keptHeld = map[string]bool{}
		}
		m.keptHeld[id] = true
		m.keptMu.Unlock()
	}
	// lost notes a copy removed below whose checkpoint the store did not hold: the controller hears it is lost.
	lost := func(meta KeptMetadata) {
		if meta.Stored || meta.Team == "" {
			return
		}
		m.keptMu.Lock()
		m.keptLost = append(m.keptLost, control.KeptReport{ID: meta.ID, Team: meta.Team, Name: meta.Name})
		m.keptMu.Unlock()
	}
	// load takes the copy back (true), or says whether there is proof it is no copy (gone).
	load := func(path, id string, src CheckpointSource) (ok, gone bool) {
		body, err := readKeptMeta(path)
		if errors.Is(err, os.ErrNotExist) {
			return false, true
		}
		if err != nil {
			hold(id, err)
			return false, false
		}
		if json.Unmarshal(body, &src.Metadata) != nil || src.Metadata.ID != id || src.Metadata.Team == "" {
			return false, true
		}
		if src.Dir == "" {
			rt, ok := m.rt.(jailedKeptRuntime)
			if !ok {
				return false, true
			}
			local, ok := rt.findNamedCheckpoint(src.Metadata.Team, id)
			if !ok {
				lost(src.Metadata)
				return false, true
			}
			src.Jailed = &local
		}
		bytes, err := checkpointBytes(src.path())
		if errors.Is(err, os.ErrNotExist) {
			lost(src.Metadata)
			return false, true
		}
		if err != nil {
			hold(id, err)
			return false, false
		}
		booked, err := m.bookKeptDisk(src.Metadata.BookedBytes)
		if err != nil {
			// Kept and served all the same: what it holds is on the disk already, and what it booked is what it gives.
			log.Printf("error: kept checkpoint %s: %v", id, err)
		}
		m.keptMu.Lock()
		if m.kept == nil {
			m.kept = make(map[string]*keptCheckpoint)
		}
		m.kept[id] = &keptCheckpoint{src: &src, bytes: bytes, booked: booked}
		m.keptMu.Unlock()
		return true, false
	}
	dir := filepath.Join(root, keptDirName)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if !m.isShared() && e.IsDir() && IsKeptID(e.Name()) {
			if ok, gone := load(filepath.Join(path, keptMetaName), e.Name(), CheckpointSource{Dir: path}); ok || !gone {
				continue
			}
		}
		if err := os.RemoveAll(path); err != nil {
			log.Printf("error: removing orphaned kept checkpoint %s: %v", e.Name(), err)
		}
	}
	dir = filepath.Join(root, keptMetaDir)
	entries, _ = os.ReadDir(dir)
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if ok && e.Type().IsRegular() && IsKeptID(id) {
			if ok, gone := load(filepath.Join(dir, e.Name()), id, CheckpointSource{}); ok || !gone {
				continue
			}
		}
		if err := removeKeptMetadata(dir, e.Name()); err != nil {
			log.Printf("error: removing orphaned kept checkpoint metadata %s: %v", e.Name(), err)
		}
	}
}

func (m *Manager) referencesNamedCheckpoint(team, id, name, key string) bool {
	if name != namedCheckpointName {
		return false
	}
	m.keptMu.Lock()
	held := m.keptHeld[id]
	m.keptMu.Unlock()
	if held {
		return true
	}
	e := m.findKept(id)
	if e == nil {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.src != nil && e.src.Jailed != nil && e.src.Metadata.Team == team && e.src.Jailed.Entry() == key
}

const namedCheckpointName = "kept"
