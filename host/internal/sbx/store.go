package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/quarantine"
	"github.com/blink-new/blinkvm/host/internal/secretproxy"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// The stored-state hooks (issue 70): a paused sandbox survives its host when its checkpoints are kept in a store
// beside the host. The store itself (upload rounds, compaction, fetches) is another package; the manager tells it of
// each new durable checkpoint and of each delete, serves a sandbox fetched from it, and checkpoints everything at
// once for an interruption notice or a drain.
//
// The epoch fences a sandbox that moves between hosts (issue 70, the fence): it only grows, with each wake on another
// host, and is kept in the sandbox's local record. The store refuses an upload below its head epoch.

// storedRef names a sandbox's state for the store (StateStore). Callers must not hold m.mu.
func (m *Manager) storedRef(s *sandbox) StoredRef {
	return StoredRef{Team: s.owner.Team, ID: s.id, Template: s.template, Base: m.baseOf(s.template)}
}

func (m *Manager) baseOf(template string) string {
	m.mu.Lock()
	baseOf := m.o.BaseOf
	m.mu.Unlock()
	if baseOf != nil {
		return baseOf(template)
	}
	return template
}

// noteCheckpointed tells the store of s's newest durable checkpoint, at its epoch; the caller holds s.mu, and the store
// only queues the work (StateStore). A jailed sandbox's checkpoint is in two places, its record under the local root
// and its files in its team's kept folder (storeSourcer): the store gets one folder with both (stageJailedForStore).
func (m *Manager) noteCheckpointed(s *sandbox) {
	store := m.stateStore()
	if store == nil {
		return
	}
	// The store names no base for its template on this host (BaseOf answers ""): a chain uploaded over a base this host
	// cannot name rightly would be one no peer wakes, so its checkpoints stay local, as before the store.
	ref := m.storedRef(s)
	if ref.Base == "" {
		return
	}
	dir := checkpointDirOf(s)
	if dir == "" {
		return
	}
	src := dir
	if ss, ok := s.clone.(storeSourcer); ok {
		if kept, meta := ss.StoreSource(); kept != "" && meta == dir {
			staged, err := stageJailedForStore(m.localRoot(), s.id, kept, meta)
			if err != nil {
				log.Printf("error: sandbox %s: its jailed checkpoint %s could not be staged for the store: %v", s.id, filepath.Base(dir), err)
				m.offerUnstoredAgainLocked(s)
				return
			}
			defer os.RemoveAll(staged)
			src = staged
		}
	}
	if err := store.Checkpointed(context.Background(), ref, epochOf(s.epoch.Load()), s.gen,
		s.checkpointN, src); err != nil {
		log.Printf("error: sandbox %s: the store did not take its checkpoint %s: %v", s.id, filepath.Base(dir), err)
		m.offerUnstoredAgainLocked(s)
	} else {
		s.storeNoted = true
	}
}

// offerUnstoredAgainLocked keeps a paused sandbox on local disk whose checkpoint the store did not take in the store's
// turn: it is offered again (recoveredStoreDue, then idleStoreLocal with its backoff) until the store takes it. A failed
// store never ends a sandbox, and never leaves its only copy on this disk without another try. The caller holds s.mu.
func (m *Manager) offerUnstoredAgainLocked(s *sandbox) {
	if s.gone || s.storeNoted || !userPaused(s) || s.idle.state != StateLocal || !s.unstoredAt.IsZero() {
		return
	}
	s.unstoredAt = m.clock()
}

// noteCheckpointedUnlocked is noteCheckpointed with its copy (a jailed checkpoint's staging, the store's reflink and
// syncs) run with the sandbox's lock released under an operation, so a slow disk never holds the host's report or
// listings; the caller holds s.mu, and holds it again on return. An owner's pause uses it.
func (m *Manager) noteCheckpointedUnlocked(s *sandbox) {
	store := m.stateStore()
	if store == nil {
		return
	}
	ref := m.storedRef(s)
	if ref.Base == "" {
		return
	}
	dir := checkpointDirOf(s)
	if dir == "" {
		return
	}
	var kept, meta string
	if ss, ok := s.clone.(storeSourcer); ok {
		kept, meta = ss.StoreSource()
	}
	id, epoch, gen, n, root := s.id, epochOf(s.epoch.Load()), s.gen, s.checkpointN, m.localRoot()
	taken := false
	_ = unlockedIO(s, opStorePaused, func() error {
		src := dir
		if kept != "" && meta == dir {
			staged, err := stageJailedForStore(root, id, kept, meta)
			if err != nil {
				log.Printf("error: sandbox %s: its jailed checkpoint %s could not be staged for the store: %v", id, filepath.Base(dir), err)
				return nil
			}
			defer os.RemoveAll(staged)
			src = staged
		}
		if err := store.Checkpointed(context.Background(), ref, epoch, gen, n, src); err != nil {
			log.Printf("error: sandbox %s: the store did not take its checkpoint %s: %v", id, filepath.Base(dir), err)
			return nil
		}
		taken = true
		return nil
	})
	if taken && s.gen == gen && s.checkpointN == n {
		s.storeNoted = true
	} else if !taken {
		m.offerUnstoredAgainLocked(s)
	}
}

// recordShape is the shape a checkpoint's record names: the VM's own, which its next checkpoints and forks carry. A
// record written before records kept one gives none (zero), never the host's size for its template now: a daemon that
// restarted with the template resized would stamp the VM's later checkpoints with a shape it was not made with, and a
// host of the right shape would refuse them. Without one, checkpoints are checked on their memory alone.
func recordShape(rec localRecord) Size {
	if rec.VCPUs > 0 && rec.MemMiB > 0 {
		return Size{VCPUs: rec.VCPUs, MemMiB: rec.MemMiB}
	}
	return Size{}
}

// checkpointShapeFits refuses a fetched checkpoint this host cannot restore exactly: its memory (checkpointMemoryFits)
// and, when its record names them, its vCPUs and memory must be the shape this host gives its template (size). A
// refused checkpoint makes the recovery try another host. A host that names no size for the template is not checked.
func checkpointShapeFits(dir string, rec localRecord, size Size) error {
	if err := checkpointMemoryFits(dir, rec.Template, size.MemMiB); err != nil {
		return err
	}
	if size.VCPUs > 0 && rec.VCPUs > 0 && rec.VCPUs != size.VCPUs {
		return fmt.Errorf("checkpoint_shape_mismatch: the checkpoint's VM has %d vCPUs, this host gives template %q %d",
			rec.VCPUs, rec.Template, size.VCPUs)
	}
	if size.MemMiB > 0 && rec.MemMiB > 0 && rec.MemMiB != size.MemMiB {
		return fmt.Errorf("checkpoint_shape_mismatch: the checkpoint's VM has %d MiB, this host gives template %q %d MiB",
			rec.MemMiB, rec.Template, size.MemMiB)
	}
	return nil
}

// checkpointMemoryFits refuses a fetched checkpoint whose guest memory (its memory file's size) is not the memory this
// host gives template (memMiB): restored into another shape, the VM would hold more memory than the host counts for it,
// or less than its snapshot names. A host that names no size for the template (memMiB 0) is not checked here.
func checkpointMemoryFits(dir, template string, memMiB int) error {
	if memMiB <= 0 {
		return nil
	}
	fi, err := os.Stat(filepath.Join(dir, "mem"))
	if err != nil {
		return fmt.Errorf("checkpoint_shape_unknown: the checkpoint has no memory file: %w", err)
	}
	if want := int64(memMiB) << 20; fi.Size() != want {
		return fmt.Errorf("checkpoint_shape_mismatch: the checkpoint's memory is %d MiB, this host gives template %q %d MiB",
			fi.Size()>>20, template, memMiB)
	}
	return nil
}

// storeSourcer is a jailed clone: the kept folder that holds its checkpoint's files (a descriptor path) and the folder
// of that checkpoint's record under the local root, or "" for none.
type storeSourcer interface {
	StoreSource() (kept, meta string)
}

// storedImporter is a jailed runtime: before a checkpoint fetched from the store is adopted, its files become a kept
// checkpoint in the team's trust domain and the folder keeps only its record and local.json (AdoptLocal). undo removes
// that kept checkpoint again, for an adoption that fails before the sandbox is served.
type storedImporter interface {
	ImportStored(team, id, dir string) (undo func() error, err error)
}

// jailedStoreStage holds the folders stageJailedForStore makes under the local root; a restart clears it.
const jailedStoreStage = ".jailed-store"

// jailedMetaFile reports whether name is one of the files of a checkpoint's record folder, which stay under the local
// root, rather than a file of the checkpoint itself, which a jailed host keeps in the team's domain.
func jailedMetaFile(name string) bool {
	switch name {
	case recordName, wakingName, retiredName, wakeName, "local.json", scratchName, spentName:
		return true
	}
	return false
}

// hostLocalFile reports whether name is a record-folder file that means something on this host only: its jailed
// checkpoint's place (local.json), a waking VM's process (wakeName), a running VM's scratch mark and a spent ID. The
// store never gets them; another host would read them as its own.
func hostLocalFile(name string) bool {
	switch name {
	case "local.json", wakeName, scratchName, spentName:
		return true
	}
	return false
}

// stageJailedForStore makes one folder with a jailed checkpoint's files (reflinked from the kept folder, never linked,
// so the kept files keep their one name) and its record files but this host's own (hostLocalFile), for the store to
// copy. The caller removes it.
func stageJailedForStore(root, id, kept, meta string) (string, error) {
	base := filepath.Join(root, jailedStoreStage)
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(base, fmt.Sprintf("%s-%d", id, time.Now().UnixNano()))
	if err := os.Mkdir(dst, 0o700); err != nil {
		return "", err
	}
	put := func(from string, keep func(string) bool) error {
		ents, err := os.ReadDir(from)
		if err != nil {
			return err
		}
		for _, e := range ents {
			if !e.Type().IsRegular() || !keep(e.Name()) {
				continue
			}
			if err := cloneOrCopy(filepath.Join(from, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return fmt.Errorf("%s: %w", e.Name(), err)
			}
		}
		return nil
	}
	if err := put(kept, func(n string) bool { return !jailedMetaFile(n) }); err != nil {
		_ = os.RemoveAll(dst)
		return "", err
	}
	if err := put(meta, func(n string) bool { return jailedMetaFile(n) && !hostLocalFile(n) }); err != nil {
		_ = os.RemoveAll(dst)
		return "", err
	}
	return dst, nil
}

// storedEnd tells the store a sandbox ended here, without its lock held. An owner delete, or a lifetime expiry on a
// host with no controller, asks the store to mark it deleted one epoch above this host's copy: the store's head takes
// that only while no other host holds a newer copy, and otherwise refuses it as stale. Only an explicit owner delete
// (endOwner) notifies OnDeleteRefused, so a stale host expiring an old epoch cannot cause the controller to delete a
// live, TTL-extended copy elsewhere. Every other end drops only this host's stored state (Forget).
func (m *Manager) storedEnd(ref StoredRef, epoch int64, why endReason) {
	store := m.stateStore()
	if store == nil {
		return
	}
	ctx := context.Background()
	var err error
	if why == endExpired && (m.o.Controlled || m.leasesOn.Load()) {
		// A lifetime's end (onTimeout delete, or paused past its retention) under a controller writes nothing to the
		// store: the controller ends the sandbox too (its expiry erase drops the sandbox's keys and sends its own
		// delete with a presigned head write), and this host holds no grant for a sandbox it has ended. Only this
		// host's stored state of it goes.
		err = store.Forget(ctx, ref, epoch)
	} else if why == endOwner || why == endExpired {
		if err = store.Delete(ctx, ref, epoch+1); err != nil && why == endOwner && m.o.OnDeleteRefused != nil {
			m.o.OnDeleteRefused(ref, err) // the delete must still reach the copy the head names
		}
	} else {
		err = store.Forget(ctx, ref, epoch)
	}
	if err != nil {
		log.Printf("error: sandbox %s: the store: %v", ref.ID, err)
	}
}

// ErrAdoptRefused refuses a sandbox fetched from the store that this host cannot serve as it is.
var ErrAdoptRefused = errors.New("adopt_refused")

// shapedAdoptable is the shape a fetched checkpoint of a shaped template (<base>~<v>c<m>m) runs at here, or why this
// host cannot serve it: it gives shapes up to that size (sandboxShapes), it serves the base (configured, or a team's
// own template on a host that takes them), and the checkpoint's recorded shape, when it names one, is the name's.
func (m *Manager) shapedAdoptable(rec localRecord) (Size, error) {
	base, size, ok := ParseShapedTemplate(rec.Template)
	if !ok {
		return Size{}, fmt.Errorf("shaped template %q has no valid shape", rec.Template)
	}
	lim := m.ShapeLimits()
	if lim.VCPUs <= 0 {
		return Size{}, fmt.Errorf("shaped template %q: this host serves no shapes", rec.Template)
	}
	if size.VCPUs > lim.VCPUs || size.MemMiB > lim.MemMiB {
		return Size{}, fmt.Errorf("shaped template %q: past this host's shapes (%d vCPUs, %d MiB)", rec.Template, lim.VCPUs, lim.MemMiB)
	}
	if !m.knows(base) && !(IsTeamTemplateName(base) && m.TakesTeamTemplates()) {
		return Size{}, fmt.Errorf("shaped template %q: base %q is not served on this host", rec.Template, base)
	}
	if got := recordShape(rec); got != (Size{}) && got != size {
		return Size{}, fmt.Errorf("shaped template %q: its checkpoint was taken at %d vCPUs, %d MiB", rec.Template, got.VCPUs, got.MemMiB)
	}
	return size, nil
}

// AdoptLocal serves a sandbox fetched from the store as local on this host (issue 70): dir, under the local root, is a
// whole checkpoint whose record names the sandbox and its owner. It takes the sandbox's place under the root with
// epoch written into its record, and is served as a restart serves a local sandbox: it starts no VM, and its first
// call wakes it through the memory and disk guards like any wake. A sandbox already held here, live or by a
// checkpoint, or deleted by its owner, or a copy whose epoch is above the one given, is refused, and dir stays.
func (m *Manager) AdoptLocal(o Owner, id, dir string, epoch int64) error {
	return m.adoptLocal(o, id, dir, epoch, nil)
}

// AdoptLocalForRecover is AdoptLocal that also folds RecoverAdopted's pre-activate record fields (updated expiry,
// lifetime, cleared interruption, sandbox.recovered event, and paused=true) into AdoptLocal's single replaceSynced
// write of sandbox.json when opts.Activate is true and the sandbox has not expired, avoiding a second fsync right
// before Activate.
func (m *Manager) AdoptLocalForRecover(o Owner, id, dir string, epoch int64, opts *RecoverOptions) error {
	return m.adoptLocal(o, id, dir, epoch, opts)
}

func (m *Manager) adoptLocal(o Owner, id, dir string, epoch int64, recoverOpts *RecoverOptions) error {
	r, ok := m.rt.(Recoverer)
	if !ok {
		return fmt.Errorf("%w: this host keeps no local sandboxes", ErrAdoptRefused)
	}
	root := r.LocalRoot()
	if id == "" || strings.ContainsAny(id, `/\`) || strings.HasPrefix(id, ".") {
		return fmt.Errorf("%w: invalid sandbox id %q", ErrAdoptRefused, id)
	}
	if filepath.Dir(dir) != root {
		return fmt.Errorf("%w: %s is not under the local root", ErrAdoptRefused, dir)
	}
	if !strings.HasPrefix(filepath.Base(dir), ".") {
		return fmt.Errorf("%w: staging directory %s must start with a dot", ErrAdoptRefused, filepath.Base(dir))
	}
	if err := m.checkTeam(o.Team); err != nil {
		return fmt.Errorf("%w: %v", ErrAdoptRefused, err)
	}
	// Periodic running checkpoints write their durable record under retiredName (vmruntime_linux.go); a fetched copy
	// may hold several record names (fetchedRecord), and serves under the newest.
	rec, recName, stale, err := fetchedRecord(dir)
	fromRetired := recName != recordName
	switch {
	case err != nil:
		return fmt.Errorf("%w: its record cannot be read: %v", ErrAdoptRefused, err)
	case rec.ID != id || rec.Team != o.Team || rec.Session != o.Session:
		return fmt.Errorf("%w: its record names sandbox %s of %s/%s", ErrAdoptRefused, rec.ID, rec.Team, rec.Session)
	case rec.Epoch > epoch:
		return fmt.Errorf("%w: the copy's epoch %d is above the one given, %d", ErrAdoptRefused, rec.Epoch, epoch)
	case isShapedTemplate(rec.Template):
		// A shaped sandbox's chain starts over an empty base named for its base template and shape, like any other: a
		// host that serves that base at that shape restores it without the shaped golden (issue 2059).
		size, err := m.shapedAdoptable(rec)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrAdoptRefused, err)
		}
		m.noteKeptSize(rec.Template, size)
	case !m.knows(rec.Template):
		if !m.canAdoptTeamTemplateWithoutGolden(rec) {
			return fmt.Errorf("%w: template %q is not configured on this host", ErrAdoptRefused, rec.Template)
		}
		m.noteKeptSize(rec.Template, recordShape(rec))
	}
	// A checkpoint restores only into the memory it was taken with: a host that gives its template another size (a
	// rolling resize) refuses it, and the recovery tries another host. Unshaped team-template checkpoints must carry a
	// complete recorded shape (vCPUs and memory) so a legacy shape-less record cannot bypass vCPU matching.
	if IsTeamTemplateName(rec.Template) && !m.isConfiguredTemplate(rec.Template) && recordShape(rec) == (Size{}) {
		return fmt.Errorf("%w: checkpoint_shape_unknown: team template %q checkpoint has no recorded VM shape", ErrAdoptRefused, rec.Template)
	}
	if err := checkpointShapeFits(dir, rec, m.sizeOf(rec.Template)); err != nil {
		return fmt.Errorf("%w: %v", ErrAdoptRefused, err)
	}
	var adoptVols []vm.CheckpointVolumeMeta
	if rawVols, verr := os.ReadFile(filepath.Join(dir, vm.CheckpointVolumesFile)); verr == nil {
		if uerr := json.Unmarshal(rawVols, &adoptVols); uerr != nil {
			return fmt.Errorf("%w: parse checkpoint %s: %v", ErrAdoptRefused, vm.CheckpointVolumesFile, uerr)
		}
		if len(adoptVols) > 0 && len(rec.Volumes) == 0 {
			return fmt.Errorf("%w: checkpoint %s names %d volume(s) missing from sandbox record", ErrAdoptRefused, vm.CheckpointVolumesFile, len(adoptVols))
		}
		if len(rec.Volumes) != len(adoptVols) {
			return fmt.Errorf("%w: checkpoint %s count %d does not match record volumes count %d", ErrAdoptRefused, vm.CheckpointVolumesFile, len(adoptVols), len(rec.Volumes))
		}
		bySlot := make(map[int]vm.CheckpointVolumeMeta, len(rec.Volumes))
		for _, rv := range rec.Volumes {
			bySlot[rv.Slot] = rv
		}
		for _, av := range adoptVols {
			rv, ok := bySlot[av.Slot]
			if !ok || !checkpointVolumeMetaMatch(rv, av) {
				return fmt.Errorf("%w: checkpoint %s volume %s (slot %d) mismatches record metadata", ErrAdoptRefused, vm.CheckpointVolumesFile, av.VolumeID, av.Slot)
			}
		}
	} else if !errors.Is(verr, os.ErrNotExist) {
		return fmt.Errorf("%w: read checkpoint %s: %v", ErrAdoptRefused, vm.CheckpointVolumesFile, verr)
	} else if len(rec.Volumes) > 0 {
		return fmt.Errorf("%w: volume-backed checkpoint missing %s", ErrAdoptRefused, vm.CheckpointVolumesFile)
	}
	var volOverrides []AdoptedVolumeOverride
	if recoverOpts != nil {
		volOverrides = recoverOpts.Volumes
	}
	if len(adoptVols) > 0 {
		if !m.VolumesEnabled() {
			return fmt.Errorf("%w: volumes_disabled: this host cannot adopt volume-backed checkpoints", ErrAdoptRefused)
		}
		if recoverOpts != nil && recoverOpts.Activate {
			return fmt.Errorf("%w: volume-backed sandbox requires Global single-use resumeAuth to activate", ErrResumeGenerationMismatch)
		}
		rec.Volumes = adoptVols
		rec.Paused = true
	} else if len(volOverrides) > 0 {
		return fmt.Errorf("%w: volume overrides supplied for non-volume checkpoint", ErrAdoptRefused)
	}
	want := epochOf(epoch)
	// undoImport removes the kept checkpoint a jailed host made of the copy, when the adoption fails before serving it.
	var undoImport func() error
	if err := func() error {
		m.adoptMu.Lock()
		defer m.adoptMu.Unlock()
		var adoptCh chan struct{}
		inAdopting := false
		defer func() {
			if adoptCh == nil && !inAdopting {
				return
			}
			m.mu.Lock()
			if adoptCh != nil {
				delete(m.claimed, id)
				if m.adoptingID[id] == adoptCh {
					delete(m.adoptingID, id)
				}
			}
			if inAdopting {
				m.adopting--
				if m.adopting == 0 && m.adoptingDone != nil {
					close(m.adoptingDone)
					m.adoptingDone = nil
				}
			}
			m.mu.Unlock()
			if adoptCh != nil {
				close(adoptCh)
			}
		}()
		claimAdoptLocked := func() {
			if adoptCh != nil {
				return
			}
			if m.claimed == nil {
				m.claimed = map[string]bool{}
			}
			if m.adoptingID == nil {
				m.adoptingID = map[string]chan struct{}{}
			}
			adoptCh = make(chan struct{})
			m.claimed[id] = true
			m.adoptingID[id] = adoptCh
		}
		for {
			if idMarkedDeleted(root, id) {
				return fmt.Errorf("%w: its owner deleted sandbox %s on this host", ErrAdoptRefused, id)
			}
			floor, unreadable := m.currentFloor(root, id)
			if unreadable {
				return fmt.Errorf("%w: sandbox %s epoch floor cannot be read", ErrAdoptRefused, id)
			}
			if want < floor {
				return fmt.Errorf("%w: sandbox %s is served elsewhere at epoch %d or above", ErrAdoptRefused, id, floor)
			}
			// An older copy here (the sandbox moved away and now comes back) is stale: it ends as moved with
			// forget=false (the daemon already fetched epoch into .stored/<id>), and the fetched copy takes its place
			// (issue 70, finding 12). One at this epoch or above is refused.
			m.mu.Lock()
			if m.stopping {
				m.mu.Unlock()
				return ErrStopping
			}
			if ch := m.endingID[id]; ch != nil {
				m.mu.Unlock()
				<-ch
				continue
			}
			if adoptCh == nil && m.claimed[id] {
				m.mu.Unlock()
				return fmt.Errorf("%w: sandbox %s is being created on this host", ErrAdoptRefused, id)
			}
			if m.ownerDeleted[id] {
				m.mu.Unlock()
				return fmt.Errorf("%w: its owner deleted sandbox %s on this host", ErrAdoptRefused, id)
			}
			old := m.live[id]
			if old == nil {
				claimAdoptLocked()
				m.adopting++
				inAdopting = true
				m.mu.Unlock()
				break
			}
			m.mu.Unlock()
			old.mu.Lock()
			if old.gone {
				old.mu.Unlock()
				continue
			}
			if own := epochOf(old.epoch.Load()); own >= want {
				old.mu.Unlock()
				return fmt.Errorf("%w: sandbox %s is live on this host at epoch %d", ErrAdoptRefused, id, own)
			}
			var endCh chan struct{}
			var taken bool
			m.mu.Lock()
			if !m.stopping && (adoptCh != nil || !m.claimed[id]) {
				endCh, taken = m.takeForLocked(old, endMovedReason, true)
				if taken {
					claimAdoptLocked()
				}
			}
			m.mu.Unlock()
			if taken {
				old.gone = true
			}
			old.mu.Unlock()
			if !taken {
				continue
			}
			func() {
				defer m.finishEnding(old.id, endCh, true)
				m.endMoved(old, want, false)
			}()
		}
		if idMarkedDeleted(root, id) {
			return fmt.Errorf("%w: its owner deleted sandbox %s on this host", ErrAdoptRefused, id)
		}
		if floor, unreadable := m.currentFloor(root, id); unreadable {
			return fmt.Errorf("%w: sandbox %s epoch floor cannot be read", ErrAdoptRefused, id)
		} else if want < floor {
			return fmt.Errorf("%w: sandbox %s is served elsewhere at epoch %d or above", ErrAdoptRefused, id, floor)
		}
		if at, held := SandboxIDHeld(root, id); held && filepath.Join(root, at) != dir {
			return fmt.Errorf("%w: sandbox %s is held by the checkpoint %s already", ErrAdoptRefused, id, at)
		}
		name := id
		final := filepath.Join(root, name)
		revertRename := func() {
			if dir == final {
				return
			}
			if rerr := os.Rename(final, dir); rerr != nil {
				log.Printf("error: sandbox %s: could not restore staging dir %s after aborted adoption: %v", id, filepath.Base(dir), rerr)
				return
			}
			if serr := syncDir(root); serr != nil {
				log.Printf("error: sandbox %s: sync root after restoring staging dir: %v", id, serr)
			}
		}
		if dir != final {
			if _, err := os.Lstat(final); err == nil {
				return fmt.Errorf("%w: %s is taken under the local root", ErrAdoptRefused, name)
			}
		}
		if err := m.raiseFloor(root, id, want); err != nil {
			return err
		}
		rec.Epoch = epoch
		if fromRetired {
			rec.Events = append(rec.Events, Event{
				At:      m.clock().UTC(),
				Type:    "rolled_back",
				Message: "Recovered crash-consistent checkpoint taken while running.",
			})
		}
		preSaved := false
		if recoverOpts != nil && recoverOpts.Activate {
			now := m.clock()
			nextExpires := rec.Expires
			if !recoverOpts.Expires.IsZero() {
				nextExpires = recoverOpts.Expires.UTC()
			} else if recoverOpts.ClearExpires {
				nextExpires = time.Time{}
			}
			nextTTL := rec.TTLSeconds
			if recoverOpts.LifeSeconds > 0 && recoverOpts.LifeSeconds <= int64(MaxTTL/time.Second) {
				nextTTL = recoverOpts.LifeSeconds
			}
			if nextExpires.IsZero() || now.Before(nextExpires) {
				if rec.Paused && nextExpires.IsZero() && nextTTL > 0 {
					nextExpires = now.Add(time.Duration(nextTTL) * time.Second)
					rec.LifeRev = max(rec.LifeRev+1, now.UnixMicro())
					m.reserveRev(rec.LifeRev)
				}
				rec.Expires = nextExpires
				rec.TTLSeconds = nextTTL
				rec.Interrupted = false
				rec.InterruptedAtN = 0
				rec.InterruptedReason = ""
				rec.Paused = true
				hostLabel := recoverOpts.HostID
				if hostLabel == "" {
					hostLabel = "new host"
				}
				rec.Events = append(rec.Events, Event{
					At:      now.UTC(),
					Type:    "sandbox.recovered",
					Message: fmt.Sprintf("Recovered on %s from checkpoint rev %d (epoch %d).", hostLabel, rec.CheckpointRev, recoverOpts.Epoch),
				})
				if len(rec.Events) > maxEvents {
					rec.Events = rec.Events[len(rec.Events)-maxEvents:]
				}
				preSaved = true
			}
		}
		b, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		// On a jailed host the fetched checkpoint's files become a kept checkpoint in the team's own trust domain, and the
		// folder keeps its record and local.json, as a jailed sandbox moved to local does (vmruntime_shared_linux.go).
		// Until the sandbox is served, a failure removes that kept checkpoint again (served, it is the sandbox's).
		imported := false
		if imp, ok := m.rt.(storedImporter); ok && m.isShared() {
			undo, err := imp.ImportStored(o.Team, id, dir)
			if err != nil {
				return fmt.Errorf("%w: its checkpoint could not be kept in its team's domain: %v", ErrAdoptRefused, err)
			}
			undoImport = undo
			imported = true
		}
		// When ImportStored already sealed and synced the checkpoint files into the trust domain and wrote local.json
		// with writeSynced + syncDir, dir holds only local.json and the record file replaceSynced is about to overwrite.
		if !imported {
			if err := syncTree(dir); err != nil {
				return err
			}
		}
		if err := replaceSynced(filepath.Join(dir, recordName), b); err != nil {
			return err
		}
		// The record just written under recordName holds the chosen record; every other record name goes.
		var gone []string
		for _, name := range append(stale, recName) {
			if name != recordName {
				gone = append(gone, name)
			}
		}
		for _, name := range gone {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if len(gone) > 0 {
			if err := syncDir(dir); err != nil {
				return err
			}
		}
		var rollbackVols func() error
		published := false
		defer func() {
			if rollbackVols != nil && !published {
				if rerr := rollbackVols(); rerr != nil {
					log.Printf("error: sandbox %s: rollback adopted volume locks: %v", id, rerr)
				}
			}
		}()
		// Adopt paused volume locks BEFORE renaming dir -> final so any volume rejection never occupies final.
		if len(adoptVols) > 0 {
			rb, verr := m.volumes.AdoptPausedVolumes(id, adoptVols, volOverrides)
			if verr != nil {
				return fmt.Errorf("%w: adopt paused volumes: %v", ErrAdoptRefused, verr)
			}
			rollbackVols = rb
		}
		if dir != final {
			if err := os.Rename(dir, final); err != nil {
				return err
			}
			if err := syncDir(root); err != nil {
				revertRename()
				return err
			}
		}
		s := m.recoverDir(r, root, name, indexCopies(root))
		if s == nil {
			floor, unreadable := m.currentFloor(root, id)
			if unreadable {
				return fmt.Errorf("%w: sandbox %s epoch floor cannot be read", ErrAdoptRefused, id)
			}
			if want < floor {
				return fmt.Errorf("%w: sandbox %s is served elsewhere at epoch %d or above", ErrAdoptRefused, id, floor)
			}
			return fmt.Errorf("%w: its checkpoint could not be served (see the host's log; it is set aside, not lost)", ErrAdoptRefused)
		}
		if preSaved {
			s.recoverPreSaved = true
		}
		if m.beforeAdoptPublish != nil {
			m.beforeAdoptPublish()
		}
		diskFloor, diskUnreadable := epochFloor(root, id)
		m.mu.Lock()
		if m.stopping {
			m.mu.Unlock()
			_ = s.clone.Destroy()
			revertRename()
			return ErrStopping
		}
		if diskUnreadable {
			m.mu.Unlock()
			_ = s.clone.Destroy()
			revertRename()
			return fmt.Errorf("%w: sandbox %s epoch floor cannot be read", ErrAdoptRefused, id)
		}
		if floor := max(diskFloor, m.epochFloors[id]); want < floor {
			m.mu.Unlock()
			_ = s.clone.Destroy()
			if err := deleteMoved(root, final, id); err != nil {
				if _, qerr := quarantine.Move(root, name, layer, fmt.Sprintf("moved: another host serves sandbox %s at epoch %d", id, floor)); qerr != nil {
					log.Printf("error: sandbox %s: its stale copy could not be set aside: %v", id, qerr)
				}
			} else if err := removeCloneCheckpoint(s); err != nil {
				log.Printf("error: sandbox %s: removing stale jailed checkpoint: %v", id, err)
			}
			return fmt.Errorf("%w: sandbox %s is served elsewhere at epoch %d or above", ErrAdoptRefused, id, floor)
		}
		if m.endingID[id] != nil {
			m.mu.Unlock()
			_ = s.clone.Destroy()
			revertRename()
			return fmt.Errorf("%w: sandbox %s is ending on this host meanwhile", ErrAdoptRefused, id)
		}
		if m.ownerDeleted[id] {
			m.mu.Unlock()
			_ = s.clone.Destroy()
			revertRename()
			return fmt.Errorf("%w: its owner deleted sandbox %s on this host", ErrAdoptRefused, id)
		}
		if _, live := m.live[id]; live {
			m.mu.Unlock()
			_ = s.clone.Destroy()
			revertRename()
			return fmt.Errorf("%w: sandbox %s became live on this host meanwhile", ErrAdoptRefused, id)
		}
		// Its wake's room is kept from here (holdLocalLocked): only when it fits beside what the host keeps, so its wake
		// never takes another local sandbox's (issue 1290). Reserve wake vCPUs and memory atomically in Budget before
		// filesystem work (counting the same reclaimable wake slack, ready clones, and upload memory as
		// roomForWakeLocked) so concurrent CI admission cannot steal either before holdLocalLocked publishes them.
		sWake := start{kind: startWake, t: s.template}
		wakeVCPU, wakeMem := m.vcpuOf(s.template), m.memOf(s.template)
		reclaimVCPU := m.wakeExtraVCPUsLocked(startWake) + m.readyVCPULocked(sWake)
		reclaimMem := m.readyMemLocked(sWake) + m.memOutside
		pinWake := m.o.KeepLocalRoom && m.o.Budget != nil && !m.unchecked(sWake)
		if !m.roomForWakeLocked(s.template) || (pinWake && !m.o.Budget.TryReserveSandboxWake(wakeVCPU, wakeMem, reclaimVCPU, reclaimMem)) {
			m.mu.Unlock()
			_ = s.clone.Destroy()
			revertRename()
			return fmt.Errorf("%w: no room kept here for sandbox %s's wake", ErrHostFull, id)
		}
		ended := filepath.Join(root, endedDir)
		if err := os.Remove(filepath.Join(ended, id)); err == nil {
			_ = syncDir(ended)
		} else if !errors.Is(err, os.ErrNotExist) {
			log.Printf("error: sandbox %s: its old ending could not be removed: %v", id, err)
		}
		delete(m.endings, id)
		m.forgetEvictedLocked(id)
		m.live[id] = s
		published = true
		m.holdLocalLocked(s) // adopted local: its room is kept for its wake, as a recovered one's (issue 746)
		if pinWake {
			m.o.Budget.ReleaseSandboxWake(wakeVCPU, wakeMem)
		}
		m.mu.Unlock()
		return nil
	}(); err != nil {
		if undoImport != nil {
			if uerr := undoImport(); uerr != nil {
				log.Printf("error: sandbox %s: the kept checkpoint of a failed adoption could not be removed: %v", id, uerr)
			}
		}
		return err
	}
	log.Printf("sandbox %s: adopted from the store at epoch %d (generation %d)", id, epoch, rec.Gen)
	m.gmu.Lock()
	added := append([]func(string){}, m.added...)
	m.gmu.Unlock()
	for _, f := range added {
		f(id)
	}
	return nil
}

// CheckpointAll writes every sandbox's state to disk for an interruption notice or a drain, until ctx ends: warm and
// paused sandboxes move to local, and active ones write a checkpoint while they run; the store is told of each
// (Checkpointed). It reports how many were written and how many failed.
func (m *Manager) CheckpointAll(ctx context.Context) (written, failed int) {
	m.mu.Lock()
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()
	var mu sync.Mutex
	work := make(chan *sandbox)
	var wg sync.WaitGroup
	for range min(stopWorkers, max(1, len(all))) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for s := range work {
				ok, tried := m.checkpointOne(ctx, s)
				if !tried {
					continue
				}
				mu.Lock()
				if ok {
					written++
				} else {
					failed++
				}
				mu.Unlock()
			}
		}()
	}
	for _, s := range all {
		if ctx.Err() != nil {
			break
		}
		work <- s
	}
	close(work)
	wg.Wait()
	return written, failed
}

// checkpointOne writes one sandbox's state for CheckpointAll; tried is false for one with nothing to write (local, or
// a template that cannot be checkpointed).
func (m *Manager) checkpointOne(ctx context.Context, s *sandbox) (ok, tried bool) {
	s.mu.Lock()
	switch {
	case s.gone || s.idle.wakePending != "":
		s.mu.Unlock()
		return false, false
	case s.idle.state == StateLocal:
		if !s.storeNoted && m.stateStore() != nil && m.storedRef(s).Base != "" {
			m.noteCheckpointed(s)
			noted := s.storeNoted
			s.mu.Unlock()
			return noted, true
		}
		s.mu.Unlock()
		return false, false
	}
	if c, ok := s.clone.(localCapable); ok && !c.CanGoLocal() {
		s.mu.Unlock()
		return false, false // it cannot be checkpointed: nothing to write
	}
	switch {
	case s.idle.state == StateWarm || s.paused:
		s.idle.localRetry, s.idle.localBackoff = time.Time{}, 0
		m.toLocalForStore(ctx, s)
		ok := s.idle.state == StateLocal
		s.mu.Unlock()
		return ok, true
	}
	owner, id := s.owner, s.id
	s.mu.Unlock()
	_, err := m.Checkpoint(ctx, owner, id)
	if errors.Is(err, ErrNoDataPlane) || errors.Is(err, ErrVolumeOperationUnsupported) {
		return false, false
	}
	return err == nil, true
}

// MoveIdleToLocal moves every warm or paused (non-active, non-local) checkpointable sandbox to local disk for an
// interruption notice or drain, leaving active sandboxes to stored.Stored.Flush so active sandboxes are never
// checkpointed twice. Returns the refs of warm/paused sandboxes whose move failed or could not start before ctx ended.
func (m *Manager) MoveIdleToLocal(ctx context.Context) []StoredRef {
	m.mu.Lock()
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()
	type teamRelief struct {
		mu       sync.Mutex
		attempts int
		evicted  int
	}
	var mu sync.Mutex
	var failed []StoredRef
	reliefByTeam := map[string]*teamRelief{}
	reliefFor := func(team string) *teamRelief {
		mu.Lock()
		defer mu.Unlock()
		tr := reliefByTeam[team]
		if tr == nil {
			tr = &teamRelief{}
			reliefByTeam[team] = tr
		}
		return tr
	}
	work := make(chan *sandbox)
	var wg sync.WaitGroup
	for range min(stopWorkers, max(1, len(all))) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for s := range work {
				ref, ok, tried, quotaHit := m.moveIdleOne(ctx, s)
				if tried && !ok && quotaHit && ctx.Err() == nil {
					if evictFn := m.keptEvictor(); evictFn != nil {
						// Coordinate per-team eviction across drain workers and wait for any in-flight eviction
						// (async relief loop, disk watermark, or operator) to finish removing its checkpoint
						// before retrying moveIdleOne once.
						tr := reliefFor(ref.Team)
						tr.mu.Lock()
						if tr.attempts == 0 || tr.evicted > 0 {
							n := evictFn(ctx, ref.Team)
							tr.attempts++
							tr.evicted += n
						}
						tr.mu.Unlock()
						m.waitTeamEvictions(ctx, ref.Team)
						if ctx.Err() == nil {
							ref, ok, tried, _ = m.moveIdleOne(ctx, s)
						}
					} else {
						m.waitTeamEvictions(ctx, ref.Team)
						if ctx.Err() == nil {
							ref, ok, tried, _ = m.moveIdleOne(ctx, s)
						}
					}
				}
				if tried && !ok {
					mu.Lock()
					failed = append(failed, ref)
					mu.Unlock()
				}
			}
		}()
	}
	for i, s := range all {
		if ctx.Err() != nil {
			for _, rem := range all[i:] {
				if ref, needs := m.needsIdleLocalMove(rem); needs {
					mu.Lock()
					failed = append(failed, ref)
					mu.Unlock()
				}
			}
			break
		}
		work <- s
	}
	close(work)
	wg.Wait()
	return failed
}

// IdleLocalPending returns every warm or paused checkpointable sandbox not yet local, for reporting incomplete moves
// when a drain or interruption deadline expires before MoveIdleToLocal returns.
func (m *Manager) IdleLocalPending() []StoredRef {
	m.mu.Lock()
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()
	var out []StoredRef
	for _, s := range all {
		if ref, needs := m.needsIdleLocalMove(s); needs {
			out = append(out, ref)
		}
	}
	return out
}

func (m *Manager) moveIdleOne(ctx context.Context, s *sandbox) (ref StoredRef, ok, tried, quotaHit bool) {
	if _, canLocal := s.clone.(Localizer); !canLocal {
		return StoredRef{}, false, false, false
	}
	s.mu.Lock()
	if s.gone || s.idle.wakePending != "" {
		s.mu.Unlock()
		return StoredRef{}, false, false, false
	}
	if s.idle.state == StateLocal {
		if !s.storeNoted && m.stateStore() != nil {
			ref = m.storedRef(s)
			if ref.Base != "" {
				m.noteCheckpointed(s)
				noted := s.storeNoted
				s.mu.Unlock()
				return ref, noted, true, false
			}
		}
		s.mu.Unlock()
		return StoredRef{}, false, false, false
	}
	if s.idle.state != StateWarm && !s.paused {
		s.mu.Unlock()
		return StoredRef{}, false, false, false
	}
	ref = m.storedRef(s)
	if c, ok := s.clone.(localCapable); ok && !c.CanGoLocal() {
		s.mu.Unlock()
		// A paused or warm sandbox whose clone is no longer checkpointable cannot move to local disk: report it as
		// incomplete on flush whenever stored state covers its template instead of silently dropping it.
		if ref.Base == "" {
			return StoredRef{}, false, false, false
		}
		return ref, false, true, false
	}
	s.idle.localRetry, s.idle.localBackoff = time.Time{}, 0
	err := m.toLocalForStore(ctx, s)
	moved := s.idle.state == StateLocal
	s.mu.Unlock()
	return ref, moved, true, !moved && isKeptQuotaErr(err)
}

func (m *Manager) needsIdleLocalMove(s *sandbox) (StoredRef, bool) {
	if _, canLocal := s.clone.(Localizer); !canLocal {
		return StoredRef{}, false
	}
	if !s.mu.TryLock() {
		return m.storedRef(s), true
	}
	defer s.mu.Unlock()
	if s.gone || s.idle.wakePending != "" {
		return StoredRef{}, false
	}
	if s.idle.state == StateLocal {
		if !s.storeNoted && m.stateStore() != nil {
			ref := m.storedRef(s)
			if ref.Base != "" {
				return ref, true
			}
		}
		return StoredRef{}, false
	}
	if s.idle.state != StateWarm && !s.paused {
		return StoredRef{}, false
	}
	ref := m.storedRef(s)
	if c, ok := s.clone.(localCapable); ok && !c.CanGoLocal() {
		return ref, ref.Base != ""
	}
	return ref, true
}

// MarkInterrupted marks every live sandbox on this host as interrupted after a Spot interruption notice (issue 118),
// recording a sandbox.interrupted event and persisting the updated record on local checkpoints while preserving the
// checkpoint pointer for cross-host recovery. Returns the IDs of sandboxes marked interrupted, sorted deterministically.
func (m *Manager) MarkInterrupted(reason string, noticeTime time.Time) []string {
	m.mu.Lock()
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()
	now := m.clock()
	if reason == "" {
		reason = "Spot interruption notice"
	}
	msg := reason
	if !noticeTime.IsZero() {
		msg = fmt.Sprintf("%s (scheduled termination %s)", reason, noticeTime.UTC().Format(time.RFC3339))
	}
	ids := make([]string, 0, len(all))
	for _, s := range all {
		s.mu.Lock()
		if s.gone {
			s.mu.Unlock()
			continue
		}
		if !s.interrupted {
			s.interrupted = true
			s.interruptedAt = now
			s.interruptedReason = reason
			s.addEvent(Event{At: now.UTC(), Type: "sandbox.interrupted", Message: msg})
			m.saveRecord(s)
		}
		ids = append(ids, s.id)
		s.mu.Unlock()
	}
	slices.Sort(ids)
	return ids
}

// RecoverOptions configures finalization of an adopted sandbox checkpoint on a destination host (issue 118).
type RecoverOptions struct {
	HostID  string
	Epoch   int64
	Expires time.Time
	// ClearExpires drops the checkpoint's deadline when Expires is zero: the controller has none for it any more.
	ClearExpires bool
	// LifeSeconds, when set, is the length of its latest lifetime as the controller holds it (a recovery's ttlSeconds,
	// say): a later resume of a pause-on-timeout sandbox gives it that long.
	LifeSeconds         int64
	Activate            bool
	RequireSecretPolicy bool
	SecretPolicy        *secretproxy.Policy
	// Volumes carries controller-authorized destination attachmentGen and EC2 device overrides when adopting a
	// volume-backed paused checkpoint after source-first evacuation (preserving frozenContentGen).
	Volumes []AdoptedVolumeOverride
}

// ErrSecretPolicyRequired is returned when activation is attempted without a required egress secret policy installed.
var ErrSecretPolicyRequired = errors.New("secret policy required before activation")

// RecoverAdopted finalizes a cross-host recovery after AdoptLocal (issue 118): it installs any required secret egress
// policy fail-closed before activating the VM, applies any updated expiry, appends a sandbox.recovered event, clears
// interrupted state, and only clears paused state once activation succeeds (keeping paused=true persisted on failure).
func (m *Manager) RecoverAdopted(ctx context.Context, o Owner, id string, opts RecoverOptions) (Info, error) {
	if opts.SecretPolicy != nil {
		if _, err := m.ApplySecretPolicy(ctx, id, *opts.SecretPolicy); err != nil {
			return Info{}, fmt.Errorf("apply secret policy before activation: %w", err)
		}
	} else if opts.RequireSecretPolicy {
		return Info{}, ErrSecretPolicyRequired
	}
	s, err := m.get(o, id)
	if err != nil {
		return Info{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return Info{}, m.goneErr()
	}
	proxy, _ := m.secretProxyState()
	if (s.secretPolicyRequired || opts.RequireSecretPolicy) && (proxy == nil || !proxy.HasPolicy(s.id)) {
		return Info{}, ErrSecretPolicyRequired
	}
	preSaved := s.recoverPreSaved
	s.recoverPreSaved = false
	now := m.clock()
	// Paused by its owner when its checkpoint was taken: a recovery that runs it gives it a running lifetime of its
	// last length (issue 1133), and one that keeps it paused starts its paused retention now (issue 1132).
	ownerPaused := userPaused(s)
	if !preSaved {
		if !opts.Expires.IsZero() {
			s.expires = opts.Expires.UTC()
		} else if opts.ClearExpires {
			s.expires = time.Time{}
		}
		if opts.LifeSeconds > 0 && opts.LifeSeconds <= int64(MaxTTL/time.Second) {
			s.ttl = time.Duration(opts.LifeSeconds) * time.Second
		}
	}
	if !s.expires.IsZero() && !now.Before(s.expires) {
		if s.pauseOnTimeout {
			// Its lifetime ended while it was away: it pauses, as it would have, and waits for POST /resume.
			s.expires = time.Time{}
			s.paused = true
			s.pausedAt = now
			s.interrupted, s.interruptedAt, s.interruptedReason, s.leasePaused = false, time.Time{}, "", false
			s.leasePausedLocal = false
			m.bumpLifeRev(s)
			s.addEvent(Event{At: now.UTC(), Type: "paused_on_timeout",
				Message: "The sandbox's lifetime ended while it was being recovered, and it was paused (onTimeout: pause)."})
			m.saveRecord(s)
			return m.infoOf(s), nil
		}
		m.saveRecord(s)
		return m.infoOf(s), fmt.Errorf("sandbox %s has expired", id)
	}
	s.interrupted = false
	s.interruptedAt = time.Time{}
	s.interruptedReason = ""
	s.leasePaused, s.leasePausedLocal = false, false
	if !preSaved {
		hostLabel := opts.HostID
		if hostLabel == "" {
			hostLabel = "new host"
		}
		s.addEvent(Event{
			At:      now.UTC(),
			Type:    "sandbox.recovered",
			Message: fmt.Sprintf("Recovered on %s from checkpoint rev %d (epoch %d).", hostLabel, s.checkpointRev, opts.Epoch),
		})
	}
	if !preSaved && opts.Activate && ownerPaused && s.expires.IsZero() && s.ttl > 0 {
		s.expires = now.Add(s.ttl)
		m.bumpLifeRev(s)
		preSaved = false
	}
	if !opts.Activate {
		s.pausedAt = now
	}
	if opts.Activate && m.sandboxHasVolumesLocked(s) {
		return m.infoOf(s), fmt.Errorf("%w: volume-backed sandbox requires Global single-use resumeAuth to activate", ErrResumeGenerationMismatch)
	}
	if opts.Activate && s.idle.state != StateActive {
		// Persist updated expiry/event with paused=true until activate succeeds so record state matches on failure/crash.
		// Skip the duplicate fsync when AdoptLocalForRecover already wrote this exact pre-activate record to sandbox.json.
		s.paused = true
		if !preSaved {
			m.saveRecord(s)
		}
		if _, err := m.activate(ctx, s, "recover"); err != nil {
			s.paused = true
			m.saveRecord(s)
			return m.infoOf(s), err
		}
		s.paused = false
		s.idle.lastCall = m.clock()
		m.saveRecord(s)
	} else if opts.Activate {
		s.paused = false
		m.saveRecord(s)
		m.ranAgain(s)
	} else {
		s.paused = true
		m.saveRecord(s)
	}
	return m.infoOf(s), nil
}

// fetchedRecord is the record a checkpoint fetched from the store serves under, its file's name, and the other record
// files beside it, which go. A chain's deltas each carry their checkpoint's own record file, and a replay keeps every
// name any of them had: sandbox.json from a checkpoint of a sandbox moved to local, sandbox.json.retired from one
// written while it ran, .waking from one taken during a wake. The newest by what each says about itself (Gen, then
// CheckpointN; sandbox.json on a tie) is the checkpoint's. A waking VM's process file (wakeName, another host's) goes
// too. A record file that is there but cannot be read refuses the copy.
func fetchedRecord(dir string) (rec localRecord, name string, stale []string, err error) {
	found := false
	for _, n := range []string{recordName, retiredName, wakingName} {
		r, rerr := readRecordFile(dir, n)
		if errors.Is(rerr, os.ErrNotExist) {
			continue
		}
		if rerr != nil {
			return localRecord{}, "", nil, fmt.Errorf("%s: %w", n, rerr)
		}
		if !found {
			rec, name, found = r, n, true
			continue
		}
		if r.Gen > rec.Gen || (r.Gen == rec.Gen && r.CheckpointN > rec.CheckpointN) {
			stale = append(stale, name)
			rec, name = r, n
		} else {
			stale = append(stale, n)
		}
	}
	if !found {
		return localRecord{}, "", nil, os.ErrNotExist
	}
	if _, err := os.Lstat(filepath.Join(dir, wakeName)); err == nil {
		stale = append(stale, wakeName)
	}
	return rec, name, stale, nil
}

// cloneOrCopy makes dst a copy of src: a reflink where the file system has them, a plain copy otherwise.
func cloneOrCopy(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	if reflinkFile(out, in) == nil {
		return nil
	}
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
