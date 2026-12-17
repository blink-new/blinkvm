package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// A host snapshot adopted as its own sandbox (A87): a shaped sandbox that a daemon from before issue 2059 kept on its
// host's disk alone has no chain of its own in the store, only the chain of a named snapshot taken of it. The stored
// frames of that chain are sealed and signed for the snapshot's id, so they cannot become the sandbox's own: a host
// fetches the snapshot's chain read-only, makes the files the sandbox's checkpoint (PrepareKeptAdoption), adopts it as
// a stored wake adopts a fetched checkpoint (AdoptLocal), and stores it under the sandbox's own id and keys
// (GiveToStore).

// KeptAdoption is what a host snapshot's chain needs to become its sandbox's own checkpoint: the snapshot, the sandbox
// it was taken of and what that sandbox's record keeps that the snapshot does not carry.
type KeptAdoption struct {
	// KeptID is the snapshot's kept checkpoint id; its metadata must name it, Owner's team and ID as its source.
	KeptID string
	Owner  Owner
	ID     string
	// Template is the sandbox's template, which the snapshot's must be.
	Template string
	// Epoch is the wake's epoch, which the record starts at (AdoptLocal writes it again).
	Epoch int64
	// Created, Expires, PausedAt, IdleAfter, PauseOnTimeout and TTLSeconds are the sandbox's own, as the controller
	// holds them.
	Created        time.Time
	Expires        time.Time
	PausedAt       time.Time
	IdleAfter      time.Duration
	PauseOnTimeout bool
	TTLSeconds     int64
	// CreatedByToken and AllowPublicTraffic are the sandbox's own, which its record keeps.
	CreatedByToken     string
	AllowPublicTraffic bool
	// Arch and MaxFormat are this host's checkpoint architecture and the newest stored format it reads: a snapshot of
	// another architecture or a newer format is refused, as a kept restore refuses it. Empty and 0 skip the check.
	Arch      string
	MaxFormat int
}

// ErrKeptNotOfSandbox refuses a snapshot that was not taken of the sandbox a wake adopts it as.
var ErrKeptNotOfSandbox = errors.New("kept_not_of_sandbox: the snapshot was not taken of this sandbox")

// PrepareKeptAdoption makes dir, a host snapshot's chain fetched read-only (its checkpoint files and its kept
// metadata), the sandbox's own checkpoint: the sandbox's record, written from the snapshot's metadata and a, takes the
// kept metadata's place, so AdoptLocal serves it as that sandbox, paused, as its owner left it. The snapshot must have
// been taken of that sandbox, of its team and template. The checkpoint is one generation of the sandbox's on this
// host (Gen 1, at the snapshot's time): the controller raises its epoch past every copy the sandbox had before.
func PrepareKeptAdoption(dir string, a KeptAdoption) error {
	if a.ID == "" || a.Owner.Team == "" || a.Owner.Session == "" || a.Template == "" || a.Epoch < 1 || !IsKeptID(a.KeptID) {
		return fmt.Errorf("%w: a kept adoption needs the snapshot, the sandbox, its owner, template and epoch", ErrAdoptRefused)
	}
	body, err := os.ReadFile(filepath.Join(dir, keptMetaName))
	if err != nil {
		return fmt.Errorf("%w: the fetched snapshot carries no kept metadata: %v", ErrAdoptRefused, err)
	}
	var meta KeptMetadata
	if err := json.Unmarshal(body, &meta); err != nil {
		return fmt.Errorf("%w: the fetched snapshot's kept metadata: %v", ErrAdoptRefused, err)
	}
	switch {
	case meta.ID != a.KeptID:
		return fmt.Errorf("%w: the fetched chain is kept checkpoint %q, not %q", ErrAdoptRefused, meta.ID, a.KeptID)
	case meta.Team != a.Owner.Team || meta.SourceID != a.ID:
		return fmt.Errorf("%w: snapshot %s is of %s/%s", ErrKeptNotOfSandbox, a.KeptID, meta.Team, meta.SourceID)
	case meta.Template != a.Template:
		return fmt.Errorf("%w: snapshot %s is of template %q, the sandbox runs %q", ErrKeptNotOfSandbox, a.KeptID, meta.Template, a.Template)
	case meta.VCPUs <= 0 || meta.MemMiB <= 0:
		return fmt.Errorf("%w: snapshot %s names no shape", ErrAdoptRefused, a.KeptID)
	case !a.PausedAt.IsZero() && !meta.CreatedAt.IsZero() && meta.CreatedAt.Before(a.PausedAt):
		// Taken before the sandbox's last pause: the sandbox ran after it, and adopting it would roll it back.
		return fmt.Errorf("%w: snapshot %s was taken at %s, before the sandbox's pause at %s", ErrKeptNotOfSandbox,
			a.KeptID, meta.CreatedAt.UTC().Format(time.RFC3339), a.PausedAt.UTC().Format(time.RFC3339))
	case a.Arch != "" && meta.Arch != "" && meta.Arch != a.Arch:
		return fmt.Errorf("%w: snapshot %s is of architecture %s, this host's is %s", ErrKeptIncompatible, a.KeptID, meta.Arch, a.Arch)
	case a.MaxFormat > 0 && (meta.StoredFormat < 0 || meta.StoredFormat > a.MaxFormat):
		return fmt.Errorf("%w: snapshot %s is of stored format %d, this host reads up to %d", ErrKeptIncompatible, a.KeptID, meta.StoredFormat, a.MaxFormat)
	}
	if _, err := os.Lstat(filepath.Join(dir, recordName)); err == nil {
		return fmt.Errorf("%w: the fetched snapshot already holds a sandbox record", ErrAdoptRefused)
	}
	taken := meta.CreatedAt
	if taken.IsZero() {
		taken = time.Now()
	}
	rec := localRecord{
		ID: a.ID, Team: a.Owner.Team, Session: a.Owner.Session, Template: meta.Template, CheckpointVMM: meta.VMM,
		Created: a.Created.UTC(), Expires: a.Expires.UTC(), IdleAfter: a.IdleAfter.Milliseconds(),
		Paused: true, PausedAt: a.PausedAt.UTC(), Gen: 1, CheckpointN: taken.UnixNano(), Epoch: a.Epoch,
		Workdir: meta.Workdir, PauseOnTimeout: a.PauseOnTimeout, TTLSeconds: a.TTLSeconds,
		HadSecrets: meta.HadSecrets, NetNone: meta.NetNone, AllowVPC: meta.AllowVPC,
		VCPUs: meta.VCPUs, MemMiB: meta.MemMiB, CreatedByToken: a.CreatedByToken, AllowPublicTraffic: a.AllowPublicTraffic,
	}
	if a.Created.IsZero() {
		rec.Created = taken.UTC()
	}
	if a.Expires.IsZero() {
		rec.Expires = time.Time{}
	}
	if a.PausedAt.IsZero() {
		rec.PausedAt = taken.UTC()
	}
	out, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := replaceSynced(filepath.Join(dir, recordName), out); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, keptMetaName)); err != nil {
		return err
	}
	return syncDir(dir)
}

// GiveToStore gives the store a sandbox's paused checkpoint on local disk now, rather than in its turn of a restart's
// spread: a snapshot adopted as its sandbox (PrepareKeptAdoption) has no chain of its own until it is given. It answers
// whether the store took it (a sandbox that is not here, not paused on local disk, or with no base the store names is
// not given).
func (m *Manager) GiveToStore(team, id string) bool {
	m.mu.Lock()
	s := m.live[id]
	m.mu.Unlock()
	if s == nil || s.owner.Team != team {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone || !s.paused || s.leasePaused || s.idle.state != StateLocal || m.stateStore() == nil {
		return false
	}
	// Counted as given by its recovery (storeNoted), which this call is what makes true. One the store did not take
	// now goes in its turn and is offered again after storeRetry (recoveredStoreDue), as a restart's is.
	s.storeUnchecked, s.storeNoted = false, false
	m.noteCheckpointed(s)
	if !s.storeNoted {
		s.unstoredAt = m.clock()
	}
	return s.storeNoted
}
