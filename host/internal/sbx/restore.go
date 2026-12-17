package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RestoreOptions is an operator's restore of a quarantined local sandbox (odr-hostd quarantine restore).
type RestoreOptions struct {
	// Owner is the sandbox's team and session ("team/session"), given only when its record is what was missing or
	// unreadable: an owner is never read from inside a checkpoint.
	Owner string
	// Template is the sandbox's template, and ID the sandbox's own ID (the one its owner uses), given with Owner.
	Template string
	ID       string
	// Root is the local root the sandbox goes back to: a restore is refused while a checkpoint there holds its ID.
	Root string
}

// RestoreTarget is the name a quarantined local sandbox goes back under: its checkpoint's own name (the clone's ID,
// which names the directory; the sandbox's ID is in its record), so a half-done move's copy (<name>.new, <name>.old,
// <name>.run-<n>) comes back as the checkpoint.
func RestoreTarget(name string) string { return checkpointNameOf(name) }

// PrepareRestore readies a quarantined local sandbox's directory to be served again (quarantine.Restore runs it once
// the places are checked). The operator vouches that no VM of it still runs: a wake in progress is rolled back, and
// its process note goes.
func PrepareRestore(dir string, o RestoreOptions) error {
	if o.Owner == "" && (o.ID != "" || o.Template != "") {
		return errors.New("--id and --template go with --owner, for a sandbox whose record is missing or unreadable")
	}
	rec, err := readRecord(dir)
	if o.Root != "" {
		id := o.ID
		if err == nil {
			id = rec.ID
		} else if w, werr := readRecordFile(dir, wakingName); werr == nil {
			id = w.ID
		} else if r, rerr := readRecordFile(dir, retiredName); rerr == nil {
			id = r.ID
		}
		if at, held := SandboxIDHeld(o.Root, id); id != "" && held {
			return fmt.Errorf("sandbox %s is held by the checkpoint %s already: remove or quarantine that one first", id, at)
		}
		if id != "" && idsDeleted(o.Root)[id] {
			return fmt.Errorf("sandbox %s was deleted by its owner: remove this item instead (odr-hostd quarantine remove)", id)
		}
	}
	switch {
	case o.Owner == "" && err == nil:
	case o.Owner == "" && errors.Is(err, os.ErrNotExist):
		// A checkpoint set aside with its record under another name keeps it: a pending wake's, or one a wake retired
		// (its generation, lifetime, idle settings and events; issue 495).
		from := ""
		for _, f := range []string{wakingName, retiredName} {
			if _, ferr := readRecordFile(dir, f); ferr == nil {
				from = f
				break
			}
		}
		if from == "" {
			return errors.New("it has no readable record: pass --owner <team>/<session>, --template <name> and --id <sandbox id>")
		}
		if err := os.Rename(filepath.Join(dir, from), filepath.Join(dir, recordName)); err != nil {
			return err
		}
		rec, err := readRecord(dir)
		if err != nil {
			return fmt.Errorf("its record cannot be read (%v): pass --owner, --template and --id", err)
		}
		// A checkpoint its sandbox's VM ran past (a wake retired it, or a wake was under way): what ran after it is
		// gone, and its owner is told so, as a restart's rollback tells them.
		cause := causeDaemonEnded
		if from == wakingName {
			cause = causeStopWake
		}
		rec.Events = append(rec.Events, rollbackEvent(checkpointTime(dir), time.Now(), "Restored by an operator. "+cause))
		b, _ := json.Marshal(rec)
		if err := replaceSynced(filepath.Join(dir, recordName), b); err != nil {
			return err
		}
	case o.Owner == "":
		return fmt.Errorf("its record cannot be read (%v): pass --owner <team>/<session>, --template <name> and --id <sandbox id>", err)
	case err == nil:
		return errors.New("its record names an owner already: restore it without --owner")
	default:
		team, session, ok := strings.Cut(o.Owner, "/")
		if !ok || team == "" || session == "" {
			return fmt.Errorf("--owner %q: want <team>/<session>", o.Owner)
		}
		if o.Template == "" || o.ID == "" || strings.ContainsAny(o.ID, `/\ `) {
			return errors.New("--owner needs --template and --id (the sandbox's own ID, as its owner knows it)")
		}
		b := recordOf(&sandbox{id: o.ID, owner: Owner{Team: team, Session: session}, template: o.Template,
			created: time.Now()})
		if err := replaceSynced(filepath.Join(dir, recordName), b); err != nil {
			return err
		}
	}
	for _, f := range []string{wakingName, wakeName, retiredName} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return syncDir(dir)
}

// SandboxIDHeld reports whether a checkpoint under the local root (outside its quarantine) holds the sandbox ID in a
// record under any of its names, and which.
func SandboxIDHeld(root, id string) (string, bool) {
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		for _, f := range []string{recordName, retiredName, wakingName} {
			if rec, err := readRecordFile(filepath.Join(root, e.Name()), f); err == nil && rec.ID == id {
				return e.Name(), true
			}
		}
	}
	return "", false
}

// checkpointNameOf is the checkpoint a local root's directory name belongs to: <name>, <name>.new, <name>.old or
// <name>.run-<n>.
func checkpointNameOf(name string) string {
	if i := strings.Index(name, ".run-"); i > 0 {
		return name[:i]
	}
	return strings.TrimSuffix(strings.TrimSuffix(name, ".new"), ".old")
}
