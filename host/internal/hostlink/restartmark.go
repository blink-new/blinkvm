package hostlink

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// RestartMarker is the file `odr-hostd restart` writes just before `systemctl restart odr-hostd` (a deploy or an
// upgrade) to say the daemon comes back. At its stop the daemon reads and removes it: marked, the host link closes with
// its goodbye (CloseHostStopping) and the controller answers the host's calls 503 host_stopping, which the
// SDKs wait out; unmarked (a power-off after a drain, a Spot reclaim, a scale-in, a plain `systemctl stop`), the link
// closes normally and those calls get host_unreachable at once.
//
// A file, not a signal: `systemctl restart` always sends the unit's SIGTERM, so a signal would need a unit change on
// every host and a custom kill step in every deploy tool. /run is a tmpfs: the file survives the restart (same boot)
// and is gone after a reboot or power-off, so a stale mark never outlives the machine.
const RestartMarker = "/run/odr-hostd/restart"

// RestartMarkerTTL bounds how old a mark may be: one written but never followed by a restart does not turn a later,
// final stop into a promise to come back.
const RestartMarkerTTL = 10 * time.Minute

// markOwner is the uid that owns a file; tests replace it, since only root can make a root-owned file.
var markOwner = func(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// RestartMarked reports whether a fresh restart mark is at path, and removes it either way: one mark covers one stop.
// Only a regular file owned by root counts. It is read with Lstat, so a symlink never counts (and only the link is
// removed, never what it points at); a directory, a file of another owner or one older than RestartMarkerTTL reads as
// no mark.
func RestartMarked(path string, now time.Time) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	_ = os.Remove(path)
	if !fi.Mode().IsRegular() {
		return false
	}
	if uid, ok := markOwner(fi); !ok || uid != 0 {
		return false
	}
	age := now.Sub(fi.ModTime())
	return age <= RestartMarkerTTL && age > -time.Minute
}

// ClearRestartMark removes a mark left by a stop that never read it (the daemon crashed, or the link was down) and
// makes its directory, root-only.
func ClearRestartMark(path string) {
	_ = os.Remove(path)
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
}

// WriteRestartMark writes a fresh mark at path: its directory root-only (0700, tightened if it exists), the mark a new
// regular file (0600) in place of whatever was there.
func WriteRestartMark(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// ErrNotRoot refuses `odr-hostd restart` from a user other than root: only root can write the mark the daemon reads.
var ErrNotRoot = errors.New("restart must run as root (the daemon trusts only a root-owned mark): run `sudo odr-hostd restart`")

// MarkedRestart is `odr-hostd restart`: as root (euid 0), it writes the mark at path, then runs
// `systemctl restart odr-hostd` through run. A restart that fails takes its mark back, so a later stop is not read as
// one that comes back.
func MarkedRestart(euid int, path string, run func(name string, args ...string) error) error {
	if euid != 0 {
		return ErrNotRoot
	}
	if err := WriteRestartMark(path); err != nil {
		return fmt.Errorf("writing the restart mark %s: %w", path, err)
	}
	if err := run("systemctl", "restart", "odr-hostd"); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("systemctl restart odr-hostd: %w", err)
	}
	return nil
}
