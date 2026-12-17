package hostlink

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// asOwner makes every file read as owned by uid, as if root (0) or another user had written it.
func asOwner(t *testing.T, uid uint32) {
	t.Helper()
	old := markOwner
	markOwner = func(os.FileInfo) (uint32, bool) { return uid, true }
	t.Cleanup(func() { markOwner = old })
}

func TestOnlyAFreshRestartMarkSaysTheDaemonComesBack(t *testing.T) {
	asOwner(t, 0)
	p := filepath.Join(t.TempDir(), "odr-hostd", "restart")
	now := time.Now()
	// A plain stop: no mark.
	if RestartMarked(p, now) {
		t.Fatal("an unmarked stop reads as a restart")
	}
	ClearRestartMark(p)
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !RestartMarked(p, now) {
		t.Fatal("a fresh mark does not read as a restart")
	}
	// One mark covers one stop.
	if _, err := os.Stat(p); !os.IsNotExist(err) || RestartMarked(p, now) {
		t.Fatalf("the mark was not removed: %v", err)
	}
	// A mark written long ago and never followed by a restart does not count, and is removed.
	_ = os.WriteFile(p, nil, 0o600)
	old := now.Add(-RestartMarkerTTL - time.Minute)
	_ = os.Chtimes(p, old, old)
	if RestartMarked(p, now) {
		t.Fatal("a stale mark reads as a restart")
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("a stale mark was kept")
	}
	// A mark left at start is cleared, and the directory is root-only.
	_ = os.WriteFile(p, nil, 0o600)
	ClearRestartMark(p)
	if RestartMarked(p, now) {
		t.Fatal("ClearRestartMark left the mark")
	}
}

func TestOnlyARegularRootOwnedFileCountsAsAMark(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()

	// Another user's file reads as no mark, and is removed.
	asOwner(t, 1000)
	p := filepath.Join(dir, "restart")
	_ = os.WriteFile(p, nil, 0o600)
	if RestartMarked(p, now) {
		t.Fatal("a mark owned by uid 1000 reads as a restart")
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatal("a non-root mark was kept")
	}

	// From here on every file reads as root's: only the kind of file decides.
	asOwner(t, 0)
	// A symlink never counts, even to a root-owned regular file; the link goes, its target stays.
	target := filepath.Join(dir, "target")
	_ = os.WriteFile(target, nil, 0o600)
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	if RestartMarked(p, now) {
		t.Fatal("a symlink reads as a restart")
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatal("the symlink was kept")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("the symlink's target was touched: %v", err)
	}
	// A directory never counts.
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if RestartMarked(p, now) {
		t.Fatal("a directory reads as a restart")
	}
}

func TestMarkedRestartWritesTheMarkThenRestartsAsRootOnly(t *testing.T) {
	asOwner(t, 0)
	p := filepath.Join(t.TempDir(), "odr-hostd", "restart")
	var ran []string
	run := func(name string, args ...string) error {
		ran = append(ran, name+" "+strings.Join(args, " "))
		// The mark is in place before systemd stops the daemon.
		if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
			t.Fatalf("mark at restart: %v %v", fi, err)
		}
		return nil
	}

	// Not root: refused, nothing written, nothing run.
	err := MarkedRestart(1000, p, run)
	if !errors.Is(err, ErrNotRoot) || !strings.Contains(err.Error(), "sudo odr-hostd restart") {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(p)); !os.IsNotExist(err) || len(ran) != 0 {
		t.Fatalf("a refused restart wrote or ran something: %v %v", err, ran)
	}

	// Root: the mark (in a root-only folder), then systemctl.
	if err := MarkedRestart(0, p, run); err != nil {
		t.Fatal(err)
	}
	if len(ran) != 1 || ran[0] != "systemctl restart odr-hostd" {
		t.Fatalf("ran %v", ran)
	}
	if fi, err := os.Stat(filepath.Dir(p)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("mark folder %v %v", fi, err)
	}
	if !RestartMarked(p, time.Now()) {
		t.Fatal("the mark MarkedRestart wrote does not read as a restart")
	}

	// A restart that fails takes its mark back.
	err = MarkedRestart(0, p, func(string, ...string) error { return errors.New("unit not found") })
	if err == nil || !strings.Contains(err.Error(), "systemctl restart odr-hostd") {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatal("a failed restart left its mark")
	}
}
