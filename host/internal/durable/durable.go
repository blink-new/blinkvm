package durable

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Package durable holds writes a crash must not undo or tear: a checkpoint, its records and their directories.

// WriteSynced writes a small file and flushes it to disk, so a crash right after leaves it whole or absent.
func WriteSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// SyncDir flushes a directory's entries (a rename or a new file in it) to disk.
func SyncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// ErrRenamedUnsynced is in the error of a ReplaceSynced whose rename happened but whose directory flush after it
// failed: the new file is the one readers see now (a crash may still bring the old one back). A caller that cleans up
// after a failed write must treat the new file as written.
var ErrRenamedUnsynced = errors.New("renamed over the old file, directory not flushed")

// ReplaceSynced writes path through a temporary file: written and flushed, renamed over path, and the directory
// flushed, so a crash leaves the old file or the new one, never a torn or empty one.
func ReplaceSynced(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := WriteSynced(tmp, b); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: %w", ErrRenamedUnsynced, err)
	}
	return nil
}

// syncDir is SyncDir, replaced in tests to fail the flush after a rename.
var syncDir = SyncDir

// SyncTree flushes every regular file in a directory, and the directory, to disk.
func SyncTree(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		err = f.Sync()
		_ = f.Close()
		if err != nil {
			return err
		}
	}
	return SyncDir(dir)
}
