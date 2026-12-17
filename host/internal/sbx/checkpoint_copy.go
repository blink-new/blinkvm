package sbx

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/blink-new/blinkvm/host/internal/vm"
)

var checkpointCoreFiles = []string{"mem", "rootfs.ext4", "vmstate", vm.ZeroRunsFile, vm.WorkingSetName, vm.ResetOnRestoreFile, vm.AdvanceClockFile, vm.GoldenLayoutFile, vm.CheckpointVolumesFile}

func requiredCheckpointFile(name string) bool {
	return name == "mem" || name == "rootfs.ext4" || name == "vmstate"
}

// cloneFileForFork defaults to vm.Clone (XFS/Btrfs FICLONE reflink); tests on non-reflink filesystems may swap it.
var cloneFileForFork = vm.Clone

// cloneCheckpointForFork creates a child-owned scratch directory with reflinked mem/rootfs and copied metadata files,
// omitting parent sandbox.json records so delete and recovery scans never alias the parent sandbox.
func cloneCheckpointForFork(srcDir, dstDir string) error {
	if err := os.Mkdir(dstDir, 0o750); err != nil {
		return err
	}
	if err := writeSynced(filepath.Join(dstDir, scratchName), nil); err != nil {
		_ = os.RemoveAll(dstDir)
		return err
	}
	fail := func(err error) error {
		_ = deleteScratch(dstDir)
		return err
	}
	for _, name := range checkpointCoreFiles {
		var err error
		switch name {
		case "mem", "rootfs.ext4":
			err = cloneFileForFork(filepath.Join(srcDir, name), filepath.Join(dstDir, name))
		default:
			err = copyRegularFile(filepath.Join(srcDir, name), filepath.Join(dstDir, name), !requiredCheckpointFile(name))
		}
		if err != nil {
			return fail(err)
		}
	}
	return nil
}

func copyRegularFile(src, dst string, optional bool) error {
	in, err := os.Open(src)
	if err != nil {
		if optional && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
