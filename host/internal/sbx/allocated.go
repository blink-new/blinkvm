package sbx

import (
	"os"
	"syscall"
)

// allocatedBytes is what a file holds on disk: its allocated blocks, not its apparent size. A template's root disk is
// sparse (its free space is holes) and every copy of it is a reflink that shares its blocks, so this is what a disk
// takes on the host until its guest writes into a hole.
func allocatedBytes(path string) (int64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int64(st.Blocks) * 512, nil //nolint:unconvert // Blocks is int64 on linux and darwin alike
	}
	return fi.Size(), nil
}

// allocatedMiBOf is allocatedBytes rounded up to a MiB.
func allocatedMiBOf(path string) (int, error) {
	b, err := allocatedBytes(path)
	if err != nil {
		return 0, err
	}
	return int((b + 1<<20 - 1) >> 20), nil
}

// allocatedMiB is allocatedMiBOf, -1 when the file cannot be read.
func allocatedMiB(path string) int {
	mib, err := allocatedMiBOf(path)
	if err != nil {
		return -1
	}
	return mib
}

// apparentMiBOf is a file's apparent size rounded up to a MiB: the most a VM's writes can take on a disk of that size.
func apparentMiBOf(path string) (int, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	return int((fi.Size() + 1<<20 - 1) >> 20), nil
}
