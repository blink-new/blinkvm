//go:build !linux

package sbx

import "errors"

// killVMM is Linux only: VMs run only there.
func killVMM(int, uint64) error { return errors.New("no VMs on this platform") }
