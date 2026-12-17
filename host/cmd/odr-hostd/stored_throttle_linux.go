//go:build linux

package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

func setupStoredUploadThrottle(jailed bool, root string) *stored.UploadThrottle {
	parent := jailedParentCgroup(jail.Config{})
	return setupStoredUploadThrottleWith(jailed, root, parent, jail.BlockDevice)
}

func setupStoredUploadThrottleWith(jailed bool, root, parentCgroup string, blockDev func(string) (string, error)) *stored.UploadThrottle {
	if !jailed || root == "" {
		return nil
	}
	// Place as a sibling of the VM parent cgroup (/sys/fs/cgroup/odr-stored-upload) so background
	// upload CPU usage is never counted in activecpu_linux's VM cgroup cpu.stat or ResetVMCaps.
	cgDir := filepath.Join(filepath.Dir(parentCgroup), "odr-stored-upload")
	target := existingAncestor(root)
	dev, err := blockDev(target)
	if err != nil {
		log.Printf("stored: upload throttle block device (%s -> %s): %v (continuing with CPU/IO priority only)", root, target, err)
		dev = ""
	}
	u, err := stored.NewUploadThrottle(cgDir, dev)
	if err != nil {
		log.Printf("stored: upload throttle cgroup (%s): %v (continuing unthrottled)", cgDir, err)
		return nil
	}
	return u
}

// existingAncestor walks up from path until it finds an existing directory so mount resolution works
// even on a fresh host before sandboxes.LocalRoot() has been created on /srv.
func existingAncestor(path string) string {
	cur := filepath.Clean(path)
	for {
		if _, err := os.Stat(cur); err == nil {
			return cur
		}
		next := filepath.Dir(cur)
		if next == cur {
			return path
		}
		cur = next
	}
}
