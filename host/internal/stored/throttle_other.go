//go:build !linux

package stored

import "os/exec"

func enableParentControllers(string) {}

func verifyCgroupDir(string) error { return nil }

func (u *UploadThrottle) attach(*exec.Cmd) func() { return func() {} }
