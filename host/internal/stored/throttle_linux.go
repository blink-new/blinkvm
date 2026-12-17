//go:build linux

package stored

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

func enableParentControllers(cgroupDir string) {
	parent := filepath.Dir(cgroupDir)
	if parent != "/sys/fs/cgroup" && !strings.HasPrefix(parent, "/sys/fs/cgroup/") {
		return
	}
	for _, ctl := range []string{"cpu", "io"} {
		_ = os.WriteFile(filepath.Join(parent, "cgroup.subtree_control"), []byte("+"+ctl), 0)
	}
}

func verifyCgroupDir(cgroupDir string) error {
	if _, err := os.Stat(filepath.Join(cgroupDir, "cgroup.procs")); err != nil {
		return fmt.Errorf("not a cgroup v2 directory (missing cgroup.procs): %w", err)
	}
	return nil
}

// attach places cmd directly into u.CgroupDir via UseCgroupFD before exec. The caller must invoke
// the returned cleanup immediately after cmd.Start() (whether Start succeeded or failed).
func (u *UploadThrottle) attach(cmd *exec.Cmd) func() {
	if u == nil || u.CgroupDir == "" {
		return func() {}
	}
	cg, err := os.Open(u.CgroupDir)
	if err != nil {
		return func() {}
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.UseCgroupFD = true
	cmd.SysProcAttr.CgroupFD = int(cg.Fd())
	return func() { _ = cg.Close() }
}
