//go:build linux

package sbx

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

func (r *VMRuntime) shapedGoldensDir() string { return filepath.Join(r.WorkRoot, "shaped-goldens") }

func (r *VMRuntime) MakeShapedTemplate(ctx context.Context, team, name, rootfs string, size Size, baseVersion string) (int, error) {
	base, want, ok := ParseShapedTemplate(name)
	if !ok || want != size {
		return 0, ErrUnknownTemplate
	}
	dir := filepath.Join(r.shapedGoldensDir(), name)
	o, configured := r.ShapedBases[base]
	if team != "" {
		if configured || (!IsTeamTemplateName(base) && !IsFirstCreateTemplateName(base)) {
			return 0, ErrUnknownTemplate
		}
		return r.makeTeamGolden(ctx, team, name, rootfs, dir, size)
	}
	if !configured || o.BaseRootfs != rootfs {
		return 0, ErrUnknownTemplate
	}
	// Configured templates boot in the host owner's domain, including on jailed hosts.
	slot, err := netslot.Create(0)
	if err != nil {
		return 0, fmt.Errorf("configured golden slot: %w", err)
	}
	defer slot.Destroy()
	// Firecracker connects to Unix sockets while booting. Keep their paths short even for long template names.
	scratch := filepath.Join(r.shapedGoldensDir(), ".boot")
	defer os.RemoveAll(scratch)
	o.Slot, o.Dir, o.VCPUs, o.MemMiB = slot, scratch, size.VCPUs, size.MemMiB
	if o.VolumeSlots == 0 {
		o.VolumeSlots = r.VolumeSlots
	}
	g, t, err := vm.MakeGolden(ctx, o)
	if err != nil {
		return 0, err
	}
	return r.publishShapedGolden(name, dir, baseVersion, g, t)
}

func (r *VMRuntime) publishShapedGolden(name, dir, baseVersion string, g *vm.Golden, timingsByStep map[string]time.Duration) (int, error) {
	disk, err := r.sealTemplateGolden(g, "", name, baseVersion)
	if err != nil {
		return 0, err
	}
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		if err := os.Rename(g.Dir, dir); err != nil {
			return 0, err
		}
	} else if err != nil {
		return 0, err
	} else {
		// Publish the complete replacement atomically. Existing sandboxes resume from their own local
		// disk and memory snapshots, which already hold the image they were created with.
		if err := unix.Renameat2(unix.AT_FDCWD, g.Dir, unix.AT_FDCWD, dir, unix.RENAME_EXCHANGE); err != nil {
			return 0, err
		}
	}
	if err := syncPath(filepath.Dir(dir)); err != nil {
		return 0, err
	}
	g.Dir = dir
	r.registerTemplateGolden("", name, g)
	log.Printf("sandbox: template %s golden %s", name, timings(timingsByStep))
	return disk, nil
}

func (r *VMRuntime) LoadShapedTemplates() []LoadedTeamTemplate {
	return r.loadTemplateGoldens(r.shapedGoldensDir(), true)
}
