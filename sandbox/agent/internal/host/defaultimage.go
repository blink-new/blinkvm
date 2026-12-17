package host

import (
	"context"
	"embed"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The default sandbox image is built from sandbox-image/Dockerfile, never pulled: machine images carry it already (the
// image pipeline builds it), and a machine without it builds it once from this copy. Its name and version live in
// sandbox-image/image.json only.
//
//go:embed sandbox-image/Dockerfile sandbox-image/image.json
var defaultImageFiles embed.FS

// DefaultImageRef is the local tag of the default image, such as "sandbox-default:2".
func DefaultImageRef() string {
	b, _ := defaultImageFiles.ReadFile("sandbox-image/image.json")
	var m struct{ Name, Version string }
	_ = json.Unmarshal(b, &m)
	return m.Name + ":" + m.Version
}

// defaultImageFor is the current default image for ref when ref names a version of it up to the current one (such as
// "sandbox-default:1", which a sandbox made before a release recorded): Prepare runs a version the machine lacks as
// the machine's own (defaultImageToRun) rather than failing to pull a name no registry has. Any other ref is itself.
func defaultImageFor(ref string) string {
	cur := DefaultImageRef()
	name, ver, ok := strings.Cut(cur, ":")
	if !ok {
		return ref
	}
	rn, rv, ok := strings.Cut(ref, ":")
	if !ok || rn != name {
		return ref
	}
	want, err1 := strconv.Atoi(ver)
	got, err2 := strconv.Atoi(rv)
	if err1 != nil || err2 != nil || got <= 0 || got > want || rv != strconv.Itoa(got) {
		return ref
	}
	return cur
}

// defaultImageToRun is the default image a machine runs for the current version and whether it must be built first:
// the current version when the machine has it; else the newest earlier version it has (a machine image baked before
// this agent's release carries sandbox-default:1, and this agent comes from the bucket at boot, so either may be newer
// than the other); and only when it has none, the current version, built from the embedded Dockerfile. present says
// whether the machine has an image.
func defaultImageToRun(present func(ref string) bool) (ref string, build bool) {
	cur := DefaultImageRef()
	if present(cur) {
		return cur, false
	}
	name, ver, ok := strings.Cut(cur, ":")
	if n, err := strconv.Atoi(ver); ok && err == nil {
		for v := n - 1; v >= 1; v-- {
			if ref := name + ":" + strconv.Itoa(v); present(ref) {
				return ref, false
			}
		}
	}
	return cur, true
}

// machineDefaultImage is the image a sandbox asking for ref, a version of the default image, runs: ref itself when
// the machine has it (a deployment that pins sandbox-default:1 keeps it), else defaultImageToRun.
func machineDefaultImage(ref string, present func(ref string) bool) (string, bool) {
	if present(ref) {
		return ref, false
	}
	return defaultImageToRun(present)
}

// buildDefaultImage builds the default image from the embedded Dockerfile.
func buildDefaultImage(ctx context.Context) error {
	dir, err := os.MkdirTemp("", "default-image-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	b, _ := defaultImageFiles.ReadFile("sandbox-image/Dockerfile")
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), b, 0o644); err != nil {
		return err
	}
	_, err = run(ctx, "docker", "build", "--quiet", "--tag", DefaultImageRef(), dir)
	return err
}
