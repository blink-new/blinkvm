package host

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

// A disk kept by the hard end (issue 543) resumes on the current image, never by booting it: the new machine starts
// from the current image with the current agent, the kept disk is attached as a second volume and mounted read-only,
// and the agent reads only two things from it: the record it wrote at create (recordPath) and the old container's
// upper directory. It builds the usual snapshot archive from that directory and restores it through the usual path,
// into a fresh container on the same image digest, whose traffic is blocked before it starts (Prepare).

// KeptDisk names the kept disk's volume, attached to this machine.
type KeptDisk struct {
	VolumeID string `json:"volumeId"`
}

// containerRecord is what the agent writes right after `docker run`, so a resume from a kept disk never parses
// Docker's own metadata on the old disk.
type containerRecord struct {
	UpperDir    string   `json:"upperDir"`
	ImageID     string   `json:"imageId"`
	RepoDigests []string `json:"repoDigests,omitempty"`
	Image       string   `json:"image"`
	Mounts      []string `json:"mounts,omitempty"`
	RecordedAt  int64    `json:"recordedAt"`
}

var (
	// recordPath is where the record lives on the host's root disk (and so on a kept disk).
	recordPath = "/var/lib/odr/sandbox.json"
	// mountInfoPath is the kernel mount table. Tests replace it with a fixture.
	mountInfoPath = "/proc/self/mountinfo"
	// keptMountDir is where a kept disk is mounted on the resuming machine.
	keptMountDir = "/var/lib/odr/kept"
	// keptDevices lists the block devices a kept volume may appear as, most likely first.
	keptDevices = func(volumeID string) []string {
		id := strings.ReplaceAll(volumeID, "-", "")
		base := "/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_" + id
		return []string{base + "-part1", base + "-p1", base, "/dev/xvdk1", "/dev/sdk1", "/dev/xvdk", "/dev/sdk"}
	}
)

// recordContainer writes the container's upper directory, its image digest and its mounts to recordPath.
func recordContainer(ctx context.Context, ref string) error {
	// GraphDriver is missing with the containerd image store, or has null Data (Docker 28.5 with containerd-snapshotter):
	// read it as JSON, so neither fails the template.
	gdJSON, err := run(ctx, "docker", "inspect", "--format", `{{json (index . "GraphDriver")}}`, containerName)
	if err != nil {
		return err
	}
	upper := graphDriverUpperDir(gdJSON)
	if upper == "" {
		// The containerd image store keeps the writable layer in a snapshot whose layout (symlinked roots, userxattr
		// whiteouts) a kept-disk restore does not read safely: none is recorded, and a kept-disk resume of this sandbox
		// fails and keeps its snapshot rather than restoring the wrong files.
		log.Printf("container record: no overlay2 upper directory (containerd image store); a kept-disk resume will fail and keep the snapshot")
	}
	image, err := run(ctx, "docker", "inspect", "--format", "{{.Image}}", containerName)
	if err != nil {
		return err
	}
	rec := containerRecord{UpperDir: upper, ImageID: image, Image: ref, Mounts: containerMounts(ctx), RecordedAt: time.Now().Unix()}
	if out, err := run(ctx, "docker", "image", "inspect", "--format", "{{json .RepoDigests}}", ref); err == nil {
		_ = json.Unmarshal([]byte(out), &rec.RepoDigests)
	}
	b, _ := json.Marshal(rec)
	if err := os.MkdirAll(filepath.Dir(recordPath), 0o755); err != nil {
		return err
	}
	tmp := recordPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, recordPath)
}

// mountKeptDisk mounts the kept volume read-only (nosuid, nodev, noexec) at keptMountDir and reads its record; a disk
// already mounted there is read again. Each candidate device is tried; an XFS disk from the same image as this
// machine's needs nouuid.
func mountKeptDisk(ctx context.Context, k KeptDisk) (containerRecord, error) {
	var rec containerRecord
	if mounted(keptMountDir) {
		return readKeptRecord()
	}
	if err := os.MkdirAll(keptMountDir, 0o700); err != nil {
		return rec, err
	}
	deadline := time.Now().Add(90 * time.Second)
	var lastErr error = fmt.Errorf("volume %s is not attached", k.VolumeID)
	for {
		for _, dev := range keptDevices(k.VolumeID) {
			if _, err := os.Stat(dev); err != nil {
				continue
			}
			for _, opts := range []string{"ro,nosuid,nodev,noexec", "ro,nosuid,nodev,noexec,nouuid"} {
				if _, err := run(ctx, "mount", "-o", opts, dev, keptMountDir); err != nil {
					lastErr = err
					continue
				}
				r, err := readKeptRecord()
				if err == nil {
					return r, nil
				}
				lastErr = err
				_, _ = run(ctx, "umount", keptMountDir)
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return rec, fmt.Errorf("kept disk %s: %w", k.VolumeID, lastErr)
		}
		time.Sleep(time.Second)
	}
}

func readKeptRecord() (containerRecord, error) {
	var rec containerRecord
	b, err := os.ReadFile(filepath.Join(keptMountDir, recordPath))
	if err != nil {
		return rec, err
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return rec, fmt.Errorf("kept disk record: %w", err)
	}
	if rec.UpperDir != "" && (!filepath.IsAbs(rec.UpperDir) || filepath.Clean(rec.UpperDir) != rec.UpperDir || rec.UpperDir == "/") {
		return rec, fmt.Errorf("kept disk record: upper directory %q is not a clean absolute path", rec.UpperDir)
	}
	return rec, nil
}

func unmountKeptDisk(ctx context.Context) {
	if mounted(keptMountDir) {
		if _, err := run(ctx, "umount", keptMountDir); err != nil {
			log.Printf("kept disk: %v", err)
		}
	}
}

func mounted(dir string) bool {
	mi, _ := os.ReadFile(mountInfoPath)
	return bytes.Contains(mi, []byte(" "+dir+" "))
}

// graphDriverUpperDir reads GraphDriver.Data.UpperDir from `docker inspect`'s GraphDriver as JSON: empty when GraphDriver
// or its Data is null (the containerd image store).
func graphDriverUpperDir(raw string) string {
	var gd struct {
		Data *struct {
			UpperDir string `json:"UpperDir"`
		} `json:"Data"`
	}
	if raw == "" || raw == "null" || json.Unmarshal([]byte(raw), &gd) != nil || gd.Data == nil {
		return ""
	}
	return gd.Data.UpperDir
}

// keptImage is the image a kept disk's sandbox resumes on: the digest it recorded, when this machine has it or can
// pull it by digest; otherwise the reference as it resolves now (as an archive's resume does), logged.
func keptImage(ctx context.Context, ref string, rec containerRecord) string {
	if rec.ImageID == "" {
		return ref
	}
	if id, err := run(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", ref); err == nil && id == rec.ImageID {
		return ref
	}
	if _, err := run(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", rec.ImageID); err == nil {
		return rec.ImageID
	}
	for _, d := range rec.RepoDigests {
		if _, err := run(ctx, "docker", "pull", "--quiet", d); err == nil {
			return d
		}
	}
	log.Printf("kept disk: image %s is not available; resuming on %s as it resolves now", rec.ImageID, ref)
	return ref
}

// restoreKeptDisk builds the snapshot archive from the kept disk's upper directory and restores it through the guest,
// as an archive restores; then the disk is unmounted.
func (h *Host) restoreKeptDisk(ctx context.Context, k KeptDisk) (int, error) {
	rec, err := mountKeptDisk(ctx, k)
	if err != nil {
		return 0, err
	}
	defer unmountKeptDisk(context.Background())
	// A record without an upper directory (the containerd image store) cannot restore the sandbox's writes: the resume
	// fails, so the controller keeps the snapshot rather than deleting the only copy.
	if rec.UpperDir == "" {
		return 0, fmt.Errorf("kept disk %s: its record names no upper directory, so its writes cannot be restored", k.VolumeID)
	}
	upper := filepath.Join(keptMountDir, rec.UpperDir)
	pr, pw := io.Pipe()
	done := make(chan int, 1)
	go func() {
		n := 0
		defer func() { done <- n }()
		zw, err := zstd.NewWriter(pw, zstd.WithEncoderLevel(zstd.SpeedFastest))
		if err != nil {
			pw.CloseWithError(err)
			return
		}
		n, _, err = upperDiffTar(zw, diskFS{}, upper, rec.Mounts)
		if cerr := zw.Close(); err == nil {
			err = cerr
		}
		pw.CloseWithError(err)
	}()
	err = h.restoreArchive(ctx, pr, "")
	// The writer stops at once if the restore ended early.
	pr.CloseWithError(fmt.Errorf("restore ended: %v", err))
	return <-done, err
}
