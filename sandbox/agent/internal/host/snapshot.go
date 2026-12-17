package host

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

// snapshotExcluded are paths a filesystem snapshot never carries: the agent's own mounts, kernel filesystems, the
// files Docker writes per container, and volumes (which persist on their own).
func snapshotExcluded(p string) bool {
	for _, prefix := range []string{"/.odr", "/proc", "/sys", "/dev"} {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	switch p {
	case "/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/sbin/docker-init", "/usr/sbin/docker-init":
		return true
	}
	return false
}

// containerMounts lists the container's mount destinations; their contents are not the container's to snapshot.
func containerMounts(ctx context.Context) []string {
	out, err := run(ctx, "docker", "inspect", "--format", "{{range .Mounts}}{{.Destination}}\n{{end}}", containerName)
	if err != nil {
		return nil
	}
	var m []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			m = append(m, l)
		}
	}
	return m
}

func under(p string, roots []string) bool {
	for _, r := range roots {
		if p == r || strings.HasPrefix(p, strings.TrimSuffix(r, "/")+"/") {
			return true
		}
	}
	return false
}

// containerDiff lists what changed in the container against its image: added or changed paths, and deleted ones.
func containerDiff(ctx context.Context) (changed, deleted []string, err error) {
	mounts := containerMounts(ctx)
	out, err := run(ctx, "docker", "diff", containerName)
	if err != nil {
		return nil, nil, err
	}
	return parseDockerDiff(out, mounts)
}

// parseDockerDiff reads `docker diff` output ("A /path", "C /path", "D /path") into changed and deleted paths, leaving
// out what a snapshot never carries and the container's mounts.
func parseDockerDiff(out string, mounts []string) (changed, deleted []string, err error) {
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if len(line) < 3 {
			continue
		}
		kind, p := line[0], line[2:]
		if snapshotExcluded(p) || under(p, mounts) {
			continue
		}
		if kind == 'D' {
			deleted = append(deleted, p)
		} else {
			changed = append(changed, p)
		}
	}
	sort.Strings(changed)
	sort.Strings(deleted)
	return changed, deleted, sc.Err()
}

// UploadParts is a multipart upload the controller started: presigned URLs for parts of Size bytes, in order. The agent
// uploads only the parts its archive needs and returns their ETags; the controller completes the upload. One presigned
// PUT takes at most 5 GiB, so a larger archive needs parts (issue 543).
type UploadParts struct {
	Size int64    `json:"size"`
	URLs []string `json:"urls"`
}

func (h *Host) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		// UploadURL is one presigned PUT (an archive up to 5 GiB); Parts a multipart upload.
		UploadURL string       `json:"uploadUrl"`
		Parts     *UploadParts `json:"parts"`
		// Stop leaves the container stopped (for pause); otherwise it keeps running (fork).
		Stop bool `json:"stop"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || (req.UploadURL == "" && req.Parts == nil) {
		writeErr(w, 400, "bad_request", "uploadUrl or parts is required")
		return
	}
	if req.Parts != nil && (req.Parts.Size <= 0 || len(req.Parts.URLs) == 0) {
		writeErr(w, 400, "bad_request", "parts needs a size and at least one URL")
		return
	}
	// A pause never waits behind another snapshot (the owner's named snapshot or fork holds the lock through its
	// upload): it answers busy at once, having frozen nothing, so the controller counts no free time for it (issue 543).
	if req.Stop {
		if !h.snapshots.TryLock() {
			writeErrWith(w, 409, "snapshot_busy", "another snapshot of this sandbox is under way", map[string]any{"frozeAt": nil, "thawedAt": nil})
			return
		}
	} else {
		h.snapshots.Lock()
	}
	defer h.snapshots.Unlock()
	res, err := h.Snapshot(r.Context(), upload{url: req.UploadURL, parts: req.Parts}, req.Stop)
	if err != nil {
		// Every answer says when the container froze and thawed, or that it never froze (null): the controller's only
		// source of free time.
		times := map[string]any{"frozeAt": nil, "thawedAt": nil}
		var se *snapshotError
		if errors.As(err, &se) {
			if se.frozeAt > 0 {
				times["frozeAt"] = se.frozeAt
			}
			if se.thawedAt > 0 {
				times["thawedAt"] = se.thawedAt
			}
		}
		// The container could not be thawed after the failure: the controller stops billing and ends the machine.
		var frozen *frozenError
		if errors.As(err, &frozen) {
			writeErrWith(w, 500, "snapshot_failed_frozen", err.Error(), times)
			return
		}
		writeErrWith(w, 500, "snapshot_failed", err.Error(), times)
		return
	}
	writeJSON(w, 200, res)
}

// upload is where a snapshot goes: one presigned PUT, or the parts of a multipart upload.
type upload struct {
	url   string
	parts *UploadParts
}

// frozenError is a snapshot that failed and whose container could not be thawed afterwards.
type frozenError struct {
	err, thaw error
}

func (e *frozenError) Error() string {
	return fmt.Sprintf("%v; the container could not be thawed: %v", e.err, e.thaw)
}
func (e *frozenError) Unwrap() error { return e.err }

// snapshotError is a failed snapshot with the agent's own times: when it froze the container and when it thawed it
// (0: never). The controller frees only what these say (issue 543).
type snapshotError struct {
	err               error
	frozeAt, thawedAt int64
}

func (e *snapshotError) Error() string { return e.err.Error() }
func (e *snapshotError) Unwrap() error { return e.err }

// freezeRecord is the agent's own report of a freeze: when it froze the container, why (`pause` for a stop the
// controller asked, `snapshot` for the owner's own snapshot or fork, `hard_end` for the hard end's freeze), and, once
// thawed, when. The current one is also kept on disk in StateDir, never in a folder the container can write, so an agent
// that restarts while the container is paused still knows when it froze; it is read only while docker says the
// container is paused (issue 543).
type freezeRecord struct {
	FrozeAt  int64  `json:"frozeAt"`
	ThawedAt int64  `json:"thawedAt,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

func (h *Host) freezeFile() string { return filepath.Join(h.cfg.StateDir, "frozen.json") }

// recentFreezes is how many freezes the agent reports, newest last: enough that a freeze made for a pause whose
// answer was lost is still there when the controller asks, after the owner's own snapshots froze it again.
const recentFreezes = 8

// froze records a freeze that began at `at` (unix ms), for `reason`.
func (h *Host) froze(at int64, reason string) {
	h.mu.Lock()
	h.lastFreeze = &freezeRecord{FrozeAt: at, Reason: reason}
	h.recent = append(h.recent, h.lastFreeze)
	if len(h.recent) > recentFreezes {
		h.recent = h.recent[len(h.recent)-recentFreezes:]
	}
	h.mu.Unlock()
	if b, err := json.Marshal(freezeRecord{FrozeAt: at, Reason: reason}); err == nil {
		_ = os.MkdirAll(h.cfg.StateDir, 0o700)
		_ = os.WriteFile(h.freezeFile(), b, 0o600)
	}
}

// thawed records that the container runs again since `at`.
func (h *Host) thawed(at int64) {
	h.mu.Lock()
	if h.lastFreeze != nil && h.lastFreeze.ThawedAt == 0 {
		h.lastFreeze.ThawedAt = at
	}
	h.mu.Unlock()
	_ = os.Remove(h.freezeFile())
}

// errHeld is a thaw the hard end's freeze refuses.
var errHeld = errors.New("the hard end holds the container frozen")

// stopped records that a stop ended the container while frozen: it never runs again on this machine.
func (h *Host) stopped() { _ = os.Remove(h.freezeFile()) }

// currentFreeze is the freeze of a container docker reports paused: from memory or, after a restart, from disk; nil
// if the agent does not know when it froze. Never read for a container that is not paused.
func (h *Host) currentFreeze() *freezeRecord {
	h.mu.Lock()
	last := h.lastFreeze
	h.mu.Unlock()
	if last != nil && last.ThawedAt == 0 {
		c := *last
		return &c
	}
	var rec freezeRecord
	if b, err := os.ReadFile(h.freezeFile()); err == nil && json.Unmarshal(b, &rec) == nil && rec.FrozeAt > 0 {
		return &rec
	}
	return nil
}

// recentReport is the freezes this agent knows of since it started, oldest first, each with its thaw.
func (h *Host) recentReport() []freezeRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]freezeRecord, 0, len(h.recent))
	for _, r := range h.recent {
		out = append(out, *r)
	}
	return out
}

// lastFreezeReport is the last freeze this agent holds in memory, or nil.
func (h *Host) lastFreezeReport() *freezeRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.lastFreeze == nil {
		return nil
	}
	c := *h.lastFreeze
	return &c
}

// Snapshot freezes the container, writes its changes against the image as a zstd tar, thaws it (unless stop), and
// uploads the archive: to one presigned URL, or in parts, returning the parts' ETags. A snapshot that fails thaws the
// container on every return, stop or not, so only a completed stop leaves it stopped (issue 543); a thaw that fails
// too is a frozenError.
func (h *Host) Snapshot(ctx context.Context, to upload, stop bool) (_ map[string]any, err error) {
	t0 := time.Now()
	pid, err := h.containerPID(ctx)
	if err != nil {
		return nil, err
	}
	// A container already paused was frozen by an attempt whose agent died before its thaw: it is reported frozen, with
	// when it froze if the agent knows, so the controller bills nothing more and ends the machine.
	if st, _ := containerState(ctx); st.Paused {
		var at int64
		if f := h.currentFreeze(); f != nil {
			at = f.FrozeAt
		}
		return nil, &snapshotError{
			err:     &frozenError{err: errors.New("the container was already paused"), thaw: errors.New("not thawed here")},
			frozeAt: at,
		}
	}
	reason := "snapshot"
	if stop {
		reason = "pause"
	}
	frozeAt := time.Now().UnixMilli()
	if _, err := run(ctx, "docker", "pause", containerName); err != nil {
		return nil, &snapshotError{err: err}
	}
	h.froze(frozeAt, reason)
	paused := true
	var thawedAt int64
	thaw := func() error {
		if !paused {
			return nil
		}
		// The hard end froze the container meanwhile: it stays frozen until its machine ends. The check and the unpause
		// hold the hard end's lock, so a hold can never land between them.
		h.freezeMu.Lock()
		defer h.freezeMu.Unlock()
		if h.held {
			return errHeld
		}
		_, terr := run(context.Background(), "docker", "unpause", containerName)
		if terr == nil {
			paused = false
			thawedAt = time.Now().UnixMilli()
			h.thawed(thawedAt)
		}
		return terr
	}
	defer func() {
		// A panic after the freeze is a failure like any other: the container is thawed.
		if r := recover(); r != nil {
			err = fmt.Errorf("snapshot: panic: %v", r)
		}
		if err != nil {
			if terr := thaw(); terr != nil {
				err = &frozenError{err: err, thaw: terr}
			}
			err = &snapshotError{err: err, frozeAt: frozeAt, thawedAt: thawedAt}
		} else if !stop {
			_ = thaw()
		}
	}()
	unpause := func() {
		if !stop {
			_ = thaw()
		}
	}
	changed, deleted, err := containerDiff(ctx)
	if err != nil {
		return nil, err
	}
	f, err := os.CreateTemp("", "odr-snapshot-*.tar.zst")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	hash := sha256.New()
	zw, err := zstd.NewWriter(io.MultiWriter(f, hash), zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		return nil, err
	}
	files, err := writeDiffTar(zw, pid, changed, deleted)
	if err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	frozenMs := time.Since(t0).Milliseconds()
	unpause()
	size, _ := f.Seek(0, io.SeekCurrent)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	var etags []string
	if to.parts != nil {
		if etags, err = uploadParts(ctx, f, size, *to.parts); err != nil {
			return nil, err
		}
	} else if err := putPresigned(ctx, to.url, f, size); err != nil {
		return nil, err
	}
	if stop {
		_, _ = run(context.Background(), "docker", "kill", containerName)
		h.stopped()
	}
	out := map[string]any{
		"size":     size,
		"sha256":   hex.EncodeToString(hash.Sum(nil)),
		"files":    files,
		"deleted":  len(deleted),
		"frozenMs": frozenMs,
		"frozeAt":  frozeAt,
		"thawedAt": nullable(thawedAt),
		"ms":       time.Since(t0).Milliseconds(),
	}
	if etags != nil {
		out["etags"] = etags
	}
	return out, nil
}

// uploadParts uploads the archive in parts of p.Size bytes, only as many as it needs, each tried up to three times,
// and returns their ETags in order. An archive larger than the parts given is refused before anything is sent.
func uploadParts(ctx context.Context, f io.ReaderAt, size int64, p UploadParts) ([]string, error) {
	n := (size + p.Size - 1) / p.Size
	if n == 0 {
		n = 1
	}
	if n > int64(len(p.URLs)) {
		return nil, fmt.Errorf("the archive is %d bytes, more than %d parts of %d bytes", size, len(p.URLs), p.Size)
	}
	etags := make([]string, 0, n)
	for i := int64(0); i < n; i++ {
		off := i * p.Size
		length := min(p.Size, size-off)
		var etag string
		var err error
		for try := 0; try < 3; try++ {
			if etag, err = putPart(ctx, p.URLs[i], io.NewSectionReader(f, off, length), length); err == nil {
				break
			}
			if ctx.Err() != nil {
				break
			}
			time.Sleep(time.Duration(try+1) * time.Second)
		}
		if err != nil {
			return nil, fmt.Errorf("part %d: %w", i+1, err)
		}
		etags = append(etags, etag)
	}
	return etags, nil
}

// putPart uploads one part to its presigned URL and returns the ETag the bucket answers with.
func putPart(ctx context.Context, url string, body io.Reader, size int64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "PUT", url, body)
	if err != nil {
		return "", err
	}
	req.ContentLength = size
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return "", fmt.Errorf("upload: %d %s", res.StatusCode, b)
	}
	etag := res.Header.Get("ETag")
	if etag == "" {
		return "", fmt.Errorf("upload: the bucket returned no ETag")
	}
	return etag, nil
}

// ContainerState is what the controller asks after a failed or unanswered pause before billing goes on (issue 543):
// only a container that runs and is not paused is billed again. `FrozeAt` is when a paused container froze (0 if the
// agent does not know), and `Last` the agent's last freeze, with its thaw.
type ContainerState struct {
	Running bool           `json:"running"`
	Paused  bool           `json:"paused"`
	FrozeAt int64          `json:"frozeAt,omitempty"`
	Last    *freezeRecord  `json:"last,omitempty"`
	Recent  []freezeRecord `json:"recent,omitempty"`
}

func nullable(ms int64) any {
	if ms > 0 {
		return ms
	}
	return nil
}

// containerState reads the container's state from docker; a container docker does not know is not running.
func containerState(ctx context.Context) (ContainerState, error) {
	out, err := run(ctx, "docker", "inspect", "--format", "{{.State.Running}} {{.State.Paused}}", containerName)
	if err != nil {
		return ContainerState{}, err
	}
	f := strings.Fields(out)
	return ContainerState{Running: len(f) > 0 && f[0] == "true", Paused: len(f) > 1 && f[1] == "true"}, nil
}

func (h *Host) handleContainer(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	st, _ := containerState(ctx)
	if st.Paused {
		if f := h.currentFreeze(); f != nil {
			st.FrozeAt = f.FrozeAt
			// After a restart the agent knows only the paused container's own record, kept outside the container.
			if h.lastFreezeReport() == nil {
				st.Last = f
				st.Recent = []freezeRecord{*f}
			}
		}
	}
	if last := h.lastFreezeReport(); last != nil {
		st.Last = last
		st.Recent = h.recentReport()
	}
	writeJSON(w, 200, st)
}

// handleFreeze is the hard end's one best-effort call (issue 543): it pauses the container and flushes the disk, so
// the disk the controller keeps holds what the sandbox wrote, and says when the container froze (`frozeAt`: the
// controller's only source of its free time). The controller ends the machine whatever this answers.
func (h *Host) handleFreeze(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	var perr error
	var frozeAt int64
	// The check, the freeze and the hold are one step under the hard end's lock: no snapshot's thaw lands between them.
	h.freezeMu.Lock()
	if st, _ := containerState(ctx); st.Paused {
		if f := h.currentFreeze(); f != nil {
			frozeAt = f.FrozeAt
		}
	} else {
		at := time.Now().UnixMilli()
		if _, perr = run(ctx, "docker", "pause", containerName); perr == nil {
			h.froze(at, "hard_end")
			frozeAt = at
		}
	}
	if perr == nil {
		h.held = true
	}
	h.freezeMu.Unlock()
	_, serr := run(ctx, "sync")
	out := map[string]any{"paused": perr == nil, "synced": serr == nil, "frozeAt": nullable(frozeAt)}
	if perr != nil {
		out["pauseError"] = perr.Error()
	}
	if serr != nil {
		out["syncError"] = serr.Error()
	}
	writeJSON(w, 200, out)
}

// putPresigned uploads a file to a presigned S3 PUT URL.
func putPresigned(ctx context.Context, url string, body io.Reader, size int64) error {
	req, err := http.NewRequestWithContext(ctx, "PUT", url, body)
	if err != nil {
		return err
	}
	req.ContentLength = size
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return fmt.Errorf("upload: %d %s", res.StatusCode, b)
	}
	return nil
}

// restore downloads a snapshot and has the guest extract it inside the container, so its symlinks resolve against
// the sandbox's root and never the host's. With wantSHA256 (the whole-file hash the archive was tagged with), the
// download is checked against it, and a mismatch fails the restore.
func (h *Host) restore(ctx context.Context, url, wantSHA256 string) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return fmt.Errorf("snapshot download: %d %s", res.StatusCode, b)
	}
	return h.restoreArchive(ctx, res.Body, wantSHA256)
}

// restoreArchive extracts a zstd snapshot archive into the sandbox through the guest, checking its sha256 if given.
func (h *Host) restoreArchive(ctx context.Context, body io.Reader, wantSHA256 string) error {
	hash := sha256.New()
	tee := io.TeeReader(body, hash)
	zr, err := zstd.NewReader(tee)
	if err != nil {
		return err
	}
	defer zr.Close()
	if err := h.guestCall(ctx, "PUT", "/_restore", zr, nil); err != nil {
		return err
	}
	if wantSHA256 == "" {
		return nil
	}
	// The decoder may stop before the archive's last bytes: they count toward the hash too.
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return err
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != wantSHA256 {
		return fmt.Errorf("snapshot checksum: got %s, want %s", got, wantSHA256)
	}
	return nil
}
