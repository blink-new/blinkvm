package host

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"
)

// VolumeSpec is a persistent EBS volume the controller has attached to this machine.
type VolumeSpec struct {
	Name      string `json:"name"`
	VolumeID  string `json:"volumeId"`
	MountPath string `json:"mountPath"`
}

var volumeName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// mountVolume waits for the attached device, formats it on first use, mounts it under the shared volumes directory
// (which propagates into the container at /.odr/volumes/<name>) and links the requested path to it.
func (h *Host) mountVolume(ctx context.Context, v VolumeSpec) error {
	if !volumeName.MatchString(v.Name) || !strings.HasPrefix(v.VolumeID, "vol-") {
		return fmt.Errorf("bad volume %q (%s)", v.Name, v.VolumeID)
	}
	dev := "/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_" + strings.ReplaceAll(v.VolumeID, "-", "")
	deadline := time.Now().Add(3 * time.Minute)
	for {
		if _, err := os.Stat(dev); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("volume %s never appeared at %s", v.VolumeID, dev)
		}
		time.Sleep(250 * time.Millisecond)
	}
	target := volumesDir + "/" + v.Name
	mi, _ := os.ReadFile("/proc/self/mountinfo")
	if !bytes.Contains(mi, []byte(" "+target+" ")) {
		if fs, _ := run(ctx, "blkid", "-o", "value", "-s", "TYPE", dev); fs == "" {
			if _, err := run(ctx, "mkfs.ext4", "-q", "-F", "-L", v.Name, dev); err != nil {
				return err
			}
		}
		if err := os.MkdirAll(target, 0o755); err != nil {
			return err
		}
		if _, err := run(ctx, "mount", "-o", "noatime", dev, target); err != nil {
			return err
		}
	}
	if v.MountPath == "" {
		return nil
	}
	body, _ := json.Marshal(map[string]string{"target": "/.odr/volumes/" + v.Name, "link": v.MountPath})
	return h.guestCall(ctx, "POST", "/_link", bytes.NewReader(body), nil)
}

// buildRequest builds a template image from a Dockerfile and uploads it as a zstd `docker save` archive.
type buildRequest struct {
	Dockerfile     string            `json:"dockerfile"`
	ContextURL     string            `json:"contextUrl"`
	DockerfilePath string            `json:"dockerfilePath"`
	Tag            string            `json:"tag"`
	UploadURL      string            `json:"uploadUrl"`
	BuildArgs      map[string]string `json:"buildArgs"`
	// BaseURL and BaseTag name a template to build on: its saved image is loaded first, so the Dockerfile can start
	// FROM BaseTag.
	BaseURL string `json:"baseUrl"`
	BaseTag string `json:"baseTag"`
	// RootfsUploadURL, when set, also turns the built image into a microVM template's root filesystem
	// (template-rootfs.sh) and uploads it there as zstd: hosts boot it, each team's in its own trust domain.
	RootfsUploadURL string `json:"rootfsUploadUrl,omitempty"`
	// RootfsFreeMiB, when set, is the free space the root filesystem is made with (template-rootfs.sh
	// ODR_ROOTFS_FREE_MIB, POST /v1/templates diskFreeMiB); unset, the script's own default.
	RootfsFreeMiB int `json:"rootfsFreeMiB,omitempty"`
	// UploadParts and RootfsUploadParts, when set, are multipart uploads the controller started for the same objects:
	// the archives go up in parts instead (one presigned PUT takes at most 5 GiB, issue 867), and their ETags come back
	// as etags and rootfsEtags for the controller to complete them. A controller from before parts sends only the URLs.
	UploadParts       *UploadParts `json:"uploadParts,omitempty"`
	RootfsUploadParts *UploadParts `json:"rootfsUploadParts,omitempty"`
	// RegistryAuth are the team's registry credentials for the images the build pulls (registryauth.go): written to a
	// Docker configuration of the build's own, never logged. A controller from before them sends none.
	RegistryAuth []RegistryCred `json:"registryAuth,omitempty"`
}

// maxRootfsFreeMiB is the most free space a build may ask its root filesystem for: a host's whole 64 GiB disk.
const maxRootfsFreeMiB = 64 * 1024

// validParts is a multipart upload with a part size and at least one URL, or none at all.
func validParts(p *UploadParts) bool {
	return p == nil || (p.Size > 0 && len(p.URLs) > 0)
}

// uploadArchive uploads f (size bytes) in the parts given, returning their ETags, or with one presigned PUT to url.
func uploadArchive(ctx context.Context, f *os.File, size int64, url string, parts *UploadParts) ([]string, error) {
	if parts != nil {
		return uploadParts(ctx, f, size, *parts)
	}
	return nil, putPresigned(ctx, url, f, size)
}

// templateRootfsScript turns a built image into a microVM template's root filesystem; image/microvm/template-from-image.sh
// runs the same file for the default template.
//
//go:embed template-rootfs.sh
var templateRootfsScript string

var tagPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+$`)

// handleBuild streams the build log as NDJSON and ends with {"type":"done",...} or {"type":"error",...}.
func (h *Host) handleBuild(w http.ResponseWriter, r *http.Request) {
	var req buildRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	if !tagPattern.MatchString(req.Tag) || req.UploadURL == "" || (req.Dockerfile == "" && req.ContextURL == "") {
		writeErr(w, 400, "bad_request", "tag, uploadUrl and a dockerfile or contextUrl are required")
		return
	}
	if (req.BaseURL == "") != (req.BaseTag == "") || (req.BaseTag != "" && !tagPattern.MatchString(req.BaseTag)) {
		writeErr(w, 400, "bad_request", "baseUrl and baseTag go together, and baseTag must be an image tag")
		return
	}
	if !validParts(req.UploadParts) || !validParts(req.RootfsUploadParts) {
		writeErr(w, 400, "bad_request", "uploadParts and rootfsUploadParts need a size and at least one URL")
		return
	}
	if req.RootfsFreeMiB < 0 || req.RootfsFreeMiB > maxRootfsFreeMiB {
		writeErr(w, 400, "bad_request", fmt.Sprintf("rootfsFreeMiB must be 0 to %d", maxRootfsFreeMiB))
		return
	}
	if err := checkRegistryCreds(req.RegistryAuth); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	w.Header().Set("content-type", "application/x-ndjson")
	w.WriteHeader(200)
	emit := func(m map[string]any) {
		b, _ := json.Marshal(m)
		_, _ = w.Write(append(b, '\n'))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}
	res, err := h.build(r.Context(), req, func(line string) { emit(map[string]any{"type": "log", "data": line}) })
	if err != nil {
		emit(map[string]any{"type": "error", "message": err.Error()})
		return
	}
	res["type"] = "done"
	emit(res)
}

func (h *Host) build(ctx context.Context, req buildRequest, logf func(string)) (map[string]any, error) {
	t0 := time.Now()
	if err := waitDocker(ctx); err != nil {
		return nil, err
	}
	if err := applyBuildNetwork(ctx); err != nil {
		return nil, fmt.Errorf("build network policy: %w", err)
	}
	if req.BaseURL != "" {
		logf("loading the base template " + req.BaseTag)
		if err := loadTemplate(ctx, req.BaseURL); err != nil {
			return nil, fmt.Errorf("base template: %w", err)
		}
		if _, err := runCommand(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", req.BaseTag); err != nil {
			return nil, fmt.Errorf("base template: the loaded image is not %s", req.BaseTag)
		}
	}
	args := []string{"build", "--progress", "plain", "-t", req.Tag}
	for k, v := range req.BuildArgs {
		args = append(args, "--build-arg", k+"="+v)
	}
	var stdin io.Reader
	if req.ContextURL != "" {
		f, err := download(ctx, req.ContextURL)
		if err != nil {
			return nil, err
		}
		defer os.Remove(f.Name())
		defer f.Close()
		stdin = f
		if req.DockerfilePath != "" {
			args = append(args, "-f", req.DockerfilePath)
		}
	} else {
		stdin = strings.NewReader(req.Dockerfile)
	}
	args = append(args, "-")
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = append(os.Environ(), "DOCKER_BUILDKIT=1")
	if len(req.RegistryAuth) > 0 {
		dir, err := writeDockerConfig(registryConfigParent(), req.RegistryAuth)
		if err != nil {
			return nil, fmt.Errorf("registry credentials: %w", err)
		}
		defer os.RemoveAll(dir)
		cmd.Env = append(cmd.Env, "DOCKER_CONFIG="+dir)
		servers := make([]string, 0, len(req.RegistryAuth))
		for _, c := range req.RegistryAuth {
			servers = append(servers, c.Server)
		}
		logf("registry credentials for " + strings.Join(servers, ", "))
	}
	cmd.Stdin = stdin
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		_ = cmd.Wait()
		pw.Close()
	}()
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var tail []string
	for sc.Scan() {
		line := sc.Text()
		logf(line)
		tail = append(tail, line)
		if len(tail) > 20 {
			tail = tail[1:]
		}
	}
	if cmd.ProcessState == nil || !cmd.ProcessState.Success() {
		// Wait may still be running when the pipe closes; give it a moment.
		time.Sleep(100 * time.Millisecond)
		if cmd.ProcessState == nil || !cmd.ProcessState.Success() {
			return nil, fmt.Errorf("docker build failed: %s", strings.Join(tail, "\n"))
		}
	}
	buildMs := time.Since(t0).Milliseconds()
	// The build's cache and intermediate layers (as large as the image again, or more) are no use once the image is
	// built on this single-use machine: they go before the image is saved, so the saved archive, the root filesystem's
	// tree and its disk have their room.
	pruneBuildCache(ctx, logf)
	logf("saving image " + req.Tag)
	f, err := os.CreateTemp(scratchDir(), "odr-template-*.tar.zst")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	hash := sha256.New()
	zw, _ := zstd.NewWriter(io.MultiWriter(f, hash), zstd.WithEncoderLevel(zstd.SpeedDefault))
	save := exec.CommandContext(ctx, "docker", "save", req.Tag)
	var saveErr bytes.Buffer
	save.Stdout = zw
	save.Stderr = &saveErr
	if err := save.Run(); err != nil {
		return nil, fmt.Errorf("docker save: %v %s", err, strings.TrimSpace(saveErr.String()))
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	size, _ := f.Seek(0, io.SeekCurrent)
	_, _ = f.Seek(0, io.SeekStart)
	logf(fmt.Sprintf("uploading %d bytes", size))
	etags, err := uploadArchive(ctx, f, size, req.UploadURL, req.UploadParts)
	if err != nil {
		return nil, err
	}
	// Uploaded: its disk is the root filesystem's now.
	_ = f.Close()
	_ = os.Remove(f.Name())
	id, _ := run(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", req.Tag)
	out := map[string]any{
		"size":    size,
		"sha256":  hex.EncodeToString(hash.Sum(nil)),
		"imageId": id,
		"buildMs": buildMs,
	}
	if etags != nil {
		out["etags"] = etags
	}
	// The image's own size (its unpacked layers): a machine that loads it needs room for it twice.
	if n := imageSize(ctx, req.Tag); n > 0 {
		out["imageBytes"] = n
	}
	// The saved image's own architecture (a Dockerfile may target another than this machine's): the controller places
	// the template's sandboxes and child builds by it.
	if a := imageArch(ctx, req.Tag); a != "" {
		out["imageArch"] = a
	}
	if req.RootfsUploadURL != "" {
		// The relay's image is built and stored: a root filesystem that cannot be made costs the template its microVM
		// hosts only, so it is reported and the build still succeeds.
		r0 := time.Now()
		// It never costs the build itself: it ends by rootfsBuildBy into the build (the controller fails a build an
		// hour after its machine started), and is not begun with less than two minutes left.
		by := t0.Add(rootfsBuildBy)
		rctx, rcancel := context.WithDeadline(ctx, by)
		defer rcancel()
		if time.Until(by) < 2*time.Minute {
			out["rootfsError"] = "no time left in the build for the microVM root filesystem: it runs on machines"
			logf("microVM root filesystem: no time left in the build")
		} else if rs, rsum, rbytes, retags, err := buildRootfs(rctx, req.Tag, req.RootfsUploadURL, req.RootfsUploadParts, req.RootfsFreeMiB, logf); err != nil {
			logf("microVM root filesystem: " + err.Error())
			out["rootfsError"] = err.Error()
		} else {
			out["rootfsSize"], out["rootfsSha256"], out["rootfsMs"] = rs, rsum, time.Since(r0).Milliseconds()
			out["rootfsBytes"] = rbytes // the ext4's own length, which a host reserves for and checks
			if retags != nil {
				out["rootfsEtags"] = retags
			}
			// The image's own architecture (a build may target another than this machine's), read before the root
			// filesystem dropped the image: hosts of another never get it, and one the controller cannot name runs on
			// machines only.
			if a, _ := out["imageArch"].(string); a != "" {
				out["rootfsArch"] = a
			}
		}
	}
	out["ms"] = time.Since(t0).Milliseconds()
	return out, nil
}

// maxRootfsUpload is the most a compressed root filesystem may be: what microVM hosts take
// (host/internal/sbx MaxTemplateSourceBytes). A larger one is not uploaded, and the template stays on machines.
const maxRootfsUpload = 8 << 30

// maxRootfsBytes is the most an uncompressed root filesystem may be (host/internal/sbx MaxTemplateRootfsBytes).
const maxRootfsBytes = 64 << 30

// shellControl are the variables a shell keeps for itself (some read-only in bash, which stops a POSIX shell that
// assigns them): the init's own shell must not take them from an image.
var shellControl = map[string]bool{"SHELLOPTS": true, "BASHOPTS": true, "BASH_ENV": true, "ENV": true, "IFS": true,
	"BASH_VERSINFO": true, "EUID": true, "PPID": true, "UID": true, "BASH_ARGV0": true, "BASH_XTRACEFD": true, "PS4": true}

// imageEnvName is a valid environment variable name.
var imageEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// writeImageEnv writes the image's environment and working directory, as shell assignments the template's init reads
// (template-rootfs.sh), to a file in dir, and returns its path. An image whose default user is not root is refused:
// its commands would run as root on a microVM, where the relay runs them as that user.
func writeImageEnv(ctx context.Context, tag, dir string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{json .Config}}", tag).Output()
	if err != nil {
		return "", fmt.Errorf("docker image inspect: %v", err)
	}
	var cfg struct {
		Env        []string `json:"Env"`
		WorkingDir string   `json:"WorkingDir"`
		User       string   `json:"User"`
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		return "", fmt.Errorf("the image's settings: %v", err)
	}
	text, err := imageEnvFile(cfg.Env, cfg.WorkingDir, cfg.User)
	if err != nil {
		return "", err
	}
	// The user and working directory also go as they are, for the assembly to resolve in the image's own accounts and
	// links (template-rootfs.sh): image.user and image.workdir beside image.env.
	if strings.ContainsAny(cfg.User+cfg.WorkingDir, "\n\x00") {
		return "", errors.New("the image's USER or WORKDIR holds a line break: it runs on machines")
	}
	hasHome, home := "", ""
	for _, kv := range cfg.Env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == "HOME" {
			home = v
		}
	}
	if home != "" {
		hasHome = "1"
	}
	for name, v := range map[string]string{"image.user": cfg.User, "image.workdir": cfg.WorkingDir, "image.home": hasHome} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o644); err != nil {
			return "", err
		}
	}
	path := filepath.Join(dir, "image.env")
	return path, os.WriteFile(path, []byte(text), 0o644)
}

// imageEnvFile is the shell text of an image's environment and working directory (writeImageEnv): every value single
// quoted, so the init only assigns it; variables with names a shell cannot assign are left out.
func imageEnvFile(env []string, workdir, user string) (string, error) {
	// root's user and group only: a microVM runs commands as root (uid and gid 0) unless asked otherwise.
	for _, part := range strings.SplitN(user, ":", 2) {
		if part != "" && part != "root" && part != "0" {
			return "", fmt.Errorf("the image sets USER %q, which microVM templates do not take yet: it runs on machines", user)
		}
	}
	quote := func(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }
	var b strings.Builder
	// HOME as the runtime reads it: the last entry wins, and an empty one is filled in from the accounts (the
	// assembly does, when no HOME is written here).
	home := ""
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == "HOME" {
			home = v
		}
	}
	if home != "" {
		b.WriteString("export HOME=" + quote(home) + "\n")
	}
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !imageEnvName.MatchString(k) || shellControl[k] || strings.HasPrefix(k, "ODR_") {
			continue
		}
		if k == "HOME" { // written above, as the runtime reads it
			continue
		}
		b.WriteString("export " + k + "=" + quote(v) + "\n")
	}
	if workdir != "" {
		// The init mounts fresh file systems on these before it starts the agents: what the image keeps there is gone.
		// (A team's image keeps its own /tmp and /run, template-rootfs.sh.)
		clean := filepath.Clean("/" + workdir)
		for _, m := range []string{"/proc", "/sys", "/dev"} {
			if clean == m || strings.HasPrefix(clean, m+"/") {
				return "", fmt.Errorf("the image's WORKDIR %q is under %s, which a microVM mounts empty: it runs on machines", workdir, m)
			}
		}
		b.WriteString("ODR_IMAGE_WORKDIR=" + quote(workdir) + "\n")
	}
	return b.String(), nil
}

// rootfsBuildBy is how far into a build its microVM root filesystem must be done: the controller fails a build an hour
// after its machine started, and the image the relay runs must never miss that for the optional root filesystem.
const rootfsBuildBy = 45 * time.Minute

// rootfsAssembleTimeout bounds template-rootfs.sh, so an image that stalls its assembly fails the root filesystem only.
const rootfsAssembleTimeout = 20 * time.Minute

// imageArch is the built image's architecture as hosts name it (x64, arm64), from the image itself; "" when unknown.
func imageArch(ctx context.Context, tag string) string {
	out, err := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{.Architecture}}", tag).Output()
	if err != nil {
		return ""
	}
	switch strings.TrimSpace(string(out)) {
	case "amd64":
		return "x64"
	case "arm64":
		return "arm64"
	}
	return ""
}

// pruneBuildCache drops the build's cache: the image stays, its intermediate layers and cache leave the disk. A prune
// that fails or takes over two minutes is logged and the build goes on.
func pruneBuildCache(ctx context.Context, logf func(string)) {
	pctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(pctx, "docker", "builder", "prune", "-af").CombinedOutput(); err != nil {
		logf("docker builder prune: " + strings.TrimSpace(lastLines(string(out), 1)))
	}
}

// imageSize is the built image's size as Docker reports it, in bytes; 0 when unknown.
func imageSize(ctx context.Context, tag string) int64 {
	out, err := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{.Size}}", tag).Output()
	if err != nil {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// stRdonly is ST_RDONLY in statfs's flags (a read-only mount); wOK is access(2)'s W_OK.
const (
	stRdonly = 0x1
	wOK      = 0x2
)

// scratchRoots are where a build may keep its large files: the image's archive, its context, and the root filesystem's
// unpacked tree and disk (several times the image's size). /tmp is a memory file system on some machine images (half
// the machine's memory), far smaller than the disk /var/tmp is on.
var scratchRoots = []string{"/var/tmp", os.TempDir()}

// scratchDir is the writable scratch root with the most room free, or "" (the system's temporary directory) when none
// can be read or written.
func scratchDir() string {
	best, room := "", uint64(0)
	for _, d := range scratchRoots {
		var st syscall.Statfs_t
		if err := syscall.Statfs(d, &st); err != nil || st.Flags&stRdonly != 0 || syscall.Access(d, wOK) != nil {
			continue
		}
		if free := st.Bavail * uint64(st.Bsize); free > room {
			best, room = d, free
		}
	}
	return best
}

// buildRootfs runs template-rootfs.sh on the built image and uploads the result as zstd, in the parts given or else to
// url, returning its compressed size, sha256, the ext4's own length and the parts' ETags (none for one PUT).
func buildRootfs(ctx context.Context, tag, url string, parts *UploadParts, freeMiB int, logf func(string)) (int64, string, int64, []string, error) {
	dir, err := os.MkdirTemp(scratchDir(), "odr-rootfs-*")
	if err != nil {
		return 0, "", 0, nil, err
	}
	defer os.RemoveAll(dir)
	ext4 := dir + "/root.ext4"
	logf("making the microVM root filesystem")
	// The image's own defaults, which the relay's container runs with: its environment and working directory go into
	// the root filesystem for the init to start the agents with; a user other than root is not taken yet.
	envFile, err := writeImageEnv(ctx, tag, dir)
	if err != nil {
		return 0, "", 0, nil, err
	}
	actx, cancel := context.WithTimeout(ctx, rootfsAssembleTimeout)
	defer cancel()
	// The script runs in its own process group, which a deadline ends whole; its containers have names this process
	// chose and removes itself, so a script killed before its own cleanup leaves nothing running.
	names := fmt.Sprintf("odr-rootfs-%d-%d", os.Getpid(), time.Now().UnixNano())
	defer func() {
		// A Docker that does not answer must not hold the build: its root filesystem is only reported as failed.
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_ = exec.CommandContext(cctx, "docker", "rm", "-f", names+"-export", names+"-unpack", names+"-assemble").Run()
	}()
	cmd := exec.CommandContext(actx, "bash", "-s", "--", tag, ext4)
	// The image streams into the assembly, so it has the whole budget (less a minute for mkfs and cleanup).
	cmd.Env = append(os.Environ(), "ODR_ROOTFS_CONTAINERS="+names, "TMPDIR="+dir, "ODR_IMAGE_ENV="+envFile,
		"ODR_ROOTFS_DROP_IMAGE=1", fmt.Sprintf("ODR_ASSEMBLE_SECONDS=%d", int((rootfsAssembleTimeout-time.Minute).Seconds())))
	if freeMiB > 0 {
		// The free space the template asked for (diskFreeMiB); the script keeps the disk within the 64 GiB hosts take.
		cmd.Env = append(cmd.Env, fmt.Sprintf("ODR_ROOTFS_FREE_MIB=%d", freeMiB))
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 10 * time.Second
	cmd.Stdin = strings.NewReader(templateRootfsScript)
	var outBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outBuf, &outBuf
	if err := cmd.Run(); err != nil {
		return 0, "", 0, nil, fmt.Errorf("template-rootfs.sh: %v: %s", err, lastLines(outBuf.String(), 10))
	}
	logf(strings.TrimSpace(lastLines(outBuf.String(), 1)))
	src, err := os.Open(ext4)
	if err != nil {
		return 0, "", 0, nil, err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return 0, "", 0, nil, err
	}
	if st.Size() > maxRootfsBytes {
		return 0, "", 0, nil, fmt.Errorf("the root filesystem is %d bytes, over the %d microVM hosts take", st.Size(), int64(maxRootfsBytes))
	}
	f, err := os.Create(dir + "/root.ext4.zst")
	if err != nil {
		return 0, "", 0, nil, err
	}
	defer f.Close()
	hash := sha256.New()
	zw, _ := zstd.NewWriter(io.MultiWriter(f, hash), zstd.WithEncoderLevel(zstd.SpeedDefault))
	// Compressed apart, so its deadline holds even while a write or the encoder's close blocks: past it the build goes
	// on without the root filesystem, and the half-written file goes with the directory.
	zerr := make(chan error, 1)
	go func() {
		_, err := io.Copy(zw, ctxReader{ctx, src})
		if cerr := zw.Close(); err == nil {
			err = cerr
		}
		zerr <- err
	}()
	select {
	case err := <-zerr:
		if err != nil {
			return 0, "", 0, nil, err
		}
	case <-ctx.Done():
		return 0, "", 0, nil, fmt.Errorf("compressing the root filesystem: %w", ctx.Err())
	}
	size, _ := f.Seek(0, io.SeekCurrent)
	if size > maxRootfsUpload {
		return 0, "", 0, nil, fmt.Errorf("the compressed root filesystem is %d bytes, over the %d microVM hosts take", size, int64(maxRootfsUpload))
	}
	_, _ = f.Seek(0, io.SeekStart)
	logf(fmt.Sprintf("uploading the root filesystem, %d bytes", size))
	etags, err := uploadArchive(ctx, f, size, url, parts)
	if err != nil {
		return 0, "", 0, nil, err
	}
	return size, hex.EncodeToString(hash.Sum(nil)), st.Size(), etags, nil
}

// lastLines is the last n lines of s.
func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func download(ctx context.Context, url string) (*os.File, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("download: %d", res.StatusCode)
	}
	f, err := os.CreateTemp(scratchDir(), "odr-context-*")
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(f, res.Body); err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	_, _ = f.Seek(0, io.SeekStart)
	return f, nil
}

// ctxReader reads r until ctx ends, then answers its error.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
