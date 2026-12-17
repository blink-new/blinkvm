package host

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	containerName = "odr-sandbox"
	networkName   = "odr"
	bridgeName    = "odr0"
)

// volumesDir is where volumes are mounted on the host (a variable so tests can point it elsewhere).
var volumesDir = "/var/lib/odr/volumes"

// PrepareSpec starts the sandbox's container with its network closed. Warm machines stop here until a sandbox is
// assigned to them.
type PrepareSpec struct {
	// Image is a registry reference, pulled if missing.
	Image string `json:"image,omitempty"`
	// Template is a saved image (docker save, zstd) at a presigned URL, loaded if its tag is missing.
	Template *struct {
		URL string `json:"url"`
		Tag string `json:"tag"`
	} `json:"template,omitempty"`
	Hostname   string `json:"hostname,omitempty"`
	Privileged bool   `json:"privileged,omitempty"`
	// GPUs passes the machine's NVIDIA GPUs into the sandbox ("all"), through the NVIDIA container toolkit.
	GPUs string `json:"gpus,omitempty"`
	// Workdir overrides the image's working directory.
	Workdir string `json:"workdir,omitempty"`
	// AllowVPC lets the image's registry be on a private address (the team's network policy has allowVpc). Without
	// it a registry that resolves to a private, loopback, link-local or metadata address is refused (issue 187).
	AllowVPC bool `json:"allowVpc,omitempty"`
	// KeptDisk is a disk the hard end kept (issue 543): the container starts on the image digest it recorded.
	KeptDisk *KeptDisk `json:"keptDisk,omitempty"`
}

func (p PrepareSpec) imageRef() string {
	if p.Template != nil {
		return p.Template.Tag
	}
	return p.Image
}

// InitSpec turns a prepared container into a given sandbox.
type InitSpec struct {
	Env        map[string]string `json:"env"`
	Network    NetworkPolicy     `json:"network"`
	DataToken  string            `json:"dataToken"`
	Volumes    []VolumeSpec      `json:"volumes,omitempty"`
	RestoreURL string            `json:"restoreUrl,omitempty"`
	// RestoreSHA256 is the archive's whole-file sha256, checked on download.
	RestoreSHA256 string `json:"restoreSha256,omitempty"`
	// KeptDisk restores from a disk the hard end kept instead of an archive.
	KeptDisk *KeptDisk   `json:"keptDisk,omitempty"`
	Models   []ModelSpec `json:"models,omitempty"`
	StartCmd string      `json:"startCmd,omitempty"`
	// Reattach re-applies settings after an agent restart: no volumes, restore or start command.
	Reattach bool `json:"reattach,omitempty"`
}

func (h *Host) handlePrepare(w http.ResponseWriter, r *http.Request) {
	var spec PrepareSpec
	if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	paused, err := h.Prepare(r.Context(), spec)
	if err != nil {
		writeErr(w, 500, "prepare_failed", err.Error())
		return
	}
	info := h.helloInfo()
	if paused {
		info["paused"] = true
	}
	writeJSON(w, 200, info)
}

func isContainerNotFound(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such object") || strings.Contains(msg, "no such container")
}

// Prepare pulls or loads the image and starts the container with the guest agent as its entrypoint. Idempotent.
// It reports whether an existing paused container was adopted.
func (h *Host) Prepare(ctx context.Context, spec PrepareSpec) (bool, error) {
	h.mu.Lock()
	if h.prepared != nil {
		same := h.prepared.imageRef() == spec.imageRef()
		h.mu.Unlock()
		if same {
			st, err := containerState(ctx)
			if err != nil {
				if isContainerNotFound(err) {
					return false, nil
				}
				return false, fmt.Errorf("inspect container: %w", err)
			}
			return st.Paused, nil
		}
		return false, fmt.Errorf("already prepared with %s", h.prepared.imageRef())
	}
	h.mu.Unlock()
	t0 := time.Now()
	if err := waitDocker(ctx); err != nil {
		return false, err
	}
	h.mark("dockerReadyMs", t0)
	if err := ensureNetwork(ctx, h.cfg.Subnet); err != nil {
		return false, err
	}
	if err := ensureVolumesDir(ctx); err != nil {
		return false, err
	}
	ref := spec.imageRef()
	if ref == "" {
		return false, fmt.Errorf("an image or a template is required")
	}
	// After an agent restart the sandbox's container may still be running or paused: adopt it rather than start over.
	// A paused container cannot answer /health, so preserve it without removing it or touching frozen.json.
	st, err := containerState(ctx)
	if err != nil && !isContainerNotFound(err) {
		return false, fmt.Errorf("inspect container: %w", err)
	}
	if err == nil {
		if st.Paused {
			h.mu.Lock()
			h.prepared = &spec
			h.mu.Unlock()
			return true, nil
		}
		if st.Running && h.waitGuest(ctx, 2*time.Second) == nil {
			h.mu.Lock()
			h.prepared = &spec
			h.mu.Unlock()
			return false, nil
		}
	}
	t1 := time.Now()
	if _, err := run(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", ref); err != nil {
		if spec.Template != nil {
			err = loadTemplate(ctx, spec.Template.URL)
		} else if defaultImageFor(ref) == DefaultImageRef() {
			// A version of the default image the machine lacks (a sandbox of sandbox-default:1 on a machine image that
			// carries :2, or :2 on one baked before this agent's release): the machine's own version runs, current
			// first, and the current one is built only on a machine that has none. One the machine has runs exactly as
			// named, so a deployment that pins an earlier version keeps it.
			var build bool
			ref, build = machineDefaultImage(ref, func(r string) bool {
				_, e := run(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", r)
				return e == nil
			})
			err = nil
			if build {
				err = buildDefaultImage(ctx)
			}
		} else {
			err = pull(ctx, ref, spec.AllowVPC)
		}
		if err != nil {
			return false, fmt.Errorf("image %s: %w", ref, err)
		}
	}
	h.mark("imageMs", t1)
	// A kept disk resumes on the image digest its container ran on, read from the record on that disk.
	runRef := ref
	if spec.KeptDisk != nil {
		rec, err := mountKeptDisk(ctx, *spec.KeptDisk)
		if err != nil {
			return false, err
		}
		runRef = keptImage(ctx, ref, rec)
	}
	t2 := time.Now()
	_, _ = run(ctx, "docker", "rm", "-f", containerName)
	_ = os.MkdirAll(h.cfg.RunDir, 0o755)
	_ = os.Remove(h.cfg.RunDir + "/guest.sock")
	hostname := spec.Hostname
	if hostname == "" {
		hostname = "sandbox"
	}
	args := []string{
		"run", "-d", "--name", containerName, "--hostname", hostname,
		"--network", networkName, "--restart", "no", "--label", "odr-sandbox=1",
		"--log-driver", "none",
		"-v", h.cfg.RunDir + ":/.odr/run",
		"-v", h.cfg.BinDir + ":/.odr/bin:ro",
		"--mount", "type=bind,src=" + volumesDir + ",dst=/.odr/volumes,bind-propagation=rslave",
		"--entrypoint", "/.odr/bin/odr-sandboxd",
	}
	args = append(args, containerDNS(h.cfg.Subnet)...)
	if spec.Workdir != "" {
		args = append(args, "--workdir", spec.Workdir)
	}
	if spec.Privileged {
		args = append(args, "--privileged")
	}
	if spec.GPUs != "" {
		args = append(args, "--gpus", spec.GPUs)
	}
	// The container's first process is odr-sandboxd's init, not docker's: it starts the guest again whenever it ends,
	// as a user's sweep of the processes in their directories can make it (issue 1299), and reaps what is left to it.
	args = append(args, runRef, "init", "guest", "--listen", "unix:///.odr/run/guest.sock")
	// Block the container's traffic before it starts; init opens it.
	if err := applyNetwork(ctx, NetworkPolicy{Mode: "none"}, h.cfg.Subnet, nil); err != nil {
		return false, err
	}
	if _, err := run(ctx, "docker", args...); err != nil {
		return false, err
	}
	// The record a later hard end's resume reads from this machine's disk (issue 543): no sandbox runs without it.
	if err := recordContainer(ctx, runRef); err != nil {
		_, _ = run(context.Background(), "docker", "rm", "-f", containerName)
		return false, fmt.Errorf("container record: %w", err)
	}
	if err := h.waitGuest(ctx, 30*time.Second); err != nil {
		logs, _ := run(ctx, "docker", "logs", "--tail", "20", containerName)
		return false, fmt.Errorf("guest agent did not start: %w %s", err, logs)
	}
	h.mark("containerMs", t2)
	h.mark("prepareMs", t0)
	h.mu.Lock()
	h.prepared = &spec
	h.mu.Unlock()
	return false, nil
}

func (h *Host) waitGuest(ctx context.Context, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		cctx, cancel := context.WithTimeout(ctx, time.Second)
		err := h.guestCall(cctx, "GET", "/health", nil, nil)
		cancel()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitDocker(ctx context.Context) error {
	deadline := time.Now().Add(90 * time.Second)
	for {
		if _, err := run(ctx, "docker", "version", "--format", "{{.Server.Version}}"); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("docker is not running")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func ensureNetwork(ctx context.Context, subnet string) error {
	if _, err := run(ctx, "docker", "network", "inspect", networkName); err == nil {
		return nil
	}
	_, err := run(ctx, "docker", "network", "create", "--driver", "bridge", "--subnet", subnet,
		"-o", "com.docker.network.bridge.name="+bridgeName,
		"-o", "com.docker.network.bridge.enable_icc=false",
		networkName)
	return err
}

// ensureVolumesDir makes the volumes directory a shared mount, so volumes mounted under it later appear inside the
// running container.
func ensureVolumesDir(ctx context.Context) error {
	if err := os.MkdirAll(volumesDir, 0o755); err != nil {
		return err
	}
	mi, _ := os.ReadFile("/proc/self/mountinfo")
	if bytes.Contains(mi, []byte(" "+volumesDir+" ")) {
		return nil
	}
	if _, err := run(ctx, "mount", "--bind", volumesDir, volumesDir); err != nil {
		return err
	}
	_, err := run(ctx, "mount", "--make-rshared", volumesDir)
	return err
}

// loadTemplate streams a saved image from a presigned URL through zstd into docker load.
func loadTemplate(ctx context.Context, url string) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return fmt.Errorf("template download: %d %s", res.StatusCode, b)
	}
	zr, err := zstd.NewReader(res.Body)
	if err != nil {
		return err
	}
	defer zr.Close()
	cmd := exec.CommandContext(ctx, "docker", "load", "--quiet")
	cmd.Stdin = zr
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker load: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (h *Host) containerIP(ctx context.Context) (string, error) {
	return run(ctx, "docker", "inspect", "--format",
		"{{(index .NetworkSettings.Networks \""+networkName+"\").IPAddress}}", containerName)
}

func (h *Host) containerPID(ctx context.Context) (string, error) {
	return run(ctx, "docker", "inspect", "--format", "{{.State.Pid}}", containerName)
}

func (h *Host) handleInit(w http.ResponseWriter, r *http.Request) {
	var spec InitSpec
	if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	t0 := time.Now()
	h.mu.Lock()
	prepared := h.prepared != nil
	h.mu.Unlock()
	if !prepared {
		writeErr(w, 409, "not_prepared", errNotPrepared.Error())
		return
	}
	ctx := r.Context()
	if err := h.setNetwork(ctx, spec.Network); err != nil {
		writeErr(w, 500, "network_failed", err.Error())
		return
	}
	env, _ := json.Marshal(spec.Env)
	if err := h.guestCall(ctx, "PUT", "/_env", bytes.NewReader(env), nil); err != nil {
		writeErr(w, 500, "env_failed", err.Error())
		return
	}
	if spec.Reattach {
		spec.Volumes, spec.RestoreURL, spec.StartCmd, spec.Models, spec.KeptDisk = nil, "", "", nil, nil
	}
	for _, v := range spec.Volumes {
		if err := h.mountVolume(ctx, v); err != nil {
			writeErr(w, 500, "volume_failed", err.Error())
			return
		}
	}
	for _, m := range spec.Models {
		t := time.Now()
		n, err := h.mountModel(ctx, m)
		if err != nil {
			writeErr(w, 500, "model_failed", err.Error())
			return
		}
		h.mark("model_"+m.Name+"Ms", t)
		h.mu.Lock()
		h.timings["model_"+m.Name+"Bytes"] = n
		h.mu.Unlock()
		body, _ := json.Marshal(map[string]string{"target": "/.odr/volumes/_models/" + m.Name, "link": "/models/" + m.Name})
		if err := h.guestCall(ctx, "POST", "/_link", bytes.NewReader(body), nil); err != nil {
			writeErr(w, 500, "model_failed", err.Error())
			return
		}
	}
	if spec.RestoreURL != "" {
		t := time.Now()
		if err := h.restore(ctx, spec.RestoreURL, spec.RestoreSHA256); err != nil {
			writeErr(w, 500, "restore_failed", err.Error())
			return
		}
		h.mark("restoreMs", t)
	} else if spec.KeptDisk != nil {
		t := time.Now()
		n, err := h.restoreKeptDisk(ctx, *spec.KeptDisk)
		if err != nil {
			writeErr(w, 500, "restore_failed", "kept disk: "+err.Error())
			return
		}
		h.mark("restoreMs", t)
		h.mu.Lock()
		h.timings["keptDiskFiles"] = int64(n)
		h.mu.Unlock()
	}
	if spec.StartCmd != "" {
		body, _ := json.Marshal(map[string]any{"cmd": spec.StartCmd, "background": true, "tag": "start"})
		if err := h.guestCall(ctx, "POST", "/exec", bytes.NewReader(body), nil); err != nil {
			writeErr(w, 500, "start_failed", err.Error())
			return
		}
	}
	h.mu.Lock()
	h.dataToken = spec.DataToken
	h.ready = true
	h.mu.Unlock()
	h.mark("initMs", t0)
	writeJSON(w, 200, h.helloInfo())
}
