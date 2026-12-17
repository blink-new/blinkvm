// Package protocol is the line-delimited JSON spoken over vsock between the host agent and the guest agent.
//
// The guest agent listens on GuestPort. A listening vsock socket survives a snapshot restore, so a clone restored from
// the golden snapshot is reachable the moment its vCPUs resume. The host connects, sends one Start message with the
// single-use runner configuration, and then reads Events until the guest powers itself off.
package protocol

import "regexp"

// GuestPort is the vsock port the guest agent listens on.
const GuestPort = 10789

// EnvCacheController is the Request.Env key that turns the S3 actions cache on for a runner: the controller URL its
// cache agent calls, the same one a per-job EC2 machine's user data gives its agent (src/cache/machine.ts). The guest
// agent consumes it (the runner never sees it): it starts the cache agent and points the runner's jobs at it. Without
// it, jobs use GitHub's own cache.
const EnvCacheController = "ODR_CACHE_CONTROLLER"

var cacheControllerRE = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$`)

// ValidCacheController says whether u is a controller URL the cache agent may be pointed at: HTTPS, and only the
// characters user data accepts for it (src/userdata.ts renderCacheAgentStart).
func ValidCacheController(u string) bool { return len(u) <= 512 && cacheControllerRE.MatchString(u) }

// Request is a message from the host to the guest.
type Request struct {
	// Op is "ping" (is the agent up and warm?), "warm" (golden boot only: run Commands before the snapshot) or
	// "start" (run the runner).
	Op string `json:"op"`
	// Commands are shell commands run as the runner user, in order, by a "warm" request; an "exec" request runs
	// Commands[0] and answers with its output (sandbox use: one command over vsock, no SSH, no HTTP).
	Commands []string `json:"commands,omitempty"`
	// UnixNano is the host's wall clock when it sent the message; the guest sets its clock from it.
	UnixNano int64 `json:"unixNano,omitempty"`
	// JitConfig is GitHub's encoded single-use runner configuration.
	JitConfig string `json:"jitConfig,omitempty"`
	// Env is extra environment for the runner (for example cache endpoints).
	Env map[string]string `json:"env,omitempty"`
	// MachineID is a fresh 32-hex-digit /etc/machine-id, unique per clone.
	MachineID string `json:"machineId,omitempty"`
	// Hostname is the clone's host name, usually the runner name.
	Hostname string `json:"hostname,omitempty"`
	// MaxLifetimeSec powers the guest off after this many seconds whatever the runner does.
	MaxLifetimeSec int `json:"maxLifetimeSec,omitempty"`
	// CACertPEM is a per-sandbox public CA certificate PEM installed by Op "install-ca" (issue 59).
	// It must contain only a public CERTIFICATE block, never a private key.
	CACertPEM string `json:"caCertPem,omitempty"`
	// Persistent volume lifecycle fields for Ops "mount-volume", "umount-volume", "freeze-volume", "thaw-volume".
	VolumeSlot        int      `json:"volumeSlot,omitempty"`
	MountPath         string   `json:"mountPath,omitempty"`
	BindPaths         []string `json:"bindPaths,omitempty"`
	ExpectedSizeBytes uint64   `json:"expectedSizeBytes,omitempty"`
	ExpectedFSUUID    string   `json:"expectedFsUuid,omitempty"`
	FreezeOpID        uint64   `json:"freezeOpId,omitempty"`
}

// E2bMeta describes a team template's E2B default user/workdir and start-hook state observed once during golden boot,
// so warm creates skip the per-create probe and start-hook exec when the start command is already running (or absent).
type E2bMeta struct {
	User         string `json:"user,omitempty"`
	Home         string `json:"home,omitempty"`
	Workdir      string `json:"workdir,omitempty"`
	HasStartHook bool   `json:"hasStartHook,omitempty"`
	StartReady   bool   `json:"startReady,omitempty"`
	HasEnvHelper bool   `json:"hasEnvHelper,omitempty"`
	ProbeError   bool   `json:"probeError,omitempty"`
}

// Event is a message from the guest to the host. Times are the guest's wall clock after it was set from the host.
type Event struct {
	// Kind is one of: "pong", "started" (runner process launched), "online" (runner connected and listening for
	// jobs), "job" (a job was assigned), "done" (the job finished), "exit" (runner exited), "error".
	Kind     string `json:"kind"`
	UnixNano int64  `json:"unixNano"`
	// Ready is set on "pong": the guest finished booting and warming its caches.
	Ready bool `json:"ready,omitempty"`
	// E2bMeta is set on "pong" for team templates once Ready is true.
	E2bMeta *E2bMeta `json:"e2bMeta,omitempty"`
	// Job is the job name on "job" and "done"; Result is the job result on "done".
	Job    string `json:"job,omitempty"`
	Result string `json:"result,omitempty"`
	// Code is the runner's exit code on "exit".
	Code int `json:"code,omitempty"`
	// Detail carries an error message or the raw runner line.
	Detail string `json:"detail,omitempty"`
	// SinceStartMs is milliseconds since the guest received "start".
	SinceStartMs int64 `json:"sinceStartMs,omitempty"`
	// Volume lifecycle acknowledgements for mount/umount/freeze/thaw ops.
	FSUUID     string `json:"fsUuid,omitempty"`
	FreezeOpID uint64 `json:"freezeOpId,omitempty"`
	Thawed     bool   `json:"thawed,omitempty"`
}
