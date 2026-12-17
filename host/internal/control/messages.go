// Package control is the host side of the WebSocket the controller and every host share.
//
// The host keeps one connection open. It announces itself (hello), reports its pools (state) whenever they change and
// every few seconds, asks for single-use runner configurations (mint), forwards guest events (event), sends usage
// records (usage, from host/internal/meter) and reports what happened inside its sandboxes (sandbox-events). The
// controller
// answers mints (minted), sets how many idle runners each pool should keep (targets), asks for extra runners during a
// burst (spawn) and tells a host to stop taking work (drain).
package control

import (
	"fmt"

	"github.com/blink-new/blinkvm/host/internal/meter"
	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/secretproxy"
)

// StoredWriteGrant is one sandbox's write grant (A106): temporary AWS credentials whose session policy allows writes
// under state/<team>/<id>/ of one bucket only, until ExpiresMs (Unix ms). Never logged.
type StoredWriteGrant struct {
	AccessKeyID     string `json:"accessKeyId"`
	SecretAccessKey string `json:"secretAccessKey"`
	SessionToken    string `json:"sessionToken"`
	ExpiresMs       int64  `json:"expiresMs"`
	// Read says the grant's session policy also reads the sandbox's objects and lists its prefix (A128): the host then
	// reads them with it rather than with its own role.
	Read bool `json:"read,omitempty"`
}

// StoredReads are GETs of stored-state objects in Bucket the controller presigned for one operation on this host
// (A128): a wake, a prefetch, a delete, a restore or adoption of a host snapshot. They share Query (the SigV4 query
// parameters but the signature: one credential, date and lifetime) and each has its own signature in Sigs, by object
// key: the host reads a key at its own URL for that key with "?" Query "&X-Amz-Signature=" its signature, until
// ExpiresMs (Unix ms). They name nothing but those objects, and the host holds them only for that operation.
type StoredReads struct {
	Bucket    string            `json:"bucket"`
	Query     string            `json:"query"`
	ExpiresMs int64             `json:"expiresMs"`
	Sigs      map[string]string `json:"sigs"`
}

// StoredHeadWrite is a presigned PUT of one sandbox's head in Bucket, usable until ExpiresMs (Unix ms) (A106).
type StoredHeadWrite struct {
	Bucket    string `json:"bucket"`
	URL       string `json:"url"`
	ExpiresMs int64  `json:"expiresMs"`
}

// KeptSource is the host snapshot a wake-stored adopts (Msg.FromKept): its kept checkpoint's id and chain base, and
// what the sandbox's record keeps that the snapshot does not carry.
type KeptSource struct {
	// ID is the kept checkpoint's id (<host>-k<16 hex>); its keys come by stored-keys before the wake.
	ID string `json:"id"`
	// Base is the base its chain is over, as the snapshot's record says.
	Base string `json:"base"`
	// StoredFormat is the checkpoint format the snapshot was taken in.
	StoredFormat int `json:"storedFormat,omitempty"`
	// CreatedMs is when the sandbox was created (Unix ms).
	CreatedMs int64 `json:"createdMs,omitempty"`
	// IdleAfterMs, PauseOnTimeout and TTLSeconds are the sandbox's idle timeout, onTimeout "pause" and latest lifetime.
	// IdleAfterMs left out (0) is the host's own idle setting, as for a sandbox created with no idle time of its own.
	IdleAfterMs    int64 `json:"idleAfterMs,omitempty"`
	PauseOnTimeout bool  `json:"pauseOnTimeout,omitempty"`
	TTLSeconds     int64 `json:"ttlSeconds,omitempty"`
	// PausedAtMs is when its owner paused it (Unix ms): a snapshot taken before it is refused (it would roll the
	// sandbox back).
	PausedAtMs int64 `json:"pausedAtMs,omitempty"`
	// CreatedByToken and AllowPublicTraffic are the sandbox's own, which its record keeps.
	CreatedByToken     string `json:"createdByToken,omitempty"`
	AllowPublicTraffic bool   `json:"allowPublicTraffic,omitempty"`
}

// SizeSpec is one VM size the host can run.
type SizeSpec struct {
	VCPUs  int `json:"vcpus"`
	MemMiB int `json:"memMiB"`
}

// Target is how many idle runners a pool should keep.
type Target struct {
	// Size is the size label (for example linux-x64-4cpu).
	Size string `json:"size"`
	// Idle is the number of runners to keep online and waiting.
	Idle int `json:"idle"`
	// LifetimeMinutes caps each runner VM's life.
	LifetimeMinutes int `json:"lifetimeMinutes,omitempty"`
	// AccountID is the pool owner's GitHub account id, Domain the trust domain its VMs run in and Egress that domain's
	// outbound ports ("open" or "hosted"). A jailed host keeps a target only when all three agree with its own
	// trusted config; an unjailed host ignores them.
	AccountID string `json:"accountId,omitempty"`
	Domain    string `json:"domain,omitempty"`
	Egress    string `json:"egress,omitempty"`
}

// DiskCap is a CI job VM's disk cap in place of the host's gp3-level guest cap: Ops operations a second and MiBps MiB a
// second, reads and writes together. Zero is no cap of its own. A host applies it only where the jails' disk is local
// NVMe (an EBS volume's rate is shared by every VM on it) and its VMM counts operations as a cloud volume does
// (vm.LaunchOptions.GuestIO); elsewhere the VM keeps the host's cap.
type DiskCap struct {
	Ops   int64 `json:"ops,omitempty"`
	MiBps int64 `json:"mibps,omitempty"`
}

// MaxDiskCapOps and MaxDiskCapMiBps bound a DiskCap a host takes: far above any one VM's fair share of a local NVMe disk
// would be a controller's mistake, so the host keeps its own cap instead.
const (
	MaxDiskCapOps   = 200_000
	MaxDiskCapMiBps = 4096
)

// Valid says whether d is a cap a host takes: both parts set and within the bounds.
func (d DiskCap) Valid() bool {
	return d.Ops > 0 && d.MiBps > 0 && d.Ops <= MaxDiskCapOps && d.MiBps <= MaxDiskCapMiBps
}

// JitConfig is one single-use runner registration.
type JitConfig struct {
	RunnerID   int64  `json:"runnerId"`
	RunnerName string `json:"runnerName"`
	Encoded    string `json:"encoded"`
	// Cache (minted, start) is the S3 actions cache the runner uses, as a per-job EC2 machine of the same owner does;
	// absent: GitHub's own cache.
	Cache *CacheAgent `json:"cache,omitempty"`
}

// CacheAgent is what a runner VM's cache agent is given (src/cache/machine.ts MachineCache): only the controller its
// cache calls go to. Every call carries the job's own runtime token, which GitHub signs for one repository and which
// expires; the controller scopes the cache by that token, so the VM holds no cache credential.
type CacheAgent struct {
	ControllerURL string `json:"controllerUrl"`
}

// RunnerEnv is the start request's Env for cfg's runner: the cache controller when cfg has a valid one, else nil.
func (cfg JitConfig) RunnerEnv() map[string]string {
	if cfg.Cache == nil || !protocol.ValidCacheController(cfg.Cache.ControllerURL) {
		return nil
	}
	return map[string]string{protocol.EnvCacheController: cfg.Cache.ControllerURL}
}

// RunnerEvent is a lifecycle step of one runner VM, timed on the host's clock.
type RunnerEvent struct {
	PoolKey    string `json:"poolKey"`
	RunnerID   int64  `json:"runnerId"`
	RunnerName string `json:"runnerName"`
	// Team is the VM's trust domain on a jailed host (the account id for a customer, the trusted domain for ours);
	// AccountID is the GitHub account that owns it, to which usage and died records are attributed.
	Team      string `json:"team,omitempty"`
	AccountID string `json:"accountId,omitempty"`
	// Kind: restored, online, job, done, exit, killed (destroyed while idle; its registration must be deleted), failed,
	// died (the VM ended under its job: the controller re-runs the job on its own machine and charges nothing),
	// unassigned (a VM on a shared host the controller never assigned: destroyed, and audited by the controller).
	Kind   string `json:"kind"`
	UnixMs int64  `json:"unixMs"`
	Job    string `json:"job,omitempty"`
	Result string `json:"result,omitempty"`
	Detail string `json:"detail,omitempty"`
	// RestoreMs is the time from deciding to spawn (or prepare) to a live guest agent; OnlineMs from assignment to the
	// runner listening. The optional pointers distinguish a measured 0 ms span (such as a completed prepare hit) from an
	// omitted value on older hosts or guests.
	RestoreMs              int64  `json:"restoreMs,omitempty"`
	OnlineMs               int64  `json:"onlineMs,omitempty"`
	DiskAdmitMs            int64  `json:"diskAdmitMs,omitempty"`
	HostAssignToResumeMs   *int64 `json:"hostAssignToResumeMs,omitempty"`
	PrepareMs              int64  `json:"prepareMs,omitempty"`
	PrepareHit             bool   `json:"prepareHit,omitempty"`
	GuestStartMs           *int64 `json:"guestStartMs,omitempty"`
	RunnerLaunchToOnlineMs *int64 `json:"runnerLaunchToOnlineMs,omitempty"`
	OnlineToJobMs          *int64 `json:"onlineToJobMs,omitempty"`
	// DiskOps and DiskMiBps (restored) are the job VM's own disk cap (a start order's DiskCap the host applied); absent
	// when the VM has the host's gp3-level cap.
	DiskOps   int64 `json:"diskOps,omitempty"`
	DiskMiBps int64 `json:"diskMiBps,omitempty"`
}

// ConnRecord is one new outbound connection of a VM on a jailed host: the first packet only, never its content.
type ConnRecord struct {
	UnixMs    int64  `json:"unixMs"`
	AccountID string `json:"accountId"`
	VMID      string `json:"vmId"`
	Proto     string `json:"proto"`
	Dst       string `json:"dst"`
	DPort     uint16 `json:"dport"`
}

// ConnStats counts what the connection log lost since the host's boot: records the kernel or the host's buffer
// dropped, and records whose slot had no VM (never attributed to anyone).
type ConnStats struct {
	Delivered   uint64 `json:"delivered"`
	DroppedFull uint64 `json:"droppedFull"`
	KernelLost  uint64 `json:"kernelLost"`
	Unowned     uint64 `json:"unowned"`
	Dropped     uint64 `json:"dropped"`
}

// PoolState counts runners of one pool.
type PoolState struct {
	Booting int `json:"booting"`
	Idle    int `json:"idle"`
	Busy    int `json:"busy"`
	Stock   int `json:"stock"`
}

// ReclaimableClone identifies one unclaimed idle ready clone on a trusted jailed host that the controller may retire
// during overflow to admit another trusted account's job without exceeding host capacity.
type ReclaimableClone struct {
	RunnerID    int64  `json:"runnerId"`
	RunnerName  string `json:"runnerName,omitempty"`
	PoolKey     string `json:"poolKey"`
	Size        string `json:"size"`
	VCPUs       int    `json:"vcpus"`
	MemMiB      int    `json:"memMiB"`
	IdleSinceMs int64  `json:"idleSinceMs"`
}

// JobCPU reports metered CPU usage for one busy runner VM in a state report (host → controller).
// CPUUsedMs and VCPUAllocatedMs are cumulative across observed running samples (never reset by usage flushes);
// CPUPercent is the VM's recent rolling utilization across VCPUs (0 to 100).
type JobCPU struct {
	RunnerID        int64   `json:"runnerId"`
	RunnerName      string  `json:"runnerName,omitempty"`
	PoolKey         string  `json:"poolKey"`
	Team            string  `json:"team,omitempty"`
	VCPUs           int     `json:"vcpus"`
	StartedMs       int64   `json:"startedMs"`
	CPUUsedMs       int64   `json:"cpuUsedMs"`
	VCPUAllocatedMs int64   `json:"vcpuAllocatedMs"`
	CPUPercent      float64 `json:"cpuPercent"`
}

// KeyEntry is one key in a sandbox-keys / image-keys message (kid, publicKey) or a stored-keys / wake-stored
// message (kid, sandbox, epoch, key; issue 602).
type KeyEntry struct {
	KID       string `json:"kid"`
	PublicKey string `json:"publicKey,omitempty"`
	// Sandbox is the sandbox whose own key this is: the sandbox's own id for its own keys, or the parent's id for a
	// fork's copies (issue 602).
	Sandbox string `json:"sandbox,omitempty"`
	Epoch   int64  `json:"epoch,omitempty"`
	Key     string `json:"key,omitempty"`
}

// String names the key without revealing its secret bytes.
func (k KeyEntry) String() string { return "key " + k.KID }

// GoString formats the entry for %#v without revealing secret key bytes.
func (k KeyEntry) GoString() string {
	key := ""
	if k.Key != "" {
		key = "[REDACTED]"
	}
	return fmt.Sprintf("control.KeyEntry{KID:%q, PublicKey:%q, Sandbox:%q, Epoch:%d, Key:%q}", k.KID, k.PublicKey, k.Sandbox, k.Epoch, key)
}

// EvictedReport carries one pending durable local-NVMe eviction notice on a `state` report so the controller processes
// it strictly before scanning SandboxList for missing sandboxes.
type EvictedReport struct {
	ID       string        `json:"id"`
	Team     string        `json:"team"`
	Template string        `json:"template,omitempty"`
	Epoch    int64         `json:"epoch"`
	Base     string        `json:"base,omitempty"`
	Chain    []StoredDelta `json:"chain,omitempty"`
	Bytes    int64         `json:"bytes,omitempty"`
	// Bucket is the bucket the chain is in when it is not the host's own (a chain woken from a read bucket).
	Bucket string `json:"bucket,omitempty"`
}

// StoredDelta is one committed delta in a sandbox's stored chain (`stored` message, host → controller).
type StoredDelta struct {
	Seq    int64  `json:"seq"`
	Key    string `json:"key"`
	Digest string `json:"digest"`
	Bytes  int64  `json:"bytes"`
	CkGen  int64  `json:"ckGen"`
	CkN    int64  `json:"ckN"`
	Kid    string `json:"kid,omitempty"`
}

// ShapeLimits is the largest sandbox shape the host can prepare.
type ShapeLimits struct {
	MaxVCPUs  int `json:"maxVcpus"`
	MaxMemMiB int `json:"maxMemMiB"`
}

// SandboxShapes is what a host's hello says about the shapes it gives: the largest, and each configured shaped base's
// root disk in MiB as admission counts it, so the controller can check SandboxMemory.ShapeDiskMiB for a create's base.
type SandboxShapes struct {
	ShapeLimits
	BaseDiskMiB map[string]int `json:"baseDiskMiB,omitempty"`
}

// SandboxMemory is a host's sandbox memory in its state report, for the controller's planner: sandboxes are counted
// at their size's full memory; a create past CapMiB is refused (host_full) unless warm sandboxes can go local.
type SandboxMemory struct {
	CapMiB       int `json:"capMiB"`
	CommittedMiB int `json:"committedMiB"`
	WarmMiB      int `json:"warmMiB"`
	Local        int `json:"local"`
	Kills        int `json:"kills"`
	// FreeMiB is the memory a create could have now, by the guard's own rule (sbx.MemoryReport.FreeMiB), and no more
	// than the disk has room to checkpoint (sbx.DiskReport.RoomMiB): the controller places sandboxes by it and never
	// recomputes it.
	FreeMiB int `json:"freeMiB"`
	// ShapeFreeMiB, sent only by a host that serves shapes, is the largest guest memory a shaped create could have now
	// (sbx.MemoryReport.ShapeFreeMiB): FreeMiB's room plus what a shaped create may reclaim (idle ready clones, warm
	// sandboxes), read with FreeVCPUs. Shaped placement filters on it, unshaped on FreeMiB.
	ShapeFreeMiB *int `json:"shapeFreeMiB,omitempty"`
	// ShapeDiskMiB, sent by a host that serves shapes and checks its disk, is the disk a shaped create could have now
	// beyond a checkpoint's slack (sbx.MemoryReport.ShapeDiskMiB): a prepared shape fits when it is at least its base's
	// root disk (SandboxShapes.BaseDiskMiB) plus its memMiB.
	ShapeDiskMiB *int `json:"shapeDiskMiB,omitempty"`
	// FreeVCPUs is the sandbox vCPUs a shaped create could have now (sbx.MemoryReport.FreeVCPUs): the budget left after
	// the runner floor and current reservations, plus the ready clones and warm sandboxes its admission may reclaim.
	FreeVCPUs int `json:"freeVcpus"`
	// DiskRoomMiB, sent by a host that checks its disk, is the disk a create could have now beyond a checkpoint's slack,
	// before its template's disk (sbx.DiskReport.RoomDiskMiB): FreeMiB's disk bound is figured for the host's smallest
	// template, so the controller holds a larger template's create to its own disk (SandboxShapes.BaseDiskMiB) plus its
	// memory (issue 1390).
	DiskRoomMiB *int `json:"diskRoomMiB,omitempty"`
	// ActiveVCPUs is the host's measured active vCPU usage across running VMs (for activity-aware placement).
	ActiveVCPUs *float64 `json:"activeVcpus,omitempty"`
	// PhysicalCores is the host's physical CPU cores available to VMs (excluding SMT siblings and reserved daemon CPUs).
	PhysicalCores int `json:"physicalCores,omitempty"`
	// Lingering are VMs whose VMM outlived its kill, still counted; SlotsHeld the network slots held for them until they
	// are gone (issue 486). The deep health shows the host as degraded while either is above 0.
	Lingering int `json:"lingering,omitempty"`
	SlotsHeld int `json:"slotsHeld,omitempty"`
	// FencedSlots are slots held back because a restart could not clean their jails (issue 418): retried until clean.
	FencedSlots int `json:"fencedSlots,omitempty"`
	// WakesOverVcpuCap counts the wakes of local sandboxes admitted past the host's strict vCPU cap since it started
	// (sbx.MemoryReport.WakesOverVcpuCap, issue 746).
	WakesOverVcpuCap int `json:"wakesOverVcpuCap,omitempty"`
	// UnmovablePaused counts owner-paused non-local sandboxes that cannot currently move to local disk (non-checkpointable
	// or backing off after a failed move to local). Any non-zero count degrades host health.
	UnmovablePaused int `json:"unmovablePaused,omitempty"`
}

// SandboxDisk is a host's sandbox disk in its state report (sbx.DiskReport), in MiB: a create is refused (disk_full)
// when FreeMiB less ReserveMiB less OwedMiB cannot hold one more checkpoint. All zero when the disk is unchecked.
type SandboxDisk struct {
	FreeMiB    int `json:"freeMiB"`
	ReserveMiB int `json:"reserveMiB"`
	OwedMiB    int `json:"owedMiB"`
	RoomMiB    int `json:"roomMiB"`
	Refused    int `json:"refused"`
	MovesHeld  int `json:"movesHeld"`
	// WakesRefused counts wakes refused for disk, and CannotWake the sandboxes that cannot wake now for it.
	WakesRefused int `json:"wakesRefused,omitempty"`
	CannotWake   int `json:"cannotWake,omitempty"`
	// WakesRefusedHour is the wake refusals for disk in the last hour.
	WakesRefusedHour int `json:"wakesRefusedHour,omitempty"`
	// Problem says why the disk is not checked now (its free space cannot be read), and Fault why moves to local are
	// held now (something outside the count took the room). The deep health shows the host as degraded while either
	// is set or a sandbox cannot wake.
	Problem string `json:"problem,omitempty"`
	Fault   string `json:"fault,omitempty"`
}

// Quarantine is the checkpoint data a host's restarts set aside (issue 418): it still takes disk, and the controller's
// deep health reports the host as degraded until an operator restores or removes it (odr-hostd quarantine).
// ReadyTeamTemplate is one team template a host has ready (TeamTemplatesReady), with its ready-clone count.
type ReadyTeamTemplate struct {
	Name  string `json:"name"`
	Team  string `json:"team"`
	Ready int    `json:"ready,omitempty"`
	// StartHook: a first-create golden whose template's start command its boot held back (issue 1250): only a create
	// that runs that command (the E2B front door's) is sent to it.
	StartHook bool `json:"startHook,omitempty"`
}

// ReadyPublicTemplate is one public template a host holds unclaimed ready clones of (PublicTemplatesReady).
type ReadyPublicTemplate struct {
	Name  string `json:"name"`
	Ready int    `json:"ready"`
}

type Quarantine struct {
	Items int   `json:"items"`
	Bytes int64 `json:"bytes"`
}

// Kinds of SandboxEvent.
const (
	// SandboxEventOOM: the sandbox's own kernel killed processes for memory (Scope "guest"): Count more kills since the
	// host's last reading, Total its guest's count.
	SandboxEventOOM = "oom"
	// SandboxEventVMKilled: the sandbox's whole VM was killed while it should run (its VMM ended by a signal on the
	// host: the host's OOM killer, most likely). Detail says how it ended.
	SandboxEventVMKilled = "vm_killed"
	// SandboxEventDisk: the sandbox's root filesystem crossed Threshold percent used (90 or 98) on its way up.
	SandboxEventDisk = "disk"
	// SandboxEventExit: a process the exec API started ended. Every background process's end is reported; a foreground
	// command's only when a signal ended it (Signal, or ExitCode 128 or more from a shell).
	SandboxEventExit = "exit"
)

// SandboxEvent is one thing that happened inside a sandbox, for the controller's log: never a command's arguments,
// environment or output.
type SandboxEvent struct {
	ID     string `json:"id"`
	Team   string `json:"team"`
	Kind   string `json:"kind"`
	UnixMs int64  `json:"unixMs"`
	// oom
	Scope  string `json:"scope,omitempty"`
	Count  int64  `json:"count,omitempty"`
	Total  int64  `json:"total,omitempty"`
	Detail string `json:"detail,omitempty"`
	// disk
	Threshold  int     `json:"threshold,omitempty"`
	Percent    float64 `json:"percent,omitempty"`
	UsedBytes  int64   `json:"usedBytes,omitempty"`
	TotalBytes int64   `json:"totalBytes,omitempty"`
	// exit: Name is the command's name alone (the program the command line runs, no path or arguments); ExitCode is
	// absent when a signal ended the process, and -1 when the host never learned how it ended.
	PID        int    `json:"pid,omitempty"`
	Name       string `json:"name,omitempty"`
	ExitCode   *int   `json:"exitCode,omitempty"`
	Signal     string `json:"signal,omitempty"`
	RuntimeMs  int64  `json:"runtimeMs,omitempty"`
	Background bool   `json:"background,omitempty"`
	// Dropped counts this sandbox's events the host's rate limit dropped since the last one it sent.
	Dropped int64 `json:"dropped,omitempty"`
}

// KeptInventory is present on a sandbox host's hello and state messages, including when it has no named checkpoints.
type KeptInventory struct {
	Kept []KeptReport `json:"kept"`
}

// KeptReport is one named checkpoint copy on the host's disk. Bytes is the copy's own size, never billed. Stored says
// the store holds its chain (kept-stored): the copy is then a cache the host may drop; until then it is the only one,
// and stays. StoredBytes is the chain's size in the store (with Stored), which billing counts. Cache marks a copy a
// restore fetched from the store, not the one its keep made.
type KeptReport struct {
	ID          string `json:"id"`
	Team        string `json:"team"`
	Name        string `json:"name,omitempty"`
	Bytes       int64  `json:"bytes"`
	Stored      bool   `json:"stored"`
	StoredBytes int64  `json:"storedBytes,omitempty"`
	Cache       bool   `json:"cache,omitempty"`
}

// SandboxReport is one sandbox in a state report.
type SandboxReport struct {
	ID       string `json:"id"`
	Team     string `json:"team"`
	Session  string `json:"session"`
	Template string `json:"template"`
	// VCPUs and MemMiB are the sandbox's own VM shape, which may predate the template's size now (a resize, or a team
	// template's golden): its checkpoints restore only into it. Absent when the host does not know it.
	VCPUs     int   `json:"vcpus,omitempty"`
	MemMiB    int   `json:"memMiB,omitempty"`
	Paused    bool  `json:"paused"`
	CreatedMs int64 `json:"createdMs"`
	// ExpiresMs is when the sandbox's lifetime ends (Unix ms), if it has one: the controller drops it from its
	// directory then, without waiting for the next report.
	ExpiresMs int64 `json:"expiresMs,omitempty"`
	// PausedUntilMs is when a sandbox its owner paused is deleted, kept no longer (Unix ms; the paused retention,
	// issue 1132): its end while paused, as ExpiresMs is while it runs.
	PausedUntilMs int64 `json:"pausedUntilMs,omitempty"`
	// PausedAtMs is when its owner paused it (Unix ms): the controller works out the retention's end from it with the
	// setting it holds now, so a changed setting applies at once.
	PausedAtMs int64 `json:"pausedAtMs,omitempty"`
	// State is active, warm, local, paused or interrupted (always-on sandboxes, architecture section 4.13).
	State string `json:"state,omitempty"`
	// StateReason says why it is in that state, in the owner's words (issue 510).
	StateReason string `json:"stateReason,omitempty"`
	// CreatedByToken is the creating API token ownership key for `sandboxes: "created"` filtering.
	CreatedByToken string `json:"createdByToken,omitempty"`
	// ForkedFrom is the parent sandbox ID when this sandbox was created via fork.
	ForkedFrom string `json:"forkedFrom,omitempty"`
	// CheckpointSeconds is the per-sandbox periodic checkpoint interval (0 = off; omitted when default).
	CheckpointSeconds *int `json:"checkpointSeconds,omitempty"`
	// AutoRecover says the controller should recover this sandbox automatically on interruption or host loss.
	AutoRecover bool `json:"autoRecover,omitempty"`
	// LastCheckpointMs is when the sandbox's newest checkpoint was written (Unix ms), if any.
	LastCheckpointMs int64 `json:"lastCheckpointMs,omitempty"`
	// CheckpointRev is the monotonic revision of the sandbox's newest checkpoint, if any.
	CheckpointRev int64 `json:"checkpointRev,omitempty"`
	// StoredCurrent says the sandbox is paused with its memory and disk saved on the host, and the store holds that
	// checkpoint as it is (nothing of it waiting to go up): a resume its host has no room for may restore it on
	// another host with nothing lost (issue 995).
	StoredCurrent bool `json:"storedCurrent,omitempty"`
	// StoredBucket is the bucket the sandbox's chain is in when it is not the host's own (a chain woken from one of
	// its read buckets): the controller then records it there even if a stored report was lost.
	StoredBucket string `json:"storedBucket,omitempty"`
	// EnvNames and SecretNames are its default environment's names (never values) at revision EnvRev: a restart or a
	// move to another host drops the values that came from `secrets`, and the directory then stops listing them.
	EnvNames    []string `json:"envNames,omitempty"`
	SecretNames []string `json:"secretNames,omitempty"`
	EnvRev      int64    `json:"envRev,omitempty"`
	// OnTimeout "pause": the end of its lifetime pauses it, so expiresMs is a pause, never an end.
	OnTimeout string `json:"onTimeout,omitempty"`
	// LifeSeconds is the length of its latest lifetime (a resume of a pause-on-timeout sandbox gives it again), at Rev.
	LifeSeconds int64 `json:"lifeSeconds,omitempty"`
	// Rev is the revision of its paused state and lifetime when the report was taken: the controller's directory
	// keeps a newer one it already has (from a lifecycle answer) over an older report.
	Rev int64 `json:"rev,omitempty"`
}

// NetworkPolicy is a sandbox's network policy on its slot: no network at all, or the private ranges opened.
type NetworkPolicy struct {
	None     bool `json:"none,omitempty"`
	AllowVPC bool `json:"allowVpc,omitempty"`
	// AllowCidrs, DenyCidrs and CidrStrict are the sandbox's IP rules (issue 968).
	AllowCidrs []string `json:"allowCidrs,omitempty"`
	DenyCidrs  []string `json:"denyCidrs,omitempty"`
	CidrStrict bool     `json:"cidrStrict,omitempty"`
	// Proxy, when set, is whether the sandbox needs its egress proxy's policy now (it has secret rules, an
	// allow-list or AI access off): it overrides what an older checkpoint recorded.
	Proxy *bool `json:"proxy,omitempty"`
}

// ReleaseProblem is one of an image release's files the bootstrap refused: its key under images/<image>/ and why.
type ReleaseProblem struct {
	File    string `json:"file"`
	Problem string `json:"problem"`
	// Transient marks a read that failed (another boot may read it), as against a file every host would refuse.
	Transient bool `json:"transient,omitempty"`
}

// Msg is every message in both directions; Type says which fields are set.
type Msg struct {
	Type string `json:"type"`

	// hello (host → controller)
	HostID       string              `json:"hostId,omitempty"`
	BootID       string              `json:"bootId,omitempty"`
	InstanceID   string              `json:"instanceId,omitempty"`
	InstanceType string              `json:"instanceType,omitempty"`
	Zone         string              `json:"zone,omitempty"`
	Market       string              `json:"market,omitempty"`
	Version      string              `json:"version,omitempty"`
	Sizes        map[string]SizeSpec `json:"sizes,omitempty"`
	// Templates are the sandbox templates the host serves beside its sizes (hello), each with its own root filesystem.
	Templates []string `json:"templates,omitempty"`
	// TemplateSizes is each template's VM shape on this host (its size's vCPUs and memory, hello): the controller routes
	// a stored sandbox's recovery by it. Absent on older hosts, whose templates the controller takes at the smallest size.
	TemplateSizes map[string]SizeSpec `json:"templateSizes,omitempty"`
	// Arch is the host's architecture (hello): "x64" or "arm64". TemplateVersions names each template's content
	// version ("sandbox-default:1"), so a grant offers one template name on either architecture at one version.
	Arch             string            `json:"arch,omitempty"`
	TemplateVersions map[string]string `json:"templateVersions,omitempty"`
	// GoldenImage names the runner image the pool's root file system came from (hello): the image release's name,
	// checked against its published sha256 at boot. GoldenVerified is false when that check failed or could not run,
	// and GoldenProblem says why; the host then serves no pool sizes. All three are absent on a host told no image.
	GoldenImage    string `json:"goldenImage,omitempty"`
	GoldenVerified *bool  `json:"goldenVerified,omitempty"`
	GoldenProblem  string `json:"goldenProblem,omitempty"`
	// ReleaseImage names the runner image whose release gave the host its agent, patched VMM and default template
	// (hello), and ReleaseProblems lists each of that release's files the bootstrap refused and why (a sha256 that does
	// not match, a read that failed). Both are absent on a host told no image.
	ReleaseImage    string           `json:"releaseImage,omitempty"`
	ReleaseProblems []ReleaseProblem `json:"releaseProblems,omitempty"`
	// ReleaseDegraded says why the host could not tell a missing released file from a denied one (its role cannot
	// list the bucket), so it took a denied file as not published. Absent when it could tell.
	ReleaseDegraded string `json:"releaseDegraded,omitempty"`
	CapVCPUs        int    `json:"capVcpus,omitempty"`
	CapMemMiB       int    `json:"capMemMiB,omitempty"`
	// APIURL is the host's sandbox API, reachable inside the VPC.
	APIURL string `json:"apiUrl,omitempty"`
	// KeySets says the host takes "sandbox-keys" (hello), so the controller sends no single-key "sandbox-key", which
	// would briefly shrink its set to one key.
	KeySets bool `json:"keySets,omitempty"`
	// Jailed says every VM on the host launches through the jailed launcher (hello); Trusted lists the account ids
	// whose pools it runs, from its own config.
	Jailed  bool     `json:"jailed,omitempty"`
	Trusted []string `json:"trusted,omitempty"`
	// TeamNames says a jailed host's sandbox API takes any sandbox team name, not only a numeric account id, keying
	// each team's trust domain by "sbx:<team>" (hello). The controller lists such a host to teams with other names and,
	// with several host teams, lists only such hosts.
	TeamNames bool `json:"teamNames,omitempty"`
	// KeepAlive says the daemon keeps the host's boot-time power-off moving away while it works (hello, from its
	// launch config's keepAliveMinutes) and has moved it once: a sandbox it takes never ends with the host's age.
	KeepAlive bool `json:"keepAlive,omitempty"`
	// SandboxOnly says the host serves only sandboxes (hello, from its sandboxApi.sandboxOnly): the controller places no
	// CI job on it, and the host refuses one.
	SandboxOnly bool `json:"sandboxOnly,omitempty"`
	// ActiveRunnerIDs is the complete list of live CI runner IDs currently tracked by this host (state), used by the
	// controller to reconcile one-shot minted registrations if an exit event was lost across a control disconnect.
	ActiveRunnerIDs *[]int64 `json:"activeRunnerIds,omitempty"`
	// CIMaxVMs caps concurrent CI runner VMs admitted on a mixed sandbox+CI host (hello, from sandboxApi.ciMaxVms); 0
	// leaves CI bounded only by CPU, memory, disk and network slots.
	CIMaxVMs int `json:"ciMaxVms,omitempty"`
	// SandboxShapes advertises lazy goldens at additional sizes (hello).
	SandboxShapes *SandboxShapes `json:"sandboxShapes,omitempty"`
	// TeamTemplates says the host takes a team's own template on a carried create (hello): the create's
	// templateSource says where its root filesystem is, and the host boots it in the team's trust domain.
	TeamTemplates bool `json:"teamTemplates,omitempty"`
	// TeamTemplateSize is the size every team template's sandboxes get on the host (hello, with TeamTemplates).
	TeamTemplateSize *SizeSpec `json:"teamTemplateSize,omitempty"`
	// TeamTemplateSizeName is that size's name, which the controller checks against each team's allowed sizes.
	TeamTemplateSizeName string `json:"teamTemplateSizeName,omitempty"`
	// Link says the host also opens the host link (hello): the controller may carry outside clients' sandbox calls
	// to it (host/internal/hostlink).
	Link bool `json:"link,omitempty"`
	// StoredState says this host has stored checkpoint state configured (sandboxApi.stored.bucket) and accepts
	// wake-stored and stored head delete commands (issue 70, issue 602).
	StoredState bool `json:"storedState,omitempty"`
	// KeptStored says this host stores its kept checkpoints and restores one from the store (a create's fromStored):
	// sent only with StoredState. It reports kept-stored, kept-unstorable and kept-lost (hello).
	KeptStored bool `json:"keptStored,omitempty"`
	// StoredEmptyBase says this host reads stored chains over an empty base ("z1.", every chain since then starts
	// from one): the controller wakes such a chain only on a host that says so.
	StoredEmptyBase bool `json:"storedEmptyBase,omitempty"`
	// StoredTeamTemplates says this host imports and restores stored empty-base checkpoints of team templates
	// (u<32hex>) in ImportStored/AdoptLocal: the controller wakes a team-template checkpoint only on a host that says so.
	StoredTeamTemplates bool `json:"storedTeamTemplates,omitempty"`
	// StoredShaped says this host uploads shaped sandboxes' checkpoints (<base>~<v>c<m>m) and imports and restores
	// them from the store at their shape without the shaped golden (issue 2059): the controller wakes a shaped
	// checkpoint only on a host that says so. An older host keeps a shaped sandbox on its own disk alone.
	StoredShaped bool `json:"storedShaped,omitempty"`
	// KeptMove says this host takes a wake-stored with FromKept: it adopts a host snapshot's chain as the wake's own
	// sandbox and stores it under that sandbox's id (A87).
	KeptMove bool `json:"keptMove,omitempty"`
	// StoredCrossVersion says this host accepts same-template z1. empty-base chains across a template .version bump
	// (<family>:<verA> -> <family>:<verB>) when shape and architecture match, for both wakes and kept restores.
	StoredCrossVersion bool `json:"storedCrossVersion,omitempty"`
	// StoredPrefetch says this host takes a move in two phases: prefetch-stored builds the sandbox's stored checkpoint in
	// staging with nothing claimed (answered prefetched), and the wake-stored with the same nonce uses it (the cutover).
	StoredPrefetch bool `json:"storedPrefetch,omitempty"`
	// StoredResumePrefetch says this host also takes long-lived staged-for-resume prefetches (prefetch-stored with
	// ForResume: true and PrefetchTTLSeconds) bounded by an LRU disk budget, adopted by a subsequent wake-stored for the
	// same sandbox and chain regardless of wake nonce, and reporting budget/expiry/drain drops via prefetch-evicted.
	StoredResumePrefetch bool `json:"storedResumePrefetch,omitempty"`
	// StoredGrants (hello) says this host writes stored state with the controller's per-sandbox write grants and
	// presigned head writes once the controller turns them on (stored-grants with GrantsOn, A106). Sent only with
	// StoredState.
	StoredGrants bool `json:"storedGrants,omitempty"`
	// StoredScopedReads (hello) says this host reads stored state with the presigned GETs and read grants the controller
	// gives it (Reads, stored-read-request, grants with Read), and its own role only when it has neither (A128). Sent
	// only with StoredState.
	StoredScopedReads bool `json:"storedScopedReads,omitempty"`
	// StoredBases names, per template, the base a stored chain must be over for this host to wake it ("z1.<version>";
	// a chain's base adds its memory and disk sizes): the controller tries such a host first. A template this host
	// names no base for (its version unknown) is left out.
	StoredBases map[string]string `json:"storedBases,omitempty"`
	// StoredBucket and StoredBucketRegion name the bucket this host keeps stored checkpoints in and its AWS region
	// (sent only with StoredState): the controller recovers a sandbox only on a host whose bucket is of the sandbox's
	// data residency (EU region). A host that names no region is taken to use its own region's bucket.
	StoredBucket       string `json:"storedBucket,omitempty"`
	StoredBucketRegion string `json:"storedBucketRegion,omitempty"`
	// StoredReadBuckets names the other stored-state buckets this host wakes checkpoints from (sent only with
	// StoredState): those of its residency's other regions. It writes only StoredBucket. The controller wakes a
	// sandbox whose chain is in one of them here, naming the bucket in the wake (Bucket).
	StoredReadBuckets []string `json:"storedReadBuckets,omitempty"`
	// SecretProxy says the host runs the egress secret-injection proxy (hello, issue 59) and accepts live
	// "secret-policy" and "secret-policy-remove" messages over this channel.
	SecretProxy bool `json:"secretProxy,omitempty"`
	// CreateOptions says the host takes a create's workdir, startCmd and onTimeout (issue 379): the controller sends
	// a create that asks for one only to such a host.
	CreateOptions bool `json:"createOptions,omitempty"`
	// DeleteFencesCreate says a carried delete waits for a create of the ID still running (or answers 409 creating), and
	// takes for good an ID it answers not found for, so no create of it can make a sandbox afterwards; that not found
	// carries "fenced": true. The controller takes only such a not found as proof that a create it lost track of made
	// nothing on this host (A29).
	DeleteFencesCreate bool `json:"deleteFencesCreate,omitempty"`
	// NetPolicy says the host puts a sandbox's network policy (none, allowVpc) on its slot before the VM runs
	// (issue 415): the controller sends a create that asks for one only to such a host.
	NetPolicy bool `json:"netPolicy,omitempty"`
	// NetCidrs says the host puts a sandbox's IP rules (allowCidrs, denyCidrs, cidrStrict) on its slot (issue 968): the
	// controller sends a create or a change that asks for them only to such a host.
	NetCidrs bool `json:"netCidrs,omitempty"`
	// NetCidrsBE says the host's allowed and denied blocks match (issue 968): its rules' interval sets take the slot's
	// interface index big-endian. A host that says NetCidrs alone wrote it little-endian, and no block ever matched.
	NetCidrsBE bool `json:"netCidrsBE,omitempty"`
	// Prepare says the host handles "prepare" and "cancel-prepare" messages (matched to "start" by ReqID) so clone
	// restore overlaps with JIT config generation while keeping credentials out of "prepare".
	Prepare bool `json:"prepare,omitempty"`
	// SpareKeep (hello) says the host takes "keep" (controller → host, Configs): the answer to its "retire" for idle
	// runners the controller keeps as spares, with no registration deleted (issue 2071). Each goes back to idle, and the
	// host proposes retiring it again after its wait.
	SpareKeep bool `json:"spareKeep,omitempty"`
	// LocalRoomReserved (hello) says the host keeps each local (paged-out) sandbox's room for its wake: no create takes
	// it, and the room it reports leaves it out (issue 746). The controller then counts no local sandbox's room itself.
	LocalRoomReserved bool `json:"localRoomReserved,omitempty"`
	// PausedRoomReleases (hello) says the host gives back a sandbox's kept room once it is paused through the API, local,
	// paused for PausedRoomMinutes, and storedCurrent (issue 1352): the room it reports then includes it, and that
	// sandbox's resume answers host_full when the host has no room for it.
	PausedRoomReleases bool `json:"pausedRoomReleases,omitempty"`
	PausedRoomMinutes  int  `json:"pausedRoomMinutes,omitempty"`
	// FirstCreate (hello) says the host prepares a public template's first-create golden (f<32 hex>) on its owner's
	// carried prepare and starts a team's first create from it when a carried create names it (firstGolden, issue 1250).
	FirstCreate bool `json:"firstCreate,omitempty"`
	// FirstCreateStartHook (hello) says the host supports on-demand first-create golden preparation (first: true) and
	// launching a held-back /etc/e2b/start hook in the background when a carried native create passes runStartHook.
	FirstCreateStartHook bool `json:"firstCreateStartHook,omitempty"`
	// PublicReady (hello & state) says the host supports the shared pre-started public ready pool (POST /v1/public-ready
	// and atomic claim-time team binding).
	PublicReady bool `json:"publicReady,omitempty"`

	// state (host → controller)
	Pools      map[string]PoolState `json:"pools,omitempty"`
	FreeVCPUs  int                  `json:"freeVcpus,omitempty"`
	FreeMemMiB int                  `json:"freeMemMiB,omitempty"`
	// ReclaimableVCPUs, ReclaimableMemMiB and ReclaimableClones summarize idle, non-one-shot, non-retiring ready clones
	// on a trusted jailed host (oldest idleSinceMs first); omitted when none exist, on untrusted shared hosts, or on
	// older daemons.
	ReclaimableVCPUs  int                `json:"reclaimableVcpus,omitempty"`
	ReclaimableMemMiB int                `json:"reclaimableMemMiB,omitempty"`
	ReclaimableClones []ReclaimableClone `json:"reclaimableClones,omitempty"`
	// SandboxFloorVCPUs and SandboxFloorMemMiB carry the unused portion of the sandbox class's reserved floor on a
	// mixed host so controller idle-share calculations do not count reserved-but-idle capacity as busy.
	SandboxFloorVCPUs  int  `json:"sandboxFloorVcpus,omitempty"`
	SandboxFloorMemMiB int  `json:"sandboxFloorMemMiB,omitempty"`
	Draining           bool `json:"draining,omitempty"`
	// FreeDiskMiB is the data disk's free space less its reserve (state, jailed hosts).
	FreeDiskMiB *int64 `json:"freeDiskMiB,omitempty"`
	// Sandboxes is how many sandboxes the host runs; a host with any is busy.
	Sandboxes int `json:"sandboxes,omitempty"`
	// SandboxesArriving is how many new sandboxes the host admitted and has not yet published (state): a host with any
	// holds sandboxes as much as one running them.
	SandboxesArriving int `json:"sandboxesArriving,omitempty"`
	// leases (controller → host): sandbox ID to lease generation, each lease valid until Until (Unix seconds).
	Leases map[string]int `json:"leases,omitempty"`
	// PausedRetentionS (leases, controller → host): how long a sandbox its owner paused is kept, in seconds (issue
	// 1132); absent keeps the host's default (30 days).
	PausedRetentionS int64 `json:"pausedRetentionS,omitempty"`
	// stop (controller → host): sandboxes to destroy at once, because another host owns them.
	IDs []string `json:"ids,omitempty"`
	// Epochs (stop): each named sandbox's epoch on the host that now serves it; a copy at that epoch or above is left
	// alone (issue 70). Absent from a controller that sends none.
	Epochs map[string]int `json:"epochs,omitempty"`
	// assigned (controller → shared host): every runner the controller assigned to the host with a start order and
	// not yet forgotten. The host destroys any other VM and reports it (A12).
	RunnerIDs []int64 `json:"runnerIds,omitempty"`
	// SandboxList is every sandbox the host runs, oldest first, on every state report: a sandbox missing from a
	// report is gone. The controller's directory learns host-created sandboxes from it.
	SandboxList []SandboxReport `json:"sandboxList,omitempty"`
	// Evicted lists pending durable NVMe evictions on every state report so the controller detaches them strictly
	// before SandboxList reconciliation, even if a periodic report races with OnConnect replay.
	Evicted []EvictedReport `json:"evicted,omitempty"`
	*KeptInventory
	// SandboxMemory is the host's sandbox memory (state).
	SandboxMemory *SandboxMemory `json:"sandboxMemory,omitempty"`
	SandboxDisk   *SandboxDisk   `json:"sandboxDisk,omitempty"`
	// Quarantine is the host's set-aside checkpoint data (state), sent by every host that serves sandboxes.
	Quarantine *Quarantine `json:"quarantine,omitempty"`
	// UnitProblem says what in the daemon's systemd unit would lose sandboxes at a restart (state, sent by every host
	// that serves sandboxes; empty when nothing): a unit an older bootstrap wrote, without KillMode=mixed.
	UnitProblem *string `json:"unitProblem,omitempty"`
	// RaisedPastWindow names the VMs whose disk cap is still raised after their wake's window, because putting it back
	// failed; the daemon retries every second (state, sent by a jailed host).
	RaisedPastWindow []string `json:"raisedPastWindow,omitempty"`
	// StoredTooLarge names the sandboxes whose checkpoint this host can never upload (its full upload needs more memory
	// than the host has in all): not recoverable on another host (state; sent only while there is one).
	StoredTooLarge []string `json:"storedTooLarge,omitempty"`
	// StoredRoleReads counts the reads of stored state this host signed with its own role since its daemon started
	// (state, sent by a host with StoredScopedReads while there is one) (A128): with reads scoped, each is a read that
	// had no presigned GET or read grant, and is refused once the deployment denies host roles every read.
	StoredRoleReads int64 `json:"storedRoleReads,omitempty"`
	// StoredRoleReadable is what this host's own role was answered when it asked for an object under state/ that no
	// sandbox has (state, once known; A128): true (404) while the role may read and list stored state, false (403) once
	// the deployment denies it.
	StoredRoleReadable *bool `json:"storedRoleReadable,omitempty"`
	// TeamTemplatesReady names the team templates this host has ready for new sandboxes, and their goldens at a shape
	// (u…~4c4096m), with each one's team (state, sent by a host that takes team templates): placement tries these hosts
	// first.
	TeamTemplatesReady []ReadyTeamTemplate `json:"teamTemplatesReady,omitempty"`
	// TeamTemplatesPreparing names the team templates (and shaped goldens) whose preparation is currently in flight on
	// this host (state, sent only while preparing): placement ranks these hosts ahead of cold hosts so concurrent creates
	// coalesce onto the host already preparing the golden.
	TeamTemplatesPreparing []ReadyTeamTemplate `json:"teamTemplatesPreparing,omitempty"`
	// PublicTemplatesReady names the public templates (built-ins and f<32hex> first-create goldens) this host currently
	// holds unclaimed pre-started ready clones of (state).
	PublicTemplatesReady []ReadyPublicTemplate `json:"publicTemplatesReady,omitempty"`
	// JobCPU carries metered CPU readings for active busy runner VMs (state); absent when none is busy or on hosts
	// without per-VM CPU reporting.
	JobCPU []JobCPU `json:"jobCpu,omitempty"`
	// CIHeld counts what this host holds against its ciMaxVms beyond its live VMs (state, sent only by a host with a CI
	// cap while it holds one): each counts until its VMM is gone, so a VMM that never exits keeps the host from taking CI.
	CIHeld *CIHeld `json:"ciHeld,omitempty"`
	// Volumes (state) advertises that this host supports microVM-native persistent EBS volumes (volumes-v1 layout,
	// root-owned 0555 jail/vols, Writeback flush verification, and persistent volume locks).
	Volumes bool `json:"volumes,omitempty"`
	// EBSAttachments (state) reports this host's Nitro EBS attachment capacity and attached volume inventory.
	EBSAttachments *EBSAttachmentReport `json:"ebsAttachments,omitempty"`

	// mint (host → controller) and minted (controller → host)
	ReqID   string      `json:"reqId,omitempty"`
	PoolKey string      `json:"poolKey,omitempty"`
	Count   int         `json:"count,omitempty"`
	Configs []JitConfig `json:"configs,omitempty"`
	Error   string      `json:"error,omitempty"`

	// event (host → controller)
	Events []RunnerEvent `json:"events,omitempty"`

	// usage (host → controller): usage records (architecture 4.10), each counted once by (host_boot, seq).
	Records []meter.Record `json:"records,omitempty"`

	// connections (host → controller, a jailed host): every new outbound connection of its VMs, each named by its
	// account (rule 6); ConnSeq numbers the messages per host boot, so a repeat is dropped. ConnStats are the log's own
	// losses, so a gap in an account's log shows.
	Connections []ConnRecord `json:"connections,omitempty"`
	ConnSeq     int64        `json:"connSeq,omitempty"`
	ConnStats   *ConnStats   `json:"connStats,omitempty"`

	// sandbox-events (host → controller): what happened inside the host's sandboxes that the controller logs, so a
	// server that stopped answering can be told apart from one BlinkVM ended (SandboxEvent). A controller that predates
	// the message logs it as unknown and drops it.
	SandboxEvents []SandboxEvent `json:"sandboxEvents,omitempty"`

	// targets (controller → host)
	Targets map[string]Target `json:"targets,omitempty"`

	// sandbox-key (controller → host): the control plane's public key for sandbox tokens (PublicKey).
	// revoke (controller → host): refuse the tokens of these sessions until Until (Unix seconds).
	PublicKey string `json:"publicKey,omitempty"`
	// sandbox-keys / image-keys (controller → host): every public key the host accepts, current first.
	// stored-keys / wake-stored (controller → host): per-epoch AES-256-GCM checkpoint keys `{kid, sandbox, epoch, key}`.
	Keys []KeyEntry `json:"keys,omitempty"`
	// hello and sandbox-cert-request (host → controller): the host's own TLS key, SPKI DER, base64url.
	TLSKey string `json:"tlsKey,omitempty"`
	// sandbox-cert (controller → host): the host's certificate and the CA's, PEM, and its end (Unix seconds).
	Cert     string   `json:"cert,omitempty"`
	CA       string   `json:"ca,omitempty"`
	NotAfter int64    `json:"notAfter,omitempty"`
	Sessions []string `json:"sessions,omitempty"`
	Until    int64    `json:"until,omitempty"`

	// spawn (controller → host): start Count extra runners for PoolKey now, using Configs when given.
	// drain (controller → host): stop refilling, destroy idle runners, finish busy ones, then power off.
	Reason string `json:"reason,omitempty"`

	// start (controller → host, a host shared by teams): start one runner VM of Size for Team now, with the single
	// registration in Configs, for a job the controller accepted. A host without room answers with a failed event.
	// retire-team (controller → host): destroy every VM of Team at once, busy or idle (suspension, kill switch, cap);
	// Team may be an account id or a trust domain.
	// AccountID (start) is the job owner's GitHub account id; Team is then its trust domain. A controller that sends
	// only Team means the account id.
	Team            string `json:"team,omitempty"`
	AccountID       string `json:"accountId,omitempty"`
	Size            string `json:"size,omitempty"`
	LifetimeMinutes int    `json:"lifetimeMinutes,omitempty"`
	// DiskCap (start and prepare, a jailed host) is the job VM's own disk cap (DiskCap); absent keeps the host's.
	DiskCap *DiskCap `json:"diskCap,omitempty"`
	// RetireStop (start) has the host stop the job VM's runner when it retires the VM unused, once the controller has
	// deleted the registration, so Runner.Listener closes its GitHub session (issue 2071): "after" at once, "after-hold"
	// after a hold with the runner still listening. Absent or any other value retires as before: the registration goes,
	// then the VM, with the runner unstopped.
	RetireStop string `json:"retireStop,omitempty"`

	// Stored state, per-epoch checkpoint keys and delta/image signatures (issue 70, issue 602, issue 118):
	// - stored-keys (controller → host): ID, Team, Epoch, Keys (with Sandbox, Epoch, Key), optional ReqID/Error
	// - stored-keys-request (host → controller): ReqID, ID, Team, Epoch
	// - stored-grants (controller → host): GrantsOn: every write of stored state goes with a write grant (A106)
	// - stored-grant-request (host → controller): ReqID, ID, Team, Bucket, Epoch: a write grant for the sandbox
	// - stored-grant (controller → host): ReqID, ID, Team, Bucket, Grant, or Error
	// - stored-read-request (host → controller): ReqID, ID, Team, Bucket, Epoch, Nonce, ReadKeys: presigned GETs of the
	//   sandbox's objects a wake or prefetch must read (A128)
	// - stored-read (controller → host): ReqID, ID, Team, Bucket, Reads, or Error; pushed (no ReqID) for a host snapshot's
	//   chain before its keys, for a restore or an adoption of it on this host (A128)
	// - wake-stored (controller → host): ReqID, ID, Team, Session, Template, Base, Epoch, Nonce, Keys, Recover, Bucket,
	//   HeadWrite
	// - woken (host → controller): ReqID, ID, Epoch, Nonce, HeadEpoch, Paused, State, Error, NotAdmitted, StoppedEpoch
	// - delete (controller → host): ReqID, ID, Team, Template, Base, Epoch, HeadWrite
	// - deleted (host → controller): ReqID, ID, Epoch, HeadEpoch, AlreadyDeleted, Error
	// - stored (host → controller): ID, Team, Template, Base, Epoch, Chain, Bytes, Bucket
	// - evicted (host → controller): ID, Team, Epoch, Bucket (paused sandbox evicted from local NVMe; S3 copy stays current)
	// - evict-local (controller → host): ReqID, ID, Team (operator request to evict one named storedCurrent paused box)
	// - evicted-local (host → controller): ReqID, ID, Team, Template, Epoch, Base, Chain, Bytes, Error (reply to evict-local)
	// - stored-incomplete (host → controller): IDs
	// - kept-stored (host → controller): ID, Team, Epoch (1), Base, Chain, Bytes: a kept checkpoint's chain committed
	// - kept-unstorable (host → controller): ID, Team, Reason: a kept checkpoint the store never gets (no keys, too large)
	// - kept-lost (host → controller): ID, Team: an unstored kept checkpoint a powering-off host takes with it
	// - spot-interrupted (host → controller): Reason, NoticeTime, IDs, Incomplete
	// - sign-image (host → controller) / image-signature (controller → host): ID, Domain, Image, Manifest, Token, Error
	ID             string           `json:"id,omitempty"`
	Session        string           `json:"session,omitempty"`
	Template       string           `json:"template,omitempty"`
	Base           string           `json:"base,omitempty"`
	Epoch          int64            `json:"epoch,omitempty"`
	HeadEpoch      int64            `json:"headEpoch,omitempty"`
	WakeTimings    map[string]int64 `json:"wakeTimings,omitempty"`
	AlreadyDeleted bool             `json:"alreadyDeleted,omitempty"`
	// NotAdmitted, on woken with Error, says the host refused this wake before fetching anything and holds no copy of
	// the sandbox (it is draining): the controller places the wake elsewhere without fencing this host.
	NotAdmitted bool `json:"notAdmitted,omitempty"`
	// StoppedEpoch, on a NotAdmitted woken, is the epoch floor the host proved before refusing (sbx.Manager.Released):
	// on disk, with no live, ending, adopting or lingering copy, as a stopped at that epoch proves. The controller
	// counts the refusal as proof for a fence only at or above the fence's epoch. Hosts before it send none.
	StoppedEpoch int64         `json:"stoppedEpoch,omitempty"`
	Nonce        string        `json:"nonce,omitempty"`
	Chain        []StoredDelta `json:"chain,omitempty"`
	Bytes        int64         `json:"bytes,omitempty"`
	Domain       string        `json:"domain,omitempty"`
	Image        string        `json:"image,omitempty"`
	Manifest     string        `json:"manifest,omitempty"`
	Token        string        `json:"token,omitempty"`
	// Recover (wake-stored, controller → host): wake the adopted sandbox active immediately and record sandbox.recovered.
	Recover bool `json:"recover,omitempty"`
	// Bucket names the stored-state bucket a sandbox's chain is in when it is not the host's own (one of its
	// StoredReadBuckets: a chain another region's host stored there). wake-stored and prefetch-stored (controller →
	// host): wake it, or stage it, from there. stored and evicted (host → controller): the chain was committed there. A chain never changes bucket: the
	// host keeps uploading the sandbox's checkpoints to the bucket it woke it from. Empty: the host's own bucket.
	Bucket string `json:"bucket,omitempty"`
	// KeepPaused (wake-stored, controller → host): the move of a paused sandbox that stays paused (a /recover of it),
	// or with Recover the recovery of a sandbox its owner had paused: the adopted sandbox is paused, as POST /pause
	// leaves it (a recovery is recorded but not activated), so only POST /resume wakes it (issue 950).
	KeepPaused bool `json:"keepPaused,omitempty"`
	// ForResume (prefetch-stored / prefetched): marks a long-lived staged-for-resume checkpoint prefetched when a paused
	// sandbox is evicted to S3 (not an imminent two-phase move cutover). Claimed by any subsequent wake-stored for ID
	// whose claimed S3 head matches the staged bucket, base, and delta chain; bounded by the host's LRU disk budget.
	ForResume bool `json:"forResume,omitempty"`
	// PrefetchTTLSeconds (prefetch-stored with ForResume, controller → host): how long to keep the staged checkpoint
	// before expiring it (the sandbox's remaining paused retention). Ignored when ForResume is false.
	PrefetchTTLSeconds int64 `json:"prefetchTtlSeconds,omitempty"`
	// FromKept (wake-stored, controller → host): the wake's sandbox comes from a host snapshot of it, not from its own
	// chain, which it never had (a shaped sandbox an older daemon kept on its disk alone, A87). The host fetches that
	// snapshot's chain read-only and adopts it as this sandbox at the wake's epoch, then stores it under its own id.
	FromKept *KeptSource `json:"fromKept,omitempty"`
	// HeadWrite (wake-stored, delete; controller → host): a PUT of the sandbox's head the controller presigned, so the
	// wake's claim or the delete's mark writes with no grant (A106). Absent: the write grant, or the host's own role.
	HeadWrite *StoredHeadWrite `json:"headWrite,omitempty"`
	// GrantsOn (stored-grants, controller → host): the controller mints per-sandbox write grants, so every write of
	// stored state goes with one; false or no message (each connection starts without) keeps the host's own role.
	GrantsOn bool `json:"grantsOn,omitempty"`
	// ReadsOn (stored-grants, controller → host): the controller also scopes this host's reads (A128): it presigns each
	// operation's GETs (Reads, stored-read) and mints grants that read (Grant.Read), so a read with the host's own role
	// is one that should not happen, and is logged. False or no message keeps reads on the host's role.
	ReadsOn bool `json:"readsOn,omitempty"`
	// Reads (wake-stored, prefetch-stored, delete; controller → host): the operation's presigned GETs, its sandbox's head
	// at least (A128); stored-read: the GETs a stored-read-request asked for, or a host snapshot's head and chain.
	// Absent: the host reads with a read grant, or its own role.
	Reads *StoredReads `json:"reads,omitempty"`
	// ReadKeys (stored-read-request, host → controller): the object keys of ID's stored state an operation must read and
	// holds no GET for, its chain's that it learned from the head (A128).
	ReadKeys []string `json:"readKeys,omitempty"`
	// Grant (stored-grant, controller → host): one sandbox's write grant in Bucket, the reply to stored-grant-request
	// (ReqID) or pushed (no ReqID). Error instead refuses it; an error naming "unavailable" may pass on a later request.
	Grant *StoredWriteGrant `json:"grant,omitempty"`
	// Network (wake-stored, controller → host): the sandbox's network policy as the controller holds it now, which
	// the adopted sandbox takes over its checkpoint's (issue 415).
	Network *NetworkPolicy `json:"network,omitempty"`
	// ExpiresMs (wake-stored, controller → host): optional updated sandbox expiry (Unix ms) persisted before activation.
	ExpiresMs int64 `json:"expiresMs,omitempty"`
	// ExpiresClear (wake-stored, controller → host): the sandbox has no deadline any more (a resumed pause-on-timeout
	// sandbox), so the one its checkpoint recorded is dropped before activation.
	ExpiresClear bool `json:"expiresClear,omitempty"`
	// LifeSeconds (wake-stored, controller → host): the length of the sandbox's latest lifetime (its create's, a timeout's
	// or a recovery's ttlSeconds), which a resume of a pause-on-timeout sandbox gives it again.
	LifeSeconds int64 `json:"lifeSeconds,omitempty"`
	// RequireSecretPolicy (wake-stored, controller → host): fail closed and refuse activation unless SecretPolicy is
	// supplied and applied to the egress proxy prior to VM activation.
	RequireSecretPolicy bool `json:"requireSecretPolicy,omitempty"`
	// Paused and State (woken / spot-interrupted, host → controller): sandbox state immediately after wake-stored
	// completes, or "flushing" on an immediate pre-flush spot-interrupted notice.
	Paused *bool  `json:"paused,omitempty"`
	State  string `json:"state,omitempty"`
	// NoticeTime and Incomplete (spot-interrupted, host → controller): Spot notice metadata and sandboxes whose final
	// checkpoint could not be committed before interruption.
	NoticeTime string   `json:"noticeTime,omitempty"`
	Incomplete []string `json:"incomplete,omitempty"`

	// secret-policy / secret-policy-remove (controller → host, issue 59): host-only secret egress policy
	// pushed over the authenticated control channel; real values never enter guest env, VM memory, or checkpoints.
	SandboxID    string              `json:"sandboxId,omitempty"`
	SecretPolicy *secretproxy.Policy `json:"secretPolicy,omitempty"`
	// ProxyOp (secret-policy, secret-policy-remove): the newest proxy-policy change the controller's directory had
	// when it read this policy. A sandbox that took a newer change over the host link keeps that one (issue 415).
	ProxyOp int64 `json:"proxyOp,omitempty"`

	// policy-state (controller → host / edge): current global kill switch, blocked teams (suspended / over-cap /
	// billing-paused), policy version, and controller sync timestamp (Unix ms) that refreshes the 20 s fail-closed
	// policy lease for direct regional-edge data-plane calls.
	KillSwitch    bool              `json:"killSwitch,omitempty"`
	BlockedTeams  map[string]string `json:"blockedTeams,omitempty"`
	SyncedAtMs    int64             `json:"syncedAtMs,omitempty"`
	PolicyVersion int64             `json:"policyVersion,omitempty"`

	// MicroVM EBS volume control messages (release-idle-volume, release-paused-volume, format-blank-volume,
	// volume-released, volume-formatted, and generation-specific release acks on stopped).
	VolumeID         string                  `json:"volumeId,omitempty"`
	Device           string                  `json:"device,omitempty"`
	VolumeSizeBytes  uint64                  `json:"volumeSizeBytes,omitempty"`
	AttachmentGen    int64                   `json:"attachmentGen,omitempty"`
	FormatToken      string                  `json:"formatToken,omitempty"`
	ExpectedFSUUID   string                  `json:"expectedFsUuid,omitempty"`
	FSUUID           string                  `json:"fsUuid,omitempty"`
	AlreadyFormatted bool                    `json:"alreadyFormatted,omitempty"`
	Quarantined      bool                    `json:"quarantined,omitempty"`
	VolumeRelease    *VolumeReleaseAck       `json:"volumeRelease,omitempty"`
	VolumeReleases   []VolumeReleaseAck      `json:"volumeReleases,omitempty"`
	AdoptedVolumes   []AdoptedVolumeOverride `json:"adoptedVolumes,omitempty"`
}

// AdoptedVolumeOverride carries the controller's destination-host AttachmentGen and EC2 Device during cross-host
// paused adoption (wake-stored), overriding the source checkpoint's attachment generation without mutating FrozenContentGen.
type AdoptedVolumeOverride struct {
	VolumeID      string `json:"volumeId"`
	Device        string `json:"device,omitempty"`
	AttachmentGen int64  `json:"attachmentGen"`
}

// EBSAttachmentEntry describes one EBS volume currently tracked on a pooled microVM host.
type EBSAttachmentEntry struct {
	VolumeID      string `json:"volumeId"`
	Device        string `json:"device,omitempty"`
	State         string `json:"state"` // "in_use", "paused", "idle", "quarantined"
	SandboxID     string `json:"sandboxId,omitempty"`
	AttachmentGen int64  `json:"attachmentGen,omitempty"`
	ContentGen    int64  `json:"contentGen,omitempty"`
	IdleSinceMs   int64  `json:"idleSinceMs,omitempty"`
}

// EBSAttachmentReport summarizes a pooled host's Nitro EBS attachment budget and attached volume inventory.
type EBSAttachmentReport struct {
	Cap         int                  `json:"cap"`
	Active      int                  `json:"active"`
	Paused      int                  `json:"paused"`
	Idle        int                  `json:"idle"`
	Quarantined int                  `json:"quarantined,omitempty"`
	Volumes     []EBSAttachmentEntry `json:"volumes,omitempty"`
}

// VolumeReleaseAck is a generation-specific proof emitted only after VMM exit, empty cgroup, and vols/vol<i> unlink.
type VolumeReleaseAck struct {
	HostID        string `json:"hostId"`
	VolumeID      string `json:"volumeId"`
	AttachmentGen int64  `json:"attachmentGen"`
	Released      bool   `json:"released"`
	Quarantined   bool   `json:"quarantined,omitempty"`
	Error         string `json:"error,omitempty"`
}

// CIHeld is what a host holds against its CI VM cap beyond its live VMs (state).
type CIHeld struct {
	// TearingDown counts destroyed CI VMs whose VMM has not exited, or whose jail is not empty yet.
	TearingDown int `json:"tearingDown,omitempty"`
	// Lingering counts CI VMs whose restore failed or was canceled while the VMM it started still shuts down.
	Lingering int `json:"lingering,omitempty"`
	// FencedSlots counts slots of any kind (CI or sandbox) a daemon restart could not clean, each of which may still hold
	// a VMM of the daemon before: a capped host counts each against ciMaxVms, as it cannot tell which held CI.
	FencedSlots int `json:"fencedSlots,omitempty"`
	// OldestSinceMs is when the oldest of them became held (Unix ms, the host's clock).
	OldestSinceMs int64 `json:"oldestSinceMs,omitempty"`
}
