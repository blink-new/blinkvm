package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/fanout"
	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/hostlink"
	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/pool"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/stored"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// ServeConfig is the host's configuration file (written by the boot script from the launch's user data).
type ServeConfig struct {
	ControllerURL string                      `json:"controllerUrl"`
	HostID        string                      `json:"hostId"`
	Token         string                      `json:"token"`
	Kernel        string                      `json:"kernel"`
	Rootfs        string                      `json:"rootfs"`
	Work          string                      `json:"work"`
	Sizes         map[string]control.SizeSpec `json:"sizes"`
	// Templates are sandbox templates with root filesystems of their own (the default sandbox image), each on one of
	// the sizes above. Only the sandbox API serves them; runners keep the sizes and the runner root filesystem.
	Templates map[string]TemplateSpec `json:"templates,omitempty"`
	// ReserveVCPUs and ReserveMemMiB are kept for the host itself; -1 sizes them from the host (internal/capacity).
	ReserveVCPUs  int `json:"reserveVcpus"`
	ReserveMemMiB int `json:"reserveMemMiB"`
	// CPUOvercommit and MemOvercommit let the runner VMs' sizes add up to this many times what is left after the
	// reserve (default 1). An idle runner uses almost no CPU and, restored from a snapshot whose memory pages in
	// lazily, 13-24 MiB of host memory, so a small warm host can hold more runners than its size; jobs that run at
	// once share it.
	CPUOvercommit float64 `json:"cpuOvercommit,omitempty"`
	MemOvercommit float64 `json:"memOvercommit,omitempty"`
	// IdleGraceSec keeps idle runners above their pool's target (started for a burst or an upstream signal) this long
	// before retiring them. Default 30.
	IdleGraceSec int `json:"idleGraceSec,omitempty"`
	// StockSpare is how many runner registrations each pool keeps minted ahead, so a burst or an upstream signal
	// starts runners without waiting on GitHub. Default 1.
	StockSpare int `json:"stockSpare,omitempty"`
	// SpareDisks is how many copies of each golden disk the host keeps made ahead, so a clone takes one instead of
	// making a reflink while a create or job waits (default 128 per size on bare metal, where bursts are large, and 16
	// on a nested host; -1 turns it off).
	SpareDisks int `json:"spareDisks,omitempty"`
	// GoldenImage is the runner image the pool's root file system came from, as host-bootstrap.sh checked it against
	// the image release's sha256. When it is present and not verified, the host serves no pool sizes (it boots no size
	// golden and reports no sizes), so a pool VM never runs another image than a fresh machine; templates with root
	// file systems of their own still serve.
	GoldenImage *GoldenImage `json:"goldenImage,omitempty"`
	// Release is what the image's release gave the host (host-bootstrap.sh): the image's name and each of its files the
	// bootstrap refused. The host reports both in hello, so the controller can fail its health check, alert and hold
	// launches for that image.
	Release *ReleaseCheck `json:"release,omitempty"`
	// SandboxAPI serves sandboxes from this host's templates (the sizes above). Without ControllerURL the host runs
	// standalone: the sandbox API only, no runners.
	SandboxAPI *SandboxAPIConfig `json:"sandboxApi,omitempty"`
	// PowerOffWhenDrained ends the instance (and its bill) once a drain completes.
	PowerOffWhenDrained bool `json:"powerOffWhenDrained"`
	// DrainAfterMinutes drains the host by itself at this age (0: never): it takes no new job or sandbox, and with
	// PowerOffWhenDrained powers off once the last of each has ended. A host that serves sandboxes gets this in place of
	// a hard power-off at its maximum lifetime, which would end them.
	DrainAfterMinutes int `json:"drainAfterMinutes,omitempty"`
	// KeepAliveMinutes keeps a host that serves sandboxes up past its boot-time power-off backstop while this daemon
	// works (0: off): every half hour it schedules the power-off this many minutes away again, as long as it heard from
	// the controller in the last day. A daemon that stops, or loses its controller for a day, lets the host power off
	// that many minutes later; a working one powers off only once drained with no sandbox left.
	KeepAliveMinutes int `json:"keepAliveMinutes,omitempty"`
	// Shared marks a host shared by teams (the hosted service): it never asks for runner registrations and keeps no
	// idle runners; the controller sends one registration with each start order, for a job it accepted.
	Shared bool `json:"shared,omitempty"`
	// CIDiskVMs is how many CI job VMs on a jailed host may hold their own disk cap at once (vm.SharedConfig.CIDiskVMs,
	// a start order's diskCap): the budget for raised caps on the one local disk. 0: the host's default, 1; at most 2.
	CIDiskVMs int `json:"ciDiskVms,omitempty"`
	// Trusted makes the host a jailed pool host for these accounts (our own): every VM launches jailed, each account in
	// its own trust domain, and their pools refill ahead. It is the host's own list; refill messages are checked
	// against it.
	Trusted *TrustedConfig `json:"trusted,omitempty"`
	// ReservedCPUs are the CPUs a jailed host keeps free of VMs, for the daemon (a cpulist). Empty: the whole
	// lowest-numbered core, both its threads (one CPU on arm64); "none": no reservation. The daemon is not pinned: its
	// wake-ups find the free core while every job CPU is busy, and its launch work spreads over every CPU. Jobs get the
	// other CPUs, and the host reports only those.
	ReservedCPUs string `json:"reservedCpus,omitempty"`
	// Warm are shell commands run as the runner user in each golden VM before its snapshot (prefetch dependency
	// stores, toolchains, repositories), so every clone starts with their results.
	Warm []string `json:"warm,omitempty"`
	// MeterSeconds is how often the host sends usage records (architecture 4.10). Default 10; a host shared by teams
	// uses 1, so every VM has one record a second.
	MeterSeconds int `json:"meterSeconds,omitempty"`
	// MeterFile, when set, also appends every usage record to this file as one JSON line, with or without a
	// controller (a standalone host's benchmarks read it: bench/always-on).
	MeterFile string `json:"meterFile,omitempty"`
	// FreePageReporting boots every golden, the sizes' and the sandbox templates', with a balloon that reports freed
	// memory, so a sandbox whose guest drops its file cache before a pause hands that memory back to the host. Default:
	// on for a host with the sandbox API, off for a runner-only host.
	FreePageReporting *bool `json:"freePageReporting,omitempty"`
	// FanoutMax is how many ways a step may fan its job out (engine/mux/SPEC.md section 5.6): default 16, -1 turns
	// fan-out off. FanoutTeams overrides it per team. A host shared by teams never fans out.
	FanoutMax   int            `json:"fanoutMax,omitempty"`
	FanoutTeams map[string]int `json:"fanoutTeams,omitempty"`
}

// TemplateSpec is one sandbox template: a root filesystem booted with a size's vCPUs and memory. Rootfs is a local
// path today. A signed store image comes later as "image": {"name", "manifest": <BLAKE3 of its manifest.json>}, and
// excludes rootfs, since a store image carries its own disk and memory.
type TemplateSpec struct {
	Size   string `json:"size"`
	Rootfs string `json:"rootfs"`
	// VCPUs and MemMiB, when set, replace the size's: the template boots its golden, and runs every sandbox, at them.
	// Two templates may name one root filesystem at different shapes (the default image at a smaller memory, say): each
	// is a template of its own, with its own golden, ready clones and stored checkpoints.
	VCPUs  int `json:"vcpus,omitempty"`
	MemMiB int `json:"memMiB,omitempty"`
	// Init is the first process when the image has no init of its own (default /sbin/odr-init, which mounts the
	// basics and runs the guest agent).
	Init string `json:"init,omitempty"`
	// Warm are commands run in the golden before its snapshot, so their pages are in every clone's memory and in the
	// recorded working set (the default template runs Node and Python once). A failing command fails the golden.
	Warm []string `json:"warm,omitempty"`
	// WorkingSet are the commands a clone runs while the template's working set is recorded for pre-population (the
	// engine's patched VMM): a template's real first commands (`node -v`) put their pages in the list. Default: three
	// empty commands.
	WorkingSet []string `json:"workingSet,omitempty"`
}

// checkTemplates refuses a template on an unknown size, one named like a size, or one with no root filesystem.
func checkTemplates(c ServeConfig) error {
	for name, t := range c.Templates {
		if !templateName.MatchString(name) {
			return fmt.Errorf("template %q: names are 1-64 of a-z, 0-9 and -", name)
		}
		if _, ok := c.Sizes[name]; ok {
			return fmt.Errorf("template %q: a size has that name", name)
		}
		if _, ok := c.Sizes[t.Size]; !ok {
			return fmt.Errorf("template %q: unknown size %q", name, t.Size)
		}
		if t.Rootfs == "" {
			return fmt.Errorf("template %q: no rootfs", name)
		}
		if t.VCPUs != 0 && (t.VCPUs < 1 || t.VCPUs > 32) {
			return fmt.Errorf("template %q: vcpus must be 1-32", name)
		}
		if t.MemMiB != 0 && (t.MemMiB < 512 || t.MemMiB > 262144 || t.MemMiB%256 != 0) {
			return fmt.Errorf("template %q: memMiB must be 512 or more, in steps of 256", name)
		}
	}
	return nil
}

// templateSize is the vCPUs and memory template tp boots and runs at: its size's, with its own vcpus and memMiB over
// them.
func templateSize(c ServeConfig, tp TemplateSpec) control.SizeSpec {
	s := c.Sizes[tp.Size]
	if tp.VCPUs > 0 {
		s.VCPUs = tp.VCPUs
	}
	if tp.MemMiB > 0 {
		s.MemMiB = tp.MemMiB
	}
	return s
}

var templateName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// buildTemplates makes each template's golden. A template whose root filesystem is missing (the bootstrap could not
// download it) or whose golden fails is left out: it is removed from templates, so the host neither reports nor serves
// it (a create for it is refused as an unknown template), and an error names it and the path it tried. The host starts
// with the rest: one missing template must not take the host, and the CI pools on it, down.
func buildTemplates(templates map[string]TemplateSpec, build func(name string, tp TemplateSpec) (*vm.Golden, error)) map[string]*vm.Golden {
	names := make([]string, 0, len(templates))
	for name := range templates {
		names = append(names, name)
	}
	sort.Strings(names)
	out := map[string]*vm.Golden{}
	for _, name := range names {
		tp := templates[name]
		if _, err := os.Stat(tp.Rootfs); err != nil {
			log.Printf("error: template %s: its root filesystem %s is missing (%v); the host starts without it", name, tp.Rootfs, err)
			delete(templates, name)
			continue
		}
		g, err := build(name, tp)
		if err != nil {
			log.Printf("error: template %s: its golden from %s failed (%v); the host starts without it", name, tp.Rootfs, err)
			delete(templates, name)
			continue
		}
		out[name] = g
	}
	return out
}

// jobDiskSizes is what each runner pool size's job VM owes on the shared disk while it runs (issue 585): on a jailed
// host its jail disk quota (golden footprint + pool.DiskHeadroomBytes); on an unjailed host its golden rootfs size,
// rounded up to a MiB. An unreadable golden falls back to 64 GiB and logs an error.
func jobDiskSizes(goldens map[string]*vm.Golden, jailed bool) map[string]int {
	out := make(map[string]int, len(goldens))
	for name, g := range goldens {
		if jailed {
			most, _, err := g.Footprint()
			if err != nil {
				log.Printf("error: job disk: the %s golden's footprint is unreadable (%v); counted at 64 GiB", name, err)
				out[name] = 64 << 10
				continue
			}
			quota := most + pool.DiskHeadroomBytes
			out[name] = int((quota + 1<<20 - 1) >> 20)
			continue
		}
		st, err := os.Stat(g.RootfsPath())
		if err != nil {
			log.Printf("error: job disk: the %s golden's disk is unreadable (%v); counted at 64 GiB", name, err)
			out[name] = 64 << 10
			continue
		}
		out[name] = int((st.Size() + 1<<20 - 1) >> 20)
	}
	return out
}

// goldenDiskMiB is each golden's disk at its apparent size, the most a guest can write there, rounded up to a MiB: what
// the disk guard charges a running sandbox for it (sandboxDiskCharge). A disk that cannot be read counts 64 GiB, more
// than any image the bootstrap builds.
func goldenDiskMiB(goldens map[string]*vm.Golden) map[string]int {
	out := map[string]int{}
	for name, g := range goldens {
		st, err := os.Stat(g.RootfsPath())
		if err != nil {
			log.Printf("error: sandbox disk: the %s golden's disk is unreadable (%v); counted at 64 GiB", name, err)
			out[name] = 64 << 10
			continue
		}
		out[name] = int((st.Size() + 1<<20 - 1) >> 20)
	}
	return out
}

// sandboxDiskCharge is what the disk guard charges a running sandbox of each template for its disk: its apparent size,
// and on an unjailed host twice that for a checkpointable template, since a checkpoint pins every block the disk holds
// and the guest may then write each one again. Fixed when the VM starts, released when it ends. A jailed VM's quota
// holds its checkpoints' room (sbx sharedDisk), so its charge stays its disk once.
func sandboxDiskCharge(diskMiB map[string]int, checkpointable map[string]bool, jailed bool) map[string]int {
	out := make(map[string]int, len(diskMiB))
	for name, mib := range diskMiB {
		if !jailed && checkpointable[name] {
			mib *= 2
		}
		out[name] = mib
	}
	return out
}

// templateGoldenOptions is how template name's golden is made (its network slot aside). A template's sandboxes need its
// data-plane agent, which reports them idle: a golden whose agent never opens its port fails, and buildTemplates leaves
// the template out, as it does one the bootstrap could not fetch (issue 510).
func templateGoldenOptions(c ServeConfig, name string, tp TemplateSpec) vm.GoldenOptions {
	s := templateSize(c, tp)
	init := tp.Init
	if init == "" {
		init = "/sbin/odr-init"
	}
	var volSlots int
	if c.SandboxAPI != nil && c.SandboxAPI.VolumeAttachmentCap > 0 {
		volSlots = jail.MaxVolumeSlots
	}
	return vm.GoldenOptions{
		Kernel: c.Kernel, BaseRootfs: tp.Rootfs, Dir: fmt.Sprintf("%s/golden/template-%s", c.Work, name),
		VCPUs: s.VCPUs, MemMiB: s.MemMiB, Timeout: 3 * time.Minute, Init: init,
		Warm: tp.Warm, WorkingSet: templateWorkingSet(tp), FreePageReporting: freePageReporting(c),
		AgentPort: guestmux.Port, RootfsTargetBytes: rootfsTargetBytes(c.SandboxAPI, c.Shared || c.Trusted != nil),
		VolumeSlots: volSlots,
	}
}

// templateNames lists the templates in order, for hello.
func templateNames(c ServeConfig) []string {
	out := make([]string, 0, len(c.Templates))
	for name := range c.Templates {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// SandboxAPIConfig configures the host's sandbox API.
type SandboxAPIConfig struct {
	// Listen is the API's address, for example ":7070".
	Listen string `json:"listen"`
	// PublicKey is the control plane's Ed25519 public key (base64url), which signs every sandbox token; the controller
	// writes it into the launch config and may send a new one over the host's WebSocket ("sandbox-key").
	PublicKey string `json:"publicKey,omitempty"`
	// PublicKeyFile holds a key for standalone hosts only (benchmarks, development); a host with a controller refuses
	// it, so production accepts only the control plane's key.
	PublicKeyFile string `json:"publicKeyFile,omitempty"`
	// Ready is how many ready clones to keep per template; Max caps sandboxes and ready clones together. Max 0 (the
	// default) sizes it from the host's memory (autoMax), so the memory guard, which counts a paused sandbox at what it
	// holds, decides admission; a number is a limit on top of it.
	Ready map[string]int `json:"ready,omitempty"`
	Max   int            `json:"max"`
	// VolumeAttachmentCap enables microVM-native persistent EBS volumes on this host with up to this many attached
	// EBS volumes (derived from Nitro attachment limits minus reserved host disks; 0 disables volume placement).
	VolumeAttachmentCap int `json:"volumeAttachmentCap,omitempty"`
	// WarmCommand runs in each ready clone before it is paused, so the tools a first command uses are mapped
	// already (default "true"). Put the same tools in Warm so the template's snapshot holds them in its page cache.
	WarmCommand string `json:"warmCommand,omitempty"`
	// WakeCPUOvercommit is how many times the host's sandbox vCPU cap a wake of a local sandbox may take vCPUs up to,
	// creates keeping the cap (issue 746; default 2, 1 none): a sandbox that exists shares the CPU rather than fail.
	WakeCPUOvercommit float64 `json:"wakeCpuOvercommit,omitempty"`
	// EnforceActiveVCPUs gates new sandbox starts (create, ready-clone claim, refill, template boot) so measured
	// active vCPUs stay within the host's physical cores. Nil defaults to true; false disables the guard (benchmarks).
	EnforceActiveVCPUs *bool `json:"enforceActiveVcpus,omitempty"`
	// MemOvercommit multiplies the sandbox memory admission ceiling on sandbox-only hosts (SandboxOnly: true), where
	// free page reporting, PSI memory pressure relief and warm-to-local NVMe eviction reclaim unused guest pages while
	// keeping KSM strictly off and enforcing a hard physical MemAvailable guard before admitting new creates. Ignored
	// on hosts that also serve CI runner VMs. 0 or 1 means no overcommit; allowed range is 1 to 4.
	MemOvercommit float64 `json:"memOvercommit,omitempty"`
	// VMMsAhead keeps VMMs started ahead of requests in free network slots, each with its VM and vCPUs made (the
	// engine's VMM change 5), so a create skips the VMM's start and the vCPUs' creation. Default: on bare metal, for the
	// vCPUs of the size a plain create gets, as many as Max leaves beside the ready clones (at most 100); off on a nested
	// host, where it is not measured yet. {"max": 0} turns it off.
	VMMsAhead *VMMsAhead `json:"vmmsAhead,omitempty"`
	// FreshPrepopulate overrides whether a create a request waits on pre-populates the image's working set (default:
	// only on a nested host).
	FreshPrepopulate *bool `json:"freshPrepopulate,omitempty"`
	// IdleSeconds is how long a template sandbox stays active after its last call before it pauses itself and goes
	// warm. Unset or 0: never; a sandbox runs until its timeout or an explicit pause (design audit #1, Dec 15 2026).
	// A positive value opts every sandbox on the host in; a create's own idleSeconds still opts one in.
	// LocalAfterSeconds is how long it stays warm before it goes local (default 30; 0 never).
	// LocalAfterHeadroomSeconds is how long a paused or warm sandbox stays in RAM while the host has comfortable memory
	// and slot headroom (default 600; 0 disables extension and always uses LocalAfterSeconds).
	// MemoryReserveMiB is the free memory below which warm and paused sandboxes go local at once (default 2048, at
	// least sbx.MinMemoryReserveMiB, which covers the host link's body budget).
	IdleSeconds               *int `json:"idleSeconds,omitempty"`
	LocalAfterSeconds         *int `json:"localAfterSeconds,omitempty"`
	LocalAfterHeadroomSeconds *int `json:"localAfterHeadroomSeconds,omitempty"`
	// PausedRoomMinutes is how long after its pause a sandbox paused through the API keeps its room on this host once
	// it is local and the store holds it as it is; past it, creates may take that room, and its resume moves to
	// another host from the store when this one has none (default 10; issue 1352).
	PausedRoomMinutes *int `json:"pausedRoomMinutes,omitempty"`
	// PausedEvict configures watermark-driven LRU eviction of stored-current paused sandboxes from local NVMe.
	// Nil keeps eviction off (preserves pre-feature controller/host compatibility during rollout).
	PausedEvict      *PausedEvictConfig `json:"pausedEvict,omitempty"`
	MemoryReserveMiB int                `json:"memoryReserveMiB,omitempty"`
	// MemoryCapMiB is the memory the host's sandboxes may come to own, each counted at its size's full memory
	// (default: the host's memory less memoryReserveMiB). A host that also runs runner pools sets it to its share.
	MemoryCapMiB int `json:"memoryCapMiB,omitempty"`
	// DiskReserveMiB is the space on the sandbox work disk no checkpoint takes, left for the running sandboxes' disk
	// writes: a create is refused (disk_full) when the disk, less this and what every VM owes, cannot hold one more
	// (default sbx.DefaultDiskReserveMiB; negative: none).
	DiskReserveMiB int `json:"diskReserveMiB,omitempty"`
	// KeptPerDomainMiB overrides the per-team kept-checkpoint disk quota (vm.SharedConfig.KeptPerDomain) on jailed
	// hosts, in MiB. Unset (0) scales KeptPerDomain to 25% of the work filesystem (clamped to [32 GiB, 256 GiB], never
	// exceeding filesystem size).
	KeptPerDomainMiB int `json:"keptPerDomainMiB,omitempty"`
	// RootfsTargetGiB optionally expands sandbox template ext4 images offline to at least this guaranteed size before
	// golden boot on jailed hosts, in GiB. Unset (0) disables expansion (default off so mixed fleets and rollbacks stay
	// compatible with each template's own size). Note: enabling this is one-way for any sandbox checkpointed while it is
	// on — its stored disk keeps the expanded size D, so rolling back to an older host without rawBytes support or to a
	// host whose disk budget cannot reserve 2*D+3*M+2 GiB will refuse waking those checkpoints.
	RootfsTargetGiB int `json:"rootfsTargetGiB,omitempty"`
	// DebugRoutes serves POST /v1/sandboxes/{id}/checkpoint for tests; never on a production host.
	DebugRoutes bool `json:"debugRoutes,omitempty"`
	// AllowSizeTemplates lets a create name one of the host's sizes, whose golden boots the runner's root file system
	// without the data-plane agent: such a sandbox never reports itself idle, so it never pauses and is billed for
	// every second. For the engine's benchmarks only; never on a production host (issue 510).
	AllowSizeTemplates bool `json:"allowSizeTemplates,omitempty"`
	// Stored configures S3-backed stored checkpoints sealed under per-epoch sandbox keys (issue 70, issue 602).
	// Nil keeps checkpoints local-only (unencrypted local disk, preserving 78 ms local wake).
	Stored *StoredConfig `json:"stored,omitempty"`
	// JailedCheckpoints controls whether templates on a jailed host (shared or trusted) enable dirty-page tracking and
	// local checkpoints via SharedHost's per-domain checkpoint path (issue 456). Nil defaults to true; false leaves
	// jailed sandboxes warm-only.
	JailedCheckpoints *bool `json:"jailedCheckpoints,omitempty"`
	// ReadyTeams lists the sandbox teams (names as the controller gives them, numeric account ids among them) for which
	// a jailed host keeps isolated per-team ready clones. When empty on a trusted host, defaults to trusted.accounts;
	// when empty on a shared host, no speculative ready clones are kept.
	ReadyTeams []string `json:"readyTeams,omitempty"`
	// WarmReadyPortsTeams lists the teams whose team-template ready clones have their listening servers asked for "/"
	// before they are paused (sbx.Options.WarmReadyPortsTeams); the controller writes it (SANDBOX_HOST_WARM_PORT_TEAMS).
	// ODR_READY_WARM_PORTS=0 on the host turns it off whatever it lists.
	WarmReadyPortsTeams []string `json:"warmReadyPortsTeams,omitempty"`
	// ReadyRecent, on a jailed host, keeps this many ready clones of a template for each team that created a sandbox
	// of it in the last readyRecentSeconds (default 600), for at most readyRecentTeams teams at once (default 32), each
	// in the team's own trust domain. Default 1 on a shared host and 0 elsewhere; 0 turns it off.
	ReadyRecent             *int `json:"readyRecent,omitempty"`
	ReadyRecentSeconds      int  `json:"readyRecentSeconds,omitempty"`
	ReadyRecentTeams        int  `json:"readyRecentTeams,omitempty"`
	ReadyRecentBurst        *int `json:"readyRecentBurst,omitempty"`
	ReadyRecentBurstSeconds int  `json:"readyRecentBurstSeconds,omitempty"`
	// SandboxOnly says the controller sends this host no CI job (a fleet that serves only sandboxes): the host budget
	// keeps no CI floor, so sandboxes may take the whole cap.
	SandboxOnly bool `json:"sandboxOnly,omitempty"`
	// CIFloorPct and SandboxFloorPct optionally override the mixed-host capacity floor percentages (defaults 60/25).
	// A sandbox-primary mixed host sets ciFloorPct=0 and sandboxFloorPct>=50 so sandboxes keep 100% of idle capacity
	// and guaranteed headroom while CI borrows only spare capacity above the sandbox floor.
	CIFloorPct      *int `json:"ciFloorPct,omitempty"`
	SandboxFloorPct *int `json:"sandboxFloorPct,omitempty"`
	// CIMaxVMs caps concurrent CI runner VMs on a mixed host (0: unlimited).
	CIMaxVMs int `json:"ciMaxVms,omitempty"`
	// CIReserveVCPUs, CIReserveMemMiB and CIReserveDiskMiB hold back minimum free headroom for burst sandbox creates
	// whenever CI admits a VM, even when sandboxes are already using >= sandboxFloorPct.
	CIReserveVCPUs   int `json:"ciReserveVcpus,omitempty"`
	CIReserveMemMiB  int `json:"ciReserveMemMiB,omitempty"`
	CIReserveDiskMiB int `json:"ciReserveDiskMiB,omitempty"`
	// TeamTemplates lets carried creates name a team's own template (POST /v1/templates): the host fetches its root
	// filesystem, installs the guest agents in it and boots its golden in the team's trust domain. Absent: off.
	TeamTemplates *TeamTemplatesSpec `json:"teamTemplates,omitempty"`
	Shapes        *SandboxShapesSpec `json:"shapes,omitempty"`
}

// SandboxShapesSpec caps the shapes and number of lazy goldens kept by the host.
type SandboxShapesSpec struct {
	control.ShapeLimits
	MaxGoldens        int `json:"maxGoldens,omitempty"`
	MaxGoldensPerTeam int `json:"maxGoldensPerTeam,omitempty"`
}

// PausedEvictConfig configures local NVMe LRU eviction of stored-current paused sandboxes.
type PausedEvictConfig struct {
	Disabled            bool `json:"disabled,omitempty"`
	HotHours            int  `json:"hotHours,omitempty"`
	MaxHours            int  `json:"maxHours,omitempty"`
	HotSeconds          int  `json:"hotSeconds,omitempty"`
	MaxSeconds          int  `json:"maxSeconds,omitempty"`
	MaxWindowPercent    int  `json:"maxWindowPercent,omitempty"`
	HighPercent         int  `json:"highPercent,omitempty"`
	LowPercent          int  `json:"lowPercent,omitempty"`
	EmergencyPercent    int  `json:"emergencyPercent,omitempty"`
	EmergencyLowPercent int  `json:"emergencyLowPercent,omitempty"`
	MaxPerTick          int  `json:"maxPerTick,omitempty"`
}

// TeamTemplatesSpec configures team templates on a host. Every field has a default.
type TeamTemplatesSpec struct {
	// Size is the host size each team template's sandboxes get (default: the "default" template's, else the smallest).
	Size string `json:"size,omitempty"`
	// Agents maps a path in the template to the host file installed there (default: odr-guest and blink-guest from
	// /srv, where the bootstrap puts them).
	Agents map[string]string `json:"agents,omitempty"`
	// WaitSeconds is how long a create waits for a template being prepared before it answers template_preparing (20).
	WaitSeconds int `json:"waitSeconds,omitempty"`
	// MaxTemplates is how many team templates the host keeps on disk for its life (16); past it, a create naming
	// another answers template_capacity and goes to another host or to machines.
	MaxTemplates int `json:"maxTemplates,omitempty"`
	// MaxTemplatesPerTeam is how many of them one team may hold (4), so one team never takes every place.
	MaxTemplatesPerTeam int `json:"maxTemplatesPerTeam,omitempty"`
	// AllowDirect lets a create with the host's own tokens say where a team template is, not only the controller: for a
	// standalone host its owner tests with, since such a token then makes the host fetch a URL of its choosing.
	AllowDirect bool `json:"allowDirect,omitempty"`
}

// GoldenImage is the result of host-bootstrap.sh's check of the pool's root file system.
type GoldenImage struct {
	Image    string `json:"image"`
	Sha256   string `json:"sha256,omitempty"`
	Verified bool   `json:"verified"`
	Problem  string `json:"problem,omitempty"`
}

// ReleaseCheck is host-bootstrap.sh's record of the image release's files: the image and every file it refused.
type ReleaseCheck struct {
	Image    string                   `json:"image"`
	Problems []control.ReleaseProblem `json:"problems,omitempty"`
	// Degraded says why a denied file counted as not published (the host role cannot list the bucket).
	Degraded string `json:"degraded,omitempty"`
}

func releaseDegradedOf(c ServeConfig) string {
	if c.Release == nil {
		return ""
	}
	return c.Release.Degraded
}

func releaseImageOf(c ServeConfig) string {
	if c.Release == nil {
		return ""
	}
	return c.Release.Image
}

func releaseProblemsOf(c ServeConfig) []control.ReleaseProblem {
	if c.Release == nil {
		return nil
	}
	return c.Release.Problems
}

// servesPool reports whether the host may boot size goldens: always, unless the pool's root file system failed its
// check at boot.
func servesPool(c ServeConfig) bool {
	return c.GoldenImage == nil || c.GoldenImage.Verified
}

// VMMsAhead is how many VMMs a host keeps started ahead, and for clones of how many vCPUs.
type VMMsAhead struct {
	VCPUs int `json:"vcpus"`
	Max   int `json:"max"`
}

const version = "0.1.0"

// readServeConfig reads the daemon's configuration, with its defaults.
func readServeConfig(path string) (ServeConfig, error) {
	var c ServeConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if c.Work == "" {
		c.Work = "/srv"
	}
	return c, nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	path := fs.String("config", "/etc/odr/hostd.json", "configuration file")
	_ = fs.Parse(args)
	// The first thing a start does, before its configuration is read and before anything that can fail: a disk cap a
	// stopped daemon left raised for a checkpoint or a wake is the guest's again (a no-op on a host with no VM cgroups).
	// A VM whose cap cannot be reset is ended there and then (jail.ResetVMCaps), and the start goes on.
	if n, err := resetCaps(); err != nil {
		log.Printf("level=error event=disk_cap_not_reset err=%q: the start goes on", err)
	} else if n > 0 {
		log.Printf("reset the disk cap of %d VMs a previous daemon left", n)
	}
	c, err := readServeConfig(*path)
	if err != nil {
		return err
	}
	if c.SandboxAPI != nil {
		// One daemon per sandbox root, taken before anything shared (network slots, VMMs started ahead) is set up: a
		// second one would see the first's wakes and moves as crashes (issue 418).
		release, err := quarantine.Lock(quarantineRoots(c)[0])
		if err != nil {
			return err
		}
		defer release()
	}
	if err := checkTemplates(c); err != nil {
		return fmt.Errorf("%s: %w", *path, err)
	}
	if c.SandboxAPI != nil {
		if err := checkSandboxShapes(c.SandboxAPI.Shapes); err != nil {
			return fmt.Errorf("%s: %w", *path, err)
		}
		if err := checkSandboxMemOvercommit(c.SandboxAPI); err != nil {
			return fmt.Errorf("%s: %w", *path, err)
		}
		if err := checkMixedCIBudget(c.SandboxAPI); err != nil {
			return fmt.Errorf("%s: %w", *path, err)
		}
		if c.SandboxAPI.KeptPerDomainMiB < 0 {
			return fmt.Errorf("%s: sandboxApi.keptPerDomainMiB must be >= 0", *path)
		}
		if c.SandboxAPI.RootfsTargetGiB < 0 || c.SandboxAPI.RootfsTargetGiB > int(vm.MaxRootfsTargetBytes>>30) {
			return fmt.Errorf("%s: sandboxApi.rootfsTargetGiB must be in [0, %d]", *path, vm.MaxRootfsTargetBytes>>30)
		}
	}
	if err := checkControllerURL(c.ControllerURL, os.Getenv(allowHTTPControllerEnv) == "1"); err != nil {
		return fmt.Errorf("%s: %w", *path, err)
	}
	if c.Trusted != nil {
		if err := c.Trusted.check(); err != nil {
			return fmt.Errorf("%s: trusted: %w", *path, err)
		}
		// Our accounts' VMs are admitted on measured free disk and could grow into space customers reserved: a host
		// runs our accounts or customers, not both, until admission covers a mixed host.
		if c.Shared {
			return fmt.Errorf("%s: a host is either shared by customers or trusted for our accounts, not both", *path)
		}
	}
	jailed := c.Shared || c.Trusted != nil
	if jailed {
		// The jails' kept checkpoints have their own quarantine: an operator's restore there waits for this daemon too.
		if err := os.MkdirAll(jailedLocalRoot(c), 0o700); err != nil {
			return err
		}
		release, err := quarantine.Lock(jailedLocalRoot(c))
		if err != nil {
			return err
		}
		defer release()
	}
	if !jailed && c.ReservedCPUs != "" {
		// Only a jailed host places VMs by cgroup and keeps CPUs free of them; elsewhere the setting would hold CPUs
		// back from the capacity it reports and give nothing for them.
		log.Printf("reservedCpus %q ignored: only a jailed host (shared or trusted) reserves CPUs", c.ReservedCPUs)
		c.ReservedCPUs = ""
	}
	if jailed {
		res, err := jail.ResolveReservedCPUs(c.ReservedCPUs)
		if err != nil {
			return fmt.Errorf("%s: reservedCpus: %w", *path, err)
		}
		c.ReservedCPUs = res
		// Every VM is admitted at its full memory: one team's VM never waits on another's pages.
		if c.MemOvercommit > 1 {
			log.Printf("shared host: memory overcommit %.2f ignored; VMs are admitted at full size", c.MemOvercommit)
			c.MemOvercommit = 1
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The kernel takes every VM before the daemon on both CI-only and sandbox hosts (fc.StartCmd sets each VMM to 1000).
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte(strconv.Itoa(sbx.OOMDaemon)), 0)

	if err := setupNet(); err != nil {
		return err
	}
	cpus, mem := hostCapacity()
	capCPU, capMem, err := jobCapacity(c, cpus, mem)
	if err != nil {
		return fmt.Errorf("%s: %w", *path, err)
	}
	maxVMs := 0
	for _, s := range c.Sizes {
		if n := min(capCPU/max(1, s.VCPUs), capMem/max(1, s.MemMiB)); n > maxVMs {
			maxVMs = n
		}
	}
	// Slot 0 is for golden boots; clones use 1..maxVMs. On a shared host these are indices only: each VM gets its
	// own slot in its team's namespace when it starts (pool.SharedIsolation).
	slots := make([]*netslot.Slot, 0, maxVMs)
	for i := 1; i <= maxVMs; i++ {
		if jailed {
			slots = append(slots, &netslot.Slot{Index: i})
			continue
		}
		s, err := netslot.Create(i)
		if err != nil {
			return err
		}
		slots = append(slots, s)
	}
	gslot, err := netslot.Create(0)
	if err != nil {
		return err
	}
	// Fan-out inside a job (engine/mux/SPEC.md section 5.6) is decided before the goldens boot: only where it is on do
	// job VMs get the kernel argument that starts the guest's fan-out agent, so elsewhere nothing listens on its port.
	// It runs on unjailed hosts and on bare-metal trusted jailed hosts (each child inside its parent's trust domain).
	// Shared untrusted customer hosts (and trusted nested hosts) stay off; it also requires engine/vmm patch 0005 so a
	// snapshot keeps the running job VM's vsock event stream open.
	nested := vm.HostIsNested()
	fanVMM := vm.VMMFeatures("firecracker")[vm.FeatureVsockResetOnRestore]
	fanOn, fanWhy := fanoutEnabled(c, fanVMM, nested)
	if !fanOn && fanWhy != "" {
		log.Printf("fan-out off: %s", fanWhy)
	}
	var jobArgs []string
	if fanOn {
		jobArgs = []string{vm.FanoutArg}
	}
	goldens := map[string]*vm.Golden{}
	var gmu sync.Mutex
	var gwg sync.WaitGroup
	var gerr error
	t0 := time.Now()
	if !servesPool(c) {
		log.Printf("pool refused: the root file system from image %q failed its check (%s); serving no pool sizes",
			c.GoldenImage.Image, c.GoldenImage.Problem)
	}
	for name, s := range c.Sizes {
		if !servesPool(c) {
			break
		}
		name, s := name, s
		gwg.Add(1)
		go func() {
			defer gwg.Done()
			g, t, err := vm.MakeGolden(ctx, vm.GoldenOptions{
				Kernel: c.Kernel, BaseRootfs: c.Rootfs, Dir: fmt.Sprintf("%s/golden/%s", c.Work, name),
				VCPUs: s.VCPUs, MemMiB: s.MemMiB, Slot: gslot, Timeout: 3 * time.Minute, Warm: c.Warm,
				WorkingSet: runnerWorkingSetCommands, FreePageReporting: freePageReporting(c), Args: jobArgs,
			})
			gmu.Lock()
			defer gmu.Unlock()
			if err != nil {
				gerr = fmt.Errorf("golden %s: %w", name, err)
				return
			}
			printTimings("golden "+name, t)
			goldens[name] = g
		}()
		// Golden boots share slot 0, so they run one at a time.
		gwg.Wait()
	}
	if gerr != nil {
		return gerr
	}
	// Template goldens serve sandboxes only, so the runner pool never sees them.
	sandboxGoldens := map[string]*vm.Golden{}
	for name, g := range goldens {
		sandboxGoldens[name] = g
	}
	if c.SandboxAPI != nil {
		built := buildTemplates(c.Templates, func(name string, tp TemplateSpec) (*vm.Golden, error) {
			o := templateGoldenOptions(c, name, tp)
			o.Slot = gslot
			g, t, err := vm.MakeGolden(ctx, o)
			if err == nil {
				printTimings("template "+name, t)
			}
			return g, err
		})
		for name, g := range built {
			sandboxGoldens[name] = g
		}
	}
	versions := templateVersions(c)
	gslot.Destroy()
	log.Printf("goldens ready in %.1fs; capacity %d vCPUs, %d MiB, %d slots", time.Since(t0).Seconds(), capCPU, capMem, len(slots))
	if spares := spareDisks(c.SpareDisks, vm.HostIsNested()); spares > 0 {
		for name, g := range sandboxGoldens {
			s, err := vm.NewDiskStock(ctx, g.RootfsPath(), fmt.Sprintf("%s/spare-disks/%s", c.Work, name), spares)
			if err != nil {
				return fmt.Errorf("spare disks for %s: %w", name, err)
			}
			g.Disks = s
		}
	}
	var shared *pool.SharedIsolation
	if jailed {
		// This reloads the network domains; the host owner's domain held only the golden boots' slot, gone now.
		if shared, err = sharedIsolation(c); err != nil {
			return fmt.Errorf("shared host: %w", err)
		}
		defer shared.Host.Close()
		if c.ReservedCPUs != "" {
			log.Printf("jailed host: no VM runs on CPUs %s, kept free for the daemon; %d vCPUs for jobs", c.ReservedCPUs, capCPU)
		}
	}

	meta := instanceMetadata()
	bootID := randomHex(8)
	// keepAliveSince is when the daemon last moved the boot-time power-off away (KeepAliveMinutes); restoredDrain says
	// a drain from before a daemon restart is in force; poweringOff stops the keep-alive once the host powers off.
	var keepAliveSince time.Time
	var restoredDrain bool
	var poweringOff atomic.Bool
	var sandboxes *sbx.Manager
	// sbxStopped closes once the sandbox manager's planned stop is done; the daemon waits for it before it exits.
	var sbxStopped <-chan struct{}
	// restarting says, once, at the stop, whether the operator marked it a restart (sudo odr-hostd restart): only
	// then does the stop keep answering 503 host_stopping with Retry-After; otherwise the host is going away.
	hostlink.ClearRestartMark(hostlink.RestartMarker)
	restarting := sync.OnceValue(func() bool { return hostlink.RestartMarked(hostlink.RestartMarker, time.Now()) })
	waitSandboxes := func() {
		if sbxStopped != nil {
			<-sbxStopped
		}
	}
	var tokens *sbx.Verifier
	var api http.Handler
	// With a controller the sandbox API serves TLS with a certificate the controller signs for this host's own key;
	// it listens once the first certificate arrives. A standalone host serves plain HTTP (benchmarks, development).
	var hostTLS *sbx.HostTLS
	tlsReady := make(chan struct{})
	var tlsOnce sync.Once
	apiURL := ""
	var hostBudget *capacity.Budget
	if a := c.SandboxAPI; a != nil {
		var heldMem func() int
		if shared != nil {
			heldMem = shared.Host.FencedMemMiB
		}
		hostBudget = newHostBudget(c, a, capCPU, capMem, memTotalMiB(), sbx.MemoryReserveMiB(a.MemoryReserveMiB),
			nestedVMLimit(), jailed, sbx.DiskFreeOf(c.Work), heldMem)
		if hostBudget != nil {
			bc := hostBudget.Cap()
			ciF, sbxF := hostBudget.Floor(capacity.ClassCI), hostBudget.Floor(capacity.ClassSandbox)
			log.Printf("host budget: cap %d vCPUs / %d MiB (CI floor %d vCPUs / %d MiB / %d MiB disk; sandbox floor %d vCPUs / %d MiB / %d MiB disk)",
				bc.VCPUs, bc.MemMiB, ciF.VCPUs, ciF.MemMiB, ciF.DiskMiB, sbxF.VCPUs, sbxF.MemMiB, sbxF.DiskMiB)
		}
		var err error
		if c.ControllerURL != "" {
			if hostTLS, err = sbx.NewHostTLS(); err != nil {
				return err
			}
		}
		// A host that serves sandboxes takes none until its daemon has moved the boot-time power-off away: otherwise a
		// sandbox could end with the host at its maximum lifetime. One that cannot exits, and is never offered. Only a
		// host with a controller keeps the power-off moving (keepHostAlive), so only it moves it at all.
		if c.KeepAliveMinutes > 0 && c.ControllerURL != "" {
			if err := firstKeepAlive(ctx, c.KeepAliveMinutes, schedulePowerOff, 6, 10*time.Second); err != nil {
				return err
			}
			keepAliveSince = time.Now()
		}
		if sandboxes, tokens, api, sbxStopped, err = serveSandboxes(ctx, c, a, sandboxGoldens, versions, shared, hostBudget, capCPU, capMem, hostTLS, tlsReady, restarting); err != nil {
			return err
		}
		if tokens != nil {
			go func(v *sbx.Verifier) {
				t := time.NewTicker(2 * time.Second)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-t.C:
						v.Reap()
					}
				}
			}(tokens)
		}
		// A drain asked for earlier in this boot holds across a daemon restart: no new sandbox, as before it.
		if c.PowerOffWhenDrained && drainedThisBoot(c.Work) {
			log.Printf("this host was draining before the daemon restarted: it takes no new sandbox")
			sandboxes.CloseNew()
			restoredDrain = true
		}
		if ip := meta["local-ipv4"]; ip != "" {
			_, port, _ := net.SplitHostPort(a.Listen)
			scheme := "http://"
			if hostTLS != nil {
				scheme = "https://"
			}
			apiURL = scheme + net.JoinHostPort(ip, port)
		}
	}
	if c.ControllerURL == "" {
		log.Printf("standalone: no controller; serving the sandbox API only")
		if sandboxes != nil && c.MeterFile != "" {
			startMeter(ctx, c, meterSources{sandboxes}, nil, c.HostID, bootID, meta["instance-type"],
				meta["instance-life-cycle"], capCPU)
		}
		<-ctx.Done()
		waitSandboxes()
		for _, s := range slots {
			s.Destroy()
		}
		return nil
	}
	// The host link: outside clients' calls reach this host's sandbox API through the controller, over a second
	// outbound socket, served by the same handler as the TLS listener (host/internal/hostlink).
	var link *hostlink.Link
	linkDone := make(chan struct{})
	if api != nil {
		// The link says goodbye only for a marked restart: the same one reading of the mark as the stop's.
		link = &hostlink.Link{URL: controllerWS(c.ControllerURL) + "/fast/v1/hosts/" + c.HostID + "/link", Token: c.Token,
			BootID: bootID, Handler: api, Auth: sbx.LinkAuth(tokens),
			Restarting: restarting}
	}
	storedEnabled := sandboxes != nil && c.SandboxAPI != nil && c.SandboxAPI.Stored != nil && c.SandboxAPI.Stored.Bucket != ""
	hello := func() control.Msg {
		return control.Msg{
			Type: "hello", HostID: c.HostID, BootID: bootID, InstanceID: meta["instance-id"], InstanceType: meta["instance-type"],
			Zone: meta["placement/availability-zone"], Market: meta["instance-life-cycle"], Version: version,
			Sizes: helloSizes(c), CapVCPUs: capCPU, CapMemMiB: capMem, APIURL: apiURL, KeySets: apiURL != "",
			TLSKey: tlsKeyOf(hostTLS), Templates: helloTemplates(c), TemplateSizes: helloTemplateSizes(c),
			Arch: hostArch(), TemplateVersions: versions, Jailed: jailed, TeamNames: jailed && sandboxes != nil,
			KeptInventory: sandboxes.KeptInventory(), SandboxOnly: sandboxOnly(c), CIMaxVMs: ciMaxVMs(c), KeepAlive: sandboxes != nil && !keepAliveSince.IsZero(),
			TeamTemplates: sandboxes != nil && sandboxes.TakesTeamTemplates(), TeamTemplateSize: teamTemplateSizeOf(sandboxes),
			TeamTemplateSizeName: teamTemplateSizeNameOf(sandboxes), SandboxShapes: sandboxShapeLimits(sandboxes),
			GoldenImage: goldenImageOf(c), GoldenVerified: goldenVerifiedOf(c), GoldenProblem: goldenProblemOf(c),
			ReleaseImage: releaseImageOf(c), ReleaseProblems: releaseProblemsOf(c), ReleaseDegraded: releaseDegradedOf(c),
			Trusted: c.Trusted.accounts(), Link: link != nil, StoredState: storedEnabled, KeptStored: keptStoredOf(storedEnabled, sandboxes), StoredEmptyBase: storedEnabled, StoredCrossVersion: storedEnabled, StoredTeamTemplates: storedEnabled && sandboxes != nil && sandboxes.TakesTeamTemplates() && jailedCheckpointsAllowed(c, jailed), StoredShaped: storedEnabled && sandboxes != nil && sandboxes.ShapeLimits().VCPUs > 0 && jailedCheckpointsAllowed(c, jailed), KeptMove: keptStoredOf(storedEnabled, sandboxes), StoredPrefetch: storedEnabled, StoredResumePrefetch: storedEnabled, StoredGrants: storedEnabled, StoredScopedReads: storedEnabled && c.SandboxAPI.Stored.useNativeS3(), StoredBases: helloStoredBases(c, storedEnabled), StoredBucket: helloStoredBucket(c, storedEnabled), StoredBucketRegion: helloStoredBucketRegion(c, storedEnabled), StoredReadBuckets: helloStoredReadBuckets(c, storedEnabled), SecretProxy: sandboxes != nil && sandboxes.HasSecretProxy(), CreateOptions: sandboxes != nil, DeleteFencesCreate: sandboxes != nil, NetPolicy: sandboxes != nil && sandboxes.NetPolicy(), NetCidrs: sandboxes != nil && sandboxes.NetPolicy(), NetCidrsBE: sandboxes != nil && sandboxes.NetPolicy(), Prepare: true, SpareKeep: true,
			LocalRoomReserved: sandboxes != nil,
			// Only with the store: a released room's resume moves from it.
			PausedRoomReleases: sandboxes != nil && storedEnabled, PausedRoomMinutes: pausedRoomMinutes(c.SandboxAPI),
			FirstCreate:          sandboxes != nil && sandboxes.TakesTeamTemplates(),
			FirstCreateStartHook: sandboxes != nil && sandboxes.TakesTeamTemplates(),
			PublicReady:          sandboxes != nil && sandboxes.SupportsPublicReady(),
		}
	}
	wsURL := controllerWS(c.ControllerURL) + "/fast/v1/hosts/" + c.HostID + "/ws"
	client := control.NewClient(wsURL, c.Token, hello)
	connected := make(chan struct{})
	var connectOnce sync.Once
	clientCtx, cancelClient := context.WithCancel(context.Background())
	clientDone := make(chan struct{})
	var sto *stored.Stored
	var storeBridge *storedBridge
	var keptSto *keptStore
	var spotFlusher *drainFlusher
	var spotNoticeMu sync.Mutex
	var spotNotice SpotNotice
	var storedWG sync.WaitGroup
	var cancelSto context.CancelFunc
	if storedEnabled {
		if sto, storeBridge, keptSto, err = setupStored(c, c.SandboxAPI.Stored, sandboxes, client.Send); err != nil {
			cancelClient()
			return fmt.Errorf("stored state: %w", err)
		}
	}
	client.OnConnect = func() {
		connectOnce.Do(func() { close(connected) })
		if keptSto != nil {
			// kept-stored reports a disconnect kept back go now (OnConnect runs before the session's reads).
			go keptSto.Connected(clientCtx)
		}
		if sandboxes != nil {
			// Flush any durable .evicted/ notices synchronously before the first state report goes out, so a
			// reconnect or daemon restart never reports an evicted sandbox gone before detaching it.
			flushPendingEvictions(clientCtx, sandboxes, client.Send)
		}
		if sandboxes != nil && sto != nil {
			go resendStoredPaused(clientCtx, sandboxes, sto)
		}
	}
	client.OnDisconnect = func() {
		if storeBridge != nil {
			storeBridge.CancelPending(errors.New("control WebSocket disconnected"))
		}
	}
	if sandboxes != nil {
		// What happens inside the sandboxes (their guests' OOM kills and filling disks, the end of a process the exec API
		// started, a VM the kernel killed) goes to the controller's log, so a server that stopped answering can be told
		// apart from one BlinkVM ended (sandboxevents.go).
		// Events go only on a connection that has said hello: a controller drops what comes before it.
		var helloSaid atomic.Bool
		connect, disconnect := client.OnConnect, client.OnDisconnect
		client.OnConnect = func() {
			helloSaid.Store(true)
			if connect != nil {
				connect()
			}
		}
		client.OnDisconnect = func() {
			helloSaid.Store(false)
			if disconnect != nil {
				disconnect()
			}
		}
		evs := &sandboxEventExporter{send: client.Send, ready: helloSaid.Load}
		sandboxes.OnGuestEvent(evs.add)
		go evs.run(clientCtx)
		go sandboxes.WatchGuests(ctx)
	}
	// Fan-out (decided above): eligible job VMs are loaded checkpointable and watched; the pool lends each fan-out its
	// slots and capacity. On a trusted jailed host, JailedHost launches each child inside the parent's trust domain.
	// When the host also serves the sandbox API on the same work root, every job VM (and fan-out child) is admitted
	// live through the sandbox disk door and released when its VMM is gone (issue 585).
	rt := pool.NewVMRuntime(goldens, c.Work+"/vms", shared)
	var jobAdmit pool.DiskAdmitter
	var jobCanFit func(int) bool
	var jobDisks map[string]int
	if sandboxes != nil {
		jobAdmit = sandboxes.AdmitJob
		jobCanFit = sandboxes.CanAdmitJob
		jobDisks = jobDiskSizes(goldens, jailed)
	}
	var fan pool.Fanout
	if fanOn {
		rt = pool.NewForkableVMRuntime(goldens, c.Work+"/vms", shared)
		var fanHost fanout.Host = &fanout.VMHost{WorkRoot: c.Work + "/vms", AdmitDisk: jobAdmit}
		if shared != nil {
			fanHost = &fanout.JailedHost{Host: shared.Host, Disk: shared.Disk, WorkRoot: c.Work + "/vms"}
		}
		svc := &fanout.Service{Host: fanHost, WorkRoot: c.Work, Nested: nested}
		fan = fanout.PoolFanout{S: svc, Max: fanoutMax(c)}
	}
	mgr := pool.New(pool.Config{
		NoJobs: sandboxOnly(c),
		MaxVMs: ciMaxVMs(c),
		Sizes:  c.Sizes, CapVCPUs: capCPU, CapMemMiB: capMem, IdleGrace: time.Duration(c.IdleGraceSec) * time.Second,
		Shared:     c.Shared,
		Trusted:    c.Trusted.pool(),
		StockSpare: c.StockSpare,
		Fanout:     fan,
		Budget:     hostBudget,
		AdmitDisk:  jobAdmit,
		DiskMiB:    jobDisks,
		CanFitDisk: jobCanFit,
	}, rt, client, slots)
	if hostBudget != nil {
		hostBudget.OnFree(capacity.ClassSandbox, mgr.ReportNow)
	}
	if shared != nil {
		if shared.Disk != nil {
			if c.Shared && c.Trusted == nil {
				mgr.FreeDisk = shared.Disk.Available
			} else {
				mgr.FreeDisk = shared.Disk.Free
			}
			mgr.FitChildren = func(team, size string, want int) int {
				g, ok := goldens[size]
				if !ok || want <= 0 {
					return 0
				}
				most, start, err := g.Footprint()
				if err != nil {
					return 0
				}
				trusted := shared.Host.Trusted(team)
				need := most + pool.DiskHeadroomBytes
				if trusted {
					need = start + pool.DiskHeadroomBytes
				}
				if need <= 0 {
					return want
				}
				return min(want, int(shared.Disk.Room(trusted)/need))
			}
		}
		mgr.HeldMem = shared.Host.FencedMemMiB // a fenced slot's VMM may still hold its memory
		mgr.HeldVMs = shared.Host.FencedVMs    // and counts against ciMaxVms until its slot is clean
		// Rule 6: every new outbound connection, named by the account whose VM made it, goes to the controller.
		exp := &connExporter{owner: shared.Host.Owner, namespaceRunners: sandboxes != nil, send: client.Send, stats: func() control.ConnStats {
			s := netslot.ConnStats()
			return control.ConnStats{Delivered: s.Delivered, DroppedFull: s.DroppedFull, KernelLost: s.KernelLost}
		}}
		events := make(chan connEvent, 4096)
		go func() {
			in := shared.Host.Connections()
			for {
				select {
				case <-ctx.Done():
					return
				case c := <-in:
					events <- connEvent{At: c.Time, Slot: c.Slot, Account: c.Account, VM: c.VM, Ephemeral: c.Ephemeral, Proto: c.Proto, Dst: c.Dst.String(), DPort: c.DPort}
				}
			}
		}()
		go exp.run(ctx, events)
	}
	unitProblem := ""
	if sandboxes != nil || jailed {
		if unitProblem = checkUnit(); unitProblem != "" {
			log.Printf("error: host_unit_stop_settings: %s", unitProblem)
		}
	}
	if sandboxes != nil {
		if c.SandboxAPI != nil && c.SandboxAPI.VolumeAttachmentCap > 0 {
			sandboxes.OnVolumeReleased(func(acks []control.VolumeReleaseAck) {
				for _, ack := range acks {
					ackCopy := ack
					rctx, rcancel := context.WithTimeout(clientCtx, 5*time.Second)
					_ = client.Send(rctx, control.Msg{
						Type:          "volume-released",
						VolumeID:      ack.VolumeID,
						AttachmentGen: ack.AttachmentGen,
						Quarantined:   ack.Quarantined,
						Error:         ack.Error,
						VolumeRelease: &ackCopy,
					})
					rcancel()
				}
				mgr.ReportNow()
			})
		}
		// With a controller, a sandbox runs only while its lease holds (architecture section 4.4).
		sandboxes.EnableLeases()
		mgr.Extra = func(m *control.Msg) {
			st := sandboxes.Stats()
			m.Sandboxes, m.SandboxesArriving = st.Live, st.Arriving
			m.Volumes = sandboxes.VolumesEnabled()
			m.EBSAttachments = sandboxes.VolumeAttachmentReport()
			if sto != nil {
				// A kept checkpoint too large to store is reported kept-unstorable, never as a sandbox.
				var tooLarge []string
				for _, id := range sto.TooLarge() {
					if !sbx.IsKeptID(id) {
						tooLarge = append(tooLarge, id)
					}
				}
				m.StoredTooLarge = tooLarge
			}
			if storeBridge != nil {
				// Reads signed with this host's own role, and whether the role may still read stored state (A128).
				m.StoredRoleReads, m.StoredRoleReadable = storeBridge.roleReads(), storeBridge.roleReadable()
			}
			m.TeamTemplatesReady = m.TeamTemplatesReady[:0]
			for _, t := range sandboxes.ReadyTeamTemplates() {
				m.TeamTemplatesReady = append(m.TeamTemplatesReady, control.ReadyTeamTemplate{Name: t.Name, Team: t.Team,
					Ready: t.Ready, StartHook: t.StartHook})
			}
			m.TeamTemplatesPreparing = m.TeamTemplatesPreparing[:0]
			for _, t := range sandboxes.PreparingTeamTemplates() {
				m.TeamTemplatesPreparing = append(m.TeamTemplatesPreparing, control.ReadyTeamTemplate{Name: t.Name, Team: t.Team})
			}
			m.PublicReady = sandboxes.SupportsPublicReady()
			m.PublicTemplatesReady = m.PublicTemplatesReady[:0]
			for _, t := range sandboxes.ReadyPublicTemplates() {
				m.PublicTemplatesReady = append(m.PublicTemplatesReady, control.ReadyPublicTemplate{Name: t.Name, Ready: t.Ready})
			}
			mem, d := sandboxes.Memory(), sandboxes.Disk()
			m.SandboxMemory = sandboxMemoryReport(mem, d)
			if hostBudget != nil {
				applyReadyHostCapacity(m, sandboxOnly(c), capCPU, capMem, sandboxes.DroppableReadyCapacity())
			}
			if d.Checked || d.Problem != "" {
				m.SandboxDisk = &control.SandboxDisk{FreeMiB: d.FreeMiB, ReserveMiB: d.ReserveMiB, OwedMiB: d.OwedMiB,
					RoomMiB: d.RoomMiB, Refused: d.Refused, MovesHeld: d.MovesHeld, Problem: d.Problem,
					WakesRefused: d.WakesRefused, CannotWake: d.CannotWake, WakesRefusedHour: d.WakesRefusedHour,
					Fault: d.Fault}
			}
			// Checkpoint data a restart set aside: still on the disk, and the deep health lists the host (issue 418).
			items, bytes := quarantine.Totals(quarantineRoots(c)...)
			m.Quarantine = &control.Quarantine{Items: items, Bytes: bytes}
			m.UnitProblem = &unitProblem
			m.KeptInventory = sandboxes.KeptInventory()
			m.SandboxList = m.SandboxList[:0]
			for _, s := range sandboxes.All() {
				cpSec := s.CheckpointSeconds
				r := control.SandboxReport{
					ID: s.ID, Team: s.Owner.Team, Session: s.Owner.Session, Template: s.Template,
					Paused: s.Paused, CreatedMs: s.Created.UnixMilli(), State: s.State, StateReason: s.StateReason,
					CreatedByToken: s.CreatedByToken, ForkedFrom: s.ForkedFrom,
					CheckpointSeconds: &cpSec, AutoRecover: s.AutoRecover, CheckpointRev: s.CheckpointRev, Rev: s.Rev,
					EnvNames: s.EnvNames, SecretNames: s.SecretNames, EnvRev: s.EnvRev,
				}
				if s.PauseOnTimeout {
					r.OnTimeout = "pause"
				}
				r.LifeSeconds = s.LifeSeconds
				if s.Expires != nil {
					r.ExpiresMs = s.Expires.UnixMilli()
				}
				if s.PausedUntil != nil {
					r.PausedUntilMs = s.PausedUntil.UnixMilli()
				}
				if s.PausedAt != nil {
					r.PausedAtMs = s.PausedAt.UnixMilli()
				}
				// Its own VM's shape, which a template resized since does not change (its checkpoints restore only
				// into it); a shaped or team template's size from its name or golden when the sandbox names none.
				if s.Shape.VCPUs > 0 && s.Shape.MemMiB > 0 {
					r.VCPUs, r.MemMiB = s.Shape.VCPUs, s.Shape.MemMiB
				} else if _, _, shaped := sbx.ParseShapedTemplate(s.Template); shaped || sbx.IsTeamTemplateName(s.Template) {
					sz := sandboxes.SizeOf(s.Template)
					r.VCPUs, r.MemMiB = sz.VCPUs, sz.MemMiB
				}
				if s.LastCheckpointAt != nil {
					r.LastCheckpointMs = s.LastCheckpointAt.UnixMilli()
				}
				r.StoredCurrent, r.StoredBucket = storedCurrentIn(sto, s.Info)
				m.SandboxList = append(m.SandboxList, r)
			}
			m.Evicted = m.Evicted[:0]
			for _, ev := range sandboxes.PendingEvictions() {
				m.Evicted = append(m.Evicted, control.EvictedReport{
					ID: ev.ID, Team: ev.Team, Template: ev.Template, Epoch: ev.Epoch,
					Base: ev.Base, Chain: ev.Chain, Bytes: ev.Bytes, Bucket: ev.Bucket,
				})
			}
		}
		// A sandbox created or ended is reported at once, not within 10 seconds: the controller's directory then
		// knows a sandbox created directly in milliseconds, so get(id) from another client never waits for it.
		sandboxes.OnAdded(func(string) { mgr.ReportNow() })
		sandboxes.OnGone(func(string) { mgr.ReportNow() })
		sandboxes.OnReadyChanged(mgr.ReportNow)
		if sto != nil {
			keptEvictCh := make(chan string, 16)
			sendEvict := func(msg control.Msg) error {
				sendCtx, cancel := context.WithTimeout(clientCtx, 5*time.Second)
				defer cancel()
				return client.Send(sendCtx, msg)
			}
			evictForTeam := func(ctx context.Context, team string, maxCount int) int {
				evicted := sandboxes.EvictPausedForTeamCtx(ctx, team, maxCount, func(i sbx.Info) (*sbx.EvictedStoredMeta, bool) {
					return evictStoredMeta(ctx, sto, i)
				})
				for _, ev := range sandboxes.PendingEvictions() {
					if err := sendEvict(evictedControlMsg(ev)); err != nil {
						log.Printf("sandbox %s: eviction notice send failed (will retry): %v", ev.ID, err)
						break
					}
				}
				if len(evicted) > 0 {
					mgr.ReportNow()
				}
				return len(evicted)
			}
			sandboxes.SetKeptEvictor(
				func(team string) {
					select {
					case keptEvictCh <- team:
					default:
					}
				},
				func(ctx context.Context, team string) int {
					return evictForTeam(ctx, team, 4)
				},
			)
			go releasePausedRoomLoop(clientCtx, sandboxes, sto, keptEvictCh, mgr.ReportNow, sendEvict)
		}
	}
	if shared != nil {
		// A VM whose disk cap could not be put back after its wake's window stays in the host's state until it is.
		prev := mgr.Extra
		mgr.Extra = func(m *control.Msg) {
			if prev != nil {
				prev(m)
			}
			m.RaisedPastWindow = shared.Host.RaisedPastWindow()
		}
	}
	// Every runner VM and sandbox is metered: on a shared host each by its own jail cgroup and tap.
	sources := meterSources{mgr}
	if sandboxes != nil {
		sources = append(sources, sandboxes)
	}
	hostMeter := startMeter(ctx, c, sources, controlSend(ctx, client), c.HostID, bootID, meta["instance-type"], meta["instance-life-cycle"], capCPU)
	mgr.VMCPU = vmCPUReader(hostMeter)
	if sandboxes != nil {
		spotFlusher = newDrainFlusher(clientCtx, defaultStoredFlushTimeout, &storedWG, func(fctx context.Context, deadline time.Time) {
			spotNoticeMu.Lock()
			notice := spotNotice
			spotNoticeMu.Unlock()
			flushAndMarkInterrupted(fctx, deadline, notice, sandboxes, sto, client.Send, mgr.ReportNow)
		})
	}
	if c.PowerOffWhenDrained {
		if sandboxes != nil {
			// The host takes no new sandbox from the moment the drain is asked for, not only once its CI jobs and
			// checkpoint flushes are done, so the sandboxes it holds only go down from there.
			mgr.OnDrainStart = sandboxes.CloseNew
		}
		mgr.OnDrained = func() {
			if spotFlusher != nil {
				spotFlusher.Wait()
			}
			// A drained pool says nothing of the host's sandboxes: it powers off only once none is left (their state may
			// be on this disk alone), however the drain was asked for.
			waitNoSandboxes(ctx, sandboxes, 30*time.Second)
			if ctx.Err() != nil {
				return
			}
			// Kept checkpoints whose local copy is the only one: stored before the power-off if they can be, bounded by
			// the flush deadline, and every one left is reported lost.
			drainKept(ctx, sandboxes, sto, keptSto, client.Send)
			log.Printf("drained; powering off")
			poweringOff.Store(true) // the keep-alive stops moving the power-off away
			powerOff(ctx, 30*time.Second)
		}
	}
	// startDrain closes sandbox admission before the drain order is queued (the pool may be busy sending a state
	// report), records the drain for a daemon restart in this boot, then hands the order to the pool.
	startDrain := func(m control.Msg) {
		if c.PowerOffWhenDrained && sandboxes != nil {
			sandboxes.CloseNew()
			markDraining(c.Work)
		}
		if storeBridge != nil {
			go storeBridge.DropResumePrefetches("draining")
		}
		mgr.Deliver(m)
	}
	if restoredDrain {
		go startDrain(control.Msg{Type: "drain", Reason: "draining before the daemon restarted"})
	}
	if c.KeepAliveMinutes > 0 && sandboxes != nil {
		go keepHostAlive(ctx, c.KeepAliveMinutes, client.Connected, poweringOff.Load, schedulePowerOff, time.Minute, keepAliveSince)
	}
	if c.DrainAfterMinutes > 0 {
		go func() {
			// The age counts from the host's boot, so a daemon restart never pushes it back.
			select {
			case <-ctx.Done():
			case <-time.After(time.Duration(c.DrainAfterMinutes)*time.Minute - hostUptime()):
				log.Printf("maximum lifetime of %d minutes reached: draining", c.DrainAfterMinutes)
				startDrain(control.Msg{Type: "drain", Reason: "maximum lifetime"})
			}
		}()
	}
	go func() {
		defer close(clientDone)
		client.Run(clientCtx)
	}()
	if sto != nil {
		var stoCtx context.Context
		stoCtx, cancelSto = context.WithCancel(clientCtx)
		storedWG.Add(1)
		go func() {
			defer storedWG.Done()
			waitForConnect(stoCtx, connected, initialConnectWait)
			if stoCtx.Err() != nil {
				return
			}
			if keptSto != nil {
				keptSto.Resume(stoCtx)
			}
			sto.Run(stoCtx)
		}()
	}
	if link != nil {
		go func() {
			link.Run(ctx)
			close(linkDone)
		}()
		// The stop's first step: the link closes (with its goodbye for a marked restart) before any sandbox moves.
		sandboxes.OnStop(func() {
			select {
			case <-linkDone:
			case <-time.After(3 * time.Second):
				log.Printf("error: the host link did not close within 3 s; the stop goes on")
			}
		})
	}
	var secretPolicyQ *secretPolicyQueue
	if sandboxes != nil {
		secretPolicyQ = startSecretPolicyWorker(ctx, sandboxes)
	}
	var onShutdownReply func(control.Msg)
	if storeBridge != nil {
		onShutdownReply = func(m control.Msg) { storeBridge.HandleReply(m) }
	}
	normalDone, dispatchDone := startControlDispatch(ctx, clientCtx, client.In, func(m control.Msg) {
		switch {
		case m.Type == "link-offer" && link != nil:
			// The controller carries outside clients' calls to hosts: open the host link (never before this).
			link.Offer()
		case m.Type == "sandbox-key" && tokens != nil:
			if err := tokens.SetKey(m.PublicKey); err != nil {
				log.Printf("sandbox key from the controller refused: %v", err)
			}
		case m.Type == "leases" && sandboxes != nil:
			// At most ten years: a larger value is a mistake, and its nanoseconds would overflow.
			if m.PausedRetentionS > 0 && m.PausedRetentionS <= 3650*86400 {
				sandboxes.SetPausedRetention(time.Duration(m.PausedRetentionS) * time.Second)
			}
			sandboxes.Leases(time.Unix(m.Until, 0), m.Leases)
		case m.Type == "stop" && sandboxes != nil:
			for _, ack := range stopAndAck(sandboxes, m.IDs, m.Epochs) {
				if err := client.Send(clientCtx, ack); err != nil {
					log.Printf("stopped %s at epoch %d: the acknowledgment was not sent: %v", ack.ID, ack.Epoch, err)
				} else if len(ack.VolumeReleases) > 0 {
					sandboxes.ClearVolumeReleases(ack.ID, ack.VolumeReleases)
				}
			}
		case m.Type == "secret-policy" && secretPolicyQ != nil && m.SecretPolicy != nil:
			id := m.SandboxID
			if id == "" {
				id = m.SecretPolicy.SandboxID
			} else if m.SecretPolicy.SandboxID != "" && m.SecretPolicy.SandboxID != id {
				log.Printf("secret policy refused: message sandboxId %q mismatches payload sandboxId %q", id, m.SecretPolicy.SandboxID)
				return
			}
			p := *m.SecretPolicy
			if !secretPolicyQ.enqueue(secretPolicyOp{sandboxID: id, policy: &p, proxyOp: m.ProxyOp}) {
				log.Printf("error: secret policy queue full; dropped update for sandbox %s", id)
			}
		case m.Type == "secret-policy-remove" && secretPolicyQ != nil && m.SandboxID != "":
			if !secretPolicyQ.enqueue(secretPolicyOp{sandboxID: m.SandboxID, proxyOp: m.ProxyOp}) {
				log.Printf("error: secret policy queue full; dropped removal for sandbox %s", m.SandboxID)
			}
		case m.Type == "sandbox-keys" && tokens != nil:
			keys := make([]string, 0, len(m.Keys))
			for _, k := range m.Keys {
				keys = append(keys, k.PublicKey)
			}
			if err := tokens.SetKeys(keys); err != nil {
				log.Printf("sandbox keys from the controller refused: %v", err)
			}
		case m.Type == "sandbox-cert" && hostTLS != nil:
			if err := hostTLS.SetCertificate(m.Cert); err != nil {
				log.Printf("sandbox certificate refused: %v", err)
			} else {
				tlsOnce.Do(func() { close(tlsReady) })
				log.Printf("sandbox certificate installed, valid %s", hostTLS.Remaining().Round(time.Minute))
			}
		case m.Type == "revoke" && tokens != nil:
			until := time.Unix(m.Until, 0)
			if m.Until == 0 {
				until = time.Now().Add(sbx.MaxEdgeTokenLife + time.Minute)
			}
			tokens.Revoke(m.Sessions, until)
		case m.Type == "policy-state" && tokens != nil:
			// Always anchor the 20 s fail-closed lease to the local monotonic clock so clock skew between
			// Cloudflare and EC2 can neither flap healthy hosts nor silently extend the fail-closed ceiling.
			tokens.SetPolicyState(m.KillSwitch, m.BlockedTeams, m.PolicyVersion, time.Now())
		case m.Type == "release-idle-volume" && sandboxes != nil:
			msg := m
			storedWG.Add(1)
			go func() {
				defer storedWG.Done()
				ack := sandboxes.ReleaseIdleVolume(msg.VolumeID, msg.AttachmentGen)
				ackCopy := ack
				repCtx, repCancel := context.WithTimeout(clientCtx, 5*time.Second)
				defer repCancel()
				if err := client.Send(repCtx, control.Msg{
					Type:          "volume-released",
					ReqID:         msg.ReqID,
					VolumeID:      ack.VolumeID,
					AttachmentGen: ack.AttachmentGen,
					Quarantined:   ack.Quarantined,
					Error:         ack.Error,
					VolumeRelease: &ackCopy,
				}); err != nil {
					log.Printf("volume %s: release-idle-volume reply send failed: %v", msg.VolumeID, err)
				}
				mgr.ReportNow()
			}()
		case m.Type == "release-paused-volume" && sandboxes != nil:
			msg := m
			storedWG.Add(1)
			go func() {
				defer storedWG.Done()
				ack := sandboxes.ReleasePausedVolume(msg.VolumeID, msg.AttachmentGen)
				ackCopy := ack
				repCtx, repCancel := context.WithTimeout(clientCtx, 5*time.Second)
				defer repCancel()
				if err := client.Send(repCtx, control.Msg{
					Type:          "volume-released",
					ReqID:         msg.ReqID,
					VolumeID:      ack.VolumeID,
					AttachmentGen: ack.AttachmentGen,
					Quarantined:   ack.Quarantined,
					Error:         ack.Error,
					VolumeRelease: &ackCopy,
				}); err != nil {
					log.Printf("volume %s: release-paused-volume reply send failed: %v", msg.VolumeID, err)
				}
				mgr.ReportNow()
			}()
		case m.Type == "format-blank-volume" && sandboxes != nil:
			msg := m
			storedWG.Add(1)
			go func() {
				defer storedWG.Done()
				fctx, fcancel := context.WithTimeout(clientCtx, 60*time.Second)
				res, err := sandboxes.FormatBlankVolume(fctx, msg.VolumeID, msg.Device, msg.VolumeSizeBytes, msg.ExpectedFSUUID, msg.FormatToken, msg.AttachmentGen)
				fcancel()
				reply := control.Msg{
					Type:             "volume-formatted",
					ReqID:            msg.ReqID,
					VolumeID:         msg.VolumeID,
					AttachmentGen:    msg.AttachmentGen,
					FSUUID:           res.FSUUID,
					AlreadyFormatted: res.AlreadyFormatted,
				}
				if err != nil {
					reply.Error = err.Error()
					if errors.Is(err, sbx.ErrVolumeQuarantined) || errors.Is(err, jail.ErrUnexpectedSignature) || errors.Is(err, jail.ErrDeviceIdentityMismatch) {
						reply.Quarantined = true
					}
				}
				repCtx, repCancel := context.WithTimeout(clientCtx, 5*time.Second)
				defer repCancel()
				if err := client.Send(repCtx, reply); err != nil {
					log.Printf("volume %s: format-blank-volume reply send failed: %v", msg.VolumeID, err)
				}
				mgr.ReportNow()
			}()
		case m.Type == "evict-local":
			msg := m
			storedWG.Add(1)
			go func() {
				defer storedWG.Done()
				reply := control.Msg{Type: "evicted-local", ReqID: msg.ReqID, ID: msg.ID, Team: msg.Team}
				if sandboxes == nil || sto == nil {
					reply.Error = "stored_disabled"
				} else {
					ev, reason, ok := sandboxes.EvictPausedByID(msg.Team, msg.ID, func(i sbx.Info) (*sbx.EvictedStoredMeta, bool) {
						return evictStoredMeta(clientCtx, sto, i)
					})
					if !ok {
						reply.Error = reason
					} else {
						reply.Template = ev.Template
						reply.Epoch = ev.Epoch
						reply.Base = ev.Base
						reply.Chain = ev.Chain
						reply.Bytes = ev.Bytes
						reply.Bucket = ev.Bucket
						evCtx, evCancel := context.WithTimeout(clientCtx, 3*time.Second)
						evErr := client.Send(evCtx, evictedControlMsg(ev))
						evCancel()
						if evErr == nil {
							mgr.ReportNow()
						} else {
							log.Printf("sandbox %s: evicted notice after evict-local failed (will retry): %v", msg.ID, evErr)
						}
					}
				}
				repCtx, repCancel := context.WithTimeout(clientCtx, 5*time.Second)
				defer repCancel()
				if err := client.Send(repCtx, reply); err != nil {
					log.Printf("sandbox %s: evicted-local reply send failed: %v", msg.ID, err)
				}
			}()
		case storeBridge != nil && storeBridge.HandleMessage(clientCtx, m):
			// handled: image-keys, image-signature, stored-keys, wake-stored, delete
		case storeBridge == nil && replyStoredDisabled(clientCtx, client.Send, m):
			// handled: wake-stored, delete when stored state is disabled
		case m.Type == "drain":
			// Graceful drain closes admission and waits for existing sandboxes to finish or evacuate; never freeze
			// running boxes with a live checkpoint on drain (Spot interruption notices still use spotFlusher).
			startDrain(m)
		default:
			mgr.Deliver(m)
		}
	}, onShutdownReply)
	if hostTLS != nil {
		go renewCertificate(ctx, client, hostTLS)
	}
	spotWatcher := newSpotWatcher(func(notice SpotNotice) {
		spotNoticeMu.Lock()
		spotNotice = notice
		spotNoticeMu.Unlock()
		if spotFlusher != nil {
			spotFlusher.Trigger()
		}
		startDrain(control.Msg{Type: "drain", Reason: "spot interruption: " + notice.Raw})
	})
	go spotWatcher.Run(ctx)
	mgr.Run(ctx)
	<-normalDone
	if spotFlusher != nil {
		spotFlusher.Close()
	}
	if cancelSto != nil {
		cancelSto()
	}
	if storeBridge != nil {
		storedWG.Add(1)
		go func() {
			defer storedWG.Done()
			storeBridge.Wait()
		}()
	}
	if !waitGroupTimeout(&storedWG, defaultStoredShutdownTimeout) {
		log.Printf("warn: stored-state tasks did not finish within %s before closing control connection", defaultStoredShutdownTimeout)
	}
	cancelClient()
	<-dispatchDone
	select {
	case <-clientDone:
	case <-time.After(2 * time.Second):
	}
	waitSandboxes()
	for _, s := range slots {
		s.Destroy()
	}
	return nil
}

// startControlDispatch reads inbound control messages in two phases:
//  1. Until ctx is canceled, every message runs through onNormal; normalDone closes once no further onNormal call can start.
//  2. While clientCtx stays open and onShutdownReply is non-nil, it continues draining `in` for controller replies
//     (image-signature, reqId-matched stored-keys, image-keys) so in-flight drain flushes never starve during shutdown.
func startControlDispatch(
	ctx, clientCtx context.Context,
	in <-chan control.Msg,
	onNormal func(control.Msg),
	onShutdownReply func(control.Msg),
) (normalDone, done <-chan struct{}) {
	nDone := make(chan struct{})
	allDone := make(chan struct{})
	go func() {
		defer close(allDone)
		func() {
			defer close(nDone)
			for {
				select {
				case <-ctx.Done():
					return
				case m, ok := <-in:
					if !ok {
						return
					}
					if ctx.Err() != nil {
						if onShutdownReply != nil {
							onShutdownReply(m)
						}
						return
					}
					onNormal(m)
				}
			}
		}()
		if onShutdownReply == nil {
			return
		}
		for {
			select {
			case <-clientCtx.Done():
				return
			case m, ok := <-in:
				if !ok {
					return
				}
				onShutdownReply(m)
			}
		}
	}()
	return nDone, allDone
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hostCapacity() (vcpus, memMiB int) {
	b, _ := os.ReadFile("/proc/cpuinfo")
	vcpus = strings.Count(string(b), "\nprocessor\t") + 1
	m, _ := os.ReadFile("/proc/meminfo")
	for _, l := range strings.Split(string(m), "\n") {
		var kb int
		if n, _ := fmt.Sscanf(l, "MemTotal: %d kB", &kb); n == 1 {
			memMiB = kb / 1024
		}
	}
	return vcpus, memMiB
}

func imdsToken() string {
	req, _ := http.NewRequest("PUT", "http://169.254.169.254/latest/api/token", nil)
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "21600")
	res, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return string(b)
}

func imdsGet(token, path string) (string, int) {
	req, _ := http.NewRequest("GET", "http://169.254.169.254/latest/meta-data/"+path, nil)
	req.Header.Set("X-aws-ec2-metadata-token", token)
	res, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return "", 0
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return string(b), res.StatusCode
}

func instanceMetadata() map[string]string {
	t := imdsToken()
	out := map[string]string{}
	for _, k := range []string{"instance-id", "instance-type", "placement/availability-zone", "instance-life-cycle", "local-ipv4"} {
		if v, code := imdsGet(t, k); code == 200 {
			out[k] = v
		}
	}
	return out
}

// watchSpot drains the host as soon as EC2 announces a Spot interruption (two minutes' notice).
func watchSpot(ctx context.Context, mgr *pool.Manager, onInterrupt func()) {
	w := newSpotWatcher(func(notice SpotNotice) {
		if onInterrupt != nil {
			onInterrupt()
		}
		mgr.Deliver(control.Msg{Type: "drain", Reason: "spot interruption: " + notice.Raw})
	})
	w.Run(ctx)
}

// serveSandboxes starts the sandbox API with slots of its own, after the runners' slots.
//
// It also returns the API's handler, which the host link serves too: one server, so processes, terminals and
// everything else it keeps are the same whichever way a call arrives.
// The returned channel closes once the manager has stopped: its planned stop moved what it could to local.
func serveSandboxes(ctx context.Context, c ServeConfig, a *SandboxAPIConfig, goldens map[string]*vm.Golden, versions map[string]string, shared *pool.SharedIsolation, hostBudget *capacity.Budget, capCPU, capMem int, hostTLS *sbx.HostTLS, tlsReady <-chan struct{}, restarting func() bool) (*sbx.Manager, *sbx.Verifier, http.Handler, <-chan struct{}, error) {
	key, err := sbx.KeySource(c.ControllerURL != "", a.PublicKey, a.PublicKeyFile)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	v, err := sbx.NewVerifier(key, nil)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	// A jailed host honours the tokens of a deployment whose hosts serve several teams; an unjailed one never does.
	v.SetJailed(shared != nil)
	reserve := sbx.MemoryReserveMiB(a.MemoryReserveMiB)
	if reserve != a.MemoryReserveMiB && a.MemoryReserveMiB > 0 {
		log.Printf("memoryReserveMiB %d raised to %d MiB: the reserve must cover the host link's body budget",
			a.MemoryReserveMiB, reserve)
	}
	sbxMemCap := memCap(a, reserve)
	capForMax := sbxMemCap
	if hostBudget != nil && a.MemoryCapMiB <= 0 {
		if hostBudget.Cap().MemMiB > 0 {
			capForMax = hostBudget.Cap().MemMiB
		}
		sbxMemCap = 0 // hostBudget enforces the shared memory ceiling and class floors
	}
	// VMMs started ahead are sized from the max a deployment set, or from the old default when the host sizes it.
	aheadMax := a.Max
	if a.Max <= 0 {
		a.Max, aheadMax = autoMax(capForMax), defaultAheadBase
	}
	var slots chan *netslot.Slot
	var sandboxNSPath string
	if shared == nil {
		// Every VM in memory holds a network slot. The first ones are made before the API answers; the rest follow in the
		// background, so a host that holds hundreds starts serving at once (a create waits for a slot only past them).
		// Jailed VMs receive per-team slots inside SharedHost.Launch instead of host-namespace slots.
		slots = make(chan *netslot.Slot, a.Max)
		first := min(a.Max, slotsAtStart)
		for i := 0; i < first; i++ {
			s, err := netslot.Create(sandboxSlotBase + i)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			if sandboxNSPath == "" {
				sandboxNSPath = s.NSPath()
			}
			slots <- s
		}
		go func(from, to int) {
			for i := from; i < to && ctx.Err() == nil; i++ {
				s, err := netslot.Create(sandboxSlotBase + i)
				if err != nil {
					log.Printf("sandbox API: network slot %d: %v; the host holds %d sandboxes, not %d", i, err, i, to)
					return
				}
				slots <- s
			}
		}(first, a.Max)
	}
	sizes := map[string]sbx.Size{}
	for name, sz := range c.Sizes {
		sizes[name] = sbx.Size{VCPUs: sz.VCPUs, MemMiB: sz.MemMiB}
	}
	for name, t := range c.Templates {
		sz := templateSize(c, t)
		sizes[name] = sbx.Size{VCPUs: sz.VCPUs, MemMiB: sz.MemMiB}
	}
	checkpointable := templateCheckpointable(c, shared != nil)
	diskMiB := sandboxDiskCharge(goldenDiskMiB(goldens), checkpointable, shared != nil)
	rt := &sbx.VMRuntime{Goldens: goldens, WorkRoot: sandboxWorkRoot(c), Slots: slots, Checkpointable: checkpointable,
		AgentOptional:      agentOptional(c, a),
		TeamCheckpointable: jailedCheckpointsAllowed(c, shared != nil),
		FreshPrepopulate:   vm.HostIsNested(), Kernel: c.Kernel, FreePageReporting: freePageReporting(c),
		SharedGoldenTeams: parseSharedGoldenTeams(os.Getenv("ODR_SHARED_GOLDEN_TEAMS"))}
	if a.VolumeAttachmentCap > 0 {
		rt.VolumeSlots = jail.MaxVolumeSlots
		if len(c.Templates) > 0 {
			rt.VolumeTemplates = make(map[string]bool, len(c.Templates))
			for name := range c.Templates {
				rt.VolumeTemplates[name] = true
			}
		}
	}
	if shared != nil {
		rt.Isolation = &sbx.SharedIsolation{
			Host:         shared.Host,
			Disk:         shared.Disk,
			DiskHeadroom: pool.DiskHeadroomBytes,
			AllowedTeams: c.Trusted.accounts(),
		}
	}
	if a.FreshPrepopulate != nil {
		rt.FreshPrepopulate = *a.FreshPrepopulate
	}
	if shared == nil {
		if vcpus, n := vmmsAhead(c, a, aheadMax, vm.HostIsNested()); n > 0 {
			rt.AheadVCPUs, rt.AheadMax = vcpus, n
			go rt.StartAhead(ctx)
		}
	}
	if nested := nestedVMLimit(); nested > 0 {
		capCPU = min(capCPU, nested)
	}
	shapes, shapedBases := sandboxShapesConfig(c, a, versions, hostBudget, capCPU, capMem, capForMax, shared != nil)
	rt.ShapedBases = shapedBases
	var standaloneHeldMem func() int
	shapeBudget := false
	if hostBudget == nil {
		if shared != nil {
			standaloneHeldMem = shared.Host.FencedMemMiB
		}
		if shapes != nil {
			// Keep the sandbox's own memory and disk guards while tracking CPU use: the budget admits shaped
			// sandboxes by vCPUs, and every other start as a host without one does (ShapeBudget).
			hostBudget = capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: capCPU}})
			shapeBudget = true
		}
	}
	var storedBases map[string]string
	if a.Stored != nil {
		storedBases = a.Stored.Bases
	}
	teamTemplates := teamTemplatesConfig(c, a, rt.WorkRoot)
	if teamTemplates != nil {
		rt.TeamTemplateSize = teamTemplates.Size
	}
	var activeVCPUsFn func() float64
	cgroupDir := ""
	if shared != nil {
		cgroupDir = jailedParentCgroup(jail.Config{})
	}
	if sampler := newActiveVCPUSampler(cgroupDir); sampler != nil {
		sampler.start(ctx)
		activeVCPUsFn = sampler.ActiveVCPUs
	}
	physCores := hostPhysicalCores(c.ReservedCPUs)
	enforceActiveVCPUs := a.EnforceActiveVCPUs == nil || *a.EnforceActiveVCPUs
	localAfterHeadroom := sbx.DefaultLocalAfterHeadroom
	if a.LocalAfterHeadroomSeconds != nil {
		localAfterHeadroom = secondsOr(a.LocalAfterHeadroomSeconds)
	}
	m := sbx.New(rt, sbx.Options{Controlled: c.ControllerURL != "", Ready: a.Ready, Max: a.Max, WarmCommand: a.WarmCommand, KeepReadyClock: os.Getenv("ODR_READY_FREEZE_CLOCK") == "0", ReadySettle: readySettle(), WarmReadyPortsTeams: warmReadyPortsTeams(a), Sizes: sizes, KeepLocalRoom: true,
		WakeCPUOvercommit: a.WakeCPUOvercommit,
		Idle:              idleOr(a.IdleSeconds), LocalAfter: secondsOr(a.LocalAfterSeconds),
		LocalAfterHeadroom: localAfterHeadroom,
		PausedRoomFor:      time.Duration(pausedRoomMinutes(a)) * time.Minute,
		MemoryLow:          func() bool { return memAvailableMiB() < reserve }, CheckPhysicalMemory: sandboxMemOvercommit(a) > 1,
		ActiveVCPUs: activeVCPUsFn, PhysicalCores: physCores, EnforceActiveVCPUs: enforceActiveVCPUs,
		MemAvailableMiB: memAvailableMiB, MemReserveMiB: reserve, VMVCPULimit: nestedVMLimit(),
		MemCapMiB: sbxMemCap, Budget: hostBudget, HeldMem: standaloneHeldMem,
		AllowedTeams: c.Trusted.accounts(), ReadyTeams: sandboxReadyTeams(c, a),
		ReadyRecent: sandboxReadyRecent(c, a), ReadyRecentFor: time.Duration(a.ReadyRecentSeconds) * time.Second,
		ReadyRecentTeams: a.ReadyRecentTeams,
		ReadyRecentBurst: sandboxReadyRecentBurst(c, a), ReadyRecentBurstFor: time.Duration(a.ReadyRecentBurstSeconds) * time.Second,
		LocalRootLocked: true, ShapeBudget: shapeBudget, Pressure: watchMemoryPressure(ctx),
		NoAgent: noAgentGoldens(c, a), AgentOptional: agentOptional(c, a),
		DiskFree: sbx.DiskFreeOf(rt.WorkRoot), DiskStats: sbx.DiskStatsOf(rt.WorkRoot),
		DiskReserveMiB: a.DiskReserveMiB, DiskMiB: diskMiB,
		EvictPaused:   pausedEvictOptions(a),
		TeamTemplates: teamTemplates, Shapes: shapes,
		BaseOf:         func(template string) string { return storedBaseName(storedBases, versions, template) },
		CheckpointBase: startZeroBase, CheckpointArch: hostArch(),
		CheckpointVMM: checkpointBuildMark(teamTemplates), CheckpointFormat: stored.CheckpointFormatVersion}, c.HostID)
	if hostBudget != nil {
		hostBudget.SetSandboxWakeMem(m.WakeReservedMemMiB)
		hostBudget.SetSandboxWakeVCPUs(m.WakeReservedVCPUs)
		if !a.SandboxOnly && physCores > 0 {
			hostBudget.SetActiveVCPUs(physCores, activeVCPUsFn)
		}
	}
	// An unjailed host's sandboxes share one namespace and its listeners; a jailed host's live in per-team namespaces,
	// each given listeners of its own the first time a sandbox there takes a secret policy (startZonedSecretProxy).
	if shared == nil {
		if proxyMgr, proxyCfg, perr := startSecretProxy(ctx, sandboxNSPath); perr != nil {
			log.Printf("error: secret egress proxy failed to start: %v (secret policies will return 501)", perr)
		} else {
			m.SetSecretProxy(proxyMgr, proxyCfg)
		}
	} else if proxyMgr, proxyCfg, perr := startZonedSecretProxy(ctx); perr != nil {
		log.Printf("error: secret egress proxy failed to start: %v (secret policies will return 501)", perr)
	} else {
		m.SetSecretProxy(proxyMgr, proxyCfg)
	}
	// Initialize VolumeLedger BEFORE m.Recover() and reconcile startup state BEFORE serving HTTP traffic.
	var volLedger *sbx.VolumeLedger
	if a.VolumeAttachmentCap > 0 {
		volDir := filepath.Join(c.Work, "volumes")
		var vlErr error
		volLedger, vlErr = sbx.NewVolumeLedger(volDir, c.HostID, a.VolumeAttachmentCap)
		if vlErr != nil {
			return nil, nil, nil, nil, fmt.Errorf("init volume ledger %s: %w", volDir, vlErr)
		}
		m.SetVolumeLedger(volLedger)
	}
	// Local sandboxes an earlier daemon left on disk come back; active and warm ones ended with it.
	if n := m.Recover(); n > 0 {
		log.Printf("sandbox API: %d local sandboxes recovered", n)
	}
	if volLedger != nil {
		if rerr := volLedger.ReconcileStartup(m.LiveSandboxIDs()); rerr != nil {
			return nil, nil, nil, nil, fmt.Errorf("reconcile volume ledger %s: %w", filepath.Join(c.Work, "volumes"), rerr)
		}
	}
	stopped := make(chan struct{})
	go func() {
		m.Run(ctx)
		close(stopped)
	}()
	handler := (&sbx.Server{M: m, Tokens: v, DebugRoutes: a.DebugRoutes, AllowDirectSecretPolicy: c.ControllerURL == ""}).Handler()
	srv := &http.Server{
		Addr: a.Listen, Handler: handler,
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 10 * time.Minute,
	}
	go func() {
		// A marked restart keeps the listener open until the stop's moves are done: calls meanwhile get 503
		// host_stopping with Retry-After. A host going away (no mark) refuses at once, as the controller does.
		<-ctx.Done()
		if !restarting() {
			_ = srv.Close()
		}
		<-stopped
		_ = srv.Close()
	}()
	go func() {
		var err error
		if hostTLS == nil {
			err = srv.ListenAndServe()
		} else {
			// No listener, so no answer at all, until a valid certificate is installed: SDKs fall back to the relay.
			select {
			case <-ctx.Done():
				return
			case <-tlsReady:
			}
			srv.TLSConfig = hostTLS.Config()
			err = srv.ListenAndServeTLS("", "")
		}
		if err != nil && err != http.ErrServerClosed {
			log.Printf("sandbox API: %v", err)
		}
	}()
	log.Printf("sandbox API on %s: ready %v, max %d, VMMs ahead %d of %d vCPUs, fresh pre-population %v, key %v",
		a.Listen, a.Ready, a.Max, rt.AheadMax, rt.AheadVCPUs, rt.FreshPrepopulate, v.HasKey())
	return m, v, handler, stopped, nil
}

// templateCheckpointable returns whether each template loads with dirty-page tracking so its sandboxes can move to
// local disk. Runner sizes stay uncheckpointable. On a jailed host, checkpoints route through SharedHost's per-domain
// checkpoint directory unless sandboxApi.jailedCheckpoints is explicitly false (issue 456).
func templateCheckpointable(c ServeConfig, jailed bool) map[string]bool {
	allow := jailedCheckpointsAllowed(c, jailed)
	out := map[string]bool{}
	for name := range c.Templates {
		out[name] = allow
	}
	return out
}

func sandboxReadyTeams(c ServeConfig, a *SandboxAPIConfig) []string {
	if c.Trusted != nil {
		if len(a.ReadyTeams) == 0 {
			return append([]string(nil), c.Trusted.Accounts...)
		}
		allowed := make(map[string]bool, len(c.Trusted.Accounts))
		for _, id := range c.Trusted.Accounts {
			allowed[id] = true
		}
		var out []string
		for _, id := range a.ReadyTeams {
			if allowed[id] {
				out = append(out, id)
			}
		}
		return out
	}
	if c.Shared {
		return append([]string(nil), a.ReadyTeams...)
	}
	return nil
}

// waitNoSandboxes stops the host taking new sandboxes, then returns once it holds none (running, warm, paused or
// local) and no create or fork is in flight, checking every `every`, or when ctx ends; at once without a sandbox API.
func waitNoSandboxes(ctx context.Context, sandboxes *sbx.Manager, every time.Duration) {
	if sandboxes == nil {
		return
	}
	sandboxes.CloseNew()
	logged := false
	for {
		n := sandboxes.Busy()
		if n == 0 {
			return
		}
		if !logged {
			log.Printf("drained; waiting for %d sandboxes to end before powering off", n)
			logged = true
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// teamTemplatesConfig is the host's team-template settings (sandboxApi.teamTemplates), nil when off or when its size
// is not one of the host's.
func teamTemplatesConfig(c ServeConfig, a *SandboxAPIConfig, workRoot string) *sbx.TeamTemplatesConfig {
	spec := a.TeamTemplates
	if spec == nil {
		return nil
	}
	size := spec.Size
	if size == "" {
		if t, ok := c.Templates["default"]; ok {
			size = t.Size
		} else {
			for name, s := range c.Sizes {
				if cur, ok := c.Sizes[size]; size == "" || !ok || s.VCPUs < cur.VCPUs || (s.VCPUs == cur.VCPUs && name < size) {
					size = name
				}
			}
		}
	}
	sz, ok := c.Sizes[size]
	if !ok {
		log.Printf("team templates off: size %q is not one of the host's", size)
		return nil
	}
	agents := spec.Agents
	if len(agents) == 0 {
		agents = map[string]string{"/usr/local/bin/odr-guest": "/srv/odr-guest", "/usr/local/bin/blink-guest": "/srv/blink-guest"}
	}
	for _, host := range agents {
		if _, err := os.Stat(host); err != nil {
			log.Printf("team templates off: guest agent %s: %v", host, err)
			return nil
		}
	}
	wait := 20 * time.Second
	if spec.WaitSeconds > 0 {
		wait = time.Duration(spec.WaitSeconds) * time.Second
	}
	return &sbx.TeamTemplatesConfig{Dir: workRoot + "/team-templates", Size: sbx.Size{VCPUs: sz.VCPUs, MemMiB: sz.MemMiB},
		SizeName: size,
		Agents:   agents, Wait: wait, MaxTemplates: spec.MaxTemplates, MaxTemplatesPerTeam: spec.MaxTemplatesPerTeam,
		AllowDirect: spec.AllowDirect, RootfsTargetBytes: rootfsTargetBytes(a, c.Shared || c.Trusted != nil)}
}

// rootfsTargetBytes returns the optional ext4 expansion target for sandbox goldens: off (0) by default and on unjailed
// hosts, and enabled only when sandboxApi.rootfsTargetGiB > 0 on a jailed host.
func rootfsTargetBytes(a *SandboxAPIConfig, jailed bool) int64 {
	if !jailed || a == nil || a.RootfsTargetGiB <= 0 {
		return 0
	}
	return int64(a.RootfsTargetGiB) << 30
}

// sandboxOnly says the host serves only sandboxes (sandboxApi.sandboxOnly): it takes no CI job.
func sandboxOnly(c ServeConfig) bool { return c.SandboxAPI != nil && c.SandboxAPI.SandboxOnly }

// ciMaxVMs returns the configured per-host concurrent CI VM cap on a mixed host (0 when unset or sandbox-only).
func ciMaxVMs(c ServeConfig) int {
	if c.SandboxAPI == nil || c.SandboxAPI.SandboxOnly || c.SandboxAPI.CIMaxVMs <= 0 {
		return 0
	}
	return c.SandboxAPI.CIMaxVMs
}

func checkMixedCIBudget(a *SandboxAPIConfig) error {
	if a == nil {
		return nil
	}
	ciPct := capacity.DefaultCIFloorPct
	if a.CIFloorPct != nil {
		ciPct = *a.CIFloorPct
		if ciPct < 0 || ciPct > 100 {
			return fmt.Errorf("sandboxApi.ciFloorPct %d must be between 0 and 100", ciPct)
		}
	}
	sbxPct := capacity.DefaultSandboxFloorPct
	if a.SandboxFloorPct != nil {
		sbxPct = *a.SandboxFloorPct
		if sbxPct < 0 || sbxPct > 100 {
			return fmt.Errorf("sandboxApi.sandboxFloorPct %d must be between 0 and 100", sbxPct)
		}
	}
	if (a.CIFloorPct != nil || a.SandboxFloorPct != nil) && ciPct+sbxPct > 100 {
		return fmt.Errorf("sandboxApi.ciFloorPct (%d) + sandboxFloorPct (%d) exceeds 100", ciPct, sbxPct)
	}
	if a.CIMaxVMs < 0 {
		return fmt.Errorf("sandboxApi.ciMaxVms %d must be >= 0", a.CIMaxVMs)
	}
	if a.CIReserveVCPUs < 0 || a.CIReserveMemMiB < 0 || a.CIReserveDiskMiB < 0 {
		return fmt.Errorf("sandboxApi CI reserve values must be >= 0")
	}
	return nil
}

// sandboxReadyRecent is how many ready clones a jailed host keeps per template for each recently active team: the
// config's readyRecent, else 1 on a shared host (whose teams come and go) and 0 on a trusted or unjailed one.
func sandboxReadyRecent(c ServeConfig, a *SandboxAPIConfig) int {
	if !c.Shared && c.Trusted == nil {
		return 0
	}
	if a.ReadyRecent != nil {
		return max(0, *a.ReadyRecent)
	}
	if c.Shared {
		return 1
	}
	return 0
}

// sandboxReadyRecentBurst is the burst ceiling for per-team ready clones on a jailed host (default 4 when ReadyRecent > 0).
func sandboxReadyRecentBurst(c ServeConfig, a *SandboxAPIConfig) int {
	base := sandboxReadyRecent(c, a)
	if base <= 0 {
		return 0
	}
	if a.ReadyRecentBurst != nil {
		return max(base, *a.ReadyRecentBurst)
	}
	return max(base, sbx.DefaultReadyRecentBurst)
}

func sbxDiskReserveMiB(r int) int {
	switch {
	case r < 0:
		return 0
	case r == 0:
		return sbx.DefaultDiskReserveMiB
	default:
		return r
	}
}

// newHostBudget builds the shared host-wide admission budget across CI runner VMs and sandboxes when a host serves
// both (issue 395), reserving 60% for CI and 25% for sandboxes with borrowing above either floor.
func newHostBudget(c ServeConfig, a *SandboxAPIConfig, capCPU, capMem, memTotal, reserveMiB, nestedLimit int, jailed bool, diskFree func() (int64, error), heldMem func() int) *capacity.Budget {
	if c.ControllerURL == "" || !servesPool(c) || a == nil {
		return nil
	}
	vcpus := capCPU
	if nestedLimit > 0 && vcpus > nestedLimit {
		vcpus = nestedLimit
	}
	mem := capMem
	if memTotal > 0 {
		mem = min(mem, max(1, memTotal-reserveMiB))
	}
	if om := sandboxMemOvercommit(a); om > 1 {
		mem = int(float64(mem) * om)
	}
	diskReserve := sbxDiskReserveMiB(a.DiskReserveMiB)
	if jailed {
		diskReserve = max(diskReserve, int(pool.DiskReserveBytes>>20))
	}
	ciPct, sbxPct := capacity.DefaultCIFloorPct, capacity.DefaultSandboxFloorPct
	if a.CIFloorPct != nil {
		ciPct = *a.CIFloorPct
	}
	if a.SandboxFloorPct != nil {
		sbxPct = *a.SandboxFloorPct
	}
	ciFloor, sbxFloor := capacity.SplitFloors(capacity.Resources{VCPUs: vcpus, MemMiB: mem}, ciPct, sbxPct)
	ciDiskPct, sbxDiskPct := ciPct, sbxPct
	reserveForSandbox := capacity.Resources{
		VCPUs:   max(0, a.CIReserveVCPUs),
		MemMiB:  max(0, a.CIReserveMemMiB),
		DiskMiB: max(0, a.CIReserveDiskMiB),
	}
	if a.SandboxOnly {
		// No CI job comes here: a CI floor would hold back capacity no VM ever takes (60% of the cap by default).
		ciFloor, sbxFloor, ciDiskPct, sbxDiskPct = capacity.Resources{}, capacity.Resources{}, 0, 0
		reserveForSandbox = capacity.Resources{}
	}
	return capacity.NewBudget(capacity.BudgetConfig{
		Cap:                 capacity.Resources{VCPUs: vcpus, MemMiB: mem},
		FloorCI:             ciFloor,
		FloorSandbox:        sbxFloor,
		DiskFloorCIPct:      ciDiskPct,
		DiskFloorSandboxPct: sbxDiskPct,
		ReserveForSandbox:   reserveForSandbox,
		HeldMem:             heldMem,
		DiskFree:            diskFree,
		DiskReserveMiB:      diskReserve,
	})
}

// noAgentGoldens are the host's sizes that no template of the same name replaces: their goldens boot the runner's root
// file system, which runs no data-plane agent, so the sandbox API refuses them (issue 510).
func noAgentGoldens(c ServeConfig, a *SandboxAPIConfig) map[string]bool {
	out := map[string]bool{}
	if a.AllowSizeTemplates {
		return out
	}
	for name := range c.Sizes {
		if _, ok := c.Templates[name]; !ok {
			out[name] = true
		}
	}
	return out
}

// agentOptional are the sizes a benchmark host serves without the agent (AllowSizeTemplates): their creates are not
// refused for an agent that does not answer.
func agentOptional(c ServeConfig, a *SandboxAPIConfig) map[string]bool {
	out := map[string]bool{}
	if !a.AllowSizeTemplates {
		return out
	}
	for name := range c.Sizes {
		if _, ok := c.Templates[name]; !ok {
			out[name] = true
		}
	}
	return out
}

// memCap is the memory the host's sandboxes may come to own: the setting, or the host's memory less the reserve,
// scaled by sandboxMemOvercommit on sandbox-only hosts.
func memCap(a *SandboxAPIConfig, reserve int) int {
	if a.MemoryCapMiB > 0 {
		return a.MemoryCapMiB
	}
	if t := memTotalMiB(); t > reserve {
		return int(float64(t-reserve) * sandboxMemOvercommit(a))
	}
	return 0
}

// checkSandboxMemOvercommit rejects an out-of-range sandboxApi.memOvercommit setting (must be unset/0 or 1..4).
func checkSandboxMemOvercommit(a *SandboxAPIConfig) error {
	if a == nil || a.MemOvercommit == 0 {
		return nil
	}
	if a.MemOvercommit < 1 || a.MemOvercommit > 4 {
		return fmt.Errorf("sandboxApi.memOvercommit %.2f must be between 1 and 4", a.MemOvercommit)
	}
	if a.MemOvercommit > 1 && !a.SandboxOnly {
		log.Printf("sandboxApi.memOvercommit %.2f ignored: only sandbox-only hosts overcommit sandbox memory", a.MemOvercommit)
	}
	return nil
}

// sandboxMemOvercommit returns the effective sandbox memory overcommit factor: >1 only on sandbox-only hosts.
func sandboxMemOvercommit(a *SandboxAPIConfig) float64 {
	if a != nil && a.SandboxOnly && a.MemOvercommit > 1 && a.MemOvercommit <= 4 {
		return a.MemOvercommit
	}
	return 1
}

// nestedVMLimit is the VM vCPUs a nested host can hold, 4 per host vCPU with paused VMs counted (issue 70); 0 on bare
// metal, which has no such limit.
func nestedVMLimit() int {
	if !vm.HostIsNested() {
		return 0
	}
	return 4 * runtime.NumCPU()
}

// secondsOr turns an optional seconds setting into the manager's form: unset is the default (0), 0 is never (-1).
// idleOr is the host's idle setting as sbx.Options.Idle: unset or at most 0 is never (-1); a sandbox pauses itself
// only when its host or its create opts in. A paused sandbox wakes only on its next call or timer, so a background job
// that waits on the network (an LLM stream, a slow download, a long poll) would freeze mid-request.
func idleOr(v *int) time.Duration {
	if v == nil || *v <= 0 {
		return -1
	}
	return time.Duration(*v) * time.Second
}

func secondsOr(v *int) time.Duration {
	switch {
	case v == nil:
		return 0
	case *v <= 0:
		return -1
	}
	return time.Duration(*v) * time.Second
}

// memAvailableMiB is the kernel's estimate of memory available without swapping (MemAvailable); a large number when
// it cannot be read, so a host without it never reports pressure.
func memAvailableMiB() int {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 1 << 30
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemAvailable:" {
			kb, err := strconv.Atoi(f[1])
			if err == nil {
				return kb / 1024
			}
		}
	}
	return 1 << 30
}

// sandboxSlotBase numbers sandbox slots after any runner slot.
const sandboxSlotBase = 1000

// fanoutEnabled reports whether job VMs on this host enable fan-out (blink.fanout + watcher) and, when a host with
// fanoutMax >= 0 keeps fan-out disabled outside shared customer hosts, the reason to log.
func fanoutEnabled(c ServeConfig, fanVMM, nested bool) (bool, string) {
	if c.Shared || c.FanoutMax < 0 {
		return false, ""
	}
	if !fanVMM {
		return false, "the VMM does not keep connections through a snapshot (engine/vmm patch 0005)"
	}
	if c.Trusted != nil && nested {
		return false, "jailed fan-out is enabled on bare-metal trusted hosts only"
	}
	return true, ""
}

// fanoutMax is a team's fan-out allowance: its own setting, else the host's, else fanout.DefaultMax.
func fanoutMax(c ServeConfig) func(team string) int {
	return func(team string) int {
		if n, ok := c.FanoutTeams[team]; ok {
			return n
		}
		if c.FanoutMax > 0 {
			return c.FanoutMax
		}
		return fanout.DefaultMax
	}
}

// spareDisks resolves the spareDisks setting: 0 means the default, a negative number turns spare disks off. A create
// past the ready pool takes one, so the default covers a burst: 128 on bare metal, 16 on a nested host, whose bursts
// are smaller. Each is a reflink with no data blocks of its own.
func spareDisks(n int, nested bool) int {
	switch {
	case n < 0:
		return 0
	case n == 0 && nested:
		return 16
	case n == 0:
		return 128
	default:
		return n
	}
}

// freePageReporting resolves the freePageReporting setting: on by default for a host with the sandbox API, so a paused
// sandbox hands its freed memory back; off by default for a runner-only host.
func freePageReporting(c ServeConfig) bool {
	if c.FreePageReporting != nil {
		return *c.FreePageReporting
	}
	return c.SandboxAPI != nil
}

// maxVMMsAhead caps the default number of VMMs started ahead (engine, issue 44).
const maxVMMsAhead = 100

// autoMaxFloorMiB is the least a sandbox VM is taken to count when the host sizes its max from memory: a paused
// sandbox that ran counts about 0.6 GiB (issue 431), so one slot per 512 MiB never caps the host before its memory
// guard does. autoMax keeps the old default of 8 as a floor and the slot range's 1024 as a ceiling.
const autoMaxFloorMiB = 512

// slotsAtStart is how many sandbox network slots are made before the API serves; the rest follow in the background.
const slotsAtStart = 16

// defaultAheadBase is the max VMMs started ahead are sized from when the host sizes its max from memory: the old
// default, so a host does not start a hundred VMMs only because its memory could hold that many sandboxes.
const defaultAheadBase = 8

// autoMax is how many sandbox VMs (ready clones included) a host holds when its config names no max.
func autoMax(memCapMiB int) int { return min(1024, max(8, memCapMiB/autoMaxFloorMiB)) }

// vmmsAhead resolves sandboxApi.vmmsAhead to a vCPU count and a number of VMMs (0: none). The default, on bare metal
// only, serves the size a plain create gets (the smallest template's, or the smallest size's) with as many VMMs as the
// network slots leave beside the ready clones: each waiting VMM holds a slot.
func vmmsAhead(c ServeConfig, a *SandboxAPIConfig, limit int, nested bool) (vcpus, n int) {
	if a.VMMsAhead != nil {
		if a.VMMsAhead.VCPUs > 0 && a.VMMsAhead.Max > 0 {
			return a.VMMsAhead.VCPUs, a.VMMsAhead.Max
		}
		return 0, 0
	}
	if nested {
		return 0, 0
	}
	for _, t := range c.Templates {
		if s, ok := c.Sizes[t.Size]; ok && (vcpus == 0 || s.VCPUs < vcpus) {
			vcpus = s.VCPUs
		}
	}
	if vcpus == 0 {
		for _, s := range c.Sizes {
			if vcpus == 0 || s.VCPUs < vcpus {
				vcpus = s.VCPUs
			}
		}
	}
	n = limit
	for _, r := range a.Ready {
		n -= r
	}
	n = min(n, maxVMMsAhead)
	if vcpus == 0 || n <= 0 {
		return 0, 0
	}
	return vcpus, n
}

// workingSetCommands are what a clone runs while a golden's working set is recorded: three commands, so the list covers
// the agent's connection, a first command and the process starts that follow (the engine's trace found 93-96% of a
// later clone's touched pages in such a list).
var workingSetCommands = []string{"true", "true", "true"}

// runnerWorkingSetCommands record the CI runner golden's working set so the .NET runtime and Runner.Listener pages are
// pre-populated at restore before the jailed guest's disk cap applies (harmlessly skipped when absent on minimal images).
var runnerWorkingSetCommands = []string{
	"/opt/actions-runner/bin/Runner.Listener --version >/dev/null 2>&1 || true",
	"true",
	"true",
}

// templateWorkingSet is what a template's working set is recorded over: its own commands when it names them.
func templateWorkingSet(tp TemplateSpec) []string {
	if len(tp.WorkingSet) > 0 {
		return tp.WorkingSet
	}
	return workingSetCommands
}

// checkpointBuildMark identifies the exact Firecracker and guest agent builds used to prepare the host's VMs.
func checkpointBuildMark(templates *sbx.TeamTemplatesConfig) string {
	digest := func(path string) string {
		f, err := os.Open(path)
		if err != nil {
			return ""
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return ""
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	bin, err := exec.LookPath("firecracker")
	if err != nil {
		return ""
	}
	vmm := digest(bin)
	if vmm == "" {
		return ""
	}
	agents := map[string]string{"/usr/local/bin/odr-guest": "/srv/odr-guest", "/usr/local/bin/blink-guest": "/srv/blink-guest"}
	if templates != nil {
		for guestPath, hostPath := range templates.Agents {
			agents[guestPath] = hostPath
		}
	}
	var builds []string
	for guestPath, hostPath := range agents {
		if mark := digest(hostPath); mark != "" {
			builds = append(builds, guestPath+"="+mark)
		}
	}
	sort.Strings(builds)
	return vmm + "/" + strings.Join(builds, "/")
}

// hostArch is the architecture this daemon was built for, as grants name it.
func hostArch() string {
	if runtime.GOARCH == "amd64" {
		return "x64"
	}
	return runtime.GOARCH
}

// templateVersions reads each template's content version from <rootfs>.version, which the bootstrap fetches with
// the disk (template-from-image.sh writes it from the image's image.json).
func templateVersions(c ServeConfig) map[string]string {
	if c.SandboxAPI == nil || len(c.Templates) == 0 {
		return nil
	}
	out := map[string]string{}
	for name, t := range c.Templates {
		if b, err := os.ReadFile(t.Rootfs + ".version"); err == nil {
			if v := strings.TrimSpace(string(b)); v != "" && len(v) <= 128 {
				out[name] = v
			}
		}
	}
	return out
}

// defaultPausedRoomMinutes is how long a paused sandbox keeps its room by default (SandboxAPIConfig.PausedRoomMinutes).
const defaultPausedRoomMinutes = 10

func pausedRoomMinutes(a *SandboxAPIConfig) int {
	if a == nil || a.PausedRoomMinutes == nil || *a.PausedRoomMinutes < 0 {
		return defaultPausedRoomMinutes
	}
	return *a.PausedRoomMinutes
}

func pausedEvictOptions(a *SandboxAPIConfig) *sbx.EvictPausedOptions {
	if a == nil || a.PausedEvict == nil || a.PausedEvict.Disabled {
		return nil
	}
	pe := a.PausedEvict
	out := &sbx.EvictPausedOptions{
		MaxWindowPercent:    pe.MaxWindowPercent,
		HighPercent:         pe.HighPercent,
		LowPercent:          pe.LowPercent,
		EmergencyPercent:    pe.EmergencyPercent,
		EmergencyLowPercent: pe.EmergencyLowPercent,
		MaxPerTick:          pe.MaxPerTick,
	}
	if pe.HotSeconds > 0 {
		out.HotWindow = time.Duration(pe.HotSeconds) * time.Second
	} else if pe.HotHours > 0 {
		out.HotWindow = time.Duration(pe.HotHours) * time.Hour
	}
	if pe.MaxSeconds > 0 {
		out.MaxWindow = time.Duration(pe.MaxSeconds) * time.Second
	} else if pe.MaxHours > 0 {
		out.MaxWindow = time.Duration(pe.MaxHours) * time.Hour
	}
	return out
}

func evictedControlMsg(ev sbx.EvictedSandbox) control.Msg {
	return control.Msg{
		Type:     "evicted",
		ID:       ev.ID,
		Team:     ev.Team,
		Template: ev.Template,
		Epoch:    ev.Epoch,
		Base:     ev.Base,
		Chain:    ev.Chain,
		Bytes:    ev.Bytes,
		Bucket:   ev.Bucket,
	}
}

func flushPendingEvictions(ctx context.Context, sandboxes *sbx.Manager, send func(context.Context, control.Msg) error) {
	if sandboxes == nil || send == nil {
		return
	}
	for _, ev := range sandboxes.PendingEvictions() {
		sendCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := send(sendCtx, evictedControlMsg(ev))
		cancel()
		if err != nil {
			log.Printf("sandbox %s: eviction notice send failed (will retry): %v", ev.ID, err)
			return
		}
	}
}

func evictStoredMeta(ctx context.Context, sto *stored.Stored, i sbx.Info) (*sbx.EvictedStoredMeta, bool) {
	if sto == nil || !i.Paused || !i.OnDisk || i.CkN <= 0 {
		return nil, false
	}
	sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ref, _, chain, bytes, bucket, ok := sto.ReportCommittedIn(sendCtx, i.ID, i.CkGen, i.CkN)
	if !ok {
		return nil, false
	}
	wire := make([]control.StoredDelta, len(chain))
	for idx, d := range chain {
		wire[idx] = control.StoredDelta{
			Seq: d.Seq, Key: d.Key, Digest: d.Digest, Bytes: d.Bytes,
			CkGen: d.CkGen, CkN: d.CkN, Kid: d.Kid,
		}
	}
	return &sbx.EvictedStoredMeta{Base: ref.Base, Chain: wire, Bytes: bytes, Bucket: bucket}, true
}

// keptPerDomainBytes sizes vm.SharedConfig.KeptPerDomain on a jailed host: an explicit sandboxApi.keptPerDomainMiB
// override wins; otherwise 25% of the work filesystem, clamped to [min(fsTotal, 32 GiB), 256 GiB] (fallback 32 GiB
// when fsTotalBytes <= 0). Keeping the per-domain ceiling at 25% (~221 GiB on m8id.4xlarge's 885 GiB NVMe) leaves
// >=634 GiB of DiskBudget for a full host of live + ready VMs even with 20 GiB sparse rootfs reservations.
func keptPerDomainBytes(a *SandboxAPIConfig, fsTotalBytes int64) int64 {
	const (
		minFloor = int64(32) << 30
		maxCap   = int64(256) << 30
	)
	if a != nil && a.KeptPerDomainMiB > 0 {
		return int64(a.KeptPerDomainMiB) << 20
	}
	if fsTotalBytes <= 0 {
		return minFloor
	}
	scaled := fsTotalBytes / 4
	floor := min(fsTotalBytes, minFloor)
	if scaled < floor {
		scaled = floor
	}
	if scaled > maxCap {
		scaled = maxCap
	}
	return scaled
}

// releasePausedRoomLoop runs every 10 s (and immediately on per-team kept-quota EDQUOT signals): gives back paused
// sandboxes' room past PausedRoomFor (issue 1352), evicts oldest stored-current paused sandboxes from local NVMe when
// disk watermarks are crossed or a team hits KeptPerDomain EDQUOT (confirming S3 `stored` delivery over the live
// control link before each eviction), sends epoch-bound "evicted" frames (retrying durable pending notices until
// dropped from controller leases), and triggers an immediate host report after sending.
func releasePausedRoomLoop(ctx context.Context, sandboxes *sbx.Manager, sto *stored.Stored, keptEvictCh <-chan string, report func(), send func(control.Msg) error) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	flushNotices := func() {
		if send == nil {
			return
		}
		for _, ev := range sandboxes.PendingEvictions() {
			if err := send(evictedControlMsg(ev)); err != nil {
				log.Printf("sandbox %s: eviction notice send failed (will retry): %v", ev.ID, err)
				break
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case team := <-keptEvictCh:
			teams := map[string]bool{team: true}
			for draining := true; draining; {
				select {
				case other := <-keptEvictCh:
					teams[other] = true
				default:
					draining = false
				}
			}
			anyEvicted := false
			for tm := range teams {
				if !sandboxes.HasKeptQuotaWaiter(tm) {
					continue
				}
				evicted := sandboxes.EvictPausedForTeamCtx(ctx, tm, 2, func(i sbx.Info) (*sbx.EvictedStoredMeta, bool) {
					return evictStoredMeta(ctx, sto, i)
				})
				if len(evicted) > 0 {
					anyEvicted = true
				}
			}
			flushNotices()
			if anyEvicted {
				report()
			}
		case <-t.C:
			isCurrent := func(i sbx.Info) bool { return storedCurrent(sto, i) }
			released := sandboxes.ReleasePausedRoom(isCurrent)
			evicted := sandboxes.EvictPausedLocalWithMeta(func(i sbx.Info) (*sbx.EvictedStoredMeta, bool) {
				return evictStoredMeta(ctx, sto, i)
			})
			flushNotices()
			if released > 0 || len(evicted) > 0 {
				report()
			}
		}
	}
}

// storedHeldReporter is the store's half of resendStoredPaused (stored.Stored.ReportHeld).
type storedHeldReporter interface {
	ReportHeld(ctx context.Context, id string, gen, n int64) (bool, error)
}

// resendStoredPaused sends, at each connect, the `stored` report of every paused sandbox whose newest checkpoint the
// bucket holds. A report sent once, when its upload committed, can be lost with the control connection (or refused by a
// controller of the time); the controller would then answer no_checkpoint for a sandbox the bucket holds once this host
// is gone (seen in prod Dec 17: head in the bucket, directory stored: false). A repeat of a chain the controller has is
// a no-op there.
func resendStoredPaused(ctx context.Context, sandboxes *sbx.Manager, sto storedHeldReporter) {
	sent := 0
	for _, s := range sandboxes.All() {
		if ctx.Err() != nil {
			return
		}
		if !s.Paused || s.CkN == 0 {
			continue
		}
		ok, err := sto.ReportHeld(ctx, s.ID, s.CkGen, s.CkN)
		if err != nil {
			log.Printf("stored %s: report at connect: %v", s.ID, err)
			continue
		}
		if ok {
			sent++
		}
	}
	if sent > 0 {
		log.Printf("stored: %d paused sandboxes' chains reported again at connect", sent)
	}
}

// storedCurrent says the store holds a paused sandbox as it is: its memory and disk saved on the host, and its committed
// chain ending at that checkpoint with nothing waiting to go up (stored.Stored.Holds). The controller then may restore
// it on another host when its own has no room to resume it (issue 995).
func storedCurrent(sto *stored.Stored, s sbx.Info) bool {
	return sto != nil && s.Paused && s.OnDisk && s.CkN > 0 && sto.Holds(s.ID, s.CkGen, s.CkN)
}

// storedCurrentIn is storedCurrent with the bucket the chain is in when it is not the host's own, both from one read of
// the store's state: an unreadable state reports neither, so a report never names a bucket the store did not.
func storedCurrentIn(sto *stored.Stored, s sbx.Info) (bool, string) {
	if sto == nil {
		return false, ""
	}
	holds, bucket, readable := sto.HoldsIn(s.ID, s.CkGen, s.CkN)
	if !readable {
		return false, ""
	}
	return s.Paused && s.OnDisk && s.CkN > 0 && holds, bucket
}

// stopAndAck carries out the controller's stop and acknowledges each sandbox the stop names with an epoch once this
// host provably serves it at no epoch below that one (sbx.Manager.StoppedAt: the floor on disk, no live, ending,
// adopting or lingering copy): an epoch-bound "stopped", which completes the controller's fence of this host. A
// sandbox whose teardown is still running gets none now; the controller resends the stop, and the repeat is
// acknowledged once the teardown has finished.
func stopAndAck(sandboxes *sbx.Manager, ids []string, epochs map[string]int) []control.Msg {
	sandboxes.Stop(ids, epochs)
	var acks []control.Msg
	for _, id := range ids {
		e, ok := epochs[id]
		if !ok || e <= 0 || !sandboxes.StoppedAt(id, int64(e)) {
			continue
		}
		ack := control.Msg{Type: "stopped", ID: id, Epoch: int64(e)}
		if vrels := sandboxes.PeekVolumeReleases(id); len(vrels) > 0 {
			ack.VolumeReleases = vrels
		}
		acks = append(acks, ack)
	}
	return acks
}

// helloStoredBases is, per template the host serves, the base a stored chain must be over for it to wake it (storedBaseOf):
// none without the store, and none for a template whose version the host does not know.
func helloStoredBases(c ServeConfig, stored bool) map[string]string {
	if !stored || c.SandboxAPI == nil || c.SandboxAPI.Stored == nil {
		return nil
	}
	versions := templateVersions(c)
	out := map[string]string{}
	for _, name := range templateNames(c) {
		if b := storedBaseName(c.SandboxAPI.Stored.Bases, versions, name); b != "" {
			out[name] = b
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// helloStoredBucket is the bucket the host keeps stored checkpoints in: none without the store.
func helloStoredBucket(c ServeConfig, stored bool) string {
	if !stored || c.SandboxAPI == nil || c.SandboxAPI.Stored == nil {
		return ""
	}
	return strings.TrimSpace(c.SandboxAPI.Stored.Bucket)
}

// helloStoredBucketRegion is that bucket's AWS region, as configured: none without the store, or when the
// configuration names none (the controller then takes the host's own region).
func helloStoredBucketRegion(c ServeConfig, stored bool) string {
	if helloStoredBucket(c, stored) == "" {
		return ""
	}
	return strings.TrimSpace(c.SandboxAPI.Stored.Region)
}

// helloStoredReadBuckets names the other buckets the host wakes stored checkpoints from (StoredConfig.ReadBuckets, as
// validated): none without the store.
func helloStoredReadBuckets(c ServeConfig, stored bool) []string {
	if helloStoredBucket(c, stored) == "" {
		return nil
	}
	var out []string
	for _, r := range c.SandboxAPI.Stored.readBuckets() {
		out = append(out, r.Bucket)
	}
	return out
}

// helloTemplateSizes is each template the host serves with its VM's shape (its size's vCPUs and memory): none without
// the sandbox API.
func helloTemplateSizes(c ServeConfig) map[string]control.SizeSpec {
	if c.SandboxAPI == nil || len(c.Templates) == 0 {
		return nil
	}
	out := map[string]control.SizeSpec{}
	for name, t := range c.Templates {
		if _, ok := c.Sizes[t.Size]; !ok {
			continue
		}
		if sz := templateSize(c, t); sz.VCPUs > 0 && sz.MemMiB > 0 {
			out[name] = sz
		}
	}
	return out
}

// helloTemplates are the templates the host serves: none without the sandbox API.
func helloTemplates(c ServeConfig) []string {
	if c.SandboxAPI == nil {
		return nil
	}
	return templateNames(c)
}

func tlsKeyOf(h *sbx.HostTLS) string {
	if h == nil {
		return ""
	}
	return h.PublicKey()
}

// renewCertificate asks the controller for a new certificate when less than a quarter of a day is left; every
// reconnect's hello also brings one.
func renewCertificate(ctx context.Context, client *control.Client, h *sbx.HostTLS) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if h.Remaining() < 6*time.Hour && client.Connected() {
				if err := client.Send(ctx, control.Msg{Type: "sandbox-cert-request", TLSKey: h.PublicKey()}); err != nil {
					log.Printf("sandbox certificate renewal: %v", err)
				}
			}
		}
	}
}

// allowHTTPControllerEnv lets a test reach a controller over plain HTTP (a local `wrangler dev`). Nothing else may set
// it: over http:// the host's bearer token and every message would travel in clear text (issue 358).
const allowHTTPControllerEnv = "ODR_HOSTD_TEST_ALLOW_HTTP_CONTROLLER"

// checkControllerURL refuses a controller URL that is not https://, unless a test allows plain HTTP. An empty URL is a
// standalone host.
func checkControllerURL(u string, allowHTTP bool) error {
	switch {
	case u == "", strings.HasPrefix(u, "https://"):
		return nil
	case allowHTTP && strings.HasPrefix(u, "http://"):
		log.Printf("controller over plain HTTP (%s=1): tests only", allowHTTPControllerEnv)
		return nil
	default:
		return fmt.Errorf("controllerUrl must be https:// (the host's token would travel in clear text): %q", u)
	}
}

// controllerWS is the controller's WebSocket base for a URL checkControllerURL accepted.
func controllerWS(u string) string {
	u = strings.TrimRight(u, "/")
	if strings.HasPrefix(u, "http://") {
		return "ws://" + strings.TrimPrefix(u, "http://")
	}
	return "wss://" + strings.TrimPrefix(u, "https://")
}

// helloSizes are the sizes the host offers: none when the pool's root file system failed its check.
func helloSizes(c ServeConfig) map[string]control.SizeSpec {
	if !servesPool(c) {
		return nil
	}
	return c.Sizes
}

func goldenImageOf(c ServeConfig) string {
	if c.GoldenImage == nil {
		return ""
	}
	return c.GoldenImage.Image
}

func goldenVerifiedOf(c ServeConfig) *bool {
	if c.GoldenImage == nil {
		return nil
	}
	v := c.GoldenImage.Verified
	return &v
}

func goldenProblemOf(c ServeConfig) string {
	if c.GoldenImage == nil {
		return ""
	}
	return c.GoldenImage.Problem
}

// keepAliveEvery is how often keepHostAlive schedules the power-off again; keepAliveOrphan is how long it keeps doing
// so without hearing from the controller.
const (
	keepAliveEvery  = 30 * time.Minute
	keepAliveOrphan = 24 * time.Hour
)

// keepHostAlive moves the host's power-off `minutes` away every keepAliveEvery from `since` (when it last did), while
// connected reported true in the last keepAliveOrphan (the daemon starts out as having heard), until stop reports true
// (the host powers off) or ctx ends. It checks every `tick`.
func keepHostAlive(ctx context.Context, minutes int, connected, stop func() bool, schedule func(minutes int) error, tick time.Duration, since time.Time) {
	heard := time.Now()
	scheduled := since
	for {
		if stop() {
			return
		}
		now := time.Now()
		if connected() {
			heard = now
		}
		if keepAliveDue(now, heard, scheduled) {
			if err := schedule(minutes); err != nil {
				log.Printf("keep-alive: scheduling the power-off %d minutes away: %v", minutes, err)
			} else {
				scheduled = now
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(tick):
		}
	}
}

// firstKeepAlive moves the boot-time power-off `minutes` away before the host takes a sandbox, trying `tries` times
// `every` apart.
func firstKeepAlive(ctx context.Context, minutes int, schedule func(minutes int) error, tries int, every time.Duration) error {
	var err error
	for i := 0; i < tries; i++ {
		if err = schedule(minutes); err == nil {
			return nil
		}
		log.Printf("keep-alive: scheduling the power-off %d minutes away: %v", minutes, err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(every):
		}
	}
	return fmt.Errorf("keep-alive: could not move the boot-time power-off away, so this host serves no sandbox: %w", err)
}

// schedulePowerOff schedules the host's power-off `minutes` from now, replacing the one scheduled before.
func schedulePowerOff(minutes int) error {
	return exec.Command("shutdown", "-h", fmt.Sprintf("+%d", minutes), "odr-hostd: daemon stopped").Run()
}

// powerOff powers the host off, trying again every `every` while it fails (the keep-alive no longer moves the
// scheduled power-off away, so that one still comes).
func powerOff(ctx context.Context, every time.Duration) {
	for attempt := 1; ; attempt++ {
		err := exec.Command("systemctl", "poweroff").Run()
		if err == nil {
			return
		}
		log.Printf("power-off failed (attempt %d): %v", attempt, err)
		if err = exec.Command("shutdown", "-h", "now").Run(); err == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// drainMarker is the file in the work directory that records a drain for the rest of this boot (the kernel's boot id).
const drainMarker = ".odr-draining"

func kernelBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// markDraining records that the host drains, for a daemon restarted in this boot (drainedThisBoot). A record for this
// boot is left as it is; a new one is written whole (a temporary file renamed into place), so a crash never leaves an
// empty marker that reads as no drain.
func markDraining(work string) {
	id := kernelBootID()
	if id == "" || work == "" || drainedThisBoot(work) {
		return
	}
	path := filepath.Join(work, drainMarker)
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = f.WriteString(id + "\n")
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		log.Printf("recording the drain: %v", err)
	}
}

// drainedThisBoot says whether the host was asked to drain earlier in this boot.
func drainedThisBoot(work string) bool {
	if work == "" {
		return false
	}
	b, err := os.ReadFile(filepath.Join(work, drainMarker))
	id := kernelBootID()
	return err == nil && id != "" && strings.TrimSpace(string(b)) == id
}

// hostUptime is how long the host has been up (0 when unknown).
func hostUptime() time.Duration {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	sec, err := strconv.ParseFloat(f[0], 64)
	if err != nil || sec < 0 {
		return 0
	}
	return time.Duration(sec * float64(time.Second))
}

// keepAliveDue says whether to push the power-off out again: never scheduled or scheduled keepAliveEvery ago, and the
// controller heard from within keepAliveOrphan.
func keepAliveDue(now, heard, scheduled time.Time) bool {
	return now.Sub(heard) < keepAliveOrphan && (scheduled.IsZero() || now.Sub(scheduled) >= keepAliveEvery)
}

// jailedCheckpointsAllowed is templateCheckpointable's rule for every template, team templates included.
func jailedCheckpointsAllowed(c ServeConfig, jailed bool) bool {
	return !jailed || c.SandboxAPI == nil || c.SandboxAPI.JailedCheckpoints == nil || *c.SandboxAPI.JailedCheckpoints
}

// teamTemplateSizeOf is the size the host's team templates run at, for the hello (nil when it takes none).
func teamTemplateSizeOf(m *sbx.Manager) *control.SizeSpec {
	if m == nil || !m.TakesTeamTemplates() {
		return nil
	}
	s := m.TeamTemplateSize()
	return &control.SizeSpec{VCPUs: s.VCPUs, MemMiB: s.MemMiB}
}

// teamTemplateSizeNameOf is the name of the size the host's team templates run at, for the hello.
func teamTemplateSizeNameOf(m *sbx.Manager) string {
	if m == nil || !m.TakesTeamTemplates() {
		return ""
	}
	return m.TeamTemplateSizeName()
}

// parseSharedGoldenTeams parses the comma-separated opt-in team allowlist for same-team jail.Link golden sharing
// (ODR_SHARED_GOLDEN_TEAMS; default empty = OFF for all teams).
func parseSharedGoldenTeams(raw string) map[string]bool {
	var out map[string]bool
	for _, part := range strings.Split(raw, ",") {
		t := strings.TrimSpace(part)
		if t == "" {
			continue
		}
		if out == nil {
			out = map[string]bool{}
		}
		out[t] = true
	}
	return out
}

// warmReadyPortsTeams is the config's warmReadyPortsTeams, or none when the host sets ODR_READY_WARM_PORTS=0.
func warmReadyPortsTeams(a *SandboxAPIConfig) []string {
	if os.Getenv("ODR_READY_WARM_PORTS") == "0" {
		return nil
	}
	return a.WarmReadyPortsTeams
}

// readySettle is how long a team-template ready clone settles before its frozen pause (sbx.Options.ReadySettle):
// ODR_READY_SETTLE_MS, none when unset. It gives way at once to a create waiting on the fill and to a start short of
// disk, but it still holds a refill slot, the clone's room and its memory warming while it runs, so it stays an
// operator's choice until settling is capacity-aware.
func readySettle() time.Duration {
	if v := os.Getenv("ODR_READY_SETTLE_MS"); v != "" {
		if ms, err := strconv.Atoi(v); err == nil && ms >= 0 {
			return time.Duration(ms) * time.Millisecond
		}
	}
	return 0
}
