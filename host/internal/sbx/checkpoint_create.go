package sbx

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/secretproxy"
)

// CheckpointCreateOptions configures the new identity and lifetime of a sandbox restored from a checkpoint.
type CheckpointCreateOptions struct {
	CreateOptions
	TTLSeconds  int64
	IdleSeconds *int64
}

func (m *Manager) createFromKept(ctx context.Context, o Owner, id string, opts CheckpointCreateOptions) (Created, secretproxy.PolicySummary, error) {
	e := m.findKept(id)
	if e == nil {
		return Created{}, secretproxy.PolicySummary{}, ErrKeptNotFound
	}
	e.mu.RLock()
	release := sync.OnceFunc(e.mu.RUnlock)
	defer release()
	if e.src == nil || e.broken || e.src.Metadata.Team != o.Team {
		return Created{}, secretproxy.PolicySummary{}, ErrKeptNotFound
	}
	// Only an intact copy is used: a copy missing a file is none, and the controller restores from the store.
	if _, err := checkpointBytes(e.src.path()); err != nil {
		return Created{}, secretproxy.PolicySummary{}, fmt.Errorf("%w: its local copy is not intact: %v", ErrKeptNotFound, err)
	}
	return m.createFromCheckpoint(ctx, o, *e.src, opts, release)
}

// CreateFromCheckpoint starts a new sandbox from src's immutable VM state.
func (m *Manager) CreateFromCheckpoint(ctx context.Context, o Owner, src CheckpointSource, opts CheckpointCreateOptions) (Created, secretproxy.PolicySummary, error) {
	return m.createFromCheckpoint(ctx, o, src, opts, func() {})
}

func (m *Manager) createFromCheckpoint(ctx context.Context, o Owner, src CheckpointSource, opts CheckpointCreateOptions, copied func()) (Created, secretproxy.PolicySummary, error) {
	var cr Created
	var sum secretproxy.PolicySummary
	done, ok := m.AdmitNew()
	if !ok {
		return cr, sum, ErrHostDraining
	}
	defer done()
	if err := m.checkTeam(o.Team); err != nil {
		return cr, sum, err
	}
	meta := src.Metadata
	if meta.Team != o.Team {
		return cr, sum, ErrKeptNotFound
	}
	rt, ok := m.rt.(checkpointRestorer)
	if !ok {
		return cr, sum, ErrForkUnsupported
	}
	if opts.TTLSeconds < 0 || opts.TTLSeconds > int64(MaxTTL/time.Second) {
		return cr, sum, fmt.Errorf("%w: ttlSeconds must be 0 to %d", ErrBadFork, int64(MaxTTL/time.Second))
	}
	var idleAfter *time.Duration
	if opts.IdleSeconds != nil {
		if *opts.IdleSeconds < 0 || *opts.IdleSeconds > maxIdleSeconds {
			return cr, sum, fmt.Errorf("%w: idleSeconds must be 0 to %d", ErrBadFork, maxIdleSeconds)
		}
		d := time.Duration(*opts.IdleSeconds) * time.Second
		idleAfter = &d
	}
	if err := validateSandboxEnv(opts.Env); err != nil {
		return cr, sum, err
	}
	var policy secretproxy.Policy
	if opts.SecretPolicy != nil {
		var err error
		policy, err = m.validateSecretPolicy(opts.ID, opts.SecretPolicy)
		if err != nil {
			return cr, sum, err
		}
	}
	if isShapedTemplate(meta.Template) {
		if opts.AutoRecover {
			return cr, sum, ErrShapedAutoRecover
		}
		if opts.CheckpointInterval > 0 || (opts.CheckpointSeconds != nil && *opts.CheckpointSeconds > 0) {
			return cr, sum, ErrShapedCheckpoints
		}
	}
	// The checkpoint is self-contained: its shape, base, VMM and format decide whether this host restores it, never a
	// golden of its template (a team template's may be evicted while its kept checkpoints stay). All is checked before
	// anything is reserved.
	template := meta.Template
	shape := Size{VCPUs: meta.VCPUs, MemMiB: meta.MemMiB}
	if shape.VCPUs <= 0 || shape.MemMiB <= 0 || meta.Shape.VCPUs != shape.VCPUs || meta.Shape.MemMiB != shape.MemMiB {
		return cr, sum, fmt.Errorf("%w: the checkpoint names no valid shape", ErrKeptIncompatible)
	}
	if hostSize := m.sizeOf(template); hostSize != (Size{}) && hostSize != shape {
		return cr, sum, fmt.Errorf("%w: the checkpoint shape differs from template %q", ErrKeptIncompatible, template)
	}
	if err := checkpointMemoryFits(src.path(), template, shape.MemMiB); err != nil {
		return cr, sum, fmt.Errorf("%w: %v", ErrKeptIncompatible, err)
	}
	// As a wake or recovery of a sandbox's checkpoint: it runs on whatever VMM build this host has (meta.VMM is the
	// build that wrote it, a record; the restored sandbox is stamped with this host's), over a compatible base (exact
	// match or a same-template z1. chain across a .version bump with matching checkpoint sizes) and matching
	// architecture, in a stored format this host reads.
	hostBase := m.baseOf(template)
	base, err := m.keptBase(hostBase, template, src.path())
	sizeSuffix := strings.TrimPrefix(base, hostBase)
	// sizeSuffix is empty only when CheckpointBase is nil (test-only wiring); production always sets startZeroBase.
	baseOK := err == nil && (base == meta.Base ||
		(StoredZeroBaseCompatible(meta.Base, hostBase) && (sizeSuffix == "" || strings.HasSuffix(meta.Base, sizeSuffix))))
	if !baseOK || meta.Arch != m.o.CheckpointArch || !m.readsStoredFormat(meta.StoredFormat) {
		return cr, sum, fmt.Errorf("%w: the checkpoint base, architecture or stored format differs", ErrKeptIncompatible)
	}
	id, releaseID, err := m.claimSandboxID(opts.ID, true)
	if err != nil {
		return cr, sum, err
	}
	defer releaseID()
	policy.SandboxID = id

	// A template no golden here sizes is counted at the checkpoint's shape, the same at the reserve and every release.
	m.noteKeptSize(template, shape)
	disk := m.diskMiBOf(template)
	if sizer, ok := m.rt.(interface {
		diskChargeMiB(path string, checkpointable bool) (int, error)
	}); ok {
		charge, err := sizer.diskChargeMiB(filepath.Join(src.path(), "rootfs.ext4"), true)
		if err == nil {
			disk = max(disk, charge)
		}
	}
	physID, err := m.reserveWithPhys(ctx, o.Team, template, nil, disk)
	if err != nil {
		return cr, sum, err
	}
	m.mu.Lock()
	m.creating++
	m.mu.Unlock()
	var child Clone
	registered := false
	defer func() {
		m.mu.Lock()
		m.creating--
		m.mu.Unlock()
		if !registered {
			if child == nil {
				m.mu.Lock()
				rel := m.uncountVMPhysLocked(nil, id, template, disk, physID)
				m.mu.Unlock()
				m.releaseBudget(rel)
			} else {
				m.removeSecretProxy(id)
				m.releaseWithDiskPhys(child, template, disk, physID)
			}
		}
		m.poke()
	}()
	t0 := time.Now()
	child, err = rt.RestoreCheckpoint(ctx, id, src)
	copied()
	if err != nil {
		return cr, sum, err
	}
	restoreTime := time.Since(t0)
	if err := m.checkCloneTeam(child, o.Team); err != nil {
		return cr, sum, err
	}
	if err := setCreateNetPolicy(child, CreateOptions{NetNone: meta.NetNone, AllowVPC: meta.AllowVPC}); err != nil {
		return cr, sum, err
	}
	var cert []byte
	if opts.SecretPolicy != nil {
		cert, err = m.attachSecretPolicyToPausedClone(id, child, policy)
		if err != nil {
			return cr, sum, err
		}
	}
	activateStart := time.Now()
	if err := child.Activate(ctx); err != nil {
		return cr, sum, err
	}
	agentStart := time.Now()
	if err := m.agentAnswers(ctx, template, child); err != nil {
		return cr, sum, err
	}
	agentTime := time.Since(agentStart)
	var expires time.Time
	if opts.TTLSeconds > 0 {
		expires = m.clock().Add(time.Duration(opts.TTLSeconds) * time.Second)
	}
	// Registration owns the clone and its reservation, including on error.
	registered = true
	cr, err = m.registerSandbox(o, template, child, registerOptions{
		from: "kept", keptFrom: meta.ID, id: id, imageDiskMiB: disk, createdByToken: opts.CreatedByToken,
		env: cloneEnv(opts.Env), expires: expires, idleAfter: idleAfter, secretPolicyRequired: opts.SecretPolicy != nil,
		checkpointSeconds: opts.CheckpointSeconds, checkpointInterval: opts.CheckpointInterval,
		autoRecover: opts.AutoRecover, secretNames: opts.SecretNames, workdir: meta.Workdir, shape: &shape,
		hadSecrets: meta.HadSecrets, netNone: meta.NetNone, allowVPC: meta.AllowVPC, allowPublicTraffic: opts.AllowPublicTraffic, extendedWakeBoost: opts.ExtendedWakeBoost, pauseOnTimeout: opts.PauseOnTimeout,
		physID: physID,
	})
	if err != nil {
		return cr, sum, err
	}
	if _, ok := child.(DataPlane); ok {
		if sandbox, err := m.getByID(id); err == nil {
			sandbox.mu.Lock()
			if !sandbox.gone && sandbox.clone == child {
				m.setGuestClock(ctx, sandbox)
			}
			sandbox.mu.Unlock()
		}
	}
	cr.Timings = map[string]float64{"restore": msOf(restoreTime), "activate": msOf(agentStart.Sub(activateStart)), "agent": msOf(agentTime)}
	if len(cert) > 0 {
		if err := m.installCAForSandbox(ctx, id, cert); err != nil {
			_ = m.Destroy(o, id)
			return Created{}, sum, &secretPolicyRuntimeError{status: http.StatusBadGateway, err: fmt.Errorf("install sandbox egress CA in guest: %w", err)}
		}
	}
	if opts.SecretPolicy != nil {
		if proxy, _ := m.secretProxyState(); proxy != nil {
			sum, _ = proxy.PolicySummary(id)
		}
	}
	return cr, sum, nil
}
