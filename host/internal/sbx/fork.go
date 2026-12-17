package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/secretproxy"
)

// ErrForkUnsupported is returned when a sandbox or runtime does not support checkpoint-based forking (for example,
// a template loaded without dirty-page tracking or a jailed host with sandboxApi.jailedCheckpoints disabled).
var ErrForkUnsupported = errors.New("fork_unsupported: this sandbox cannot be forked on this host")

// ErrBadFork is returned when fork options fail validation (such as an out-of-range ttlSeconds or idleSeconds).
var ErrBadFork = errors.New("invalid fork options")

// ErrParentExpired is returned when a fork targets a parent sandbox whose TTL has elapsed (even before m.expire runs).
var ErrParentExpired = errors.New("parent_deleted: parent sandbox has expired and cannot be forked")

func (m *Manager) validateParentForForkLocked(parent *sandbox, team string) (Forker, error) {
	now := m.clock()
	m.mu.Lock()
	stopping := m.stopping
	leasesOn := m.leases
	m.mu.Unlock()
	switch {
	case stopping:
		return nil, ErrStopping
	case parent.gone:
		return nil, m.goneErr()
	case !parent.expires.IsZero() && !now.Before(parent.expires):
		return nil, ErrParentExpired
	case parent.idle.wakePending != "":
		return nil, ErrWakePending
	case parent.interrupted:
		return nil, ErrInterrupted
	case parent.leasePaused || (leasesOn && now.After(parent.leaseUntil)):
		return nil, ErrLeaseExpired
	case m.sandboxHasVolumesLocked(parent):
		return nil, fmt.Errorf("%w: fork and named snapshots are unsupported for volume-backed sandboxes", ErrVolumeOperationUnsupported)
	}
	if err := m.checkCloneTeam(parent.clone, team); err != nil {
		return nil, err
	}
	f, ok := canCloneFork(parent.clone)
	if !ok {
		return nil, ErrForkUnsupported
	}
	return f, nil
}

// Forker is implemented by clones that can produce a freshly loaded, paused, independent child clone from the parent
// sandbox's current state without disturbing the parent's lifecycle state.
//
//   - Active sandbox (pausedInMemory=false, local=false): checkpoints while keeping the parent running, writing record
//     as the parent's retired checkpoint of record, and returns a paused child clone backed by an independent copy.
//   - Paused-in-memory or warm sandbox (pausedInMemory=true, local=false): checkpoints while keeping the parent VM
//     paused (marking it to reconnect on its next resume), writing record as the parent's retired checkpoint of record,
//     and returns a paused child clone backed by an independent copy.
//   - Local sandbox (local=true): creates a paused child clone directly from the parent's existing durable checkpoint
//     without waking the parent (record is nil and the parent stays local).
//
// checkpointed reports whether a new durable checkpoint of record was persisted for the parent (even when launching
// the child subsequently fails), so the manager can mark parent.checkpointed and notify StateStore.
type Forker interface {
	Fork(ctx context.Context, childID string, pausedInMemory, local bool, record []byte) (child Clone, checkpointed bool, err error)
}

type forkCapable interface {
	CanFork() bool
}

// ForkOptions configures optional per-sandbox fork parameters.
type ForkOptions struct {
	ID             string
	CreatedByToken string
	SecretPolicy   *secretproxy.Policy
	Env            map[string]string
	TTLSeconds     int64
	IdleSeconds    *int64
	// WithSecrets is the caller's leave (copySecrets, with the secrets scope) to fork a sandbox whose memory may hold
	// values from `secrets`: a fork copies that memory.
	WithSecrets bool
	// Direct is a fork the controller did not carry: it gives the child no egress policy of the parent's.
	Direct bool
}

// ErrForkThroughController is a direct fork of a sandbox whose egress policy restricts it (an allow-list, AI access
// off) or is required and not in place yet: only the controller gives a child its parent's policy.
var ErrForkThroughController = errors.New("fork_through_controller: this sandbox's egress policy restricts it; fork it through the controller")

// directForkRefused reports whether a direct fork of s would start a child less restricted than s; the caller holds
// s.mu, so a policy change made under it is either seen here or made after the copy.
func (m *Manager) directForkRefused(s *sandbox) bool {
	proxy, _ := m.secretProxyState()
	if proxy == nil {
		return s.secretPolicyRequired
	}
	if proxy.IsAllowlist(s.id) {
		return true
	}
	if sum, ok := proxy.PolicySummary(s.id); ok {
		return !sum.AIEnabled
	}
	return s.secretPolicyRequired
}

// ErrForkSecrets is a fork of a sandbox whose memory may hold values from `secrets`, without the caller's leave to
// copy them.
var ErrForkSecrets = errors.New("fork_copies_secrets: this sandbox was given values from secrets, which its memory may still hold, and a fork copies its memory")

func canCloneFork(c Clone) (Forker, bool) {
	f, ok := c.(Forker)
	if !ok {
		return nil, false
	}
	if fc, ok := c.(forkCapable); ok && !fc.CanFork() {
		return nil, false
	}
	return f, true
}

func (m *Manager) validateSecretPolicy(id string, policy *secretproxy.Policy) (secretproxy.Policy, error) {
	proxy, cfg := m.secretProxyState()
	if proxy == nil {
		return secretproxy.Policy{}, ErrSecretProxyDisabled
	}
	prepared := *policy
	if id != "" && prepared.SandboxID != "" && prepared.SandboxID != id {
		return secretproxy.Policy{}, fmt.Errorf("policy sandboxId %q does not match sandbox %q", prepared.SandboxID, id)
	}
	if id == "" && prepared.SandboxID != "" {
		return secretproxy.Policy{}, errors.New("policy sandboxId must be empty when id is omitted")
	}
	check := prepared
	if check.SandboxID == "" {
		check.SandboxID = "pending"
	}
	if err := check.Validate(); err != nil {
		return secretproxy.Policy{}, err
	}
	if err := validateProxyConfigForPolicy(cfg, strings.EqualFold(strings.TrimSpace(check.Mode), secretproxy.ModeAllowlist)); err != nil {
		return secretproxy.Policy{}, &secretPolicyRuntimeError{status: http.StatusInternalServerError, err: err}
	}
	return prepared, nil
}

// claimSandboxID reserves a caller-supplied carried ID (marking it spent immediately so IDs are single-use) or, when
// id is empty and generate is true, picks and claims a fresh host-prefixed ID. The returned release clears m.claimed.
func (m *Manager) claimSandboxID(id string, generate bool) (string, func(), error) {
	noop := func() {}
	if id != "" {
		if !m.validID(id) {
			return "", noop, ErrBadID
		}
		marked := idMarkedDeleted(m.localRoot(), id)
		m.mu.Lock()
		if m.idUnavailableLocked(id, marked) {
			m.mu.Unlock()
			return "", noop, ErrIDTaken
		}
		if m.claimed == nil {
			m.claimed = map[string]bool{}
		}
		m.claimed[id] = true
		m.spend(id)
		m.mu.Unlock()
		return id, func() {
			m.mu.Lock()
			delete(m.claimed, id)
			m.mu.Unlock()
		}, nil
	}
	if !generate {
		return "", noop, nil
	}
	for range 3 {
		cand := m.newID()
		marked := idMarkedDeleted(m.localRoot(), cand)
		m.mu.Lock()
		if m.idUnavailableLocked(cand, marked) {
			m.mu.Unlock()
			continue
		}
		if m.claimed == nil {
			m.claimed = map[string]bool{}
		}
		m.claimed[cand] = true
		m.mu.Unlock()
		return cand, func() {
			m.mu.Lock()
			delete(m.claimed, cand)
			m.mu.Unlock()
		}, nil
	}
	return "", noop, ErrIDTaken
}

func (m *Manager) idUnavailableLocked(id string, markedDeleted bool) bool {
	return m.live[id] != nil || m.endingID[id] != nil || m.adoptingID[id] != nil || markedDeleted ||
		m.hasEndingLocked(id) || m.claimed[id] || m.spent[id] || m.spentPerm[id]
}

func (m *Manager) hasEndingLocked(id string) bool {
	_, ok := m.endings[id]
	return ok
}

// Fork creates a running child sandbox cloned from parentID (running, warm, paused, or local), strictly enforcing
// owner/session/token isolation and the same unified slot, vCPU, memory, and disk admission door as Create.
// The child starts at epoch 1 with no secret proxy policy unless opts.SecretPolicy is supplied via ForkWithSecretPolicy.
func (m *Manager) Fork(ctx context.Context, o Owner, parentID string, opts ForkOptions) (Created, error) {
	cr, _, err := m.ForkWithSecretPolicy(ctx, o, parentID, opts)
	return cr, err
}

// ForkWithSecretPolicy is Fork returning the attached host secret egress policy summary when opts.SecretPolicy is set.
func (m *Manager) ForkWithSecretPolicy(ctx context.Context, o Owner, parentID string, opts ForkOptions) (Created, secretproxy.PolicySummary, error) {
	done, ok := m.AdmitNew()
	if !ok {
		return Created{}, secretproxy.PolicySummary{}, ErrHostDraining
	}
	defer done()
	if err := m.checkTeam(o.Team); err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	if parentID == "" {
		return Created{}, secretproxy.PolicySummary{}, ErrNotFound
	}
	if opts.TTLSeconds < 0 || opts.TTLSeconds > int64(MaxTTL/time.Second) {
		return Created{}, secretproxy.PolicySummary{}, fmt.Errorf("%w: ttlSeconds must be 0 to %d", ErrBadFork, int64(MaxTTL/time.Second))
	}
	var idleAfter *time.Duration
	if opts.IdleSeconds != nil {
		if *opts.IdleSeconds < 0 || *opts.IdleSeconds > maxIdleSeconds {
			return Created{}, secretproxy.PolicySummary{}, fmt.Errorf("%w: idleSeconds must be 0 to %d", ErrBadFork, maxIdleSeconds)
		}
		d := time.Duration(*opts.IdleSeconds) * time.Second
		idleAfter = &d
	}
	policy := opts.SecretPolicy
	var preparedPolicy secretproxy.Policy
	if policy != nil {
		var err error
		preparedPolicy, err = m.validateSecretPolicy(opts.ID, policy)
		if err != nil {
			return Created{}, secretproxy.PolicySummary{}, err
		}
	}
	if err := validateSandboxEnv(opts.Env); err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	envCopy := cloneEnv(opts.Env)

	finalID, releaseClaim, err := m.claimSandboxID(opts.ID, true)
	if err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	defer releaseClaim()
	if policy != nil {
		preparedPolicy.SandboxID = finalID
	}

	parent, err := m.get(o, parentID)
	if err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	// Pre-validate parent state, TTL, lease, and fork capability before admitting capacity or moving warm sandboxes to local.
	parent.mu.Lock()
	var template string
	if _, verr := m.validateParentForForkLocked(parent, o.Team); verr != nil {
		err = verr
	} else {
		template = parent.template
	}
	parentWorkdir := parent.workdir
	imageDiskMiB := parent.imageDiskMiB
	parentHadSecrets := parent.hadSecrets
	parentNetNone, parentAllowVPC, parentIPRules := parent.netNone, parent.allowVPC, parent.ipRules
	parent.mu.Unlock()
	if err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	if parentHadSecrets && !opts.WithSecrets {
		return Created{}, secretproxy.PolicySummary{}, ErrForkSecrets
	}
	// A new child comes only from a template new sandboxes may (a team template kept for recovery only may not). A
	// sandbox made from a first-create golden forks from its own state whether or not the golden is still here.
	if err := m.templateFor(o.Team, template); err != nil && !(isFirstCreateGolden(template) && m.sizeOf(template) != (Size{})) {
		return Created{}, secretproxy.PolicySummary{}, err
	}

	// Admit the child through the exact same unified slot, vCPU, memory, and disk guard as a fresh Create before
	// locking or snapshotting the parent, so refusals leave the parent completely untouched.
	physID, err := m.reserveWithPhys(ctx, o.Team, template, nil, imageDiskMiB)
	if err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	m.mu.Lock()
	m.creating++
	m.mu.Unlock()

	t0 := time.Now()
	var child Clone
	parent.mu.Lock()
	forker, err := m.validateParentForForkLocked(parent, o.Team)
	// Checked again under the lock the memory is copied under: a secret set since the first check counts, and the
	// child takes the mark as it is now.
	parentHadSecrets = parent.hadSecrets
	if err == nil && parentHadSecrets && !opts.WithSecrets {
		err = ErrForkSecrets
	}
	// The child's memory is the parent's, so it may print any value the parent's output is masked for (issue 1214).
	parentMasked, parentCurrent := parent.maskedLocked(), parent.currentMaskedLocked()
	// The child's slot policy is the parent's as it is under the lock it is copied under, not as an earlier read saw it.
	parentNetNone, parentAllowVPC, parentIPRules = parent.netNone, parent.allowVPC, parent.ipRules
	parentExtendedWakeBoost := parent.extendedWakeBoost
	// The child's VM is a copy of the parent's: its shape is the parent's (zero when that is unknown), whatever size the
	// template has now.
	parentShape := parent.shape
	// The child's VM runs on this daemon's VMM, whatever ran the parent's: its checkpoints are stamped with this one's
	// (registerSandbox), and only the base its disk descends from is the parent's.
	checkpointBase := parent.checkpointBase
	// Under the same lock: a direct fork never starts a child less restricted than its parent, nor one whose slot
	// policy the controller would not know (it records only the forks it carries).
	if err == nil && opts.Direct && (parentNetNone || parentAllowVPC || !parentIPRules.Empty() || m.directForkRefused(parent)) {
		err = ErrForkThroughController
	}
	if err == nil {
		local := parent.idle.state == StateLocal
		pausedInMemory := !local && (parent.paused || parent.idle.state == StateWarm)
		reusable := false
		if pausedInMemory {
			if fr, ok := forker.(interface{ ForkReusable() bool }); ok {
				reusable = fr.ForkReusable()
			}
		}
		needCheckpoint := !local && !reusable
		diskNeed := 0
		diskReserved := false
		if needCheckpoint {
			m.mu.Lock()
			diskNeed, diskReserved = m.diskTakesMoveLocked(parent)
			m.mu.Unlock()
			if !diskReserved {
				err = ErrDiskFull
			}
		}
		if err == nil {
			var rec []byte
			if needCheckpoint {
				// Advance generation monotonically before snapshotting, matching Checkpoint (issue 495).
				parent.gen, parent.checkpointN = m.nextGen(parent), m.clock().UnixNano()
				rec = recordOf(parent)
			}
			var checkpointed bool
			child, checkpointed, err = forker.Fork(ctx, finalID, pausedInMemory, local, rec)
			if diskReserved && diskNeed > 0 {
				m.mu.Lock()
				m.diskMoving -= diskNeed
				m.mu.Unlock()
			}
			if checkpointed {
				m.noteCheckpointed(parent)
				parent.checkpointed.Store(true)
			}
		}
	}
	parent.mu.Unlock()
	tf := time.Since(t0)

	var ta time.Duration
	var caCertPEM []byte
	if err != nil && child != nil {
		_ = child.Destroy()
	}
	if err == nil {
		if err = m.checkCloneTeam(child, o.Team); err != nil {
			_ = child.Destroy()
		}
	}
	if err == nil && policy != nil {
		caCertPEM, err = m.attachSecretPolicyToPausedClone(finalID, child, preparedPolicy)
		if err != nil {
			m.removeSecretProxy(finalID)
			_ = child.Destroy()
		}
	}
	if err == nil {
		// The child takes its parent's network policy on its own slot, and its IP rules with the egress proxy, before
		// it runs (netpolicy.go): it is a running copy of its parent.
		m.publishIPRules(finalID, parentIPRules)
		if err = setCreateNetPolicy(child, CreateOptions{NetNone: parentNetNone, AllowVPC: parentAllowVPC, IPRules: parentIPRules}); err != nil {
			m.removeSecretProxy(finalID)
			_ = child.Destroy()
		}
	}
	if err == nil {
		if err = child.Activate(ctx); err != nil {
			m.removeSecretProxy(finalID)
			_ = child.Destroy()
		} else {
			tAgent := time.Now()
			if err = m.agentAnswers(ctx, template, child); err != nil {
				m.removeSecretProxy(finalID)
				_ = child.Destroy()
			}
			ta = time.Since(tAgent)
		}
	}
	var tc time.Duration
	if err == nil {
		// The child wakes from its parent's snapshot with the snapshot's clock: set before anyone can call it.
		tc = m.syncGuestClock(ctx, child, finalID)
	}
	m.mu.Lock()
	m.creating--
	var rel capacity.Resources
	if err != nil {
		rel = m.uncountVMPhysLocked(child, finalID, template, imageDiskMiB, physID)
	}
	m.mu.Unlock()
	m.releaseBudget(rel)
	m.poke()
	if err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}

	var expires time.Time
	if opts.TTLSeconds > 0 {
		expires = m.clock().Add(time.Duration(opts.TTLSeconds) * time.Second)
	}
	cr, err := m.registerSandbox(o, template, child, registerOptions{
		from:                 "fork",
		imageDiskMiB:         imageDiskMiB,
		id:                   finalID,
		physID:               physID,
		createdByToken:       opts.CreatedByToken,
		forkedFrom:           parentID,
		env:                  envCopy,
		expires:              expires,
		idleAfter:            idleAfter,
		secretPolicyRequired: policy != nil,
		// A fork runs its commands where its parent's do, under its parent's network policy; its memory is its
		// parent's, secrets and all.
		workdir:           parentWorkdir,
		hadSecrets:        parentHadSecrets,
		masked:            parentMasked,
		pinned:            parentCurrent,
		netNone:           parentNetNone,
		allowVPC:          parentAllowVPC,
		ipRules:           parentIPRules,
		extendedWakeBoost: parentExtendedWakeBoost,
		shape:             &parentShape,
		checkpointBase:    checkpointBase,
	})
	if err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	cr.Timings = map[string]float64{"fork": msOf(tf), "activate": msOf(time.Since(t0) - tf - ta - tc), "agent": msOf(ta),
		"clock": msOf(tc)}
	if st, ok := child.(timed); ok {
		for k, d := range st.StepTimings() {
			cr.Timings["fork_"+k] = msOf(d)
		}
	}
	if policy == nil {
		return cr, secretproxy.PolicySummary{}, nil
	}
	if len(caCertPEM) > 0 {
		if ierr := m.installCAForSandbox(ctx, cr.ID, caCertPEM); ierr != nil {
			_ = m.Destroy(o, cr.ID)
			return Created{}, secretproxy.PolicySummary{}, &secretPolicyRuntimeError{
				status: http.StatusBadGateway,
				err:    fmt.Errorf("install sandbox egress CA in guest: %w", ierr),
			}
		}
	}
	var sum secretproxy.PolicySummary
	if proxy, _ := m.secretProxyState(); proxy != nil {
		sum, _ = proxy.PolicySummary(cr.ID)
	}
	return cr, sum, nil
}

// fork handles POST /v1/sandboxes/{id}/fork after guard("fork", true, ...) has verified the "fork" scope and parent
// sandbox access. Because forking allocates a new sandbox, it also enforces the "create" scope and refuses tokens
// restricted to an explicit sandbox ID list (matching the controller API's requireCanCreateSandbox rule).
func (s *Server) fork(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	cl := claimsOf(r)
	if !cl.HasScope("create") {
		replyScopeRequired(w, "create")
		return
	}
	canFork := cl.Sandboxes == nil ||
		cl.Sandboxes.Kind == "" ||
		cl.Sandboxes.Kind == "*" ||
		(cl.Sandboxes.Kind == "created" && cl.CreatedOwner() != "")
	if !canFork {
		reply(w, http.StatusForbidden, map[string]any{
			"error": map[string]any{
				"code":      "forbidden",
				"message":   "token is restricted to specific sandboxes and cannot create new ones",
				"retryable": false,
			},
		})
		return
	}
	var body struct {
		TTLSeconds  int64  `json:"ttlSeconds"`
		IdleSeconds *int64 `json:"idleSeconds"`
		ID          string `json:"id"`
		CopySecrets bool   `json:"copySecrets"`
		// WithSecrets: the controller says the caller asked to copy secrets and holds the secrets scope.
		WithSecrets  bool                `json:"withSecrets"`
		SecretPolicy *secretproxy.Policy `json:"secretPolicy,omitempty"`
		Env          map[string]*string  `json:"env,omitempty"`
	}
	if r.Body != nil {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, (256<<10)+1))
		if err != nil || len(raw) > 256<<10 {
			reply(w, http.StatusBadRequest, map[string]string{"error": "request body must be a JSON object under 256 KiB"})
			return
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && (trimmed[0] != '{' || json.Unmarshal(trimmed, &body) != nil) {
			reply(w, http.StatusBadRequest, map[string]string{"error": "body must be a JSON object"})
			return
		}
	}
	if body.TTLSeconds < 0 || body.TTLSeconds > int64(MaxTTL/time.Second) {
		reply(w, http.StatusBadRequest, map[string]string{"error": "ttlSeconds must be 0 to 604800"})
		return
	}
	if body.IdleSeconds != nil && (*body.IdleSeconds < 0 || *body.IdleSeconds > maxIdleSeconds) {
		reply(w, http.StatusBadRequest, map[string]string{"error": "idleSeconds must be 0 to 86400"})
		return
	}
	if body.ID != "" && !carried(r) {
		reply(w, http.StatusBadRequest, map[string]string{
			"error": "id_not_allowed: only the controller's carried forks may name a sandbox id",
			"code":  "id_not_allowed",
			"fix":   "Leave out id: the host picks one and returns it.",
		})
		return
	}
	if body.CopySecrets {
		reply(w, http.StatusBadRequest, map[string]string{
			"error": "copy_secrets_via_controller: copying controller-managed secret rules requires forking through the controller API",
			"code":  "copy_secrets_via_controller",
		})
		return
	}
	if body.SecretPolicy != nil {
		// Permit a controller-carried zero-rule policy (e.g. preserving aiEnabled: false) without requiring "secrets".
		zeroRuleCarried := carried(r) && len(body.SecretPolicy.Rules) == 0 && cl.Scope == "sandbox:v2" && cl.HasScope("fork")
		if !s.secretPolicyAllowed(r) && !zeroRuleCarried {
			if carried(r) && cl.Scope == "sandbox:v2" && !cl.HasScope("secrets") {
				replyScopeRequired(w, "secrets")
				return
			}
			reply(w, http.StatusForbidden, map[string]string{
				"error": "secret_policy_controller_only: secret egress policy may only be set by the controller",
				"code":  "secret_policy_controller_only",
			})
			return
		}
		if !s.M.HasSecretProxy() {
			reply(w, http.StatusNotImplemented, map[string]string{"error": ErrSecretProxyDisabled.Error(), "code": "secret_proxy_disabled"})
			return
		}
		p := *body.SecretPolicy
		if body.ID != "" && p.SandboxID != "" && p.SandboxID != body.ID {
			reply(w, http.StatusBadRequest, map[string]string{"error": "secretPolicy.sandboxId must match fork id", "code": "invalid_secret_policy"})
			return
		}
		if body.ID == "" && p.SandboxID != "" {
			reply(w, http.StatusBadRequest, map[string]string{"error": "secretPolicy.sandboxId must be empty when fork id is omitted", "code": "invalid_secret_policy"})
			return
		}
		if p.SandboxID == "" {
			p.SandboxID = "pending"
		}
		if err := p.Validate(); err != nil {
			reply(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "invalid_secret_policy"})
			return
		}
	}
	forkEnv, err := decodeSandboxEnv(body.Env)
	if err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "invalid_env"})
		return
	}
	c, policySum, err := s.M.ForkWithSecretPolicy(r.Context(), owner(r), r.PathValue("id"), ForkOptions{
		ID:             body.ID,
		CreatedByToken: cl.CreatedOwner(),
		SecretPolicy:   body.SecretPolicy,
		Env:            forkEnv,
		TTLSeconds:     body.TTLSeconds,
		IdleSeconds:    body.IdleSeconds,
		// Only through the controller, with the grant's own secrets scope too.
		WithSecrets: body.WithSecrets && carried(r) && cl.HasScope("secrets"),
		Direct:      !carried(r),
	})
	if errors.Is(err, ErrForkThroughController) {
		reply(w, http.StatusConflict, map[string]any{"error": map[string]any{"code": "fork_through_controller", "message": err.Error(),
			"fix": "Fork it through the controller, which gives the child its parent's egress policy.", "retryable": false}})
		return
	}
	if errors.Is(err, ErrForkSecrets) {
		reply(w, http.StatusConflict, map[string]any{"error": map[string]any{"code": "fork_copies_secrets", "message": err.Error(),
			"fix": "Fork it with copySecrets: true (needs the secrets scope), or fork a sandbox never given secrets.", "retryable": false}})
		return
	}
	if err != nil {
		var rtErr *secretPolicyRuntimeError
		if errors.Is(err, ErrSecretProxyDisabled) || errors.As(err, &rtErr) {
			replySecretPolicyError(w, err)
			return
		}
		failCtx(w, r.Context(), err)
		return
	}
	out := map[string]any{
		"id":         c.ID,
		"template":   c.Template,
		"from":       c.From,
		"forkedFrom": c.ForkedFrom,
		"readyMs":    ms(t0),
		"timings":    c.Timings,
	}
	if body.SecretPolicy != nil {
		out["secretPolicy"] = policySum
	}
	if c.ExpiresAt != nil {
		out["expiresAt"] = c.ExpiresAt.UTC()
	}
	// The policy the child's slot took (its parent's when it forked), so the controller records that one.
	none, vpc, nerr := s.M.Network(owner(r), c.ID)
	ip, ierr := s.M.IPRulesOf(owner(r), c.ID)
	if nerr == nil && ierr == nil && (none || vpc || !ip.Empty()) {
		mode := "open"
		if none {
			mode = "none"
		}
		net := map[string]any{"mode": mode, "allowVpc": vpc}
		if !ip.Empty() {
			net["allowCidrs"], net["denyCidrs"], net["cidrStrict"] = ip.Allow, ip.Deny, ip.Strict
		}
		out["network"] = net
	}
	out["serverMs"] = ms(t0)
	reply(w, http.StatusCreated, out)
}
