package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/blink-new/blinkvm/host/internal/secretproxy"
)

// secretPolicyRuntimeError marks host-side network, CA-minting, or guest CA installation failures so
// HTTP handlers answer 5xx instead of misclassifying them as 400 validation errors.
type secretPolicyRuntimeError struct {
	status int
	err    error
}

func (e *secretPolicyRuntimeError) Error() string { return e.err.Error() }
func (e *secretPolicyRuntimeError) Unwrap() error { return e.err }

// ErrSecretProxyDisabled is returned when a secret policy is sent to a host running without the
// secret egress proxy enabled.
var ErrSecretProxyDisabled = errors.New("secret egress proxy is not enabled on this host")

// ErrInvalidEnv is returned when create-time sandbox environment variables fail validation.
var ErrInvalidEnv = errors.New("invalid sandbox env")

const (
	maxSandboxEnvVars       = 200
	maxSandboxEnvKeyBytes   = 128
	maxSandboxEnvValueBytes = 32 << 10
	maxSandboxEnvTotalBytes = 64 << 10
)

func validEnvKey(k string) bool {
	if len(k) == 0 || len(k) > maxSandboxEnvKeyBytes {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLetter {
				return false
			}
		} else if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

// validateSandboxEnv validates create-time default environment variables without echoing values
// or invalid keys in error messages.
func validateSandboxEnv(env map[string]string) error {
	if len(env) == 0 {
		return nil
	}
	if len(env) > maxSandboxEnvVars {
		return fmt.Errorf("%w: at most %d entries allowed", ErrInvalidEnv, maxSandboxEnvVars)
	}
	total := 0
	for k, v := range env {
		if !validEnvKey(k) {
			return fmt.Errorf("%w: key must match ^[A-Za-z_][A-Za-z0-9_]*$ (1 to %d bytes)", ErrInvalidEnv, maxSandboxEnvKeyBytes)
		}
		if len(v) > maxSandboxEnvValueBytes {
			return fmt.Errorf("%w: value for %q exceeds %d bytes", ErrInvalidEnv, k, maxSandboxEnvValueBytes)
		}
		if strings.IndexByte(v, 0) >= 0 {
			return fmt.Errorf("%w: value for %q must not contain NUL bytes", ErrInvalidEnv, k)
		}
		if !utf8.ValidString(v) {
			return fmt.Errorf("%w: value for %q must be valid UTF-8", ErrInvalidEnv, k)
		}
		total += len(k) + len(v)
		if total > maxSandboxEnvTotalBytes {
			return fmt.Errorf("%w: total size exceeds %d bytes", ErrInvalidEnv, maxSandboxEnvTotalBytes)
		}
	}
	return nil
}

// decodeSandboxEnv converts a JSON-decoded create-time env map, rejecting null entry values
// without echoing keys or values, and normalizing nil/empty maps to nil.
func decodeSandboxEnv(raw map[string]*string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxSandboxEnvVars {
		return nil, fmt.Errorf("%w: at most %d entries allowed", ErrInvalidEnv, maxSandboxEnvVars)
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		if v == nil {
			return nil, fmt.Errorf("%w: values must be strings", ErrInvalidEnv)
		}
		out[k] = *v
	}
	if err := validateSandboxEnv(out); err != nil {
		return nil, err
	}
	return out, nil
}

func cloneEnv(env map[string]string) map[string]string {
	if len(env) == 0 {
		return nil
	}
	out := make(map[string]string, len(env))
	for k, v := range env {
		out[k] = v
	}
	return out
}

// SecretProxyConfig names the host-local gateway endpoints inside the sandbox network namespace
// that per-slot nftables DNAT rules direct traffic to (issue 59).
type SecretProxyConfig struct {
	HTTPAddr  netip.AddrPort
	HTTPSAddr netip.AddrPort
	DNSAddr   netip.AddrPort
	// Zone, when set, makes each slot's network namespace its own zone of the proxy (a team's on a host shared by
	// teams): it opens the proxy's listeners and resolver inside namespace ns (a path) the first time, and every
	// binding of a slot there names that zone, so its connections never match another team's slot. Unset: one zone,
	// the listeners the proxy was started with.
	Zone func(ns string) error
}

// ProxyZoneSlot is implemented by clones whose network slot lives in a namespace of its own trust domain.
type ProxyZoneSlot interface {
	// SlotZone is the path of the slot's network namespace ("" while the clone holds no slot).
	SlotZone() string
}

// proxyZone is the zone of slot's bindings: "" with one zone; otherwise its namespace, whose listeners it opens.
func proxyZone(cfg SecretProxyConfig, slot ProxyNetSlot) (string, error) {
	if cfg.Zone == nil {
		return "", nil
	}
	zs, ok := slot.(ProxyZoneSlot)
	if !ok {
		return "", errors.New("the clone's network slot names no namespace for the secret proxy")
	}
	ns := zs.SlotZone()
	if ns == "" {
		return "", errors.New("the clone's network slot has no namespace for the secret proxy")
	}
	if err := cfg.Zone(ns); err != nil {
		return "", fmt.Errorf("open the secret proxy in %s: %w", ns, err)
	}
	return ns, nil
}

// ProxyNetSlot is an optional interface implemented by clones backed by a host network slot
// (vmClone on Linux, and fakes in unit tests).
type ProxyNetSlot interface {
	SlotAddr() netip.Addr
	SetProxy(httpAddr, httpsAddr netip.AddrPort, strict bool) error
	SetDNS(resolver netip.AddrPort) error
}

// connForgetter is an optional interface of clones whose slot can end its tracked connections.
type connForgetter interface {
	ForgetConnections() error
}

// CAInstaller is an optional interface implemented by clones that can install a sandbox's public
// ephemeral egress CA certificate inside the guest trust store.
type CAInstaller interface {
	InstallCA(ctx context.Context, certPEM []byte) error
}

// GuestEgressCAPaths matches the paths written by odr-guest and /usr/local/bin/blink-trust-ca.
const (
	guestEgressCAPath = "/run/blink/egress-ca.crt"
	guestCABundlePath = "/run/blink/ca-bundle.crt"
)

// SetSecretProxy attaches the host secret egress proxy manager to m. On a jailed (shared) runtime, whose sandboxes run
// in per-team network namespaces, it needs cfg.Zone, so each team's sandboxes reach the proxy only through listeners
// in their own namespace; without it the proxy is ignored there.
func (m *Manager) SetSecretProxy(p *secretproxy.Manager, cfg SecretProxyConfig) {
	if m.isShared() && cfg.Zone == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.secretProxy = p
	m.secretProxyCfg = cfg
}

// HasSecretProxy reports whether the host secret egress proxy manager is attached and active on m.
func (m *Manager) HasSecretProxy() bool {
	proxy, _ := m.secretProxyState()
	return proxy != nil
}

func (m *Manager) secretProxyState() (*secretproxy.Manager, SecretProxyConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.secretProxy, m.secretProxyCfg
}

// ApplySecretPolicy validates and applies a live secret egress policy to sandbox id without
// restarting its VM. Real secret values stay strictly in host RAM; only the public ephemeral CA
// certificate is delivered into the guest when first created.
func (m *Manager) ApplySecretPolicy(ctx context.Context, id string, p secretproxy.Policy) (secretproxy.PolicySummary, error) {
	return m.applySecretPolicy(ctx, id, p, false, 0, false)
}

// ReplaySecretPolicy is ApplySecretPolicy for the controller's replay over the control channel: op is the newest
// proxy-policy change the controller knew of when it read p, and a sandbox that took a newer one keeps it.
func (m *Manager) ReplaySecretPolicy(ctx context.Context, id string, p secretproxy.Policy, op int64) (secretproxy.PolicySummary, error) {
	return m.applySecretPolicy(ctx, id, p, false, op, true)
}

// ReplayRemoveSecretPolicy is RemoveSecretPolicy for the controller's replay, ordered as ReplaySecretPolicy is.
func (m *Manager) ReplayRemoveSecretPolicy(id string, op int64) error {
	return m.removeSecretPolicy(id, false, op, true)
}

// takeProxyOp orders a change of a sandbox's egress proxy policy; the caller holds s.mu. A call over the host link
// is ordered as takeNetOp orders it and kept as the newest proxy change too. A controller replay (op: the newest proxy
// change the controller knew of when it read the policy) is refused once the sandbox took a newer change, so a replay
// read before a change never undoes it.
func takeProxyOp(s *sandbox, op int64, replay bool) error {
	if replay {
		if s.proxyOp > op {
			return ErrStaleNetChange
		}
		return nil
	}
	if err := takeNetOp(s, op); err != nil {
		return err
	}
	s.proxyOp = max(s.proxyOp, op)
	return nil
}

// ErrStaleNetChange is a network change older (by its op, the controller's change mark) than one the sandbox took.
var ErrStaleNetChange = errors.New("stale_network_change: a newer network change of this sandbox was applied")

// takeNetOp checks a network change's op against the newest the sandbox took, and keeps it; the caller holds s.mu.
// Zero (a call that names none) is never refused.
func takeNetOp(s *sandbox, op int64) error {
	if op <= 0 {
		return nil
	}
	if op < s.netOp {
		return ErrStaleNetChange
	}
	s.netOp = op
	return nil
}

// ErrProtectedPolicy is a network-only replacement (no secrets scope) of a policy that holds secret rules or turns AI
// access off: that needs the secrets scope.
var ErrProtectedPolicy = errors.New("the sandbox's secret policy holds secret rules or AI settings; changing it needs the secrets scope")

// applySecretPolicy is ApplySecretPolicy; with unprotectedOnly, it replaces only a policy without secret rules and
// with AI access on, checked under the sandbox lock the replacement is made under.
func (m *Manager) applySecretPolicy(ctx context.Context, id string, p secretproxy.Policy, unprotectedOnly bool, op int64, replay bool) (secretproxy.PolicySummary, error) {
	proxy, cfg := m.secretProxyState()
	if proxy == nil {
		return secretproxy.PolicySummary{}, ErrSecretProxyDisabled
	}
	if p.SandboxID == "" {
		p.SandboxID = id
	} else if p.SandboxID != id {
		return secretproxy.PolicySummary{}, fmt.Errorf("policy sandboxId %q does not match sandbox %q", p.SandboxID, id)
	}
	if err := p.Validate(); err != nil {
		return secretproxy.PolicySummary{}, err
	}

	s, err := m.getByID(id)
	if err != nil {
		return secretproxy.PolicySummary{}, err
	}

	s.mu.Lock()
	if s.gone {
		s.mu.Unlock()
		return secretproxy.PolicySummary{}, m.goneErr()
	}
	if s.idle.wakePending != "" {
		s.mu.Unlock()
		return secretproxy.PolicySummary{}, ErrWakePending
	}
	var slotAddr netip.Addr
	var zone string
	slot, hasSlot := s.clone.(ProxyNetSlot)
	if s.idle.state != StateLocal {
		if !hasSlot {
			s.mu.Unlock()
			return secretproxy.PolicySummary{}, &secretPolicyRuntimeError{
				status: http.StatusInternalServerError,
				err:    fmt.Errorf("sandbox %s requires secret proxy but clone exposes no network slot", s.id),
			}
		}
		slotAddr = slot.SlotAddr()
		if !slotAddr.IsValid() {
			s.mu.Unlock()
			return secretproxy.PolicySummary{}, &secretPolicyRuntimeError{
				status: http.StatusInternalServerError,
				err:    fmt.Errorf("sandbox %s requires secret proxy but slot has no address", s.id),
			}
		}
		var zerr error
		if zone, zerr = proxyZone(cfg, slot); zerr != nil {
			s.mu.Unlock()
			return secretproxy.PolicySummary{}, &secretPolicyRuntimeError{status: http.StatusInternalServerError, err: zerr}
		}
	}
	if unprotectedOnly {
		if cur, ok := proxy.PolicySummary(s.id); ok && (cur.RuleCount > 0 || !cur.AIEnabled) {
			s.mu.Unlock()
			return secretproxy.PolicySummary{}, ErrProtectedPolicy
		}
	}
	if err := takeProxyOp(s, op, replay); err != nil {
		s.mu.Unlock()
		return secretproxy.PolicySummary{}, err
	}
	prevSnap := proxy.SnapshotSandbox(s.id)
	prevHadPolicy := proxy.HasPolicy(s.id)
	prevStrict := proxy.IsAllowlist(s.id)
	caCertPEM, caCreated, err := proxy.ApplyPolicyIn(zone, s.id, slotAddr, p)
	if err != nil {
		s.mu.Unlock()
		return secretproxy.PolicySummary{}, &secretPolicyRuntimeError{
			status: http.StatusInternalServerError,
			err:    err,
		}
	}
	// Raw tunnels opened under a looser policy end: an allow-list, or passthrough off, applies to them too. So do
	// proxied requests in flight to a destination the new policy refuses, a streamed response included.
	if p.Mode == secretproxy.ModeAllowlist || !p.PassthroughUnmatched {
		proxy.CloseTunnels(s.id)
	}
	proxy.EndDisallowed(s.id)
	strict := proxy.IsAllowlist(s.id)
	if s.idle.state != StateLocal {
		if err := applySlotNet(slot, cfg, true, strict); err != nil {
			proxy.RestoreSandbox(s.id, prevSnap)
			if prevHadPolicy {
				_ = applySlotNet(slot, cfg, true, prevStrict)
			} else {
				_ = applySlotNet(slot, cfg, false, false)
			}
			s.mu.Unlock()
			return secretproxy.PolicySummary{}, &secretPolicyRuntimeError{
				status: http.StatusInternalServerError,
				err:    fmt.Errorf("apply sandbox proxy network rules: %w", err),
			}
		}
		// An allow-list taking effect ends the direct flows the open policy let start (a UDP stream, a TCP connection
		// outside the proxy): strict rules check only new traffic, and the established-flow rule would keep them. The
		// strict rules stay if that fails; the change answers an error so the controller sets it again.
		if strict && (!prevStrict || s.flowsPending) {
			if f, ok := s.clone.(connForgetter); ok {
				// Pending until it succeeds: a retry of the same allow-list ends the flows a failed attempt left.
				s.flowsPending = true
				if err := f.ForgetConnections(); err != nil {
					s.secretPolicyRequired = true
					s.mu.Unlock()
					return secretproxy.PolicySummary{}, &secretPolicyRuntimeError{
						status: http.StatusInternalServerError,
						err:    fmt.Errorf("end the sandbox's direct connections: %w", err),
					}
				}
				s.flowsPending = false
			}
		}
	}
	s.secretPolicyRequired = true
	if s.idle.state == StateLocal {
		m.saveRecord(s)
	}
	// Saved before the change is answered: a restart before the next checkpoint keeps the requirement.
	if err := m.persistProxyRequired(s.id, s.netNone, s.allowVPC, true); err != nil {
		s.mu.Unlock()
		return secretproxy.PolicySummary{}, &secretPolicyRuntimeError{
			status: http.StatusInternalServerError,
			err:    fmt.Errorf("save the sandbox's proxy requirement: %w", err),
		}
	}
	clone := s.clone
	epoch := s.vmEpoch
	installer, hasInstaller := clone.(CAInstaller)
	needCA := (caCreated || !s.caInstalled) && len(caCertPEM) > 0
	isRunning := s.idle.state == StateActive || s.idle.state == ""
	canInstallNow := needCA && hasInstaller && isRunning && !s.paused
	s.mu.Unlock()

	if canInstallNow {
		if err := installer.InstallCA(ctx, caCertPEM); err != nil {
			return secretproxy.PolicySummary{}, &secretPolicyRuntimeError{
				status: http.StatusBadGateway,
				err:    fmt.Errorf("install sandbox egress CA in guest: %w", err),
			}
		}
		s.mu.Lock()
		curPEM, hasCur := proxy.CACertPEM(s.id)
		if !s.gone && s.clone == clone && s.vmEpoch == epoch && (s.idle.state == StateActive || s.idle.state == "") && hasCur && bytes.Equal(curPEM, caCertPEM) {
			s.caInstalled = true
		}
		s.mu.Unlock()
	}
	sum, _ := proxy.PolicySummary(id)
	return sum, nil
}

// RemoveSecretPolicy clears all secret rules and proxy redirection from a running sandbox.
func (m *Manager) RemoveSecretPolicy(id string) error {
	return m.removeSecretPolicy(id, false, 0, false)
}

// removeSecretPolicy is RemoveSecretPolicy; with unprotectedOnly it removes only a policy without rules and with AI
// access on (none at all still finishes the slot's cleanup), checked under the sandbox lock the removal is made under.
func (m *Manager) removeSecretPolicy(id string, unprotectedOnly bool, op int64, replay bool) error {
	proxy, cfg := m.secretProxyState()
	if proxy == nil {
		return ErrSecretProxyDisabled
	}
	s, err := m.getByID(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return m.goneErr()
	}
	if s.idle.wakePending != "" {
		return ErrWakePending
	}
	if unprotectedOnly {
		if cur, ok := proxy.PolicySummary(s.id); ok && (cur.RuleCount > 0 || !cur.AIEnabled) {
			return ErrProtectedPolicy
		}
	}
	if err := takeProxyOp(s, op, replay); err != nil {
		return err
	}
	proxy.RemovePolicy(s.id)
	if slot, ok := s.clone.(ProxyNetSlot); ok && s.idle.state != StateLocal {
		if err := applySlotNet(slot, cfg, false, false); err != nil {
			return err
		}
	}
	s.secretPolicyRequired = false
	if s.idle.state == StateLocal {
		m.saveRecord(s)
	}
	// Saved before the change is answered: a restart before the next checkpoint does not wait for a removed policy.
	return m.persistProxyRequired(s.id, s.netNone, s.allowVPC, false)
}

// AIUsage returns the sandbox's AI-provider token accounting snapshot for its owner.
func (m *Manager) AIUsage(o Owner, id string) (secretproxy.AIUsage, error) {
	if _, err := m.get(o, id); err != nil {
		return secretproxy.AIUsage{}, err
	}
	proxy, _ := m.secretProxyState()
	if proxy != nil {
		if u, ok := proxy.AIUsage(id); ok {
			return u, nil
		}
	}
	return secretproxy.AIUsage{
		SandboxID:  id,
		AIEnabled:  false,
		ByProvider: map[string]secretproxy.ProviderUsage{},
	}, nil
}

// AllAIUsage returns AI usage snapshots for every live sandbox owned by o.
func (m *Manager) AllAIUsage(o Owner) []secretproxy.AIUsage {
	infos := m.List(o)
	proxy, _ := m.secretProxyState()
	out := make([]secretproxy.AIUsage, 0, len(infos))
	for _, info := range infos {
		if proxy != nil {
			if u, ok := proxy.AIUsage(info.ID); ok {
				out = append(out, u)
				continue
			}
		}
		out = append(out, secretproxy.AIUsage{
			SandboxID:  info.ID,
			AIEnabled:  false,
			ByProvider: map[string]secretproxy.ProviderUsage{},
		})
	}
	return out
}

// HasSecretCA reports whether sandbox id has an active ephemeral egress CA on the host.
func (m *Manager) HasSecretCA(id string) bool {
	proxy, _ := m.secretProxyState()
	return proxy != nil && proxy.HasCA(id)
}

// DefaultEnv returns a defensive copy of sandbox id's create-time default environment variables
// for owner o, or (nil, nil) when the sandbox is live and has no default env.
func (m *Manager) DefaultEnv(o Owner, id string) (map[string]string, error) {
	s, err := m.get(o, id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.gone {
		s.mu.Unlock()
		return nil, m.goneErr()
	}
	env := cloneEnv(s.env)
	s.mu.Unlock()
	return env, nil
}

func (m *Manager) getByID(id string) (*sandbox, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopping {
		return nil, ErrStopping
	}
	s := m.live[id]
	if s == nil {
		return nil, ErrNotFound
	}
	return s, nil
}

func (m *Manager) unbindSecretProxy(id string) {
	proxy, _ := m.secretProxyState()
	if proxy != nil {
		proxy.UnbindSlot(id)
	}
}

func (m *Manager) removeSecretProxy(id string) {
	proxy, _ := m.secretProxyState()
	if proxy != nil {
		proxy.RemoveSandbox(id)
	}
}

// attachSecretPolicyToPausedClone installs p in host RAM and applies nftables proxy/strict/DNS
// rules on a paused clone before Resume or Activate executes guest instructions.
func (m *Manager) attachSecretPolicyToPausedClone(id string, c Clone, p secretproxy.Policy) ([]byte, error) {
	proxy, cfg := m.secretProxyState()
	if proxy == nil {
		return nil, ErrSecretProxyDisabled
	}
	slot, hasSlot := c.(ProxyNetSlot)
	if !hasSlot {
		return nil, &secretPolicyRuntimeError{
			status: http.StatusInternalServerError,
			err:    fmt.Errorf("sandbox %s requires secret proxy but clone exposes no network slot", id),
		}
	}
	addr := slot.SlotAddr()
	if !addr.IsValid() {
		return nil, &secretPolicyRuntimeError{
			status: http.StatusInternalServerError,
			err:    fmt.Errorf("sandbox %s requires secret proxy but clone slot has no address", id),
		}
	}
	zone, err := proxyZone(cfg, slot)
	if err != nil {
		return nil, &secretPolicyRuntimeError{status: http.StatusInternalServerError, err: err}
	}
	caCertPEM, _, err := proxy.ApplyPolicyIn(zone, id, addr, p)
	if err != nil {
		return nil, &secretPolicyRuntimeError{status: http.StatusInternalServerError, err: err}
	}
	if err := applySlotNet(slot, cfg, true, proxy.IsAllowlist(id)); err != nil {
		proxy.RemoveSandbox(id)
		return nil, &secretPolicyRuntimeError{
			status: http.StatusInternalServerError,
			err:    fmt.Errorf("apply sandbox proxy network rules: %w", err),
		}
	}
	return caCertPEM, nil
}

// installCAForSandbox delivers certPEM to a newly registered running sandbox without holding s.mu
// across guest I/O, then re-checks identity and vmEpoch before recording s.caInstalled.
func (m *Manager) installCAForSandbox(ctx context.Context, id string, certPEM []byte) error {
	s, err := m.getByID(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.gone {
		s.mu.Unlock()
		return m.goneErr()
	}
	clone := s.clone
	epoch := s.vmEpoch
	installer, hasInstaller := clone.(CAInstaller)
	isRunning := s.idle.state == StateActive || s.idle.state == ""
	if !hasInstaller || !isRunning || s.paused {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	if err := installer.InstallCA(ctx, certPEM); err != nil {
		return err
	}
	proxy, _ := m.secretProxyState()
	s.mu.Lock()
	curPEM, hasCur := []byte(nil), false
	if proxy != nil {
		curPEM, hasCur = proxy.CACertPEM(s.id)
	}
	if !s.gone && s.clone == clone && s.vmEpoch == epoch && (s.idle.state == StateActive || s.idle.state == "") && hasCur && bytes.Equal(curPEM, certPEM) {
		s.caInstalled = true
	}
	s.mu.Unlock()
	return nil
}

// bindSecretProxyForWakeLocked binds a paused waking clone's slot IP and installs its nftables
// proxy/strict/DNS rules strictly before Activate or Resume runs guest code. Caller holds s.mu.
func (m *Manager) bindSecretProxyForWakeLocked(s *sandbox) error {
	proxy, cfg := m.secretProxyState()
	if proxy == nil || !proxy.HasPolicy(s.id) {
		if s.secretPolicyRequired {
			return ErrSecretPolicyRequired
		}
		return nil
	}
	slot, hasSlot := s.clone.(ProxyNetSlot)
	if !hasSlot {
		return fmt.Errorf("sandbox %s requires secret proxy but clone exposes no network slot", s.id)
	}
	addr := slot.SlotAddr()
	if !addr.IsValid() {
		return fmt.Errorf("sandbox %s requires secret proxy but woken slot has no address", s.id)
	}
	zone, err := proxyZone(cfg, slot)
	if err != nil {
		return err
	}
	if !proxy.BindSlotIn(zone, s.id, addr) {
		return fmt.Errorf("sandbox %s secret proxy policy missing during wake bind", s.id)
	}
	if err := applySlotNet(slot, cfg, true, proxy.IsAllowlist(s.id)); err != nil {
		proxy.UnbindSlot(s.id)
		return fmt.Errorf("apply secret proxy slot rules before wake: %w", err)
	}
	return nil
}

// fenceUncertainWakeSecretProxyLocked isolates a sandbox whose wake ended in ErrWakeUncertain:
// strict proxy rules remain enforced on the slot while its slot binding is removed so the lingering
// VM can neither bypass the proxy nor cause secret injection. Caller holds s.mu.
func (m *Manager) fenceUncertainWakeSecretProxyLocked(s *sandbox) {
	proxy, cfg := m.secretProxyState()
	if proxy == nil || !proxy.HasPolicy(s.id) {
		return
	}
	if slot, ok := s.clone.(ProxyNetSlot); ok {
		if err := applySlotNet(slot, cfg, true, true); err != nil {
			log.Printf("error: sandbox %s: fence uncertain wake slot rules: %v", s.id, err)
		}
	}
	proxy.UnbindSlot(s.id)
}

// rebindSlotAfterFailedToLocalLocked restores the proxy slot binding when ToLocal fails and leaves
// the VM paused in its existing slot. Caller holds s.mu.
func (m *Manager) rebindSlotAfterFailedToLocalLocked(s *sandbox) {
	proxy, cfg := m.secretProxyState()
	if proxy == nil || !proxy.HasPolicy(s.id) {
		return
	}
	if slot, ok := s.clone.(ProxyNetSlot); ok {
		if addr := slot.SlotAddr(); addr.IsValid() {
			zone, err := proxyZone(cfg, slot)
			if err != nil {
				log.Printf("error: sandbox %s: rebind secret proxy slot: %v", s.id, err)
				return
			}
			proxy.BindSlotIn(zone, s.id, addr)
		}
	}
}

// ensurePendingCALocked installs the sandbox's public ephemeral CA once its VM is running if a
// policy was attached while paused/warm/local or a previous installation failed. Caller holds s.mu.
func (m *Manager) ensurePendingCALocked(ctx context.Context, s *sandbox) {
	if s.caInstalled {
		return
	}
	proxy, _ := m.secretProxyState()
	if proxy == nil || !proxy.HasPolicy(s.id) {
		return
	}
	certPEM, ok := proxy.CACertPEM(s.id)
	if !ok || len(certPEM) == 0 {
		return
	}
	installer, ok := s.clone.(CAInstaller)
	if !ok {
		return
	}
	if err := installer.InstallCA(ctx, certPEM); err != nil {
		log.Printf("sandbox %s: install pending secret proxy CA: %v", s.id, err)
		return
	}
	s.caInstalled = true
}

func validateProxyConfigForPolicy(cfg SecretProxyConfig, strict bool) error {
	if !cfg.HTTPAddr.IsValid() || !cfg.HTTPSAddr.IsValid() {
		return errors.New("secret proxy HTTP/HTTPS listener addresses are not configured")
	}
	if strict && !cfg.DNSAddr.IsValid() {
		return errors.New("secret proxy DNS listener address is not configured for allowlist mode")
	}
	return nil
}

func applySlotNet(slot ProxyNetSlot, cfg SecretProxyConfig, enableProxy, strict bool) error {
	if !enableProxy {
		if err := slot.SetProxy(netip.AddrPort{}, netip.AddrPort{}, false); err != nil {
			return err
		}
		return slot.SetDNS(netip.AddrPort{})
	}
	if err := validateProxyConfigForPolicy(cfg, strict); err != nil {
		return err
	}
	if err := slot.SetProxy(cfg.HTTPAddr, cfg.HTTPSAddr, strict); err != nil {
		return err
	}
	if strict {
		return slot.SetDNS(cfg.DNSAddr)
	}
	return slot.SetDNS(netip.AddrPort{})
}

func replySecretPolicyError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrSecretProxyDisabled) {
		reply(w, http.StatusNotImplemented, map[string]string{"error": err.Error(), "code": "secret_proxy_disabled"})
		return
	}
	var rtErr *secretPolicyRuntimeError
	if errors.As(err, &rtErr) {
		status := rtErr.status
		if status < 500 {
			status = http.StatusInternalServerError
		}
		reply(w, status, map[string]string{"error": rtErr.Error(), "code": "secret_proxy_error"})
		return
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrStopping) || errors.Is(err, ErrWakePending) {
		fail(w, err)
		return
	}
	// Never echo secret values in validation errors.
	reply(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "invalid_secret_policy"})
}

var secretProxyCAEnv = map[string]string{
	"SSL_CERT_FILE":       guestCABundlePath,
	"REQUESTS_CA_BUNDLE":  guestCABundlePath,
	"CURL_CA_BUNDLE":      guestCABundlePath,
	"GIT_SSL_CAINFO":      guestCABundlePath,
	"NODE_EXTRA_CA_CERTS": guestEgressCAPath,
	"DENO_CERT":           guestEgressCAPath,
}

// mergeSandboxEnv builds the effective environment map for an exec, background process, or PTY
// call without mutating or aliasing either the sandbox's stored defaults or the caller's map.
//
// Precedence (lowest to highest):
//  1. Sandbox create-time default env (e.g. secret-policy placeholders)
//  2. Explicit per-request env
//  3. Host secret proxy CA trust variables (when the sandbox has an active ephemeral egress CA)
func (s *Server) mergeSandboxEnv(o Owner, sandboxID string, req map[string]string) (map[string]string, error) {
	defaults, err := s.M.DefaultEnv(o, sandboxID)
	if err != nil {
		return nil, err
	}
	return mergeEnvMaps(defaults, req, s.M.HasSecretCA(sandboxID)), nil
}

// userEnvKeys are the variables the guest sets from a user's own entry when a call runs as that user.
var userEnvKeys = [...]string{"HOME", "USER", "LOGNAME"}

// mergeUserEnv is mergeSandboxEnv for a call that runs as `user`: the sandbox's defaults never set HOME, USER or
// LOGNAME then (a default HOME=/root would send the user's shell to root's home); the guest sets them from the user's
// entry, and only the call's own env may change them.
func (s *Server) mergeUserEnv(o Owner, sandboxID string, req map[string]string, user string) (map[string]string, error) {
	env, err := s.mergeSandboxEnv(o, sandboxID, req)
	if err != nil || user == "" {
		return env, err
	}
	for _, k := range userEnvKeys {
		if _, own := req[k]; !own {
			delete(env, k)
		}
	}
	return env, nil
}

func mergeEnvMaps(defaults, req map[string]string, hasCA bool) map[string]string {
	if len(defaults) == 0 && !hasCA {
		if req == nil {
			return nil
		}
		return maps.Clone(req)
	}
	capHint := len(defaults) + len(req)
	if hasCA {
		capHint += len(secretProxyCAEnv)
	}
	out := make(map[string]string, capHint)
	for k, v := range defaults {
		out[k] = v
	}
	for k, v := range req {
		out[k] = v
	}
	if hasCA {
		for k, v := range secretProxyCAEnv {
			out[k] = v
		}
	}
	return out
}

// secretPolicyAllowed restricts egress secret-policy mutation to controller-carried grants
// (unrestricted "sandbox" grants, or "sandbox:v2" grants carrying the "secrets" scope),
// plus direct unrestricted "sandbox" grants when AllowDirectSecretPolicy is set (standalone hosts and tests).
// Direct (non-carried) "sandbox:v2" grants are always rejected, even when AllowDirectSecretPolicy is true.
func (s *Server) secretPolicyAllowed(r *http.Request) bool {
	cl := claimsOf(r)
	if carried(r) {
		return cl.Scope == "sandbox" || (cl.Scope == "sandbox:v2" && cl.HasScope("secrets"))
	}
	return s.AllowDirectSecretPolicy && cl.Scope == "sandbox"
}

// networkOnlyCarried says a call is the controller's (carried, a scoped grant) and its policy holds no secret rule and
// leaves AI access on: a network allow-list only, which the controller authorized with the caller's lifecycle or
// create scope. Anything with a rule, or AI access off, needs the secrets scope.
func networkOnlyCarried(r *http.Request, p *secretproxy.Policy) bool {
	cl := claimsOf(r)
	return p != nil && carried(r) && cl.Scope == "sandbox:v2" && len(p.Rules) == 0 && p.AIEnabled &&
		(cl.HasScope("lifecycle") || cl.HasScope("create"))
}

// netOpOf is a proxy-policy writer's op (the controller's X-Odr-Net-Op, given with its lock), 0 for a call that names
// none.
func netOpOf(r *http.Request) int64 {
	if !carried(r) {
		return 0
	}
	op, err := strconv.ParseInt(r.Header.Get("X-Odr-Net-Op"), 10, 64)
	if err != nil || op < 0 {
		return 0
	}
	return op
}

// replyStaleNetChange answers a network change a newer one overtook.
func replyStaleNetChange(w http.ResponseWriter) {
	reply(w, http.StatusConflict, map[string]any{"error": map[string]any{"code": "conflict",
		"message": ErrStaleNetChange.Error(), "fix": "Read the sandbox's network policy and retry the change.", "retryable": true}})
}

// refuseSecretPolicy answers a policy change the call may not make: the secrets scope a scoped grant lacks, or the
// controller-only rule.
func refuseSecretPolicy(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	if cl.Scope == "sandbox:v2" && !cl.HasScope("secrets") {
		replyScopeRequired(w, "secrets")
		return
	}
	reply(w, http.StatusForbidden, map[string]string{
		"error": "secret_policy_controller_only: secret egress policy may only be set by the controller",
		"code":  "secret_policy_controller_only",
	})
}

func (s *Server) secretProxyRoutes(mux *http.ServeMux) {
	// The secrets scope is checked in the handlers: a network-only policy from the controller needs only lifecycle.
	mux.HandleFunc("PUT /v1/sandboxes/{id}/secret-policy", s.guard("", true, s.putSecretPolicy))
	mux.HandleFunc("DELETE /v1/sandboxes/{id}/secret-policy", s.guard("", true, s.deleteSecretPolicy))
	mux.HandleFunc("GET /v1/sandboxes/{id}/ai-usage", s.guard("read", true, s.getAIUsage))
	mux.HandleFunc("GET /v1/ai-usage", s.guard("read", false, s.listAIUsage))
}

func (s *Server) putSecretPolicy(w http.ResponseWriter, r *http.Request) {
	if !claimsOf(r).HasScope("secrets") && !claimsOf(r).HasScope("lifecycle") && !claimsOf(r).HasScope("create") {
		replyScopeRequired(w, "secrets")
		return
	}
	id := r.PathValue("id")
	if _, err := s.M.get(owner(r), id); err != nil {
		failCtx(w, r.Context(), err)
		return
	}
	var p secretproxy.Policy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&p); err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": "invalid secret policy JSON"})
		return
	}
	if !(s.secretPolicyAllowed(r) && claimsOf(r).HasScope("secrets")) && !networkOnlyCarried(r, &p) {
		refuseSecretPolicy(w, r)
		return
	}
	if p.SandboxID == "" {
		p.SandboxID = id
	} else if p.SandboxID != id {
		reply(w, http.StatusBadRequest, map[string]string{"error": "sandboxId in body must match path id"})
		return
	}
	// A network-only change (no secrets scope) replaces only a policy that holds nothing protected.
	unprotectedOnly := !(s.secretPolicyAllowed(r) && claimsOf(r).HasScope("secrets"))
	sum, err := s.M.applySecretPolicy(r.Context(), id, p, unprotectedOnly, netOpOf(r), false)
	if errors.Is(err, ErrProtectedPolicy) {
		replyScopeRequired(w, "secrets")
		return
	}
	if errors.Is(err, ErrStaleNetChange) {
		replyStaleNetChange(w)
		return
	}
	if err != nil {
		replySecretPolicyError(w, err)
		return
	}
	reply(w, http.StatusOK, sum)
}

func (s *Server) deleteSecretPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.M.get(owner(r), id); err != nil {
		failCtx(w, r.Context(), err)
		return
	}
	// Removing a policy with no rule and AI access on (a network allow-list), or finishing the cleanup where there is
	// none, is the controller's network change (a carried call with the lifecycle scope); removing one with rules, or
	// with AI access off, needs the secrets scope. Which one it is, is checked under the lock the removal is made under.
	unprotectedOnly := false
	if !(s.secretPolicyAllowed(r) && claimsOf(r).HasScope("secrets")) {
		cl := claimsOf(r)
		if !(carried(r) && cl.Scope == "sandbox:v2" && cl.HasScope("lifecycle")) {
			refuseSecretPolicy(w, r)
			return
		}
		unprotectedOnly = true
	}
	if err := s.M.removeSecretPolicy(id, unprotectedOnly, netOpOf(r), false); err != nil {
		if errors.Is(err, ErrProtectedPolicy) {
			replyScopeRequired(w, "secrets")
			return
		}
		if errors.Is(err, ErrStaleNetChange) {
			replyStaleNetChange(w)
			return
		}
		if errors.Is(err, ErrSecretProxyDisabled) {
			reply(w, http.StatusNotImplemented, map[string]string{"error": err.Error(), "code": "secret_proxy_disabled"})
			return
		}
		failCtx(w, r.Context(), err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getAIUsage(w http.ResponseWriter, r *http.Request) {
	u, err := s.M.AIUsage(owner(r), r.PathValue("id"))
	if err != nil {
		failCtx(w, r.Context(), err)
		return
	}
	reply(w, http.StatusOK, u)
}

func (s *Server) listAIUsage(w http.ResponseWriter, r *http.Request) {
	all := s.M.AllAIUsage(owner(r))
	if c := claimsOf(r); c.Sandboxes != nil && c.Sandboxes.Kind != "" && c.Sandboxes.Kind != "*" {
		switch c.Sandboxes.Kind {
		case "created":
			if c.CreatedOwner() == "" {
				all = []secretproxy.AIUsage{}
			}
		case "list":
			filtered := make([]secretproxy.AIUsage, 0, len(all))
			for _, u := range all {
				if c.Sandboxes.Contains(u.SandboxID) {
					filtered = append(filtered, u)
				}
			}
			all = filtered
		default:
			all = []secretproxy.AIUsage{}
		}
	}
	reply(w, http.StatusOK, map[string]any{"sandboxes": all})
}
