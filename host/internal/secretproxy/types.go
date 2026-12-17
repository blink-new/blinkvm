// Package secretproxy implements the host-side egress secret-injection proxy (issue 59).
//
// Real secret values and each sandbox's ephemeral TLS CA private key live strictly in host RAM.
// Guests hold only placeholders and the public CA certificate; secrets are injected on outbound
// HTTPS requests only when both TLS SNI and the HTTP Host header match a rule's allowed host
// patterns.
package secretproxy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	// KindHeader injects or swaps a secret header for matching HTTPS destinations.
	KindHeader = "header"
	// KindAIProvider swaps a placeholder model API key on allowed AI provider endpoints,
	// counts per-sandbox token usage, and obeys the sandbox's aiEnabled switch.
	KindAIProvider = "ai-provider"

	// ModeOpen allows non-matching destinations (still blocking placeholder exfiltration).
	ModeOpen = "open"
	// ModeAllowlist blocks every destination not covered by a rule's hosts or allowHosts,
	// and couples the host filtering DNS resolver to those allowed domains.
	ModeAllowlist = "allowlist"
)

// Rule defines one secret-injection or AI-provider rule for a sandbox.
// Value is host-only and must never be serialized to checkpoints, guest env, logs, or responses.
type Rule struct {
	Name        string   `json:"name"`
	Placeholder string   `json:"placeholder,omitempty"`
	Value       string   `json:"value"`
	Hosts       []string `json:"hosts"`
	Header      string   `json:"header,omitempty"`
	Prefix      string   `json:"prefix,omitempty"`
	Kind        string   `json:"kind,omitempty"`     // "header" (default) or "ai-provider"
	Provider    string   `json:"provider,omitempty"` // e.g. "openai", "anthropic", "google"
}

// Policy is the host-only control payload delivered by the controller for one sandbox.
type Policy struct {
	SandboxID string `json:"sandboxId"`
	Rules     []Rule `json:"rules"`
	AIEnabled bool   `json:"aiEnabled"`

	// Optional egress coupling fields (omitted when not set by the controller).
	// Mode is "" / "open" (default) or "allowlist".
	Mode string `json:"mode,omitempty"`
	// AllowHosts adds allowed host patterns in allowlist mode beyond those named in Rules.
	AllowHosts []string `json:"allowHosts,omitempty"`
	// AllowIPs lists explicit IP literals that may be matched by rules or allowlist mode.
	// IP literals are rejected everywhere unless explicitly named here.
	AllowIPs []string `json:"allowIPs,omitempty"`
	// PassthroughUnmatched, when true in open mode, forwards HTTPS connections whose SNI matches
	// no rule without TLS termination (still zero secret injection because real values live on the host).
	PassthroughUnmatched bool `json:"passthroughUnmatched,omitempty"`
}

// PolicySummary is the secret-free status returned to the control plane after applying a policy.
type PolicySummary struct {
	SandboxID     string   `json:"sandboxId"`
	AIEnabled     bool     `json:"aiEnabled"`
	Mode          string   `json:"mode"`
	RuleCount     int      `json:"ruleCount"`
	RuleNames     []string `json:"ruleNames"`
	CAFingerprint string   `json:"caFingerprint,omitempty"`
	HasCA         bool     `json:"hasCa"`
}

// AuditEvent records every secret injection or security refusal strictly without secret values.
type AuditEvent struct {
	TS        time.Time `json:"ts"`
	SandboxID string    `json:"sandboxId"`
	Name      string    `json:"name"`
	Host      string    `json:"host"`
	Header    string    `json:"header,omitempty"`
	Kind      string    `json:"kind"`
	Provider  string    `json:"provider,omitempty"`
	Action    string    `json:"action,omitempty"`
}

const (
	ActionInjected              = "injected"
	ActionBlockedExfiltration   = "blocked_exfiltration"
	ActionBlockedAIDisabled     = "blocked_ai_disabled"
	ActionBlockedHostMismatch   = "blocked_host_mismatch"
	ActionBlockedRedirect       = "blocked_redirect"
	ActionBlockedDisallowedHost = "blocked_disallowed_host"
	ActionBlockedPlaintext      = "blocked_plaintext"
)

// ProviderUsage aggregates AI-provider token accounting for one provider.
type ProviderUsage struct {
	Provider        string `json:"provider"`
	Requests        int64  `json:"requests"`
	BlockedRequests int64  `json:"blockedRequests,omitempty"`
	InputTokens     int64  `json:"inputTokens"`
	OutputTokens    int64  `json:"outputTokens"`
	TotalTokens     int64  `json:"totalTokens"`
}

// ModelUsage aggregates AI-provider token accounting for one provider and model.
type ModelUsage struct {
	Provider     string `json:"provider"`
	Model        string `json:"model"`
	Requests     int64  `json:"requests"`
	InputTokens  int64  `json:"inputTokens"`
	OutputTokens int64  `json:"outputTokens"`
	TotalTokens  int64  `json:"totalTokens"`
}

// AIUsage is the per-sandbox AI usage snapshot exposed at GET /v1/sandboxes/{id}/ai-usage.
type AIUsage struct {
	SandboxID       string                   `json:"sandboxId"`
	AIEnabled       bool                     `json:"aiEnabled"`
	Requests        int64                    `json:"requests"`
	BlockedRequests int64                    `json:"blockedRequests"`
	InputTokens     int64                    `json:"inputTokens"`
	OutputTokens    int64                    `json:"outputTokens"`
	TotalTokens     int64                    `json:"totalTokens"`
	ByProvider      map[string]ProviderUsage `json:"byProvider"`
	ByModel         map[string]ModelUsage    `json:"byModel,omitempty"`
	UpdatedAt       *time.Time               `json:"updatedAt,omitempty"`
}

type providerDefaults struct {
	header string
	prefix string
	hosts  []string
}

var knownProviders = map[string]providerDefaults{
	"openai": {
		header: "Authorization",
		prefix: "Bearer ",
		hosts:  []string{"api.openai.com"},
	},
	"anthropic": {
		header: "x-api-key",
		prefix: "",
		hosts:  []string{"api.anthropic.com"},
	},
	"google": {
		header: "x-goog-api-key",
		prefix: "",
		hosts:  []string{"generativelanguage.googleapis.com"},
	},
	"gemini": {
		header: "x-goog-api-key",
		prefix: "",
		hosts:  []string{"generativelanguage.googleapis.com"},
	},
}

// compiledPolicy is a validated, normalized, immutable snapshot of a sandbox's Policy.
type compiledPolicy struct {
	raw          Policy
	mode         string
	rules        []compiledRule
	allowHosts   []hostPattern
	allowIPs     map[netip.Addr]bool
	secrets      []string   // distinct non-empty real values
	scrubNeedles []string   // expanded raw and encoded real-secret variants sorted longest-first
	scrubSet     *needleSet // scrubNeedles indexed once for every response's scrub (nil without secrets)
	placeholders []string   // distinct non-empty placeholders sorted longest-first for audit scrubbing
}

type compiledRule struct {
	Rule
	hosts []hostPattern
}

type hostPattern struct {
	raw      string
	wildcard bool   // true for "*.example.com"
	domain   string // canonical exact host or base domain ("example.com")
	ip       netip.Addr
	isIP     bool
}

func (hp hostPattern) matches(host string, ip netip.Addr, isIP bool) bool {
	if hp.isIP {
		return isIP && hp.ip == ip
	}
	if isIP || host == "" {
		return false
	}
	if hp.wildcard {
		// Strict subdomain match: "*.example.com" matches "a.example.com" and "a.b.example.com",
		// never the apex "example.com" and never "evil-example.com".
		return len(host) > len(hp.domain)+1 && strings.HasSuffix(host, "."+hp.domain)
	}
	return host == hp.domain
}

// compilePolicy validates and normalizes p. It never includes secret values in error messages.
func compilePolicy(p Policy) (*compiledPolicy, error) {
	if strings.TrimSpace(p.SandboxID) == "" {
		return nil, errors.New("sandboxId is required")
	}
	mode := strings.ToLower(strings.TrimSpace(p.Mode))
	switch mode {
	case "", ModeOpen:
		mode = ModeOpen
	case ModeAllowlist:
	default:
		return nil, fmt.Errorf("invalid policy mode %q (want %q or %q)", p.Mode, ModeOpen, ModeAllowlist)
	}

	allowIPs := make(map[netip.Addr]bool, len(p.AllowIPs))
	for _, rawIP := range p.AllowIPs {
		addr, err := parseIPLiteral(rawIP)
		if err != nil {
			return nil, fmt.Errorf("invalid allowIPs entry %q: %w", rawIP, err)
		}
		allowIPs[addr] = true
	}

	cp := &compiledPolicy{
		raw:      p,
		mode:     mode,
		allowIPs: allowIPs,
	}
	cp.raw.Mode = mode

	for _, rawHost := range p.AllowHosts {
		pat, err := parseHostPattern(rawHost, allowIPs)
		if err != nil {
			return nil, fmt.Errorf("invalid allowHosts entry %q: %w", rawHost, err)
		}
		cp.allowHosts = append(cp.allowHosts, pat)
	}

	seenSecrets := map[string]bool{}
	seenPlaceholders := map[string]string{}
	cp.rules = make([]compiledRule, 0, len(p.Rules))
	for i, r := range p.Rules {
		if strings.TrimSpace(r.Name) == "" {
			return nil, fmt.Errorf("rule[%d]: name is required", i)
		}
		if r.Value == "" {
			return nil, fmt.Errorf("rule %q: value is required", r.Name)
		}
		if strings.ContainsAny(r.Value, "\r\n\x00") {
			return nil, fmt.Errorf("rule %q: value contains forbidden control characters", r.Name)
		}
		if strings.ContainsAny(r.Placeholder, "\r\n\x00") {
			return nil, fmt.Errorf("rule %q: placeholder contains forbidden control characters", r.Name)
		}
		if r.Placeholder != "" && r.Placeholder == r.Value {
			return nil, fmt.Errorf("rule %q: placeholder must differ from secret value", r.Name)
		}
		if r.Placeholder != "" {
			if prev, dup := seenPlaceholders[r.Placeholder]; dup {
				return nil, fmt.Errorf("rule %q: duplicate placeholder also used by rule %q", r.Name, prev)
			}
			seenPlaceholders[r.Placeholder] = r.Name
		}

		kind := strings.ToLower(strings.TrimSpace(r.Kind))
		if kind == "" {
			kind = KindHeader
		}
		if kind != KindHeader && kind != KindAIProvider {
			return nil, fmt.Errorf("rule %q: invalid kind %q (want %q or %q)", r.Name, r.Kind, KindHeader, KindAIProvider)
		}
		r.Kind = kind

		provider := strings.ToLower(strings.TrimSpace(r.Provider))
		if kind == KindAIProvider {
			if provider == "" {
				return nil, fmt.Errorf("rule %q: provider is required for kind %q", r.Name, KindAIProvider)
			}
			r.Provider = provider
			if def, ok := knownProviders[provider]; ok {
				if r.Header == "" {
					r.Header = def.header
				}
				if r.Prefix == "" && r.Header == def.header {
					r.Prefix = def.prefix
				}
				if len(r.Hosts) == 0 {
					r.Hosts = append([]string(nil), def.hosts...)
				}
			}
		}

		if r.Header != "" && !validHeaderName(r.Header) {
			return nil, fmt.Errorf("rule %q: invalid header name %q", r.Name, r.Header)
		}
		if r.Header == "" {
			return nil, fmt.Errorf("rule %q: header is required", r.Name)
		}
		if strings.ContainsAny(r.Prefix, "\r\n\x00") {
			return nil, fmt.Errorf("rule %q: prefix contains forbidden control characters", r.Name)
		}
		if len(r.Hosts) == 0 {
			return nil, fmt.Errorf("rule %q: at least one allowed host is required", r.Name)
		}

		cr := compiledRule{Rule: r}
		cr.hosts = make([]hostPattern, 0, len(r.Hosts))
		for _, h := range r.Hosts {
			pat, err := parseHostPattern(h, allowIPs)
			if err != nil {
				return nil, fmt.Errorf("rule %q: invalid host pattern %q: %w", r.Name, h, err)
			}
			cr.hosts = append(cr.hosts, pat)
		}
		cp.rules = append(cp.rules, cr)
		if !seenSecrets[r.Value] {
			seenSecrets[r.Value] = true
			cp.secrets = append(cp.secrets, r.Value)
		}
	}
	cp.scrubNeedles = expandSecrets(cp.secrets)
	cp.scrubSet = newNeedleSet(cp.scrubNeedles)
	if len(seenPlaceholders) > 0 {
		phs := make([]string, 0, len(seenPlaceholders))
		for ph := range seenPlaceholders {
			phs = append(phs, ph)
		}
		cp.placeholders = sortLongestFirst(phs)
	}
	return cp, nil
}

// Validate checks a Policy without mutating any state.
func (p Policy) Validate() error {
	_, err := compilePolicy(p)
	return err
}

func (cr compiledRule) matchesHost(host string, ip netip.Addr, isIP bool) bool {
	for _, hp := range cr.hosts {
		if hp.matches(host, ip, isIP) {
			return true
		}
	}
	return false
}

func (cp *compiledPolicy) hostAllowedInAllowlist(host string, ip netip.Addr, isIP bool) bool {
	for _, hp := range cp.allowHosts {
		if hp.matches(host, ip, isIP) {
			return true
		}
	}
	for _, cr := range cp.rules {
		if cr.Kind == KindAIProvider && !cp.raw.AIEnabled {
			continue
		}
		if cr.matchesHost(host, ip, isIP) {
			return true
		}
	}
	return false
}

func (cp *compiledPolicy) matchesAnyRule(host string, ip netip.Addr, isIP bool) bool {
	for _, cr := range cp.rules {
		if cr.matchesHost(host, ip, isIP) {
			return true
		}
	}
	return false
}

func (cp *compiledPolicy) matchesAnyAIRule(host string, ip netip.Addr, isIP bool) (compiledRule, bool) {
	for _, cr := range cp.rules {
		if cr.Kind == KindAIProvider && cr.matchesHost(host, ip, isIP) {
			return cr, true
		}
	}
	return compiledRule{}, false
}

// ValidateHostPattern checks whether pattern is an allowed host pattern: an exact DNS hostname
// or strict subdomain wildcard ("*.example.com"). Bare "*", multi-wildcards, partial-label
// wildcards, TLD wildcards ("*.com"), ports, userinfo, and IP literals (unless listed in allowIPs)
// are rejected.
func ValidateHostPattern(pattern string, allowIPs []string) error {
	allowed := make(map[netip.Addr]bool, len(allowIPs))
	for _, raw := range allowIPs {
		addr, err := parseIPLiteral(raw)
		if err != nil {
			return err
		}
		allowed[addr] = true
	}
	_, err := parseHostPattern(pattern, allowed)
	return err
}

func parseHostPattern(pattern string, allowIPs map[netip.Addr]bool) (hostPattern, error) {
	if pattern == "" {
		return hostPattern{}, errors.New("empty host pattern")
	}
	if hasForbiddenHostChars(pattern) {
		return hostPattern{}, errors.New("host pattern contains forbidden characters")
	}
	if strings.Contains(pattern, ":") && !strings.HasPrefix(pattern, "[") {
		// Reject host:port or bare IPv6 unless it's a valid explicitly allowed IPv6 literal.
		if addr, err := parseIPLiteral(pattern); err == nil {
			if !allowIPs[addr] {
				return hostPattern{}, errors.New("IP literal is not explicitly allowed")
			}
			return hostPattern{raw: pattern, ip: addr, isIP: true}, nil
		}
		return hostPattern{}, errors.New("host pattern must not include a port")
	}
	if strings.HasPrefix(pattern, "[") {
		addr, err := parseIPLiteral(pattern)
		if err != nil {
			return hostPattern{}, errors.New("invalid bracketed IP literal")
		}
		if !allowIPs[addr] {
			return hostPattern{}, errors.New("IP literal is not explicitly allowed")
		}
		return hostPattern{raw: pattern, ip: addr, isIP: true}, nil
	}

	if pattern == "*" || pattern == "*." {
		return hostPattern{}, errors.New("catch-all wildcard '*' is forbidden")
	}
	wildcard := false
	base := pattern
	if strings.HasPrefix(pattern, "*.") {
		wildcard = true
		base = pattern[2:]
	}
	if strings.Contains(base, "*") {
		return hostPattern{}, errors.New("wildcards are allowed only as a single leading '*.' label")
	}

	if addr, ok := tryParseIPv4OrNumeric(base); ok {
		if wildcard {
			return hostPattern{}, errors.New("wildcard IP patterns are forbidden")
		}
		if !addr.IsValid() || !allowIPs[addr] {
			return hostPattern{}, errors.New("IP literal is not explicitly allowed")
		}
		return hostPattern{raw: pattern, ip: addr, isIP: true}, nil
	}

	canon, err := canonicalDNSName(base)
	if err != nil {
		return hostPattern{}, err
	}
	if wildcard && !strings.Contains(canon, ".") {
		return hostPattern{}, errors.New("wildcard pattern must specify at least a two-label base domain (e.g. '*.example.com')")
	}
	return hostPattern{raw: pattern, wildcard: wildcard, domain: canon}, nil
}

// parseRequestHost extracts and strictly validates the host (and optional port) from an HTTP Host
// header, URL authority, CONNECT target, or TLS SNI.
func parseRequestHost(raw string, allowPort bool, allowIPs map[netip.Addr]bool) (host string, ip netip.Addr, isIP bool, port int, err error) {
	if raw == "" {
		return "", netip.Addr{}, false, 0, errors.New("empty host")
	}
	if hasForbiddenHostChars(raw) {
		return "", netip.Addr{}, false, 0, errors.New("host contains forbidden characters")
	}
	if strings.Contains(raw, "*") {
		return "", netip.Addr{}, false, 0, errors.New("wildcard in request host")
	}

	hostPart := raw
	if strings.HasPrefix(raw, "[") {
		if strings.Contains(raw, "]:") {
			if !allowPort {
				return "", netip.Addr{}, false, 0, errors.New("port not allowed here")
			}
			h, pStr, splitErr := net.SplitHostPort(raw)
			if splitErr != nil {
				return "", netip.Addr{}, false, 0, errors.New("malformed bracketed host:port")
			}
			p, pErr := parsePort(pStr)
			if pErr != nil {
				return "", netip.Addr{}, false, 0, pErr
			}
			hostPart, port = h, p
		} else {
			if !strings.HasSuffix(raw, "]") {
				return "", netip.Addr{}, false, 0, errors.New("malformed bracketed IPv6 host")
			}
			hostPart = raw[1 : len(raw)-1]
		}
		addr, parseErr := netip.ParseAddr(hostPart)
		if parseErr != nil || !addr.Is6() {
			return "", netip.Addr{}, false, 0, errors.New("invalid IPv6 literal")
		}
		addr = addr.Unmap()
		if !allowIPs[addr] {
			return "", netip.Addr{}, false, 0, errors.New("IP literal rejected")
		}
		return addr.String(), addr, true, port, nil
	}

	if strings.Count(raw, ":") == 1 {
		if !allowPort {
			return "", netip.Addr{}, false, 0, errors.New("port not allowed here")
		}
		h, pStr, splitErr := net.SplitHostPort(raw)
		if splitErr != nil {
			return "", netip.Addr{}, false, 0, errors.New("malformed host:port")
		}
		p, pErr := parsePort(pStr)
		if pErr != nil {
			return "", netip.Addr{}, false, 0, pErr
		}
		hostPart, port = h, p
	} else if strings.Count(raw, ":") > 1 {
		// Bare IPv6 without brackets (valid only when port not expected and IP explicitly allowed).
		addr, parseErr := netip.ParseAddr(raw)
		if parseErr != nil {
			return "", netip.Addr{}, false, 0, errors.New("malformed host")
		}
		addr = addr.Unmap()
		if !allowIPs[addr] {
			return "", netip.Addr{}, false, 0, errors.New("IP literal rejected")
		}
		return addr.String(), addr, true, 0, nil
	}

	if addr, numeric := tryParseIPv4OrNumeric(hostPart); numeric {
		if !addr.IsValid() || !allowIPs[addr] {
			return "", netip.Addr{}, false, 0, errors.New("IP literal rejected")
		}
		return addr.String(), addr, true, port, nil
	}

	canon, err := canonicalDNSName(hostPart)
	if err != nil {
		return "", netip.Addr{}, false, 0, err
	}
	return canon, netip.Addr{}, false, port, nil
}

func parsePort(pStr string) (int, error) {
	if pStr == "" {
		return 0, errors.New("empty port")
	}
	for i := 0; i < len(pStr); i++ {
		if pStr[i] < '0' || pStr[i] > '9' {
			return 0, errors.New("non-numeric port")
		}
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, errors.New("port out of range")
	}
	return p, nil
}

func parseIPLiteral(raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, errors.New("not a valid IP address")
	}
	return addr.Unmap(), nil
}

// tryParseIPv4OrNumeric returns (addr, true) for a standard IPv4 literal, or (invalid, true)
// for obfuscated numeric IP literals (decimal integer, hex 0x..., octal 0177.0.0.1, all-numeric TLD).
func tryParseIPv4OrNumeric(s string) (netip.Addr, bool) {
	trimmed := strings.TrimSuffix(s, ".")
	if trimmed == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap(), true
	}
	labels := strings.Split(trimmed, ".")
	// Any DNS name whose final label is all-numeric (or hex 0x...) is rejected as an obfuscated IP literal.
	last := labels[len(labels)-1]
	if isNumericLabel(last) {
		return netip.Addr{}, true
	}
	// Also reject if every label looks numeric (e.g., octal/hex IPv4 forms).
	allNum := true
	for _, l := range labels {
		if !isNumericLabel(l) {
			allNum = false
			break
		}
	}
	if allNum {
		return netip.Addr{}, true
	}
	return netip.Addr{}, false
}

func isNumericLabel(l string) bool {
	if l == "" {
		return false
	}
	lower := strings.ToLower(l)
	if strings.HasPrefix(lower, "0x") && len(lower) > 2 {
		for i := 2; i < len(lower); i++ {
			c := lower[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(l); i++ {
		if l[i] < '0' || l[i] > '9' {
			return false
		}
	}
	return true
}

func canonicalDNSName(s string) (string, error) {
	// Allow a single trailing FQDN dot, never ".." or leading ".".
	if strings.HasSuffix(s, ".") {
		s = s[:len(s)-1]
	}
	if s == "" || len(s) > 253 {
		return "", errors.New("invalid hostname length")
	}
	lower := strings.ToLower(s)
	labels := strings.Split(lower, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("invalid hostname label")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("hostname label cannot start or end with hyphen")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("invalid character in hostname")
			}
		}
	}
	return lower, nil
}

func hasForbiddenHostChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f {
			return true
		}
		switch c {
		case '@', '/', '\\', '?', '#', '%', ',', ';', '"', '\'', '<', '>':
			return true
		}
	}
	return false
}

// validHeaderName checks RFC 7230 token characters and forbids Host or hop-by-hop smuggling targets.
func validHeaderName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	switch strings.ToLower(name) {
	case "host", "content-length", "transfer-encoding", "connection", "upgrade":
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '!' || c == '#' || c == '$' ||
			c == '%' || c == '&' || c == '\'' || c == '*' || c == '+' || c == '^' ||
			c == '`' || c == '|' || c == '~'
		if !ok {
			return false
		}
	}
	return true
}
