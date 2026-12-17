package sbx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/secretproxy"
)

// SandboxScope restricts which sandboxes a host grant may access: "*" (all of the session's),
// "created" (only sandboxes created by this token's kid), or a specific non-empty list of sandbox IDs.
type SandboxScope struct {
	Kind string // "*", "created", or "list"
	IDs  []string
}

// MarshalJSON encodes SandboxScope as "*", "created", or a JSON array of sandbox IDs.
func (s SandboxScope) MarshalJSON() ([]byte, error) {
	switch s.Kind {
	case "", "*":
		return json.Marshal("*")
	case "created":
		return json.Marshal("created")
	case "list":
		return json.Marshal(s.IDs)
	default:
		return nil, fmt.Errorf("unknown sandbox scope kind %q", s.Kind)
	}
}

// UnmarshalJSON decodes "*", "created", or a non-empty list of sandbox IDs (explicit JSON null is rejected).
func (s *SandboxScope) UnmarshalJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return errors.New("sandboxes cannot be null")
	}
	var str string
	if json.Unmarshal(data, &str) == nil {
		if str == "*" || str == "created" {
			s.Kind = str
			s.IDs = nil
			return nil
		}
		return fmt.Errorf("invalid sandboxes value %q", str)
	}
	var ids []string
	if err := json.Unmarshal(data, &ids); err != nil || len(ids) == 0 || len(ids) > 100 {
		return errors.New("sandboxes must be \"*\", \"created\", or a non-empty list of sandbox IDs")
	}
	for _, id := range ids {
		if id == "" || len(id) > 80 {
			return errors.New("invalid sandbox ID in sandboxes claim")
		}
	}
	s.Kind = "list"
	s.IDs = ids
	return nil
}

// Contains reports whether id is in an explicit sandbox list.
func (s *SandboxScope) Contains(id string) bool {
	if s == nil || s.Kind != "list" {
		return false
	}
	for _, x := range s.IDs {
		if x == id {
			return true
		}
	}
	return false
}

// validGrantScopes are the 7 scopes a signed host grant may list (issue 597).
var validGrantScopes = map[string]bool{
	"create":    true,
	"read":      true,
	"exec":      true,
	"write":     true,
	"lifecycle": true,
	"fork":      true,
	"secrets":   true,
}

// Claims are what a sandbox token grants. The control plane signs them; the host checks them by itself. The contract
// is in docs/design/sandbox-start.md and issue 597.
type Claims struct {
	Team string `json:"team"`
	// Session is the client session the token belongs to: a sandbox is reachable only with tokens of the team and
	// session that created it.
	Session string `json:"session"`
	Scope   string `json:"scope"`
	// Exp is the expiry in Unix seconds, at most MaxTokenLife after issue (and never past the API token's expiry).
	Exp int64 `json:"exp"`
	// Carried is set only on the tokens the controller mints for a call it carries over the host link, never on a
	// session grant's token: only such a call may choose the new sandbox's ID.
	Carried bool `json:"carried,omitempty"`
	// Scopes are the fine-grained scopes granted to this token (issue 597). Nil on legacy unrestricted team grants.
	Scopes []string `json:"scopes,omitempty"`
	// Sandboxes restricts which sandboxes this grant may touch ("*", "created", or a list of IDs). Nil means "*".
	Sandboxes *SandboxScope `json:"sandboxes,omitempty"`
	// TokenKid is the API token kid that minted this grant, used for `sandboxes: "created"` and token revocation.
	TokenKid string `json:"kid,omitempty"`
	// ParentKid is the parent team API key kid that minted a child/envd/traffic grant, so revoking the parent key
	// (`tok:<team>:<parentKid>`) immediately revokes all regional-edge grants derived from it.
	ParentKid string `json:"parentKid,omitempty"`
	// Owner is the shared ownership group for `sandboxes: "created"` across child-token rotations (defaults to TokenKid).
	Owner string `json:"owner,omitempty"`
	// Mask is set only on a carried call's token: the Host a port's app sees in place of the one asked for (E2B's
	// network.maskRequestHost). Signed by the controller, so no caller can name it.
	Mask string `json:"mask,omitempty"`
	// Jailed says the deployment's hosts serve several teams, so only a jailed host may honour this token: it comes
	// signed as "v2." (hosts from before it refuse that), and an unjailed host refuses it (Verifier.SetJailed).
	Jailed bool `json:"jailed,omitempty"`
	// EdgeDirect marks a controller-minted regional-edge data-plane token (`dataplane`, `envd`, `traffic`, `public-port`):
	// requires `v2.` + `Jailed`, never permits `create`, and enforces the 20 s fail-closed control-plane policy lease.
	EdgeDirect bool `json:"edgeDirect,omitempty"`
	// Host, on a controller-minted regional-edge `dataplane` token, names the pool host where the sandbox was placed so
	// `odr-edge` can route fresh regional creates directly to that CA-pinned host with zero RefreshOnMiss. On a
	// front-door `envd` or `traffic` grant (which lives up to a day) it holds only until HostUntil.
	Host string `json:"host,omitempty"`
	// HostUntil (Unix seconds), on a front-door `envd` or `traffic` grant only: after it, `odr-edge` no longer routes by
	// Host, since the sandbox may have moved hosts (a resume elsewhere mints a new grant naming the new host).
	HostUntil int64 `json:"hostUntil,omitempty"`
	// TokenExp (Unix seconds), on a regional-edge `dataplane` grant whose API token expires: that token's own expiry.
	// The grant only admits (a minute), so the streams it opened end at TokenExp instead (watchWithOptions).
	TokenExp int64 `json:"tokenExp,omitempty"`
}

// CreatedOwner returns the ownership key for `sandboxes: "created"` (Owner when rotated, else TokenKid).
func (c Claims) CreatedOwner() string {
	if c.Owner != "" {
		return c.Owner
	}
	return c.TokenKid
}

// HasScope reports whether the claims grant scope. Nil Scopes (legacy grants) allow all scopes; an explicit empty
// slice denies all scopes.
func (c Claims) HasScope(scope string) bool {
	if c.Scopes == nil {
		return true
	}
	for _, s := range c.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// MaxTokenLife is the longest a standard session or native data-plane token may live; hosts refuse one whose expiry is further away.
const MaxTokenLife = 5 * time.Minute

// MaxEdgeTokenLife is the longest an edge-direct E2B `envd`/`traffic`/`public-port` grant may live (stock E2B SDKs do
// not rotate `envdAccessToken` mid-sandbox; immediate revocation push + 20 s fail-closed policy lease bound enforcement).
const MaxEdgeTokenLife = 24 * time.Hour

// PolicyLeaseTimeout is the fail-closed staleness ceiling for regional-edge direct data-plane calls (matches main's <=20 s bar).
const PolicyLeaseTimeout = 20 * time.Second

// TokenRevokePrefix marks a token-kid revocation entry inside Verifier.Revoke (distinct from "ses_..." session IDs).
const TokenRevokePrefix = "tok:"

// SandboxRevokePrefix marks a per-sandbox revocation entry ("sbx:<team>:<sandboxId>") inside Verifier.Revoke.
const SandboxRevokePrefix = "sbx:"

func sandboxRevokeKey(team, id string) string {
	return SandboxRevokePrefix + team + ":" + id
}

// Owner is who a sandbox belongs to. TokenOwner, when non-empty, restricts access under m.mu to live and ended
// sandboxes whose createdByToken matches TokenOwner (for grants with sandboxes: "created").
type Owner struct {
	Team       string
	Session    string
	TokenOwner string `json:"-"`
}

func (o Owner) base() Owner { return Owner{Team: o.Team, Session: o.Session} }

func (o Owner) sameSession(other Owner) bool {
	return o.Team == other.Team && o.Session == other.Session
}

func (o Owner) allows(team, session, createdBy string) error {
	if o.Team != team || o.Session != session {
		return ErrNotFound
	}
	if o.TokenOwner != "" && createdBy != o.TokenOwner {
		return ErrForbidden
	}
	return nil
}

func tokenRevokeKey(team, kid string) string {
	return TokenRevokePrefix + team + ":" + kid
}

func claimFieldState(raw map[string]json.RawMessage, key string) (present, isNull bool) {
	for k, v := range raw {
		if !strings.EqualFold(k, key) {
			continue
		}
		present = true
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			isNull = true
		}
	}
	return present, isNull
}

type authState struct {
	mu     sync.Mutex
	reason string // "", "token_expired", or "token_revoked"
}

func (a *authState) set(reason string) {
	a.mu.Lock()
	if a.reason == "" {
		a.reason = reason
	}
	a.mu.Unlock()
}

func (a *authState) Reason() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reason
}

type activeWatch struct {
	id           uint64
	team         string
	session      string
	tokenKid     string
	parentKid    string
	sandboxIDs   []string
	carried      bool
	edgeDirect   bool
	ignoreExpiry bool
	exp          int64
	timerGen     uint64
	cancel       func(reason string)
	timer        *time.Timer
}

// authHandle allows a long-lived connection (such as an interactive PTY WebSocket) to extend its deadline when the
// client presents a fresh, valid grant before the current 5-minute grant expires.
type authHandle struct {
	v  *Verifier
	id uint64
}

func (h *authHandle) renew(c Claims) bool {
	if h == nil || h.v == nil {
		return false
	}
	return h.v.renewWatch(h.id, c)
}

// Verifier checks tokens of the form "v1.<base64url claims>.<base64url Ed25519 signature of 'v1.<claims>'>" with
// the deployment's public key, keeps a small cache so a session's calls verify its token once, refuses the tokens
// of revoked sessions and tokens, and cancels active streams when their grant expires or is revoked.
type Verifier struct {
	now func() time.Time
	mu  sync.RWMutex
	// pubs is the key set: a token verifies if any key verifies it. A rotation replaces the whole set at once.
	pubs []ed25519.PublicKey
	// gen counts key-set changes: a check made against one set is cached only while that set is still in force.
	gen     uint64
	cache   map[string]Claims
	revoked map[string]time.Time
	// active tracks live requests/streams so Revoke or expiry cancels them within the 5-minute bound.
	nextWatch uint64
	active    map[uint64]*activeWatch
	// checked, for tests, runs after a signature check and before its result is applied.
	checked func()
	// jailed says this host launches every VM in its team's own trust domain: only then does it honour a token
	// marked Jailed (a deployment whose hosts serve several teams).
	jailed bool
	// Policy state synced from the controller (WS push + 5 s pull) for regional-edge direct data-plane enforcement.
	killSwitch         bool
	teamBlocked        map[string]string
	policyVersion      int64
	policySyncedAt     time.Time
	requirePolicyLease bool
}

// SetJailed tells the verifier this host jails every VM in its team's trust domain, so it may honour tokens marked
// Jailed. Call it once, before serving.
func (v *Verifier) SetJailed(jailed bool) {
	v.mu.Lock()
	v.jailed = jailed
	v.mu.Unlock()
}

// SetRequirePolicyLease enforces the 20 s fail-closed policy lease on all non-carried direct tokens (used by odr-edge).
func (v *Verifier) SetRequirePolicyLease(on bool) {
	v.mu.Lock()
	v.requirePolicyLease = on
	v.mu.Unlock()
}

// SetPolicyState applies a controller-pushed policy snapshot (global kill switch + blocked teams + monotonic policy
// version + local monotonic sync timestamp), evicts newly-blocked cached tokens, and immediately cancels active streams
// for affected teams (or all teams on kill switch). Stale lower policyVersion snapshots are ignored.
func (v *Verifier) SetPolicyState(killSwitch bool, blockedTeams map[string]string, policyVersion int64, syncedAt time.Time) {
	var toCancel []struct {
		fn     func(string)
		reason string
	}
	v.mu.Lock()
	if policyVersion > 0 && policyVersion < v.policyVersion {
		v.mu.Unlock()
		return
	}
	if policyVersion > 0 {
		v.policyVersion = policyVersion
	}
	becameStricter := !v.killSwitch && killSwitch
	v.killSwitch = killSwitch
	if len(blockedTeams) == 0 {
		v.teamBlocked = nil
	} else {
		cp := make(map[string]string, len(blockedTeams))
		for team, reason := range blockedTeams {
			if team != "" && reason != "" {
				cp[team] = reason
				if v.teamBlocked[team] != reason {
					becameStricter = true
				}
			}
		}
		v.teamBlocked = cp
	}
	if !syncedAt.IsZero() && (v.policySyncedAt.IsZero() || syncedAt.After(v.policySyncedAt)) {
		v.policySyncedAt = syncedAt
	}
	if becameStricter {
		for tok, c := range v.cache {
			if !c.Carried && (v.killSwitch || v.teamBlocked[c.Team] != "") {
				delete(v.cache, tok)
			}
		}
		for id, w := range v.active {
			if w.carried {
				continue
			}
			reason := ""
			if v.killSwitch {
				reason = "service_paused"
			} else if r := v.teamBlocked[w.team]; r != "" {
				reason = r
			}
			if reason != "" {
				w.timerGen++
				if w.timer != nil {
					w.timer.Stop()
				}
				delete(v.active, id)
				toCancel = append(toCancel, struct {
					fn     func(string)
					reason string
				}{fn: w.cancel, reason: reason})
			}
		}
	}
	v.mu.Unlock()
	for _, item := range toCancel {
		item.fn(item.reason)
	}
}

// TouchPolicySync refreshes the policy-sync timestamp on an unchanged 304 poll or control-channel heartbeat.
func (v *Verifier) TouchPolicySync(syncedAt time.Time) {
	if syncedAt.IsZero() {
		return
	}
	v.mu.Lock()
	if syncedAt.After(v.policySyncedAt) {
		v.policySyncedAt = syncedAt
	}
	v.mu.Unlock()
}

// PolicySyncedAt returns the most recent controller policy sync timestamp observed by the verifier.
func (v *Verifier) PolicySyncedAt() time.Time {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.policySyncedAt
}

// CheckPolicy enforces the 20 s fail-closed policy lease, global kill switch, and per-team block state for
// direct regional-edge calls (and whenever SetRequirePolicyLease is enabled). Carried controller calls bypass it.
func (v *Verifier) CheckPolicy(c Claims) (status int, code, msg string) {
	if c.Carried {
		return 0, "", ""
	}
	v.mu.RLock()
	now := v.now()
	needLease := c.EdgeDirect || v.requirePolicyLease
	syncedAt := v.policySyncedAt
	ks := v.killSwitch
	teamReason := v.teamBlocked[c.Team]
	v.mu.RUnlock()
	if needLease && (syncedAt.IsZero() || now.Sub(syncedAt) > PolicyLeaseTimeout) {
		return http.StatusServiceUnavailable, "policy_unavailable", "control-plane policy lease expired"
	}
	if ks {
		return http.StatusServiceUnavailable, "service_paused", "service is temporarily paused"
	}
	if teamReason != "" {
		if teamReason == "cap_reached" || teamReason == "egress_cap" {
			return http.StatusPaymentRequired, teamReason, "team spending or egress cap reached"
		}
		return http.StatusForbidden, teamReason, "team access is blocked"
	}
	return 0, "", ""
}

// NewVerifier takes the deployment's public key, base64url (raw 32 bytes); an empty key leaves the verifier waiting
// for one (SetKey), refusing every token until then.
func NewVerifier(publicKey string, now func() time.Time) (*Verifier, error) {
	if now == nil {
		now = time.Now
	}
	v := &Verifier{
		now:     now,
		cache:   map[string]Claims{},
		revoked: map[string]time.Time{},
		active:  map[uint64]*activeWatch{},
	}
	if publicKey != "" {
		if err := v.SetKey(publicKey); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// MaxKeys is the most keys a host accepts at once: the current one and up to three during a rotation.
const MaxKeys = 4

func parseKey(publicKey string) (ed25519.PublicKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(publicKey, "="))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("sandbox public key must be 32 bytes, base64url")
	}
	return ed25519.PublicKey(b), nil
}

// SetKey installs (or rotates to) the deployment's one public key; tokens signed with an earlier key stop working.
func (v *Verifier) SetKey(publicKey string) error {
	return v.SetKeys([]string{publicKey})
}

// SetKeys replaces the whole key set at once ("sandbox-keys"): a token verifies if any of the keys verifies it.
// Nothing changes if any key is malformed, if the list is empty, or if it holds more than MaxKeys.
func (v *Verifier) SetKeys(publicKeys []string) error {
	if len(publicKeys) == 0 || len(publicKeys) > MaxKeys {
		return fmt.Errorf("a key set holds 1 to %d keys, not %d", MaxKeys, len(publicKeys))
	}
	pubs := make([]ed25519.PublicKey, 0, len(publicKeys))
	for _, k := range publicKeys {
		p, err := parseKey(k)
		if err != nil {
			return err
		}
		pubs = append(pubs, p)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.pubs) == len(pubs) {
		same := true
		for i := range pubs {
			if !bytes.Equal(v.pubs[i], pubs[i]) {
				same = false
				break
			}
		}
		if same {
			return nil
		}
	}
	v.pubs = pubs
	v.gen++
	v.cache = map[string]Claims{}
	return nil
}

// HasKey reports whether a key is installed.
func (v *Verifier) HasKey() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.pubs) > 0
}

// CacheLen reports the number of cached verified tokens (for observability and tests).
func (v *Verifier) CacheLen() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.cache)
}

// Revoke refuses tokens for the given session IDs (or "tok:<team>:<kid>" token revocation entries) until the given time,
// drops them from the cache, and immediately cancels any open streams/terminals authenticated by them.
func (v *Verifier) Revoke(sessions []string, until time.Time) {
	var toCancel []func(string)
	v.mu.Lock()
	now := v.now()
	for s, t := range v.revoked {
		if !t.After(now) {
			delete(v.revoked, s)
		}
	}
	addedOrExtended := false
	for _, s := range sessions {
		if s != "" && until.After(v.revoked[s]) {
			v.revoked[s] = until
			addedOrExtended = true
		}
	}
	if addedOrExtended {
		for tok, c := range v.cache {
			if v.isRevokedLocked(c, now) {
				delete(v.cache, tok)
			}
		}
		for id, w := range v.active {
			if v.isWatchRevokedLocked(w, now) {
				w.timerGen++
				if w.timer != nil {
					w.timer.Stop()
				}
				delete(v.active, id)
				toCancel = append(toCancel, w.cancel)
			}
		}
	}
	v.mu.Unlock()
	for _, fn := range toCancel {
		fn("token_revoked")
	}
}

// RevokeTokens refuses every grant issued for the given team's API token kids until `until`, and immediately cancels
// any active streams/terminals authenticated by them.
func (v *Verifier) RevokeTokens(team string, kids []string, until time.Time) {
	if team == "" {
		return
	}
	entries := make([]string, 0, len(kids))
	for _, k := range kids {
		if k != "" {
			entries = append(entries, tokenRevokeKey(team, k))
		}
	}
	v.Revoke(entries, until)
}

// Reap cancels any active stream/terminal whose grant has expired or been revoked according to the verifier's clock.
func (v *Verifier) Reap() {
	type hit struct {
		fn     func(string)
		reason string
	}
	var hits []hit
	v.mu.Lock()
	now := v.now()
	for id, w := range v.active {
		reason := ""
		if v.isWatchRevokedLocked(w, now) {
			reason = "token_revoked"
		} else if !w.ignoreExpiry && w.exp <= now.Unix() {
			reason = "token_expired"
		} else if !w.carried {
			if (w.edgeDirect || v.requirePolicyLease) && (v.policySyncedAt.IsZero() || now.Sub(v.policySyncedAt) > PolicyLeaseTimeout) {
				reason = "policy_unavailable"
			} else if v.killSwitch {
				reason = "service_paused"
			} else if r := v.teamBlocked[w.team]; r != "" {
				reason = r
			}
		}
		if reason != "" {
			w.timerGen++
			if w.timer != nil {
				w.timer.Stop()
			}
			delete(v.active, id)
			hits = append(hits, hit{fn: w.cancel, reason: reason})
		}
	}
	v.mu.Unlock()
	for _, h := range hits {
		h.fn(h.reason)
	}
}

func (v *Verifier) isRevokedLocked(c Claims, now time.Time) bool {
	if until, ok := v.revoked[c.Session]; ok && until.After(now) {
		return true
	}
	if c.Team != "" && c.TokenKid != "" {
		if until, ok := v.revoked[tokenRevokeKey(c.Team, c.TokenKid)]; ok && until.After(now) {
			return true
		}
	}
	if c.Team != "" && c.ParentKid != "" {
		if until, ok := v.revoked[tokenRevokeKey(c.Team, c.ParentKid)]; ok && until.After(now) {
			return true
		}
	}
	if c.Team != "" && c.Sandboxes != nil && c.Sandboxes.Kind == "list" {
		for _, id := range c.Sandboxes.IDs {
			if until, ok := v.revoked[sandboxRevokeKey(c.Team, id)]; ok && until.After(now) {
				return true
			}
		}
	}
	return false
}

func (v *Verifier) isWatchRevokedLocked(w *activeWatch, now time.Time) bool {
	if until, ok := v.revoked[w.session]; ok && until.After(now) {
		return true
	}
	if w.team != "" && w.tokenKid != "" {
		if until, ok := v.revoked[tokenRevokeKey(w.team, w.tokenKid)]; ok && until.After(now) {
			return true
		}
	}
	if w.team != "" && w.parentKid != "" {
		if until, ok := v.revoked[tokenRevokeKey(w.team, w.parentKid)]; ok && until.After(now) {
			return true
		}
	}
	if w.team != "" {
		for _, id := range w.sandboxIDs {
			if until, ok := v.revoked[sandboxRevokeKey(w.team, id)]; ok && until.After(now) {
				return true
			}
		}
	}
	return false
}

// watch binds a request or stream context to the grant's expiry (at most MaxTokenLife = 5m) and live revocations.
func (v *Verifier) watch(ctx context.Context, c Claims) (context.Context, *authHandle, func()) {
	return v.watchWithOptions(ctx, c, false)
}

// watchWithOptions binds a request or stream context to live revocations and policy state, and optionally skips the
// post-admission expiry timer when ignoreExpiry is true (used for regional-edge dataplane grants so long-running execs
// outlive the 60 s grant while expiry is still enforced at admission and revocations/policy still cancel immediately).
// Such a grant minted for an API token that expires names that expiry (TokenExp): the stream ends then.
func (v *Verifier) watchWithOptions(ctx context.Context, c Claims, ignoreExpiry bool) (context.Context, *authHandle, func()) {
	derived, cancel := context.WithCancel(ctx)
	state := &authState{}
	cancelWith := func(reason string) {
		state.set(reason)
		cancel()
	}
	derived = context.WithValue(derived, authStateKey{}, state)
	v.mu.Lock()
	now := v.now()
	if v.isRevokedLocked(c, now) {
		v.mu.Unlock()
		cancelWith("token_revoked")
		return derived, nil, func() { cancel() }
	}
	if c.Exp <= now.Unix() {
		v.mu.Unlock()
		cancelWith("token_expired")
		return derived, nil, func() { cancel() }
	}
	if !c.Carried {
		if (c.EdgeDirect || v.requirePolicyLease) && (v.policySyncedAt.IsZero() || now.Sub(v.policySyncedAt) > PolicyLeaseTimeout) {
			v.mu.Unlock()
			cancelWith("policy_unavailable")
			return derived, nil, func() { cancel() }
		}
		if v.killSwitch {
			v.mu.Unlock()
			cancelWith("service_paused")
			return derived, nil, func() { cancel() }
		}
		if r := v.teamBlocked[c.Team]; r != "" {
			v.mu.Unlock()
			cancelWith(r)
			return derived, nil, func() { cancel() }
		}
	}
	if v.active == nil {
		v.active = map[uint64]*activeWatch{}
	}
	v.nextWatch++
	id := v.nextWatch
	var sids []string
	if c.Sandboxes != nil && c.Sandboxes.Kind == "list" {
		sids = append([]string(nil), c.Sandboxes.IDs...)
	}
	// An admission-only grant's own expiry ends nothing open, but the API token it was minted for does when it expires
	// (TokenExp): its streams end then, however far away (the token's expiry, not a grant's 5-minute life).
	exp, capped := c.Exp, true
	if ignoreExpiry && c.TokenExp > 0 {
		ignoreExpiry, exp, capped = false, c.TokenExp, false
	}
	w := &activeWatch{
		id:           id,
		team:         c.Team,
		session:      c.Session,
		tokenKid:     c.TokenKid,
		parentKid:    c.ParentKid,
		sandboxIDs:   sids,
		carried:      c.Carried,
		edgeDirect:   c.EdgeDirect,
		ignoreExpiry: ignoreExpiry,
		exp:          exp,
		timerGen:     1,
		cancel:       cancelWith,
	}
	if !ignoreExpiry {
		maxRem := MaxTokenLife
		if c.EdgeDirect && (c.Scope == "envd" || c.Scope == "traffic" || c.Scope == "public-port") {
			maxRem = MaxEdgeTokenLife
		}
		rem := time.Unix(exp, 0).Sub(now)
		if capped && rem > maxRem {
			rem = maxRem
		}
		timerGen := w.timerGen
		w.timer = time.AfterFunc(rem, func() {
			v.mu.Lock()
			cur, ok := v.active[id]
			if !ok || cur != w || cur.timerGen != timerGen {
				v.mu.Unlock()
				return
			}
			delete(v.active, id)
			v.mu.Unlock()
			cancelWith("token_expired")
		})
	}
	v.active[id] = w
	v.mu.Unlock()
	handle := &authHandle{v: v, id: id}
	cleanup := func() {
		v.mu.Lock()
		if cur, ok := v.active[id]; ok {
			cur.timerGen++
			if cur.timer != nil {
				cur.timer.Stop()
			}
			delete(v.active, id)
		}
		v.mu.Unlock()
		cancel()
	}
	return derived, handle, cleanup
}

func (v *Verifier) renewWatch(id uint64, c Claims) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	w, ok := v.active[id]
	if !ok {
		return false
	}
	now := v.now()
	if v.isRevokedLocked(c, now) || c.Exp <= now.Unix() {
		return false
	}
	if !c.Carried {
		if (c.EdgeDirect || v.requirePolicyLease) && (v.policySyncedAt.IsZero() || now.Sub(v.policySyncedAt) > PolicyLeaseTimeout) {
			return false
		}
		if v.killSwitch || v.teamBlocked[c.Team] != "" {
			return false
		}
	}
	maxRem := MaxTokenLife
	if c.EdgeDirect && (c.Scope == "envd" || c.Scope == "traffic" || c.Scope == "public-port") {
		maxRem = MaxEdgeTokenLife
	}
	// A regional-edge dataplane grant only admits, as when the watch began (watchWithOptions): the stream ends at its
	// API token's expiry (TokenExp), uncapped, or not on time at all for a token without one.
	admissionOnly := c.EdgeDirect && c.Scope == "dataplane"
	exp, capped := c.Exp, true
	if admissionOnly && c.TokenExp > 0 {
		exp, capped = c.TokenExp, false
	}
	rem := time.Unix(exp, 0).Sub(now)
	if capped && rem > maxRem {
		rem = maxRem
	}
	var sids []string
	if c.Sandboxes != nil && c.Sandboxes.Kind == "list" {
		sids = append([]string(nil), c.Sandboxes.IDs...)
	}
	w.team = c.Team
	w.session = c.Session
	w.tokenKid = c.TokenKid
	w.parentKid = c.ParentKid
	w.sandboxIDs = sids
	w.carried = c.Carried
	w.edgeDirect = c.EdgeDirect
	w.exp = exp
	w.ignoreExpiry = admissionOnly && c.TokenExp == 0
	w.timerGen++
	timerGen := w.timerGen
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	if w.ignoreExpiry {
		return true
	}
	w.timer = time.AfterFunc(rem, func() {
		v.mu.Lock()
		cur, ok := v.active[id]
		if !ok || cur != w || cur.timerGen != timerGen {
			v.mu.Unlock()
			return
		}
		delete(v.active, id)
		v.mu.Unlock()
		w.cancel("token_expired")
	})
	return true
}

var (
	errBadToken = errors.New("bad token")
	errExpired  = errors.New("token expired")
	errRevoked  = errors.New("token revoked")
	errNoKey    = errors.New("waiting for the control plane's signing key")
)

// Verify returns the token's claims when its signature, scope, owner, expiry and session hold. The signature is
// checked outside the lock; if the key set changes meanwhile, the token is checked again against the new set, so a
// token of a removed key is never accepted or cached after the rotation.
func (v *Verifier) Verify(token string) (Claims, error) {
	for range 3 {
		c, err, again := v.verifyOnce(token)
		if !again {
			return c, err
		}
	}
	return Claims{}, errBadToken // the key set kept changing under the check
}

// verifyOnce is one check against the key set in force when it starts; again says the set changed before the end.
func (v *Verifier) verifyOnce(token string) (_ Claims, _ error, again bool) {
	now := v.now()
	v.mu.RLock()
	pubs, gen := v.pubs, v.gen
	c, cached := v.cache[token]
	if len(pubs) == 0 {
		v.mu.RUnlock()
		return Claims{}, errNoKey, false
	}
	// Hot path: cached token verified under a single RLock with zero exclusive lock contention.
	if cached && v.checked == nil {
		if c.Exp > now.Unix() && !v.isRevokedLocked(c, now) {
			v.mu.RUnlock()
			return c, nil, false
		}
	}
	v.mu.RUnlock()
	if !cached {
		parts := strings.Split(token, ".")
		if len(parts) != 3 || (parts[0] != "v1" && parts[0] != "v2") {
			return Claims{}, errBadToken, false
		}
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			return Claims{}, errBadToken, false
		}
		signed := []byte(parts[0] + "." + parts[1])
		ok := false
		for _, pub := range pubs {
			if ed25519.Verify(pub, signed, sig) {
				ok = true
				break
			}
		}
		if !ok {
			return Claims{}, errBadToken, false
		}
		body, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return Claims{}, errBadToken, false
		}
		var raw map[string]json.RawMessage
		if json.Unmarshal(body, &raw) != nil || raw == nil || json.Unmarshal(body, &c) != nil {
			return Claims{}, errBadToken, false
		}
		hasScopes, scopesNull := claimFieldState(raw, "scopes")
		hasSandboxes, sandboxesNull := claimFieldState(raw, "sandboxes")
		hasKid, kidNull := claimFieldState(raw, "kid")
		_, parentKidNull := claimFieldState(raw, "parentKid")
		hasOwner, ownerNull := claimFieldState(raw, "owner")
		if scopesNull || sandboxesNull || kidNull || parentKidNull || ownerNull {
			return Claims{}, errBadToken, false
		}
		maxLife := MaxTokenLife
		if c.EdgeDirect && (c.Scope == "envd" || c.Scope == "traffic" || c.Scope == "public-port") {
			maxLife = MaxEdgeTokenLife
		}
		if c.Team == "" || c.Session == "" || c.Exp > now.Add(maxLife+time.Minute).Unix() {
			return Claims{}, errBadToken, false
		}
		// A v2 token is a jailed-only one and says so; a jailed-only token runs only on a jailed host. Signed together,
		// so neither half can be dropped: an older host refuses "v2." whole.
		v.mu.RLock()
		jailedHost := v.jailed
		v.mu.RUnlock()
		if (parts[0] == "v2") != c.Jailed || (c.Jailed && !jailedHost) {
			return Claims{}, errBadToken, false
		}
		if c.Owner != "" && c.TokenKid == "" {
			return Claims{}, errBadToken, false
		}
		switch c.Scope {
		case "sandbox":
			if c.EdgeDirect || c.ParentKid != "" || hasScopes || hasSandboxes || hasKid || hasOwner || c.Scopes != nil || c.Sandboxes != nil || c.TokenKid != "" || c.Owner != "" {
				return Claims{}, errBadToken, false
			}
		case "sandbox:v2":
			if c.EdgeDirect || !hasScopes || c.Scopes == nil || !hasSandboxes || c.Sandboxes == nil || c.TokenKid == "" {
				return Claims{}, errBadToken, false
			}
		case "dataplane", "envd", "traffic", "public-port":
			// Regional-edge data-plane grants MUST be v2 + jailed + edgeDirect, bound to an explicit sandbox list,
			// carry a token kid, and carry ONLY the strict scopes allowed for their capability.
			if parts[0] != "v2" || !c.Jailed || !c.EdgeDirect || c.Carried {
				return Claims{}, errBadToken, false
			}
			if !hasScopes || c.Scopes == nil || !hasSandboxes || c.Sandboxes == nil || c.Sandboxes.Kind != "list" || len(c.Sandboxes.IDs) == 0 || c.TokenKid == "" {
				return Claims{}, errBadToken, false
			}
			switch c.Scope {
			case "public-port":
				if len(c.Scopes) != 0 {
					return Claims{}, errBadToken, false
				}
			case "traffic":
				for _, sc := range c.Scopes {
					if sc != "read" && sc != "exec" {
						return Claims{}, errBadToken, false
					}
				}
			default: // dataplane, envd
				for _, sc := range c.Scopes {
					if sc != "read" && sc != "exec" && sc != "write" {
						return Claims{}, errBadToken, false
					}
				}
			}
		default:
			return Claims{}, errBadToken, false
		}
		for _, sc := range c.Scopes {
			if !validGrantScopes[sc] {
				return Claims{}, errBadToken, false
			}
		}
		if c.Sandboxes != nil && c.Sandboxes.Kind == "created" && c.CreatedOwner() == "" {
			return Claims{}, errBadToken, false
		}
	}
	if v.checked != nil {
		v.checked()
	}
	if c.Exp <= now.Unix() {
		v.mu.Lock()
		delete(v.cache, token)
		v.mu.Unlock()
		return Claims{}, errExpired, false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.gen != gen {
		return Claims{}, nil, true
	}
	if v.isRevokedLocked(c, now) {
		delete(v.cache, token)
		return Claims{}, errRevoked, false
	}
	if !cached {
		if len(v.cache) >= 16384 {
			nowUnix := now.Unix()
			for k, cv := range v.cache {
				if cv.Exp <= nowUnix || v.isRevokedLocked(cv, now) {
					delete(v.cache, k)
				}
			}
			if len(v.cache) >= 16384 {
				v.cache = map[string]Claims{}
			}
		}
		v.cache[token] = c
	}
	return c, nil, false
}

// KeySource decides where the token key comes from. A host with a controller takes it from the controller only: the
// launch config it wrote (publicKey), or a "sandbox-key" message later, with the API answering 503 until then. A key
// file is accepted only on a standalone host (benchmarks, development).
func KeySource(managed bool, publicKey, publicKeyFile string) (string, error) {
	if managed {
		if publicKeyFile != "" {
			return "", errors.New("sandboxApi.publicKeyFile is for standalone hosts; a host with a controller takes the key from the controller only")
		}
		return publicKey, nil
	}
	if publicKeyFile != "" {
		b, err := os.ReadFile(publicKeyFile)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	if publicKey == "" {
		return "", errors.New("a standalone host needs sandboxApi.publicKey or publicKeyFile")
	}
	return publicKey, nil
}

// Server is the host's sandbox API.
type Server struct {
	M      *Manager
	Tokens *Verifier
	// procs maps each sandbox's API pids to their guest sessions.
	procs procTable
	// ptys keeps terminals whose connection was cut, for a re-attach (ptykeep.go).
	ptys ptyKeeper
	// cpu keeps each sandbox's last CPU reading, for its CPU percent (metrics.go).
	cpu cpuSamples
	// portPools keeps one HTTP/1.1 keep-alive transport per live guestmux.Client for non-upgrade port calls (ports.go).
	portPools portPoolTable
	// DebugRoutes serves POST /v1/sandboxes/{id}/checkpoint, which checkpoints a running sandbox on demand (tests of
	// the stored state and of streams across a checkpoint).
	DebugRoutes bool
	// AllowDirectSecretPolicy permits non-carried tokens to call PUT/DELETE /v1/sandboxes/{id}/secret-policy
	// on standalone hosts and tests; production managed hosts leave this false so only the controller sets policies.
	AllowDirectSecretPolicy bool
	once                    sync.Once
	// calls serializes the starts of one call id per sandbox (callonce.go).
	calls callLocks
	// watchers holds the stop channel for each sandbox's background-call exit watcher (callonce.go).
	watchMu  sync.Mutex
	watchers map[string]chan struct{}
	// logTaps holds the background processes whose output goes on into each sandbox's runtime log (runtimelogs.go).
	logTaps logTaps
	// statusReads rate-limits read-only GET /v1/sandboxes/{id} per sandbox so a flood cannot starve pause/resume on s.mu.
	statusReads statusReadLimiter
	// started is when this daemon started, for the call rule (callonce.go); zero means daemonStarted. Tests set it.
	started time.Time
}

const (
	statusReadBurst  = 20.0
	statusReadPerSec = 20.0
)

type statusReadBucket struct {
	tokens float64
	last   time.Time
}

type statusReadLimiter struct {
	mu      sync.Mutex
	buckets map[string]*statusReadBucket
}

func (l *statusReadLimiter) allow(id string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[string]*statusReadBucket{}
	}
	b := l.buckets[id]
	if b == nil {
		b = &statusReadBucket{tokens: statusReadBurst, last: now}
		l.buckets[id] = b
	} else if dt := now.Sub(b.last).Seconds(); dt > 0 {
		b.tokens = min(statusReadBurst, b.tokens+dt*statusReadPerSec)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *statusReadLimiter) drop(id string) {
	l.mu.Lock()
	delete(l.buckets, id)
	l.mu.Unlock()
}

type teamKey struct{}
type claimsKey struct{}
type authStateKey struct{}
type authHandleKey struct{}

// carriedKey marks a request whose verified token says the controller carried it (Claims.Carried).
type carriedKey struct{}

func carried(r *http.Request) bool {
	c, _ := r.Context().Value(carriedKey{}).(bool)
	return c
}

func claimsOf(r *http.Request) Claims {
	c, _ := r.Context().Value(claimsKey{}).(Claims)
	return c
}

// Watch binds ctx to this verified grant's expiry, live revocations, and policy state (for regional odr-edge reuse).
func (v *Verifier) Watch(ctx context.Context, c Claims) (context.Context, func()) {
	derived, _, cleanup := v.watch(ctx, c)
	return derived, cleanup
}

// WatchAdmissionOnly checks grant expiry at admission only while keeping ctx bound to live revocations, kill switch,
// team blocks, and the 20 s fail-closed policy lease. Forwarded data-plane requests (such as long-running execs)
// therefore outlive a 60 s dataplane grant just as they do through the controller.
func (v *Verifier) WatchAdmissionOnly(ctx context.Context, c Claims) (context.Context, func()) {
	derived, _, cleanup := v.watchWithOptions(ctx, c, true)
	return derived, cleanup
}

// AuthCancelReason returns the revocation/expiry/policy cancellation reason attached to a Watch context, or "".
func AuthCancelReason(ctx context.Context) string {
	return authCancelReason(ctx)
}

// CheckToken verifies a bearer token and returns (claims, 0, nil) on success or (zero, httpStatus, errorBody) on failure.
func (v *Verifier) CheckToken(tok string, present bool) (Claims, int, map[string]any) {
	return v.check(tok, present)
}

func authCancelReason(ctx context.Context) string {
	st, _ := ctx.Value(authStateKey{}).(*authState)
	if st == nil {
		return ""
	}
	return st.Reason()
}

func authHandleOf(ctx context.Context) *authHandle {
	h, _ := ctx.Value(authHandleKey{}).(*authHandle)
	return h
}

func replyScopeRequired(w http.ResponseWriter, scope string) {
	reply(w, http.StatusForbidden, map[string]any{
		"error": map[string]any{
			"code":      "scope_required",
			"scope":     scope,
			"message":   fmt.Sprintf("token lacks required scope %q", scope),
			"retryable": false,
		},
	})
}

func replySandboxForbidden(w http.ResponseWriter, id string) {
	reply(w, http.StatusForbidden, map[string]any{
		"error": map[string]any{
			"code":      "forbidden",
			"message":   fmt.Sprintf("token is not allowed to access sandbox %s", id),
			"retryable": false,
		},
	})
}

func isSandboxPortPath(rawPath string) bool {
	if strings.Contains(rawPath, "..") {
		return false
	}
	rest, ok := strings.CutPrefix(rawPath, "/v1/sandboxes/")
	if !ok || rest == "" {
		return false
	}
	id, after, ok := strings.Cut(rest, "/")
	if !ok || id == "" {
		return false
	}
	return after == "ports" || strings.HasPrefix(after, "ports/")
}

func authCancelMessage(reason string) string {
	switch reason {
	case "token_revoked":
		return "token has been revoked"
	case "token_expired":
		return "token has expired"
	case "policy_unavailable":
		return "control-plane policy lease expired"
	case "service_paused":
		return "service is temporarily paused"
	case "team_suspended":
		return "team is suspended"
	case "cap_reached", "egress_cap":
		return "team spending or egress cap reached"
	default:
		return "unauthorized"
	}
}

func replyAuthCanceled(w http.ResponseWriter, reason string) {
	status := http.StatusUnauthorized
	switch reason {
	case "policy_unavailable", "service_paused":
		status = http.StatusServiceUnavailable
		w.Header().Set("Retry-After", "1")
	case "team_suspended":
		status = http.StatusForbidden
	case "cap_reached", "egress_cap":
		status = http.StatusPaymentRequired
	}
	reply(w, status, map[string]any{
		"error": map[string]any{"code": reason, "message": authCancelMessage(reason), "retryable": status == http.StatusServiceUnavailable},
	})
}

func (s *Server) allowSandbox(w http.ResponseWriter, r *http.Request, c Claims, id string) bool {
	if c.Sandboxes == nil || c.Sandboxes.Kind == "" || c.Sandboxes.Kind == "*" {
		return true
	}
	if c.Sandboxes.Kind == "list" {
		if !c.Sandboxes.Contains(id) {
			replySandboxForbidden(w, id)
			return false
		}
		return true
	}
	if c.Sandboxes.Kind == "created" {
		if c.CreatedOwner() == "" {
			replySandboxForbidden(w, id)
			return false
		}
		err := s.M.CheckSandboxAccess(owner(r), id)
		if errors.Is(err, ErrForbidden) {
			replySandboxForbidden(w, id)
			return false
		}
		if err != nil {
			reply(w, http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "not_found", "message": "sandbox not found", "retryable": false},
			})
			return false
		}
		return true
	}
	replySandboxForbidden(w, id)
	return false
}

// guard enforces required grant scope and sandbox restriction on a direct-host route.
func (s *Server) guard(scope string, checkSandbox bool, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := claimsOf(r)
		if scope != "" && !c.HasScope(scope) {
			replyScopeRequired(w, scope)
			return
		}
		if checkSandbox {
			if !s.allowSandbox(w, r, c, r.PathValue("id")) {
				return
			}
		}
		h(w, r)
	}
}

func (s *Server) filterSandboxes(c Claims, all []Info) []Info {
	if c.Sandboxes == nil || c.Sandboxes.Kind == "" || c.Sandboxes.Kind == "*" {
		return all
	}
	out := make([]Info, 0, len(all))
	for _, info := range all {
		switch c.Sandboxes.Kind {
		case "list":
			if c.Sandboxes.Contains(info.ID) {
				out = append(out, info)
			}
		case "created":
			if ownerKey := c.CreatedOwner(); ownerKey != "" && info.CreatedByToken == ownerKey {
				out = append(out, info)
			}
		}
	}
	return out
}

// Handler routes the API; every route needs a valid token and enforces grant scopes and sandbox restrictions.
func (s *Server) Handler() http.Handler {
	// A sandbox's processes go with it, however it ends.
	s.once.Do(func() {
		s.procs.ended = s.processEnded
		s.M.OnGone(func(id string) {
			s.procs.drop(id)
			s.ptys.dropSandbox(id)
			s.cpu.drop(id)
			s.stopCallWatcher(id)
			s.dropLogTaps(id)
			s.statusReads.drop(id)
		})
		s.M.OnRollback(func(id string, checkpointAt time.Time) {
			s.procs.rolledBack(id, checkpointAt)
			s.dropLogTaps(id)
		})
		s.M.OnOrphanTerminals(s.releaseOrphanTerminals)
		s.M.OnWake(s.wokeLogs)
	})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sandboxes", s.guard("create", false, s.create))
	mux.HandleFunc("POST /v1/team-templates/prepare", s.guard("create", false, s.prepareTeamTemplate))
	mux.HandleFunc("POST /v1/public-ready", s.guard("create", false, s.setPublicReady))
	mux.HandleFunc("GET /v1/sandboxes", s.guard("read", false, func(w http.ResponseWriter, r *http.Request) {
		reply(w, http.StatusOK, map[string]any{"sandboxes": s.filterSandboxes(claimsOf(r), s.M.List(owner(r)))})
	}))
	mux.HandleFunc("GET /v1/sandboxes/{id}", s.guard("read", true, s.getSandbox))
	mux.HandleFunc("POST /v1/sandboxes/{id}/exec", s.guard("exec", true, s.exec))
	mux.HandleFunc("POST /v1/sandboxes/{id}/pause", s.guard("lifecycle", true, s.pause))
	mux.HandleFunc("POST /v1/sandboxes/{id}/resume", s.guard("lifecycle", true, s.resume))
	mux.HandleFunc("POST /v1/sandboxes/{id}/fork", s.guard("fork", true, s.fork))
	mux.HandleFunc("POST /v1/sandboxes/{id}/keep", s.guard("fork", true, s.keep))
	mux.HandleFunc("GET /v1/kept", s.listKept)
	mux.HandleFunc("DELETE /v1/kept/{keptId}", s.deleteKept)
	mux.HandleFunc("DELETE /v1/sandboxes/{id}", s.guard("lifecycle", true, s.destroy))
	mux.HandleFunc("POST /v1/sandboxes/{id}/timeout", s.guard("lifecycle", true, s.timeout))
	mux.HandleFunc("POST /v1/sandboxes/{id}/idle", s.guard("lifecycle", true, s.setIdle))
	mux.HandleFunc("PUT /v1/sandboxes/{id}/env", s.guard("lifecycle", true, s.setEnv))
	mux.HandleFunc("PUT /v1/sandboxes/{id}/network", s.guard("lifecycle", true, s.setNetwork))
	if s.DebugRoutes {
		mux.HandleFunc("POST /v1/sandboxes/{id}/checkpoint", s.guard("fork", true, func(w http.ResponseWriter, r *http.Request) {
			took, err := s.M.Checkpoint(r.Context(), owner(r), r.PathValue("id"))
			if err != nil {
				failCtx(w, r.Context(), err)
				return
			}
			reply(w, http.StatusOK, map[string]any{"id": r.PathValue("id"), "tookMs": float64(took.Microseconds()) / 1000})
		}))
	}
	mux.HandleFunc("GET /v1/sandboxes/{id}/runtime-logs", s.guard("read", true, s.runtimeLogs))
	mux.HandleFunc("POST /v1/sandboxes/{id}/awake", s.guard("lifecycle", true, s.awake))
	mux.HandleFunc("DELETE /v1/sandboxes/{id}/awake", s.guard("lifecycle", true, s.awake))
	hostStats := func(fn func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
		return s.guard("read", false, func(w http.ResponseWriter, r *http.Request) {
			c := claimsOf(r)
			if c.Sandboxes != nil && c.Sandboxes.Kind != "" && c.Sandboxes.Kind != "*" {
				reply(w, http.StatusForbidden, map[string]any{
					"error": map[string]any{
						"code":      "forbidden",
						"message":   "sandbox-restricted tokens cannot read host-wide statistics",
						"retryable": false,
					},
				})
				return
			}
			fn(w, r)
		})
	}
	hostMetrics := func(fn func() any) http.HandlerFunc {
		return hostStats(func(w http.ResponseWriter, r *http.Request) {
			if s.M.isShared() {
				reply(w, http.StatusForbidden, map[string]string{"error": "host metrics are unavailable on shared hosts", "code": "forbidden"})
				return
			}
			reply(w, http.StatusOK, fn())
		})
	}
	mux.HandleFunc("GET /v1/stats", hostMetrics(func() any { return s.M.Stats() }))
	// The host's sandbox memory: what the guard counts, by state, and how resumes waited for it (issue 431).
	mux.HandleFunc("GET /v1/memory", hostMetrics(func() any { return s.M.Memory() }))
	mux.HandleFunc("GET /v1/disk", hostMetrics(func() any { return s.M.Disk() }))
	s.dataPlaneRoutes(mux)
	s.procRoutes(mux)
	s.portRoutes(mux)
	s.ptyRoutes(mux)
	s.tcpRoutes(mux)
	s.metricsRoutes(mux)
	s.archiveRoutes(mux)
	s.secretProxyRoutes(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			v := recover()
			if v == http.ErrAbortHandler {
				// An answer cut off part way (an app gone mid-body): the server, or the host link, ends the call as
				// failed, never as complete.
				panic(v)
			}
			if v != nil {
				log.Printf("sandbox API: %s %s panicked: %v\n%s", r.Method, r.URL.Path, v, debug.Stack())
				reply(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			}
		}()
		// A call the host link admitted was checked there, once, before it reserved any of the link's budget; its
		// claims come in the context, which nothing a client sends can set.
		c, verified := r.Context().Value(verifiedKey{}).(Claims)
		if !verified {
			tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				// A browser's or a runtime's WebSocket cannot set headers: the token comes in the query, as at the relay.
				tok = r.URL.Query().Get("access_token")
				ok = tok != ""
			}
			var status int
			var refusal map[string]any
			if c, status, refusal = s.Tokens.check(tok, ok); status != 0 {
				if status == http.StatusServiceUnavailable {
					w.Header().Set("Retry-After", "1")
				}
				reply(w, status, refusal)
				return
			}
			// Enforce policy lease (20 s fail-closed), kill switch, and per-team block state on direct calls.
			if pStatus, pCode, pMsg := s.Tokens.CheckPolicy(c); pStatus != 0 {
				if pStatus == http.StatusServiceUnavailable {
					w.Header().Set("Retry-After", "1")
				}
				reply(w, pStatus, map[string]any{
					"error": map[string]any{
						"code":      pCode,
						"message":   pMsg,
						"retryable": pStatus == http.StatusServiceUnavailable,
					},
				})
				return
			}
			// A `public-port` capability may touch ONLY `/v1/sandboxes/{id}/ports/...`, never exec/files/lifecycle.
			if c.Scope == "public-port" && !isSandboxPortPath(r.URL.Path) {
				reply(w, http.StatusForbidden, map[string]any{
					"error": map[string]any{"code": "forbidden", "message": "public-port token is restricted to sandbox ports", "retryable": false},
				})
				return
			}
			// A `traffic` capability is also restricted to sandbox ports.
			if c.Scope == "traffic" && !isSandboxPortPath(r.URL.Path) {
				reply(w, http.StatusForbidden, map[string]any{
					"error": map[string]any{"code": "forbidden", "message": "traffic token is restricted to sandbox ports", "retryable": false},
				})
				return
			}
			// Regional-edge data-plane grants may never call create or team-template prepare (creates stay on the controller).
			if c.EdgeDirect && r.Method == http.MethodPost && (r.URL.Path == "/v1/sandboxes" || r.URL.Path == "/v1/team-templates/prepare" || r.URL.Path == "/v1/public-ready") {
				reply(w, http.StatusForbidden, map[string]any{
					"error": map[string]any{"code": "forbidden", "message": "edge data-plane tokens cannot create sandboxes", "retryable": false},
				})
				return
			}
		}
		reqCtx := r.Context()
		var handle *authHandle
		if s.Tokens != nil {
			var stopWatch func()
			// Regional-edge dataplane grants are 60 s admission tokens; do not kill in-flight forwarded calls on wall-clock
			// expiry (revocations, kill switch, team blocks, and the 20 s policy lease still cancel immediately).
			if c.EdgeDirect && c.Scope == "dataplane" {
				reqCtx, handle, stopWatch = s.Tokens.watchWithOptions(reqCtx, c, true)
			} else {
				reqCtx, handle, stopWatch = s.Tokens.watch(reqCtx, c)
			}
			defer stopWatch()
			// A carried call's grant can be extended by the controller's renewal over the link (LinkAuth).
			if box, _ := r.Context().Value(renewBoxKey{}).(*renewBox); box != nil && verified {
				box.set(handle, c)
			}
			if reason := authCancelReason(reqCtx); reason != "" {
				replyAuthCanceled(w, reason)
				return
			}
		}
		// Owner headers are set here only, from the verified token; a client's own copies are overwritten.
		r.Header.Set("X-Odr-Team", c.Team)
		r.Header.Set("X-Odr-Session", c.Session)
		reqCtx = context.WithValue(reqCtx, claimsKey{}, c)
		reqCtx = context.WithValue(reqCtx, authHandleKey{}, handle)
		reqCtx = context.WithValue(reqCtx, carriedKey{}, c.Carried)
		mux.ServeHTTP(w, r.WithContext(reqCtx))
	})
}

// check verifies a token as every call is checked: the claims, or the status and body a refused call is answered
// with (503 until the key arrives, 401 token_expired / token_revoked / unauthorized otherwise).
func (v *Verifier) check(tok string, present bool) (Claims, int, map[string]any) {
	c, err := v.Verify(tok)
	if errors.Is(err, errNoKey) {
		return Claims{}, http.StatusServiceUnavailable, map[string]any{"error": err.Error()}
	}
	if !present {
		return Claims{}, http.StatusUnauthorized, map[string]any{"error": "unauthorized"}
	}
	if errors.Is(err, errExpired) {
		return Claims{}, http.StatusUnauthorized, map[string]any{
			"error": map[string]any{"code": "token_expired", "message": "token has expired", "retryable": false},
		}
	}
	if errors.Is(err, errRevoked) {
		return Claims{}, http.StatusUnauthorized, map[string]any{
			"error": map[string]any{"code": "token_revoked", "message": "token has been revoked", "retryable": false},
		}
	}
	if err != nil {
		return Claims{}, http.StatusUnauthorized, map[string]any{"error": "unauthorized"}
	}
	return c, 0, nil
}

// verifiedKey carries claims verified before the request reached Handler (the host link: LinkAuth).
type verifiedKey struct{}

func owner(r *http.Request) Owner {
	o := Owner{Team: r.Header.Get("X-Odr-Team"), Session: r.Header.Get("X-Odr-Session")}
	if c := claimsOf(r); c.Sandboxes != nil && c.Sandboxes.Kind == "created" {
		o.TokenOwner = c.CreatedOwner()
	}
	return o
}

func (s *Server) getSandbox(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	if !s.statusReads.allow(id, s.M.clock()) {
		w.Header().Set("Retry-After", "1")
		reply(w, http.StatusTooManyRequests, map[string]any{
			"error": map[string]any{
				"code":      "rate_limited",
				"message":   "too many status reads for this sandbox",
				"retryable": true,
			},
		})
		return
	}
	st, err := s.M.Status(owner(r), id)
	if err != nil {
		var notRunning *SandboxNotRunningError
		if errors.As(err, &notRunning) {
			reply(w, http.StatusConflict, map[string]any{
				"error": map[string]any{
					"code":      "sandbox_not_running",
					"message":   notRunning.Error(),
					"retryable": false,
				},
				"state":  notRunning.State,
				"reason": notRunning.Reason,
			})
			return
		}
		failCtx(w, r.Context(), err)
		return
	}
	reply(w, http.StatusOK, st)
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	failCtx(w, context.Background(), err)
}

func failCtx(w http.ResponseWriter, ctx context.Context, err error) {
	if reason := authCancelReason(ctx); reason != "" {
		replyAuthCanceled(w, reason)
		return
	}
	if errors.Is(err, ErrForbidden) {
		reply(w, http.StatusForbidden, map[string]any{
			"error": map[string]any{"code": "forbidden", "message": err.Error(), "retryable": false},
		})
		return
	}
	code := http.StatusInternalServerError
	switch {
	case errors.Is(err, ErrKeepSecrets), errors.Is(err, ErrKeepPolicy):
		keptError(w, http.StatusConflict, "keep_copies_secrets", err)
		return
	case errors.Is(err, ErrNetworkChanged):
		keptError(w, http.StatusConflict, "network_changed", err)
		return
	case errors.Is(err, ErrStoredUnavailable):
		w.Header().Set("Retry-After", "5")
		keptError(w, http.StatusServiceUnavailable, "stored_unavailable", err)
		return
	case errors.Is(err, ErrPauseNotStored):
		// Paused, and its save goes on: a repeated pause answers once the store holds it.
		w.Header().Set("Retry-After", "2")
		keptError(w, http.StatusServiceUnavailable, "pause_not_stored", err)
		return
	case errors.Is(err, ErrPauseFenced):
		w.Header().Set("Retry-After", "2")
		keptError(w, http.StatusServiceUnavailable, "sandbox_moved", err)
		return
	case errors.Is(err, ErrKeptFull):
		keptError(w, http.StatusInsufficientStorage, "kept_full", err)
		return
	case errors.Is(err, ErrKeptIncompatible):
		keptError(w, http.StatusConflict, "kept_incompatible", err)
		return
	case errors.Is(err, ErrKeptNotFound):
		keptError(w, http.StatusNotFound, "kept_not_found", err)
		return
	case errors.Is(err, ErrCreating):
		w.Header().Set("Retry-After", "1")
		reply(w, http.StatusConflict, map[string]any{
			"error": map[string]any{"code": "creating", "message": err.Error(), "retryable": true},
		})
		return
	case errors.Is(err, ErrTemplatePreparing):
		// The host is preparing the template.
		w.Header().Set("Retry-After", "5")
		reply(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error(), "code": "template_preparing"})
		return
	case errors.Is(err, ErrNoReadyClone):
		// A ready-only create found no ready clone here in its wait (readyWaitMs) and made nothing: the controller sends
		// it to its next host at once, so no Retry-After.
		reply(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error(), "code": "no_ready_clone"})
		return
	case errors.Is(err, ErrTemplateCapacity):
		// Another host may have room for the template.
		reply(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error(), "code": "template_capacity"})
		return
	case strings.HasPrefix(err.Error(), "template_failed"):
		reply(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error(), "code": "template_failed"})
		return
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrUnknownTemplate):
		code = http.StatusNotFound
	case errors.Is(err, ErrFull), errors.Is(err, ErrHostFull), errors.Is(err, ErrDiskFull), errors.Is(err, ErrAgentUnavailable),
		errors.Is(err, ErrWakePending), errors.Is(err, ErrStopping), errors.Is(err, ErrHostDraining), errors.Is(err, ErrEvicted):
		code = http.StatusServiceUnavailable
	case errors.Is(err, ErrExecTimeout):
		code = http.StatusGatewayTimeout
	case errors.Is(err, ErrPaused), errors.Is(err, ErrNotPaused), errors.Is(err, ErrLeaseExpired), errors.Is(err, ErrIDTaken), errors.Is(err, ErrInterrupted):
		code = http.StatusConflict
	case errors.Is(err, ErrTemplateWithoutAgent):
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "template_without_agent",
			"fix": "Create from the default template, or from a template built with POST /v1/templates: those run the agent that lets a sandbox pause when idle."})
		return
	case errors.Is(err, ErrBadID):
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "bad_id",
			"fix": "Leave out id: the host picks one. Only the controller's carried creates name an id."})
		return
	case errors.Is(err, ErrBadTeam):
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "bad_team"})
		return
	case errors.Is(err, ErrTeamNotAllowed):
		reply(w, http.StatusForbidden, map[string]string{"error": err.Error(), "code": "team_not_allowed"})
		return
	case errors.Is(err, ErrInvalidEnv):
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "invalid_env"})
		return
	case errors.Is(err, ErrBadFork):
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "bad_request"})
		return
	case errors.Is(err, ErrForkUnsupported):
		reply(w, http.StatusNotImplemented, map[string]string{"error": err.Error(), "code": "fork_unsupported"})
		return
	case errors.Is(err, ErrVolumeOperationUnsupported):
		reply(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "volume_operation_unsupported"})
		return
	case errors.Is(err, ErrVolumeUnformatted):
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "volume_unformatted"})
		return
	case errors.Is(err, ErrNetPolicyUnsupported):
		reply(w, http.StatusNotImplemented, map[string]string{"error": err.Error(), "code": "network_policy_unsupported"})
		return
	case errors.Is(err, ErrParentExpired):
		reply(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "parent_deleted"})
		return
	}
	if e, ok := errEnded(err); ok {
		reply(w, http.StatusNotFound, map[string]any{"error": err.Error(), "code": "sandbox_ended", "reason": e.Code,
			"message": e.Message, "at": e.At})
		return
	}
	if errors.Is(err, ErrInterrupted) {
		reply(w, code, map[string]string{"error": err.Error(), "code": "sandbox_interrupted",
			"fix": "Recover this sandbox on a healthy host with POST /v1/sandboxes/{id}/recover."})
		return
	}
	if errors.Is(err, ErrIDTaken) {
		reply(w, code, map[string]string{"error": err.Error(), "code": "id_taken",
			"fix": "Create again without an id, or with a new one: a sandbox id is taken once."})
		return
	}
	if errors.Is(err, ErrDiskFull) {
		w.Header().Set("Retry-After", "30") // a create goes to another host; a wake waits for room here
	}
	if errors.Is(err, ErrStopping) {
		// Answered only while a marked restart's stop runs (a final stop closes the listener at once): come back.
		w.Header().Set("Retry-After", "5")
	}
	reply(w, code, map[string]string{"error": err.Error()})
}

func ms(t0 time.Time) float64 { return float64(time.Since(t0).Microseconds()) / 1000 }

type execReply struct {
	Result
	ServerMs float64 `json:"serverMs"`
}

// create: {"template": "...", "exec": "optional first command", "fresh": false}.
func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	var body struct {
		Template string `json:"template"`
		FromKept string `json:"fromKept"`
		// FromStored restores a kept checkpoint from the store on this host (carried calls only): its chain as
		// kept-stored reported it, with the keys stored-keys sent for its keptId.
		FromStored *StoredKept `json:"fromStored,omitempty"`
		Exec       string      `json:"exec"`
		// Fresh restores a new clone even when a ready one exists (to measure that path).
		Fresh bool `json:"fresh"`
		// TTLSeconds ends the sandbox that long after its create, as at the relay (0: until destroyed).
		TTLSeconds int64 `json:"ttlSeconds"`
		// IdleSeconds is how long it stays active after its last call (absent: the host's default; 0: never idles).
		IdleSeconds *int64 `json:"idleSeconds"`
		// CheckpointSeconds is the per-sandbox periodic checkpoint interval in seconds (absent: 60; 0: off).
		CheckpointSeconds *int `json:"checkpointSeconds"`
		// AutoRecover requests automatic cross-host recovery on Spot interruption or host loss.
		AutoRecover bool `json:"autoRecover"`
		// ID is the sandbox ID the controller chose before it asked: this host's prefix, a dash and 16 hex digits, taken
		// once. Only a call the controller carried (its token's carried claim) may name one. Empty: the host picks one.
		ID string `json:"id"`
		// SecretPolicy is an optional host-only secret egress policy attached on create (carried controller calls only).
		SecretPolicy *secretproxy.Policy `json:"secretPolicy,omitempty"`
		// Env is an optional map of default environment variables (such as secret-policy placeholders)
		// merged into exec, background process, and PTY calls for this sandbox.
		Env map[string]*string `json:"env,omitempty"`
		// SecretNames are the names in Env whose values came from the API's `secrets`: kept in RAM only.
		SecretNames []string `json:"secretNames,omitempty"`
		// Workdir is where commands and terminals run that name no directory, as the relay's workdir.
		Workdir string `json:"workdir,omitempty"`
		// StartCmd starts in the background once the sandbox is made (a shell string), as the relay's startCmd.
		StartCmd string `json:"startCmd,omitempty"`
		// OnTimeout "pause" pauses the sandbox when its lifetime ends instead of ending it; "delete" (the default) ends it.
		OnTimeout string `json:"onTimeout,omitempty"`
		// TemplateSource names where a team template's root filesystem is, the first time a create names it on this
		// host (teamtemplates.go): only a carried create, or one on a standalone host, may send it.
		TemplateSource *TemplateSource `json:"templateSource,omitempty"`
		// FirstGolden names the first-create golden of the template TemplateSource says (firstcreate.go): a carried
		// create of a team's own golden that is not ready here starts from it instead, when it is ready here.
		FirstGolden string `json:"firstGolden,omitempty"`
		// RunStartHook launches /etc/e2b/start detached in the background after restoring from a first-create golden
		// whose boot held its start command back (carried native creates only; E2B creates run startCreated instead).
		RunStartHook bool `json:"runStartHook,omitempty"`
		// ExpectVCPUs and ExpectMemMiB are the size the controller held the team's quota for (a team template).
		ExpectVCPUs  int    `json:"expectVcpus,omitempty"`
		ExpectMemMiB int    `json:"expectMemMiB,omitempty"`
		ExpectSize   string `json:"expectSize,omitempty"`
		// TemplateWaitMs bounds how long the create waits for its team template's preparation (TeamTemplatesConfig.Wait
		// at most): the controller sends 1 for a create that must not wait, which goes elsewhere while it is prepared.
		TemplateWaitMs int `json:"templateWaitMs,omitempty"`
		// ReadyWaitMs marks a create the controller placed for a ready clone (a ready-only create): with none ready here it
		// waits at most this long for a fill already under way, then answers 503 no_ready_clone instead of restoring a new
		// clone, so the controller sends it to its next host inside the caller's budget. Absent (an older controller): as
		// before, up to fillWaitCap, then a new clone.
		ReadyWaitMs int `json:"readyWaitMs,omitempty"`
		// Network is the slot's part of the sandbox's network policy (netpolicy.go): mode "none" closes it, allowVpc
		// (carried calls only) opens the private ranges. An allow-list is SecretPolicy's.
		Network *netPolicy `json:"network,omitempty"`
		// AllowPublicTraffic marks sandboxes whose ports are publicly reachable via the regional edge's `public-port`
		// capability (honored on carried controller creates only).
		AllowPublicTraffic bool `json:"allowPublicTraffic,omitempty"`
		// ExtendedWakeBoost opts this sandbox into the extended 2 s hold-until-timer wake window (carried only,
		// set by the controller for Pixel computer templates whose host name is a hashed team template).
		ExtendedWakeBoost bool `json:"extendedWakeBoost,omitempty"`
		// Volumes binds microVM-native persistent EBS volumes into the sandbox (carried controller creates only;
		// direct sandbox API callers may never select raw host block devices).
		Volumes []VolumeSpec `json:"volumes,omitempty"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body) != nil || (body.Template == "" && body.FromKept == "" && body.FromStored == nil) {
		reply(w, http.StatusBadRequest, map[string]string{"error": "body must be {\"template\": ...}"})
		return
	}
	if (body.FromKept != "" || body.FromStored != nil) && !keptCarried(w, r) {
		return
	}
	if body.TTLSeconds < 0 || body.TTLSeconds > int64(MaxTTL/time.Second) {
		reply(w, http.StatusBadRequest, map[string]string{"error": "ttlSeconds must be 0 to 604800"})
		return
	}
	if body.CheckpointSeconds != nil && *body.CheckpointSeconds != 0 && (*body.CheckpointSeconds < MinCheckpointSeconds || *body.CheckpointSeconds > MaxCheckpointSeconds) {
		reply(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("checkpointSeconds must be 0 or %d to %d", MinCheckpointSeconds, MaxCheckpointSeconds),
			"code":  "bad_request",
		})
		return
	}
	if len(body.Volumes) > 0 && !carried(r) {
		reply(w, http.StatusForbidden, map[string]string{
			"code":  "volumes_controller_only",
			"error": "volumes may only be bound via controller-signed carried creates",
		})
		return
	}
	if len(body.Volumes) > 0 && (body.FromKept != "" || body.FromStored != nil) {
		reply(w, http.StatusBadRequest, map[string]string{
			"code":  "bad_request",
			"error": "volumes cannot be combined with fromKept or fromStored creates",
		})
		return
	}
	if body.ID != "" && !carried(r) {
		// A direct caller never chooses a sandbox's ID: refused rather than ignored, so a client that sends one learns
		// it at once instead of getting a sandbox under an ID it did not ask for.
		reply(w, http.StatusBadRequest, map[string]string{"error": "id_not_allowed: only the controller's carried creates may name a sandbox id",
			"code": "id_not_allowed", "fix": "Leave out id: the host picks one and returns it."})
		return
	}
	cl := claimsOf(r)
	if (body.Exec != "" || body.StartCmd != "") && !cl.HasScope("exec") {
		replyScopeRequired(w, "exec")
		return
	}
	if body.OnTimeout != "" && body.OnTimeout != "delete" && body.OnTimeout != "pause" {
		reply(w, http.StatusBadRequest, map[string]string{"error": "onTimeout must be delete or pause", "code": "bad_request"})
		return
	}
	if body.Workdir != "" && (!strings.HasPrefix(body.Workdir, "/") || len(body.Workdir) > 4096 || strings.ContainsRune(body.Workdir, 0)) {
		reply(w, http.StatusBadRequest, map[string]string{"error": "workdir must be an absolute path", "code": "bad_request"})
		return
	}
	if body.Network != nil {
		if code, out := body.Network.check(r); code != 0 {
			reply(w, code, out)
			return
		}
	}
	if len(body.StartCmd) > 64<<10 || strings.ContainsRune(body.StartCmd, 0) {
		reply(w, http.StatusBadRequest, map[string]string{"error": "startCmd must be a shell string of at most 64 KiB", "code": "bad_request"})
		return
	}
	canCreate := cl.Sandboxes == nil ||
		cl.Sandboxes.Kind == "" ||
		cl.Sandboxes.Kind == "*" ||
		(cl.Sandboxes.Kind == "created" && cl.CreatedOwner() != "") ||
		(cl.Sandboxes.Kind == "list" && carried(r) && body.ID != "" && cl.Sandboxes.Contains(body.ID))
	if !canCreate {
		reply(w, http.StatusForbidden, map[string]any{
			"error": map[string]any{
				"code":      "forbidden",
				"message":   "token is restricted to specific sandboxes and cannot create new ones",
				"retryable": false,
			},
		})
		return
	}
	if body.SecretPolicy != nil {
		// A network allow-list alone (no rule, AI access on) needs only the create scope the guard checked.
		if !s.secretPolicyAllowed(r) && !networkOnlyCarried(r, body.SecretPolicy) {
			if carried(r) && cl.Scope == "sandbox:v2" && !cl.HasScope("secrets") {
				replyScopeRequired(w, "secrets")
				return
			}
			reply(w, http.StatusForbidden, map[string]string{"error": "secret_policy_controller_only: secret egress policy may only be set by the controller",
				"code": "secret_policy_controller_only"})
			return
		}
		if !s.M.HasSecretProxy() {
			reply(w, http.StatusNotImplemented, map[string]string{"error": ErrSecretProxyDisabled.Error(), "code": "secret_proxy_disabled"})
			return
		}
		p := *body.SecretPolicy
		if body.ID != "" && p.SandboxID != "" && p.SandboxID != body.ID {
			reply(w, http.StatusBadRequest, map[string]string{"error": "secretPolicy.sandboxId must match create id", "code": "invalid_secret_policy"})
			return
		}
		if body.ID == "" && p.SandboxID != "" {
			reply(w, http.StatusBadRequest, map[string]string{"error": "secretPolicy.sandboxId must be empty when create id is omitted", "code": "invalid_secret_policy"})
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
	createEnv, err := decodeSandboxEnv(body.Env)
	if err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "invalid_env"})
		return
	}
	// Values from `secrets` need the grant's secrets scope, as at the controller.
	if len(body.SecretNames) > 0 && !cl.HasScope("secrets") {
		replyScopeRequired(w, "secrets")
		return
	}
	opts := CreateOptions{
		ID:                 body.ID,
		CreatedByToken:     cl.CreatedOwner(),
		SecretPolicy:       body.SecretPolicy,
		Env:                createEnv,
		CheckpointSeconds:  body.CheckpointSeconds,
		AutoRecover:        body.AutoRecover,
		Workdir:            body.Workdir,
		PauseOnTimeout:     body.OnTimeout == "pause",
		AllowPublicTraffic: carried(r) && body.AllowPublicTraffic,
		ExtendedWakeBoost:  carried(r) && body.ExtendedWakeBoost,
		SecretNames:        body.SecretNames,
		NetNone:            body.Network != nil && body.Network.Mode == "none",
		AllowVPC:           body.Network != nil && body.Network.AllowVPC,
		IPRules:            netIPRules(body.Network),
		Volumes:            body.Volumes,
		AllowLogicalID:     carried(r) && len(body.Volumes) > 0,
	}
	// A ready-only create (readyWaitMs) takes a ready clone or nothing, all of it (its template's preparation included)
	// by one deadline from its arrival. Fresh skips the ready pool by asking, so it never is.
	var readyBy time.Time
	if body.ReadyWaitMs > 0 && !body.Fresh {
		readyBy = t0.Add(time.Duration(min(body.ReadyWaitMs, maxReadyWaitMs)) * time.Millisecond)
	}
	if body.FromKept != "" || body.FromStored != nil {
		s.createKept(w, r, body.FromKept, body.FromStored, CheckpointCreateOptions{
			CreateOptions: opts, TTLSeconds: body.TTLSeconds, IdleSeconds: body.IdleSeconds,
		}, t0)
		return
	}
	o := owner(r)
	// A first-create golden is started from only when a carried create names it beside the team's own (firstGolden).
	if isFirstCreateGolden(body.Template) {
		failCtx(w, r.Context(), fmt.Errorf("%w: a first-create golden is not created from by name", ErrUnknownTemplate))
		return
	}
	teamTemplate := IsTeamTemplateName(body.Template) && !s.M.isConfiguredTemplate(body.Template)
	shaped := strings.Contains(body.Template, "~")
	var shapedSize Size
	if shaped {
		var ok bool
		_, shapedSize, teamTemplate, ok = s.M.shapedTemplate(body.Template)
		if !ok {
			err := ErrUnknownTemplate
			if s.M.ShapeLimits().VCPUs == 0 {
				err = fmt.Errorf("%w: this host serves no sandbox shapes", ErrUnknownTemplate)
			}
			failCtx(w, r.Context(), err)
			return
		}
	}
	// A team's template is the controller's to hand out, and only it may send a source URL.
	if (teamTemplate || body.TemplateSource != nil) && !carried(r) && !s.M.teamTemplatesAllowDirect() {
		reply(w, http.StatusForbidden, map[string]string{"code": "template_source_controller_only",
			"error": "template_source_controller_only: only the controller may use a team's template or supply its source"})
		return
	}
	if shaped {
		if body.AutoRecover {
			reply(w, http.StatusBadRequest, map[string]string{"code": "shaped_auto_recover_unsupported",
				"error": ErrShapedAutoRecover.Error(),
				"fix":   "Omit autoRecover for same-host recovery, or use an unshaped template for stored checkpoints."})
			return
		}
		if body.CheckpointSeconds != nil && *body.CheckpointSeconds > 0 {
			reply(w, http.StatusBadRequest, map[string]string{"code": "shaped_checkpoints_unsupported",
				"error": ErrShapedCheckpoints.Error(),
				"fix": "Omit checkpointSeconds or send 0: a shaped sandbox keeps its state through pause and idle checkpoints on this host. " +
					"Use an unshaped template for periodic checkpoints."})
			return
		}
		if (body.ExpectVCPUs != 0 && shapedSize.VCPUs != body.ExpectVCPUs) ||
			(body.ExpectMemMiB != 0 && shapedSize.MemMiB != body.ExpectMemMiB) {
			reply(w, http.StatusConflict, map[string]string{"code": "template_size_changed",
				"error": fmt.Sprintf("template_size_changed: this template has %d vCPUs %d MiB", shapedSize.VCPUs, shapedSize.MemMiB)})
			return
		}
	} else if teamTemplate && body.ExpectVCPUs > 0 {
		// The controller holds team quota at the size it last heard from this host.
		if sz := s.M.TeamTemplateSize(); sz.VCPUs != body.ExpectVCPUs || (body.ExpectMemMiB > 0 && sz.MemMiB != body.ExpectMemMiB) ||
			(body.ExpectSize != "" && s.M.TeamTemplateSizeName() != body.ExpectSize) {
			reply(w, http.StatusConflict, map[string]string{"code": "template_size_changed",
				"error": fmt.Sprintf("template_size_changed: this host gives team templates %d vCPUs %d MiB now", sz.VCPUs, sz.MemMiB)})
			return
		}
	}
	// A team's first create of a public template here (issue 1250): its own golden of it is not ready, and the
	// controller names the template's first-create golden, which is. The create starts from that, in the team's own
	// trust domain, and starts no preparation: the controller's one-minute prepare makes the team's own golden. With no
	// first-create golden ready, the create goes on as any other.
	// At a shape, both are at the create's shape.
	fromFirst := false
	ownTemplate, ownSource := body.Template, body.TemplateSource
	if body.FirstGolden != "" && carried(r) && teamTemplate && body.TemplateSource != nil &&
		firstCreateFor(o.Team, body.Template, body.FirstGolden, *body.TemplateSource) &&
		s.M.templateFor(o.Team, body.Template) != nil && s.M.firstCreateReady(o.Team, body.FirstGolden, *body.TemplateSource) {
		body.Template, body.TemplateSource, teamTemplate, fromFirst = body.FirstGolden, nil, false, true
		if firstCreateHook != nil {
			firstCreateHook()
		}
	}
	var c Created
	var policySum secretproxy.PolicySummary
	// The wait for the template's golden (a team template's or a shape's) before the restore, made here on first use
	// (fetch, first boot, snapshot): the create's timings say it as tmpl_prepare, Server-Timing h_tmpl_prepare.
	var tmplPrepare time.Duration
	ensured := false
	for {
		if !fromFirst && (shaped || body.TemplateSource != nil || teamTemplate) {
			ensured = true
			tEnsure := time.Now()
			ctx := r.Context()
			if body.TemplateWaitMs > 0 {
				c, cancel := context.WithTimeout(ctx, time.Duration(body.TemplateWaitMs)*time.Millisecond)
				defer cancel()
				ctx = c
			}
			if !readyBy.IsZero() {
				c, cancel := context.WithDeadline(ctx, readyBy)
				defer cancel()
				ctx = c
			}
			if shaped {
				err = s.M.EnsureShapedTemplate(ctx, o.Team, body.Template, body.TemplateSource)
			} else if body.TemplateSource != nil {
				err = s.M.EnsureTeamTemplate(ctx, o.Team, body.Template, *body.TemplateSource)
			} else {
				err = s.M.EnsureTeamTemplateReady(o.Team, body.Template)
			}
			tmplPrepare += time.Since(tEnsure)
			if err != nil {
				// The preparation goes on after this create stops waiting. A ready-only create whose own deadline ran
				// out first found no ready clone here: it is refused as such, and its demand is noted.
				if errors.Is(err, context.DeadlineExceeded) && r.Context().Err() == nil {
					if !readyBy.IsZero() && !time.Now().Before(readyBy) {
						s.M.noteReadyDemand(o.Team, body.Template)
						err = ErrNoReadyClone
					} else {
						err = ErrTemplatePreparing
					}
				}
				if strings.HasPrefix(err.Error(), "bad_template_source") {
					reply(w, http.StatusBadRequest, map[string]string{"code": "bad_template_source", "error": err.Error()})
					return
				}
				failCtx(w, r.Context(), err)
				return
			}
		}
		if body.TTLSeconds > 0 {
			opts.TTL = time.Duration(body.TTLSeconds) * time.Second
		}
		if !readyBy.IsZero() {
			// One deadline from its arrival, its template's preparation included: admission reads it as is.
			opts.ReadyBy = readyBy
		}
		c, policySum, err = s.M.CreateWithOptions(r.Context(), o, body.Template, body.Fresh, opts)
		// The first-create golden went (evicted) between its check and the restore: the create goes on as any other, from
		// the team's own golden, prepared here if need be.
		// It goes on under the controller's ID, which the failed attempt spent before any sandbox had it.
		if err != nil && fromFirst && firstCreateGone(err) {
			s.M.reuseFirstCreateID(body.ID)
			body.Template, body.TemplateSource, teamTemplate, fromFirst = ownTemplate, ownSource, true, false
			continue
		}
		break
	}
	if err != nil {
		replyCreateError(w, r, err)
		return
	}
	if ensured {
		if c.Timings == nil {
			c.Timings = map[string]float64{}
		}
		c.Timings["tmpl_prepare"] = msOf(tmplPrepare)
	}
	out := createResponse(c, opts, t0)
	if body.SecretPolicy != nil {
		out["secretPolicy"] = policySum
	}
	if c.ExpiresAt != nil {
		out["expiresAt"] = c.ExpiresAt.UTC()
	}
	if body.IdleSeconds != nil {
		if *body.IdleSeconds < 0 || *body.IdleSeconds > maxIdleSeconds {
			_ = s.M.Destroy(o, c.ID)
			reply(w, http.StatusBadRequest, map[string]string{"error": "idleSeconds must be 0 to 86400"})
			return
		}
		_ = s.M.SetIdle(o, c.ID, time.Duration(*body.IdleSeconds)*time.Second)
	}
	if body.Exec != "" {
		res, err := s.M.Exec(r.Context(), o, c.ID, body.Exec)
		if err != nil {
			failCtx(w, r.Context(), err)
			return
		}
		out["exec"] = res
	}
	if fromFirst && carried(r) && body.RunStartHook && s.M.firstCreateStartHeldBack(o.Team, c.Template) {
		if _, err := s.startCommandWithTag(r, c.ID, "if [ -x /etc/e2b/start ]; then exec /etc/e2b/start; fi", "startHook"); err != nil {
			log.Printf("sandbox %s: background start hook failed to launch: %v", c.ID, err)
		}
	}
	if body.StartCmd != "" {
		// The start command runs as a background process of the sandbox, through the same path as POST /exec with
		// background: true, so it is listed, read and signalled like any other.
		pid, err := s.startCommand(r, c.ID, body.StartCmd)
		if err != nil {
			// A sandbox that could not be ended is not a failed create the caller may forget: it answers 502, which
			// the controller treats as an uncertain create (it ends the sandbox by its id).
			if derr := s.M.Destroy(o, c.ID); derr != nil {
				reply(w, http.StatusBadGateway, map[string]any{"error": map[string]any{"code": "start_failed",
					"message": "startCmd did not start (" + err.Error() + "), and the sandbox could not be ended: " +
						derr.Error(), "retryable": true}})
				return
			}
			reply(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "start_failed",
				"message": "startCmd did not start: " + err.Error(), "retryable": false}})
			return
		}
		out["startPid"] = pid
	}
	if body.Workdir != "" {
		out["workdir"] = body.Workdir
	}
	if body.OnTimeout == "pause" {
		out["onTimeout"] = "pause"
	}
	if body.Network != nil && (body.Network.Mode == "none" || body.Network.AllowVPC || !body.Network.IPRules.Empty()) {
		net := map[string]any{"mode": body.Network.Mode, "allowVpc": body.Network.AllowVPC}
		if !body.Network.IPRules.Empty() {
			net["allowCidrs"], net["denyCidrs"], net["cidrStrict"] = body.Network.Allow, body.Network.Deny, body.Network.Strict
		}
		out["network"] = net
	}
	if meta := s.M.E2bMetaOf(o.Team, c.Template); meta != nil {
		out["e2bMeta"] = meta
	}
	out["readyLeft"] = s.M.ReadyCountFor(o.Team, c.Template)
	out["serverMs"] = ms(t0)
	reply(w, http.StatusCreated, out)
}

func replyCreateError(w http.ResponseWriter, r *http.Request, err error) {
	var rtErr *secretPolicyRuntimeError
	if errors.Is(err, ErrSecretProxyDisabled) || errors.As(err, &rtErr) {
		replySecretPolicyError(w, err)
		return
	}
	if errors.Is(err, ErrVolumeInUse) {
		reply(w, http.StatusConflict, map[string]string{"code": "volume_in_use", "error": err.Error()})
		return
	}
	if errors.Is(err, ErrVolumeQuarantined) {
		reply(w, http.StatusConflict, map[string]string{"code": "volume_quarantined", "error": err.Error()})
		return
	}
	if errors.Is(err, ErrStaleVolumeGeneration) {
		reply(w, http.StatusConflict, map[string]string{"code": "stale_volume_generation", "error": err.Error()})
		return
	}
	if errors.Is(err, ErrVolumeUnformatted) {
		reply(w, http.StatusBadRequest, map[string]string{"code": "volume_unformatted", "error": err.Error()})
		return
	}
	if errors.Is(err, ErrVolumeOperationUnsupported) {
		reply(w, http.StatusConflict, map[string]string{"code": "volume_operation_unsupported", "error": err.Error()})
		return
	}
	failCtx(w, r.Context(), err)
}

func createResponse(c Created, opts CreateOptions, started time.Time) map[string]any {
	out := map[string]any{"id": c.ID, "template": c.Template, "from": c.From, "readyMs": ms(started), "timings": c.Timings, "checkpointSeconds": 0}
	if opts.AutoRecover {
		out["autoRecover"] = true
	}
	if len(c.MountedVolumes) > 0 {
		out["mountedVolumes"] = c.MountedVolumes
	}
	return out
}

// startCommand starts a create's startCmd in the background (its workdir and env apply) and returns its pid.
func (s *Server) startCommand(r *http.Request, id, cmd string) (int, error) {
	return s.startCommandWithTag(r, id, cmd, "startCmd")
}

func (s *Server) startCommandWithTag(r *http.Request, id, cmd, tag string) (int, error) {
	b, _ := json.Marshal(map[string]any{"cmd": cmd, "background": true, "tag": tag})
	req := r.Clone(r.Context())
	req.Method = http.MethodPost
	req.URL.Path = "/v1/sandboxes/" + id + "/exec"
	req.URL.RawQuery = ""
	req.Body = io.NopCloser(bytes.NewReader(b))
	req.ContentLength = int64(len(b))
	req.Header = req.Header.Clone()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Del("Accept")
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.exec(rec, req)
	var res struct {
		Pid   int `json:"pid"`
		Error any `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if rec.Code != http.StatusOK || res.Pid == 0 {
		return 0, fmt.Errorf("HTTP %d: %s", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	return res.Pid, nil
}

// setEnv changes the environment of the commands and terminals a sandbox starts from now on:
// PUT /v1/sandboxes/{id}/env {"set": {"K": "v"}, "unset": ["K2"]}. Running processes keep theirs.
func (s *Server) setEnv(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Set   map[string]*string `json:"set"`
		Unset []string           `json:"unset"`
		// Secret names the entries of Set whose values came from the API's `secrets` (kept in RAM only).
		Secret []string `json:"secret"`
		// UnsetSecret removes names only where their value came from `secrets` (the API's `secrets: {K: null}`).
		UnsetSecret []string `json:"unsetSecret"`
		// SecretsScope says the caller's key has the `secrets` scope, which a change to a secret needs; the controller
		// says so for the calls it carries. The grant's own scopes are checked too.
		SecretsScope bool `json:"secretsScope"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body) != nil {
		badRequest(w, `body must be {"set": {...}, "unset": [...]}`)
		return
	}
	set, err := decodeSandboxEnv(body.Set)
	if err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "invalid_env"})
		return
	}
	for _, k := range body.Unset {
		if !validEnvKey(k) {
			reply(w, http.StatusBadRequest, map[string]string{"error": "unset names must be environment variable names", "code": "invalid_env"})
			return
		}
	}
	// The grant's own secrets scope decides, for a direct call as for one the controller carried (which also says what
	// the caller's key holds).
	scope := claimsOf(r).HasScope("secrets") && (!carried(r) || body.SecretsScope)
	for _, k := range body.UnsetSecret {
		if !validEnvKey(k) {
			reply(w, http.StatusBadRequest, map[string]string{"error": "unset names must be environment variable names", "code": "invalid_env"})
			return
		}
	}
	st, err := s.M.SetEnvSecrets(owner(r), r.PathValue("id"), set, body.Unset, body.Secret, body.UnsetSecret, scope)
	if errors.Is(err, ErrSecretsScope) {
		reply(w, http.StatusForbidden, map[string]any{"error": map[string]any{"code": "forbidden", "message": err.Error(),
			"fix": "Use a token with the secrets scope.", "retryable": false}})
		return
	}
	if err != nil {
		failCtx(w, r.Context(), err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"id": r.PathValue("id"), "envNames": st.Names, "secretNames": st.SecretNames,
		"droppedSecrets": st.Dropped, "rev": st.Rev})
}

// exec runs a command. A template with the data-plane agent runs it over the mux, with the relay's whole exec body
// (an argument list, cwd, env, user, stdin, a timeout); a runner template runs a shell string through its control
// agent.
// maxExecTimeoutMs caps an exec's timeoutMs on the control-agent path: one hour.
const maxExecTimeoutMs = 3_600_000

func (s *Server) exec(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	var req execRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req) != nil || len(req.Cmd) == 0 {
		reply(w, http.StatusBadRequest, map[string]string{"error": "body must be {\"cmd\": ...}"})
		return
	}
	stream := truthy(r.URL.Query().Get("stream")) || strings.Contains(r.Header.Get("Accept"), "application/x-ndjson")
	if req.CallID != "" && !callIDPattern.MatchString(req.CallID) {
		badRequest(w, "callId must be 1 to 48 of A-Z a-z 0-9 . _ -")
		return
	}
	tMux := time.Now()
	mc, woke, err := s.M.Mux(r.Context(), owner(r), r.PathValue("id"))
	muxDur := time.Since(tMux)
	// `login` is refused before anything else can answer (a call-once repeat, a runner's 501) when this sandbox cannot
	// run it: never a plain run, never another call's result.
	if req.Login && ((err == nil && !guestRunsLogin(mc)) || errors.Is(err, ErrNoDataPlane)) {
		loginUnsupported(w)
		return
	}
	if h := woke.Header(); h != "" {
		w.Header().Set("X-Sandbox-Woke", h)
	}
	if err == nil {
		if closeWin := s.M.WakeWindowCloser(owner(r), r.PathValue("id")); closeWin != nil {
			defer closeWin()
		}
		w.Header().Set(callOnceHeader, "1")
		if guestRunsLogin(mc) {
			w.Header().Set(loginExecHeader, "1")
		}
		if req.Cwd == "" {
			req.Cwd = s.M.Workdir(owner(r), r.PathValue("id"))
		}
	}
	switch {
	case err == nil && req.Background && stream:
		s.muxExecStream(w, r, mc, req, t0, woke, muxDur)
		return
	case err == nil && req.Background:
		s.muxExecBackground(w, r, mc, req)
		return
	case err == nil && stream:
		s.muxExecStream(w, r, mc, req, t0, woke, muxDur)
		return
	case err == nil:
		s.muxExec(w, r, mc, req, t0, woke, muxDur)
		return
	case !errors.Is(err, ErrNoDataPlane):
		failCtx(w, r.Context(), err)
		return
	case stream || req.Background:
		dpFailCtx(w, r.Context(), fmt.Errorf("%w: streamed and background commands need the data-plane agent", ErrNoDataPlane))
		return
	}
	var cmd string
	if json.Unmarshal(req.Cmd, &cmd) != nil || cmd == "" || req.Cwd != "" || len(req.Env) > 0 || req.User != "" ||
		req.Stdin != nil || req.StdinBase64 != "" {
		dpFailCtx(w, r.Context(), fmt.Errorf("%w: this template runs a shell string only", ErrNoDataPlane))
		return
	}
	if req.TimeoutMs < 0 || req.TimeoutMs > maxExecTimeoutMs {
		reply(w, http.StatusBadRequest, map[string]string{"error": "timeoutMs must be 0 to 3600000 (one hour); longer work runs in the background"})
		return
	}
	ctx := r.Context()
	if req.TimeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeoutMs)*time.Millisecond)
		defer cancel()
	}
	res, err := s.M.Exec(ctx, owner(r), r.PathValue("id"), cmd)
	if err != nil {
		failCtx(w, r.Context(), err)
		return
	}
	res.Output = s.M.Redactor(r.PathValue("id"))().String(res.Output)
	reply(w, http.StatusOK, execReply{Result: res, ServerMs: ms(t0)})
	s.M.NotifyFirstWork(r.PathValue("id"))
}

// pause and resume answer with the change's revision (rev), so the controller's directory keeps the newest state when
// answers to calls made close together arrive out of order.
func (s *Server) pause(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	p, err := s.M.PauseStored(r.Context(), owner(r), r.PathValue("id"))
	if err != nil {
		failCtx(w, r.Context(), err)
		return
	}
	total := ms(t0)
	st := fmt.Sprintf("host_total;dur=%.1f", total)
	if p.StoreWait > 0 {
		st += fmt.Sprintf(", host_store;dur=%.1f", float64(p.StoreWait.Microseconds())/1000)
	}
	w.Header().Set("Server-Timing", st)
	// lifetimeCleared: the pause ended the sandbox's running lifetime (issue 1099), so the controller drops its deadline.
	out := map[string]any{"serverMs": total, "rev": p.Rev, "lifetimeCleared": true}
	// stored: the chain the bucket holds for this pause, which the controller records before it answers the owner (the
	// host's `stored` report of it travels on the control connection, which a host's death can cut first).
	if p.Stored != nil {
		out["stored"] = pausedCommitJSON(*p.Stored)
	}
	reply(w, http.StatusOK, out)
}

// pausedCommitJSON is a PausedCommit as the pause's answer names it, in the fields of the host's `stored` report.
func pausedCommitJSON(c PausedCommit) map[string]any {
	chain := make([]map[string]any, 0, len(c.Chain))
	for _, d := range c.Chain {
		e := map[string]any{"seq": d.Seq, "key": d.Key, "digest": d.Digest, "bytes": d.Bytes, "ckGen": d.CkGen, "ckN": d.CkN}
		if d.Kid != "" {
			e["kid"] = d.Kid
		}
		chain = append(chain, e)
	}
	out := map[string]any{"epoch": c.Epoch, "base": c.Base, "chain": chain, "bytes": c.Bytes}
	if c.Bucket != "" {
		out["bucket"] = c.Bucket
	}
	return out
}

// resume starts a paused sandbox; an optional {"ttlSeconds": n} gives it a new lifetime, as the relay's resume does
// (a pause-on-timeout sandbox gets its latest lifetime's length again without one).
func (s *Server) resume(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	var body struct {
		TTLSeconds int64 `json:"ttlSeconds"`
		// ExtendOnly keeps a deadline already at or after ttlSeconds from now (a connect's resume never shortens).
		ExtendOnly bool        `json:"extendOnly"`
		ResumeAuth *ResumeAuth `json:"resumeAuth,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); (err != nil && !errors.Is(err, io.EOF)) ||
		body.TTLSeconds < 0 || body.TTLSeconds > int64(MaxTTL/time.Second) {
		reply(w, http.StatusBadRequest, map[string]string{"error": "body must be empty or {\"ttlSeconds\": 0 to 604800}"})
		return
	}
	if body.ResumeAuth != nil && !carried(r) {
		reply(w, http.StatusForbidden, map[string]string{
			"code":  "resume_auth_controller_only",
			"error": "resumeAuth may only be provided by the controller",
		})
		return
	}
	rev, expires, life, kept, woke, saveDur, saved, err := s.M.ResumeWithAuth(r.Context(), owner(r), r.PathValue("id"),
		time.Duration(body.TTLSeconds)*time.Second, body.ExtendOnly, body.ResumeAuth)
	if err != nil {
		if errors.Is(err, ErrResumeNonceReplayed) || errors.Is(err, ErrResumeGenerationMismatch) || errors.Is(err, ErrStaleVolumeGeneration) {
			reply(w, http.StatusConflict, map[string]string{"code": "resume_auth_rejected", "error": err.Error()})
			return
		}
		failCtx(w, r.Context(), err)
		return
	}
	total := ms(t0)
	if h := woke.Header(); h != "" {
		w.Header().Set("X-Sandbox-Woke", h)
	}
	// Emit host_total and host_save first so the controller's 16-metric host_* forwarding cap never drops them when
	// a jailed wake emits many vm_* sub-steps.
	stParts := []string{fmt.Sprintf("host_total;dur=%.1f", total)}
	if saved {
		stParts = append(stParts, fmt.Sprintf("host_save;dur=%.1f", float64(saveDur.Microseconds())/1000))
	}
	if st := woke.ServerTiming(); st != "" {
		stParts = append(stParts, st)
	}
	w.Header().Set("Server-Timing", strings.Join(stParts, ", "))
	out := map[string]any{"serverMs": total, "rev": rev}
	if woke.From != "" {
		out["wakeFrom"] = woke.From
		out["wakeMs"] = float64(woke.Took.Microseconds()) / 1000
	}
	if expires != nil {
		out["expiresAt"] = expires.UTC()
		// The lifetime's stored length, from the same lock as its end: the controller mirrors it.
		out["lifeSeconds"] = int64(life / time.Second)
	}
	if body.ExtendOnly {
		out["extendOnly"] = true
	}
	// The deadline found was kept (it already ended later): the caller installed none it could drop.
	if kept {
		out["lifetimeKept"] = true
	}
	reply(w, http.StatusOK, out)
}

// maxIdleSeconds caps idleSeconds and an awake hold: a day.
const maxIdleSeconds = 86400

// setIdle sets how long a sandbox stays active after its last call: {"idleSeconds": n}, 0 never idles.
func (s *Server) setIdle(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IdleSeconds int64 `json:"idleSeconds"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body) != nil || body.IdleSeconds < 0 || body.IdleSeconds > maxIdleSeconds {
		reply(w, http.StatusBadRequest, map[string]string{"error": "body must be {\"idleSeconds\": 0 to 86400}"})
		return
	}
	if err := s.M.SetIdle(owner(r), r.PathValue("id"), time.Duration(body.IdleSeconds)*time.Second); err != nil {
		failCtx(w, r.Context(), err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"id": r.PathValue("id"), "idleSeconds": body.IdleSeconds})
}

// awake holds a sandbox active: POST {"seconds": n} wakes it and keeps it active for n seconds; DELETE releases.
func (s *Server) awake(w http.ResponseWriter, r *http.Request) {
	var d time.Duration
	if r.Method == http.MethodPost {
		var body struct {
			Seconds int64 `json:"seconds"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body) != nil || body.Seconds < 1 || body.Seconds > maxIdleSeconds {
			reply(w, http.StatusBadRequest, map[string]string{"error": "body must be {\"seconds\": 1 to 86400}"})
			return
		}
		d = time.Duration(body.Seconds) * time.Second
	}
	until, err := s.M.Awake(r.Context(), owner(r), r.PathValue("id"), d)
	if err != nil {
		failCtx(w, r.Context(), err)
		return
	}
	out := map[string]any{"id": r.PathValue("id")}
	if !until.IsZero() {
		out["awakeUntil"] = until.UTC()
	}
	reply(w, http.StatusOK, out)
}

// timeout sets a sandbox's lifetime to ttlSeconds from now, as the relay's POST /timeout does (0 lifts it).
func (s *Server) timeout(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TTLSeconds int64 `json:"ttlSeconds"`
		// ExtendOnly keeps an expiry that is already later (or none), in one step with the read.
		ExtendOnly bool `json:"extendOnly"`
		// IfExpiresAt (Unix ms) sets the expiry only while it still is that one, in one step with the read.
		IfExpiresAt int64 `json:"ifExpiresAt"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body) != nil || body.TTLSeconds < 0 ||
		body.TTLSeconds > int64(MaxTTL/time.Second) {
		reply(w, http.StatusBadRequest, map[string]string{"error": "body must be {\"ttlSeconds\": 0 to 604800}"})
		return
	}
	var at time.Time
	if body.TTLSeconds > 0 {
		at = time.Now().Add(time.Duration(body.TTLSeconds) * time.Second)
	}
	expire := s.M.ExpireRev
	if body.ExtendOnly {
		expire = s.M.ExtendRev
	}
	if body.IfExpiresAt > 0 {
		want := body.IfExpiresAt
		expire = func(o Owner, id string, at time.Time) (int64, time.Time, time.Duration, error) {
			return s.M.ExpireIfRev(o, id, at, want)
		}
	}
	rev, at, life, err := expire(owner(r), r.PathValue("id"), at)
	if err != nil {
		failCtx(w, r.Context(), err)
		return
	}
	out := map[string]any{"id": r.PathValue("id"), "rev": rev}
	if !at.IsZero() {
		out["expiresAt"] = at.UTC()
		// The lifetime's stored length, from the same lock as its end: the controller mirrors it.
		out["lifeSeconds"] = int64(life / time.Second)
	}
	// The controller reads this to know the extension was applied in one step (an older daemon sets the lifetime).
	if body.ExtendOnly {
		out["extendOnly"] = true
	}
	if body.IfExpiresAt > 0 {
		out["ifExpiresAt"] = body.IfExpiresAt
	}
	reply(w, http.StatusOK, out)
}

func (s *Server) destroy(w http.ResponseWriter, r *http.Request) {
	if s.M.stateStore() != nil && !carried(r) {
		reply(w, http.StatusConflict, map[string]string{
			"error": "stored_state_delete_via_controller: delete sandboxes through the controller API when stored state is enabled",
		})
		return
	}
	destroy := s.M.Destroy
	if carried(r) {
		destroy = func(o Owner, id string) error { return s.M.DestroyCarried(r.Context(), o, id) }
	}
	if err := destroy(owner(r), r.PathValue("id")); err != nil {
		replyDestroyError(w, r.Context(), err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// replyDestroyError answers a delete's error; a carried delete's fenced not found says so ("fenced": true), the one
// not found the controller takes as proof that no sandbox of the ID exists here or ever will (Hello DeleteFencesCreate).
func replyDestroyError(w http.ResponseWriter, ctx context.Context, err error) {
	if errors.Is(err, ErrNotFoundFenced) {
		reply(w, http.StatusNotFound, map[string]any{"error": err.Error(), "code": "not_found", "fenced": true})
		return
	}
	failCtx(w, ctx, err)
}

// prepareTeamTemplate is POST /v1/team-templates/prepare: the controller has a team's template prepared on this host
// when its build is done, so the team's first create of it starts from a golden instead of fetching and booting it.
// Only the controller may send a template's source (a carried call), as on a create.
func (s *Server) prepareTeamTemplate(w http.ResponseWriter, r *http.Request) {
	if !carried(r) {
		reply(w, http.StatusForbidden, map[string]string{"error": "only the controller may prepare a team template", "code": "forbidden"})
		return
	}
	var body struct {
		Template       string          `json:"template"`
		TemplateSource *TemplateSource `json:"templateSource"`
		// ReadyTarget asks the host to keep this many warm ready clones of this team template in the pinned prewarm
		// tier (clamped to MaxPrewarmReadyTarget / MaxShapedPrewarmReadyTarget). Ignored for first-create goldens.
		ReadyTarget int `json:"readyTarget,omitempty"`
		// ReadyPriority breaks ties among pinned templates with the same ReadyTarget (higher wins, e.g. 24 h volume).
		ReadyPriority int `json:"readyPriority,omitempty"`
		// First: legacy fallback when every host skipped an unshaped build's prepare for room
		// (PrepareTeamTemplateAsCreate). When EvictOwn is also set, EvictOwn takes precedence.
		First bool `json:"first"`
		// EvictOwn: this prepare is for a newly published or SANDBOX_HOST_TEAM_READY-pinned build; at a cap, the host
		// may free room by evicting the same team's Superseded or non-Current idle goldens. Requires a non-empty
		// Current list (<= maxPrewarmCurrentNames) so current builds are never evicted on a missing or truncated list.
		EvictOwn   bool     `json:"evictOwn,omitempty"`
		Superseded []string `json:"superseded,omitempty"`
		Current    []string `json:"current,omitempty"`
	}
	decoded := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body) == nil
	// A team template at the host's size (u<32 hex>), or at a shape of its own (u<32 hex>~<v>c<MiB>m: its shaped golden),
	// or a public template's first-create golden (f<32 hex>, firstcreate.go), which its owner team's call prepares.
	base, _, shapedOK := ParseShapedTemplate(body.Template)
	shaped := shapedOK && IsTeamTemplateName(base)
	first := isFirstCreateGolden(body.Template)
	if !decoded || body.TemplateSource == nil || !(IsTeamTemplateName(body.Template) || shaped || first) {
		reply(w, http.StatusBadRequest, map[string]string{"error": `body must be {"template": <team template name>, "templateSource": {...}}`})
		return
	}
	if len(body.Superseded) > 64 {
		body.Superseded = body.Superseded[:64]
	}
	// Fail closed: never enable EvictOwn without a complete, non-empty Current protection list.
	evictOwn := body.EvictOwn && len(body.Current) > 0 && len(body.Current) <= maxPrewarmCurrentNames
	var state string
	var err error
	team := owner(r).Team
	switch {
	case first && body.First && !shaped:
		state, err = s.M.PrepareFirstCreateTemplateAsCreate(team, body.Template, *body.TemplateSource)
	case first:
		state, err = s.M.PrewarmFirstCreateTemplate(team, body.Template, *body.TemplateSource)
	case shaped && evictOwn:
		state, err = s.M.PrewarmShapedTemplateWithOptions(team, body.Template, *body.TemplateSource, PrewarmOptions{
			EvictOwn:   true,
			Superseded: body.Superseded,
			Current:    body.Current,
		})
	case shaped:
		state, err = s.M.PrewarmShapedTemplate(team, body.Template, *body.TemplateSource)
	case evictOwn:
		state, err = s.M.PrewarmTeamTemplateWithOptions(team, body.Template, *body.TemplateSource, PrewarmOptions{
			EvictOwn:   true,
			Superseded: body.Superseded,
			Current:    body.Current,
		})
	case body.First:
		state, err = s.M.PrepareTeamTemplateAsCreate(team, body.Template, *body.TemplateSource)
	default:
		state, err = s.M.PrewarmTeamTemplate(team, body.Template, *body.TemplateSource)
	}
	if err != nil {
		failCtx(w, r.Context(), err)
		return
	}
	if body.ReadyTarget > 0 && !first && state != PrewarmSkipped {
		s.M.SetPrewarmReadyTargetWithPriority(team, body.Template, body.ReadyTarget, body.ReadyPriority)
	}
	reply(w, http.StatusAccepted, map[string]string{"template": body.Template, "state": state})
}

// setPublicReady is POST /v1/public-ready: the controller atomically replaces the shared unclaimed public ready pool
// targets on this host (passing {"targets": {}} drains idle public clones immediately as a live kill switch).
// Only the controller (carried call) may invoke it.
func (s *Server) setPublicReady(w http.ResponseWriter, r *http.Request) {
	if !carried(r) {
		reply(w, http.StatusForbidden, map[string]string{"error": "only the controller may set public ready targets", "code": "forbidden"})
		return
	}
	var body struct {
		Targets    map[string]int `json:"targets"`
		MaxPerHost int            `json:"maxPerHost,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": `body must be {"targets": {<template>: <count>, ...}, "maxPerHost": <int>}`})
		return
	}
	if len(body.Targets) > 128 {
		reply(w, http.StatusBadRequest, map[string]string{"error": "too many public ready targets (max 128)"})
		return
	}
	if body.MaxPerHost < 0 || body.MaxPerHost > MaxPublicReadyPerHost {
		reply(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("maxPerHost must be between 0 and %d", MaxPublicReadyPerHost)})
		return
	}
	applied, ready := s.M.SetPublicReadyTargets(body.Targets, body.MaxPerHost)
	reply(w, http.StatusOK, map[string]any{"targets": applied, "ready": ready})
}
