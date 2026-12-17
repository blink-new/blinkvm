package sbx

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"

	"github.com/blink-new/blinkvm/host/internal/hostlink"
)

// LinkAuth is the host link's token check. The link calls it once per carried call, before the call reserves any of
// the link's body budget, so the budget is charged only to a verified team; Handler then takes the call's owner from
// the verified claims and does not check the token again. A call whose token fails is refused exactly as Handler
// refuses it (401 "unauthorized", or 503 until the key arrives) and reserves nothing.
func LinkAuth(v *Verifier) hostlink.Auth {
	return func(authorization string) hostlink.Admission {
		tok, ok := strings.CutPrefix(authorization, "Bearer ")
		c, status, refusal := v.check(tok, ok)
		if status != 0 {
			b, _ := json.Marshal(refusal)
			return hostlink.Admission{Status: status, Body: b}
		}
		return hostlink.Admission{Team: c.Team, Bind: func(ctx context.Context) context.Context {
			ctx = context.WithValue(ctx, verifiedKey{}, c)
			return context.WithValue(ctx, renewBoxKey{}, &renewBox{})
		}, Renew: func(bound context.Context) bool {
			box, _ := bound.Value(renewBoxKey{}).(*renewBox)
			return box.renew(c)
		}}
	}
}

// renewBoxKey carries a carried call's renewBox: the link's Bind puts an empty one in the call's context, and Handler
// fills it with the call's grant watch, so the controller's "auth" frame can extend that grant (LinkAuth's Renew).
type renewBoxKey struct{}

// renewBox is one carried call's grant: the claims it was admitted with and the watch that ends it at their expiry.
type renewBox struct {
	mu     sync.Mutex
	first  Claims
	handle *authHandle
}

func (b *renewBox) set(h *authHandle, c Claims) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.handle, b.first = h, c
	b.mu.Unlock()
}

// renew extends the call's grant with next, a token the link verified, only when it is the same caller's: a carried
// token of the same team, session and token, with exactly the same scopes and sandboxes. Anything else is refused,
// so a renewal can never widen what the call may do.
func (b *renewBox) renew(next Claims) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	h, first := b.handle, b.first
	b.mu.Unlock()
	if h == nil || !next.Carried || !first.Carried || !sameCaller(first, next) {
		return false
	}
	return h.renew(next)
}

// sameCaller says whether two verified claims are the same caller's with the same rights; only their expiry may differ.
func sameCaller(a, b Claims) bool {
	if a.Team != b.Team || a.Session != b.Session || a.TokenKid != b.TokenKid || a.Scope != b.Scope ||
		a.CreatedOwner() != b.CreatedOwner() || !slices.Equal(a.Scopes, b.Scopes) {
		return false
	}
	switch {
	case a.Sandboxes == nil && b.Sandboxes == nil:
		return true
	case a.Sandboxes == nil || b.Sandboxes == nil:
		return false
	}
	return a.Sandboxes.Kind == b.Sandboxes.Kind && slices.Equal(a.Sandboxes.IDs, b.Sandboxes.IDs)
}

// DefaultMemoryReserveMiB is the free memory below which the memory guard sends warm and paused sandboxes local, and
// which the sandboxes' memory cap leaves to the daemon. MinMemoryReserveMiB is the least a host may set: four times
// what one host link may make the daemon hold for request bodies (hostlink.MaxHeld), so the link's budget always sits
// well inside the reserve.
const (
	DefaultMemoryReserveMiB = 2048
	MinMemoryReserveMiB     = 4 * hostlink.MaxHeld >> 20
)

// MemoryReserveMiB is the reserve a host runs with: the setting, the default when unset, never below the minimum.
func MemoryReserveMiB(configured int) int {
	if configured <= 0 {
		return DefaultMemoryReserveMiB
	}
	return max(configured, MinMemoryReserveMiB)
}
