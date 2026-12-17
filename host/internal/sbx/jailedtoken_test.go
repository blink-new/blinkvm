package sbx

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func signVersionedToken(t *testing.T, priv ed25519.PrivateKey, version string, c Claims) string {
	t.Helper()
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	payload := version + "." + base64.RawURLEncoding.EncodeToString(body)
	return payload + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(payload)))
}

// TestJailedOnlyTokens: a token of a deployment whose hosts serve several teams is "v2." with jailed set, and only a
// jailed host honours it; an unjailed host refuses it, so a second team's token never starts a VM in a host's one
// trust domain. A "v1." token keeps working on both; the version and the claim must agree.
func TestJailedOnlyTokens(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(2 * time.Minute).Unix()
	base := Claims{Team: "tq3k2a7bc5de9", Session: "s", Scope: "sandbox", Exp: exp}
	jailedClaims := base
	jailedClaims.Jailed = true
	cases := []struct {
		name       string
		token      string
		jailedHost bool
		ok         bool
	}{
		{"v1 on an unjailed host", signVersionedToken(t, priv, "v1", base), false, true},
		{"v1 on a jailed host", signVersionedToken(t, priv, "v1", base), true, true},
		{"v2 jailed on a jailed host", signVersionedToken(t, priv, "v2", jailedClaims), true, true},
		{"v2 jailed on an unjailed host", signVersionedToken(t, priv, "v2", jailedClaims), false, false},
		{"v2 without the claim", signVersionedToken(t, priv, "v2", base), true, false},
		{"v1 with the claim", signVersionedToken(t, priv, "v1", jailedClaims), true, false},
		{"v3", signVersionedToken(t, priv, "v3", jailedClaims), true, false},
	}
	for _, tc := range cases {
		v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
		if err != nil {
			t.Fatal(err)
		}
		v.SetJailed(tc.jailedHost)
		_, err = v.Verify(tc.token)
		if (err == nil) != tc.ok {
			t.Fatalf("%s: Verify err = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}
