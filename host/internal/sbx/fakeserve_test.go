package sbx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"os"
	"testing"
	"time"
)

// TestFakeServe serves the API over the fake runtime for a local run of bench/sandbox.mjs: set SBX_FAKE_SERVE to an
// address; the token is written to SBX_FAKE_TOKEN.
func TestFakeServe(t *testing.T) {
	addr := os.Getenv("SBX_FAKE_SERVE")
	if addr == "" {
		t.Skip("set SBX_FAKE_SERVE=127.0.0.1:7070 to serve")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	_ = os.WriteFile(os.Getenv("SBX_FAKE_TOKEN"), []byte(signToken(priv, Claims{Team: "bench", Scope: "sandbox", Exp: time.Now().Unix() + 600})), 0o600)
	m := New(&fakeRuntime{templates: []string{"linux-x64-2cpu"}}, Options{Ready: map[string]int{"linux-x64-2cpu": 1}, Max: 4}, "h1")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go m.Run(ctx)
	srv := &http.Server{Addr: addr, Handler: (&Server{M: m, Tokens: v}).Handler()}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	_ = srv.ListenAndServe()
}
