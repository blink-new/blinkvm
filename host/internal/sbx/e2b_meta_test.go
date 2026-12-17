package sbx

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

type metaRuntime struct {
	*fakeRuntime
	metas map[string]*protocol.E2bMeta
}

func (r *metaRuntime) E2bMetaOf(team, template string) *protocol.E2bMeta {
	return r.metas[team+":"+template]
}

func TestHandleCreateIncludesE2bMeta(t *testing.T) {
	rt := &metaRuntime{
		fakeRuntime: &fakeRuntime{templates: []string{"default"}},
		metas: map[string]*protocol.E2bMeta{
			"acme:default": {
				User:         "app",
				Home:         "/home/app",
				Workdir:      "/workspace",
				HasStartHook: true,
				StartReady:   true,
			},
		},
	}
	m := New(rt, Options{Max: 4}, "h1")

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	srv := &Server{M: m, Tokens: v}

	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", bytes.NewBufferString(`{"template":"default"}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got struct {
		ID      string            `json:"id"`
		E2bMeta *protocol.E2bMeta `json:"e2bMeta"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.E2bMeta == nil || got.E2bMeta.User != "app" || got.E2bMeta.Home != "/home/app" ||
		got.E2bMeta.Workdir != "/workspace" || !got.E2bMeta.HasStartHook || !got.E2bMeta.StartReady {
		t.Fatalf("unexpected e2bMeta: %+v", got.E2bMeta)
	}
}
