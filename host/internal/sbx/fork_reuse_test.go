package sbx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type reusableForkClone struct {
	*forkTestClone
	reusable    bool
	checkpoints int
}

func (c *reusableForkClone) checkpointCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.checkpoints
}

func (c *reusableForkClone) ForkReusable() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reusable
}

func (c *reusableForkClone) Resume(ctx context.Context) error {
	c.mu.Lock()
	c.reusable = false
	c.mu.Unlock()
	return c.forkTestClone.Resume(ctx)
}

func (c *reusableForkClone) Fork(ctx context.Context, childID string, pausedInMemory, local bool, record []byte) (Clone, bool, error) {
	c.mu.Lock()
	canReuse := pausedInMemory && !local && c.reusable
	if !canReuse && !local {
		c.checkpoints++
		if pausedInMemory {
			c.reusable = true
		}
	}
	c.mu.Unlock()
	child, ck, err := c.forkTestClone.Fork(ctx, childID, pausedInMemory, local, record)
	if canReuse {
		ck = false
	}
	return child, ck, err
}

func TestPausedForkReusesCleanCheckpointWithoutAdvancingGen(t *testing.T) {
	rt := newForkTestRuntime(t)
	rt.forkCheckpt = true
	m := New(rt, Options{Max: 8, NoAgent: map[string]bool{}}, "h-reuse")
	ctx := context.Background()
	o := Owner{Team: "acme", Session: "s1"}

	parent, err := m.Create(ctx, o, "t2", false)
	if err != nil {
		t.Fatalf("create parent: %v", err)
	}
	sb, err := m.get(o, parent.ID)
	if err != nil {
		t.Fatalf("get parent: %v", err)
	}
	rc := &reusableForkClone{forkTestClone: sb.clone.(*forkTestClone)}
	sb.mu.Lock()
	sb.clone = rc
	sb.mu.Unlock()

	if err := m.Pause(ctx, o, parent.ID); err != nil {
		t.Fatalf("pause parent: %v", err)
	}

	// First fork while paused takes 1 checkpoint and passes a record.
	c1, err := m.Fork(ctx, o, parent.ID, ForkOptions{})
	if err != nil {
		t.Fatalf("fork 1: %v", err)
	}
	defer func() { _ = m.Destroy(o, c1.ID) }()
	sb.mu.Lock()
	genAfter1 := sb.gen
	sb.mu.Unlock()
	if got := rc.checkpointCount(); got != 1 {
		t.Fatalf("after fork 1: checkpoints = %d, want 1", got)
	}

	// Second fork while still paused reuses the clean checkpoint: no new record, no gen bump, no second checkpoint.
	c2, err := m.Fork(ctx, o, parent.ID, ForkOptions{})
	if err != nil {
		t.Fatalf("fork 2: %v", err)
	}
	defer func() { _ = m.Destroy(o, c2.ID) }()
	sb.mu.Lock()
	genAfter2 := sb.gen
	sb.mu.Unlock()
	if got := rc.checkpointCount(); got != 1 {
		t.Fatalf("after fork 2 while paused: checkpoints = %d, want 1 (reused)", got)
	}
	if genAfter2 != genAfter1 {
		t.Fatalf("gen advanced on reused paused fork: %d -> %d", genAfter1, genAfter2)
	}
	if rt.forkCalls[len(rt.forkCalls)-1].hasRecord {
		t.Fatalf("expected reused paused fork to skip building a new checkpoint record")
	}

	// Resuming clears forkClean so a subsequent pause+fork takes a fresh checkpoint.
	if err := m.Resume(ctx, o, parent.ID); err != nil {
		t.Fatalf("resume parent: %v", err)
	}
	if rc.ForkReusable() {
		t.Fatalf("Resume must clear ForkReusable")
	}
	if err := m.Pause(ctx, o, parent.ID); err != nil {
		t.Fatalf("repause parent: %v", err)
	}
	c3, err := m.Fork(ctx, o, parent.ID, ForkOptions{})
	if err != nil {
		t.Fatalf("fork 3: %v", err)
	}
	defer func() { _ = m.Destroy(o, c3.ID) }()
	if got := rc.checkpointCount(); got != 2 {
		t.Fatalf("after resume+pause+fork: checkpoints = %d, want 2", got)
	}
}

func TestEnsureTeamTemplateReadyUpdatesLRUAndDoesNotSpendIDWhenMissing(t *testing.T) {
	configuredTpl := "u33333333333333333333333333333333"
	rt := newJailedFakeRuntime(t.TempDir(), true)
	m := New(rt, Options{
		Max:           4,
		TeamTemplates: &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
	}, "h-tt")
	m.known[configuredTpl] = true
	team := "tq3k2a7bc5de9"
	readyTpl := "u11111111111111111111111111111111"
	missingTpl := "u22222222222222222222222222222222"
	oldTime := time.Now().Add(-30 * time.Minute)
	m.tt.mu.Lock()
	m.tt.ready[readyTpl] = teamTemplateInfo{
		team:     team,
		size:     Size{VCPUs: 2, MemMiB: 2048},
		diskMiB:  512,
		lastUsed: oldTime,
	}
	m.tt.mu.Unlock()

	if err := m.EnsureTeamTemplateReady(team, readyTpl); err != nil {
		t.Fatalf("EnsureTeamTemplateReady(ready): %v", err)
	}
	m.tt.mu.Lock()
	updated := m.tt.ready[readyTpl].lastUsed
	m.tt.mu.Unlock()
	if !updated.After(oldTime) {
		t.Fatalf("lastUsed not updated: %v <= %v", updated, oldTime)
	}
	if err := m.EnsureTeamTemplateReady("otherteam", readyTpl); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("wrong team error = %v, want ErrUnknownTemplate", err)
	}
	if err := m.EnsureTeamTemplateReady(team, missingTpl); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("missing template error = %v, want ErrUnknownTemplate", err)
	}
	if err := m.EnsureTeamTemplateReady("bad/team", readyTpl); !errors.Is(err, ErrBadTeam) {
		t.Fatalf("bad team error = %v, want ErrBadTeam", err)
	}

	// Via HTTP POST /v1/sandboxes with templateSource omitted: missing template returns 404 BEFORE spending ID,
	// so retrying with the same ID succeeds once the golden is ready.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	tok := signToken(priv, Claims{Team: team, Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300, Carried: true})
	srv := &Server{M: m, Tokens: v}
	h := srv.Handler()
	reqID := "h-tt-0123456789abcdef"
	payload, _ := json.Marshal(map[string]any{"id": reqID, "template": missingTpl})
	req1 := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", bytes.NewReader(payload))
	req1.Header.Set("Authorization", "Bearer "+tok)
	req1.Header.Set("Content-Type", "application/json")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusNotFound {
		t.Fatalf("missing template without source: status = %d, want 404 (%s)", rec1.Code, rec1.Body.String())
	}

	// Now retry the exact same ID against the ready template (still omitting templateSource): must succeed (not 409 id_taken).
	payload2, _ := json.Marshal(map[string]any{"id": reqID, "template": readyTpl})
	req2 := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", bytes.NewReader(payload2))
	req2.Header.Set("Authorization", "Bearer "+tok)
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusCreated {
		t.Fatalf("retry same ID on ready template: status = %d, want 201 (%s)", rec2.Code, rec2.Body.String())
	}
	_ = m.Destroy(Owner{Team: team, Session: "s1"}, reqID)

	// Configured templates whose name happens to match IsTeamTemplateName must bypass EnsureTeamTemplateReady.
	cfgID := "h-tt-fedcba9876543210"
	payload3, _ := json.Marshal(map[string]any{"id": cfgID, "template": configuredTpl})
	req3 := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", bytes.NewReader(payload3))
	req3.Header.Set("Authorization", "Bearer "+tok)
	req3.Header.Set("Content-Type", "application/json")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusCreated {
		t.Fatalf("configured template matching u<hex>: status = %d, want 201 (%s)", rec3.Code, rec3.Body.String())
	}
	_ = m.Destroy(Owner{Team: team, Session: "s1"}, cfgID)
}
