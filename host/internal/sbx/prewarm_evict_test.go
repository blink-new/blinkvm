package sbx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// evictingShapedTeamRuntime supports both unshaped and shaped team template boots and deletions.
type evictingShapedTeamRuntime struct {
	*evictingTeamTemplateRuntime
	*shapedTestGoldens
}

func (r *evictingShapedTeamRuntime) DeleteTeamTemplate(name string) error {
	if err := r.evictingTeamTemplateRuntime.DeleteTeamTemplate(name); err != nil {
		return err
	}
	r.shapedTestGoldens.mu.Lock()
	var kept []LoadedTeamTemplate
	for _, g := range r.shapedTestGoldens.kept {
		if g.Name != name {
			kept = append(kept, g)
		}
	}
	r.shapedTestGoldens.kept = kept
	r.shapedTestGoldens.mu.Unlock()
	return nil
}

// multiTemplateServer serves N distinct valid zstd-compressed ext4 rootfs blobs for testing multi-golden caps.
func multiTemplateServer(t *testing.T, count int) (*httptest.Server, []TemplateSource) {
	t.Helper()
	blobs := make(map[string][]byte, count)
	srcs := make([]TemplateSource, count)
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	for i := 0; i < count; i++ {
		raw := []byte(fmt.Sprintf("fake-ext4-image-payload-%02d-%s", i, strings.Repeat("x", 64)))
		comp := enc.EncodeAll(raw, nil)
		sum := sha256.Sum256(comp)
		path := fmt.Sprintf("/img-%02d.ext4.zst", i)
		blobs[path] = comp
		srcs[i] = TemplateSource{
			SHA256: hex.EncodeToString(sum[:]),
			Size:   int64(len(comp)),
			Bytes:  int64(len(raw)),
		}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := blobs[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	for i := range srcs {
		srcs[i].URL = fmt.Sprintf("%s/img-%02d.ext4.zst", srv.URL, i)
	}
	return srv, srcs
}

func newPrewarmEvictManager(t *testing.T, srv *httptest.Server, maxUnshaped, maxUnshapedTeam, maxShaped, maxShapedTeam int) (*Manager, *evictingShapedTeamRuntime) {
	t.Helper()
	prevInstall := installAgentsFn
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	t.Cleanup(func() { installAgentsFn = prevInstall })

	rt := &evictingShapedTeamRuntime{
		evictingTeamTemplateRuntime: &evictingTeamTemplateRuntime{
			teamTemplateRuntime: &teamTemplateRuntime{
				jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true),
				made:              map[string]string{},
			},
		},
		shapedTestGoldens: &shapedTestGoldens{diskMiB: 256},
	}
	m := newTeamTemplateManager(t, rt.teamTemplateRuntime, srv, maxUnshaped)
	m.rt = rt
	m.o.TeamTemplates.MaxTemplates = maxUnshaped
	m.o.TeamTemplates.MaxTemplatesPerTeam = maxUnshapedTeam
	m.o.Shapes = &ShapesConfig{
		Max:               Size{VCPUs: 8, MemMiB: 16384},
		MaxGoldens:        maxShaped,
		MaxGoldensPerTeam: maxShapedTeam,
		Wait:              2 * time.Second,
	}
	return m, rt
}

func setGoldenMeta(m *Manager, name string, lastUsed time.Time, unused bool) {
	m.tt.mu.Lock()
	info := m.tt.ready[name]
	info.lastUsed = lastUsed
	info.unused = unused
	m.tt.ready[name] = info
	m.tt.mu.Unlock()
}

type lockedLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *lockedLogBuf) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *lockedLogBuf) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func captureLogs(t *testing.T) *lockedLogBuf {
	t.Helper()
	w := &lockedLogBuf{}
	origOut := log.Writer()
	origFlags := log.Flags()
	log.SetFlags(0)
	log.SetOutput(w)
	t.Cleanup(func() {
		log.SetOutput(origOut)
		log.SetFlags(origFlags)
	})
	return w
}

func TestPrewarmEvictOwnOrderAndCurrentProtection_UnshapedAndShaped(t *testing.T) {
	for _, shaped := range []bool{false, true} {
		mode := "unshaped"
		if shaped {
			mode = "shaped"
		}
		t.Run(mode, func(t *testing.T) {
			srv, srcs := multiTemplateServer(t, 8)
			// Host cap 4, per-team cap 3: soft cap is 3/1 (unshaped) or 2/0 (shaped); hard cap is 4/3.
			m, rt := newPrewarmEvictManager(t, srv, 4, 3, 4, 3)
			prevIdle := goldenEvictIdle
			prevGrace := supersededEvictGrace
			t.Cleanup(func() {
				goldenEvictIdle = prevIdle
				supersededEvictGrace = prevGrace
			})
			goldenEvictIdle = 10 * time.Minute
			supersededEvictGrace = 15 * time.Second

			const teamA = "tq3k2a7bc5de9"
			const teamB = "tz9y8x7w6v5u4"
			shape := Size{VCPUs: 4, MemMiB: 4096}
			nameOf := func(team string, src TemplateSource) string {
				base := TeamTemplateName(team, src.SHA256)
				if shaped {
					n, err := FormatShapedTemplate(base, shape)
					if err != nil {
						t.Fatal(err)
					}
					return n
				}
				return base
			}
			ensure := func(team string, src TemplateSource) string {
				n := nameOf(team, src)
				ctx := context.Background()
				waitFor(t, func() bool {
					if shaped {
						return m.EnsureShapedTemplate(ctx, team, n, &src) == nil
					}
					return m.EnsureTeamTemplate(ctx, team, n, src) == nil
				})
				return n
			}
			prewarm := func(team string, src TemplateSource, opts PrewarmOptions) (string, error) {
				n := nameOf(team, src)
				if shaped {
					return m.PrewarmShapedTemplateWithOptions(team, n, src, opts)
				}
				return m.PrewarmTeamTemplateWithOptions(team, n, src, opts)
			}

			// Fill host to hard cap 4: Team A has 3 (superseded, non-current idle, current), Team B has 1.
			supA := ensure(teamA, srcs[0])
			idleA := ensure(teamA, srcs[1])
			currA := ensure(teamA, srcs[2])
			otherB := ensure(teamB, srcs[3])

			now := time.Now()
			// Make currA the OLDEST idle golden, idleA middle-old, and supA used only 30s ago (past grace, < 10m).
			setGoldenMeta(m, currA, now.Add(-2*time.Hour), false)
			setGoldenMeta(m, idleA, now.Add(-1*time.Hour), false)
			setGoldenMeta(m, supA, now.Add(-30*time.Second), false)
			setGoldenMeta(m, otherB, now.Add(-3*time.Hour), false)

			// Step 1: publishing newA1 prefers supA (superseded) over idleA even though idleA is older,
			// and leaves currA and otherB untouched.
			logs := captureLogs(t)
			newA1 := nameOf(teamA, srcs[4])
			state, err := prewarm(teamA, srcs[4], PrewarmOptions{
				EvictOwn:   true,
				Superseded: []string{TeamTemplateName(teamA, srcs[0].SHA256)}, // base form matches both unshaped and shaped
				Current:    []string{TeamTemplateName(teamA, srcs[2].SHA256), TeamTemplateName(teamA, srcs[4].SHA256)},
			})
			if err != nil || state == PrewarmSkipped {
				t.Fatalf("prewarm newA1 = %q, %v; want preparing/ready", state, err)
			}
			waitFor(t, func() bool { return m.knows(newA1) && !m.knows(supA) })
			if got := rt.deletedNames(); len(got) != 1 || got[0] != supA {
				t.Fatalf("deleted = %v; want [%s]", got, supA)
			}
			if !m.knows(idleA) || !m.knows(currA) || !m.knows(otherB) {
				t.Fatalf("unexpected eviction: idleA=%v currA=%v otherB=%v", m.knows(idleA), m.knows(currA), m.knows(otherB))
			}
			waitFor(t, func() bool {
				return strings.Contains(logs.String(), supA) &&
					strings.Contains(logs.String(), teamA) &&
					strings.Contains(logs.String(), "superseded")
			})

			// Step 2: publishing newA2 with NO superseded golden evicts idleA (non-current oldest idle),
			// NEVER currA (even though currA is older) and NEVER newA1 (current).
			newA2 := nameOf(teamA, srcs[5])
			state, err = prewarm(teamA, srcs[5], PrewarmOptions{
				EvictOwn: true,
				Current: []string{
					TeamTemplateName(teamA, srcs[2].SHA256),
					TeamTemplateName(teamA, srcs[4].SHA256),
					TeamTemplateName(teamA, srcs[5].SHA256),
				},
			})
			if err != nil || state == PrewarmSkipped {
				t.Fatalf("prewarm newA2 = %q, %v; want preparing/ready", state, err)
			}
			waitFor(t, func() bool { return m.knows(newA2) && !m.knows(idleA) })
			if !m.knows(currA) || !m.knows(newA1) || !m.knows(otherB) {
				t.Fatalf("current or other team evicted: currA=%v newA1=%v otherB=%v", m.knows(currA), m.knows(newA1), m.knows(otherB))
			}
			waitFor(t, func() bool {
				return strings.Contains(logs.String(), idleA) && strings.Contains(logs.String(), "oldest_idle")
			})

			// Step 3: now all 3 of Team A's goldens (currA, newA1, newA2) are current, and otherB belongs to Team B.
			// Publishing newA3 MUST skip with no_evictable_own and evict NOTHING (neither current nor Team B).
			setGoldenMeta(m, newA1, now.Add(-2*time.Hour), true)
			setGoldenMeta(m, newA2, now.Add(-2*time.Hour), true)
			beforeDel := len(rt.deletedNames())
			state, err = prewarm(teamA, srcs[6], PrewarmOptions{
				EvictOwn:   true,
				Superseded: []string{otherB, currA}, // malicious/duplicate hints: otherB is Team B, currA is in Current
				Current: []string{
					TeamTemplateName(teamA, srcs[2].SHA256),
					TeamTemplateName(teamA, srcs[4].SHA256),
					TeamTemplateName(teamA, srcs[5].SHA256),
					TeamTemplateName(teamA, srcs[6].SHA256),
				},
			})
			if err != nil || state != PrewarmSkipped {
				t.Fatalf("prewarm when only current + other team remain = %q, %v; want skipped", state, err)
			}
			time.Sleep(50 * time.Millisecond)
			if len(rt.deletedNames()) != beforeDel {
				t.Fatalf("evicted despite no_evictable_own: %v", rt.deletedNames()[beforeDel:])
			}
			if !strings.Contains(logs.String(), "no_evictable_own") {
				t.Fatalf("expected no_evictable_own in logs, got: %s", logs.String())
			}
		})
	}
}

// Lead-required test: two templates published back to back on a host at the cap.
// Both new builds end ready, and neither evicts the other's current golden.
func TestPrewarmBackToBackPublishesAtCapKeepBothCurrentGoldens(t *testing.T) {
	for _, shaped := range []bool{false, true} {
		mode := "unshaped"
		if shaped {
			mode = "shaped"
		}
		t.Run(mode, func(t *testing.T) {
			srv, srcs := multiTemplateServer(t, 6)
			// Host cap 4, team cap 3: Team A holds tpl1_v1, tpl2_v1, tpl3_curr; Team B holds other_b.
			m, rt := newPrewarmEvictManager(t, srv, 4, 3, 4, 3)
			prevGrace := supersededEvictGrace
			supersededEvictGrace = 0
			t.Cleanup(func() { supersededEvictGrace = prevGrace })

			const teamA = "tq3k2a7bc5de9"
			const teamB = "tz9y8x7w6v5u4"
			shape := Size{VCPUs: 4, MemMiB: 4096}
			nameOf := func(team string, src TemplateSource) string {
				base := TeamTemplateName(team, src.SHA256)
				if shaped {
					n, err := FormatShapedTemplate(base, shape)
					if err != nil {
						t.Fatal(err)
					}
					return n
				}
				return base
			}
			ensure := func(team string, src TemplateSource) string {
				n := nameOf(team, src)
				ctx := context.Background()
				waitFor(t, func() bool {
					if shaped {
						return m.EnsureShapedTemplate(ctx, team, n, &src) == nil
					}
					return m.EnsureTeamTemplate(ctx, team, n, src) == nil
				})
				return n
			}
			prewarm := func(team string, src TemplateSource, opts PrewarmOptions) (string, error) {
				n := nameOf(team, src)
				if shaped {
					return m.PrewarmShapedTemplateWithOptions(team, n, src, opts)
				}
				return m.PrewarmTeamTemplateWithOptions(team, n, src, opts)
			}

			tpl1v1 := ensure(teamA, srcs[0])
			tpl2v1 := ensure(teamA, srcs[1])
			tpl3curr := ensure(teamA, srcs[2])
			otherB := ensure(teamB, srcs[3])

			// Simulate 0% traffic: every existing golden looks idle.
			oldTime := time.Now().Add(-2 * time.Hour)
			for _, g := range []string{tpl1v1, tpl2v1, tpl3curr, otherB} {
				setGoldenMeta(m, g, oldTime, true)
			}

			// Publish #1: tpl1_v2 supersedes tpl1_v1; tpl2_v1 and tpl3_curr are current.
			tpl1v2 := nameOf(teamA, srcs[4])
			state, err := prewarm(teamA, srcs[4], PrewarmOptions{
				EvictOwn:   true,
				Superseded: []string{TeamTemplateName(teamA, srcs[0].SHA256)},
				Current: []string{
					TeamTemplateName(teamA, srcs[4].SHA256),
					TeamTemplateName(teamA, srcs[1].SHA256),
					TeamTemplateName(teamA, srcs[2].SHA256),
				},
			})
			if err != nil || state == PrewarmSkipped {
				t.Fatalf("publish 1 = %q, %v; want preparing/ready", state, err)
			}
			waitFor(t, func() bool { return m.knows(tpl1v2) && !m.knows(tpl1v1) })

			// Immediately publish #2: tpl2_v2 supersedes tpl2_v1; tpl1_v2 and tpl3_curr are current.
			tpl2v2 := nameOf(teamA, srcs[5])
			state, err = prewarm(teamA, srcs[5], PrewarmOptions{
				EvictOwn:   true,
				Superseded: []string{TeamTemplateName(teamA, srcs[1].SHA256)},
				Current: []string{
					TeamTemplateName(teamA, srcs[4].SHA256),
					TeamTemplateName(teamA, srcs[5].SHA256),
					TeamTemplateName(teamA, srcs[2].SHA256),
				},
			})
			if err != nil || state == PrewarmSkipped {
				t.Fatalf("publish 2 = %q, %v; want preparing/ready", state, err)
			}
			waitFor(t, func() bool { return m.knows(tpl2v2) && !m.knows(tpl2v1) })

			// Both new builds end ready; tpl3_curr and otherB stay untouched; only tpl1_v1 and tpl2_v1 were evicted.
			if !m.knows(tpl1v2) || !m.knows(tpl2v2) || !m.knows(tpl3curr) || !m.knows(otherB) {
				t.Fatalf("final state wrong: tpl1v2=%v tpl2v2=%v tpl3curr=%v otherB=%v",
					m.knows(tpl1v2), m.knows(tpl2v2), m.knows(tpl3curr), m.knows(otherB))
			}
			if got := rt.deletedNames(); len(got) != 2 || got[0] != tpl1v1 || got[1] != tpl2v1 {
				t.Fatalf("deleted = %v; want [%s %s]", got, tpl1v1, tpl2v1)
			}
		})
	}
}

func TestPrewarmEvictOwnNeverEvictsInUseOrStoredBase(t *testing.T) {
	for _, shaped := range []bool{false, true} {
		mode := "unshaped"
		if shaped {
			mode = "shaped"
		}
		t.Run(mode, func(t *testing.T) {
			srv, srcs := multiTemplateServer(t, 3)
			m, rt := newPrewarmEvictManager(t, srv, 1, 1, 1, 1)
			prevGrace := supersededEvictGrace
			prevIdle := goldenEvictIdle
			supersededEvictGrace = 0
			goldenEvictIdle = 0
			t.Cleanup(func() {
				supersededEvictGrace = prevGrace
				goldenEvictIdle = prevIdle
			})

			const team = "tq3k2a7bc5de9"
			shape := Size{VCPUs: 4, MemMiB: 4096}
			nameOf := func(src TemplateSource) string {
				base := TeamTemplateName(team, src.SHA256)
				if shaped {
					n, _ := FormatShapedTemplate(base, shape)
					return n
				}
				return base
			}
			oldName := nameOf(srcs[0])
			ctx := context.Background()
			waitFor(t, func() bool {
				if shaped {
					return m.EnsureShapedTemplate(ctx, team, oldName, &srcs[0]) == nil
				}
				return m.EnsureTeamTemplate(ctx, team, oldName, srcs[0]) == nil
			})
			setGoldenMeta(m, oldName, time.Now().Add(-2*time.Hour), true)

			opts := PrewarmOptions{
				EvictOwn:   true,
				Superseded: []string{oldName},
				Current:    []string{nameOf(srcs[1])},
			}
			tryPrewarm := func() string {
				var st string
				var err error
				if shaped {
					st, err = m.PrewarmShapedTemplateWithOptions(team, nameOf(srcs[1]), srcs[1], opts)
				} else {
					st, err = m.PrewarmTeamTemplateWithOptions(team, nameOf(srcs[1]), srcs[1], opts)
				}
				if err != nil {
					t.Fatalf("prewarm error: %v", err)
				}
				return st
			}

			// 1. Live or paused sandbox referencing s.template protects the golden.
			m.mu.Lock()
			m.live["h1-live"] = &sandbox{id: "h1-live", template: oldName, paused: true}
			m.mu.Unlock()
			if st := tryPrewarm(); st != PrewarmSkipped {
				t.Fatalf("evicted golden used by paused sandbox: %q", st)
			}
			m.mu.Lock()
			delete(m.live, "h1-live")
			m.mu.Unlock()

			// 2. Paused sandbox referencing oldName via checkpointBase (stored base) protects it.
			m.mu.Lock()
			m.live["h1-base"] = &sandbox{
				id:             "h1-base",
				template:       "default",
				checkpointBase: "z1." + oldName + ".4294967296.8589934592",
				paused:         true,
			}
			m.mu.Unlock()
			if st := tryPrewarm(); st != PrewarmSkipped {
				t.Fatalf("evicted golden referenced by stored base: %q", st)
			}
			m.mu.Lock()
			delete(m.live, "h1-base")
			m.mu.Unlock()

			// 3. Active ready-clone refill (m.teamFilling) protects it.
			k := teamTemplate{team: team, template: oldName}
			m.mu.Lock()
			m.teamFilling[k] = 1
			m.mu.Unlock()
			if st := tryPrewarm(); st != PrewarmSkipped {
				t.Fatalf("evicted golden with active refill: %q", st)
			}
			m.mu.Lock()
			delete(m.teamFilling, k)
			m.mu.Unlock()

			// 4. Unstored kept checkpoint protects it.
			m.keptMu.Lock()
			m.kept = map[string]*keptCheckpoint{
				"h1-k0123456789abcdef": {
					src: &CheckpointSource{
						Metadata: KeptMetadata{ID: "h1-k0123456789abcdef", Team: team, Template: oldName, Stored: false},
					},
				},
			}
			m.keptMu.Unlock()
			if st := tryPrewarm(); st != PrewarmSkipped {
				t.Fatalf("evicted golden with unstored kept checkpoint: %q", st)
			}
			m.keptMu.Lock()
			delete(m.kept, "h1-k0123456789abcdef")
			m.keptMu.Unlock()

			// 5. On-disk local checkpoint record not in m.live protects it.
			diskDir := filepath.Join(rt.LocalRoot(), "h1-paused-on-disk")
			if err := os.MkdirAll(diskDir, 0o700); err != nil {
				t.Fatal(err)
			}
			recBytes, _ := json.Marshal(localRecord{ID: "h1-paused-on-disk", Team: team, Template: oldName})
			if err := os.WriteFile(filepath.Join(diskDir, recordName), recBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			if st := tryPrewarm(); st != PrewarmSkipped {
				t.Fatalf("evicted golden with on-disk local checkpoint: %q", st)
			}
			_ = os.RemoveAll(diskDir)

			// 6. Once all references are gone, eviction succeeds and new golden becomes ready.
			if st := tryPrewarm(); st == PrewarmSkipped {
				t.Fatalf("after releasing all references: got skipped")
			}
			waitFor(t, func() bool { return m.knows(nameOf(srcs[1])) && !m.knows(oldName) })
		})
	}
}

func TestPrepareTeamTemplateHTTPWithEvictOwn_UnshapedAndShaped(t *testing.T) {
	srv, srcs := multiTemplateServer(t, 4)
	m, _ := newPrewarmEvictManager(t, srv, 2, 1, 2, 1)
	prevGrace := supersededEvictGrace
	supersededEvictGrace = 0
	t.Cleanup(func() { supersededEvictGrace = prevGrace })

	s := &Server{M: m}

	const team = "tq3k2a7bc5de9"
	shape := Size{VCPUs: 4, MemMiB: 4096}
	oldUnshaped := TeamTemplateName(team, srcs[0].SHA256)
	newUnshaped := TeamTemplateName(team, srcs[1].SHA256)
	oldShaped, _ := FormatShapedTemplate(TeamTemplateName(team, srcs[2].SHA256), shape)
	newShaped, _ := FormatShapedTemplate(TeamTemplateName(team, srcs[3].SHA256), shape)

	ctx := context.Background()
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, oldUnshaped, srcs[0]) == nil })
	waitFor(t, func() bool { return m.EnsureShapedTemplate(ctx, team, oldShaped, &srcs[2]) == nil })
	setGoldenMeta(m, oldUnshaped, time.Now().Add(-time.Hour), true)
	setGoldenMeta(m, oldShaped, time.Now().Add(-time.Hour), true)

	postPrepare := func(payload map[string]any) (int, map[string]string) {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/v1/team-templates/prepare", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Odr-Team", team)
		req.Header.Set("X-Odr-Session", "ses-1")
		reqCtx := context.WithValue(req.Context(), carriedKey{}, true)
		reqCtx = context.WithValue(reqCtx, claimsKey{}, Claims{Team: team, Session: "ses-1"})
		req = req.WithContext(reqCtx)
		w := httptest.NewRecorder()
		s.prepareTeamTemplate(w, req)
		var out map[string]string
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	// Unshaped at team cap 1: evictOwn evicts oldUnshaped and prepares newUnshaped.
	code, out := postPrepare(map[string]any{
		"template":       newUnshaped,
		"templateSource": srcs[1],
		"evictOwn":       true,
		"superseded":     []string{oldUnshaped},
		"current":        []string{newUnshaped},
	})
	if code != http.StatusAccepted || out["state"] == PrewarmSkipped {
		t.Fatalf("unshaped HTTP prepare = %d %+v; want 202 preparing/ready", code, out)
	}
	waitFor(t, func() bool { return m.knows(newUnshaped) && !m.knows(oldUnshaped) })

	// Shaped at team cap 1: evictOwn evicts oldShaped and prepares newShaped.
	code, out = postPrepare(map[string]any{
		"template":       newShaped,
		"templateSource": srcs[3],
		"evictOwn":       true,
		"superseded":     []string{TeamTemplateName(team, srcs[2].SHA256)},
		"current":        []string{TeamTemplateName(team, srcs[3].SHA256)},
	})
	if code != http.StatusAccepted || out["state"] == PrewarmSkipped {
		t.Fatalf("shaped HTTP prepare = %d %+v; want 202 preparing/ready", code, out)
	}
	waitFor(t, func() bool { return m.knows(newShaped) && !m.knows(oldShaped) })
}

func TestPrepareTeamTemplateHTTPFailClosedWithoutValidCurrent(t *testing.T) {
	srv, srcs := multiTemplateServer(t, 4)
	m, rt := newPrewarmEvictManager(t, srv, 2, 1, 2, 1)
	prevIdle := goldenEvictIdle
	prevGrace := supersededEvictGrace
	prevUnused := unusedPrewarmEvictGrace
	goldenEvictIdle = 0
	supersededEvictGrace = 0
	unusedPrewarmEvictGrace = 0
	t.Cleanup(func() {
		goldenEvictIdle = prevIdle
		supersededEvictGrace = prevGrace
		unusedPrewarmEvictGrace = prevUnused
	})

	s := &Server{M: m}
	const team = "tq3k2a7bc5de9"
	shape := Size{VCPUs: 4, MemMiB: 4096}
	oldUnshaped := TeamTemplateName(team, srcs[0].SHA256)
	newUnshaped := TeamTemplateName(team, srcs[1].SHA256)
	oldShaped, _ := FormatShapedTemplate(TeamTemplateName(team, srcs[2].SHA256), shape)
	newShaped, _ := FormatShapedTemplate(TeamTemplateName(team, srcs[3].SHA256), shape)

	ctx := context.Background()
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, team, oldUnshaped, srcs[0]) == nil })
	waitFor(t, func() bool { return m.EnsureShapedTemplate(ctx, team, oldShaped, &srcs[2]) == nil })
	setGoldenMeta(m, oldUnshaped, time.Now().Add(-time.Hour), true)
	setGoldenMeta(m, oldShaped, time.Now().Add(-time.Hour), true)

	postPrepare := func(payload map[string]any) (int, map[string]string) {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/v1/team-templates/prepare", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Odr-Team", team)
		req.Header.Set("X-Odr-Session", "ses-1")
		reqCtx := context.WithValue(req.Context(), carriedKey{}, true)
		reqCtx = context.WithValue(reqCtx, claimsKey{}, Claims{Team: team, Session: "ses-1"})
		req = req.WithContext(reqCtx)
		w := httptest.NewRecorder()
		s.prepareTeamTemplate(w, req)
		var out map[string]string
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	// 1. Shaped + first:true without evictOwn must fail closed and never evict oldShaped.
	code, out := postPrepare(map[string]any{
		"template":       newShaped,
		"templateSource": srcs[3],
		"first":          true,
	})
	if code != http.StatusAccepted || out["state"] != PrewarmSkipped {
		t.Fatalf("shaped first without evictOwn = %d %+v; want 202 skipped", code, out)
	}

	// 2. Shaped + evictOwn:true with empty current must fail closed and never evict oldShaped.
	code, out = postPrepare(map[string]any{
		"template":       newShaped,
		"templateSource": srcs[3],
		"evictOwn":       true,
		"superseded":     []string{oldShaped},
	})
	if code != http.StatusAccepted || out["state"] != PrewarmSkipped {
		t.Fatalf("shaped evictOwn with empty current = %d %+v; want 202 skipped", code, out)
	}

	// 3. Unshaped + evictOwn:true with > maxPrewarmCurrentNames current entries must fail closed instead of truncating.
	tooMany := make([]string, maxPrewarmCurrentNames+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("u%032x", i)
	}
	code, out = postPrepare(map[string]any{
		"template":       newUnshaped,
		"templateSource": srcs[1],
		"evictOwn":       true,
		"current":        tooMany,
	})
	if code != http.StatusAccepted || out["state"] != PrewarmSkipped {
		t.Fatalf("unshaped evictOwn with >512 current = %d %+v; want 202 skipped", code, out)
	}

	time.Sleep(50 * time.Millisecond)
	if len(rt.deletedNames()) != 0 || !m.knows(oldShaped) || !m.knows(oldUnshaped) {
		t.Fatalf("fail-closed cases evicted goldens: deleted=%v oldShaped=%v oldUnshaped=%v",
			rt.deletedNames(), m.knows(oldShaped), m.knows(oldUnshaped))
	}
}

func TestPrewarmEvictOwnProtectsFreshUnusedSiblingPublish(t *testing.T) {
	srv, srcs := multiTemplateServer(t, 3)
	m, rt := newPrewarmEvictManager(t, srv, 1, 1, 1, 1)
	const team = "tq3k2a7bc5de9"
	freshA := TeamTemplateName(team, srcs[0].SHA256)
	newB := TeamTemplateName(team, srcs[1].SHA256)

	waitFor(t, func() bool { return m.EnsureTeamTemplate(context.Background(), team, freshA, srcs[0]) == nil })
	// Simulate publish A just finished prewarming (unused=true, lastUsed=now), and publish B read a stale
	// Current list that missed freshA.
	setGoldenMeta(m, freshA, time.Now(), true)

	state, err := m.PrewarmTeamTemplateWithOptions(team, newB, srcs[1], PrewarmOptions{
		EvictOwn: true,
		Current:  []string{newB},
	})
	if err != nil || state != PrewarmSkipped {
		t.Fatalf("fresh unused sibling evicted: state=%q err=%v; want skipped", state, err)
	}
	if len(rt.deletedNames()) != 0 || !m.knows(freshA) {
		t.Fatalf("fresh unused golden evicted: deleted=%v knows=%v", rt.deletedNames(), m.knows(freshA))
	}
}
