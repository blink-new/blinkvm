package sbx

import (
	"net/http"
	"testing"
	"time"
)

// A team template's create that waits for its golden to be made here (fetch, first boot, snapshot) says how long in its
// timings (tmpl_prepare, the controller's Server-Timing h_tmpl_prepare); once the golden is ready the wait is near zero.
func TestTeamTemplateCreateTimesItsGoldenWait(t *testing.T) {
	rt := newFirstCreateRuntime(t)
	rt.block = make(chan struct{})
	m, src, _, _ := firstCreateHost(t, rt, 0, templateFacts{noStartHook: true}, nil)
	m.o.TeamTemplates.Wait = 10 * time.Second
	own := TeamTemplateName(fcOne, src.SHA256)
	const boot = 300 * time.Millisecond
	// The golden's boot is held for `boot` from the moment it starts, so the create's wait is at least that long.
	go func() {
		for rt.inBoot.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(boot)
		close(rt.block)
	}()
	body := map[string]any{"template": own, "templateSource": src, "templateWaitMs": 10_000}
	code, out := carriedCreate(t, m, fcOne, body)
	if code != http.StatusCreated {
		t.Fatalf("cold create = %d %v; want 201", code, out)
	}
	timings, _ := out["timings"].(map[string]any)
	cold, ok := timings["tmpl_prepare"].(float64)
	if !ok || cold < float64(boot.Milliseconds()) {
		t.Fatalf("cold create timings = %v; want tmpl_prepare >= %d ms", timings, boot.Milliseconds())
	}
	if _, ok := timings["restore"]; !ok {
		t.Fatalf("cold create timings = %v; want the restore's own steps kept beside tmpl_prepare", timings)
	}
	code, out = carriedCreate(t, m, fcOne, body)
	if code != http.StatusCreated {
		t.Fatalf("warm create = %d %v; want 201", code, out)
	}
	timings, _ = out["timings"].(map[string]any)
	warm, ok := timings["tmpl_prepare"].(float64)
	if !ok || warm >= float64(boot.Milliseconds())/2 {
		t.Fatalf("warm create timings = %v; want a near-zero tmpl_prepare", timings)
	}
}
