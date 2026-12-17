package sbx

import (
	"net/http"
	"sync"
	"time"
)

// Metrics: GET /v1/sandboxes/{id}/metrics is the guest's own figures (sys.metrics, engine/mux/SPEC.md section 4.4) in
// the relay's shape (sandbox/agent guest Metrics): CPU seconds and the CPU percent since the previous read, memory and
// disk in use and in all, and the one-minute load. The controller serves it as /metrics/live and inside /metrics.

func (s *Server) metricsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/sandboxes/{id}/metrics", s.guard("read", true, s.sandboxMetrics))
	// The relay's data-plane name for the same figures, which the SDKs call on a direct host too.
	mux.HandleFunc("GET /v1/sandboxes/{id}/metrics/live", s.guard("read", true, s.sandboxMetrics))
}

// cpuSamples keeps each sandbox's last CPU reading, for the percent between two reads.
type cpuSamples struct {
	mu   sync.Mutex
	last map[string]cpuSampleAt
}

type cpuSampleAt struct {
	at time.Time
	ns float64
}

// percent records a reading and returns the CPU percent since the one before (false for the first).
func (c *cpuSamples) percent(id string, ns float64, now time.Time) (float64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last == nil {
		c.last = map[string]cpuSampleAt{}
	}
	prev, ok := c.last[id]
	c.last[id] = cpuSampleAt{at: now, ns: ns}
	if !ok || ns < prev.ns {
		return 0, false
	}
	el := now.Sub(prev.at).Nanoseconds()
	if el <= 0 {
		return 0, false
	}
	return (ns - prev.ns) / float64(el) * 100, true
}

func (c *cpuSamples) drop(id string) {
	c.mu.Lock()
	delete(c.last, id)
	c.mu.Unlock()
}

func (s *Server) sandboxMetrics(w http.ResponseWriter, r *http.Request) {
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	rep, err := mc.Unary(r.Context(), "sys.metrics", map[string]any{})
	if err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	num := func(k string) (float64, bool) {
		v, ok := rep[k].(float64)
		return v, ok
	}
	out := map[string]any{}
	if v, ok := num("cpuNs"); ok {
		out["cpuSeconds"] = v / 1e9
		if p, ok := s.cpu.percent(r.PathValue("id"), v, time.Now()); ok {
			out["cpuPercent"] = p
		}
	}
	for from, to := range map[string]string{"memUsed": "memoryBytes", "memTotal": "memoryLimitBytes",
		"diskUsed": "diskUsedBytes", "diskTotal": "diskTotalBytes", "load1": "load1"} {
		if v, ok := num(from); ok {
			out[to] = v
		}
	}
	reply(w, http.StatusOK, out)
}
