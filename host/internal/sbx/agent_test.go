package sbx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
)

// vsockStub serves a VMM's vsock socket whose guest answers every CONNECT with answer: "" closes the connection
// before "OK", as Firecracker does for a port nothing in the guest listens on.
func vsockStub(t *testing.T, answer string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "vs") // a unix socket path must stay short
	if err != nil {
		t.Fatal(err)
	}
	uds := filepath.Join(dir, "v.sock")
	l, err := net.Listen("unix", uds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close(); _ = os.RemoveAll(dir) })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
					return
				}
				if answer != "" {
					_, _ = c.Write([]byte(answer))
					time.Sleep(50 * time.Millisecond)
				}
			}()
		}
	}()
	return uds
}

// agentlessClone is a clone whose guest refuses the data-plane agent's port, as a clone whose agent crashed does. Its
// Mux is the VM runtime's (vmClone.Mux): it dials the VMM's vsock socket through dialAgent and remembers a refusal.
type agentlessClone struct {
	fakeClone
	uds     string
	mu      sync.Mutex
	noAgent bool
}

func (c *agentlessClone) Mux(ctx context.Context) (*guestmux.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.noAgent {
		return nil, ErrNoDataPlane
	}
	mc, refused, err := dialAgent(ctx, c.uds, false)
	if refused {
		c.noAgent = true
	}
	return mc, err
}

// agentlessRuntime restores bad clones whose guest refuses the agent's port first, then clones whose agent answers.
type agentlessRuntime struct {
	fakeRuntime
	uds   string
	bad   atomic.Int64
	dials atomic.Int64
}

func (r *agentlessRuntime) Restore(context.Context, string, string) (Clone, error) {
	r.restored.Add(1)
	if r.bad.Add(-1) >= 0 {
		return &agentlessClone{fakeClone: fakeClone{rt: &r.fakeRuntime}, uds: r.uds}, nil
	}
	return &countingClone{fakeClone: fakeClone{rt: &r.fakeRuntime}, dials: &r.dials}, nil
}

// The VMM's answers, as the VM runtime reads them: a port refused before the agent was ever reached is ErrNoDataPlane
// on that first call (the create's check is the first); an answer other than "OK", or a refusal after the agent was
// reached (it stopped), is not.
func TestAGuestThatRefusesTheAgentsPortIsNoDataPlaneOnTheFirstDial(t *testing.T) {
	ctx := context.Background()
	refusing := vsockStub(t, "")
	if _, refused, err := dialAgent(ctx, refusing, false); !refused || !errors.Is(err, ErrNoDataPlane) {
		t.Fatalf("first dial to a refused port: refused %v, %v", refused, err)
	}
	if _, refused, err := dialAgent(ctx, refusing, true); refused || errors.Is(err, ErrNoDataPlane) || err == nil {
		t.Fatalf("a refusal after the agent was reached: refused %v, %v", refused, err)
	}
	if _, refused, err := dialAgent(ctx, vsockStub(t, "ERR busy\n"), false); refused || errors.Is(err, ErrNoDataPlane) || err == nil {
		t.Fatalf("an answer other than OK: refused %v, %v", refused, err)
	}
}

// Issue 510: every way the API creates a sandbox gives it the data-plane agent, or the create is refused with
// template_without_agent: a host size names no template, and a template whose guest refuses the agent's port is ended.
func TestEveryCreateCarriesTheAgentOrIsRefused(t *testing.T) {
	ctx := context.Background()
	// A host size is refused before anything starts; the configured template is served.
	rt := &fakeRuntime{templates: []string{"t2", "linux-x64-2cpu"}}
	m := New(rt, Options{Max: 4, NoAgent: map[string]bool{"linux-x64-2cpu": true}}, "h1")
	for i, fresh := range []bool{false, true} {
		if _, err := m.Create(ctx, me, "linux-x64-2cpu", fresh); !errors.Is(err, ErrTemplateWithoutAgent) {
			t.Fatalf("a create naming a host size (fresh %v): %v", fresh, err)
		}
		if _, err := m.CreateAs(ctx, me, "linux-x64-2cpu", fresh, fmt.Sprintf("h1-00000000000000a%d", i)); !errors.Is(err, ErrTemplateWithoutAgent) {
			t.Fatalf("a create with an id naming a host size (fresh %v): %v", fresh, err)
		}
	}
	if rt.restored.Load() != 0 {
		t.Fatalf("a refused create started %d VMs", rt.restored.Load())
	}
	if _, err := m.Create(ctx, me, "t2", true); err != nil {
		t.Fatalf("a create from the template: %v", err)
	}
	// One clone whose guest refuses the agent's port (as the VM runtime dials it): that clone is ended and its create
	// alone fails, retryable; the template stays on, and the next create works.
	ar := &agentlessRuntime{fakeRuntime: fakeRuntime{templates: []string{"t2"}}, uds: vsockStub(t, "")}
	ar.bad.Store(1)
	m2 := New(ar, Options{Max: 4}, "h1")
	if _, err := m2.Create(ctx, me, "t2", true); !errors.Is(err, ErrAgentUnavailable) {
		t.Fatalf("a create whose clone's agent does not answer: %v", err)
	}
	if ar.restored.Load() != 1 || ar.destroyed.Load() != 1 || len(m2.List(me)) != 0 || m2.Stats().AgentRefused != 1 {
		t.Fatalf("restored %d, destroyed %d, listed %d, counted %d: the clone must be ended, counted, and nothing listed",
			ar.restored.Load(), ar.destroyed.Load(), len(m2.List(me)), m2.Stats().AgentRefused)
	}
	if _, err := m2.Create(ctx, me, "t2", true); err != nil {
		t.Fatalf("the next create: %v", err)
	}
	rr503 := httptest.NewRecorder()
	fail(rr503, fmt.Errorf("%w (t2: refused)", ErrAgentUnavailable))
	if rr503.Code != http.StatusServiceUnavailable || !strings.Contains(rr503.Body.String(), `"agent_unavailable: `) {
		t.Fatalf("the answer to a bad clone: %d %s", rr503.Code, rr503.Body.String())
	}
	// A ready pool: a clone whose agent does not answer is ended as it is made, and the refill goes on.
	pr := &agentlessRuntime{fakeRuntime: fakeRuntime{templates: []string{"t2"}}, uds: vsockStub(t, "")}
	pr.bad.Store(1)
	m3 := New(pr, Options{Max: 6, Ready: map[string]int{"t2": 2}}, "h1")
	m3.refill(ctx)
	waitFor(t, func() bool { m3.mu.Lock(); defer m3.mu.Unlock(); return m3.filling["t2"] == 0 })
	m3.refill(ctx)
	waitFor(t, func() bool { m3.mu.Lock(); defer m3.mu.Unlock(); return len(m3.ready["t2"]) == 2 })
	if pr.destroyed.Load() != 1 || m3.Stats().AgentRefused != 1 {
		t.Fatalf("destroyed %d, counted %d: the bad ready clone must be ended and counted", pr.destroyed.Load(), m3.Stats().AgentRefused)
	}
	if _, err := m3.Create(ctx, me, "t2", false); err != nil {
		t.Fatalf("a create from the pool: %v", err)
	}
	// The API's answer.
	rr := httptest.NewRecorder()
	fail(rr, ErrTemplateWithoutAgent)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), `"code":"template_without_agent"`) ||
		!strings.Contains(rr.Body.String(), "default") {
		t.Fatalf("the answer: %d %s", rr.Code, rr.Body.String())
	}
}

// Issue 510: GET /v1/sandboxes says why each sandbox is in its state.
func TestTheListSaysWhyASandboxIsInItsState(t *testing.T) {
	rt := &fakeRuntime{templates: []string{"t2"}}
	m := New(rt, Options{Max: 4}, "h1")
	c, err := m.Create(context.Background(), me, "t2", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Pause(context.Background(), me, c.ID); err != nil {
		t.Fatal(err)
	}
	l := m.List(me)
	if len(l) != 1 || l[0].State != StatePaused || !strings.Contains(l[0].StateReason, "POST /resume") {
		t.Fatalf("the list: %+v", l)
	}
}

// Issue 510: a sandbox whose agent sends no idle reports (an older agent: unknown_op) or stopped sending them stays
// active, and its state reason says nothing reports it idle, not that the guest reports work.
func TestTheListSaysWhenNothingReportsASandboxIdle(t *testing.T) {
	ctx := context.Background()
	rt := &muxRuntime{fakeRuntime: fakeRuntime{templates: []string{"t2"}}, t: t}
	m := New(rt, Options{Max: 4, Idle: 30 * time.Second}, "h1")
	reason := func(id string) string {
		for _, i := range m.List(me) {
			if i.ID == id {
				return i.StateReason
			}
		}
		return ""
	}
	c, err := m.Create(ctx, me, "t2", true)
	if err != nil {
		t.Fatal(err)
	}
	clone := rt.clones[0]
	clone.guest.WithoutIdleReports()
	m.idleStep(ctx)
	waitFor(t, func() bool { return strings.Contains(reason(c.ID), "nothing reports it idle") })
	if r := reason(c.ID); !strings.Contains(r, "unknown_op") {
		t.Fatalf("an agent without idle reports: %q", r)
	}

	// An agent that stopped: its idle stream ends.
	c2, err := m.Create(ctx, me, "t2", true)
	if err != nil {
		t.Fatal(err)
	}
	clone2 := rt.clones[1]
	if _, err := clone2.Mux(ctx); err != nil { // its guest: the create checked only the template's first clone
		t.Fatal(err)
	}
	m.idleStep(ctx)
	waitFor(t, func() bool { return clone2.guest.IdleSubscribers() == 1 })
	if r := reason(c2.ID); strings.Contains(r, "nothing reports") {
		t.Fatalf("a watched sandbox: %q", r)
	}
	_ = clone2.mc.Close()
	waitFor(t, func() bool { return strings.Contains(reason(c2.ID), "nothing reports it idle") })
}

// countingClone is a clone whose agent answers, counting the dials; as the VM runtime does, it keeps its connection.
type countingClone struct {
	fakeClone
	dials     *atomic.Int64
	connected atomic.Bool
}

func (c *countingClone) Mux(context.Context) (*guestmux.Client, error) {
	if !c.connected.Swap(true) {
		c.dials.Add(1)
	}
	return nil, nil
}

type countingRuntime struct {
	fakeRuntime
	dials atomic.Int64
}

func (r *countingRuntime) Restore(context.Context, string, string) (Clone, error) {
	r.restored.Add(1)
	return &countingClone{fakeClone: fakeClone{rt: &r.fakeRuntime}, dials: &r.dials}, nil
}

// A ready clone's agent is checked as the clone is made, and its connection kept: a create that takes it dials nothing
// (the dial was 17 ms of a ready create's 17 ms on a real host). A fresh create checks its own clone.
func TestAReadyCreatePaysNothingForTheAgentCheck(t *testing.T) {
	ctx := context.Background()
	rt := &countingRuntime{fakeRuntime: fakeRuntime{templates: []string{"t2"}}}
	m := New(rt, Options{Max: 8, Ready: map[string]int{"t2": 2}}, "h1")
	m.refill(ctx)
	waitFor(t, func() bool { m.mu.Lock(); defer m.mu.Unlock(); return len(m.ready["t2"]) == 2 })
	if rt.dials.Load() != 2 {
		t.Fatalf("%d dials for 2 ready clones", rt.dials.Load())
	}
	for range 2 {
		if _, err := m.Create(ctx, me, "t2", false); err != nil {
			t.Fatal(err)
		}
	}
	if rt.dials.Load() != 2 {
		t.Fatalf("ready creates dialed: %d dials, %d restored", rt.dials.Load(), rt.restored.Load())
	}
	cr, err := m.Create(ctx, me, "t2", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, timed := cr.Timings["agent"]; !timed || rt.dials.Load() != 3 {
		t.Fatalf("a fresh create: %d dials, timings %v", rt.dials.Load(), cr.Timings)
	}
}
