package sbx

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type wsAwareClone struct {
	*fastMissClone
	wsGen atomic.Uint64
}

func (c *wsAwareClone) WorkingSetGen() uint64 { return c.wsGen.Load() }

type wsAwareRuntime struct {
	*fastMissRuntime
	mu       sync.Mutex
	wsHook   func(team, template string, gen uint64)
	nextGen  atomic.Uint64
	gateCh   chan struct{} // when non-nil, RestoreReadyFor blocks until gateCh closes (single-use)
	gateHit  chan struct{} // closed once RestoreReadyFor enters the gate
	gateOnce sync.Once
}

func (r *wsAwareRuntime) SetWorkingSetHook(fn func(team, template string, gen uint64)) {
	r.mu.Lock()
	r.wsHook = fn
	r.mu.Unlock()
}

func (r *wsAwareRuntime) triggerWS(team, template string, gen uint64) {
	r.mu.Lock()
	fn := r.wsHook
	r.mu.Unlock()
	if fn != nil {
		fn(team, template, gen)
	}
}

func (r *wsAwareRuntime) RestoreReadyFor(ctx context.Context, team, template, id string) (Clone, error) {
	if r.gateCh != nil {
		r.gateOnce.Do(func() {
			if r.gateHit != nil {
				close(r.gateHit)
			}
			<-r.gateCh
		})
	}
	base, err := r.fastMissRuntime.RestoreFor(ctx, team, template, id, false)
	if err != nil {
		return nil, err
	}
	c := &wsAwareClone{fastMissClone: base.(*fastMissClone)}
	c.wsGen.Store(r.nextGen.Load())
	return c, nil
}

func (r *wsAwareRuntime) RestoreFor(ctx context.Context, team, template, id string, fresh bool) (Clone, error) {
	base, err := r.fastMissRuntime.RestoreFor(ctx, team, template, id, fresh)
	if err != nil {
		return nil, err
	}
	c := &wsAwareClone{fastMissClone: base.(*fastMissClone)}
	c.wsGen.Store(r.nextGen.Load())
	return c, nil
}

func TestRefreshTeamReadyForWorkingSetDropsStaleAndIsIdempotent(t *testing.T) {
	const team = "tteamws000001"
	const tmpl = "u33333333333333333333333333333333"

	rt := &wsAwareRuntime{
		fastMissRuntime: &fastMissRuntime{templates: []string{tmpl}, shared: true},
	}
	m := New(rt, Options{Max: 4, WarmCommand: "echo warm"}, "h1")
	k := teamTemplate{team: team, template: tmpl}

	// Stock 1 stale ready clone (gen=0) before working-set.list lands.
	m.mu.Lock()
	m.addVM(tmpl, 1)
	m.teamFilling[k]++
	m.mu.Unlock()
	m.prepareFor(context.Background(), team, tmpl)

	m.mu.Lock()
	if got := len(m.teamReady[k]); got != 1 {
		m.mu.Unlock()
		t.Fatalf("initial ready = %d, want 1", got)
	}
	stale := m.teamReady[k][0].(*wsAwareClone)
	m.mu.Unlock()
	if stale.WorkingSetGen() != 0 {
		t.Fatalf("stale WorkingSetGen = %d, want 0", stale.WorkingSetGen())
	}

	// working-set.list gen=1 lands: stale ready clone must be dropped and destroyed.
	rt.nextGen.Store(1)
	rt.triggerWS(team, tmpl, 1)

	m.mu.Lock()
	gotAfter := len(m.teamReady[k])
	countAfter := m.count
	m.mu.Unlock()
	if gotAfter != 0 || countAfter != 0 {
		t.Fatalf("after gen=1 refresh: ready=%d count=%d, want 0, 0", gotAfter, countAfter)
	}
	stale.mu.Lock()
	staleDestroyed := stale.destroyed
	stale.mu.Unlock()
	if !staleDestroyed {
		t.Fatal("stale clone was not destroyed")
	}

	// Refill stocks a prepopulated clone at gen=1.
	m.mu.Lock()
	m.addVM(tmpl, 1)
	m.teamFilling[k]++
	m.mu.Unlock()
	m.prepareFor(context.Background(), team, tmpl)

	m.mu.Lock()
	fresh := m.teamReady[k][0].(*wsAwareClone)
	m.mu.Unlock()
	if fresh.WorkingSetGen() != 1 {
		t.Fatalf("fresh WorkingSetGen = %d, want 1", fresh.WorkingSetGen())
	}

	// Idempotent: repeating gen=1 must NOT drop the fresh clone.
	rt.triggerWS(team, tmpl, 1)
	m.mu.Lock()
	gotRepeat := len(m.teamReady[k])
	m.mu.Unlock()
	fresh.mu.Lock()
	freshDestroyed := fresh.destroyed
	fresh.mu.Unlock()
	if gotRepeat != 1 || freshDestroyed {
		t.Fatalf("repeat gen=1 dropped fresh clone: ready=%d destroyed=%v", gotRepeat, freshDestroyed)
	}

	// Expanding working-set.list to gen=2 drops the gen=1 clone.
	rt.nextGen.Store(2)
	rt.triggerWS(team, tmpl, 2)
	m.mu.Lock()
	gotGen2 := len(m.teamReady[k])
	m.mu.Unlock()
	fresh.mu.Lock()
	freshDestroyed = fresh.destroyed
	fresh.mu.Unlock()
	if gotGen2 != 0 || !freshDestroyed {
		t.Fatalf("gen=2 refresh did not drop gen=1 clone: ready=%d destroyed=%v", gotGen2, freshDestroyed)
	}

	// Draining host ignores refreshes (no churn during drain).
	m.mu.Lock()
	m.addVM(tmpl, 1)
	m.teamFilling[k]++
	m.mu.Unlock()
	m.prepareFor(context.Background(), team, tmpl)
	m.CloseNew()
	rt.triggerWS(team, tmpl, 3)
	m.mu.Lock()
	gotDrain := len(m.teamReady[k])
	m.mu.Unlock()
	if gotDrain != 1 {
		t.Fatalf("draining host dropped ready clone: ready=%d, want 1", gotDrain)
	}
}

func TestRefreshTeamReadyHandlesInFlightRefillWithoutLoopingOnLowRAM(t *testing.T) {
	const team = "tteamws000002"
	const tmpl = "u44444444444444444444444444444444"

	gate := make(chan struct{})
	hit := make(chan struct{})
	rt := &wsAwareRuntime{
		fastMissRuntime: &fastMissRuntime{templates: []string{tmpl}, shared: true},
		gateCh:          gate,
		gateHit:         hit,
	}
	m := New(rt, Options{Max: 4, WarmCommand: "echo warm"}, "h1")
	k := teamTemplate{team: team, template: tmpl}

	// Start an in-flight refill before working-set.list lands (gen=0).
	m.mu.Lock()
	m.addVM(tmpl, 1)
	m.teamFilling[k]++
	m.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.prepareFor(context.Background(), team, tmpl)
	}()
	<-hit

	// working-set.list gen=1 lands while that refill is in flight.
	rt.triggerWS(team, tmpl, 1)
	close(gate)
	<-done

	// The stale in-flight clone (gen=0) must be dropped once rather than stocked.
	m.mu.Lock()
	gotAfterStale := len(m.teamReady[k])
	countAfterStale := m.count
	m.mu.Unlock()
	if gotAfterStale != 0 || countAfterStale != 0 {
		t.Fatalf("stale in-flight clone was stocked: ready=%d count=%d, want 0, 0", gotAfterStale, countAfterStale)
	}

	// Simulate low host RAM where the replacement refill still has WorkingSetGen()==0:
	// startWSGen (1) == curGen (1), so the replacement MUST be stocked cleanly (no loop).
	m.mu.Lock()
	m.addVM(tmpl, 1)
	m.teamFilling[k]++
	m.mu.Unlock()
	m.prepareFor(context.Background(), team, tmpl)

	m.mu.Lock()
	gotLowRAM := len(m.teamReady[k])
	m.mu.Unlock()
	if gotLowRAM != 1 {
		t.Fatalf("low-RAM replacement refill not stocked: ready=%d, want 1", gotLowRAM)
	}
}

type notifyMuxClone struct {
	*muxClone
	workNotified atomic.Int32
}

func (c *notifyMuxClone) NotifyWorkDone() { c.workNotified.Add(1) }

type notifyMuxRuntime struct {
	*muxRuntime
	mu     sync.Mutex
	clones []*notifyMuxClone
}

func (r *notifyMuxRuntime) Restore(ctx context.Context, template, id string) (Clone, error) {
	base, err := r.muxRuntime.Restore(ctx, template, id)
	if err != nil {
		return nil, err
	}
	c := &notifyMuxClone{muxClone: base.(*muxClone)}
	r.mu.Lock()
	r.clones = append(r.clones, c)
	r.mu.Unlock()
	return c, nil
}

func TestExecHandlersNotifyFirstWork(t *testing.T) {
	// 1 & 2. muxExec (one-shot) and muxExecStream (streaming) both call NotifyFirstWork on completion.
	rt := &notifyMuxRuntime{
		muxRuntime: &muxRuntime{
			fakeRuntime: fakeRuntime{templates: []string{"default"}},
			t:           t,
		},
	}
	srv, priv := dpServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	code, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "default"})
	if code != 201 {
		t.Fatalf("create: %d %v", code, sb)
	}
	id := sb["id"].(string)
	rt.mu.Lock()
	clone := rt.clones[0]
	rt.mu.Unlock()

	code, res := c.json("POST", "/v1/sandboxes/"+id+"/exec", map[string]any{"cmd": []string{"echo", "hello"}})
	if code != 200 {
		t.Fatalf("muxExec status=%d body=%v", code, res)
	}
	if got := clone.workNotified.Load(); got != 1 {
		t.Fatalf("workNotified after muxExec = %d, want 1", got)
	}

	code, _ = c.json("POST", "/v1/sandboxes/"+id+"/exec?stream=1", map[string]any{"cmd": []string{"echo", "stream"}})
	if code != 200 {
		t.Fatalf("muxExecStream status=%d", code)
	}
	if got := clone.workNotified.Load(); got != 2 {
		t.Fatalf("workNotified after muxExecStream = %d, want 2", got)
	}

	// 3. Legacy non-mux exec also calls NotifyFirstWork on completion.
	rtLegacy := &fastMissRuntime{templates: []string{"default"}}
	srvLegacy, privLegacy := dpServer(t, rtLegacy)
	cL := dpClient{t, srvLegacy.URL, signToken(privLegacy, Claims{Team: "acme", Session: "s2", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	code, sbL := cL.json("POST", "/v1/sandboxes", map[string]any{"template": "default"})
	if code != 201 {
		t.Fatalf("create legacy: %d %v", code, sbL)
	}
	code, resL := cL.json("POST", "/v1/sandboxes/"+sbL["id"].(string)+"/exec", map[string]any{"cmd": "echo ok"})
	if code != 200 {
		t.Fatalf("legacy exec status=%d body=%v", code, resL)
	}
	rtLegacy.mu.Lock()
	lc := rtLegacy.restored[0]
	rtLegacy.mu.Unlock()
	if got := lc.workNotified.Load(); got != 1 {
		t.Fatalf("workNotified after legacy exec = %d, want 1", got)
	}
}
