package sbx

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

// A background prepare boots its golden only when the host keeps room beside it for the largest create it offers: one
// MiB short, it is skipped (the cron asks another host), while a create of the same template still prepares it, and a
// template already here is ready whatever the room (issue 1282).
func TestABackgroundPrepareLeavesRoomForTheLargestCreate(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	m := newTeamTemplateManager(t, rt, srv, 0)
	m.o.Sizes["big"] = Size{VCPUs: 2, MemMiB: 2048}
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	const team = "tq3k2a7bc5de9"
	a, b := TeamTemplateName(team, src.SHA256), TeamTemplateName(team, srcB.SHA256)
	// The golden's boot (256 MiB and the VMM's: 274) beside the largest create (2,048 and the VMM's: 2,084).
	both := vmMemOf(m.o.TeamTemplates.Size) + vmMemOf(m.o.Sizes["big"])
	if both != 274+2084 {
		t.Fatalf("boot and largest create count %d MiB, want %d", both, 274+2084)
	}
	m.o.MemCapMiB = both - 1
	if state, err := m.PrewarmTeamTemplate(team, a, src); err != nil || state != PrewarmSkipped {
		t.Fatalf("a prepare leaving less than the largest create = %q, %v; want skipped", state, err)
	}
	if state, err := m.PrepareTeamTemplateAsCreate(team, a, src); err != nil || state != PrewarmSkipped {
		t.Fatalf("a prepare as a create leaving less than the largest create = %q, %v; want skipped", state, err)
	}
	m.o.MemCapMiB = both
	if state, err := m.PrewarmTeamTemplate(team, a, src); err != nil || state == PrewarmSkipped {
		t.Fatalf("a prepare leaving the largest create's room = %q, %v; want preparing or ready", state, err)
	}
	waitFor(t, func() bool { _, ok := m.teamTemplate(a); return ok })
	// Short again: a template already here is still ready, and a create still prepares the other one.
	m.o.MemCapMiB = both - 1
	if state, err := m.PrewarmTeamTemplate(team, a, src); err != nil || state != PrewarmReady {
		t.Fatalf("a prepare of a ready template = %q, %v; want ready", state, err)
	}
	m.o.MemCapMiB = 0
	waitFor(t, func() bool { return m.EnsureTeamTemplate(context.Background(), team, b, srcB) == nil })
}

// A golden a background prepare made and no create has used yet gives its place to a create at the host's limit at once,
// not after goldenEvictIdle; once a create uses it, it is kept as any golden is (issue 1282).
func TestAGoldenNoCreateUsedGivesItsPlaceToACreateAtOnce(t *testing.T) {
	srv, src, _ := templateServer(t)
	rt := &evictingTeamTemplateRuntime{teamTemplateRuntime: &teamTemplateRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}}
	m := newTeamTemplateManager(t, rt.teamTemplateRuntime, srv, 2)
	m.rt = rt
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	prevIdle := goldenEvictIdle
	defer func() { goldenEvictIdle = prevIdle }()
	goldenEvictIdle = 10 * time.Minute
	ctx := context.Background()
	const t1, t2, t3 = "tq3k2a7bc5de9", "tz7m4p2qx6wa3", "tw5n8b3vc4xa7"
	prepared, created, third := TeamTemplateName(t1, src.SHA256), TeamTemplateName(t2, src.SHA256), TeamTemplateName(t3, src.SHA256)
	if state, err := m.PrewarmTeamTemplate(t1, prepared, src); err != nil || state == PrewarmSkipped {
		t.Fatalf("prepare = %q, %v", state, err)
	}
	waitFor(t, func() bool { _, ok := m.teamTemplate(prepared); return ok })
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, t2, created, src) == nil })
	// The host's two places are taken: the third team's create takes the unused prepared golden's at once.
	waitFor(t, func() bool { return m.EnsureTeamTemplate(ctx, t3, third, src) == nil })
	if got := rt.deletedNames(); len(got) != 1 || got[0] != prepared {
		t.Fatalf("evicted %v, want the unused prepared golden %s", got, prepared)
	}
	// A golden a create used is kept: the next create at the limit finds no place.
	if err := m.EnsureTeamTemplate(ctx, t1, prepared, src); !errors.Is(err, ErrTemplateCapacity) {
		t.Fatalf("a create past the limit with every golden used = %v, want template capacity", err)
	}
}

// A create that joins a background prepare after it started waits for its golden as any create: the golden is the
// create's, not unused, so another team's create never evicts it at once (review of #1365).
func TestACreateThatJoinsAStartedPrepareKeepsItsGolden(t *testing.T) {
	srv, src, _ := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{},
		block: make(chan struct{})}
	m := newTeamTemplateManager(t, rt, srv, 0)
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	const team = "tq3k2a7bc5de9"
	name := TeamTemplateName(team, src.SHA256)
	if state, err := m.PrewarmTeamTemplate(team, name, src); err != nil || state == PrewarmSkipped {
		t.Fatalf("prepare = %q, %v", state, err)
	}
	waitFor(t, func() bool { return rt.inBoot.Load() == 1 }) // started: a join no longer promotes it
	if err := m.EnsureTeamTemplate(context.Background(), team, name, src); !errors.Is(err, ErrTemplatePreparing) {
		t.Fatalf("a create joining the prepare = %v, want ErrTemplatePreparing", err)
	}
	close(rt.block)
	waitFor(t, func() bool { _, ok := m.teamTemplate(name); return ok })
	if info, _ := m.teamTemplate(name); info.unused {
		t.Fatal("a golden a create waited for is marked unused")
	}
}

// A background prepare that waited for its slot is checked again before it builds: room it saw when asked may be gone
// by then, and a refusal is not kept as the template's failure (review of #1365).
func TestABackgroundPrepareIsCheckedAgainBeforeItBuilds(t *testing.T) {
	srv, src, _ := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	m := newTeamTemplateManager(t, rt, srv, 0)
	m.o.Sizes["big"] = Size{VCPUs: 2, MemMiB: 2048}
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	const team = "tq3k2a7bc5de9"
	name := TeamTemplateName(team, src.SHA256)
	// Every prepare slot taken: the prepare is asked with room, and waits.
	for range prepareSlots {
		m.tt.prepareSlot <- struct{}{}
	}
	if state, err := m.PrewarmTeamTemplate(team, name, src); err != nil || state != PrewarmPreparing {
		t.Fatalf("a prepare waiting for its slot = %q, %v; want preparing", state, err)
	}
	// Creates take the room meanwhile; then the slot frees.
	m.o.MemCapMiB = vmMemOf(m.o.TeamTemplates.Size) + vmMemOf(m.o.Sizes["big"]) - 1
	for range prepareSlots {
		<-m.tt.prepareSlot
	}
	waitFor(t, func() bool {
		m.tt.mu.Lock()
		defer m.tt.mu.Unlock()
		_, running := m.tt.inflight[name]
		return !running
	})
	m.tt.mu.Lock()
	_, ready := m.tt.ready[name]
	_, failed := m.tt.failed[name]
	m.tt.mu.Unlock()
	rt.mu.Lock()
	_, made := rt.made[name]
	rt.mu.Unlock()
	if ready || failed || made {
		t.Fatalf("a prepare short of room when its slot freed: ready %v, failed %v, booted %v; want none", ready, failed, made)
	}
}

// An idle jailed host whose places are filled by droppable ready clones still runs background prepares (including
// first-create goldens), dropping ready clones on demand; real sandboxes filling the same places still cause skips and
// log the rule name (issue 1250 / 1282).
func TestABackgroundPrepareCreditsDroppableReadyPlacesAndLogsSkipRule(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	agent := filepath.Join(t.TempDir(), "odr-guest")
	if err := os.WriteFile(agent, []byte("agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	const team = "tq3k2a7bc5de9"
	m := New(rt, Options{
		Max: 4, Ready: map[string]int{"default": 4}, ReadyTeams: []string{team}, Idle: -1,
		Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 256}},
		TeamTemplates: &TeamTemplatesConfig{
			Dir: t.TempDir(), Size: Size{VCPUs: 1, MemMiB: 256},
			Agents: map[string]string{"/usr/local/bin/odr-guest": agent},
			Wait:   50 * time.Millisecond, Client: srv.Client(),
		},
	}, "jh")
	m.refill(context.Background())
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()
	inspectTemplateFn = func(context.Context, string) (templateFacts, error) {
		return templateFacts{noStartHook: true}, nil
	}
	defer func() { inspectTemplateFn = inspectTemplate }()

	// Fill all 4 places with droppable ready clones (re-invoking refill as refillAtOnce bounds concurrent restores).
	readyKey := teamTemplate{team: team, template: "default"}
	waitFor(t, func() bool {
		m.refill(context.Background())
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[readyKey]) == 4 && m.count == 4
	})

	fcName := FirstCreateTemplateName(src.SHA256)
	if state, err := m.PrewarmFirstCreateTemplate(team, fcName, src); err != nil || state == PrewarmSkipped {
		t.Fatalf("first-create prepare with host full of ready clones = %q, %v; want preparing or ready", state, err)
	}
	waitFor(t, func() bool { _, ok := m.teamTemplate(fcName); return ok })

	// Now fill 3 of 4 places with real sandboxes: only 1 place remains, not enough for golden boot + largest create (2).
	ctx := context.Background()
	for i := range 3 {
		if _, err := m.Create(ctx, Owner{Team: team, Session: "s"}, "default", false); err != nil {
			t.Fatalf("create sandbox %d: %v", i, err)
		}
	}
	var logBuf bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(prevOut)

	bName := TeamTemplateName(team, srcB.SHA256)
	if state, err := m.PrewarmTeamTemplate(team, bName, srcB); err != nil || state != PrewarmSkipped {
		t.Fatalf("prepare with 3/4 real sandboxes = %q, %v; want skipped", state, err)
	}
	if !strings.Contains(logBuf.String(), "prepare_room:places") {
		t.Fatalf("skip log = %q; want rule name prepare_room:places", logBuf.String())
	}
}

// An idle jailed host whose vCPU and memory budgets are filled by droppable ready clones still prepares; real sandboxes
// filling the same vCPU/memory budget still skip and log the rule.
func TestABackgroundPrepareCreditsDroppableReadyBudget(t *testing.T) {
	srv, src, srcB := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	agent := filepath.Join(t.TempDir(), "odr-guest")
	if err := os.WriteFile(agent, []byte("agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	unitMem := vmMemOf(Size{VCPUs: 2, MemMiB: 512})
	// Budget fits exactly 2 VMs (4 vCPUs, 2*unitMem MiB): golden boot + largest create.
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap: capacity.Resources{VCPUs: 4, MemMiB: 2 * unitMem},
	})
	const team = "tq3k2a7bc5de9"
	m := New(rt, Options{
		Max: 8, Ready: map[string]int{"default": 2}, ReadyTeams: []string{team}, Idle: -1,
		MemCapMiB: 2 * unitMem,
		Budget:    budget,
		Sizes:     map[string]Size{"default": {VCPUs: 2, MemMiB: 512}},
		TeamTemplates: &TeamTemplatesConfig{
			Dir: t.TempDir(), Size: Size{VCPUs: 2, MemMiB: 512},
			Agents: map[string]string{"/usr/local/bin/odr-guest": agent},
			Wait:   50 * time.Millisecond, Client: srv.Client(),
		},
	}, "jh")
	m.refill(context.Background())
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()

	// Both budget slots are consumed by 2 droppable ready clones (0 raw vCPU/mem headroom).
	readyKey := teamTemplate{team: team, template: "default"}
	waitFor(t, func() bool {
		m.refill(context.Background())
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[readyKey]) == 2
	})
	if head, _ := budget.Headroom(capacity.ClassSandbox); head.VCPUs != 0 || head.MemMiB != 0 {
		t.Fatalf("expected 0 raw headroom with 2 ready clones, got vcpus=%d mem=%d", head.VCPUs, head.MemMiB)
	}

	aName := TeamTemplateName(team, src.SHA256)
	if state, err := m.PrewarmTeamTemplate(team, aName, src); err != nil || state == PrewarmSkipped {
		t.Fatalf("prepare with budget full of ready clones = %q, %v; want preparing or ready", state, err)
	}
	waitFor(t, func() bool { _, ok := m.teamTemplate(aName); return ok })

	// Create one real sandbox (2 vCPUs, 1*unitMem): remaining 2 vCPUs / 1*unitMem is less than boot + largest create.
	if _, err := m.Create(context.Background(), Owner{Team: team, Session: "s"}, "default", false); err != nil {
		t.Fatalf("create real sandbox: %v", err)
	}
	var logBuf bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(prevOut)

	bName := TeamTemplateName(team, srcB.SHA256)
	if state, err := m.PrewarmTeamTemplate(team, bName, srcB); err != nil || state != PrewarmSkipped {
		t.Fatalf("prepare with real sandbox occupying half the budget = %q, %v; want skipped", state, err)
	}
	if !strings.Contains(logBuf.String(), "prepare_room:mem_cap") {
		t.Fatalf("skip log = %q; want prepare_room:mem_cap", logBuf.String())
	}
	// Raise memory cap to isolate the vCPU budget check: 1 real sandbox (2 vCPUs) leaves 2 vCPUs, short of 4.
	logBuf.Reset()
	m.mu.Lock()
	m.o.MemCapMiB = 0
	m.mu.Unlock()
	if state, err := m.PrewarmTeamTemplate(team, bName, srcB); err != nil || state != PrewarmSkipped {
		t.Fatalf("prepare short on vCPU budget with real sandbox = %q, %v; want skipped", state, err)
	}
	if !strings.Contains(logBuf.String(), "prepare_room:vcpu_budget") {
		t.Fatalf("skip log = %q; want prepare_room:vcpu_budget", logBuf.String())
	}
}

// Under CheckPhysicalMemory, paused ready clones already count in MemAvailableMiB, so low physical memory must still
// skip background prepares (prepare_room:phys_mem) rather than double-counting virtual readyMem.
func TestABackgroundPrepareDoesNotOverCreditReadyMemAgainstPhysicalMemory(t *testing.T) {
	srv, src, _ := templateServer(t)
	rt := &teamTemplateRuntime{jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true), made: map[string]string{}}
	agent := filepath.Join(t.TempDir(), "odr-guest")
	if err := os.WriteFile(agent, []byte("agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	const team = "tq3k2a7bc5de9"
	var availMiB atomic.Int64
	availMiB.Store(8192)
	m := New(rt, Options{
		Max: 8, Ready: map[string]int{"default": 4}, ReadyTeams: []string{team}, Idle: -1,
		CheckPhysicalMemory: true,
		MemReserveMiB:       2048,
		MemAvailableMiB:     func() int { return int(availMiB.Load()) },
		Sizes:               map[string]Size{"default": {VCPUs: 1, MemMiB: 512}, "big": {VCPUs: 2, MemMiB: 2048}},
		TeamTemplates: &TeamTemplatesConfig{
			Dir: t.TempDir(), Size: Size{VCPUs: 1, MemMiB: 256},
			Agents: map[string]string{"/usr/local/bin/odr-guest": agent},
			Wait:   50 * time.Millisecond, Client: srv.Client(),
		},
	}, "jh")
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }
	defer func() { installAgentsFn = installAgents }()

	readyKey := teamTemplate{team: team, template: "default"}
	waitFor(t, func() bool {
		m.refill(context.Background())
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.teamReady[readyKey]) == 4
	})

	// Drop physical MemAvailable: 4 paused ready clones (~2132 MiB virtual) must not mask low physical memory
	// (avail 2400 - reserve 2048 = 352 MiB < 2358 MiB).
	availMiB.Store(2400)
	var logBuf bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(prevOut)
	name := TeamTemplateName(team, src.SHA256)
	if state, err := m.PrewarmTeamTemplate(team, name, src); err != nil || state != PrewarmSkipped {
		t.Fatalf("prepare with low physical memory and 4 ready clones = %q, %v; want skipped", state, err)
	}
	if !strings.Contains(logBuf.String(), "prepare_room:phys_mem") {
		t.Fatalf("skip log = %q; want prepare_room:phys_mem", logBuf.String())
	}

	// Once host physical memory is healthy, the same host full of ready clones prepares cleanly.
	availMiB.Store(8192)
	if state, err := m.PrewarmTeamTemplate(team, name, src); err != nil || state == PrewarmSkipped {
		t.Fatalf("prepare with healthy physical memory and 4 ready clones = %q, %v; want preparing or ready", state, err)
	}
	waitFor(t, func() bool { _, ok := m.teamTemplate(name); return ok })
}
