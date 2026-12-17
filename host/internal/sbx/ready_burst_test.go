package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

func TestReadyClonesForShapedAndBurstyTeamTemplates(t *testing.T) {
	rt := newJailedFakeRuntime(t.TempDir(), true)
	now := time.Now()
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	team := "tq3k2a7bc5de9"
	otherTeam := "tz7m4p2qx6wa3"
	unshaped := "u" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	shaped := "u" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + "~4c4096m"
	otherTmpl := "u" + "cccccccccccccccccccccccccccccccc"

	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 16, MemMiB: 32768}})
	m := New(rt, Options{
		Ready:               map[string]int{"default": 1},
		Max:                 16,
		Budget:              budget,
		MemCapMiB:           32768,
		ReadyRecent:         1,
		ReadyRecentFor:      10 * time.Minute,
		ReadyRecentTeams:    1,
		ReadyRecentBurst:    4,
		ReadyRecentBurstFor: 2 * time.Minute,
		TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
		Shapes:              &ShapesConfig{Max: Size{VCPUs: 4, MemMiB: 4096}},
	}, "h-burst")
	m.now = clock
	m.tt.mu.Lock()
	m.tt.ready[unshaped] = teamTemplateInfo{
		team:     team,
		size:     Size{VCPUs: 2, MemMiB: 2048},
		diskMiB:  1024,
		lastUsed: now,
	}
	m.tt.ready[shaped] = teamTemplateInfo{
		team:     team,
		size:     Size{VCPUs: 4, MemMiB: 4096},
		diskMiB:  2048,
		lastUsed: now,
	}
	m.tt.ready[otherTmpl] = teamTemplateInfo{
		team:     otherTeam,
		size:     Size{VCPUs: 2, MemMiB: 2048},
		diskMiB:  1024,
		lastUsed: now,
	}
	m.tt.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	readyCount := func(tm, name string) int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == tm && r.Name == name {
				return r.Ready
			}
		}
		return -1
	}

	var readyChangedCalls int
	var rcMu sync.Mutex
	m.OnReadyChanged(func() {
		rcMu.Lock()
		readyChangedCalls++
		rcMu.Unlock()
	})

	// Prewarm seeding warms 1 ready clone of a shaped team template before the first user create (issue #837).
	m.notePrewarmed(team, shaped)
	waitFor(t, func() bool { return readyCount(team, shaped) == 1 })
	rcMu.Lock()
	gotReadyChanged := readyChangedCalls
	rcMu.Unlock()
	if gotReadyChanged == 0 {
		t.Fatalf("expected OnReadyChanged to fire when team ready clone was stocked")
	}

	// First create consumes the prewarmed ready clone immediately.
	o := Owner{Team: team, Session: "s1"}
	first, err := m.Create(ctx, o, shaped, false)
	if err != nil {
		t.Fatalf("first create: %v", err)
	}
	if first.From != "ready" {
		t.Fatalf("first create from = %q, want ready", first.From)
	}
	_ = m.Destroy(o, first.ID)

	// Burst of 4 creates on a shaped template caps at DefaultShapedReadyBurst (2) to bound XFS quota.
	for i := 0; i < 4; i++ {
		c, err := m.Create(ctx, o, shaped, false)
		if err != nil {
			t.Fatalf("shaped burst create %d: %v", i, err)
		}
		_ = m.Destroy(o, c.ID)
	}
	m.poke()
	waitFor(t, func() bool { return readyCount(team, shaped) == DefaultShapedReadyBurst })

	// P1 #1 regression: shaped ready clones must not hide host FreeVCPUs from pickHost.
	if mem := m.Memory(); mem.FreeVCPUs < 16 {
		t.Fatalf("FreeVCPUs = %d with 0 live sandboxes and 2 shaped ready clones, want 16", mem.FreeVCPUs)
	}

	// Burst of 4 creates on an unshaped team template scales to ReadyRecentBurst (4).
	for i := 0; i < 4; i++ {
		c, err := m.Create(ctx, o, unshaped, false)
		if err != nil {
			t.Fatalf("unshaped burst create %d: %v", i, err)
		}
		_ = m.Destroy(o, c.ID)
	}
	m.poke()
	waitFor(t, func() bool { return readyCount(team, unshaped) == 4 })

	// P2 #3 regression: speculative prewarm for another team sits below active teams and never evicts active clones
	// even when ReadyRecentTeams == 1 and the 16-vCPU budget is full (2*4 + 4*2 = 16 vCPUs).
	advance(10 * time.Second)
	m.notePrewarmed(otherTeam, otherTmpl)
	m.poke()
	time.Sleep(50 * time.Millisecond)
	if got := readyCount(team, unshaped); got != 4 {
		t.Fatalf("active team's unshaped ready clones = %d after other team prewarm, want 4", got)
	}
	if got := readyCount(team, shaped); got != DefaultShapedReadyBurst {
		t.Fatalf("active team's shaped ready clones = %d after other team prewarm, want %d", got, DefaultShapedReadyBurst)
	}
	if got := readyCount(otherTeam, otherTmpl); got != 0 {
		t.Fatalf("prewarmed team took %d clones by evicting active team under full 16-vCPU cap, want 0", got)
	}

	// After ReadyRecentBurstFor elapses, burst pools shrink back down to ReadyRecent (1 each = 6 vCPUs), freeing
	// headroom so the lower-priority prewarmed team now warms its 1 clone cleanly.
	advance(3 * time.Minute)
	m.poke()
	waitFor(t, func() bool {
		return readyCount(team, unshaped) == 1 && readyCount(team, shaped) == 1 && readyCount(otherTeam, otherTmpl) == 1
	})

	// After ReadyRecentFor (10 min) elapses, active recent pools expire, while prepared team goldens stay warm in
	// the lowest-priority prewarmed tier for ReadyPrewarmedFor (default 2 h) so quiet gaps >10 min never drop hosts
	// back to cold EBS restores.
	advance(11 * time.Minute)
	m.poke()
	waitFor(t, func() bool {
		return readyCount(team, unshaped) == 1 && readyCount(team, shaped) == 1 && readyCount(otherTeam, otherTmpl) == 1
	})

	// After ReadyPrewarmedFor (2 h) elapses, prewarmed clones are released back to 0.
	advance(2 * time.Hour)
	m.poke()
	waitFor(t, func() bool {
		return readyCount(team, unshaped) == 0 && readyCount(team, shaped) == 0 && readyCount(otherTeam, otherTmpl) == 0
	})
}

func TestPhysPendingReleasedOnReadyPauseAndDestroy(t *testing.T) {
	rt := newJailedFakeRuntime(t.TempDir(), true)
	now := time.Now()
	var avail atomic.Int64
	team := "tq3k2a7bc5de9"
	tmpl := "u" + "dddddddddddddddddddddddddddddddd"
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 16, MemMiB: 32768}})
	m := New(rt, Options{
		Ready:               map[string]int{"default": 1},
		Max:                 16,
		Budget:              budget,
		MemCapMiB:           32768,
		CheckPhysicalMemory: true,
		MemAvailableMiB:     func() int { return int(avail.Load()) },
		MemReserveMiB:       2048,
		ReadyRecent:         1,
		ReadyRecentBurst:    4,
		ReadyRecentBurstFor: 5 * time.Minute,
		TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
	}, "h-phys")
	m.now = func() time.Time { return now }
	m.tt.mu.Lock()
	m.tt.ready[tmpl] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
	m.tt.mu.Unlock()
	// Headroom for 3 concurrent live admissions (including VMM overhead), never 4 or 12 if physPending leaks.
	avail.Store(int64(2048 + 3*m.memOf(tmpl) + 100))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	readyCount := func() int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == team && r.Name == tmpl {
				return r.Ready
			}
		}
		return 0
	}
	m.notePrewarmed(team, tmpl)
	waitFor(t, func() bool { return readyCount() == 1 })
	// Paused ready clone must have dropped its refill physPending immediately.
	m.mu.Lock()
	if got := m.physPendingLocked(now); got != 0 {
		m.mu.Unlock()
		t.Fatalf("physPending after ready clone paused = %d MiB, want 0", got)
	}
	m.mu.Unlock()

	// 12 sequential create+destroy cycles at the same timestamp (no 15 s expiry): none may hit ErrHostFull,
	// and every cycle after refill completes hits a ready clone.
	o := Owner{Team: team, Session: "s1"}
	for i := 0; i < 12; i++ {
		cr, err := m.Create(ctx, o, tmpl, false)
		if err != nil {
			t.Fatalf("cycle %d Create failed: %v", i, err)
		}
		if cr.From != "ready" {
			t.Fatalf("cycle %d Create From = %q, want ready", i, cr.From)
		}
		if err := m.Destroy(o, cr.ID); err != nil {
			t.Fatalf("cycle %d Destroy failed: %v", i, err)
		}
		waitFor(t, func() bool { return readyCount() >= 1 })
	}
	waitFor(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.fillingAll() == 0 && m.physPendingLocked(now) == 0
	})

	// Issue #1154 still holds for concurrent live (un-destroyed) sandboxes: 3 live admissions consume all 6144 MiB
	// headroom so a 4th concurrent live create is refused with ErrHostFull.
	var live []string
	for i := 0; i < 3; i++ {
		cr, err := m.Create(ctx, o, tmpl, true)
		if err != nil {
			t.Fatalf("concurrent live create %d: %v", i, err)
		}
		live = append(live, cr.ID)
	}
	if _, err := m.Create(ctx, o, tmpl, true); !errors.Is(err, ErrHostFull) {
		t.Fatalf("4th concurrent live create = %v, want ErrHostFull", err)
	}
	for _, id := range live {
		_ = m.Destroy(o, id)
	}
}

func TestTeamReadyPriorityAndProactiveBurstRamp(t *testing.T) {
	if DefaultReadyRecentBurst != 6 {
		t.Fatalf("DefaultReadyRecentBurst = %d, want 6", DefaultReadyRecentBurst)
	}
	if DefaultReadyRecentBurstFor != 5*time.Minute {
		t.Fatalf("DefaultReadyRecentBurstFor = %v, want 5m", DefaultReadyRecentBurstFor)
	}
	rt := newJailedFakeRuntime(t.TempDir(), true)
	now := time.Now()
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	team := "tq3k2a7bc5de9"
	coldHash := "u" + "00000000000000000000000000000000" // sorts FIRST alphabetically
	hotHash := "u" + "ffffffffffffffffffffffffffffffff"  // sorts LAST alphabetically

	// Cap of 12 vCPUs = 6 ready clones of 2 vCPU / 2 GiB total.
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 12, MemMiB: 24576}})
	m := New(rt, Options{
		Ready:            map[string]int{"default": 1},
		Max:              16,
		Budget:           budget,
		MemCapMiB:        24576,
		ReadyRecent:      1,
		ReadyRecentBurst: DefaultReadyRecentBurst,
		TeamTemplates:    &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
	}, "h-prio")
	m.now = clock
	m.tt.mu.Lock()
	m.tt.ready[coldHash] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
	m.tt.ready[hotHash] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
	m.tt.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	readyCount := func(name string) int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == team && r.Name == name {
				return r.Ready
			}
		}
		return 0
	}

	o := Owner{Team: team, Session: "s1"}
	// 1 create on coldHash proactively ramps to target 2 (len(keep)+1).
	c, err := m.Create(ctx, o, coldHash, false)
	if err != nil {
		t.Fatalf("cold create: %v", err)
	}
	_ = m.Destroy(o, c.ID)
	waitFor(t, func() bool { return readyCount(coldHash) == 2 })

	// 5 creates on hotHash (alphabetically LAST!) take priority over coldHash in breadth-first order: on a 6-slot
	// host, hotHash scales to 4 ready clones while coldHash retains its 2 active clones (with zero livelock or
	// thrashing), and once coldHash's burst window expires (leaving hotHash alone at burst 6) hotHash fills all 6.
	advance(time.Second)
	for i := 0; i < 5; i++ {
		h, err := m.Create(ctx, o, hotHash, false)
		if err != nil {
			t.Fatalf("hot create %d: %v", i, err)
		}
		_ = m.Destroy(o, h.ID)
	}
	m.poke()
	waitFor(t, func() bool { return readyCount(hotHash) == 4 && readyCount(coldHash) == 2 })
	// Confirm stability: additional pokes cause zero evictions or allocate-evict livelock.
	m.poke()
	time.Sleep(50 * time.Millisecond)
	if gotHot, gotCold := readyCount(hotHash), readyCount(coldHash); gotHot != 4 || gotCold != 2 {
		t.Fatalf("unstable split after extra poke: hot=%d cold=%d, want (4, 2)", gotHot, gotCold)
	}
	// Once coldHash goes quiet past ReadyRecentFor while hotHash stays active, hotHash takes all 6 slots.
	advance(6 * time.Minute)
	h, err := m.Create(ctx, o, hotHash, false)
	if err != nil {
		t.Fatalf("hot refresh create: %v", err)
	}
	_ = m.Destroy(o, h.ID)
	advance(5 * time.Minute)
	for i := 0; i < 5; i++ {
		h, err := m.Create(ctx, o, hotHash, false)
		if err != nil {
			t.Fatalf("hot second burst %d: %v", i, err)
		}
		_ = m.Destroy(o, h.ID)
	}
	m.poke()
	waitFor(t, func() bool { return readyCount(hotHash) == 6 && readyCount(coldHash) == 0 })
}

// Breadth-first layered refill with anti-thrash eviction keeps equally hot templates balanced instead of letting the
// most recently created burst template evict the other down to 0 on every alternating create.
func TestBreadthFirstRefillBalancesHotTemplatesWithoutThrashing(t *testing.T) {
	rt := newJailedFakeRuntime(t.TempDir(), true)
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 12, 15, 50, 0, 0, time.UTC)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	team := "tq3k2a7bc5de9"
	vite := "u" + "11111111111111111111111111111111"
	nextjs := "u" + "22222222222222222222222222222222"

	// 12 vCPUs = 6 slots total; both vite and nextjs reach burst target 6.
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 12, MemMiB: 24576}})
	m := New(rt, Options{
		Ready:            map[string]int{"default": 1},
		Max:              16,
		Budget:           budget,
		MemCapMiB:        24576,
		ReadyRecent:      1,
		ReadyRecentBurst: DefaultReadyRecentBurst,
		TeamTemplates:    &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
	}, "h-bf")
	m.now = clock
	m.tt.mu.Lock()
	m.tt.ready[vite] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
	m.tt.ready[nextjs] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
	m.tt.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	readyCount := func(name string) int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == team && r.Name == name {
				return r.Ready
			}
		}
		return 0
	}

	o := Owner{Team: team, Session: "s1"}
	// Ramp vite to burst target 6 first (fills all 6 slots when alone).
	for i := 0; i < 5; i++ {
		c, err := m.Create(ctx, o, vite, false)
		if err != nil {
			t.Fatalf("vite create %d: %v", i, err)
		}
		_ = m.Destroy(o, c.ID)
	}
	m.poke()
	waitFor(t, func() bool { return readyCount(vite) == 6 })

	// Now ramp nextjs to the same burst target 6: breadth-first refill + strict `len > level` eviction balances
	// the two equally hot templates at (3, 3) instead of draining vite to 0.
	advance(time.Second)
	for i := 0; i < 5; i++ {
		c, err := m.Create(ctx, o, nextjs, false)
		if err != nil {
			t.Fatalf("nextjs create %d: %v", i, err)
		}
		_ = m.Destroy(o, c.ID)
	}
	m.poke()
	waitFor(t, func() bool { return readyCount(vite) == 3 && readyCount(nextjs) == 3 })

	// Alternating creates on vite and nextjs must BOTH hit ready clones (from == "ready") and settle back at (3, 3)
	// without evicting the other template below 3.
	for round := 0; round < 3; round++ {
		advance(time.Second)
		cv, err := m.Create(ctx, o, vite, false)
		if err != nil {
			t.Fatalf("round %d vite create: %v", round, err)
		}
		if cv.From != "ready" {
			t.Fatalf("round %d vite From = %q, want ready (vite=%d nextjs=%d)", round, cv.From, readyCount(vite), readyCount(nextjs))
		}
		_ = m.Destroy(o, cv.ID)
		waitFor(t, func() bool { return readyCount(vite) == 3 && readyCount(nextjs) == 3 })

		advance(time.Second)
		cn, err := m.Create(ctx, o, nextjs, false)
		if err != nil {
			t.Fatalf("round %d nextjs create: %v", round, err)
		}
		if cn.From != "ready" {
			t.Fatalf("round %d nextjs From = %q, want ready (vite=%d nextjs=%d)", round, cn.From, readyCount(vite), readyCount(nextjs))
		}
		_ = m.Destroy(o, cn.ID)
		waitFor(t, func() bool { return readyCount(vite) == 3 && readyCount(nextjs) == 3 })
	}
}

// On a 16-slot host (like m8id.4xlarge) with 5 active templates competing for 10 free slots, breadth-first refill
// gives every active template 2 ready clones instead of giving 6+4 to the top two and starving templates 3..5 to 0.
func TestBreadthFirstRefillStocksAllFiveActiveTemplates(t *testing.T) {
	rt := newJailedFakeRuntime(t.TempDir(), true)
	team := "tq3k2a7bc5de9"
	tmpls := []string{
		"u" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"u" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"u" + "cccccccccccccccccccccccccccccccc",
		"u" + "dddddddddddddddddddddddddddddddd",
		"u" + "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
	}
	// 20 vCPUs = 10 slots for 5 templates (all at burst target 6): breadth-first gives 2 each.
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 20, MemMiB: 40960}})
	m := New(rt, Options{
		Ready:            map[string]int{"default": 1},
		Max:              16,
		Budget:           budget,
		MemCapMiB:        40960,
		ReadyRecent:      1,
		ReadyRecentBurst: DefaultReadyRecentBurst,
		TeamTemplates:    &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
	}, "h-bf5")
	now := time.Now()
	m.tt.mu.Lock()
	for _, tmpl := range tmpls {
		m.tt.ready[tmpl] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
	}
	m.tt.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	o := Owner{Team: team, Session: "s1"}
	for _, tmpl := range tmpls {
		for i := 0; i < 5; i++ {
			c, err := m.Create(ctx, o, tmpl, false)
			if err != nil {
				t.Fatalf("create %s[%d]: %v", tmpl, i, err)
			}
			_ = m.Destroy(o, c.ID)
		}
	}
	m.poke()
	readyMap := func() map[string]int {
		out := map[string]int{}
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == team {
				out[r.Name] = r.Ready
			}
		}
		return out
	}
	waitFor(t, func() bool {
		rm := readyMap()
		for _, tmpl := range tmpls {
			if rm[tmpl] != 2 {
				return false
			}
		}
		return true
	})

	// Low physical memory must not evict existing ready clones when refill cannot fit MemAvailableMiB.
	var lowAvail atomic.Int32
	lowAvail.Store(1024)
	m.mu.Lock()
	m.o.CheckPhysicalMemory = true
	m.o.MemReserveMiB = 2048
	m.o.MemAvailableMiB = func() int { return int(lowAvail.Load()) }
	m.mu.Unlock()
	m.poke()
	time.Sleep(50 * time.Millisecond)
	rm := readyMap()
	for _, tmpl := range tmpls {
		if rm[tmpl] != 2 {
			t.Fatalf("physMemLow evicted ready clones: %s has %d, want 2", tmpl, rm[tmpl])
		}
	}
}

func TestPinnedPrewarmReadyTargetsAndThreeTierPriority(t *testing.T) {
	rt := newJailedFakeRuntime(t.TempDir(), true)
	now := time.Now()
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	const (
		teamA      = "tq3k2a7bc5de9"
		teamB      = "tz7m4p2qx6wa3"
		pinnedA    = "u" + "11111111111111111111111111111111"
		pinnedShpA = "u" + "22222222222222222222222222222222" + "~4c4096m"
		specB      = "u" + "33333333333333333333333333333333"
		activeB    = "u" + "44444444444444444444444444444444"
	)

	// 16 vCPUs = 8 two-vCPU clones max (tight cap to exercise 3-tier eviction cleanly).
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 16, MemMiB: 32768}})
	m := New(rt, Options{
		Ready:               map[string]int{"default": 1},
		Max:                 16,
		Budget:              budget,
		MemCapMiB:           32768,
		ReadyRecent:         1,
		ReadyRecentFor:      10 * time.Minute,
		ReadyRecentTeams:    2,
		ReadyRecentBurst:    4,
		ReadyRecentBurstFor: 2 * time.Minute,
		TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
		Shapes:              &ShapesConfig{Max: Size{VCPUs: 4, MemMiB: 4096}},
	}, "h-pin")
	m.now = clock
	m.tt.mu.Lock()
	m.tt.ready[pinnedA] = teamTemplateInfo{team: teamA, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
	m.tt.ready[pinnedShpA] = teamTemplateInfo{team: teamA, size: Size{VCPUs: 4, MemMiB: 4096}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[specB] = teamTemplateInfo{team: teamB, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
	m.tt.ready[activeB] = teamTemplateInfo{team: teamB, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
	m.tt.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	readyCount := func(tm, name string) int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == tm && r.Name == name {
				return r.Ready
			}
		}
		return 0
	}

	// 1. Clamping checks: 4 GiB shaped target > MaxShapedPrewarmReadyTarget clamps to 2; unshaped > MaxPrewarmReadyTarget clamps to 16.
	m.SetPrewarmReadyTarget(teamA, pinnedShpA, 10)
	m.mu.Lock()
	if got := m.prewarmTargets[teamTemplate{team: teamA, template: pinnedShpA}]; got != MaxShapedPrewarmReadyTarget {
		m.mu.Unlock()
		t.Fatalf("clamped shaped prewarmTarget = %d, want %d", got, MaxShapedPrewarmReadyTarget)
	}
	delete(m.prewarmTargets, teamTemplate{team: teamA, template: pinnedShpA})
	delete(m.prewarmed, teamTemplate{team: teamA, template: pinnedShpA})
	m.mu.Unlock()

	m.SetPrewarmReadyTarget(teamA, pinnedA, 99)
	m.mu.Lock()
	if got := m.prewarmTargets[teamTemplate{team: teamA, template: pinnedA}]; got != MaxPrewarmReadyTarget {
		m.mu.Unlock()
		t.Fatalf("clamped unshaped prewarmTarget = %d, want %d", got, MaxPrewarmReadyTarget)
	}
	m.mu.Unlock()

	// 2. Pin teamA's template to 6 ready clones (12 vCPUs) + speculative teamB template to 1 clone (2 vCPUs).
	m.SetPrewarmReadyTarget(teamA, pinnedA, 6)
	m.notePrewarmed(teamB, specB)
	waitFor(t, func() bool { return readyCount(teamA, pinnedA) == 6 && readyCount(teamB, specB) == 1 })

	// 3. First live create on pinnedA must NOT shrink its ready pool from 6 down to recentTargetLocked=2.
	oA := Owner{Team: teamA, Session: "sa1"}
	c1, err := m.Create(ctx, oA, pinnedA, false)
	if err != nil {
		t.Fatalf("first create on pinnedA: %v", err)
	}
	if c1.From != "ready" {
		t.Fatalf("first create from = %q, want ready", c1.From)
	}
	_ = m.Destroy(oA, c1.ID)
	m.poke()
	waitFor(t, func() bool { return readyCount(teamA, pinnedA) == 6 })

	// Advance past ReadyRecentFor so pinnedA returns to tier 1 (pinned prewarm) while keeping all 6 clones.
	advance(11 * time.Minute)
	m.poke()
	time.Sleep(40 * time.Millisecond)
	if got := readyCount(teamA, pinnedA); got != 6 {
		t.Fatalf("pinnedA after returning to tier 1 = %d, want 6", got)
	}

	// 4. Active teamB burst (want 4 clones) gets its level-1 clone (rank 0) by evicting specB (rank 5) and fills one
	//    unpinned burst clone (rank 4) into the remaining 2 free vCPUs (2*2 + 6*2 = 16 vCPUs). Unpinned active bursts
	//    (rank 4) must NOT evict controller-pinned clones (ranks 1–2), so pinnedA keeps all 6 clones intact.
	oB := Owner{Team: teamB, Session: "sb1"}
	for i := 0; i < 4; i++ {
		c, err := m.Create(ctx, oB, activeB, false)
		if err != nil {
			t.Fatalf("activeB burst create %d: %v", i, err)
		}
		_ = m.Destroy(oB, c.ID)
	}
	m.poke()
	waitFor(t, func() bool {
		return readyCount(teamB, activeB) == 2 && readyCount(teamB, specB) == 0 && readyCount(teamA, pinnedA) == 6
	})

	// 5. Once activeB expires (11 min), pinnedA (tier 1) refills back to 6 and evicts specB (tier 2) if needed;
	//    lowering pinnedA to ReadyRecent (1) demotes it back to tier 2 and releases excess clones.
	advance(11 * time.Minute)
	m.SetPrewarmReadyTarget(teamA, pinnedA, 6)
	waitFor(t, func() bool { return readyCount(teamA, pinnedA) == 6 })
	m.SetPrewarmReadyTarget(teamA, pinnedA, 1)
	waitFor(t, func() bool { return readyCount(teamA, pinnedA) == 1 })
	m.mu.Lock()
	if _, exists := m.prewarmTargets[teamTemplate{team: teamA, template: pinnedA}]; exists {
		m.mu.Unlock()
		t.Fatalf("expected prewarmTargets entry to be cleared when lowered to ReadyRecent")
	}
	m.mu.Unlock()

	// 6. Expiry after ReadyPrewarmedFor (2 h) clears both prewarmed and prewarmTargets cleanly.
	m.SetPrewarmReadyTarget(teamA, pinnedA, 3)
	waitFor(t, func() bool { return readyCount(teamA, pinnedA) == 3 })
	advance(2 * time.Hour)
	m.poke()
	waitFor(t, func() bool { return readyCount(teamA, pinnedA) == 0 })
	m.mu.Lock()
	if len(m.prewarmTargets) != 0 {
		m.mu.Unlock()
		t.Fatalf("expected prewarmTargets empty after 2 h expiry, got %+v", m.prewarmTargets)
	}
	m.mu.Unlock()
}

func TestPrepareEndpointReadyTarget(t *testing.T) {
	t.Cleanup(func() { installAgentsFn = installAgents })
	installAgentsFn = func(context.Context, string, map[string]string) error { return nil }

	srv, srcA, _ := templateServer(t)
	rt := &teamTemplateRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true),
		made:              map[string]string{},
	}
	m := newTeamTemplateManager(t, rt, srv, 16)
	m.o.ReadyRecent = 1
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	s := &Server{M: m}
	const team = "tq3k2a7bc5de9"
	tmpl := TeamTemplateName(team, srcA.SHA256)

	callPrepare := func(template string, readyTarget int) (int, string) {
		payload, _ := json.Marshal(map[string]any{
			"template":       template,
			"templateSource": srcA,
			"readyTarget":    readyTarget,
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/team-templates/prepare", bytes.NewReader(payload))
		req.Header.Set("X-Odr-Team", team)
		req.Header.Set("X-Odr-Session", "s-prep")
		reqCtx := context.WithValue(req.Context(), carriedKey{}, true)
		reqCtx = context.WithValue(reqCtx, claimsKey{}, Claims{Team: team, Session: "s-prep"})
		req = req.WithContext(reqCtx)
		w := httptest.NewRecorder()
		s.prepareTeamTemplate(w, req)
		var resp struct {
			State string `json:"state"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		return w.Code, resp.State
	}

	readyCount := func(name string) int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == team && r.Name == name {
				return r.Ready
			}
		}
		return 0
	}

	// Preparing with readyTarget=3 applies automatically when golden finishes preparing.
	code, state := callPrepare(tmpl, 3)
	if code != http.StatusAccepted || (state != PrewarmPreparing && state != PrewarmReady) {
		t.Fatalf("first prepare = %d %q, want 202 preparing|ready", code, state)
	}
	waitFor(t, func() bool { return readyCount(tmpl) == 3 })

	// Top-up on an already-ready golden raises ready clones immediately to 5.
	code, state = callPrepare(tmpl, 5)
	if code != http.StatusAccepted || state != PrewarmReady {
		t.Fatalf("top-up prepare = %d %q, want 202 ready", code, state)
	}
	waitFor(t, func() bool { return readyCount(tmpl) == 5 })
}

// Round 1 P1 regression: smaller pinned 2-vCPU clones must never starve a larger active 4-vCPU ready pool.
func TestActiveLargerCloneEvictsMultipleSmallerPinnedClones(t *testing.T) {
	rt := newJailedFakeRuntime(t.TempDir(), true)
	now := time.Now()
	const (
		teamPinned = "tq3k2a7bc5de9"
		teamActive = "tz7m4p2qx6wa3"
		pinned2c   = "u" + "55555555555555555555555555555555"
		active4c   = "u" + "66666666666666666666666666666666" + "~4c4096m"
	)
	// Exact Round 1 scenario: 10-vCPU budget, 1 live 4-vCPU sandbox + 3 pinned 2-vCPU clones = 10 vCPUs full.
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 10, MemMiB: 20480}})
	m := New(rt, Options{
		Ready:               map[string]int{"default": 1},
		Max:                 16,
		Budget:              budget,
		MemCapMiB:           20480,
		ReadyRecent:         1,
		ReadyRecentFor:      10 * time.Minute,
		ReadyRecentTeams:    2,
		ReadyRecentBurst:    1,
		ReadyRecentBurstFor: 2 * time.Minute,
		TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
		Shapes:              &ShapesConfig{Max: Size{VCPUs: 4, MemMiB: 4096}},
	}, "h-multi-evict")
	m.now = func() time.Time { return now }
	m.tt.mu.Lock()
	m.tt.ready[pinned2c] = teamTemplateInfo{team: teamPinned, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
	m.tt.ready[active4c] = teamTemplateInfo{team: teamActive, size: Size{VCPUs: 4, MemMiB: 4096}, diskMiB: 1024, lastUsed: now}
	m.tt.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	readyCount := func(tm, name string) int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == tm && r.Name == name {
				return r.Ready
			}
		}
		return 0
	}

	// Pin 3 × 2-vCPU clones (6 vCPUs).
	m.SetPrewarmReadyTarget(teamPinned, pinned2c, 3)
	waitFor(t, func() bool { return readyCount(teamPinned, pinned2c) == 3 })

	// Create 1 live 4-vCPU sandbox (now 4 live + 6 pinned = 10 vCPUs full) and keep it live.
	oActive := Owner{Team: teamActive, Session: "sa-live"}
	live1, err := m.Create(ctx, oActive, active4c, false)
	if err != nil {
		t.Fatalf("live 4-vCPU create: %v", err)
	}
	defer func() { _ = m.Destroy(oActive, live1.ID) }()

	// Active 4-vCPU ready pool (tier 0) must evict two 2-vCPU pinned clones (tier 1) to warm 1 ready 4-vCPU clone,
	// leaving 1 pinned 2-vCPU clone intact (4 live + 4 active ready + 2 pinned = 10 vCPUs, zero oscillation).
	m.poke()
	waitFor(t, func() bool {
		return readyCount(teamActive, active4c) == 1 && readyCount(teamPinned, pinned2c) == 1
	})
	time.Sleep(50 * time.Millisecond)
	if gotA, gotP := readyCount(teamActive, active4c), readyCount(teamPinned, pinned2c); gotA != 1 || gotP != 1 {
		t.Fatalf("unstable after multi-victim eviction: active=%d pinned=%d, want 1, 1", gotA, gotP)
	}

	// Unsatisfiable shortfall: with a 2nd live 4-vCPU sandbox (consuming the active ready clone -> 8 vCPUs live + 2 vCPUs
	// pinned = 10 vCPUs), only 2 vCPUs of lower-tier clones remain (< 4 vCPUs needed), so the sole pinned clone must NOT
	// be needlessly evicted.
	live2, err := m.Create(ctx, oActive, active4c, false)
	if err != nil {
		t.Fatalf("second live 4-vCPU create: %v", err)
	}
	defer func() { _ = m.Destroy(oActive, live2.ID) }()
	m.poke()
	time.Sleep(50 * time.Millisecond)
	if gotP := readyCount(teamPinned, pinned2c); gotP != 1 {
		t.Fatalf("unsatisfiable shortfall evicted sole pinned clone: pinned=%d, want 1", gotP)
	}

	// Round 2 P1 regression: 10-vCPU host with 6 vCPUs occupied by other work + 1 pinned 2-vCPU clone (2 free vCPUs).
	// Active 4-vCPU refill is short by 2 vCPUs and schedules eviction of the pinned 2-vCPU clone; tier 1 must NOT
	// grab the 2 free vCPUs in the same refill pass to rebuild the clone being evicted.
	_ = m.Destroy(oActive, live1.ID)
	_ = m.Destroy(oActive, live2.ID)
	waitFor(t, func() bool { return readyCount(teamActive, active4c) == 1 && readyCount(teamPinned, pinned2c) == 3 })
	// Reset active4c to inactive, hold 6 vCPUs via ClassCI, leave 1 pinned 2-vCPU clone (2 free vCPUs).
	m.SetPrewarmReadyTarget(teamPinned, pinned2c, 2) // 2 pinned clones = 4 vCPUs -> wait: set 1? Need pinned tier 1 (> ReadyRecent=1), so target=2 while 6 vCPUs busy leaves 1 clone? No: 6 busy + 1 clone = 8 used, 2 free!
	m.mu.Lock()
	delete(m.recent, teamTemplate{team: teamActive, template: active4c})
	delete(m.recentCreates, teamTemplate{team: teamActive, template: active4c})
	delete(m.prewarmed, teamTemplate{team: teamActive, template: active4c})
	m.mu.Unlock()
	budget.Charge(capacity.ClassCI, capacity.Resources{VCPUs: 6})
	defer budget.Release(capacity.ClassCI, capacity.Resources{VCPUs: 6})
	// Drop down to 1 pinned clone (leaving 2 free vCPUs) and make pinned2c still want 2 (tier 1) while active4c wakes in tier 0.
	m.SetPrewarmReadyTarget(teamPinned, pinned2c, 1)
	waitFor(t, func() bool { return readyCount(teamActive, active4c) == 0 && readyCount(teamPinned, pinned2c) == 1 })
	// Raise pinned2c target back to 2 (tier 1) AND activate active4c (tier 0) atomically under m.mu before poking refill:
	// active4c (4 vCPUs, short by 2) evicts pinned2c's sole clone; pinned2c (want 2, tier 1) must NOT steal the 2 free vCPUs!
	m.mu.Lock()
	m.prewarmTargets[teamTemplate{team: teamPinned, template: pinned2c}] = 2
	m.recent[teamTemplate{team: teamActive, template: active4c}] = now
	m.mu.Unlock()
	m.poke()
	waitFor(t, func() bool { return readyCount(teamActive, active4c) == 1 && readyCount(teamPinned, pinned2c) == 0 })
}

// Reproduces the 00:28 PST starvation pattern: a wave of shaped 4 GiB and 8 GiB templates on one team must stay
// within 40% of MemCapMiB (at most 1 clone for >=8 GiB, 2 for 4 GiB) and must never evict unshaped core templates.
func TestShapedReadyMemCapAndMemoryWeightedCaps(t *testing.T) {
	rt := newJailedFakeRuntime(t.TempDir(), true)
	now := time.Now()
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	const (
		team     = "team-a"
		nextjs   = "u" + "fe060113e615103ad99e8f4447dcda3b"
		vite     = "u" + "23c7b606ee0b8379718342ae690e0dd9"
		spike8g  = "u" + "1c4dee9c5517d2c07c2e459b213b934f" + "~2c8192m"
		vite4g   = "u" + "76d6ad27cdbc100bde77d840c33c83e5" + "~4c4096m"
		nextjs4g = "u" + "af78421f8e539845bb806870d387a13a" + "~4c4096m"
		expo4g   = "u" + "268c627000dc3b49077976bd44161d47" + "~4c4096m"
		expo3_4g = "u" + "d373018bb141a0666af7301614318031" + "~4c4096m"
	)

	// Host matching m8id.4xlarge (32 vCPUs, 59157 MiB): 40% shaped ready cap = 23662 MiB.
	const hostMemMiB = 59157
	const maxShapedMem = hostMemMiB * DefaultShapedReadyMemPct / 100
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 64, MemMiB: hostMemMiB}})
	m := New(rt, Options{
		Ready:               map[string]int{"default": 1},
		Max:                 64,
		Budget:              budget,
		MemCapMiB:           hostMemMiB,
		ReadyRecent:         1,
		ReadyRecentFor:      10 * time.Minute,
		ReadyRecentTeams:    4,
		ReadyRecentBurst:    4,
		ReadyRecentBurstFor: 5 * time.Minute,
		TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
		Shapes:              &ShapesConfig{Max: Size{VCPUs: 8, MemMiB: 16384}},
	}, "h-west-cap")
	m.now = clock
	m.tt.mu.Lock()
	m.tt.ready[nextjs] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[vite] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[spike8g] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 8192}, diskMiB: 2048, lastUsed: now}
	m.tt.ready[vite4g] = teamTemplateInfo{team: team, size: Size{VCPUs: 4, MemMiB: 4096}, diskMiB: 2048, lastUsed: now}
	m.tt.ready[nextjs4g] = teamTemplateInfo{team: team, size: Size{VCPUs: 4, MemMiB: 4096}, diskMiB: 2048, lastUsed: now}
	m.tt.ready[expo4g] = teamTemplateInfo{team: team, size: Size{VCPUs: 4, MemMiB: 4096}, diskMiB: 2048, lastUsed: now}
	m.tt.ready[expo3_4g] = teamTemplateInfo{team: team, size: Size{VCPUs: 4, MemMiB: 4096}, diskMiB: 2048, lastUsed: now}
	m.tt.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	readyCount := func(name string) int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == team && r.Name == name {
				return r.Ready
			}
		}
		return 0
	}

	// Pin nextjs and vite (core 2 GiB templates), plus request oversized targets on 8 GiB and 4 GiB shaped templates.
	m.SetPrewarmReadyTarget(team, nextjs, 3)
	m.SetPrewarmReadyTarget(team, vite, 3)
	m.SetPrewarmReadyTarget(team, spike8g, 4) // must clamp to 1 (<= ReadyRecent -> cleared from prewarmTargets)
	m.SetPrewarmReadyTarget(team, vite4g, 4)  // must clamp to 2
	m.SetPrewarmReadyTarget(team, nextjs4g, 4)
	m.SetPrewarmReadyTarget(team, expo4g, 4)
	m.SetPrewarmReadyTarget(team, expo3_4g, 4)

	m.mu.Lock()
	if _, exists := m.prewarmTargets[teamTemplate{team: team, template: spike8g}]; exists {
		m.mu.Unlock()
		t.Fatalf("8 GiB shaped template should clamp to 1 (demoted from prewarmTargets)")
	}
	if got := m.prewarmTargets[teamTemplate{team: team, template: vite4g}]; got != MaxShapedPrewarmReadyTarget {
		m.mu.Unlock()
		t.Fatalf("4 GiB shaped prewarmTarget = %d, want %d", got, MaxShapedPrewarmReadyTarget)
	}
	m.mu.Unlock()

	waitFor(t, func() bool { return readyCount(nextjs) == 3 && readyCount(vite) == 3 })

	// Simulate an onboarding burst wave across all 5 shaped templates (including 4 back-to-back creates on 8 GiB).
	o := Owner{Team: team, Session: "s-wave"}
	for _, tmpl := range []string{spike8g, spike8g, spike8g, spike8g, vite4g, vite4g, nextjs4g, nextjs4g, expo4g, expo4g, expo3_4g, expo3_4g} {
		c, err := m.Create(ctx, o, tmpl, false)
		if err != nil {
			t.Fatalf("wave create %s: %v", tmpl, err)
		}
		_ = m.Destroy(o, c.ID)
	}
	advance(1 * time.Second)
	m.poke()
	waitFor(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.fillingAll() == 0 && m.movingCount == 0
	})
	time.Sleep(40 * time.Millisecond)

	// Verify per-template caps and the 40% aggregate shaped RAM cap: spike8g (2 vCPU / 8 GiB) must stay at exactly 1
	// ready clone (8.1 GiB) during the shaped wave rather than starving to 0 or bursting past 1.
	if got := readyCount(spike8g); got != MaxShapedLargePrewarmReadyTarget {
		t.Fatalf("8 GiB shaped ready count = %d, want %d", got, MaxShapedLargePrewarmReadyTarget)
	}
	for _, name := range []string{vite4g, nextjs4g, expo4g, expo3_4g} {
		if got := readyCount(name); got > MaxShapedPrewarmReadyTarget {
			t.Fatalf("4 GiB shaped %s ready count = %d, want <= %d", name, got, MaxShapedPrewarmReadyTarget)
		}
	}
	m.mu.Lock()
	shapedMem := m.shapedReadyMemUsedLocked()
	m.mu.Unlock()
	if shapedMem > maxShapedMem {
		t.Fatalf("aggregate shaped ready RAM = %d MiB, want <= %d MiB (40%% of %d)", shapedMem, maxShapedMem, hostMemMiB)
	}

	// Core pinned templates must remain warm (zero starvation) and serve from == "ready".
	if gotN, gotV := readyCount(nextjs), readyCount(vite); gotN < 1 || gotV < 1 {
		t.Fatalf("core templates starved after shaped wave: nextjs=%d vite=%d, want >=1 each", gotN, gotV)
	}
	for _, core := range []string{nextjs, vite, spike8g} {
		c, err := m.Create(ctx, o, core, false)
		if err != nil {
			t.Fatalf("core/spike create %s: %v", core, err)
		}
		if c.From != "ready" {
			t.Fatalf("core/spike create %s from = %q, want ready", core, c.From)
		}
		_ = m.Destroy(o, c.ID)
	}
}

// Verifies that a pinned template (ranks 1–2) evicts unpinned excess burst clones (len > 1, rank 4) of an active
// template to satisfy its pinned floor, that active burst refills (rank 4) never evict pinned clones back (zero
// livelock), and that pinned clones (ranks 1–2) never evict an active template's sole level-1 clone (rank 0).
func TestPinnedLevelOneEvictsActiveExcessWithoutLivelock(t *testing.T) {
	rt := newJailedFakeRuntime(t.TempDir(), true)
	now := time.Now()
	const (
		team    = "team-a"
		activeA = "u" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		activeB = "u" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		activeC = "u" + "cccccccccccccccccccccccccccccccc"
		activeD = "u" + "dddddddddddddddddddddddddddddddd"
		pinnedP = "u" + "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	)

	// Exactly 4 x 2 GiB slots (2084 MiB/clone incl. 36 MiB VMM overhead -> 4*2084=8336 <= 9000 < 5*2084=10420).
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 8, MemMiB: 9000}})
	m := New(rt, Options{
		Ready:               map[string]int{"default": 1},
		Max:                 16,
		Budget:              budget,
		MemCapMiB:           9000,
		ReadyRecent:         1,
		ReadyRecentFor:      10 * time.Minute,
		ReadyRecentTeams:    4,
		ReadyRecentBurst:    4,
		ReadyRecentBurstFor: 5 * time.Minute,
		TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
	}, "h-pin-rank")
	m.now = func() time.Time { return now }
	m.tt.mu.Lock()
	for _, tmpl := range []string{activeA, activeB, activeC, activeD, pinnedP} {
		m.tt.ready[tmpl] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 512, lastUsed: now}
	}
	m.tt.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	readyCount := func(name string) int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == team && r.Name == name {
				return r.Ready
			}
		}
		return 0
	}

	// 1. ActiveA bursts to 4 ready clones, filling all 8192 MiB / 8 vCPUs.
	o := Owner{Team: team, Session: "s-rank"}
	for i := 0; i < 4; i++ {
		c, err := m.Create(ctx, o, activeA, false)
		if err != nil {
			t.Fatalf("activeA create %d: %v", i, err)
		}
		_ = m.Destroy(o, c.ID)
	}
	m.poke()
	waitFor(t, func() bool { return readyCount(activeA) == 4 })

	// 2. PinnedP (target 3, ranks 1–2) arrives at 0 clones: must evict activeA's 3 excess burst clones (rank 4, 4 -> 1)
	//    to satisfy all 3 pinned clones while keeping activeA's level-1 clone (rank 0) intact.
	m.SetPrewarmReadyTarget(team, pinnedP, 3)
	waitFor(t, func() bool { return readyCount(pinnedP) == 3 && readyCount(activeA) == 1 })

	// 3. Repeated pokes must remain stable at (activeA=1, pinnedP=3) — zero livelock.
	for i := 0; i < 5; i++ {
		m.poke()
		time.Sleep(15 * time.Millisecond)
	}
	if gotA, gotP := readyCount(activeA), readyCount(pinnedP); gotA != 1 || gotP != 3 {
		t.Fatalf("livelock/instability after pokes: activeA=%d pinnedP=%d, want 1, 3", gotA, gotP)
	}

	// 4. Create on pinnedP serves from == "ready".
	c, err := m.Create(ctx, o, pinnedP, false)
	if err != nil {
		t.Fatalf("pinnedP create: %v", err)
	}
	if c.From != "ready" {
		t.Fatalf("pinnedP create from = %q, want ready", c.From)
	}
	_ = m.Destroy(o, c.ID)

	// 5. When 4 distinct active templates each hold 1 clone (all rank 0), pinnedP (rank 1) must NOT evict any of them.
	m.mu.Lock()
	delete(m.recent, teamTemplate{team: team, template: pinnedP})
	delete(m.recentCreates, teamTemplate{team: team, template: pinnedP})
	m.mu.Unlock()
	for _, tmpl := range []string{activeB, activeC, activeD} {
		cc, err := m.Create(ctx, o, tmpl, false)
		if err != nil {
			t.Fatalf("active %s create: %v", tmpl, err)
		}
		_ = m.Destroy(o, cc.ID)
	}
	m.poke()
	waitFor(t, func() bool {
		return readyCount(activeA) == 1 && readyCount(activeB) == 1 && readyCount(activeC) == 1 && readyCount(activeD) == 1 && readyCount(pinnedP) == 0
	})
	m.poke()
	time.Sleep(40 * time.Millisecond)
	if gotP := readyCount(pinnedP); gotP != 0 {
		t.Fatalf("pinnedP evicted active level-1 clone: pinnedP=%d, want 0", gotP)
	}
}

// Round 1 P1 #1 & #2 regressions:
//  1. On a 24 GiB host (40% shaped budget = 9830 MiB), a newer active 8 GiB template behind two older active 4 GiB
//     templates must evict both older 4 GiB clones in one multi-victim Step 3 batch rather than starving indefinitely.
//  2. Repeated SetPrewarmReadyTarget(..., 1) calls on a cold 8 GiB template must not refresh its speculative timestamp
//     or thrash an already-warm 8 GiB peer.
func TestActiveLargeShapedEvictsMultipleOlderActiveAndNoSpeculativeThrash(t *testing.T) {
	rt := newJailedFakeRuntime(t.TempDir(), true)
	now := time.Now()
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	const (
		team     = "team-a"
		small4gA = "u" + "11111111111111111111111111111111" + "~4c4096m"
		small4gB = "u" + "22222222222222222222222222222222" + "~4c4096m"
		large8gA = "u" + "33333333333333333333333333333333" + "~2c8192m"
		large8gB = "u" + "44444444444444444444444444444444" + "~2c8192m"
	)

	// 24 GiB host -> 40% shaped ready cap = 9830 MiB (fits two 4 GiB clones = 8352 MiB OR one 8 GiB clone = 8289 MiB).
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 32, MemMiB: 24576}})
	m := New(rt, Options{
		Ready:               map[string]int{"default": 1},
		Max:                 16,
		Budget:              budget,
		MemCapMiB:           24576,
		ReadyRecent:         1,
		ReadyRecentFor:      10 * time.Minute,
		ReadyRecentTeams:    4,
		ReadyRecentBurst:    4,
		ReadyRecentBurstFor: 5 * time.Minute,
		TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
		Shapes:              &ShapesConfig{Max: Size{VCPUs: 8, MemMiB: 16384}},
	}, "h-24g")
	m.now = clock
	m.tt.mu.Lock()
	m.tt.ready[small4gA] = teamTemplateInfo{team: team, size: Size{VCPUs: 4, MemMiB: 4096}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[small4gB] = teamTemplateInfo{team: team, size: Size{VCPUs: 4, MemMiB: 4096}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[large8gA] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 8192}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[large8gB] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 8192}, diskMiB: 1024, lastUsed: now}
	m.tt.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	readyCount := func(name string) int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == team && r.Name == name {
				return r.Ready
			}
		}
		return 0
	}

	// 1. Two older active 4 GiB templates each warm 1 clone (2 * 4176 = 8352 <= 9830 MiB).
	o := Owner{Team: team, Session: "s-24g"}
	c1, err := m.Create(ctx, o, small4gA, false)
	if err != nil {
		t.Fatalf("create small4gA: %v", err)
	}
	_ = m.Destroy(o, c1.ID)
	advance(1 * time.Second)
	c2, err := m.Create(ctx, o, small4gB, false)
	if err != nil {
		t.Fatalf("create small4gB: %v", err)
	}
	_ = m.Destroy(o, c2.ID)
	waitFor(t, func() bool { return readyCount(small4gA) == 1 && readyCount(small4gB) == 1 })

	// 2. A newer active 8 GiB template arrives: neither single 4 GiB clone covers the 6811 MiB shaped shortfall,
	//    so Step 3 multi-victim batch must evict both older 4 GiB clones and warm large8gA without starving.
	advance(1 * time.Second)
	c3, err := m.Create(ctx, o, large8gA, false)
	if err != nil {
		t.Fatalf("create large8gA: %v", err)
	}
	_ = m.Destroy(o, c3.ID)
	m.poke()
	waitFor(t, func() bool {
		return readyCount(large8gA) == 1 && readyCount(small4gA) == 0 && readyCount(small4gB) == 0
	})

	// 3. Age out active templates into speculative tier; seed large8gB earlier than large8gA, then repeatedly call
	//    SetPrewarmReadyTarget(..., 1) on cold large8gB — it must NOT refresh prewarmed recency or evict warm large8gA.
	advance(11 * time.Minute)
	m.notePrewarmed(team, large8gB)
	m.mu.Lock()
	m.prewarmed[teamTemplate{team: team, template: large8gB}] = clock().Add(-5 * time.Minute)
	m.prewarmed[teamTemplate{team: team, template: large8gA}] = clock()
	m.mu.Unlock()
	m.poke()
	waitFor(t, func() bool { return readyCount(large8gA) == 1 && readyCount(large8gB) == 0 })

	advance(1 * time.Minute)
	m.SetPrewarmReadyTarget(team, large8gB, 1)
	time.Sleep(50 * time.Millisecond)
	if gotA, gotB := readyCount(large8gA), readyCount(large8gB); gotA != 1 || gotB != 0 {
		t.Fatalf("repeated readyTarget=1 thrashed warm 8 GiB peer: large8gA=%d large8gB=%d, want 1, 0", gotA, gotB)
	}

	// 4. Round 2 P1 #1 regression: mixed-tier eviction (one pinned 4 GiB clone + one older active 4 GiB clone) must
	//    be combined into one dry-run plan so a newer active 8 GiB template warms instead of starving.
	advance(2 * time.Hour)
	m.poke()
	waitFor(t, func() bool { return readyCount(large8gA) == 0 && readyCount(large8gB) == 0 })
	m.SetPrewarmReadyTarget(team, small4gA, 2) // pinned 4 GiB (tier 1)
	waitFor(t, func() bool { return readyCount(small4gA) == 2 })
	cAct, err := m.Create(ctx, o, small4gB, false) // active 4 GiB (tier 0) evicts small4gA excess -> 1 pinned + 1 active
	if err != nil {
		t.Fatalf("create small4gB mixed-tier: %v", err)
	}
	_ = m.Destroy(o, cAct.ID)
	waitFor(t, func() bool { return readyCount(small4gA) == 1 && readyCount(small4gB) == 1 })
	advance(1 * time.Second)
	cBig, err := m.Create(ctx, o, large8gA, false) // newer active 8 GiB must evict pinned small4gA + active small4gB together
	if err != nil {
		t.Fatalf("create large8gA mixed-tier: %v", err)
	}
	_ = m.Destroy(o, cBig.ID)
	m.poke()
	waitFor(t, func() bool {
		return readyCount(large8gA) == 1 && readyCount(small4gA) == 0 && readyCount(small4gB) == 0
	})

	// 5. Round 2 P1 #2 regression: expired burst timestamps on an 8 GiB template (capped at 1 == ReadyRecent) must be
	//    pruned so stale demand never outranks a newer 4 GiB active peer after the 5 min burst window elapses.
	for i := 0; i < 3; i++ {
		c, err := m.Create(ctx, o, large8gA, false)
		if err != nil {
			t.Fatalf("burst large8gA %d: %v", i, err)
		}
		_ = m.Destroy(o, c.ID)
	}
	waitFor(t, func() bool { return readyCount(large8gA) == 1 })
	advance(6 * time.Minute) // past 5 min burst window, still within 10 min ReadyRecentFor
	cNew, err := m.Create(ctx, o, small4gB, false)
	if err != nil {
		t.Fatalf("newer small4gB after burst expiry: %v", err)
	}
	_ = m.Destroy(o, cNew.ID)
	m.poke()
	waitFor(t, func() bool { return readyCount(small4gB) >= 1 && readyCount(large8gA) == 0 })
}

// Regression: lower-ranked multi-victim eviction (two pinned 4 GiB clones) must run before same-tier level-1 eviction
// (one older active 8 GiB clone), so on a 42 GiB host both active 8 GiB templates stay warm while both pinned 4 GiB
// clones are displaced.
func TestLowerRankedBatchPrecedesSameTierEviction(t *testing.T) {
	rt := newJailedFakeRuntime(t.TempDir(), true)
	now := time.Now()
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	const (
		team      = "team-a"
		pinned4gA = "u" + "a1111111111111111111111111111111" + "~4c4096m"
		pinned4gB = "u" + "b2222222222222222222222222222222" + "~4c4096m"
		active8gA = "u" + "c3333333333333333333333333333333" + "~2c8192m"
		active8gB = "u" + "d4444444444444444444444444444444" + "~2c8192m"
	)

	// 42 GiB host -> 40% shaped ready cap = 17203 MiB: fits two 8 GiB clones (16578 MiB) OR one 8 GiB + two 4 GiB
	// clones (8289 + 2*4152 = 16593 MiB), but NOT two 8 GiB + any 4 GiB clone.
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 32, MemMiB: 43008}})
	m := New(rt, Options{
		Ready:               map[string]int{"default": 1},
		Max:                 16,
		Budget:              budget,
		MemCapMiB:           43008,
		ReadyRecent:         1,
		ReadyRecentFor:      10 * time.Minute,
		ReadyRecentTeams:    4,
		ReadyRecentBurst:    4,
		ReadyRecentBurstFor: 5 * time.Minute,
		TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
		Shapes:              &ShapesConfig{Max: Size{VCPUs: 8, MemMiB: 16384}},
	}, "h-42g")
	m.now = clock
	m.tt.mu.Lock()
	m.tt.ready[pinned4gA] = teamTemplateInfo{team: team, size: Size{VCPUs: 4, MemMiB: 4096}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[pinned4gB] = teamTemplateInfo{team: team, size: Size{VCPUs: 4, MemMiB: 4096}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[active8gA] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 8192}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[active8gB] = teamTemplateInfo{team: team, size: Size{VCPUs: 2, MemMiB: 8192}, diskMiB: 1024, lastUsed: now}
	m.tt.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	readyCount := func(name string) int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == team && r.Name == name {
				return r.Ready
			}
		}
		return 0
	}

	// Warm two pinned 4 GiB clones and one older active 8 GiB clone (total 16593 <= 17203 MiB).
	m.SetPrewarmReadyTarget(team, pinned4gA, 2)
	m.SetPrewarmReadyTarget(team, pinned4gB, 2)
	waitFor(t, func() bool { return readyCount(pinned4gA) >= 1 && readyCount(pinned4gB) >= 1 })

	o := Owner{Team: team, Session: "s-42g"}
	c1, err := m.Create(ctx, o, active8gA, false)
	if err != nil {
		t.Fatalf("create active8gA: %v", err)
	}
	_ = m.Destroy(o, c1.ID)
	waitFor(t, func() bool {
		return readyCount(active8gA) == 1 && readyCount(pinned4gA) == 1 && readyCount(pinned4gB) == 1
	})

	// A newer active 8 GiB template arrives: Stage 1 lower-ranked batch must evict both pinned 4 GiB clones
	// rather than Stage 3 evicting the older active 8 GiB clone.
	advance(1 * time.Second)
	c2, err := m.Create(ctx, o, active8gB, false)
	if err != nil {
		t.Fatalf("create active8gB: %v", err)
	}
	_ = m.Destroy(o, c2.ID)
	m.poke()
	waitFor(t, func() bool {
		return readyCount(active8gA) == 1 && readyCount(active8gB) == 1 &&
			readyCount(pinned4gA) == 0 && readyCount(pinned4gB) == 0
	})
}

type multiTemplateFakeRuntime struct {
	*jailedFakeRuntime
	templates []string
}

func (r *multiTemplateFakeRuntime) Templates() []string { return r.templates }

// TestLiveCreatesEvictPinnedReadyPoolOnFull32VcpuHost proves Lead's live-create invariant: when a 32-vCPU host holds
// 28 vCPUs of pinned ready clones (6/3/3/2) plus 4 vCPUs of speculative clones (32/32 vCPUs full), live creates of
// non-pinned templates (a 4-vCPU shaped expo template, code-interpreter-v1, and a second team's template) evict ready
// clones and start immediately without failing or waiting.
func TestLiveCreatesEvictPinnedReadyPoolOnFull32VcpuHost(t *testing.T) {
	t.Parallel()
	const (
		blink   = "team-a"
		eval    = "team-b"
		vite    = "u" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		next    = "u" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		agent   = "u" + "cccccccccccccccccccccccccccccccc"
		support = "u" + "dddddddddddddddddddddddddddddddd"
		expo4c  = "u" + "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" + "~4c4096m"
		evalTpl = "u" + "ffffffffffffffffffffffffffffffff"
		specA   = "u" + "11111111111111111111111111111111"
		specB   = "u" + "22222222222222222222222222222222"
	)
	rt := &multiTemplateFakeRuntime{
		jailedFakeRuntime: newJailedFakeRuntime(t.TempDir(), true),
		templates:         []string{"default", "code-interpreter-v1"},
	}
	now := time.Now()
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap: capacity.Resources{VCPUs: 32, MemMiB: 59157},
	})
	m := New(rt, Options{
		Ready:               map[string]int{"code-interpreter-v1": 1},
		Sizes:               map[string]Size{"code-interpreter-v1": {VCPUs: 2, MemMiB: 2048}},
		ReadyRecent:         1,
		ReadyRecentFor:      10 * time.Minute,
		ReadyRecentTeams:    8,
		ReadyRecentBurst:    8,
		ReadyRecentBurstFor: 5 * time.Minute,
		Max:                 64,
		MemCapMiB:           59157,
		Budget:              budget,
		Idle:                -1,
		TeamTemplates:       &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
		Shapes:              &ShapesConfig{Max: Size{VCPUs: 8, MemMiB: 16384}},
	}, "h-32vcpu")
	m.tt.mu.Lock()
	m.tt.ready[vite] = teamTemplateInfo{team: blink, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[next] = teamTemplateInfo{team: blink, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[agent] = teamTemplateInfo{team: blink, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[support] = teamTemplateInfo{team: blink, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[expo4c] = teamTemplateInfo{team: blink, size: Size{VCPUs: 4, MemMiB: 4096}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[evalTpl] = teamTemplateInfo{team: eval, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[specA] = teamTemplateInfo{team: eval, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 1024, lastUsed: now}
	m.tt.ready[specB] = teamTemplateInfo{team: eval, size: Size{VCPUs: 2, MemMiB: 2048}, diskMiB: 1024, lastUsed: now}
	m.tt.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	readyCount := func(tm, name string) int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == tm && r.Name == name {
				return r.Ready
			}
		}
		return 0
	}

	// Fill the 32-vCPU host to 32/32 vCPUs: 6/3/3/2 pinned (28 vCPUs) + 2 speculative clones (4 vCPUs).
	m.SetPrewarmReadyTarget(blink, vite, 6)
	m.SetPrewarmReadyTarget(blink, next, 3)
	m.SetPrewarmReadyTarget(blink, agent, 3)
	m.SetPrewarmReadyTarget(blink, support, 2)
	m.notePrewarmed(eval, specA)
	m.notePrewarmed(eval, specB)
	waitFor(t, func() bool {
		return readyCount(blink, vite) == 6 &&
			readyCount(blink, next) == 3 &&
			readyCount(blink, agent) == 3 &&
			readyCount(blink, support) == 2 &&
			readyCount(eval, specA) == 1 &&
			readyCount(eval, specB) == 1
	})

	// 1. Live 4-vCPU shaped expo create evicts ready clones and starts immediately.
	cExpo, err := m.Create(ctx, Owner{Team: blink, Session: "s-expo"}, expo4c, false)
	if err != nil {
		t.Fatalf("live 4-vCPU expo create on 32/32 full pinned host failed: %v", err)
	}
	// 2. Live 2-vCPU code-interpreter-v1 create evicts pinned ready clone and starts immediately.
	cCode, err := m.Create(ctx, Owner{Team: blink, Session: "s-ci"}, "code-interpreter-v1", false)
	if err != nil {
		t.Fatalf("live code-interpreter-v1 create on full pinned host failed: %v", err)
	}
	// 3. Live 2-vCPU second-team create evicts pinned ready clone and starts immediately.
	cEval, err := m.Create(ctx, Owner{Team: eval, Session: "s-eval"}, evalTpl, false)
	if err != nil {
		t.Fatalf("live second-team create on full pinned host failed: %v", err)
	}

	_ = m.Destroy(Owner{Team: blink, Session: "s-expo"}, cExpo.ID)
	_ = m.Destroy(Owner{Team: blink, Session: "s-ci"}, cCode.ID)
	_ = m.Destroy(Owner{Team: eval, Session: "s-eval"}, cEval.ID)
}

func TestPinnedReadyTieBreakPrefersHigherPriorityOverNewerTimestamp(t *testing.T) {
	t.Parallel()
	// Reproduces the 4-vCPU pinned tie-break starvation bug: when three 4c/4GiB templates share target=2 and room
	// only fits two clones total (8 vCPUs free), a higher-volume template set first must beat lower-volume peers
	// refreshed later via SetPrewarmReadyTargetWithPriority.
	const (
		team      = "team-blink"
		expoV3    = "u" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + "~4c4096m"
		viteLarge = "u" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" + "~4c4096m"
		expoV2    = "u" + "cccccccccccccccccccccccccccccccc" + "~4c4096m"
	)

	cur := time.Date(2026, 12, 15, 17, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	clock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		cur = cur.Add(d)
		clkMu.Unlock()
	}

	rt := newJailedFakeRuntime(t.TempDir(), true)
	budget := capacity.NewBudget(capacity.BudgetConfig{
		Cap: capacity.Resources{VCPUs: 8, MemMiB: 32768}, // exact vCPU room for 2x 4-vCPU clones; 40% shaped mem cap fits 3
	})
	m := New(rt, Options{
		ReadyRecent:       1,
		ReadyRecentFor:    10 * time.Minute,
		ReadyRecentTeams:  8,
		ReadyPrewarmedFor: 2 * time.Hour,
		Max:               16,
		MemCapMiB:         32768,
		Budget:            budget,
		Idle:              -1,
		TeamTemplates:     &TeamTemplatesConfig{Size: Size{VCPUs: 2, MemMiB: 2048}},
		Shapes:            &ShapesConfig{Max: Size{VCPUs: 8, MemMiB: 16384}},
	}, "h-tiebreak")
	m.now = clock

	now := clock()
	m.tt.mu.Lock()
	for _, tpl := range []string{expoV3, viteLarge, expoV2} {
		m.tt.ready[tpl] = teamTemplateInfo{team: team, size: Size{VCPUs: 4, MemMiB: 4096}, diskMiB: 1024, lastUsed: now}
	}
	m.tt.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	readyCount := func(name string) int {
		for _, r := range m.ReadyTeamTemplates() {
			if r.Team == team && r.Name == name {
				return r.Ready
			}
		}
		return 0
	}

	// Set highest-volume template FIRST, then lower-volume peers LATER (strictly newer timestamps).
	m.SetPrewarmReadyTargetWithPriority(team, expoV3, 2, 32)
	advance(time.Second)
	m.SetPrewarmReadyTargetWithPriority(team, viteLarge, 2, 18)
	advance(time.Second)
	m.SetPrewarmReadyTargetWithPriority(team, expoV2, 2, 13)

	// Breadth-first round 1 fills 1 clone each of the top two by priority (expoV3 and viteLarge), never starving expoV3.
	waitFor(t, func() bool {
		return readyCount(expoV3) == 1 && readyCount(viteLarge) == 1 && readyCount(expoV2) == 0
	})

	// Demoting expoV3 back to ReadyRecent clears its stored priority cleanly.
	m.SetPrewarmReadyTargetWithPriority(team, expoV3, 1, 0)
	m.mu.Lock()
	_, hasPrio := m.prewarmPriorities[teamTemplate{team: team, template: expoV3}]
	m.mu.Unlock()
	if hasPrio {
		t.Fatalf("expected prewarmPriorities entry cleared when target demoted to ReadyRecent")
	}
}

func TestDefaultReadyRecentTeamsSupportsMultiTenantPoolsBoundedByBudget(t *testing.T) {
	if DefaultReadyRecentTeams != 32 {
		t.Fatalf("DefaultReadyRecentTeams = %d, want 32", DefaultReadyRecentTeams)
	}
	rt := newJailedFakeRuntime(t.TempDir(), true)
	now := time.Now()
	// 24 vCPUs / 48 GiB fits 12 ready clones of a 2 vCPU / 2 GiB built-in template, more than the old 8-team cap,
	// while still bounding 16 active teams to the host's 12-clone capacity.
	budget := capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 24, MemMiB: 49152}})
	m := New(rt, Options{
		Ready:          map[string]int{"default": 1},
		Max:            32,
		Budget:         budget,
		MemCapMiB:      49152,
		ReadyRecent:    1,
		ReadyRecentFor: 10 * time.Minute,
	}, "h-multi-tenant")
	m.now = func() time.Time { return now }

	// Record 12 recently active teams: all 12 must receive ready targets under the 32-team default.
	for i := range 12 {
		team := fmt.Sprintf("team-%02d", i)
		m.mu.Lock()
		m.recent[teamTemplate{team: team, template: "default"}] = now.Add(time.Duration(i) * time.Second)
		m.mu.Unlock()
	}
	m.mu.Lock()
	targets := m.teamReadyTargetsLocked([]string{"default"}, now.Add(time.Minute))
	m.mu.Unlock()
	if len(targets) != 12 {
		t.Fatalf("teamReadyTargetsLocked returned %d targets for 12 active teams, want 12", len(targets))
	}

	// Recording 40 active teams must cap recent-team targets at DefaultReadyRecentTeams (32), keeping the newest 32.
	for i := 12; i < 40; i++ {
		team := fmt.Sprintf("team-%02d", i)
		m.mu.Lock()
		m.recent[teamTemplate{team: team, template: "default"}] = now.Add(time.Duration(i) * time.Second)
		m.mu.Unlock()
	}
	m.mu.Lock()
	capped := m.teamReadyTargetsLocked([]string{"default"}, now.Add(time.Minute))
	m.mu.Unlock()
	if len(capped) != DefaultReadyRecentTeams {
		t.Fatalf("teamReadyTargetsLocked returned %d targets for 40 active teams, want %d", len(capped), DefaultReadyRecentTeams)
	}
	if capped[0].key.team != "team-39" || capped[len(capped)-1].key.team != "team-08" {
		t.Fatalf("unexpected newest/oldest kept teams: first=%s last=%s", capped[0].key.team, capped[len(capped)-1].key.team)
	}

	// Verify actual refill admits clones up to CPU, memory, and disk caps across 40 active teams.
	cases := []struct {
		name string
		cap  capacity.Resources
		want int
	}{
		{"cpu_cap_12", capacity.Resources{VCPUs: 24, MemMiB: 131072, DiskMiB: 131072}, 12},
		{"mem_cap_10", capacity.Resources{VCPUs: 64, MemMiB: 20840, DiskMiB: 131072}, 10},
		{"disk_cap_9", capacity.Resources{VCPUs: 64, MemMiB: 131072, DiskMiB: 9216}, 9},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt2 := newJailedFakeRuntime(t.TempDir(), true)
			b := capacity.NewBudget(capacity.BudgetConfig{Cap: tc.cap})
			m2 := New(rt2, Options{
				Ready:          map[string]int{"default": 1},
				Max:            64,
				Budget:         b,
				MemCapMiB:      tc.cap.MemMiB,
				Sizes:          map[string]Size{"default": {VCPUs: 2, MemMiB: 2048}},
				DiskMiB:        map[string]int{"default": 1024},
				ReadyRecent:    1,
				ReadyRecentFor: 10 * time.Minute,
				Idle:           -1,
			}, "h-"+tc.name)
			m2.now = func() time.Time { return now }
			m2.mu.Lock()
			for i := range 40 {
				m2.recent[teamTemplate{team: fmt.Sprintf("team-%02d", i), template: "default"}] = now.Add(time.Duration(i) * time.Second)
			}
			m2.mu.Unlock()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go m2.Run(ctx)
			waitFor(t, func() bool {
				m2.mu.Lock()
				defer m2.mu.Unlock()
				total := 0
				for _, list := range m2.teamReady {
					total += len(list)
				}
				return total == tc.want
			})
			m2.mu.Lock()
			total := 0
			for _, list := range m2.teamReady {
				total += len(list)
			}
			m2.mu.Unlock()
			if total != tc.want {
				t.Fatalf("admitted %d ready clones under %+v, want %d", total, tc.cap, tc.want)
			}
		})
	}
}
