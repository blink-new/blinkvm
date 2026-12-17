package sbx

import "github.com/blink-new/blinkvm/host/internal/capacity"

// A background prepare (the controller's cron, or a build's prepare) makes a golden nobody waits for. It answers
// skipped rather than take the room the host's largest create needs (issue 1282): the controller asks a host only when
// its report leaves the prepare and one create of its smallest size, so a larger create could find the host short
// while the golden boots, and go to the relay. The host knows its exact charges, so it checks here: the golden's boot
// (reserveBoot: its memory and the VMM's, its vCPUs, a place) beside one create of the largest size it offers, by the
// rule every VM start passes (checkAdmitLocked), leaving the local sandboxes' room for their wakes. Creates are not
// held to it. A golden such a prepare made and no create has used yet gives its place to a create at once
// (evictableLocked), so it never holds another team's create back either.

// vmMemOf is what a VM of size counts toward the memory cap: its memory and the VMM's (memOf, reserveBoot).
func vmMemOf(s Size) int { return s.MemMiB + s.MemMiB/100 + 16 }

// largestCreateSize is the largest create this host offers, by memory then vCPUs: its configured templates' sizes and,
// with team templates, the size their sandboxes run at. A shape a create names is not one: it is admitted on its own.
func (m *Manager) largestCreateSize() Size {
	var best Size
	take := func(s Size) {
		if s.MemMiB > best.MemMiB || (s.MemMiB == best.MemMiB && s.VCPUs > best.VCPUs) {
			best = s
		}
	}
	for _, s := range m.o.Sizes {
		take(s)
	}
	if m.o.TeamTemplates != nil {
		take(m.o.TeamTemplates.Size)
	}
	return best
}

// goldenSizeOf is the size golden name boots at: the shape its name gives, else the host's team-template size.
func (m *Manager) goldenSizeOf(name string) Size {
	if _, size, ok := ParseShapedTemplate(name); ok {
		return size
	}
	if m.o.TeamTemplates != nil {
		return m.o.TeamTemplates.Size
	}
	return Size{}
}

// prepareLeavesLargestCreate says a background prepare that boots golden name leaves room for one create of the
// largest size the host offers: a place, vCPUs and memory beside the boot's exact charge, crediting idle ready clones
// that creates and golden boots may drop (canDropReady).
func (m *Manager) prepareLeavesLargestCreate(name string) bool {
	return m.prepareRoomReason(name) == ""
}

// prepareRoomReason returns "" when a background prepare that boots golden name leaves room for one create of the
// largest size the host offers, or names the rule that refused it.
func (m *Manager) prepareRoomReason(name string) string {
	l, g := m.largestCreateSize(), m.goldenSizeOf(name)
	if l == (Size{}) || g == (Size{}) {
		return ""
	}
	both := start{kind: startBoot, t: name, vcpu: g.VCPUs + l.VCPUs, mem: vmMemOf(g) + vmMemOf(l)}
	m.mu.Lock()
	defer m.mu.Unlock()
	readyProbe := start{kind: startCreate}
	readyPlaces := m.readyCountLocked(readyProbe)
	readyVCPU := m.readyVCPULocked(readyProbe)
	readyMem := m.readyMemLocked(readyProbe)
	heldPlaces, heldVCPU, heldMem := m.keptForWakesLocked(both)
	if m.count+heldPlaces+2 > m.o.Max+readyPlaces {
		return "prepare_room:places"
	}
	if m.activeCPUFull(both) {
		return "prepare_room:active_cpu"
	}
	if m.o.MemCapMiB > 0 && both.mem > 0 &&
		m.memUsed+m.heldMem()+m.waitNeed+heldMem+both.mem > m.o.MemCapMiB+readyMem {
		return "prepare_room:mem_cap"
	}
	// Paused ready clones already dropped physPending and their clean snapshot pages count in MemAvailableMiB, so
	// physical memory is checked directly without crediting virtual readyMem.
	if m.physMemLowLocked(both) {
		return "prepare_room:phys_mem"
	}
	if m.o.Budget != nil && !m.unchecked(both) {
		head, _ := m.o.Budget.Headroom(capacity.ClassSandbox)
		c := m.o.Budget.Cap()
		if c.VCPUs > 0 && both.vcpu > 0 && head.VCPUs+readyVCPU < both.vcpu+heldVCPU {
			return "prepare_room:vcpu_budget"
		}
		if c.MemMiB > 0 && both.mem > 0 && head.MemMiB-m.waitNeed+readyMem < both.mem+heldMem {
			return "prepare_room:mem_budget"
		}
	}
	return ""
}

// prepareTakesRoomReason returns "" when a background prepare of name is allowed, or the rule name that skipped it
// because booting a golden now would leave less than the largest create (prepareRoomReason).
func (m *Manager) prepareTakesRoomReason(name string) string {
	m.tt.mu.Lock()
	boots := m.prepareBootsLocked(name)
	m.tt.mu.Unlock()
	if !boots {
		return ""
	}
	return m.prepareRoomReason(name)
}

// prepareTakesRoom says a background prepare of name would boot a golden now and leave less than the largest create
// (prepareLeavesLargestCreate): it is skipped.
func (m *Manager) prepareTakesRoom(name string) bool {
	return m.prepareTakesRoomReason(name) != ""
}

// prepareBootsLocked says a prepare of name would boot a golden now: none is ready or being prepared. The caller holds
// tt.mu.
func (m *Manager) prepareBootsLocked(name string) bool {
	if _, ok := m.tt.ready[name]; ok {
		return false
	}
	_, ok := m.tt.inflight[name]
	return !ok
}
