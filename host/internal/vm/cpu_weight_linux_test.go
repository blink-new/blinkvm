//go:build linux

package vm

import (
	"errors"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/jail"
)

func TestCPUWeightValues(t *testing.T) {
	if got := vmCPUWeight(100, 1); got != 100 {
		t.Fatalf("1 vCPU weight = %d, want 100", got)
	}
	if got := vmCPUWeight(100, 2); got != 200 {
		t.Fatalf("2 vCPU weight = %d, want 200", got)
	}
	if got := vmCPUWeight(100, 8); got != 800 {
		t.Fatalf("8 vCPU weight = %d, want 800", got)
	}
	if got := vmCPUWeight(100, 200); got != maxCPUWeight {
		t.Fatalf("clamped VM weight = %d, want %d", got, maxCPUWeight)
	}
	if got := vmCPUWeight(0, 4); got != 400 {
		t.Fatalf("default unit 4 vCPU weight = %d, want 400", got)
	}
	if got := teamCPUWeightValue(100, 0); got != 100 {
		t.Fatalf("empty team baseline weight = %d, want 100", got)
	}
	if got := teamCPUWeightValue(100, 16); got != 1600 {
		t.Fatalf("16 vCPU team weight = %d, want 1600", got)
	}
	if got := teamCPUWeightValue(100, 200); got != maxCPUWeight {
		t.Fatalf("clamped team weight = %d, want %d", got, maxCPUWeight)
	}
}

func TestSharedHostTeamCPUWeightTracksActiveVMs(t *testing.T) {
	prev := domainCPUWeight
	defer func() { domainCPUWeight = prev }()

	written := map[int]int{}
	var failWrite bool
	domainCPUWeight = func(_ jail.Config, gid, weight int) error {
		if failWrite {
			return errors.New("injected cgroup write error")
		}
		written[gid] = weight
		return nil
	}

	h := &SharedHost{cfg: SharedConfig{CPUWeight: 100}, teamVCPUs: map[int]int{}}

	// Team 1 runs three 2-vCPU VMs (600); Team 2 runs one 4-vCPU VM (400).
	if err := h.adjustTeamVCPUs(1, 2); err != nil {
		t.Fatal(err)
	}
	if err := h.adjustTeamVCPUs(1, 2); err != nil {
		t.Fatal(err)
	}
	if err := h.adjustTeamVCPUs(1, 2); err != nil {
		t.Fatal(err)
	}
	if err := h.adjustTeamVCPUs(2, 4); err != nil {
		t.Fatal(err)
	}
	if written[1] != 600 || written[2] != 400 {
		t.Fatalf("weights = %v, want {1:600, 2:400}", written)
	}

	// Instance pause/resume/destroy toggles team weight idempotently via setActiveWeight and prevents post-destroy leaks.
	in := &Instance{}
	in.onCPUWeight = func(active bool) error {
		if active {
			return h.adjustTeamVCPUs(2, +2)
		}
		return h.adjustTeamVCPUs(2, -2)
	}
	in.setActiveWeight(true)
	in.setActiveWeight(true) // idempotent
	if written[2] != 600 {
		t.Fatalf("team 2 after activate = %d, want 600", written[2])
	}
	in.setActiveWeight(false)
	in.setActiveWeight(false) // idempotent
	if written[2] != 400 {
		t.Fatalf("team 2 after pause = %d, want 400", written[2])
	}
	// A failed +vcpus write must not flip activeWeight to true (otherwise a later pause/destroy would underflow).
	failWrite = true
	in.setActiveWeight(true)
	failWrite = false
	in.clearActiveWeight()
	if h.teamVCPUs[2] != 4 || written[2] != 400 {
		t.Fatalf("team 2 after failed activate + clear = vcpus:%d weight:%d, want 4 / 400", h.teamVCPUs[2], written[2])
	}
	// Late setActiveWeight(true) after clearActiveWeight (Destroy vs resumeVM race) must be a no-op.
	in.setActiveWeight(true)
	if h.teamVCPUs[2] != 4 || written[2] != 400 {
		t.Fatalf("team 2 after post-destroy activate = vcpus:%d weight:%d, want 4 / 400", h.teamVCPUs[2], written[2])
	}

	// Positive delta rolls back on cgroup write error; negative delta never leaks teamVCPUs.
	failWrite = true
	if err := h.adjustTeamVCPUs(1, 2); err == nil {
		t.Fatal("expected error on failed write")
	}
	if h.teamVCPUs[1] != 6 {
		t.Fatalf("team 1 vCPUs after failed add = %d, want 6", h.teamVCPUs[1])
	}
	if err := h.adjustTeamVCPUs(1, -2); err == nil {
		t.Fatal("expected error on failed subtract write")
	}
	if h.teamVCPUs[1] != 4 {
		t.Fatalf("team 1 vCPUs after failed subtract = %d, want 4 (no leak)", h.teamVCPUs[1])
	}
	failWrite = false
	if err := h.adjustTeamVCPUs(1, -4); err != nil {
		t.Fatal(err)
	}
	if written[1] != 100 || h.teamVCPUs[1] != 0 {
		t.Fatalf("empty team 1 = (weight=%d, vcpus=%d), want (100, 0)", written[1], h.teamVCPUs[1])
	}
}
