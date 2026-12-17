package main

import (
	"fmt"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/jail"
)

// jobCapacity is the vCPUs and memory a host offers jobs: its own reserve held back and, on a jailed host, its reserved
// CPUs too, so the controller never books a job onto the daemon's core. A reservation that leaves no room for the
// smallest size is refused, so the host never starts unable to take a job.
func jobCapacity(c ServeConfig, cpus, memMiB int) (int, int, error) {
	reserved := 0
	if c.ReservedCPUs != "" {
		list, err := jail.ParseCPUList(c.ReservedCPUs)
		if err != nil {
			return 0, 0, err
		}
		reserved = len(list)
	}
	capCPU, capMem := capacity.Of(capacity.Settings{
		ReserveVCPUs: c.ReserveVCPUs, ReserveMemMiB: c.ReserveMemMiB, CPUOvercommit: c.CPUOvercommit, MemOvercommit: c.MemOvercommit,
		ReservedCPUs: reserved,
	}, cpus, memMiB)
	if reserved > 0 {
		smallest := 0
		for _, s := range c.Sizes {
			if smallest == 0 || s.VCPUs < smallest {
				smallest = s.VCPUs
			}
		}
		if capCPU < max(1, smallest) {
			return 0, 0, fmt.Errorf("reserving CPUs %s for the daemon leaves %d vCPUs for jobs, under the smallest size's %d: "+
				"use a bigger host, or set reservedCpus", c.ReservedCPUs, capCPU, smallest)
		}
	}
	return capCPU, capMem, nil
}
