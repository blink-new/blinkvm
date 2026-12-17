// Package capacity decides how much of a host its runner VMs may use.
package capacity

// Settings are the host's reserve and overcommit settings.
type Settings struct {
	// ReserveVCPUs and ReserveMemMiB are kept for the host itself; -1 sizes them from the host.
	ReserveVCPUs  int
	ReserveMemMiB int
	// CPUOvercommit and MemOvercommit multiply what is left after the reserve; 0 means 1.
	CPUOvercommit float64
	MemOvercommit float64
	// ReservedCPUs are the CPUs a jailed host keeps for the daemon and starting VMs: never fewer vCPUs are held back.
	ReservedCPUs int
}

// Of is the vCPUs and memory runner VMs may add up to on a host with cpus vCPUs and memMiB of memory. The automatic
// reserve covers odr-hostd, the Firecracker processes and the page cache that serves snapshot memory: 2 vCPUs on hosts
// with 16 or more, 1 on 8 or more, none below; an eighth of the memory, at least 512 MiB and at most 4 GiB.
func Of(s Settings, cpus, memMiB int) (int, int) {
	rc, rm := s.ReserveVCPUs, s.ReserveMemMiB
	if rc < 0 {
		switch {
		case cpus >= 16:
			rc = 2
		case cpus >= 8:
			rc = 1
		default:
			rc = 0
		}
	}
	if rm < 0 {
		rm = min(4096, max(512, memMiB/8))
	}
	rc = max(rc, s.ReservedCPUs)
	oc, om := s.CPUOvercommit, s.MemOvercommit
	if oc <= 0 {
		oc = 1
	}
	if om <= 0 {
		om = 1
	}
	return max(0, int(float64(cpus-rc)*oc)), max(0, int(float64(memMiB-rm)*om))
}
