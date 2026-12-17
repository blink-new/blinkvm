//go:build linux

// Command odr-isolation measures and checks the isolation layer on a host with /dev/kvm (run as root):
//
//	odr-isolation jail --golden D --kind root|jailer|native --n 50   time clones restored under each kind of jail
//	odr-isolation pair --golden D                                     boot two VMs in two jails at once and check
//	                                                                  neither can reach the other (a suite)
//	odr-isolation audit --pid P --jail DIR                            check one running VMM's descriptors and seccomp
//	odr-isolation net-build --kind tap|netns|ip --n 1000              time and size network slots of one kind
//	odr-isolation net-suite --kind tap|netns                          the slot policy checked from inside two guests, and
//	                                                                  TCP throughput from a guest
//	odr-isolation shared                                              the shared-host test: two teams' VMs through the
//	                                                                  daemon's launch path (rules of section 4.8)
//	odr-isolation density                                             N concurrent customer VMs on one shared host with
//	                                                                  full non-overcommitted disk quotas
//	odr-isolation stress                                              one team at full load beside another team's job
//	odr-isolation domain-build --n 50                                 what a trust domain's namespace costs
//	odr-isolation domain-tcp                                          TCP from a jailed VM through its domain's uplink
//	odr-isolation carryover                                           two jobs of one owner: the second finds nothing of the first
//	odr-isolation write-job --golden D [--own DIR]                     a job writing 20 GiB in a fresh VM, 10 runs (or on its own machine)
//	odr-isolation launcher                                            vm.SharedHost, launched the daemon's way
//	odr-isolation coldstart --golden D --disk nvme|gp3                what a private image copy costs a VM's start
//	odr-isolation fanout-check --vmm BIN --kernel FILE [--root DIR]   single-owner jailed fan-out checks (issue 447)
//	odr-isolation coresched                                           what one core-scheduling cookie per team costs
//	odr-isolation inspect --pid P                                     print what a VMM process holds (capabilities,
//	                                                                  files, namespaces, user) as JSON
//
// Results are JSON lines on stdout, in the format of bench/results.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: odr-isolation jail|pair|inspect [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "jail":
		err = cmdJail(os.Args[2:])
	case "inspect":
		err = cmdInspect(os.Args[2:])
	case "audit":
		err = cmdAudit(os.Args[2:])
	case "net-build":
		err = cmdNetBuild(os.Args[2:])
	case "net-suite":
		err = cmdNetSuite(os.Args[2:])
	case "guest-exec":
		err = cmdGuestExec(os.Args[2:])
	case "seccomp-check":
		err = cmdSeccompCheck(os.Args[2:])
	case "checkpoint-check":
		err = cmdCheckpointCheck(os.Args[2:])
	case "checkpoint-restart-check":
		err = cmdCheckpointRestartCheck(os.Args[2:])
	case "fanout-check":
		err = cmdFanoutCheck(os.Args[2:])
	case "domain-build":
		err = cmdDomainBuild(os.Args[2:])
	case "domain-tcp":
		err = cmdDomainTCP(os.Args[2:])
	case "shared":
		err = cmdShared(os.Args[2:])
	case "density":
		err = cmdDensity(os.Args[2:])
	case "stress":
		err = cmdStress(os.Args[2:])
	case "carryover":
		err = cmdCarryover(os.Args[2:])
	case "write-job":
		err = cmdWriteJob(os.Args[2:])
	case "refill":
		err = cmdRefill(os.Args[2:])
	case "launcher":
		err = cmdLauncher(os.Args[2:])
	case "coldstart":
		err = cmdColdStart(os.Args[2:])
	case "cookies":
		err = cmdCookies(os.Args[2:])
	case "coresched":
		err = cmdCoreSched(os.Args[2:])
	case "pair":
		err = cmdPair(os.Args[2:])
	case "probe-open":
		err = probeOpen(os.Args[2:])
	case "probe-abstract":
		err = probeAbstract(os.Args[2:])
	case "probe-tap":
		err = probeTap(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "odr-isolation:", err)
		os.Exit(1)
	}
}
