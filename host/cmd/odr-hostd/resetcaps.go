package main

import (
	"flag"
	"fmt"
	"os/exec"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// cmdResetCaps gives every VM cgroup on the host the guest's disk cap again. The daemon's unit runs it whenever the
// daemon stops (ExecStopPost), so a cap raised for a checkpoint or a wake's window never outlives the daemon; a
// starting daemon does the same before anything else. It reads no configuration, so a broken one cannot stop it:
// --config is accepted for the unit's line and ignored.
func cmdResetCaps(args []string) error {
	fs := flag.NewFlagSet("reset-caps", flag.ExitOnError)
	_ = fs.String("config", "/etc/odr/hostd.json", "ignored: the reset needs no configuration")
	_ = fs.Parse(args)
	n, err := resetCaps()
	if err != nil {
		return err
	}
	fmt.Printf("reset the disk cap of %d VMs\n", n)
	return nil
}

// resetCaps (a variable, so a test can watch the start order) lowers every VM cgroup's disk cap to the guest's, on the devices each names, with the shared host's
// defaults: the jails' cgroup parent, and the VMM on the PATH for the guest's cap (without it the cap is gp3's whole,
// never above the guest's).
var resetCaps = func() (int, error) {
	vmm, _ := exec.LookPath("firecracker")
	return vm.ResetCaps(vm.SharedConfig{Jails: jail.Config{VMM: vmm}})
}
