package main

import (
	"fmt"
	"os"
	"os/exec"

	"github.com/blink-new/blinkvm/host/internal/hostlink"
)

// cmdRestart is `sudo odr-hostd restart`: a restart of the daemon that comes back. It refuses while the unit lacks
// the stop's settings (KillMode=mixed and a long enough TimeoutStopSec), since such a restart ends every sandbox's VM
// at once. It then writes the restart mark (hostlink.RestartMarker) and runs `systemctl restart odr-hostd`; the
// stopping daemon reads the mark and says goodbye on its host link, so the controller answers its carried calls 503
// host_stopping, which the SDKs wait out.
func cmdRestart(_ []string) error {
	if os.Geteuid() == 0 {
		if err := restartGate(unitStopSettings); err != nil {
			return err
		}
	}
	return hostlink.MarkedRestart(os.Geteuid(), hostlink.RestartMarker, func(name string, args ...string) error {
		c := exec.Command(name, args...)
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		return c.Run()
	})
}

// restartGate refuses a restart while the unit's stop settings would lose sandboxes, with the line that fixes them.
func restartGate(settings func(unit string) (unitSettings, error)) error {
	s, err := settings(hostdUnit)
	if err != nil {
		return fmt.Errorf("reading the %s unit's stop settings: %w", hostdUnit, err)
	}
	if p := unitProblem(hostdUnit, s); p != "" {
		return fmt.Errorf("restart refused: %s", p)
	}
	return nil
}
