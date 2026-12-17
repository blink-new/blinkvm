package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/sbx"
)

// The unit's settings a planned stop needs (image/microvm/host-bootstrap.sh writes them): only the daemon gets the
// stop's SIGTERM, so its VMs stay up to be moved to local, systemd waits out the stop's budget before its kill, and
// whatever stopped the daemon, odr-hostd reset-caps lowers every VM's disk cap after it (a no-op on a host that is not
// jailed), so a cap raised for a checkpoint or a wake never outlives the daemon.
const (
	hostdUnit     = "odr-hostd.service"
	wantKillMode  = "mixed"
	wantStopPost  = "reset-caps"
	unitFixScript = `sudo mkdir -p /etc/systemd/system/odr-hostd.service.d && printf '[Service]\nKillMode=mixed\nTimeoutStopSec=150\nExecStopPost=/usr/local/bin/odr-hostd reset-caps --config /etc/odr/hostd.json\n' | sudo tee /etc/systemd/system/odr-hostd.service.d/stop.conf >/dev/null && sudo systemctl daemon-reload`
)

// unitSettings are what systemd reports of the daemon's unit for a stop.
type unitSettings struct {
	mode     string
	timeout  time.Duration
	stopPost string // ExecStopPost, as systemctl shows it
}

// checkUnit says what in the daemon's own systemd unit would lose sandboxes at a restart, or "" when nothing does (or
// the daemon does not run under systemd).
func checkUnit() string {
	if os.Getenv("INVOCATION_ID") == "" {
		return "" // not started by systemd
	}
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	unit := unitOf(string(b))
	if unit == "" {
		return ""
	}
	s, err := unitStopSettings(unit)
	if err != nil {
		return ""
	}
	return unitProblem(unit, s)
}

// unitStopSettings reads a unit's KillMode, TimeoutStopUSec and ExecStopPost from systemd.
func unitStopSettings(unit string) (unitSettings, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "show", "-p", "KillMode", "-p", "TimeoutStopUSec", "-p",
		"ExecStopPost", unit).Output()
	if err != nil {
		return unitSettings{}, err
	}
	var s unitSettings
	for _, line := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "KillMode":
			s.mode = v
		case "TimeoutStopUSec":
			if s.timeout, err = parseTimespan(v); err != nil {
				return unitSettings{}, err
			}
		case "ExecStopPost":
			s.stopPost += v
		}
	}
	return s, nil
}

// unitOf is the service a process runs in, from its /proc/self/cgroup ("0::/system.slice/odr-hostd.service").
func unitOf(cgroup string) string {
	for _, line := range strings.Split(cgroup, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		for p := parts[2]; p != "/" && p != "." && p != ""; p = path.Dir(p) {
			if strings.HasSuffix(path.Base(p), ".service") {
				return path.Base(p)
			}
		}
	}
	return ""
}

// unitProblem says what a unit's stop settings cost at a restart; "" when they are right.
func unitProblem(unit string, s unitSettings) string {
	mode, timeout := s.mode, s.timeout
	var bad []string
	if mode != wantKillMode {
		bad = append(bad, fmt.Sprintf("KillMode=%s (a restart signals its sandboxes' VMs with the daemon, and they end "+
			"before they move to local)", mode))
	}
	if timeout < sbx.UnitStopTimeout {
		bad = append(bad, fmt.Sprintf("TimeoutStopSec=%s (systemd kills the daemon before its stop's %s budget ends)",
			timeout, sbx.UnitStopTimeout))
	}
	if !strings.Contains(s.stopPost, wantStopPost) {
		bad = append(bad, "no ExecStopPost=odr-hostd reset-caps (a VM's disk cap raised for a checkpoint or a wake "+
			"would outlive a daemon that stopped)")
	}
	if len(bad) == 0 {
		return ""
	}
	return fmt.Sprintf("the unit %s has %s. Re-run the host bootstrap, or run: %s", unit, strings.Join(bad, " and "),
		unitFixScript)
}

// parseTimespan reads systemd's time span ("2min 30s", "1h", "500ms", "infinity").
func parseTimespan(v string) (time.Duration, error) {
	v = strings.TrimSpace(v)
	if v == "infinity" {
		return 1<<63 - 1, nil
	}
	units := []struct {
		suffix string
		d      time.Duration
	}{{"min", time.Minute}, {"ms", time.Millisecond}, {"us", time.Microsecond}, {"h", time.Hour}, {"s", time.Second}}
	var total time.Duration
	for _, f := range strings.Fields(v) {
		ok := false
		for _, u := range units {
			if n, found := strings.CutSuffix(f, u.suffix); found {
				x, err := strconv.ParseFloat(n, 64)
				if err != nil {
					return 0, fmt.Errorf("time span %q: %w", v, err)
				}
				total += time.Duration(x * float64(u.d))
				ok = true
				break
			}
		}
		if !ok {
			return 0, fmt.Errorf("time span %q: unknown unit in %q", v, f)
		}
	}
	return total, nil
}
