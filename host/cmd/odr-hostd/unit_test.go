package main

import (
	"strings"
	"testing"
	"time"
)

func TestAUnitWithoutTheStopSettingsIsReported(t *testing.T) {
	if got := unitOf("0::/system.slice/odr-hostd.service\n"); got != "odr-hostd.service" {
		t.Fatalf("unit: %q", got)
	}
	if got := unitOf("0::/system.slice/odr-hostd.service/vm/7\n"); got != "odr-hostd.service" {
		t.Fatalf("unit from a child cgroup: %q", got)
	}
	if got := unitOf("0::/user.slice\n"); got != "" {
		t.Fatalf("no service: %q", got)
	}
	for in, want := range map[string]time.Duration{"2min 30s": 150 * time.Second, "1min 30s": 90 * time.Second,
		"500ms": 500 * time.Millisecond, "1h": time.Hour, "150s": 150 * time.Second} {
		if got, err := parseTimespan(in); err != nil || got != want {
			t.Fatalf("parseTimespan(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := parseTimespan("3 fortnights"); err == nil {
		t.Fatal("an unknown unit was accepted")
	}
	if p := unitProblem("odr-hostd.service", unitSettings{"mixed", 150 * time.Second, "/usr/local/bin/odr-hostd reset-caps --config /etc/odr/hostd.json"}); p != "" {
		t.Fatalf("the bootstrap's unit: %q", p)
	}
	p := unitProblem("odr-hostd.service", unitSettings{"control-group", 90 * time.Second, ""})
	for _, want := range []string{"KillMode=control-group", "TimeoutStopSec=1m30s", "KillMode=mixed", "daemon-reload",
		"no ExecStopPost=odr-hostd reset-caps", "ExecStopPost=/usr/local/bin/odr-hostd reset-caps"} {
		if !strings.Contains(p, want) {
			t.Fatalf("an old unit's problem lacks %q: %q", want, p)
		}
	}
	if p := unitProblem("odr-hostd.service", unitSettings{"mixed", 90 * time.Second, "/usr/local/bin/odr-hostd reset-caps --config /etc/odr/hostd.json"}); !strings.Contains(p, "TimeoutStopSec") ||
		strings.Contains(p, "KillMode=mixed (") {
		t.Fatalf("a short timeout alone: %q", p)
	}
}

func TestRestartRefusesAUnitWithoutTheStopSettings(t *testing.T) {
	stop := "{ path=/usr/local/bin/odr-hostd ; argv[]=/usr/local/bin/odr-hostd reset-caps --config /etc/odr/hostd.json ; }"
	if err := restartGate(func(string) (unitSettings, error) { return unitSettings{"mixed", 150 * time.Second, stop}, nil }); err != nil {
		t.Fatalf("the bootstrap's unit: %v", err)
	}
	err := restartGate(func(string) (unitSettings, error) { return unitSettings{"control-group", 90 * time.Second, ""}, nil })
	if err == nil || !strings.Contains(err.Error(), "refused") || !strings.Contains(err.Error(), "daemon-reload") {
		t.Fatalf("an old unit: %v", err)
	}
	// A unit an older bootstrap wrote, with the stop settings but no reset after a stop: refused, with the fix.
	err = restartGate(func(string) (unitSettings, error) { return unitSettings{"mixed", 150 * time.Second, ""}, nil })
	if err == nil || !strings.Contains(err.Error(), "ExecStopPost=/usr/local/bin/odr-hostd reset-caps") {
		t.Fatalf("a unit without ExecStopPost: %v", err)
	}
}
