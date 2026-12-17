//go:build linux

package jail

import (
	"fmt"
	"strings"
	"testing"
)

func TestCoreSchedulingIsRequiredExactlyOnHostsWithSiblingThreads(t *testing.T) {
	unavailable := func() (*CoreCookies, error) { return nil, fmt.Errorf("operation not permitted") }
	given := &CoreCookies{}
	available := func() (*CoreCookies, error) { return given, nil }
	never := func() (*CoreCookies, error) {
		t.Fatal("asked for cookies on a host without sibling threads")
		return nil, nil
	}

	// A host with sibling threads and no core scheduling refuses to jail.
	if cc, _, err := coreSchedulingFor(smtHost(t), unavailable); err == nil || cc != nil ||
		!strings.Contains(err.Error(), "never share a core") {
		t.Fatalf("an SMT host without core scheduling: %v %v", cc, err)
	}
	// Soft nosmt: siblings offline at start, but root can turn them on, so cookies are still required.
	softOff := host{control: "off", active: "0", possible: cpus(8), online: cpus(4), siblings: alone}.sysfs(t)
	if _, _, err := coreSchedulingFor(softOff, unavailable); err == nil {
		t.Fatal("a host with SMT turned off softly jailed without core scheduling")
	}
	// A host whose topology cannot be read counts as having sibling threads.
	unread := t.TempDir()
	if _, _, err := coreSchedulingFor(unread, unavailable); err == nil {
		t.Fatal("a host with no readable topology jailed without core scheduling")
	}
	if cc, why, err := coreSchedulingFor(unread, available); err != nil || cc != given || !strings.Contains(why, "could not be read") {
		t.Fatalf("unreadable topology with core scheduling: %v %q %v", cc, why, err)
	}
	// A host with sibling threads and core scheduling gets the cookies.
	if cc, why, err := coreSchedulingFor(smtHost(t), available); err != nil || cc != given || !strings.Contains(why, "one core-scheduling cookie per team") {
		t.Fatalf("an SMT host with core scheduling: %v %q %v", cc, why, err)
	}
	// A host without sibling threads jails with no cookies, and says so.
	cc, why, err := coreSchedulingFor(graviton(t), never)
	if err != nil || cc != nil || !strings.Contains(why, "no sibling threads") || !strings.Contains(why, "not needed") {
		t.Fatalf("Graviton: %v %q %v", cc, why, err)
	}
}
