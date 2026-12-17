package vm

import (
	"strings"
	"testing"
)

// Every guest, whatever its template or init, boots with at least 65,536 inotify watches and 8,192 instances: the
// kernel applies sysctl.* arguments before the first process, and a golden carries them into clones.
func TestEveryGuestBootsWithRoomyInotifyLimits(t *testing.T) {
	for _, a := range []string{BootArgs(), bootArgsWith("/sbin/odr-init", nil), bootArgsWith("", []string{FanoutArg})} {
		for _, want := range []string{"rootflags=noinit_itable", "sysctl.fs.inotify.max_user_watches=524288", "sysctl.fs.inotify.max_user_instances=8192"} {
			if !strings.Contains(" "+a+" ", " "+want+" ") {
				t.Fatalf("boot args lack %q: %q", want, a)
			}
		}
	}
	if GuestInotifyWatches < 65536 || GuestInotifyInstances < 8192 {
		t.Fatalf("limits below 65,536 watches and 8,192 instances: %d watches, %d instances", GuestInotifyWatches, GuestInotifyInstances)
	}
}

func TestFanoutArgOnlyWhenGiven(t *testing.T) {
	if a := bootArgsWith("", nil); a != BootArgs() || strings.Contains(a, FanoutArg) {
		t.Fatalf("a golden without extra arguments boots with %q", a)
	}
	if a := bootArgsWith("", []string{FanoutArg}); !strings.HasSuffix(a, " "+FanoutArg) {
		t.Fatalf("fan-out on: %q", a)
	}
	if a := bootArgsWith("/sbin/odr-init", nil); !strings.HasSuffix(a, " init=/sbin/odr-init") || strings.Contains(a, FanoutArg) {
		t.Fatalf("a template's golden: %q", a)
	}
}
