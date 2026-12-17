package vm

import (
	"strings"
	"testing"
)

func TestTheVMMLogKeepsOnlyTheVMMsLastErrors(t *testing.T) {
	l := &vmmLog{}
	_, _ = l.Write([]byte("[    1.000000] guest kernel line on the serial console\n2026-12-08T02:00:00.000000000 [anonymous-instance:fc_vcpu 0:ERR"))
	_, _ = l.Write([]byte("OR:src/vmm/src/vstate/vcpu/mod.rs:599] Unexpected exit reason on vcpu run: KVM_EXIT_FAIL_ENTRY\n"))
	if got := l.last(); !strings.Contains(got, "KVM_EXIT_FAIL_ENTRY") || strings.Contains(got, "guest kernel") {
		t.Fatalf("last error line %q", got)
	}
	for i := 0; i < 10; i++ {
		_, _ = l.Write([]byte("x [i:main:ERROR:a.rs:1] error " + strings.Repeat("y", 400) + "\n"))
	}
	if len(l.lines) != vmmLogLines || len(l.last()) != vmmLogLineMax {
		t.Fatalf("kept %d lines, last %d bytes", len(l.lines), len(l.last()))
	}
	_, _ = l.Write([]byte(strings.Repeat("z", 10*vmmLogPartialMax)))
	if len(l.partial) > vmmLogPartialMax {
		t.Fatalf("an endless line grew the buffer to %d bytes", len(l.partial))
	}
}
