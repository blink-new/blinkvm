package jail

import "testing"

// A filter in the shape the VMM's compiler emits: check the architecture, allow read (0) and write (1) only when the
// first argument is 1, kill everything else.
var tinyFilter = []Instruction{
	{Code: 0x20, K: 4}, // ld [arch]
	{Code: 0x15, Jt: 1, Jf: 0, K: AuditArchX8664}, // jeq x86-64
	{Code: 0x06, K: SeccompRetKillProcess},        // ret kill
	{Code: 0x20, K: 0},                            // ld [nr]
	{Code: 0x15, Jt: 2, Jf: 0, K: 0},              // jeq read -> args
	{Code: 0x15, Jt: 1, Jf: 0, K: 1},              // jeq write -> args
	{Code: 0x06, K: SeccompRetKillProcess},        // ret kill
	{Code: 0x20, K: 16},                           // ld [args[0] low]
	{Code: 0x15, Jt: 0, Jf: 1, K: 1},              // jeq 1
	{Code: 0x06, K: SeccompRetAllow},              // ret allow
	{Code: 0x06, K: SeccompRetErrno | 1},          // ret errno EPERM
}

func TestRunFilter(t *testing.T) {
	for _, c := range []struct {
		name    string
		d       SeccompData
		refused bool
	}{
		{"read fd 1", SeccompData{Nr: 0, Arch: AuditArchX8664, Args: [6]uint64{1}}, false},
		{"write fd 2", SeccompData{Nr: 1, Arch: AuditArchX8664, Args: [6]uint64{2}}, true},
		{"mount", SeccompData{Nr: 165, Arch: AuditArchX8664}, true},
		{"read from another architecture", SeccompData{Nr: 0, Arch: 0x40000003, Args: [6]uint64{1}}, true},
	} {
		r, err := RunFilter(tinyFilter, c.d)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if Refuses(r) != c.refused {
			t.Errorf("%s: result %#x, refused %v, want %v", c.name, r, Refuses(r), c.refused)
		}
	}
	// Two filters: the stricter result wins.
	refused, _, err := EffectiveRefuses([][]Instruction{{{Code: 0x06, K: SeccompRetAllow}}, tinyFilter},
		SeccompData{Nr: 165, Arch: AuditArchX8664})
	if err != nil || !refused {
		t.Fatalf("stacked filters: refused %v, %v", refused, err)
	}
}

// An arm64 filter of the same shape: read (63) and write (64) on fd 1, everything else killed, other architectures
// killed outright. Checked with the arm64 table it refuses every escape call and allows a call the VMM makes; checked
// with the x86-64 table it refuses everything, which is why the audit needs one allowed call before it trusts a refusal.
var tinyArm64Filter = []Instruction{
	{Code: 0x20, K: 4},
	{Code: 0x15, Jt: 1, Jf: 0, K: AuditArchAArch64},
	{Code: 0x06, K: SeccompRetKillProcess},
	{Code: 0x20, K: 0},
	{Code: 0x15, Jt: 2, Jf: 0, K: 63},
	{Code: 0x15, Jt: 1, Jf: 0, K: 64},
	{Code: 0x06, K: SeccompRetKillProcess},
	{Code: 0x20, K: 16},
	{Code: 0x15, Jt: 0, Jf: 1, K: 1},
	{Code: 0x06, K: SeccompRetAllow},
	{Code: 0x06, K: SeccompRetErrno | 1},
}

func TestSyscallTables(t *testing.T) {
	allowsOne := func(tbl Syscalls, f []Instruction) bool {
		for _, nr := range tbl.Allowed {
			if r, err := RunFilter(f, SeccompData{Nr: nr, Arch: tbl.Arch, Args: [6]uint64{1, 129}}); err == nil && !Refuses(r) {
				return true
			}
		}
		return false
	}
	for _, c := range []struct {
		tbl Syscalls
		f   []Instruction
	}{{X8664, tinyFilter}, {AArch64, tinyArm64Filter}} {
		if !allowsOne(c.tbl, c.f) {
			t.Errorf("%s: its own filter allows none of %v", c.tbl.Name, c.tbl.Allowed)
		}
		for name, nr := range c.tbl.Escape {
			if r, _ := RunFilter(c.f, SeccompData{Nr: nr, Arch: c.tbl.Arch}); !Refuses(r) {
				t.Errorf("%s: %s allowed", c.tbl.Name, name)
			}
		}
		if len(c.tbl.Escape) != 14 || len(c.tbl.NetworkCalls()) != 24 {
			t.Errorf("%s: %d escape calls, %d sockets", c.tbl.Name, len(c.tbl.Escape), len(c.tbl.NetworkCalls()))
		}
	}
	// The wrong table on an arm64 filter: every call refused, and the allowed-call guard notices.
	if allowsOne(X8664, tinyArm64Filter) {
		t.Error("the x86-64 table found an allowed call in an arm64 filter")
	}
	if tbl, ok := SyscallsFor("arm64"); !ok || tbl.Arch != AuditArchAArch64 {
		t.Error("no arm64 table")
	}
	if _, ok := SyscallsFor("riscv64"); ok {
		t.Error("a table for an architecture without one")
	}
}
