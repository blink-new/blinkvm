//go:build linux

package jail

import (
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// The host architecture's table matches the kernel's numbers as golang.org/x/sys/unix carries them; run on each
// architecture (CI on x86-64, the Graviton host on arm64).
func TestHostSyscallTable(t *testing.T) {
	tbl, ok := SyscallsFor(runtime.GOARCH)
	if !ok {
		t.Skipf("no table for %s", runtime.GOARCH)
	}
	want := map[string]int{
		"mount": unix.SYS_MOUNT, "umount2": unix.SYS_UMOUNT2, "chroot": unix.SYS_CHROOT, "pivot_root": unix.SYS_PIVOT_ROOT,
		"setns": unix.SYS_SETNS, "unshare": unix.SYS_UNSHARE, "ptrace": unix.SYS_PTRACE,
		"open_by_handle_at": unix.SYS_OPEN_BY_HANDLE_AT, "process_vm_writev": unix.SYS_PROCESS_VM_WRITEV,
		"process_vm_readv": unix.SYS_PROCESS_VM_READV, "bpf": unix.SYS_BPF, "move_mount": unix.SYS_MOVE_MOUNT,
		"open_tree": unix.SYS_OPEN_TREE, "fsopen": unix.SYS_FSOPEN,
	}
	for name, nr := range want {
		if int(tbl.Escape[name]) != nr {
			t.Errorf("%s %s: table %d, kernel %d", tbl.Name, name, tbl.Escape[name], nr)
		}
	}
	allowed := map[string]int{"read": unix.SYS_READ, "write": unix.SYS_WRITE, "close": unix.SYS_CLOSE, "futex": unix.SYS_FUTEX}
	for name, nr := range allowed {
		if int(tbl.Allowed[name]) != nr {
			t.Errorf("%s %s: table %d, kernel %d", tbl.Name, name, tbl.Allowed[name], nr)
		}
	}
	if int(tbl.Socket) != unix.SYS_SOCKET {
		t.Errorf("%s socket: table %d, kernel %d", tbl.Name, tbl.Socket, unix.SYS_SOCKET)
	}
}
