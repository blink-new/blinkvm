package jail

import (
	"encoding/binary"
	"fmt"
)

// A classic BPF interpreter for seccomp filters, so the isolation suite can ask the filter a VMM actually loaded
// whether it refuses a system call, on every thread and for every VMM version, instead of trusting a source file.

// Instruction is one classic BPF instruction (struct sock_filter).
type Instruction struct {
	Code   uint16
	Jt, Jf uint8
	K      uint32
}

// SeccompData is what a seccomp filter reads (struct seccomp_data).
type SeccompData struct {
	Nr   int32
	Arch uint32
	IP   uint64
	Args [6]uint64
}

func (d SeccompData) bytes() []byte {
	b := make([]byte, 64)
	binary.LittleEndian.PutUint32(b[0:], uint32(d.Nr))
	binary.LittleEndian.PutUint32(b[4:], d.Arch)
	binary.LittleEndian.PutUint64(b[8:], d.IP)
	for i, a := range d.Args {
		binary.LittleEndian.PutUint64(b[16+8*i:], a)
	}
	return b
}

// Seccomp return actions (the top 16 bits of a filter's result).
const (
	SeccompRetKillProcess = 0x80000000
	SeccompRetKillThread  = 0x00000000
	SeccompRetTrap        = 0x00030000
	SeccompRetErrno       = 0x00050000
	SeccompRetUserNotif   = 0x7fc00000
	SeccompRetTrace       = 0x7ff00000
	SeccompRetLog         = 0x7ffc0000
	SeccompRetAllow       = 0x7fff0000
	seccompRetActionFull  = 0xffff0000
)

// AuditArchX8664 is the architecture value x86-64 system calls carry.
const AuditArchX8664 = 0xc000003e

// Refuses reports whether a seccomp result stops the call: anything but allow, log, trace or a user notification.
func Refuses(ret uint32) bool {
	switch ret & seccompRetActionFull {
	case SeccompRetAllow, SeccompRetLog, SeccompRetTrace, SeccompRetUserNotif:
		return false
	}
	return true
}

// RunFilter evaluates a seccomp filter against one call.
func RunFilter(prog []Instruction, d SeccompData) (uint32, error) {
	data := d.bytes()
	var a, x uint32
	var mem [16]uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		load := func(off uint32) (uint32, error) {
			if off%4 != 0 || off+4 > uint32(len(data)) {
				return 0, fmt.Errorf("pc %d: load at %d is outside seccomp_data", pc, off)
			}
			return binary.LittleEndian.Uint32(data[off:]), nil
		}
		src := in.K
		if in.Code&0x08 != 0 { // BPF_X
			src = x
		}
		switch in.Code & 0x07 {
		case 0x00: // BPF_LD
			switch in.Code & 0xe0 {
			case 0x20: // BPF_ABS
				v, err := load(in.K)
				if err != nil {
					return 0, err
				}
				a = v
			case 0x80: // BPF_LEN
				a = uint32(len(data))
			case 0x00: // BPF_IMM
				a = in.K
			case 0x60: // BPF_MEM
				a = mem[in.K&15]
			default:
				return 0, fmt.Errorf("pc %d: unsupported load %#x", pc, in.Code)
			}
		case 0x01: // BPF_LDX
			switch in.Code & 0xe0 {
			case 0x80:
				x = uint32(len(data))
			case 0x00:
				x = in.K
			case 0x60:
				x = mem[in.K&15]
			default:
				return 0, fmt.Errorf("pc %d: unsupported ldx %#x", pc, in.Code)
			}
		case 0x02: // BPF_ST
			mem[in.K&15] = a
		case 0x03: // BPF_STX
			mem[in.K&15] = x
		case 0x04: // BPF_ALU
			switch in.Code & 0xf0 {
			case 0x00:
				a += src
			case 0x10:
				a -= src
			case 0x20:
				a *= src
			case 0x30:
				if src == 0 {
					return 0, nil
				}
				a /= src
			case 0x40:
				a |= src
			case 0x50:
				a &= src
			case 0x60:
				a <<= src
			case 0x70:
				a >>= src
			case 0x80:
				a = -a
			case 0x90:
				if src == 0 {
					return 0, nil
				}
				a %= src
			case 0xa0:
				a ^= src
			default:
				return 0, fmt.Errorf("pc %d: unsupported alu %#x", pc, in.Code)
			}
		case 0x05: // BPF_JMP
			var take bool
			switch in.Code & 0xf0 {
			case 0x00: // JA
				pc += int(in.K)
				continue
			case 0x10:
				take = a == src
			case 0x20:
				take = a > src
			case 0x30:
				take = a >= src
			case 0x40:
				take = a&src != 0
			default:
				return 0, fmt.Errorf("pc %d: unsupported jump %#x", pc, in.Code)
			}
			if take {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case 0x06: // BPF_RET
			if in.Code&0x18 == 0x10 { // BPF_A
				return a, nil
			}
			return in.K, nil
		case 0x07: // BPF_MISC
			if in.Code&0xf8 == 0x00 { // TAX
				x = a
			} else { // TXA
				a = x
			}
		}
	}
	return 0, fmt.Errorf("filter ran off its end")
}

// EffectiveRefuses evaluates every filter a thread holds (the kernel runs them all and the strictest result wins) and
// reports whether the call is refused, with each filter's result.
func EffectiveRefuses(filters [][]Instruction, d SeccompData) (bool, []uint32, error) {
	var rets []uint32
	refused := false
	for _, f := range filters {
		r, err := RunFilter(f, d)
		if err != nil {
			return false, rets, err
		}
		rets = append(rets, r)
		refused = refused || Refuses(r)
	}
	return refused, rets, nil
}

// Syscalls is one architecture's numbers for what the audit checks. A filter is always tried with the host's own
// architecture value: a filter that refuses calls of another architecture outright would pass a check made with the
// wrong table without ever reading its rules.
type Syscalls struct {
	Name string
	// Arch is the value seccomp_data.arch carries for the architecture's native calls.
	Arch uint32
	// Escape are the calls a jailed VMM must never be allowed: each could leave, widen or look past its jail (mount
	// table changes, a new root, joining or creating namespaces, reading or writing other processes, opening a file by
	// handle outside the root, loading kernel programs).
	Escape map[string]int32
	// Allowed are calls VMM threads make: each thread's filter must allow at least one, or it refuses every call of
	// this architecture (the wrong table, or a filter that kills other architectures outright) and the escape checks
	// would prove nothing.
	Allowed map[string]int32
	// Socket is socket()'s number.
	Socket int32
}

// AuditArchAArch64 is the architecture value arm64 system calls carry.
const AuditArchAArch64 = 0xc00000b7

// X8664 is the x86-64 table (arch/x86/entry/syscalls/syscall_64.tbl).
var X8664 = Syscalls{Name: "x86-64", Arch: AuditArchX8664, Socket: 41,
	Escape: map[string]int32{
		"mount": 165, "umount2": 166, "chroot": 161, "pivot_root": 155, "setns": 308, "unshare": 272, "ptrace": 101,
		"open_by_handle_at": 304, "process_vm_writev": 311, "process_vm_readv": 310, "bpf": 321,
		"move_mount": 429, "open_tree": 428, "fsopen": 430,
	},
	Allowed: map[string]int32{"read": 0, "write": 1, "close": 3, "futex": 202},
}

// AArch64 is the arm64 table (include/uapi/asm-generic/unistd.h).
var AArch64 = Syscalls{Name: "arm64", Arch: AuditArchAArch64, Socket: 198,
	Escape: map[string]int32{
		"mount": 40, "umount2": 39, "chroot": 51, "pivot_root": 41, "setns": 268, "unshare": 97, "ptrace": 117,
		"open_by_handle_at": 265, "process_vm_writev": 271, "process_vm_readv": 270, "bpf": 280,
		"move_mount": 429, "open_tree": 428, "fsopen": 430,
	},
	Allowed: map[string]int32{"read": 63, "write": 64, "close": 57, "futex": 98},
}

// SyscallsFor returns the table of a Go architecture name (runtime.GOARCH), or false for one the audit cannot check.
func SyscallsFor(goarch string) (Syscalls, bool) {
	switch goarch {
	case "amd64":
		return X8664, true
	case "arm64":
		return AArch64, true
	}
	return Syscalls{}, false
}

// NetworkCalls are socket() calls a VMM must be refused, so that a VMM cannot open a socket outside unix sockets:
// IPv4, IPv6, netlink (interface and firewall changes) and raw packets. Each is tried with the exact type and protocol
// the VMM's own unix socket uses and with plain ones, so an argument rule cannot let one through.
func (t Syscalls) NetworkCalls() map[string]SeccompData {
	out := map[string]SeccompData{}
	for name, domain := range map[string]uint64{"AF_INET": 2, "AF_INET6": 10, "AF_NETLINK": 16, "AF_PACKET": 17} {
		for _, typ := range []uint64{1, 2, 3, 0x80001, 0x80002, 0x80003} {
			out[fmt.Sprintf("socket(%s, %#x)", name, typ)] = SeccompData{Nr: t.Socket, Arch: t.Arch, Args: [6]uint64{domain, typ, 0}}
		}
	}
	return out
}
