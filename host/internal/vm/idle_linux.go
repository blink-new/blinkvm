//go:build linux

package vm

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
)

// The pages a guest used recently, for the working set a wake reads ahead (issue 519). The kernel's idle page tracking
// (/sys/kernel/mm/page_idle/bitmap, one bit per page frame) clears a page's idle bit when it is accessed, guest accesses
// through KVM included. markIdle sets the bit on every page of the VM's memory file the VMM has in memory, once the VM
// runs again; at the next checkpoint, recentPages returns the pages whose bit was cleared since, and those the guest
// faulted in since (a new page frame starts not idle).

const pageIdleBitmap = "/sys/kernel/mm/page_idle/bitmap"

// frames returns, by file offset, the page frame of every page of memFile the VMM has in memory.
func frames(pid int, memFile string) (map[uint64]uint64, error) {
	path, err := filepath.EvalSymlinks(memFile)
	if err != nil {
		return nil, err
	}
	maps, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	defer maps.Close()
	vmas, err := fileMappings(maps, path)
	if err != nil {
		return nil, err
	}
	pm, err := os.Open(fmt.Sprintf("/proc/%d/pagemap", pid))
	if err != nil {
		return nil, err
	}
	defer pm.Close()
	out := map[uint64]uint64{}
	buf := make([]byte, 8*4096)
	for _, m := range vmas {
		for va := m.start; va < m.end; {
			n := min((m.end-va)/4096, 4096)
			b := buf[:n*8]
			if _, err := pm.ReadAt(b, int64(va/4096*8)); err != nil {
				return nil, err
			}
			for i := uint64(0); i < n; i++ {
				e := binary.LittleEndian.Uint64(b[i*8:])
				if e&(1<<63) == 0 { // not present
					continue
				}
				if pfn := e & (1<<55 - 1); pfn != 0 { // 0 without CAP_SYS_ADMIN
					out[m.offset+(va-m.start)+i*4096] = pfn
				}
			}
			va += n * 4096
		}
	}
	return out, nil
}

// markIdle sets the idle bit of every page of the VM's memory file the VMM has in memory.
func markIdle(pid int, memFile string) error {
	fr, err := frames(pid, memFile)
	if err != nil {
		return err
	}
	words := map[uint64]uint64{}
	for _, pfn := range fr {
		words[pfn/64] |= 1 << (pfn % 64)
	}
	f, err := os.OpenFile(pageIdleBitmap, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	var b [8]byte
	for w, bits := range words {
		binary.LittleEndian.PutUint64(b[:], bits)
		if _, err := f.WriteAt(b[:], int64(w*8)); err != nil {
			return err
		}
	}
	return nil
}

// recentPages returns the file offsets of the pages the VM accessed since markIdle: present now, with the idle bit clear.
func recentPages(pid int, memFile string) (map[uint64]bool, error) {
	fr, err := frames(pid, memFile)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(pageIdleBitmap)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cache := map[uint64]uint64{}
	var b [8]byte
	out := map[uint64]bool{}
	for off, pfn := range fr {
		w := pfn / 64
		bits, ok := cache[w]
		if !ok {
			if _, err := f.ReadAt(b[:], int64(w*8)); err != nil {
				return nil, err
			}
			bits = binary.LittleEndian.Uint64(b[:])
			cache[w] = bits
		}
		if bits&(1<<(pfn%64)) == 0 {
			out[off] = false
		}
	}
	return out, nil
}

// TrackRecent marks the running VM's pages idle in the background so its next checkpoint knows what it used.
func (in *Instance) TrackRecent() { in.trackRecent() }

// trackRecent marks the VM's pages idle in the background once it runs, so its next checkpoint knows what it used.
// Best effort: a kernel without idle page tracking leaves the working set at the image's.
func (in *Instance) trackRecent() {
	if !in.checkpointable || in.Jail == nil || in.Proc == nil {
		return
	}
	pid, mapped := in.Proc.Cmd.Process.Pid, in.mapped
	go func() { _ = markIdle(pid, mapped) }()
}
