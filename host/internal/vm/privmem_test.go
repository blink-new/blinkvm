//go:build privmem

// A measurement, not a unit test: restore real clones from a golden snapshot three ways and time each from the
// request to the first command done. Runs as root on a host with /dev/kvm and a golden snapshot (bench/store/golden.sh):
//
//		sudo PRIVMEM_GOLDEN=/srv/golden/ci PRIVMEM_RANGES=ranges.txt go test -tags privmem -run TestPrivateMemory -v ./internal/vm
//
//	  - shared: every clone maps the golden memory file itself (today's warm pools; the file is hot in the cache);
//	  - private: each clone maps its own reflinked copy (a host shared by teams, architecture 4.8 rule 3), cold;
//	  - private + read-ahead: the same, with one posix_fadvise(WILLNEED) per recorded range issued the moment the
//	    restore starts, while the VMM process is being created;
//	  - with PRIVMEM_RECORD=<file>: one more private clone records the pages its copy cached (this golden's own working
//	    set, written to the file), and the read-ahead runs again with those ranges.
//
// Prints one JSON line per clone. PRIVMEM_RANGES holds "<offset> <length>" lines in bytes.
package vm

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/netslot"
)

func TestPrivateMemory(t *testing.T) {
	golden := os.Getenv("PRIVMEM_GOLDEN")
	if golden == "" {
		t.Skip("PRIVMEM_GOLDEN not set")
	}
	n, _ := strconv.Atoi(os.Getenv("PRIVMEM_N"))
	if n == 0 {
		n = 10
	}
	var ranges [][2]int64
	if p := os.Getenv("PRIVMEM_RANGES"); p != "" {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var off, length int64
			if _, err := fmt.Sscan(strings.TrimSpace(sc.Text()), &off, &length); err == nil {
				ranges = append(ranges, [2]int64{off, length})
			}
		}
		f.Close()
	}
	work := filepath.Join(filepath.Dir(golden), "privmem")
	if err := os.MkdirAll(work, 0o750); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(work)
	up, err := netslot.Uplink()
	if err != nil {
		t.Fatal(err)
	}
	if err := netslot.SetupHost(up); err != nil {
		t.Fatal(err)
	}
	slot, err := netslot.Create(1)
	if err != nil {
		t.Fatal(err)
	}
	defer slot.Destroy()

	// A private copy of the snapshot: the disk and the memory file reflinked, the small state file copied.
	private := func(dir string) error {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
		for _, name := range []string{rootfsName, memName} {
			if err := Clone(filepath.Join(golden, name), filepath.Join(dir, name)); err != nil {
				return err
			}
		}
		b, err := os.ReadFile(filepath.Join(golden, stateName))
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, stateName), b, 0o640)
	}
	readahead := func(path string) time.Duration {
		t0 := time.Now()
		f, err := os.Open(path)
		if err != nil {
			return 0
		}
		defer f.Close()
		for _, r := range ranges {
			_ = unix.Fadvise(int(f.Fd()), r[0], r[1], unix.FADV_WILLNEED)
		}
		return time.Since(t0)
	}
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

	// Records which pages of a private copy the clone read, from the copy's own page cache, as ranges: the working set
	// of this golden snapshot and these commands.
	record := func(path string) [][2]int64 {
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()
		st, _ := f.Stat()
		m, err := unix.Mmap(int(f.Fd()), 0, int(st.Size()), unix.PROT_READ, unix.MAP_SHARED)
		if err != nil {
			return nil
		}
		defer unix.Munmap(m)
		vec := make([]byte, (len(m)+4095)/4096)
		if _, _, errno := unix.Syscall(unix.SYS_MINCORE, uintptr(unsafe.Pointer(&m[0])), uintptr(len(m)),
			uintptr(unsafe.Pointer(&vec[0]))); errno != 0 {
			return nil
		}
		var out [][2]int64
		for i, v := range vec {
			if v&1 == 0 {
				continue
			}
			off := int64(i) * 4096
			if n := len(out); n > 0 && out[n-1][0]+out[n-1][1] == off {
				out[n-1][1] += 4096
			} else {
				out = append(out, [2]int64{off, 4096})
			}
		}
		return out
	}

	modes := []string{"shared", "private", "private + read-ahead"}
	if m := os.Getenv("PRIVMEM_MODES"); m != "" {
		modes = strings.Split(m, ",")
	}
	command := "ls -la /usr/bin >/dev/null && cat /etc/os-release >/dev/null && id >/dev/null"
	if c := os.Getenv("PRIVMEM_COMMAND"); c != "" {
		command = c
	}
	if os.Getenv("PRIVMEM_RECORD") != "" {
		modes = append(modes, "record", "private + read-ahead (recorded)")
	}
	for _, mode := range modes {
		if mode == "record" {
			// One private clone runs the commands; the pages its copy cached become the ranges from here on.
			dir := filepath.Join(work, "record")
			if err := private(dir); err != nil {
				t.Fatal(err)
			}
			in, err := Restore(t.Context(), RestoreOptions{ID: "privmem-record", Golden: &Golden{Dir: dir}, WorkRoot: work, Slot: slot})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = in.Exec("true")
			_, _ = in.Exec("ls -la /usr/bin >/dev/null && cat /etc/os-release >/dev/null && id >/dev/null")
			ranges = record(filepath.Join(dir, memName))
			_ = in.Destroy()
			os.RemoveAll(dir)
			var bytes int64
			for _, r := range ranges {
				bytes += r[1]
			}
			line, _ := json.Marshal(map[string]any{"bench": "private_memory_recorded", "ranges": len(ranges), "bytes": bytes})
			fmt.Println(string(line))
			if p := os.Getenv("PRIVMEM_RECORD"); p != "" {
				f, _ := os.Create(p)
				for _, r := range ranges {
					fmt.Fprintf(f, "%d %d\n", r[0], r[1])
				}
				f.Close()
			}
			continue
		}
		for i := 0; i < n; i++ {
			dir := golden
			if mode != "shared" {
				dir = filepath.Join(work, fmt.Sprintf("copy-%d", i))
				if err := private(dir); err != nil {
					t.Fatal(err)
				}
			}
			raDone := make(chan time.Duration, 1)
			t0 := time.Now()
			if strings.HasPrefix(mode, "private + read-ahead") {
				go func() { raDone <- readahead(filepath.Join(dir, memName)) }()
			} else {
				raDone <- 0
			}
			in, err := Restore(t.Context(), RestoreOptions{
				ID: fmt.Sprintf("privmem-%d", i), Golden: &Golden{Dir: dir}, WorkRoot: work, Slot: slot,
			})
			if err != nil {
				t.Fatal(err)
			}
			agent := time.Since(t0)
			t1 := time.Now()
			if ev, err := in.Exec("true"); err != nil || ev.Kind != "exec" {
				t.Fatalf("exec: %v %+v", err, ev)
			}
			first := time.Since(t1)
			t2 := time.Now()
			// A command that touches more of the guest: a shell, a directory listing and a file read.
			if ev, err := in.Exec(command); err != nil || ev.Kind != "exec" {
				t.Fatalf("exec: %v %+v", err, ev)
			}
			second := time.Since(t2)
			total := time.Since(t0)
			ra := <-raDone
			_ = in.Destroy()
			if dir != golden {
				os.RemoveAll(dir)
			}
			line, _ := json.Marshal(map[string]any{
				"bench": "private_memory", "mode": mode, "run": i, "restore_to_agent_ms": ms(agent),
				"exec_true_ms": ms(first), "exec_shell_ms": ms(second), "request_to_commands_done_ms": ms(total),
				"readahead_call_ms": ms(ra), "ranges": len(ranges), "disk_ms": ms(in.Timings["disk"]),
				"vmm_ms": ms(in.Timings["vmm"]), "restored_ms": ms(in.Timings["restored"]),
			})
			fmt.Println(string(line))
		}
	}
}
