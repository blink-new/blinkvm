package vm

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// WorkingSetName is the golden's recorded working set, next to its memory file: one "R|W <hex file offset>" line per
// 4 KiB page a fresh clone touched through its first commands, W for pages it wrote (format prepopulate-v1, which the
// store's loader checks and the engine's VMM patch 0001 reads).
const WorkingSetName = "working-set.list"

const faultAround = "/sys/kernel/debug/fault_around_bytes"

// runWorkingSet runs the working-set commands one after another under ctx: its end (the golden's preparation deadline,
// a cancel) ends the wait for a command, so a hung command never holds the preparation past it.
func runWorkingSet(ctx context.Context, exec func(context.Context, string) (protocol.Event, error), commands []string) error {
	for _, c := range commands {
		ev, err := exec(ctx, c)
		if err != nil {
			return fmt.Errorf("working set: command %q: %w %s", c, err, ev.Detail)
		}
		if ev.Kind != "exec" {
			return fmt.Errorf("working set: command %q: %s %s", c, ev.Kind, ev.Detail)
		}
	}
	return nil
}

// RecordWorkingSet restores one clone of g, runs commands in it, scans which pages of the golden memory file its VMM
// mapped (read) or copied (written), writes them to g.Dir/working-set.list and destroys the clone.
//
// A mapped page is a touched page only when the file is held in 4 KiB pages and fault-around maps one page per fault:
// Linux maps a whole large folio on a read fault, and file systems keep large files in large folios (an XFS golden
// gave a list three times too long). So the clone maps a copy of the memory file on a private tmpfs mounted with
// huge pages off, fault-around is set to one page for the run, and both are undone afterwards.
func RecordWorkingSet(ctx context.Context, g *Golden, o RestoreOptions, commands []string) (reads, writes int, err error) {
	if old, err := os.ReadFile(faultAround); err == nil {
		if os.WriteFile(faultAround, []byte("4096"), 0) == nil {
			defer os.WriteFile(faultAround, old, 0)
		}
	}
	view, cleanup, err := smallPageView(g)
	if err != nil {
		return 0, 0, err
	}
	defer cleanup()
	o.Golden = view
	in, err := Restore(ctx, o)
	if err != nil {
		return 0, 0, err
	}
	defer in.Destroy()
	if err := runWorkingSet(ctx, func(ctx context.Context, c string) (protocol.Event, error) {
		return in.ExecContext(ctx, c, DefaultExecTimeout)
	}, commands); err != nil {
		return 0, 0, err
	}
	if err := in.Pause(ctx); err != nil {
		return 0, 0, err
	}
	pid := in.Proc.Cmd.Process.Pid
	maps, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return 0, 0, err
	}
	defer maps.Close()
	mem, err := filepath.EvalSymlinks(filepath.Join(view.Dir, memName))
	if err != nil {
		return 0, 0, err
	}
	vmas, err := fileMappings(maps, mem)
	if err != nil {
		return 0, 0, err
	}
	pagemap, err := os.Open(fmt.Sprintf("/proc/%d/pagemap", pid))
	if err != nil {
		return 0, 0, err
	}
	defer pagemap.Close()
	pages, err := touchedPages(pagemap, vmas)
	if err != nil {
		return 0, 0, err
	}
	return writeWorkingSet(filepath.Join(g.Dir, WorkingSetName), pages)
}

// mapping is one mapping of the memory file in a process: its address range and the file offset at its start.
type mapping struct{ start, end, offset uint64 }

// fileMappings reads /proc/<pid>/maps and returns the mappings of path.
func fileMappings(maps io.Reader, path string) ([]mapping, error) {
	var out []mapping
	sc := bufio.NewScanner(maps)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[5] != path {
			continue
		}
		lo, hi, ok := strings.Cut(f[0], "-")
		if !ok {
			continue
		}
		s, err1 := strconv.ParseUint(lo, 16, 64)
		e, err2 := strconv.ParseUint(hi, 16, 64)
		off, err3 := strconv.ParseUint(f[2], 16, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		out = append(out, mapping{s, e, off})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no mapping of %s", path)
	}
	return out, sc.Err()
}

// touchedPages reads the page map over the mappings and returns, by file offset, whether each present page was
// written (no longer the file's page: bit 61 clear) or only read.
func touchedPages(pagemap io.ReaderAt, vmas []mapping) (map[uint64]bool, error) {
	out := map[uint64]bool{}
	buf := make([]byte, 8*4096)
	for _, m := range vmas {
		for va := m.start; va < m.end; {
			n := min((m.end-va)/4096, 4096)
			b := buf[:n*8]
			if _, err := pagemap.ReadAt(b, int64(va/4096*8)); err != nil {
				return nil, err
			}
			for i := uint64(0); i < n; i++ {
				e := binary.LittleEndian.Uint64(b[i*8:])
				if e&(1<<63) == 0 {
					continue
				}
				out[m.offset+(va-m.start)+i*4096] = e&(1<<61) == 0
			}
			va += n * 4096
		}
	}
	return out, nil
}

// writeWorkingSet writes the list in file order and returns how many pages were read and written.
func writeWorkingSet(path string, pages map[uint64]bool) (reads, writes int, err error) {
	offs := make([]uint64, 0, len(pages))
	for off := range pages {
		offs = append(offs, off)
	}
	sort.Slice(offs, func(i, j int) bool { return offs[i] < offs[j] })
	var sb strings.Builder
	for _, off := range offs {
		k := 'R'
		if pages[off] {
			k = 'W'
			writes++
		} else {
			reads++
		}
		fmt.Fprintf(&sb, "%c %x\n", k, off)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(sb.String()), 0o644); err != nil {
		return 0, 0, err
	}
	return reads, writes, os.Rename(tmp, path)
}

// smallPageView makes a golden directory whose memory file is a copy on a private tmpfs in 4 KiB pages, with the state
// and disk linked from g, and returns it with a function that unmounts and removes it.
func smallPageView(g *Golden) (*Golden, func(), error) {
	dir := g.Dir + ".small-pages"
	mnt := filepath.Join(dir, "tmpfs")
	cleanup := func() {
		_ = exec.Command("umount", mnt).Run()
		_ = os.RemoveAll(dir)
	}
	cleanup()
	if err := os.MkdirAll(mnt, 0o700); err != nil {
		return nil, nil, err
	}
	st, err := os.Stat(filepath.Join(g.Dir, memName))
	if err != nil {
		return nil, nil, err
	}
	size := fmt.Sprintf("size=%d,huge=never,mode=0700", st.Size()+(64<<20))
	if out, err := exec.Command("mount", "-t", "tmpfs", "-o", size, "odr-working-set", mnt).CombinedOutput(); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("mount a small-page tmpfs: %v: %s", err, out)
	}
	if out, err := exec.Command("cp", "--sparse=always", filepath.Join(g.Dir, memName), filepath.Join(mnt, memName)).CombinedOutput(); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("copy the memory file: %v: %s", err, out)
	}
	steps := []error{
		os.Symlink(filepath.Join(mnt, memName), filepath.Join(dir, memName)),
		os.Link(filepath.Join(g.Dir, stateName), filepath.Join(dir, stateName)),
		os.Link(filepath.Join(g.Dir, rootfsName), filepath.Join(dir, rootfsName)),
	}
	for _, err := range steps {
		if err != nil {
			cleanup()
			return nil, nil, err
		}
	}
	view := *g
	view.Dir, view.Disks = dir, nil
	return &view, cleanup, nil
}
