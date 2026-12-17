package vm

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

func TestFileMappings(t *testing.T) {
	maps := `7f0000000000-7f00c0000000 rw-p 00000000 103:01 42 /srv/golden/ci/mem
7f00c0000000-7f00c0001000 ---p 00000000 00:00 0
7f0100000000-7f0140000000 rw-p c0000000 103:01 42 /srv/golden/ci/mem
55d0000000-55d0001000 r-xp 00000000 103:01 7 /usr/local/bin/firecracker
`
	got, err := fileMappings(strings.NewReader(maps), "/srv/golden/ci/mem")
	if err != nil {
		t.Fatal(err)
	}
	want := []mapping{{0x7f0000000000, 0x7f00c0000000, 0}, {0x7f0100000000, 0x7f0140000000, 0xc0000000}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %+v", got)
	}
	if _, err := fileMappings(strings.NewReader(maps), "/other"); err == nil {
		t.Fatal("want an error when the file is not mapped")
	}
}

// fakePagemap is a page map: entry i describes the page at virtual address i*4096.
type fakePagemap []uint64

func (p fakePagemap) ReadAt(b []byte, off int64) (int, error) {
	for i := 0; i < len(b)/8; i++ {
		idx := int(off/8) + i
		var e uint64
		if idx < len(p) {
			e = p[idx]
		}
		binary.LittleEndian.PutUint64(b[i*8:], e)
	}
	return len(b), nil
}

func TestTouchedPagesAndList(t *testing.T) {
	const present, file = uint64(1) << 63, uint64(1) << 61
	pm := make(fakePagemap, 32)
	pm[2] = present | file // read
	pm[3] = present        // written (a private copy)
	pm[20] = present | file
	vmas := []mapping{{0, 8 * 4096, 0}, {16 * 4096, 32 * 4096, 0x100000}}
	pages, err := touchedPages(pm, vmas)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 3 || pages[2*4096] || !pages[3*4096] || pages[0x100000+4*4096] {
		t.Fatalf("pages = %v", pages)
	}
	path := filepath.Join(t.TempDir(), WorkingSetName)
	r, w, err := writeWorkingSet(path, pages)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	want := "R 2000\nW 3000\nR 104000\n"
	if r != 2 || w != 1 || !bytes.Equal(b, []byte(want)) {
		t.Fatalf("reads %d writes %d list %q", r, w, b)
	}
}

func TestAHungWorkingSetCommandEndsWithItsPreparation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	ran := 0
	hung := func(ctx context.Context, cmd string) (protocol.Event, error) {
		ran++
		if cmd == "node -v" {
			return protocol.Event{Kind: "exec"}, nil
		}
		<-ctx.Done() // a command that never answers: only the preparation's end stops the wait
		return protocol.Event{}, ctx.Err()
	}
	t0 := time.Now()
	err := runWorkingSet(ctx, hung, []string{"node -v", "sleep infinity", "node -v"})
	if !errors.Is(err, context.DeadlineExceeded) || ran != 2 || time.Since(t0) > 5*time.Second {
		t.Fatalf("hung command: %v after %d commands in %s", err, ran, time.Since(t0))
	}
}
