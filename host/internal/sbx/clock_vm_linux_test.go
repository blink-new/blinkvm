//go:build linux

package sbx

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// TestRealGuestClockMatchesTheHost restores real VMs from a sandbox template's golden taken at least a minute earlier
// and checks the guest's `date +%s%N` against the host's clock on every path that hands a sandbox out: a create from
// the image, a create from a ready clone, a resume after a pause, and a fork when the host can make one (issue 1103).
// It reads the clock through the data-plane agent, whose exec never sets it. Runs as root on a host with /dev/kvm; with
// ODR_CLOCK_ROOTFS and ODR_CLOCK_KERNEL it first makes the golden from a template's root filesystem (odr-guest and
// blink-guest installed), as the daemon makes a template's:
//
//	sudo ODR_CLOCK_GOLDEN=/srv/golden/default ODR_CLOCK_VCPUS=2 ODR_CLOCK_MEM=2048 \
//	  [ODR_CLOCK_ROOTFS=/srv/default.ext4 ODR_CLOCK_KERNEL=/srv/vmlinux] \
//	  go test -run TestRealGuestClockMatchesTheHost -v ./internal/sbx/
func TestRealGuestClockMatchesTheHost(t *testing.T) {
	dir := os.Getenv("ODR_CLOCK_GOLDEN")
	if dir == "" {
		t.Skip("ODR_CLOCK_GOLDEN not set")
	}
	vcpus, _ := strconv.Atoi(os.Getenv("ODR_CLOCK_VCPUS"))
	mem, _ := strconv.Atoi(os.Getenv("ODR_CLOCK_MEM"))
	if vcpus == 0 {
		vcpus = 2
	}
	if mem == 0 {
		mem = 2048
	}
	up, err := netslot.Uplink()
	if err == nil {
		err = netslot.SetupHost(up)
	}
	if err != nil {
		t.Fatal(err)
	}
	if rootfs := os.Getenv("ODR_CLOCK_ROOTFS"); rootfs != "" {
		if _, err := os.Stat(filepath.Join(dir, "vmstate")); err != nil {
			slot, err := netslot.Create(239)
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = vm.MakeGolden(context.Background(), vm.GoldenOptions{Kernel: os.Getenv("ODR_CLOCK_KERNEL"),
				BaseRootfs: rootfs, Dir: dir, VCPUs: vcpus, MemMiB: mem, Slot: slot, Timeout: 3 * time.Minute,
				Init: "/sbin/odr-init", AgentPort: guestmux.Port})
			slot.Destroy()
			if err != nil {
				t.Fatalf("golden: %v", err)
			}
		}
	}
	// The golden must be older than a minute: a clone restored from it then starts at least that far behind.
	st, err := os.Stat(filepath.Join(dir, "vmstate"))
	if err != nil {
		t.Fatal(err)
	}
	if age := time.Since(st.ModTime()); age < time.Minute {
		t.Logf("the golden is %v old; waiting until it is a minute old", age.Round(time.Second))
		time.Sleep(time.Minute - age)
	}
	t.Logf("golden %s taken %v ago", dir, time.Since(st.ModTime()).Round(time.Second))
	slots := make(chan *netslot.Slot, 4)
	for i := 0; i < cap(slots); i++ {
		s, err := netslot.Create(240 + i)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Destroy)
		slots <- s
	}
	// Clones reflink the golden's disk: their work directory is on the golden's file system.
	work, err := os.MkdirTemp(filepath.Dir(dir), "clock-work-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(work) })
	rt := &VMRuntime{Goldens: map[string]*vm.Golden{"t": {Dir: dir, VCPUs: vcpus, MemMiB: mem}},
		WorkRoot: work, Slots: slots, Checkpointable: map[string]bool{"t": true}}
	m := New(rt, Options{Max: 4, Ready: map[string]int{"t": 1}, Idle: -1}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	var ids []string
	defer func() {
		for _, id := range ids {
			_ = m.Destroy(me, id)
		}
		m.closeAll() // ends the ready clones
	}()

	skew := func(what, id string) {
		t.Helper()
		mc, _, err := m.Mux(ctx, me, id)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		before := time.Now()
		out, err := guestRun(ctx, mc, "date", "+%s%N")
		after := time.Now()
		if err != nil {
			t.Fatalf("%s: date: %v", what, err)
		}
		g, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
		if err != nil {
			t.Fatalf("%s: date said %q", what, out)
		}
		host := before.Add(after.Sub(before) / 2)
		d := time.Unix(0, g).Sub(host)
		t.Logf("%s: guest - host = %v (date round trip %v)", what, d.Round(time.Millisecond), after.Sub(before).Round(time.Microsecond))
		if d < -time.Second || d > time.Second {
			t.Errorf("%s: the guest's clock is %v off the host's, want within 1s", what, d.Round(time.Millisecond))
		}
	}

	fresh, err := m.Create(ctx, me, "t", true)
	if err != nil {
		t.Fatal(err)
	}
	ids = append(ids, fresh.ID)
	t.Logf("new: timings %v", fresh.Timings)
	skew("a create from the image", fresh.ID)

	waitForReady(t, m, "t")
	ready, err := m.Create(ctx, me, "t", false)
	if err != nil || ready.From != "ready" {
		t.Fatalf("ready create: %+v %v", ready, err)
	}
	ids = append(ids, ready.ID)
	t.Logf("ready: timings %v", ready.Timings)
	skew("a create from a ready clone", ready.ID)

	if err := m.Pause(ctx, me, ready.ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	if err := m.Resume(ctx, me, ready.ID); err != nil {
		t.Fatal(err)
	}
	skew("a resume after a pause", ready.ID)

	child, err := m.Fork(ctx, me, fresh.ID, ForkOptions{})
	switch {
	case err == nil:
		ids = append(ids, child.ID)
		t.Logf("fork: timings %v", child.Timings)
		skew("a fork's child", child.ID)
	case errors.Is(err, ErrForkUnsupported):
		t.Logf("fork skipped: %v", err)
	default:
		t.Fatalf("fork: %v", err)
	}
}

func waitForReady(t *testing.T, m *Manager, template string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for m.Stats().Ready[template] < 1 {
		if time.Now().After(deadline) {
			t.Fatal("no ready clone in 2 minutes")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// guestRun runs argv through the data-plane agent and returns its standard output.
func guestRun(ctx context.Context, mc *guestmux.Client, argv ...string) (string, error) {
	st, err := mc.Open("exec", map[string]any{"cmd": argv, "session": newSessionID()}, nil, false)
	if err != nil {
		return "", err
	}
	defer st.Abort()
	if _, err := st.Reply(ctx); err != nil {
		return "", err
	}
	var out []byte
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		if !c.Stderr {
			out = append(out, c.Data...)
		}
	}
	if _, err := st.Result(ctx); err != nil {
		return "", err
	}
	return string(out), nil
}
