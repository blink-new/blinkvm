//go:build linux

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	vmnet "github.com/blink-new/blinkvm/host/internal/net"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// runnerStart is what a runner reads when it starts: the runner's own binaries, by asking it for its version. It
// falls back to a Python start when an image has no runner.
const runnerStart = `R=$(ls -d /home/runner/actions-runner /actions-runner /opt/actions-runner 2>/dev/null | head -1); ` +
	`if [ -n "$R" ]; then "$R/bin/Runner.Listener" --version; else python3 -c 'import json, ssl, http.client, asyncio; print(1)'; fi`

// cmdColdStart measures what a private image copy costs a VM: restore to the guest agent, then the runner's first
// start, with a fresh reflinked copy of the image (its pages are read from the disk) against the shared image
// hard-linked (its pages already cached).
func cmdColdStart(args []string) error {
	fs := flag.NewFlagSet("coldstart", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/2cpu", "golden snapshot directory; the jails go on the same file system")
	vmm := fs.String("vmm", "/srv/bin/firecracker", "VMM binary")
	n := fs.Int("n", 5, "VMs per mode")
	disk := fs.String("disk", "", "label of the disk the golden is on, for the result rows")
	_ = fs.Parse(args)
	label := hostLabel()
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	if err := netslot.SetupHost(up); err != nil {
		return err
	}
	root := filepath.Join(filepath.Dir(filepath.Dir(*golden)), "jail")
	cfg := jail.Config{Kind: jail.KindNative, VMM: *vmm, Root: root}
	if err := jail.Setup(cfg); err != nil {
		return err
	}
	g := &vm.Golden{Dir: *golden}
	for _, private := range []bool{true, false} {
		var restore, first []float64
		for i := 0; i < *n; i++ {
			slot, err := netslot.CreateFor(810021, 540)
			if err != nil {
				return err
			}
			t0 := time.Now()
			in, err := vm.Restore(context.Background(), vm.RestoreOptions{ID: fmt.Sprintf("cold-%d", i), Golden: g,
				WorkRoot: filepath.Dir(root), Slot: slot,
				Isolation: &vm.Isolation{Jails: cfg, Team: 810021, PrivateImage: private, Ports: vmnet.HostedPorts, Limits: jail.Limits{"memory.max": "max"}}})
			if err != nil {
				slot.Destroy()
				return err
			}
			restore = append(restore, ms(time.Since(t0)))
			t1 := time.Now()
			ev, err := in.Exec(runnerStart)
			first = append(first, ms(time.Since(t1)))
			if err != nil || ev.Code != 0 {
				fmt.Printf("runner start: code %d %q %v\n", ev.Code, strings.TrimSpace(ev.Detail), err)
			}
			_ = in.Destroy()
			slot.Destroy()
		}
		mode := "image hard-linked, its pages cached (one image per trust domain)"
		if private {
			mode = "private reflinked image copy, its pages read from the disk (a host shared by teams)"
		}
		if *disk != "" {
			mode += ", " + *disk
		}
		for _, m := range []struct {
			metric string
			vals   []float64
		}{{"isolation.private_copy_restore", restore}, {"isolation.private_copy_runner_start", first}} {
			sort.Float64s(m.vals)
			row, _ := json.Marshal(map[string]any{"metric": m.metric, "unit": "ms", "host": label, "mode": mode,
				"date": time.Now().UTC().Format("2006-01-02"), "source": "bench/isolation",
				"p50": round(pct(m.vals, 50)), "p95": round(pct(m.vals, 95)), "n": len(m.vals)})
			fmt.Println(string(row))
		}
	}
	return nil
}
