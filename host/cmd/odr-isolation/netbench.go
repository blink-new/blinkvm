//go:build linux

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	vmnet "github.com/blink-new/blinkvm/host/internal/net"
	"github.com/blink-new/blinkvm/host/internal/netslot"
)

// meminfo reads the lines of /proc/meminfo that a slot can grow, in KiB.
func meminfo() map[string]int64 {
	out := map[string]int64{}
	b, _ := os.ReadFile("/proc/meminfo")
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		n, _ := strconv.ParseInt(f[0], 10, 64)
		out[k] = n
	}
	return out
}

// cmdNetBuild builds n slots of one kind one after another, then destroys them, and reports build time, destroy
// time and memory per slot.
func cmdNetBuild(args []string) error {
	fs := flag.NewFlagSet("net-build", flag.ExitOnError)
	kind := fs.String("kind", "tap", "tap or netns")
	n := fs.Int("n", 1000, "slots")
	first := fs.Int("first", 1000, "first slot index")
	host := fs.String("host", "", "host label")
	domain := fs.Bool("domain", false, "build the slots inside a trust domain's namespace (the daemon's way)")
	_ = fs.Parse(args)
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	var h *vmnet.Host
	if *domain {
		ds, err := vmnet.SetupDomains(vmnet.Config{Egress: []string{up}, Resolver: "169.254.169.253"})
		if err != nil {
			return err
		}
		defer ds.Close()
		if h, err = ds.Get(0); err != nil {
			return err
		}
	} else {
		if h, err = vmnet.Setup([]string{up}, "169.254.169.253", 0); err != nil {
			return err
		}
		defer h.Close()
	}
	mode := map[string]string{
		"tap":   "tap with translation in nftables, netlink",
		"netns": "namespace per slot with veth and tap, netlink",
	}[*kind]
	if *domain {
		mode += ", inside a trust domain's namespace"
	} else if *kind == "tap" {
		mode += ", in the host's namespace"
	}
	settle := func() map[string]int64 { time.Sleep(2 * time.Second); return meminfo() }
	before := settle()
	var build, destroy []float64
	var destroyers []func()
	for i := 0; i < *n; i++ {
		idx := *first + i
		t := time.Now()
		s, err := h.Build(vmnet.Kind(*kind), idx, 900000+idx, 800000, false)
		if err != nil {
			return fmt.Errorf("slot %d: %w", idx, err)
		}
		destroyers = append(destroyers, s.Destroy)
		build = append(build, ms(time.Since(t)))
	}
	after := settle()
	for _, d := range destroyers {
		t := time.Now()
		d()
		destroy = append(destroy, ms(time.Since(t)))
	}
	label := *host
	if label == "" {
		label = hostLabel()
	}
	date := time.Now().UTC().Format("2006-01-02")
	emit := func(metric, unit string, vals []float64) {
		sort.Float64s(vals)
		b, _ := json.Marshal(map[string]any{"metric": metric, "unit": unit, "host": label, "mode": fmt.Sprintf("%s, %d slots", mode, *n),
			"date": date, "source": "bench/net", "p50": round(pct(vals, 50)), "p95": round(pct(vals, 95)), "p99": round(pct(vals, 99)), "n": len(vals)})
		fmt.Println(string(b))
	}
	emit("isolation.slot_build", "ms", build)
	emit("isolation.slot_destroy", "ms", destroy)
	used := float64(before["MemAvailable"]-after["MemAvailable"]) / float64(*n)
	slab := float64(after["Slab"]-before["Slab"]) / float64(*n)
	for _, m := range []struct {
		metric string
		v      float64
	}{{"isolation.slot_memory", used}, {"isolation.slot_slab", slab}} {
		b, _ := json.Marshal(map[string]any{"metric": m.metric, "unit": "KiB", "host": label, "mode": fmt.Sprintf("%s, %d slots", mode, *n),
			"date": date, "source": "bench/net", "value": round(m.v), "n": *n})
		fmt.Println(string(b))
	}
	return nil
}
