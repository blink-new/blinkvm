//go:build linux

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	vmnet "github.com/blink-new/blinkvm/host/internal/net"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// cmdDomainBuild makes n trust-domain namespaces (each with its uplink and its slot table) and reports what one costs.
func cmdDomainBuild(args []string) error {
	fs := flag.NewFlagSet("domain-build", flag.ExitOnError)
	n := fs.Int("n", 50, "domains")
	_ = fs.Parse(args)
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	ds, err := vmnet.SetupDomains(vmnet.Config{Egress: []string{up}, Resolver: netslot.Resolver})
	if err != nil {
		return err
	}
	defer ds.Close()
	time.Sleep(2 * time.Second)
	before := meminfo()
	var build []float64
	for d := 0; d < *n; d++ {
		t := time.Now()
		if _, err := ds.Get(d); err != nil {
			return fmt.Errorf("domain %d: %w", d, err)
		}
		build = append(build, ms(time.Since(t)))
	}
	time.Sleep(2 * time.Second)
	after := meminfo()
	label, date := hostLabel(), time.Now().UTC().Format("2006-01-02")
	sort.Float64s(build)
	mode := fmt.Sprintf("namespace, uplink and slot table per trust domain, made once per team, %d domains", *n)
	for _, r := range []map[string]any{
		{"metric": "isolation.domain_build", "unit": "ms", "p50": round(pct(build, 50)), "p95": round(pct(build, 95)), "p99": round(pct(build, 99))},
		{"metric": "isolation.domain_memory", "unit": "KiB", "value": round(float64(before["MemAvailable"]-after["MemAvailable"]) / float64(*n))},
	} {
		r["host"], r["date"], r["source"], r["mode"], r["n"] = label, date, "bench/isolation", mode, *n
		b, _ := json.Marshal(r)
		fmt.Println(string(b))
	}
	return nil
}

// cmdDomainTCP restores one jailed VM through the launch path, in its team's namespace, and measures TCP from the
// guest to the peer through the slot, the domain's uplink and the host.
func cmdDomainTCP(args []string) error {
	fs := flag.NewFlagSet("domain-tcp", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/2cpu", "golden snapshot directory")
	vmm := fs.String("vmm", "/srv/bin/firecracker", "VMM binary")
	seconds := fs.Int("seconds", 8, "length of each run")
	_ = fs.Parse(args)
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	teardown, err := setupPeer()
	if err != nil {
		return err
	}
	defer teardown()
	if err := netslot.SetupHostWith(up, netslot.Options{Egress: []string{peerHostIf}}); err != nil {
		return err
	}
	cfg := jail.Config{Kind: jail.KindNative, VMM: *vmm, Root: "/srv/jail"}
	if err := jail.Setup(cfg); err != nil {
		return err
	}
	team := 810031
	slot, err := netslot.CreateFor(team, 560)
	if err != nil {
		return err
	}
	defer slot.Destroy()
	in, err := vm.Restore(context.Background(), vm.RestoreOptions{ID: "tcp", Golden: &vm.Golden{Dir: *golden}, WorkRoot: "/srv/vms",
		Slot: slot, Isolation: &vm.Isolation{Jails: cfg, Team: team, PrivateImage: true,
			// The hosted ports plus iperf3's.
			Ports:  append(append([]vmnet.Port{}, vmnet.HostedPorts...), vmnet.Port{Proto: 6, Port: 5201}),
			Limits: jail.Limits{"memory.max": strconv.Itoa(2560 << 20)}}})
	if err != nil {
		return err
	}
	defer func() { _ = in.Destroy() }()
	label := hostLabel()
	for _, streams := range []int{1, 4} {
		ev, err := in.Exec(fmt.Sprintf("iperf3 -c %s --connect-timeout 3000 -t %d -P %d -J 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"end\"][\"sum_received\"][\"bits_per_second\"])'", peerIP, *seconds, streams))
		bps, perr := strconv.ParseFloat(strings.TrimSpace(ev.Detail), 64)
		if err != nil || perr != nil {
			return fmt.Errorf("iperf3: %q %v %v", ev.Detail, err, perr)
		}
		row, _ := json.Marshal(map[string]any{"metric": "isolation.vm_tcp", "unit": "Gbit/s", "host": label,
			"mode": fmt.Sprintf("tap slot in its team's namespace, through the domain's uplink, jailed VM, %d stream(s), %d s", streams, *seconds),
			"date": time.Now().UTC().Format("2006-01-02"), "source": "bench/isolation", "value": round(bps / 1e9), "n": 1})
		fmt.Println(string(row))
	}
	return nil
}
