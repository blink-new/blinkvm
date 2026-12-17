//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// phases, in the order a clone passes them; each is measured from the start of the clone.
var phases = []string{"disk", "files", "spawn", "api", "restored", "agent"}

// cmdJail restores clones one at a time from a golden snapshot under one kind of jail and reports each phase.
func cmdJail(args []string) error {
	fs := flag.NewFlagSet("jail", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/2cpu", "golden snapshot directory (rootfs.ext4, vmstate, mem)")
	kindName := fs.String("kind", "native", "root, jailer or native")
	n := fs.Int("n", 50, "clones")
	slots := fs.Int("slots", 4, "network slots (and jails) used in turn")
	firstSlot := fs.Int("first-slot", 100, "first slot index")
	cold := fs.Bool("cold", false, "build the jail for every clone instead of once per slot")
	vmm := fs.String("vmm", "/srv/bin/firecracker", "VMM binary (on the jail root's file system)")
	jailer := fs.String("jailer", "/srv/bin/jailer", "jailer binary")
	root := fs.String("root", "/srv/jail", "jail root")
	gid := fs.Int("gid", 800000, "trust domain group")
	memLimit := fs.Int("mem-limit-mib", 0, "memory.max per VM (0: none)")
	pidsLimit := fs.Int("pids-limit", 64, "pids.max per VM (0: none)")
	host := fs.String("host", "", "host label for result rows")
	jailerCgroup := fs.Bool("jailer-cgroup", false, "let the jailer create and join the cgroup itself (jailer kind)")
	keep := fs.Bool("keep", false, "leave the last clone running and print its pid (for inspect)")
	_ = fs.Parse(args)
	kind, err := jail.ParseKind(*kindName)
	if err != nil {
		return err
	}
	cfg := jail.Config{Kind: kind, VMM: *vmm, Jailer: *jailer, Root: *root, JailerCgroup: *jailerCgroup}
	if err := jail.Setup(cfg); err != nil {
		return err
	}
	for _, f := range []string{"vmstate", "mem"} {
		p := filepath.Join(*golden, f)
		if err := os.Chown(p, 0, *gid); err != nil {
			return err
		}
		if err := os.Chmod(p, 0o640); err != nil {
			return err
		}
	}
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	if err := netslot.SetupHost(up); err != nil {
		return err
	}
	limits := jail.Limits{}
	if *memLimit > 0 {
		limits["memory.max"] = strconv.Itoa(*memLimit << 20)
	}
	if *pidsLimit > 0 {
		limits["pids.max"] = strconv.Itoa(*pidsLimit)
	}
	type slotJail struct {
		slot *netslot.Slot
		j    *jail.Jail
	}
	sj := make([]slotJail, *slots)
	var openTimes []float64
	for i := range sj {
		idx := *firstSlot + i
		s, err := netslot.CreateFor(*gid, idx)
		if err != nil {
			return err
		}
		defer s.Destroy()
		t := time.Now()
		j, err := jail.Open(cfg, idx, *gid, s.NSPath(), limits)
		if err != nil {
			return err
		}
		openTimes = append(openTimes, ms(time.Since(t)))
		sj[i] = slotJail{s, j}
	}
	got := map[string][]float64{}
	var destroy []float64
	for i := 0; i < *n; i++ {
		x := &sj[i%len(sj)]
		if *cold {
			t := time.Now()
			j, err := jail.Open(cfg, x.j.Slot, *gid, x.j.NetNS, limits)
			if err != nil {
				return err
			}
			openTimes = append(openTimes, ms(time.Since(t)))
			x.j = j
		}
		t, exited, cmd, err := clone(x.j, *golden, x.slot.Tap)
		if err != nil {
			return fmt.Errorf("clone %d (%s): %w", i, kind, err)
		}
		for k, v := range t {
			got[k] = append(got[k], v)
		}
		got["d.vmm"] = append(got["d.vmm"], t["api"]-t["files"])
		got["d.load"] = append(got["d.load"], t["restored"]-t["api"])
		got["d.agent"] = append(got["d.agent"], t["agent"]-t["restored"])
		got["d.clone"] = append(got["d.clone"], t["agent"]-t["disk"])
		if *keep && i == *n-1 {
			fmt.Printf("KEPT pid=%d jail=%s\n", cmd.Process.Pid, x.j.Dir)
			return nil
		}
		d0 := time.Now()
		x.j.Kill(cmd.Process)
		<-exited
		if err := x.j.Release(); err != nil {
			return err
		}
		_ = x.slot.Reset()
		destroy = append(destroy, ms(time.Since(d0)))
	}
	mode := string(kind)
	if kind == jail.KindJailer && *jailerCgroup {
		mode += " (cgroup joined by the jailer)"
	} else if kind == jail.KindJailer {
		mode += " (started inside its cgroup)"
	}
	if *cold {
		mode += ", jail built per clone"
	} else if kind != jail.KindRoot {
		mode += ", jail pooled per slot"
	}
	label := *host
	if label == "" {
		label = hostLabel()
	}
	emit := func(metric string, vals []float64) {
		if len(vals) == 0 {
			return
		}
		sort.Float64s(vals)
		row := map[string]any{"metric": metric, "unit": "ms", "host": label, "mode": mode, "date": time.Now().UTC().Format("2006-01-02"),
			"source": "bench/isolation", "p50": round(pct(vals, 50)), "p95": round(pct(vals, 95)), "p99": round(pct(vals, 99)), "n": len(vals)}
		b, _ := json.Marshal(row)
		fmt.Println(string(b))
	}
	for _, p := range phases {
		emit("isolation.jail_phase."+p, got[p])
	}
	// The VMM process start to its API answering is what a jail can add to a clone; the rest is shown for scale.
	emit("isolation.jail_vmm_start", got["d.vmm"])
	emit("isolation.jail_snapshot_load", got["d.load"])
	emit("isolation.jail_resume_to_agent", got["d.agent"])
	emit("isolation.jail_clone_without_disk", got["d.clone"])
	emit("isolation.jail_open", openTimes)
	emit("isolation.jail_destroy", destroy)
	return nil
}

// clone restores one VM in j, with the image hard-linked, and returns the time of each phase since its start.
func clone(j *jail.Jail, golden, tap string) (map[string]float64, <-chan error, *exec.Cmd, error) {
	return cloneWithLoad(j, golden, func() (string, string, error) {
		state, err := j.Place(filepath.Join(golden, "vmstate"), "vmstate", jail.Link)
		if err != nil {
			return "", "", err
		}
		mem, err := j.Place(filepath.Join(golden, "mem"), "mem", jail.Link)
		return state, mem, err
	}, tapOverride(tap))
}

func cloneWith(j *jail.Jail, golden string, image func() (state, mem string, err error)) (map[string]float64, <-chan error, *exec.Cmd, error) {
	return cloneWithLoad(j, golden, image, nil)
}

// cloneWithLoad is cloneWith with extra fields for the snapshot load request (a tap override, for one).
func cloneWithLoad(j *jail.Jail, golden string, image func() (state, mem string, err error), load map[string]any) (map[string]float64, <-chan error, *exec.Cmd, error) {
	t := map[string]float64{}
	t0 := time.Now()
	mark := func(p string) { t[p] = ms(time.Since(t0)) }
	if _, err := j.Place(filepath.Join(golden, "rootfs.ext4"), "rootfs.ext4", jail.Own); err != nil {
		return nil, nil, nil, err
	}
	mark("disk")
	state, mem, err := image()
	if err != nil {
		return nil, nil, nil, err
	}
	mark("files")
	// The console is a pipe the daemon drains, so the VMM holds no file outside its jail.
	console := &syncBuffer{}
	cmd := j.Command(console, "--api-sock", j.VMMPath("run/api.sock"), "--level", "Warning")
	if err := j.Start(cmd); err != nil {
		return nil, nil, nil, err
	}
	mark("spawn")
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	fail := func(err error) (map[string]float64, <-chan error, *exec.Cmd, error) {
		j.Kill(cmd.Process)
		<-exited
		return nil, nil, nil, fmt.Errorf("%w; console: %s", err, bytes.TrimSpace(console.Bytes()))
	}
	sock := j.HostPath("run/api.sock")
	for {
		if c, err := net.Dial("unix", sock); err == nil {
			c.Close()
			break
		}
		select {
		case err := <-exited:
			exited <- err
			return fail(fmt.Errorf("VMM exited before its API was up: %v", err))
		default:
		}
		if time.Since(t0) > 5*time.Second {
			return fail(fmt.Errorf("API socket did not come up"))
		}
		time.Sleep(50 * time.Microsecond)
	}
	mark("api")
	body := map[string]any{
		"snapshot_path": state, "mem_backend": map[string]any{"backend_path": mem, "backend_type": "File"},
		"resume_vm": true, "clock_realtime": true,
	}
	for k, v := range load {
		body[k] = v
	}
	if err := call(sock, "PUT", "/snapshot/load", body); err != nil {
		return fail(err)
	}
	mark("restored")
	for i := 0; ; i++ {
		if err := ping(j.HostPath("v.sock")); err == nil {
			break
		} else if i > 20000 {
			return fail(fmt.Errorf("guest agent unreachable: %w", err))
		}
		time.Sleep(100 * time.Microsecond)
	}
	mark("agent")
	return t, exited, cmd, nil
}

func call(sock, method, path string, body any) error {
	b, _ := json.Marshal(body)
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}}
	req, _ := http.NewRequest(method, "http://localhost"+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	msg, _ := io.ReadAll(res.Body)
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: %d %s", method, path, res.StatusCode, bytes.TrimSpace(msg))
	}
	return nil
}

func ping(uds string) error {
	c, err := net.Dial("unix", uds)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := fmt.Fprintf(c, "CONNECT %d\n", protocol.GuestPort); err != nil {
		return err
	}
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "OK ") {
		return fmt.Errorf("vsock connect: %q %v", line, err)
	}
	if err := json.NewEncoder(c).Encode(protocol.Request{Op: "ping"}); err != nil {
		return err
	}
	_, err = r.ReadBytes('\n')
	return err
}

func ms(d time.Duration) float64 { return float64(d.Nanoseconds()) / 1e6 }

func round(v float64) float64 { return float64(int64(v*1000+0.5)) / 1000 }

func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[int(float64(len(sorted)-1)*p/100)]
}

func hostLabel() string {
	b, err := exec.Command("sh", "-c", `t=$(curl -s -m 2 -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token); curl -s -m 2 -H "X-aws-ec2-metadata-token: $t" http://169.254.169.254/latest/meta-data/instance-type`).Output()
	if err != nil || len(b) == 0 {
		return "unknown"
	}
	label := strings.TrimSpace(string(b))
	if !strings.Contains(label, "metal") {
		label += " (nested)"
	}
	return label
}

// syncBuffer collects a VMM's console output from the pipe exec.Cmd creates for a non-file writer.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.b.Len() > 1<<20 {
		return len(p), nil
	}
	return s.b.Write(p)
}

func (s *syncBuffer) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.b.Bytes()...)
}

// tapOverride gives the VM its slot's tap in place of the one the golden snapshot recorded.
func tapOverride(tap string) map[string]any {
	return map[string]any{"network_overrides": []map[string]any{{"iface_id": "eth0", "host_dev_name": tap}}}
}
