//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// The carry-over check (fleet requirement 1): two jobs of one owner on one host, each in a fresh VM launched the
// daemon's way. The first leaves markers everywhere a job can write (workspace, home, /tmp, Docker's storage), a
// secret in a file and in a running process's environment, and the process itself; it is destroyed. The host must
// then hold nothing of its VM, and the second job, most likely in the first one's slot, must find none of it.

// carryLeave is job A: markers in every place, a secret, and a process left running with the secret in its
// environment.
const carryLeave = `set -e; m=%[1]s
mkdir -p ~/work && echo $m > ~/work/$m && echo $m > ~/$m && echo $m > /tmp/$m && echo $m-secret > ~/.secret-$m
sudo -n mkdir -p /var/lib/docker && echo $m | sudo -n tee /var/lib/docker/$m >/dev/null
export ODR_CARRY_SECRET=$m-secret
setsid bash -c "exec -a $m-proc sleep 3600" >/dev/null 2>&1 < /dev/null &
echo left`

// carryFind counts what a job can find of the markers. Each pattern ends in a bracket expression, so it never
// matches the check's own command line.
const carryFind = `m=%[1]s; n=0; found=""
for f in ~/work/$m ~/$m /tmp/$m /var/lib/docker/$m ~/.secret-$m; do if sudo -n test -e $f; then n=$((n+1)); found="$found $f"; fi; done
if pgrep -f "$m-pro[c]" >/dev/null; then n=$((n+1)); found="$found process"; fi
if sudo -n grep -qa "$m-secre[t]" /proc/[0-9]*/environ 2>/dev/null; then n=$((n+1)); found="$found environment"; fi
files=$(sudo -n grep -rlas "$m" /home /root /tmp /var/lib/docker 2>/dev/null | wc -l)
echo "found=$n files=$files$found"`

func cmdCarryover(args []string) error {
	fs := flag.NewFlagSet("carryover", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/2cpu", "golden snapshot directory")
	vmm := fs.String("vmm", "/srv/bin/firecracker", "VMM binary")
	_ = fs.Parse(args)
	label := hostLabel()
	s := &suite{mode: "nothing carries from one job's VM to the next on one host (fleet requirement 1)"}
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	data := filepath.Dir(filepath.Dir(*golden))
	d, err := newDaemonLauncher(vm.SharedConfig{Jails: jail.Config{VMM: *vmm, Root: filepath.Join(data, "jail")}, Uplink: up}, data, 2048)
	if err != nil {
		return err
	}
	defer d.h.Close()
	g := &vm.Golden{Dir: *golden, MemMiB: 2048}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	marker := "odrmark" + hex.EncodeToString(b)
	work := filepath.Join(data, "vms")

	a, _, err := d.launch(context.Background(), "carry-a", accountA, g, work)
	if err != nil {
		return fmt.Errorf("job A: %w", err)
	}
	ev, err := a.Exec(fmt.Sprintf(carryLeave, marker))
	s.add("job A leaves its markers, secret and process", err == nil && strings.Contains(ev.Detail, "left"), "%q %v", strings.TrimSpace(ev.Detail), err)
	ev, err = a.Exec(fmt.Sprintf(carryFind, marker))
	s.add("job A itself finds all 7 (the check can see them)", err == nil && strings.Contains(ev.Detail, "found=7"), "%q %v", strings.TrimSpace(ev.Detail), err)
	uid, cg, dir, slot := a.Jail.UID, a.Jail.Cgroup, a.Jail.Dir, a.Jail.Slot
	tap, ns, idx := a.Slot.Tap, a.Slot.NS, a.Slot.Index
	d.destroy(a)

	// The host after job A.
	left := jailLeftovers(dir, filepath.Base(*vmm))
	s.add("job A's jail holds only what its slot keeps (device nodes, an empty run/, an empty vols/, the VMM)", len(left) == 0, "%s: %v", dir, left)
	procs := processesOf(uid)
	s.add("no process runs as job A's user", len(procs) == 0, "user %d: %v", uid, procs)
	_, errCg := os.Stat(cg)
	s.add("job A's cgroup is gone", os.IsNotExist(errCg), "%s: %v", cg, errCg)
	out, _ := runOut("ip", "-n", ns, "-o", "link")
	s.add("job A's tap is gone from its owner's namespace", !strings.Contains(out, tap+":"), "%s in %s", tap, ns)
	held := projectBytes(*golden, 100000+slot)
	s.add("job A's quota project holds nothing", held == 0, "%d bytes", held)

	// Job B, same owner, most likely the same slot.
	bv, _, err := d.launch(context.Background(), "carry-b", accountA, g, work)
	if err != nil {
		s.add("job B launches", false, "%v", err)
		return s.report(label)
	}
	defer d.destroy(bv)
	ev, err = bv.Exec(fmt.Sprintf(carryFind, marker))
	s.add("job B finds none of job A's markers, secret or process", err == nil && strings.Contains(ev.Detail, "found=0 files=0"),
		"%q %v (slot %d, job A's %d)", strings.TrimSpace(ev.Detail), err, bv.Slot.Index, idx)
	return s.report(label)
}

// jailLeftovers lists what a released jail holds beyond what a pooled slot keeps for its next VM: the dev/ directory
// of device nodes, an empty run/, an empty vols/ and the VMM binary.
func jailLeftovers(dir, vmm string) []string {
	var left []string
	_ = filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
		if err != nil || p == dir {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		switch {
		case rel == "dev" || rel == "run" || rel == vmm:
			return nil
		case rel == "vols":
			if info, err := e.Info(); err == nil && pooledVolsDir(rel, info) {
				return nil
			}
		case strings.HasPrefix(rel, "dev/"):
			if info, err := e.Info(); err == nil && (info.IsDir() || info.Mode()&os.ModeDevice != 0) {
				return nil
			}
		}
		left = append(left, rel)
		return nil
	})
	return left
}

// processesOf lists the processes running as uid.
func processesOf(uid int) []string {
	var out []string
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		st, err := os.ReadFile(filepath.Join("/proc", e.Name(), "status"))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(st), "\n") {
			if f := strings.Fields(line); len(f) > 1 && f[0] == "Uid:" && f[1] == strconv.Itoa(uid) {
				comm, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
				out = append(out, e.Name()+" "+strings.TrimSpace(string(comm)))
			}
		}
	}
	return out
}
