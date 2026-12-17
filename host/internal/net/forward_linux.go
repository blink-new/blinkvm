//go:build linux

package vmnet

import (
	"fmt"
	"log"
	"os/exec"
	"strings"
)

// slotIfaces are the host-side interfaces of the slots' forwarded traffic in the host's namespace: taps of tap slots,
// veth ends of namespace slots, trust domains' uplinks, and ephemeral per-slot uplinks.
var slotIfaces = []string{"odrt+", "odrv+", "odrd+", "odrs+"}

// acceptForwardInIptables lets the slots' forwarded traffic past an iptables FORWARD chain whose policy drops, as
// Docker sets it (`iptables -P FORWARD DROP`). Every base chain on a hook must accept a packet, so the slot tables'
// own accept cannot outvote that drop, and a host with Docker would cut its VMs off silently. The rules match only
// the slots' interfaces (new traffic out of a slot, replies back into it); the slot tables still apply every rule of
// their own. Docker keeps rules it did not write when it starts or restarts, so they hold whichever starts first.
// A host without iptables has no such chain. A failure is logged, not returned: it costs the VMs their network on a
// host with Docker, never their isolation.
func acceptForwardInIptables() {
	if _, err := exec.LookPath("iptables"); err != nil {
		return
	}
	for _, r := range forwardRules() {
		if exec.Command("iptables", append([]string{"-w", "-C", "FORWARD"}, r...)...).Run() == nil {
			continue
		}
		if out, err := exec.Command("iptables", append([]string{"-w", "-I", "FORWARD"}, r...)...).CombinedOutput(); err != nil {
			log.Printf("slots: %v", fmt.Errorf("iptables -I FORWARD %s: %v: %s", strings.Join(r, " "), err, strings.TrimSpace(string(out))))
			return
		}
	}
}

// forwardRules are the FORWARD rules acceptForwardInIptables adds: new traffic out of a slot, replies back into it.
func forwardRules() [][]string {
	var rules [][]string
	for _, i := range slotIfaces {
		rules = append(rules, []string{"-i", i, "-j", "ACCEPT"},
			[]string{"-o", i, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"})
	}
	return rules
}

// RemoveForwardAccepts deletes the FORWARD rules acceptForwardInIptables added, for a daemon that leaves nothing
// behind when it stops (odr-hostd serve-local). A rule there more than once goes each time.
func RemoveForwardAccepts() {
	if _, err := exec.LookPath("iptables"); err != nil {
		return
	}
	for _, r := range forwardRules() {
		for range 8 {
			if exec.Command("iptables", append([]string{"-w", "-D", "FORWARD"}, r...)...).Run() != nil {
				break
			}
		}
	}
}
