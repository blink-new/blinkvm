//go:build linux

package sbx

import (
	"testing"

	"github.com/blink-new/blinkvm/host/internal/vm"
)

func TestVMCloneForkReusableTransitions(t *testing.T) {
	// Unjailed clone requires forkClean && ofRecord != "".
	u := &vmClone{}
	if u.ForkReusable() {
		t.Fatalf("empty unjailed clone must not be ForkReusable")
	}
	u.forkClean = true
	if u.ForkReusable() {
		t.Fatalf("unjailed clone without ofRecord must not be ForkReusable")
	}
	u.ofRecord = "/tmp/fake-rec"
	if !u.ForkReusable() {
		t.Fatalf("unjailed clone with forkClean && ofRecord must be ForkReusable")
	}
	u.EndVM()
	if u.ForkReusable() {
		t.Fatalf("EndVM must clear forkClean")
	}

	// Jailed clone requires forkClean && ofRecordLocal != nil && ofRecordLocal.Path() != "".
	j := &vmClone{team: "t1", forkClean: true}
	if j.ForkReusable() {
		t.Fatalf("jailed clone without ofRecordLocal must not be ForkReusable")
	}
	j.ofRecordLocal = &vm.Local{Dir: "/tmp/kept-ckpt"}
	if !j.ForkReusable() {
		t.Fatalf("jailed clone with forkClean && ofRecordLocal.Path() must be ForkReusable")
	}
	if err := j.RemoveCheckpoint(); err != nil {
		t.Fatalf("RemoveCheckpoint: %v", err)
	}
	if j.ForkReusable() {
		t.Fatalf("RemoveCheckpoint must clear forkClean")
	}
}
