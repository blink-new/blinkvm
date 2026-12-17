//go:build linux

package fanout

import (
	"context"
	"strings"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/vm"
)

func TestJailedHostRestoreRejectsEmptyParentVMID(t *testing.T) {
	h := &JailedHost{}
	for _, vmID := range []string{"", "   "} {
		_, err := h.Restore(context.Background(), vm.Local{}, Job{VMID: vmID, Team: "1001"}, "child-1", nil)
		if err == nil || !strings.Contains(err.Error(), "parent VM id") {
			t.Fatalf("Restore(VMID=%q) err = %v, want non-empty parent VM id error", vmID, err)
		}
	}
}
