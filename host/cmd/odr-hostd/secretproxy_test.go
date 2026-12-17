package main

import (
	"fmt"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/secretproxy"
)

func TestSecretPolicyQueueNonBlockingAndCoalesces(t *testing.T) {
	q := newSecretPolicyQueue()
	for i := 0; i < 512; i++ {
		id := fmt.Sprintf("sbx-%d", i%10)
		p := &secretproxy.Policy{SandboxID: id, AIEnabled: i%2 == 0}
		if !q.enqueue(secretPolicyOp{sandboxID: id, policy: p}) {
			t.Fatalf("enqueue failed at %d", i)
		}
	}
	// Latest update for sbx-0 is removal (nil policy).
	if !q.enqueue(secretPolicyOp{sandboxID: "sbx-0"}) {
		t.Fatal("enqueue removal failed")
	}
	got := map[string]secretPolicyOp{}
	var order []string
	for {
		op, ok := q.dequeue()
		if !ok {
			break
		}
		order = append(order, op.sandboxID)
		got[op.sandboxID] = op
	}
	if len(order) != 10 {
		t.Fatalf("coalesced queue length = %d, want 10", len(order))
	}
	if order[0] != "sbx-0" || got["sbx-0"].policy != nil {
		t.Fatalf("expected sbx-0 first with coalesced nil policy, got order[0]=%q op=%+v", order[0], got["sbx-0"])
	}
}
