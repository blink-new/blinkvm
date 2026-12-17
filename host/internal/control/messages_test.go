package control

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestStateCarriesTheSandboxList(t *testing.T) {
	b, _ := json.Marshal(Msg{Type: "state", Sandboxes: 1, SandboxList: []SandboxReport{
		{ID: "vm_1", Team: "acme", Session: "ses_1", Template: "linux-x64-2cpu", Paused: true, CreatedMs: 1796690968123},
	}})
	want := `{"type":"state","sandboxes":1,"sandboxList":[{"id":"vm_1","team":"acme","session":"ses_1","template":"linux-x64-2cpu","paused":true,"createdMs":1796690968123}]}`
	if string(b) != want {
		t.Fatalf("got %s", b)
	}
	b, _ = json.Marshal(Msg{Type: "state"})
	if string(b) != `{"type":"state"}` {
		t.Fatalf("an empty list must be left out: %s", b)
	}
}

func TestLeaseAndStopMessages(t *testing.T) {
	var m Msg
	if err := json.Unmarshal([]byte(`{"type":"leases","until":1796692000,"leases":{"h1-a":1}}`), &m); err != nil || m.Until != 1796692000 || m.Leases["h1-a"] != 1 {
		t.Fatalf("leases: %+v %v", m, err)
	}
	m = Msg{}
	if err := json.Unmarshal([]byte(`{"type":"stop","ids":["h1-a"],"reason":"owned by another host"}`), &m); err != nil || len(m.IDs) != 1 {
		t.Fatalf("stop: %+v %v", m, err)
	}
}

func TestStoredKeysAndWakeStoredMessagesRoundTripAndRedactSecrets(t *testing.T) {
	secretHex := strings.Repeat("01", 32)
	wire := Msg{
		Type:     "wake-stored",
		ReqID:    "w1",
		ID:       "h2-child",
		Team:     "acme",
		Session:  "ses_1",
		Template: "default",
		Base:     "sandbox-default:1",
		Epoch:    2,
		Nonce:    "deadbeef",
		Keys: []KeyEntry{
			{KID: "955bdacebb26fd68", Sandbox: "h1-parent", Epoch: 2, Key: secretHex},
			{KID: "1122334455667788", Sandbox: "h2-child", Epoch: 2, Key: strings.Repeat("02", 32)},
		},
	}
	b, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	var got Msg
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Type != "wake-stored" || got.ID != "h2-child" || got.Epoch != 2 || got.Nonce != "deadbeef" || len(got.Keys) != 2 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	if got.Keys[0].Sandbox != "h1-parent" || got.Keys[0].Epoch != 2 || got.Keys[0].Key != secretHex {
		t.Fatalf("parent fork key mismatch: %+v", got.Keys[0])
	}
	// KeyEntry.String and GoString never leak key bytes.
	if s := got.Keys[0].String(); strings.Contains(s, secretHex) || s != "key 955bdacebb26fd68" {
		t.Fatalf("KeyEntry.String leaked or unexpected: %q", s)
	}
	if gs := fmt.Sprintf("%#v", got.Keys[0]); strings.Contains(gs, secretHex) || !strings.Contains(gs, "[REDACTED]") {
		t.Fatalf("KeyEntry.GoString leaked or unexpected: %q", gs)
	}
	hb, err := json.Marshal(Msg{Type: "hello", HostID: "h1", StoredState: true})
	if err != nil {
		t.Fatal(err)
	}
	var hgot Msg
	if err := json.Unmarshal(hb, &hgot); err != nil || !hgot.StoredState {
		t.Fatalf("hello storedState round-trip mismatch: %+v %v", hgot, err)
	}
}

func TestStateFreeDiskMiBZeroAndNil(t *testing.T) {
	zero := int64(0)
	b, err := json.Marshal(Msg{Type: "state", FreeDiskMiB: &zero})
	if err != nil {
		t.Fatalf("marshal zero: %v", err)
	}
	if string(b) != `{"type":"state","freeDiskMiB":0}` {
		t.Fatalf("zero FreeDiskMiB must serialize explicitly: got %s", b)
	}
	var roundTrip Msg
	if err := json.Unmarshal(b, &roundTrip); err != nil {
		t.Fatalf("unmarshal zero: %v", err)
	}
	if roundTrip.FreeDiskMiB == nil || *roundTrip.FreeDiskMiB != 0 {
		t.Fatalf("round-trip zero FreeDiskMiB = %v, want *0", roundTrip.FreeDiskMiB)
	}

	b, err = json.Marshal(Msg{Type: "state"})
	if err != nil {
		t.Fatalf("marshal nil: %v", err)
	}
	if string(b) != `{"type":"state"}` {
		t.Fatalf("nil FreeDiskMiB must be omitted: got %s", b)
	}
	roundTrip = Msg{}
	if err := json.Unmarshal(b, &roundTrip); err != nil {
		t.Fatalf("unmarshal nil: %v", err)
	}
	if roundTrip.FreeDiskMiB != nil {
		t.Fatalf("round-trip omitted FreeDiskMiB = %v, want nil", *roundTrip.FreeDiskMiB)
	}
}

func TestSecretPolicyControlMessages(t *testing.T) {
	raw := `{"type":"secret-policy","sandboxId":"h1-0123456789abcdef","secretPolicy":{"sandboxId":"h1-0123456789abcdef","aiEnabled":true,"rules":[{"name":"openai","placeholder":"ph_oa","value":"sk-real","hosts":["api.openai.com"],"kind":"ai-provider","provider":"openai"}]}}`
	var m Msg
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("unmarshal secret-policy: %v", err)
	}
	if m.Type != "secret-policy" || m.SandboxID != "h1-0123456789abcdef" || m.SecretPolicy == nil || !m.SecretPolicy.AIEnabled || len(m.SecretPolicy.Rules) != 1 {
		t.Fatalf("decoded secret-policy mismatch: %+v", m)
	}
	hello, _ := json.Marshal(Msg{Type: "hello", SecretProxy: true})
	if string(hello) != `{"type":"hello","secretProxy":true}` {
		t.Fatalf("hello secretProxy: %s", hello)
	}
}

func TestStateJobCPURoundTripAndOmission(t *testing.T) {
	wire := Msg{
		Type: "state",
		JobCPU: []JobCPU{
			{
				RunnerID:        42,
				RunnerName:      "odrf-h1-abcd",
				PoolKey:         "acme/app:linux-x64-2cpu",
				Team:            "70",
				VCPUs:           2,
				StartedMs:       1796690900000,
				CPUUsedMs:       0,
				VCPUAllocatedMs: 20000,
				CPUPercent:      0,
			},
			{
				RunnerID:        43,
				RunnerName:      "odrf-h1-efgh",
				PoolKey:         "beta/app:linux-x64-4cpu",
				Team:            "80",
				VCPUs:           4,
				StartedMs:       1796690800000,
				CPUUsedMs:       78400,
				VCPUAllocatedMs: 80000,
				CPUPercent:      98.0,
			},
		},
	}
	b, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("marshal jobCpu: %v", err)
	}
	if !strings.Contains(string(b), `"cpuUsedMs":0`) || !strings.Contains(string(b), `"cpuPercent":0`) {
		t.Fatalf("zero CPU readings must serialize explicitly: %s", b)
	}
	var got Msg
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal jobCpu: %v", err)
	}
	if len(got.JobCPU) != 2 || got.JobCPU[0].RunnerID != 42 || got.JobCPU[1].CPUPercent != 98.0 || got.JobCPU[1].Team != "80" {
		t.Fatalf("jobCpu round-trip mismatch: %+v", got.JobCPU)
	}

	// Legacy state payloads without jobCpu decode cleanly with a nil slice, and empty slices are omitted.
	var legacy Msg
	if err := json.Unmarshal([]byte(`{"type":"state","freeVcpus":4,"freeMemMiB":8192}`), &legacy); err != nil {
		t.Fatalf("unmarshal legacy state: %v", err)
	}
	if legacy.JobCPU != nil {
		t.Fatalf("expected nil JobCPU for legacy state, got %+v", legacy.JobCPU)
	}
	empty, err := json.Marshal(Msg{Type: "state", JobCPU: []JobCPU{}})
	if err != nil {
		t.Fatalf("marshal empty jobCpu: %v", err)
	}
	if string(empty) != `{"type":"state"}` {
		t.Fatalf("empty jobCpu must be omitted: %s", empty)
	}
}
