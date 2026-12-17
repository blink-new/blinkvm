package control

import (
	"encoding/json"
	"testing"
)

func TestDiskCapValid(t *testing.T) {
	for _, c := range []struct {
		d    DiskCap
		want bool
	}{
		{DiskCap{Ops: 32000, MiBps: 500}, true},
		{DiskCap{Ops: MaxDiskCapOps, MiBps: MaxDiskCapMiBps}, true},
		{DiskCap{}, false},
		{DiskCap{Ops: 32000}, false},
		{DiskCap{MiBps: 500}, false},
		{DiskCap{Ops: MaxDiskCapOps + 1, MiBps: 500}, false},
		{DiskCap{Ops: 32000, MiBps: MaxDiskCapMiBps + 1}, false},
		{DiskCap{Ops: -1, MiBps: 500}, false},
	} {
		if got := c.d.Valid(); got != c.want {
			t.Errorf("%+v.Valid() = %v, want %v", c.d, got, c.want)
		}
	}
}

// The controller's start order carries the cap as {"diskCap": {"ops", "mibps"}}; an older controller sends none.
func TestStartOrderDiskCap(t *testing.T) {
	var m Msg
	if err := json.Unmarshal([]byte(`{"type":"start","size":"linux-x64-4cpu","diskCap":{"ops":32000,"mibps":500}}`), &m); err != nil {
		t.Fatal(err)
	}
	if m.DiskCap == nil || *m.DiskCap != (DiskCap{Ops: 32000, MiBps: 500}) {
		t.Fatalf("diskCap %+v", m.DiskCap)
	}
	m = Msg{}
	if err := json.Unmarshal([]byte(`{"type":"start","size":"linux-x64-4cpu"}`), &m); err != nil {
		t.Fatal(err)
	}
	if m.DiskCap != nil {
		t.Fatalf("an order without a cap decoded one: %+v", m.DiskCap)
	}
}
