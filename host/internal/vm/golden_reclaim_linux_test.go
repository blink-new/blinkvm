//go:build linux

package vm

import (
	"testing"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

func TestGoldenReclaimDropCaches(t *testing.T) {
	cases := []struct {
		name string
		meta *protocol.E2bMeta
		want string
	}{
		{"nil meta drops page cache", nil, "page"},
		{"no start hook drops page cache", &protocol.E2bMeta{HasStartHook: false, StartReady: true}, "page"},
		{"unready start hook drops page cache", &protocol.E2bMeta{HasStartHook: true, StartReady: false}, "page"},
		{"probe error drops page cache", &protocol.E2bMeta{HasStartHook: true, StartReady: true, ProbeError: true}, "page"},
		{"ready start hook preserves page cache", &protocol.E2bMeta{HasStartHook: true, StartReady: true, ProbeError: false}, "none"},
	}
	for _, tc := range cases {
		if got := goldenReclaimDropCaches(tc.meta); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
