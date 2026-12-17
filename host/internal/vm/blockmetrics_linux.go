//go:build linux

package vm

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
)

// BlockMetrics has every jailed VM's VMM write its metrics into its jail, so a benchmark can read what the guest
// asked of its drives (BlockCounters). Benchmarks only.
var BlockMetrics = false

// OpRuns is the VMM's ODR_OP_RUNS (engine patch 0009): how many recent runs of back-to-back requests its rate limiter
// keeps ("": the VMM's own default, 8). Benchmarks only, to choose that default.
var OpRuns = ""

// OpRunBehind and OpRunAhead are the VMM's ODR_OP_RUN_BEHIND and ODR_OP_RUN_AHEAD in KiB (patch 0009): how far from a
// run's furthest end a request may land and continue it ("": the VMM's 128 KiB). Benchmarks only, to choose them.
var OpRunBehind, OpRunAhead = "", ""

// OpRunCharge is the VMM's ODR_OP_RUN_CHARGE (patch 0009): "bytes" charges a run by its requests' bytes, as before
// the stride fix. Benchmarks only, to measure the fix.
var OpRunCharge = ""

const metricsName = "run/vmm-metrics.json"

// openMetrics points the VMM's metrics at a file in its jail, before the snapshot loads.
func (in *Instance) openMetrics(ctx context.Context) error {
	p := in.Jail.HostPath(metricsName)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	if err := os.Chown(p, in.Jail.UID, in.Jail.GID); err != nil {
		return err
	}
	return in.Proc.Call(ctx, "PUT", "/metrics", map[string]any{"metrics_path": in.Jail.VMMPath(metricsName)})
}

// BlockCounters is what the guest asked of its drives, as its VMM counts it: bytes and requests each way, and the
// times the rate limiter held a request back.
type BlockCounters struct {
	ReadBytes  int64 `json:"read_bytes"`
	WriteBytes int64 `json:"write_bytes"`
	ReadCount  int64 `json:"read_count"`
	WriteCount int64 `json:"write_count"`
	Throttled  int64 `json:"rate_limiter_throttled_events"`
}

// BlockCounters has the VMM write its metrics and returns its drives' counters since the last call. The VMM writes
// each counter as its change since its previous write, so every line written since the last call is summed.
func (in *Instance) BlockCounters(ctx context.Context) (BlockCounters, error) {
	var sum BlockCounters
	if in.Jail == nil || in.iso == nil || !in.iso.Metrics {
		return sum, errors.New("the VM's VMM keeps no metrics")
	}
	if err := in.Proc.Call(ctx, "PUT", "/actions", map[string]any{"action_type": "FlushMetrics"}); err != nil {
		return sum, err
	}
	f, err := os.Open(in.Jail.HostPath(metricsName))
	if err != nil {
		return sum, err
	}
	defer f.Close()
	if _, err := f.Seek(in.metricsAt, io.SeekStart); err != nil {
		return sum, err
	}
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 && line[len(line)-1] == '\n' {
			in.metricsAt += int64(len(line))
			var m struct {
				Block BlockCounters `json:"block"`
			}
			if json.Unmarshal(line, &m) == nil {
				sum.ReadBytes += m.Block.ReadBytes
				sum.WriteBytes += m.Block.WriteBytes
				sum.ReadCount += m.Block.ReadCount
				sum.WriteCount += m.Block.WriteCount
				sum.Throttled += m.Block.Throttled
			}
		}
		if err != nil {
			return sum, nil
		}
	}
}
