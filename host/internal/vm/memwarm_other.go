//go:build !linux

package vm

import (
	"context"

	"github.com/blink-new/blinkvm/host/internal/jail"
)

// DefaultWarmMemCacheBytes is the Linux snapshot page-cache warm cap (no-op on non-Linux hosts).
const DefaultWarmMemCacheBytes int64 = 64 << 20

// DefaultGoldenWarmMaxBytes is the Linux shared-golden page-cache warm cap (no-op on non-Linux hosts).
const DefaultGoldenWarmMaxBytes int64 = 1024 << 20

// DefaultWorkingSetMaxBytes is the Linux persisted golden working-set cap (no-op on non-Linux hosts).
const DefaultWorkingSetMaxBytes int64 = 512 << 20

// WarmMinFreeMemBytes is the host MemAvailable floor for page-cache warming (no-op on non-Linux hosts).
const WarmMinFreeMemBytes int64 = 2 << 30

func warmMemBudget(requested int64) int64 { return requested }

func placeBoundedWorkingSet(j *jail.Jail, wsPath string, how jail.How) (bool, error) {
	_, err := j.Place(wsPath, "image/"+WorkingSetName, how)
	return err == nil, err
}

func placeBoundedWakeWorkingSet(j *jail.Jail, wsPath, _ string, how jail.How, _ bool) (bool, bool, error) {
	_, err := j.Place(wsPath, "image/"+WorkingSetName, how)
	return err == nil, false, err
}

func WarmGoldenMem(context.Context, *Golden, int64) (int64, error)      { return 0, nil }
func (in *Instance) ArmCreateBurst()                                    {}
func (in *Instance) CapturePreWake()                                    {}
func (in *Instance) ClearPreWake()                                      {}
func (in *Instance) WarmMemCache(context.Context, int64) (int64, error) { return 0, nil }
func (in *Instance) TryStartWakeSpanRecord(bool) (func(), bool)         { return nil, false }
func (in *Instance) RecordWakeSpans(int64) bool                         { return false }
func (in *Instance) MarkTrafficLearned()                                {}
