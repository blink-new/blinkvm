//go:build !linux

package main

import (
	"context"

	"github.com/blink-new/blinkvm/host/internal/jail"
)

type activeVCPUSampler struct{}

func newActiveVCPUSampler(string) *activeVCPUSampler { return nil }
func (*activeVCPUSampler) start(context.Context)     {}
func (*activeVCPUSampler) ActiveVCPUs() float64      { return 0 }
func hostPhysicalCores(string) int                   { return 0 }
func jailedParentCgroup(jail.Config) string          { return "" }
