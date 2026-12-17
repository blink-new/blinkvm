package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/meter"
)

// meterSources lists the VMs of every manager on the host that runs VMs for someone.
type meterSources []meter.Source

func (s meterSources) VMs() []meter.VM {
	var out []meter.VM
	for _, src := range s {
		out = append(out, src.VMs()...)
	}
	return out
}

// Records the host keeps while the controller is out of reach: about 10 minutes of 100 VMs at one record a second.
const maxHeldRecords = 60_000

// Records in one usage message.
const recordsPerMessage = 500

// startMeter reads every VM the sources list once a second and hands usage records to send every c.MeterSeconds
// (default 10; 1 on a host shared by teams). Records send refuses are kept and offered again with the next flush; the
// controller counts each once by (host boot, sequence number), so a resend is harmless. With c.MeterFile set, every
// record is also appended to that file as one JSON line (a standalone host's benchmarks read it).
func startMeter(ctx context.Context, c ServeConfig, src meter.Source, send func([]meter.Record) error, hostID, bootID, instanceType, market string, usableVCPUs int) *meter.Meter {
	every := time.Duration(c.MeterSeconds) * time.Second
	if every <= 0 {
		every = 10 * time.Second
	}
	if market != "spot" {
		market = "on-demand"
	}
	m := meter.New(src, meter.Host{ID: hostID, Boot: bootID, Type: instanceType, Market: market, UsableVCPUs: usableVCPUs})
	var file *os.File
	if c.MeterFile != "" {
		f, err := os.OpenFile(c.MeterFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			log.Printf("meter: cannot write %s: %v", c.MeterFile, err)
		} else {
			file = f
		}
	}
	var held []meter.Record
	sink := func(recs []meter.Record) {
		if file != nil {
			enc := json.NewEncoder(file)
			for _, r := range recs {
				_ = enc.Encode(r)
			}
		}
		if send == nil {
			return
		}
		held = append(held, recs...)
		if over := len(held) - maxHeldRecords; over > 0 {
			log.Printf("meter: controller out of reach; dropped the %d oldest usage records", over)
			held = held[over:]
		}
		for len(held) > 0 {
			n := min(len(held), recordsPerMessage)
			if send(held[:n]) != nil {
				return
			}
			held = held[n:]
		}
	}
	go m.Run(ctx.Done(), time.Second, every, sink)
	return m
}

// jobCPUWindow is the trailing interval used for the recent rolling CPU percentage sent in host state reports.
const jobCPUWindow = time.Minute

// vmCPUReader adapts Meter to pool.Manager.VMCPU, reading cumulative counters and the recent rolling share atomically.
func vmCPUReader(m *meter.Meter) func(id string) (cpuUsedMs, vcpuAllocatedMs, cpuPercent float64, ok bool) {
	return func(id string) (float64, float64, float64, bool) {
		return m.CPUStats(id, jobCPUWindow)
	}
}

// controlSend sends records as usage messages on the control connection.
func controlSend(ctx context.Context, client *control.Client) func([]meter.Record) error {
	return func(recs []meter.Record) error {
		sendCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return client.Send(sendCtx, control.Msg{Type: "usage", Records: recs})
	}
}
