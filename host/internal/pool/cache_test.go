package pool

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// The controller's start order, as it puts it on the wire (src/coordinator-do.ts), for a job whose owner has the S3
// actions cache: the registration names the controller the per-job EC2 machines' agents call.
const startWithCache = `{"type":"start","poolKey":"1001/app:linux-x64-4cpu","team":"1001","size":"linux-x64-4cpu",
"configs":[{"runnerId":7,"runnerName":"odrf-x","encoded":"cfg","cache":{"controllerUrl":"https://ctl.example"}}]}`

func TestAWarmStartOrderGivesTheGuestTheCacheController(t *testing.T) {
	var msg control.Msg
	if err := json.Unmarshal([]byte(startWithCache), &msg); err != nil {
		t.Fatal(err)
	}
	m, s, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	m.Deliver(msg)
	waitFor(t, "one VM", func() bool { return len(rt.all()) == 1 })
	waitFor(t, "the runner online", func() bool {
		for _, e := range s.of("event") {
			for _, ev := range e.Events {
				if ev.Kind == "online" {
					return true
				}
			}
		}
		return false
	})
	got := rt.all()[0].started
	if got.JitConfig != "cfg" {
		t.Fatalf("the guest got registration %q", got.JitConfig)
	}
	if c := got.Env[protocol.EnvCacheController]; c != "https://ctl.example" {
		t.Fatalf("the guest's start request has cache controller %q (env %v), want the order's", c, got.Env)
	}
}

func TestAStartRequestCarriesTheCacheOnlyWhenTheOrderHasAValidOne(t *testing.T) {
	cfg := control.JitConfig{RunnerID: 1, RunnerName: "odrf-x", Encoded: "cfg"}
	if env := startRequest(cfg, time.Hour).Env; env != nil {
		t.Fatalf("no cache in the order, but the guest gets env %v", env)
	}
	for _, bad := range []string{"", "http://ctl.example", "https://ctl.example/'; rm -rf /", "https://a b", "file:///etc"} {
		cfg.Cache = &control.CacheAgent{ControllerURL: bad}
		if env := startRequest(cfg, time.Hour).Env; env != nil {
			t.Fatalf("controller %q refused, but the guest gets env %v", bad, env)
		}
	}
	cfg.Cache = &control.CacheAgent{ControllerURL: "https://ctl.example:8443/base"}
	req := startRequest(cfg, time.Hour)
	if req.Env[protocol.EnvCacheController] != "https://ctl.example:8443/base" || len(req.Env) != 1 {
		t.Fatalf("env %v", req.Env)
	}
	if req.MaxLifetimeSec != 3600 || req.Hostname != "odrf-x" || len(req.MachineID) != 32 {
		t.Fatalf("request %+v", req)
	}
}
