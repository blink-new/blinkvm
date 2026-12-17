package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/meter"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

func TestSpareDisks(t *testing.T) {
	for _, c := range []struct {
		in     int
		nested bool
		want   int
	}{{0, false, 128}, {0, true, 16}, {-1, false, 0}, {-1, true, 0}, {4, false, 4}, {4, true, 4}} {
		if got := spareDisks(c.in, c.nested); got != c.want {
			t.Errorf("spareDisks(%d, nested %v) = %d, want %d", c.in, c.nested, got, c.want)
		}
	}
}

func TestFreePageReportingIsOnForSandboxHostsByDefault(t *testing.T) {
	off, on := false, true
	for _, c := range []struct {
		name string
		c    ServeConfig
		want bool
	}{
		{"runner-only host", ServeConfig{}, false},
		{"sandbox host", ServeConfig{SandboxAPI: &SandboxAPIConfig{}}, true},
		{"sandbox host, turned off", ServeConfig{SandboxAPI: &SandboxAPIConfig{}, FreePageReporting: &off}, false},
		{"runner-only host, turned on", ServeConfig{FreePageReporting: &on}, true},
	} {
		if got := freePageReporting(c.c); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestVMMsAheadDefaultOnBareMetalOnly(t *testing.T) {
	c := ServeConfig{
		Sizes:     map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 4096}, "linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		Templates: map[string]TemplateSpec{"default": {Size: "linux-x64-2cpu", Rootfs: "/srv/templates/default.ext4"}},
	}
	api := func(max int, ready map[string]int, ahead *VMMsAhead) *SandboxAPIConfig {
		return &SandboxAPIConfig{Max: max, Ready: ready, VMMsAhead: ahead}
	}
	for _, x := range []struct {
		name         string
		a            *SandboxAPIConfig
		nested       bool
		vcpus, wantN int
	}{
		{"bare metal: the plain create's size, the slots beside the ready clones", api(16, map[string]int{"default": 4, "linux-x64-2cpu": 2}, nil), false, 2, 10},
		{"bare metal: at most 100", api(400, map[string]int{"default": 67}, nil), false, 2, 100},
		{"bare metal: no slot left", api(4, map[string]int{"default": 4}, nil), false, 0, 0},
		{"nested: off", api(16, map[string]int{"default": 4}, nil), true, 0, 0},
		{"explicit on a nested host", api(16, nil, &VMMsAhead{VCPUs: 4, Max: 3}), true, 4, 3},
		{"explicit off", api(16, nil, &VMMsAhead{Max: 0}), false, 0, 0},
	} {
		vcpus, n := vmmsAhead(c, x.a, x.a.Max, x.nested)
		if vcpus != x.vcpus || n != x.wantN {
			t.Errorf("%s: %d VMMs of %d vCPUs, want %d of %d", x.name, n, vcpus, x.wantN, x.vcpus)
		}
	}
}

func TestTemplatesNeedAKnownSizeAFileAndTheirOwnName(t *testing.T) {
	sizes := map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 4096}}
	ok := ServeConfig{Sizes: sizes, Templates: map[string]TemplateSpec{
		"default": {Size: "linux-x64-2cpu", Rootfs: "/srv/templates/default.ext4"},
	}}
	if err := checkTemplates(ok); err != nil {
		t.Fatalf("a valid template refused: %v", err)
	}
	for name, tp := range map[string]TemplateSpec{
		"default":        {Size: "linux-x64-8cpu", Rootfs: "/srv/t.ext4"},
		"linux-x64-2cpu": {Size: "linux-x64-2cpu", Rootfs: "/srv/t.ext4"},
		"no-file":        {Size: "linux-x64-2cpu"},
		"Bad_Name":       {Size: "linux-x64-2cpu", Rootfs: "/srv/t.ext4"},
	} {
		if err := checkTemplates(ServeConfig{Sizes: sizes, Templates: map[string]TemplateSpec{name: tp}}); err == nil {
			t.Errorf("template %q %+v accepted", name, tp)
		}
	}
	// Hello names the templates only when the host serves the sandbox API.
	if got := helloTemplates(ok); got != nil {
		t.Errorf("hello without the sandbox API names %v", got)
	}
	ok.SandboxAPI = &SandboxAPIConfig{}
	if got := helloTemplates(ok); len(got) != 1 || got[0] != "default" {
		t.Errorf("hello names %v, want [default]", got)
	}
}

// A template with vcpus or memMiB of its own boots its golden and runs its sandboxes at them, says so in hello, and
// shares another template's root filesystem and version; out-of-range values are refused.
func TestATemplateWithItsOwnShapeBootsRunsAndReportsIt(t *testing.T) {
	dir := t.TempDir()
	rootfs := dir + "/default.ext4"
	if err := os.WriteFile(rootfs+".version", []byte("sandbox-default:2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sizes := map[string]control.SizeSpec{"sandbox-x64-2cpu": {VCPUs: 2, MemMiB: 2048}}
	c := ServeConfig{Sizes: sizes, SandboxAPI: &SandboxAPIConfig{}, Templates: map[string]TemplateSpec{
		"default":      {Size: "sandbox-x64-2cpu", Rootfs: rootfs},
		"default-512m": {Size: "sandbox-x64-2cpu", Rootfs: rootfs, MemMiB: 512},
		"one-cpu":      {Size: "sandbox-x64-2cpu", Rootfs: rootfs, VCPUs: 1},
	}}
	if err := checkTemplates(c); err != nil {
		t.Fatalf("valid shapes refused: %v", err)
	}
	g := templateGoldenOptions(c, "default-512m", c.Templates["default-512m"])
	if g.VCPUs != 2 || g.MemMiB != 512 || g.BaseRootfs != rootfs {
		t.Fatalf("golden %d vCPUs %d MiB from %s, want 2, 512 and the default's disk", g.VCPUs, g.MemMiB, g.BaseRootfs)
	}
	if g := templateGoldenOptions(c, "default", c.Templates["default"]); g.VCPUs != 2 || g.MemMiB != 2048 {
		t.Fatalf("default golden %d vCPUs %d MiB, want the size's 2 and 2048", g.VCPUs, g.MemMiB)
	}
	hello := helloTemplateSizes(c)
	want := map[string]control.SizeSpec{"default": {VCPUs: 2, MemMiB: 2048}, "default-512m": {VCPUs: 2, MemMiB: 512}, "one-cpu": {VCPUs: 1, MemMiB: 2048}}
	for name, w := range want {
		if hello[name] != w {
			t.Errorf("hello says %s runs at %+v, want %+v", name, hello[name], w)
		}
	}
	if v := templateVersions(c); v["default-512m"] != "sandbox-default:2" || v["default"] != "sandbox-default:2" {
		t.Errorf("versions %v: both read the shared disk's", v)
	}
	for _, bad := range []TemplateSpec{
		{Size: "sandbox-x64-2cpu", Rootfs: rootfs, MemMiB: 256},
		{Size: "sandbox-x64-2cpu", Rootfs: rootfs, MemMiB: 600},
		{Size: "sandbox-x64-2cpu", Rootfs: rootfs, VCPUs: 64},
		{Size: "sandbox-x64-2cpu", Rootfs: rootfs, VCPUs: -1},
	} {
		if err := checkTemplates(ServeConfig{Sizes: sizes, Templates: map[string]TemplateSpec{"t": bad}}); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestHelloNamesTheArchitectureAndEachTemplatesVersion(t *testing.T) {
	dir := t.TempDir()
	rootfs := dir + "/default.ext4"
	if err := os.WriteFile(rootfs+".version", []byte("sandbox-default:1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := ServeConfig{SandboxAPI: &SandboxAPIConfig{}, Templates: map[string]TemplateSpec{
		"default": {Size: "linux-x64-2cpu", Rootfs: rootfs},
		"other":   {Size: "linux-x64-2cpu", Rootfs: dir + "/missing.ext4"},
	}}
	if got := templateVersions(c); len(got) != 1 || got["default"] != "sandbox-default:1" {
		t.Fatalf("versions %v", got)
	}
	if a := hostArch(); a != "x64" && a != "arm64" {
		t.Fatalf("arch %q", a)
	}
}

// The host's controller connection carries its bearer token: only https:// (wss://) is accepted, plain HTTP only when a
// test sets ODR_HOSTD_TEST_ALLOW_HTTP_CONTROLLER (issue 358).
func TestControllerURLMustBeHTTPS(t *testing.T) {
	for _, ok := range []string{"", "https://c.example.com", "https://c.example.com/"} {
		if err := checkControllerURL(ok, false); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://c.example.com", "ws://c.example.com", "wss://c.example.com", "c.example.com", "HTTPS://c.example.com"} {
		if err := checkControllerURL(bad, false); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := checkControllerURL("http://127.0.0.1:8787", true); err != nil {
		t.Errorf("a test's plain-HTTP controller refused: %v", err)
	}
	if err := checkControllerURL("ws://127.0.0.1:8787", true); err == nil {
		t.Error("the test setting allows http:// only, but ws:// was accepted")
	}
	if got := controllerWS("https://c.example.com/"); got != "wss://c.example.com" {
		t.Errorf("controllerWS(https) = %q", got)
	}
	if got := controllerWS("http://127.0.0.1:8787"); got != "ws://127.0.0.1:8787" {
		t.Errorf("controllerWS(http) = %q", got)
	}
}

// Issue 447: with no max set, a host holds what its memory holds (one per 512 MiB of its sandbox memory), so the memory
// guard decides admission; 8 is the floor and 1024 the slot range's ceiling.
func TestAHostSizesItsMaxFromItsMemory(t *testing.T) {
	for _, x := range []struct{ capMiB, want int }{
		{188 * 1024, 376}, // a c8g.metal-24xl's sandbox memory: more than the 180 the measured month carried
		{2048, 8},
		{1 << 30, 1024},
	} {
		if got := autoMax(x.capMiB); got != x.want {
			t.Errorf("autoMax(%d) = %d, want %d", x.capMiB, got, x.want)
		}
	}
}

// Issue 447: a template the host cannot download, or whose golden fails, is left out with an error naming it and its
// path; the host starts with the rest, and neither reports nor serves the missing one.
func TestAHostStartsWithoutATemplateItCannotFetch(t *testing.T) {
	// The capture is locked: anything else in the process that logs meanwhile writes to it too.
	var mu sync.Mutex
	var logs bytes.Buffer
	out := log.Writer()
	log.SetOutput(lockedWriter(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return logs.Write(p) }))
	t.Cleanup(func() { log.SetOutput(out) })
	dir := t.TempDir()
	ok, broken := filepath.Join(dir, "default.ext4"), filepath.Join(dir, "broken.ext4")
	for _, p := range []string{ok, broken} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	missing := filepath.Join(dir, "gone.ext4")
	templates := map[string]TemplateSpec{
		"default": {Size: "s", Rootfs: ok},
		"gone":    {Size: "s", Rootfs: missing},
		"broken":  {Size: "s", Rootfs: broken},
		// A root filesystem without the data-plane agent: its golden never sees the agent's port open (issue 510).
		"agentless": {Size: "s", Rootfs: broken},
	}
	built := buildTemplates(templates, func(name string, tp TemplateSpec) (*vm.Golden, error) {
		switch name {
		case "broken":
			return nil, errors.New("boot timed out")
		case "agentless":
			return nil, fmt.Errorf("%w (port 10790 not open after 15s: the guest refused the port)", vm.ErrNoAgentPort)
		}
		return &vm.Golden{Dir: dir}, nil
	})
	if len(built) != 1 || built["default"] == nil {
		t.Fatalf("built %v", built)
	}
	if names := templateNames(ServeConfig{Templates: templates}); len(names) != 1 || names[0] != "default" {
		t.Fatalf("the host would report %v", names)
	}
	// Every template's golden waits for the data-plane agent's port.
	if o := templateGoldenOptions(ServeConfig{Sizes: map[string]control.SizeSpec{"s": {VCPUs: 2, MemMiB: 2048}}}, "default", templates["default"]); o.AgentPort != guestmux.Port || o.VCPUs != 2 {
		t.Fatalf("a template's golden options: %+v", o)
	}
	mu.Lock()
	got := logs.String()
	mu.Unlock()
	for _, want := range []string{"template gone: its root filesystem " + missing, "template broken: its golden from " + broken,
		"template agentless: its golden from " + broken + " failed (the guest never opened its data-plane agent's port"} {
		if !strings.Contains(got, want) {
			t.Fatalf("no error naming %q in %s", want, got)
		}
	}
}

// lockedWriter lets a test capture the process's logger behind its own lock.
type lockedWriter func([]byte) (int, error)

func (f lockedWriter) Write(p []byte) (int, error) { return f(p) }

// The bootstrap's record of the image release's files reaches hello as written (#447 B): a refusal is never dropped.
func TestReleaseRefusalsReachHello(t *testing.T) {
	var c ServeConfig
	raw := `{"release":{"image":"ondemand-runners-ubuntu-26.04-x","problems":[{"file":"bin/blink-guest","problem":"sha256 ab does not match the published cd"}],"degraded":"cannot list"}}`
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	hello, err := json.Marshal(control.Msg{Type: "hello", ReleaseImage: releaseImageOf(c), ReleaseProblems: releaseProblemsOf(c), ReleaseDegraded: releaseDegradedOf(c)})
	if err != nil {
		t.Fatal(err)
	}
	want := `"releaseImage":"ondemand-runners-ubuntu-26.04-x","releaseProblems":[{"file":"bin/blink-guest","problem":"sha256 ab does not match the published cd"}],"releaseDegraded":"cannot list"`
	if !strings.Contains(string(hello), want) {
		t.Errorf("hello is %s, want it to hold %s", hello, want)
	}
	// A host told no image reports neither.
	none, _ := json.Marshal(control.Msg{Type: "hello", ReleaseImage: releaseImageOf(ServeConfig{}), ReleaseProblems: releaseProblemsOf(ServeConfig{})})
	if strings.Contains(string(none), "release") {
		t.Errorf("hello for a host told no image is %s", none)
	}
}

func TestGoldenImageRefusesThePoolWhenItsCheckFailed(t *testing.T) {
	sizes := map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 4096}}
	cases := []struct {
		name   string
		golden *GoldenImage
		serves bool
	}{
		{"no image named (rootfs uploaded by hand)", nil, true},
		{"checksum verified", &GoldenImage{Image: "ondemand-runners-ubuntu-26.04-x", Sha256: "ab", Verified: true}, true},
		{"checksum mismatch", &GoldenImage{Image: "ondemand-runners-ubuntu-26.04-x", Problem: "sha256 mismatch"}, false},
		{"checksum missing", &GoldenImage{Image: "ondemand-runners-ubuntu-26.04-x", Problem: "no published sha256"}, false},
	}
	for _, tc := range cases {
		c := ServeConfig{Sizes: sizes, GoldenImage: tc.golden}
		if got := servesPool(c); got != tc.serves {
			t.Errorf("%s: servesPool = %v, want %v", tc.name, got, tc.serves)
		}
		if got := len(helloSizes(c)) > 0; got != tc.serves {
			t.Errorf("%s: hello offers sizes = %v, want %v", tc.name, got, tc.serves)
		}
		if tc.golden == nil {
			if goldenImageOf(c) != "" || goldenVerifiedOf(c) != nil || goldenProblemOf(c) != "" {
				t.Errorf("%s: hello reports a golden image for a host told none", tc.name)
			}
			continue
		}
		if goldenImageOf(c) != tc.golden.Image || *goldenVerifiedOf(c) != tc.golden.Verified || goldenProblemOf(c) != tc.golden.Problem {
			t.Errorf("%s: hello reports %q %v %q", tc.name, goldenImageOf(c), *goldenVerifiedOf(c), goldenProblemOf(c))
		}
	}
}

// Issue 585: job VMs are counted live through the disk door, using each golden's rootfs size (unjailed) or its jail
// quota (golden footprint + pool.DiskHeadroomBytes), falling back to 64 GiB when unreadable.
func TestJobDiskSizesUsesRootfsOrJailQuotaWith64GiBFallback(t *testing.T) {
	dir := t.TempDir()
	writeSized := func(name string, size int64) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, nil, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(p, size); err != nil {
			t.Fatal(err)
		}
	}
	writeSized("rootfs.ext4", 3<<30)
	writeSized("mem", 1<<30)
	writeSized("vmstate", 1<<20)
	missingDir := filepath.Join(dir, "missing")
	goldens := map[string]*vm.Golden{
		"ok":      {Dir: dir},
		"missing": {Dir: missingDir},
	}
	unjailed := jobDiskSizes(goldens, false)
	if unjailed["ok"] != 3<<10 {
		t.Fatalf("unjailed ok = %d MiB, want %d", unjailed["ok"], 3<<10)
	}
	if unjailed["missing"] != 64<<10 {
		t.Fatalf("unjailed missing = %d MiB, want 64 GiB fallback", unjailed["missing"])
	}
	jailed := jobDiskSizes(goldens, true)
	// Footprint = 3 GiB rootfs + 1 GiB mem + 1 MiB vmstate + 2 GiB DiskHeadroomBytes = 6 GiB + 1 MiB.
	if want := (6 << 10) + 1; jailed["ok"] != want {
		t.Fatalf("jailed ok = %d MiB, want %d", jailed["ok"], want)
	}
	if jailed["missing"] != 64<<10 {
		t.Fatalf("jailed missing = %d MiB, want 64 GiB fallback", jailed["missing"])
	}
}

// A sandbox template's golden counts, for a running sandbox, the most its guest can write: the 20 GiB default
// template counts 20 GiB however little it holds; a disk that cannot be read counts 64 GiB.
func TestGoldenDiskMiBCountsTheMostAGuestCanWrite(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "rootfs.ext4"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(20 << 30); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, 4<<20), 0); err != nil {
		t.Fatal(err)
	}
	f.Close()
	got := goldenDiskMiB(map[string]*vm.Golden{"default": {Dir: dir}, "missing": {Dir: filepath.Join(dir, "x")}})
	if got["default"] != 20<<10 {
		t.Fatalf("a 20 GiB golden holding 4 MiB counts %d MiB", got["default"])
	}
	if got["missing"] != 64<<10 {
		t.Fatalf("an unreadable golden counts %d MiB, want 64 GiB", got["missing"])
	}
	// rootfsTargetBytes defaults to 0 (off) on both unjailed and jailed hosts, and honors explicit positive opt-in on jailed hosts.
	if got := rootfsTargetBytes(nil, false); got != 0 {
		t.Fatalf("unjailed rootfsTargetBytes = %d, want 0", got)
	}
	if got := rootfsTargetBytes(nil, true); got != 0 {
		t.Fatalf("jailed default rootfsTargetBytes = %d, want 0 (off by default)", got)
	}
	if got := rootfsTargetBytes(&SandboxAPIConfig{RootfsTargetGiB: 16}, false); got != 0 {
		t.Fatalf("unjailed opt-in rootfsTargetBytes = %d, want 0", got)
	}
	if got := rootfsTargetBytes(&SandboxAPIConfig{RootfsTargetGiB: 16}, true); got != 16<<30 {
		t.Fatalf("jailed opt-in rootfsTargetBytes = %d, want 16 GiB", got)
	}
}

// An unjailed host charges a running checkpointable sandbox its disk twice (the live disk and the copy a checkpoint
// pins), a sandbox that is never checkpointed once, and a jailed host once (its quota holds the checkpoints).
func TestUnjailedCheckpointableSandboxesOweTheirDiskTwice(t *testing.T) {
	disk := map[string]int{"default": 22803, "plain": 954}
	ckpt := map[string]bool{"default": true}
	if got := sandboxDiskCharge(disk, ckpt, false); got["default"] != 2*22803 || got["plain"] != 954 {
		t.Fatalf("unjailed: %v", got)
	}
	if got := sandboxDiskCharge(disk, ckpt, true); got["default"] != 22803 || got["plain"] != 954 {
		t.Fatalf("jailed: %v", got)
	}
}

func TestNewHostBudgetAndJailedSandboxHelpers(t *testing.T) {
	api := &SandboxAPIConfig{}
	c := ServeConfig{
		ControllerURL: "https://controller.example",
		Shared:        true,
		Sizes:         map[string]control.SizeSpec{"s2": {VCPUs: 2, MemMiB: 2048}},
		Templates:     map[string]TemplateSpec{"default": {Size: "s2", Rootfs: "/srv/templates/default.ext4"}},
		SandboxAPI:    api,
	}
	diskFree := func() (int64, error) { return int64(110240) << 20, nil }
	b := newHostBudget(c, api, 16, 32000, 34000, 3000, 12, true, diskFree, func() int { return 1000 })
	if b == nil {
		t.Fatal("expected shared host budget when both pool and sandbox API are enabled")
	}
	if got := b.Cap(); got.VCPUs != 12 || got.MemMiB != 31000 {
		t.Fatalf("budget cap = %+v, want vcpus=12 mem=31000", got)
	}
	if ci := b.Floor(capacity.ClassCI); ci != (capacity.Resources{VCPUs: 7, MemMiB: 18600, DiskMiB: 60000}) {
		t.Fatalf("ci floor = %+v", ci)
	}
	if sbxF := b.Floor(capacity.ClassSandbox); sbxF != (capacity.Resources{VCPUs: 3, MemMiB: 7750, DiskMiB: 25000}) {
		t.Fatalf("sandbox floor = %+v", sbxF)
	}
	// A host that serves only sandboxes keeps no CI floor: a jailed c8id.xlarge (2 job vCPUs) fits a 2-vCPU sandbox.
	only := &SandboxAPIConfig{SandboxOnly: true}
	co := c
	co.SandboxAPI = only
	sb := newHostBudget(co, only, 2, 5727, 8000, 2048, 0, true, diskFree, nil)
	if sb == nil {
		t.Fatal("expected a host budget on a sandbox-only shared host")
	}
	if ci := sb.Floor(capacity.ClassCI); ci != (capacity.Resources{}) {
		t.Fatalf("sandbox-only ci floor = %+v, want none", ci)
	}
	if head, _ := sb.Headroom(capacity.ClassSandbox); head.VCPUs != 2 || head.MemMiB != 5727 {
		t.Fatalf("sandbox-only sandbox headroom = %+v, want the whole cap (2 vCPUs, 5727 MiB)", head)
	}
	if mixed := newHostBudget(c, api, 2, 5727, 8000, 2048, 0, true, diskFree, nil); mixed != nil {
		if head, _ := mixed.Headroom(capacity.ClassSandbox); head.VCPUs >= 2 {
			t.Fatalf("a host that also runs CI kept no CI floor: sandbox headroom %+v", head)
		}
	}
	if standalone := newHostBudget(ServeConfig{SandboxAPI: api}, api, 8, 8000, 8000, 2048, 0, true, diskFree, nil); standalone != nil {
		t.Fatal("standalone sandbox host should not get a mixed CI/sandbox floor budget")
	}

	// Jailed templates default to checkpointable=true; explicit false disables local checkpoints.
	if cp := templateCheckpointable(c, true); !cp["default"] || cp["s2"] {
		t.Fatalf("default jailed templateCheckpointable = %v", cp)
	}
	off := false
	c.SandboxAPI.JailedCheckpoints = &off
	if cp := templateCheckpointable(c, true); cp["default"] {
		t.Fatalf("jailedCheckpoints=false ignored: %v", cp)
	}

	// Shared hosts create no speculative ready clones unless readyTeams is set; trusted hosts default to trusted.accounts.
	if got := sandboxReadyTeams(c, api); len(got) != 0 {
		t.Fatalf("shared readyTeams default = %v, want empty", got)
	}
	trusted := ServeConfig{Trusted: &TrustedConfig{Accounts: []string{"100001", "100002"}}}
	if got := sandboxReadyTeams(trusted, &SandboxAPIConfig{}); len(got) != 2 {
		t.Fatalf("trusted readyTeams default = %v, want 2 accounts", got)
	}
	if got := sandboxReadyTeams(trusted, &SandboxAPIConfig{ReadyTeams: []string{"100002", "999999"}}); len(got) != 1 || got[0] != "100002" {
		t.Fatalf("trusted readyTeams filtered = %v, want [100002]", got)
	}

	// Disk floors adapt to live free disk rather than staying pinned to the boot snapshot, and memTotal <= reserveMiB clamps safely to 1 MiB.
	liveDisk := int64(110240) << 20
	dyn := newHostBudget(c, api, 16, 32000, 34000, 3000, 12, true, func() (int64, error) { return liveDisk, nil }, nil)
	liveDisk = int64(50240) << 20 // 40000 MiB usable after 10240 reserve -> CI floor 24000, sandbox room 16000
	if room := dyn.Room(capacity.ClassSandbox).DiskMiB; room != 16000 {
		t.Fatalf("dynamic sandbox disk room = %d, want 16000", room)
	}
	tight := newHostBudget(c, api, 8, 8000, 2048, 3000, 0, false, nil, nil)
	if got := tight.Cap().MemMiB; got != 1 {
		t.Fatalf("tight mem cap when memTotal <= reserveMiB = %d, want 1", got)
	}
}

func TestFanoutEnabled(t *testing.T) {
	trusted := &TrustedConfig{Accounts: []string{"1001"}, Egress: "open"}
	cases := []struct {
		name    string
		cfg     ServeConfig
		fanVMM  bool
		nested  bool
		wantOn  bool
		wantWhy string
	}{
		{"unjailed bare metal with odr VMM", ServeConfig{}, true, false, true, ""},
		{"unjailed nested with odr VMM", ServeConfig{}, true, true, true, ""},
		{"trusted jailed bare metal with odr VMM", ServeConfig{Trusted: trusted}, true, false, true, ""},
		{"trusted jailed nested stays off", ServeConfig{Trusted: trusted}, true, true, false, "bare-metal"},
		{"shared customer bare metal stays off", ServeConfig{Shared: true}, true, false, false, ""},
		{"shared customer nested stays off", ServeConfig{Shared: true}, true, true, false, ""},
		{"trusted with stock VMM stays off", ServeConfig{Trusted: trusted}, false, false, false, "patch 0005"},
		{"explicitly disabled", ServeConfig{Trusted: trusted, FanoutMax: -1}, true, false, false, ""},
	}
	for _, tc := range cases {
		on, why := fanoutEnabled(tc.cfg, tc.fanVMM, tc.nested)
		if on != tc.wantOn || (tc.wantWhy != "" && !strings.Contains(why, tc.wantWhy)) {
			t.Errorf("%s: got (%v, %q), want (%v, containing %q)", tc.name, on, why, tc.wantOn, tc.wantWhy)
		}
	}
}

type staticMeterSource []meter.VM

func (s staticMeterSource) VMs() []meter.VM { return s }

func TestVMCPUReaderUsesMeterTotalsAndWindow(t *testing.T) {
	root := t.TempDir()
	cg := filepath.Join(root, "cgroup", "odr", "70", "vm1")
	if err := os.MkdirAll(cg, 0o755); err != nil {
		t.Fatal(err)
	}
	writeCPU := func(usec int64) {
		if err := os.WriteFile(filepath.Join(cg, "cpu.stat"), []byte(fmt.Sprintf("usage_usec %d\n", usec)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m := meter.New(staticMeterSource{{ID: "vm1", Team: "70", Kind: "ci", Cgroup: "odr/70/vm1", VCPUs: 2}}, meter.Host{ID: "h1", Boot: "b1"})
	m.CgroupRoot = filepath.Join(root, "cgroup")
	m.NetRoot = filepath.Join(root, "net")
	m.ProcRoot = filepath.Join(root, "proc")
	read := vmCPUReader(m)

	t0 := time.Unix(1_800_000_000, 0)
	writeCPU(1_000_000)
	m.Sample(t0)
	if _, _, _, ok := read("vm1"); ok {
		t.Fatal("expected false until cumulative allocated vCPU time is positive")
	}

	writeCPU(20_600_000) // 19.6 CPU-s over 10 s on 2 vCPUs = 98%
	m.Sample(t0.Add(10 * time.Second))
	used, alloc, pct, ok := read("vm1")
	if !ok || used != 19_600 || alloc != 20_000 || pct != 98 {
		t.Fatalf("vmCPUReader = (used=%.1f, alloc=%.1f, pct=%.1f, ok=%v), want (19600, 20000, 98, true)", used, alloc, pct, ok)
	}
}

// TestKeepAliveDue: the power-off is pushed out at once, then every half hour while the controller was heard from in
// the last day, and no longer once it was not.
func TestKeepAliveDue(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name             string
		heard, scheduled time.Time
		want             bool
	}{
		{"first", now, time.Time{}, true},
		{"too soon", now, now.Add(-10 * time.Minute), false},
		{"half an hour on", now, now.Add(-keepAliveEvery), true},
		{"controller quiet for hours", now.Add(-5 * time.Hour), now.Add(-time.Hour), true},
		{"controller gone a day", now.Add(-keepAliveOrphan), now.Add(-time.Hour), false},
	}
	for _, c := range cases {
		if got := keepAliveDue(now, c.heard, c.scheduled); got != c.want {
			t.Errorf("%s: keepAliveDue = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestKeepHostAliveSchedulesAtOnce: a working daemon schedules the power-off as soon as it starts.
func TestKeepHostAliveSchedulesAtOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan int, 1)
	go keepHostAlive(ctx, 120, func() bool { return true }, func() bool { return false }, func(m int) error {
		select {
		case got <- m:
		default:
		}
		return nil
	}, 10*time.Millisecond, time.Time{})
	defer cancel()
	select {
	case m := <-got:
		if m != 120 {
			t.Fatalf("scheduled %d minutes, want 120", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no power-off scheduled")
	}
}

// TestKeepHostAliveStopsWhenPoweringOff: once the host powers off, the keep-alive no longer moves the power-off away,
// so a power-off that fails still comes at the last scheduled time.
func TestKeepHostAliveStopsWhenPoweringOff(t *testing.T) {
	var calls atomic.Int32
	done := make(chan struct{})
	go func() {
		keepHostAlive(context.Background(), 120, func() bool { return true }, func() bool { return true },
			func(int) error { calls.Add(1); return nil }, time.Millisecond, time.Time{})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("keep-alive kept running while the host powers off")
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("scheduled %d times while powering off, want 0", n)
	}
}

// TestFirstKeepAliveFailsClosed: a host whose power-off cannot be moved away serves no sandbox; one that succeeds on a
// later try does.
func TestFirstKeepAliveFailsClosed(t *testing.T) {
	ctx := context.Background()
	fail := func(int) error { return errors.New("no shutdown") }
	if err := firstKeepAlive(ctx, 120, fail, 3, time.Millisecond); err == nil {
		t.Fatal("firstKeepAlive succeeded with a failing schedule")
	}
	n := 0
	flaky := func(int) error {
		n++
		if n < 3 {
			return errors.New("busy")
		}
		return nil
	}
	if err := firstKeepAlive(ctx, 120, flaky, 3, time.Millisecond); err != nil {
		t.Fatalf("firstKeepAlive = %v, want success on the third try", err)
	}
}

// TestDrainHoldsAcrossARestartInTheSameBoot: a drain recorded in this boot is found again by a restarted daemon.
func TestDrainHoldsAcrossARestartInTheSameBoot(t *testing.T) {
	if kernelBootID() == "" {
		t.Skip("no kernel boot id on this system")
	}
	work := t.TempDir()
	if drainedThisBoot(work) {
		t.Fatal("a fresh work directory reads as drained")
	}
	markDraining(work)
	if !drainedThisBoot(work) {
		t.Fatal("the recorded drain was not found")
	}
	if err := os.WriteFile(filepath.Join(work, drainMarker), []byte("another-boot\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if drainedThisBoot(work) {
		t.Fatal("a drain from another boot was honoured")
	}
}

func TestSandboxMemOvercommitAppliesOnlyToSandboxOnlyHosts(t *testing.T) {
	c := ServeConfig{
		ControllerURL: "https://ctrl.example",
		Sizes:         map[string]control.SizeSpec{"sandbox-x64-2cpu": {VCPUs: 2, MemMiB: 2048}},
	}
	// Sandbox-only host with 2x memory overcommit doubles the memory cap and keeps CI floor at 0.
	only := &SandboxAPIConfig{SandboxOnly: true, MemOvercommit: 2}
	if err := checkSandboxMemOvercommit(only); err != nil {
		t.Fatalf("valid memOvercommit refused: %v", err)
	}
	b := newHostBudget(c, only, 24, 28000, 32000, 2048, 32, true, nil, nil)
	if got, want := b.Cap().MemMiB, 56000; got != want {
		t.Fatalf("sandbox-only 2x mem cap = %d, want %d", got, want)
	}
	if ci := b.Floor(capacity.ClassCI); ci.MemMiB != 0 || ci.VCPUs != 0 {
		t.Fatalf("sandbox-only host has non-zero CI floor: %+v", ci)
	}

	// Mixed CI+sandbox host ignores MemOvercommit > 1 so CI runner VMs stay admitted at 1x memory.
	mixed := &SandboxAPIConfig{SandboxOnly: false, MemOvercommit: 2}
	if err := checkSandboxMemOvercommit(mixed); err != nil {
		t.Fatalf("mixed memOvercommit errored: %v", err)
	}
	bm := newHostBudget(c, mixed, 24, 28000, 32000, 2048, 32, true, nil, nil)
	if got, want := bm.Cap().MemMiB, 28000; got != want {
		t.Fatalf("mixed host mem cap = %d, want %d (no overcommit)", got, want)
	}

	// Out-of-range values fail validation.
	for _, bad := range []float64{-1, 0.5, 4.5} {
		if err := checkSandboxMemOvercommit(&SandboxAPIConfig{SandboxOnly: true, MemOvercommit: bad}); err == nil {
			t.Errorf("memOvercommit %.2f accepted, want error", bad)
		}
	}
}

// TestSandboxMemOvercommitOffByDefault: a host whose config sets no sandboxApi.memOvercommit, sandbox-only or not, keeps
// main's 1x sandbox memory cap and leaves the physical memory guard off.
func TestSandboxMemOvercommitOffByDefault(t *testing.T) {
	c := ServeConfig{
		ControllerURL: "https://ctrl.example",
		Sizes:         map[string]control.SizeSpec{"sandbox-x64-2cpu": {VCPUs: 2, MemMiB: 2048}},
	}
	for _, a := range []*SandboxAPIConfig{nil, {}, {SandboxOnly: true}, {SandboxOnly: true, MemOvercommit: 1}} {
		if err := checkSandboxMemOvercommit(a); err != nil {
			t.Fatalf("%+v: %v", a, err)
		}
		if got := sandboxMemOvercommit(a); got != 1 {
			t.Fatalf("%+v: overcommit = %v, want 1", a, got)
		}
		if a == nil {
			continue
		}
		if got, want := newHostBudget(c, a, 24, 28000, 32000, 2048, 32, true, nil, nil).Cap().MemMiB, 28000; got != want {
			t.Fatalf("%+v: sandbox mem cap = %d, want %d (1x, as before)", a, got, want)
		}
	}
}

func TestMixedSandboxPrimaryCIBudgetAndValidation(t *testing.T) {
	c := ServeConfig{
		ControllerURL: "https://ctrl.example",
		Sizes:         map[string]control.SizeSpec{"sandbox-x64-2cpu": {VCPUs: 2, MemMiB: 2048}, "linux-x64-4cpu": {VCPUs: 4, MemMiB: 16384}},
	}
	ci0, sbx50 := 0, 50
	a := &SandboxAPIConfig{
		CIFloorPct:       &ci0,
		SandboxFloorPct:  &sbx50,
		CIMaxVMs:         2,
		CIReserveVCPUs:   4,
		CIReserveMemMiB:  8192,
		CIReserveDiskMiB: 20480,
	}
	if err := checkMixedCIBudget(a); err != nil {
		t.Fatalf("valid mixed CI budget rejected: %v", err)
	}
	c.SandboxAPI = a
	if got := ciMaxVMs(c); got != 2 {
		t.Fatalf("ciMaxVMs = %d, want 2", got)
	}
	b := newHostBudget(c, a, 32, 60000, 65536, 2048, 32, true, nil, nil)
	if ci := b.Floor(capacity.ClassCI); ci != (capacity.Resources{}) {
		t.Fatalf("ci floor = %+v, want zero", ci)
	}
	if sbx := b.Floor(capacity.ClassSandbox); sbx.VCPUs != 16 || sbx.MemMiB != 30000 {
		t.Fatalf("sandbox floor = %+v, want 16 vCPUs / 30000 MiB", sbx)
	}
	if head, _ := b.Headroom(capacity.ClassSandbox); head.VCPUs != 32 || head.MemMiB != 60000 {
		t.Fatalf("idle sandbox headroom = %+v, want full host (32 vCPUs / 60000 MiB)", head)
	}
	neg, over := -1, 101
	ci60, sbx50b := 60, 50
	for _, bad := range []*SandboxAPIConfig{
		{CIFloorPct: &neg},
		{SandboxFloorPct: &over},
		{CIFloorPct: &ci60, SandboxFloorPct: &sbx50b},
		{CIMaxVMs: -1},
		{CIReserveMemMiB: -1},
	} {
		if err := checkMixedCIBudget(bad); err == nil {
			t.Errorf("invalid mixed budget %+v accepted, want error", bad)
		}
	}
}
