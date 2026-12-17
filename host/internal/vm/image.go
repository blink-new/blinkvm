package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

// An image whose manifest says "zero_regions": "absent" holds only its data regions: the VMM must map every zero run
// as anonymous memory (engine/vmm patch 0004). A stock VMM would map the whole file, and every zero page a guest then
// touched would be allocated in the shared image and charged to that guest (6.8 GiB measured on the CI golden), so
// such an image is refused unless the VMM says it can map zero runs.

// FeatureZeroRuns is what a VMM with patch 0004 prints among its features.
const FeatureZeroRuns = "zero-runs"

// FeatureVsockResetOnRestore is what a VMM with patch 0005 prints: its snapshots carry no vsock reset, which it sends
// to a restored guest instead, so a VM that keeps running keeps its connections.
const FeatureVsockResetOnRestore = "vsock-reset-on-restore"

// FeatureDirectIO is the word a VMM with engine/vmm patch 0007 prints: started with ODR_DIRECT_IO, it sends a VM's
// aligned disk requests through an O_DIRECT handle, so the host caches nothing on the VM's behalf.
const FeatureDirectIO = "direct-io"

// DirectIOStatsFile is where, inside its jail, a VMM with direct I/O writes how many disk requests took the direct
// handle and how many fell back to the buffered one (`direct N`, `fallback M`).
const DirectIOStatsFile = "run/direct-io-stats"

// FeatureClockAdvance is the word a VMM with engine/vmm patch 0008 prints: it moves a woken checkpoint's guest
// clock on by the time the checkpoint spent on disk, when the checkpoint has an AdvanceClockFile.
const FeatureClockAdvance = "clock-advance"

// FeaturePauseFreezeClock is the word a VMM with engine/vmm patch 0010 prints: paused with `odr_freeze_clock`, its
// guest's clock stands still until the next resume (its TSC and KVM clock move back by the time paused), as a
// snapshot's does, so timers due while a ready clone waits in the pool do not all run at its claim.
const FeaturePauseFreezeClock = "pause-freeze-clock"

// FeatureOpRuns is the word a VMM with engine/vmm patch 0009 prints: its block rate limiter counts one operation per
// started 256 KiB of a run of back-to-back requests, as a cloud volume does, not one per request.
const FeatureOpRuns = "op-runs"

// AdvanceClockFile marks a checkpoint (never a template's image) with the host's wall clock, in ns since the epoch, just
// before its snapshot: a VMM with patch 0008 loading it moves the guest's counter on by the time since, as a pause
// would. A VMM without the patch ignores it, and the guest's clock then stands still while it is on disk.
const AdvanceClockFile = "advance-clock"

// ResetOnRestoreFile marks a snapshot taken by such a VMM; only such a VMM may load it (CheckImage).
const ResetOnRestoreFile = "vsock-reset-on-restore"

// ZeroRunsFile lists an image's zero runs next to its memory file; the VMM maps each as anonymous memory.
const ZeroRunsFile = "zero-runs.list"

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

var featureCache sync.Map // featureKey -> map[string]bool

// featureKey names one build of a VMM binary: the daemon replaces a binary in place on upgrade, so the path alone
// would keep the old build's answer.
type featureKey struct {
	path  string
	size  int64
	mtime int64
}

// VMMFeatures asks a VMM binary which engine patches it carries: patched builds answer `--odr-features` with a list
// of words; a stock Firecracker rejects the flag, which means none.
func VMMFeatures(bin string) map[string]bool {
	key := featureKey{path: bin}
	if p, err := exec.LookPath(bin); err == nil {
		if st, err := os.Stat(p); err == nil {
			key = featureKey{path: p, size: st.Size(), mtime: st.ModTime().UnixNano()}
		}
	}
	if f, ok := featureCache.Load(key); ok {
		return f.(map[string]bool)
	}
	features := map[string]bool{}
	if out, err := exec.Command(bin, "--odr-features").Output(); err == nil {
		for _, w := range strings.Fields(string(out)) {
			features[w] = true
		}
	}
	featureCache.Store(key, features)
	return features
}

// CheckImage refuses to restore an image the VMM cannot map safely. The VMM acts on `zero-runs.list` next to the
// memory file whatever the manifest says (a local checkpoint carries the list and no manifest), so that file alone
// needs a VMM that maps zero runs; so does a manifest saying "zero_regions": "absent". A directory with neither (a
// golden snapshot as MakeGolden writes it) needs nothing.
func CheckImage(dir, vmmBin string) error {
	needs := fileExists(filepath.Join(dir, ZeroRunsFile))
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	default:
		var m struct {
			ZeroRegions string `json:"zero_regions"`
		}
		if err := json.Unmarshal(b, &m); err != nil {
			return fmt.Errorf("image %s: manifest: %w", dir, err)
		}
		switch m.ZeroRegions {
		case "", "instantiated":
		case "absent":
			needs = true
		default:
			return fmt.Errorf("image %s: unknown zero_regions %q", dir, m.ZeroRegions)
		}
	}
	// A snapshot taken by a VMM with patch 0005 carries no vsock reset: only a VMM that sends it at restore may load
	// it, or the guest would keep connections whose host side is gone.
	if fileExists(filepath.Join(dir, ResetOnRestoreFile)) && !VMMFeatures(vmmBin)[FeatureVsockResetOnRestore] {
		return fmt.Errorf("refusing snapshot %s: it was taken without a vsock reset and the VMM %q does not send one "+
			"at restore (it needs engine/vmm patch 0005)", dir, vmmBin)
	}
	if needs && !VMMFeatures(vmmBin)[FeatureZeroRuns] {
		return fmt.Errorf("refusing image %s: its zero regions are absent and the VMM %q cannot map zero runs "+
			"(it needs engine/vmm patch 0004); mapped whole, the guest's zero pages would grow the shared image",
			dir, vmmBin)
	}
	return nil
}
