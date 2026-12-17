package vm

import (
	"os"
	"sort"
	"strconv"
	"strings"
)

// MaxJailedRecentPages bounds the working-set page list written into a non-fork jailed checkpoint (128 MiB = 32,768
// pages). Synchronous KVM_PRE_FAULT_MEMORY during LoadSnapshot is independently capped by placeBoundedWakeWorkingSet
// (resident pages up to MaxWakePrepopulateBytes + MaxNVMeWakeColdPages / MaxEBSWakeColdPages), while keeping up to
// 128 MiB in working-set.list lets #1852's learned golden/preview hot pages survive pause/local and S3 cycles for
// asynchronous in-cgroup FADV_WILLNEED prefetching.
var MaxJailedRecentPages = 32768

// capWakeWorkingSet picks the working-set page map for a non-fork jailed checkpoint, normalizes entries to read-only,
// and caps it to maxPages. It prefers recent (pages accessed since TrackRecent); when recent is empty (e.g. idle page
// tracking unavailable or markIdle finished just before pause), it falls back to resident so wake still pre-populates
// the guest kernel and agents. When capped, it keeps the lowest maxPages offsets (where kernel text, slab, and early
// agents reside).
func capWakeWorkingSet(recent, resident map[uint64]bool, maxPages int) map[uint64]bool {
	src := recent
	if len(src) == 0 {
		src = resident
	}
	if len(src) == 0 {
		return nil
	}
	if maxPages <= 0 || len(src) <= maxPages {
		out := make(map[uint64]bool, len(src))
		for off := range src {
			out[off] = false
		}
		return out
	}
	offs := make([]uint64, 0, len(src))
	for off := range src {
		offs = append(offs, off)
	}
	sort.Slice(offs, func(i, j int) bool { return offs[i] < offs[j] })
	out := make(map[uint64]bool, maxPages)
	for _, off := range offs[:maxPages] {
		out[off] = false
	}
	return out
}

// maxJailedWakeWritePages caps the total number of writable ("W") entries emitted into a jailed checkpoint's
// working-set.list (8 MiB = 2,048 pages) so synchronous CoW pre-faulting stays bounded while prioritizing live
// written pages of the waking VM (blink-guest heap/stacks, vsock rings, kernel slab).
const maxJailedWakeWritePages = 2048

// writeBoundedJailedWorkingSet writes a non-fork jailed checkpoint's working-set.list with a hard ceiling of maxPages
// total entries so repeated pause/wake cycles never grow working-set.list unboundedly. Wake-critical prior/golden
// pages from src that are also in picked (e.g. blink-guest/vsock pages in high guest RAM) take highest priority so a
// heavy workload touching >maxPages low-GPA pages never evicts agent/vsock pages. Up to 25% of maxPages (priorReserve)
// is reserved for prior/golden entries (overlapping ones first, then lowest offsets), remaining budget is filled from
// picked in ascending offset order, and any unused slack is topped up from remaining prior entries.
func writeBoundedJailedWorkingSet(src, dst string, picked map[uint64]bool, maxPages int) error {
	return writeBoundedJailedWorkingSetWithFallback(src, dst, picked, nil, maxPages)
}

// writeBoundedJailedWorkingSetWithFallback is writeBoundedJailedWorkingSet with an optional fallback page set (the live
// VM's full residentPages map) used only to top up remaining slack after prior and picked, ensuring that on a box's
// first checkpoint (n=0, e.g. when golden/working-set.list is absent or after a ready-clone markIdle), blink-guest's
// Activate-time pages are still recorded in working-set.list. Live written pages in picked (picked[off] == true) keep
// their W bit up to maxJailedWakeWritePages ahead of stale cold prior W entries.
func writeBoundedJailedWorkingSetWithFallback(src, dst string, picked, fallback map[uint64]bool, maxPages int) error {
	type entry struct {
		off uint64
		w   bool
	}
	var prior []entry
	priorMap := map[uint64]bool{}
	if src != "" {
		b, err := os.ReadFile(src)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				f := strings.Fields(line)
				if len(f) != 2 {
					continue
				}
				off, perr := strconv.ParseUint(f[1], 16, 64)
				if perr != nil {
					continue
				}
				w := f[0] == "W"
				if prev, dup := priorMap[off]; dup {
					if w && !prev {
						priorMap[off] = true
					}
					continue
				}
				priorMap[off] = w
				prior = append(prior, entry{off: off, w: w})
			}
			for i := range prior {
				prior[i].w = priorMap[prior[i].off]
			}
		}
	}
	pages := make(map[uint64]bool, min(len(picked)+len(prior)+len(fallback), max(maxPages, 0)))
	if maxPages <= 0 {
		for off, w := range picked {
			pages[off] = w
		}
		for _, e := range prior {
			if prev, ok := pages[e.off]; ok {
				pages[e.off] = prev || e.w
			} else {
				pages[e.off] = e.w
			}
		}
		for off := range fallback {
			if _, ok := pages[off]; !ok {
				pages[off] = false
			}
		}
		_, _, err := writeWorkingSet(dst, pages)
		return err
	}

	// Partition prior entries into those recently touched (highest priority: active wake-critical pages including
	// blink-guest/vsock in high RAM) and untouched prior entries.
	var hotPrior, coldPrior []entry
	for _, e := range prior {
		if pw, ok := picked[e.off]; ok {
			hotPrior = append(hotPrior, entry{off: e.off, w: e.w || pw})
		} else {
			coldPrior = append(coldPrior, e)
		}
	}
	sort.Slice(hotPrior, func(i, j int) bool { return hotPrior[i].off < hotPrior[j].off })
	sort.Slice(coldPrior, func(i, j int) bool { return coldPrior[i].off < coldPrior[j].off })

	priorReserve := maxPages / 4
	if priorReserve == 0 && maxPages > 0 {
		priorReserve = 1
	}

	wBudget := maxJailedWakeWritePages
	addPage := func(off uint64, wantW bool) {
		if wantW && wBudget > 0 {
			pages[off] = true
			wBudget--
			return
		}
		pages[off] = false
	}

	// 1. All hot prior entries (prior ∩ picked), up to maxPages, never evicted by low-GPA workload pages.
	for _, e := range hotPrior {
		if len(pages) >= maxPages {
			break
		}
		addPage(e.off, e.w)
	}
	// 2. Reserve up to priorReserve total prior entries from coldPrior so wake-critical golden pages survive even if
	// idle-page tracking missed them during a short run. Defer coldPrior W promotion until after live picked writes
	// have claimed their share of wBudget so stale golden W pages cannot crowd out live blink-guest/vsock writes.
	var coldReserve []entry
	for _, e := range coldPrior {
		if len(pages) >= priorReserve || len(pages) >= maxPages {
			break
		}
		pages[e.off] = false
		if e.w {
			coldReserve = append(coldReserve, e)
		}
	}
	// 3. Fill remaining budget up to maxPages from freshly picked pages not yet included (live written pages first up
	// to wBudget so blink-guest heap/vsock rings at high GPA survive, then ascending offset order).
	if len(pages) < maxPages && len(picked) > 0 {
		freshWrite := make([]uint64, 0)
		freshRead := make([]uint64, 0, len(picked))
		for off, w := range picked {
			if _, already := pages[off]; already {
				continue
			}
			if w {
				freshWrite = append(freshWrite, off)
			} else {
				freshRead = append(freshRead, off)
			}
		}
		sort.Slice(freshWrite, func(i, j int) bool { return freshWrite[i] < freshWrite[j] })
		sort.Slice(freshRead, func(i, j int) bool { return freshRead[i] < freshRead[j] })
		// When live written pages exceed wBudget, split wBudget 50% low-GPA + 50% high-GPA so low-GPA workload
		// writes cannot demote high-GPA blink-guest heap/stack/vsock pages to R (or drop them when near maxPages).
		if len(freshWrite) > 0 {
			wTake := min(len(freshWrite), wBudget, maxPages-len(pages))
			var restWrites []uint64
			if wTake > 0 {
				if len(freshWrite) <= wTake {
					for _, off := range freshWrite {
						addPage(off, true)
					}
				} else {
					lowW := wTake / 2
					highW := wTake - lowW
					for _, off := range freshWrite[:lowW] {
						addPage(off, true)
					}
					for _, off := range freshWrite[len(freshWrite)-highW:] {
						addPage(off, true)
					}
					restWrites = freshWrite[lowW : len(freshWrite)-highW]
				}
			} else {
				restWrites = freshWrite
			}
			if rem := maxPages - len(pages); rem > 0 && len(restWrites) > 0 {
				if len(restWrites) <= rem {
					for _, off := range restWrites {
						pages[off] = false
					}
				} else {
					lowR := rem / 2
					highR := rem - lowR
					for _, off := range restWrites[:lowR] {
						pages[off] = false
					}
					for _, off := range restWrites[len(restWrites)-highR:] {
						pages[off] = false
					}
				}
			}
		}
		for _, off := range freshRead {
			if len(pages) >= maxPages {
				break
			}
			pages[off] = false
		}
	}
	// Restore W on reserved coldPrior entries using remaining wBudget.
	for _, e := range coldReserve {
		if wBudget <= 0 {
			break
		}
		pages[e.off] = true
		wBudget--
	}
	// 4. Top up any remaining slack up to maxPages from remaining coldPrior entries.
	if len(pages) < maxPages {
		for _, e := range coldPrior {
			if len(pages) >= maxPages {
				break
			}
			if _, already := pages[e.off]; !already {
				addPage(e.off, e.w)
			}
		}
	}
	// 5. Top up any remaining slack from live resident fallback pages (e.g. n=0 when golden/working-set.list was
	// absent or Activate pages were marked idle before exec), splitting low + high GPA if fallback exceeds slack.
	if rem := maxPages - len(pages); rem > 0 && len(fallback) > 0 {
		extra := make([]uint64, 0, len(fallback))
		for off := range fallback {
			if _, already := pages[off]; !already {
				extra = append(extra, off)
			}
		}
		sort.Slice(extra, func(i, j int) bool { return extra[i] < extra[j] })
		if len(extra) <= rem {
			for _, off := range extra {
				pages[off] = false
			}
		} else {
			lowN := rem / 2
			highN := rem - lowN
			for _, off := range extra[:lowN] {
				pages[off] = false
			}
			for _, off := range extra[len(extra)-highN:] {
				pages[off] = false
			}
		}
	}
	_, _, err := writeWorkingSet(dst, pages)
	return err
}
