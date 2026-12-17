package sbx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// writingDisk is a local root whose VMs really write: each checkpoint directory holds ckptMiB, each live clone holds
// what its guest wrote (at most its disk's size in one active life, and at most its disk's size once a move to local
// compacts it), each running job VM holds what its job wrote (up to its disk size, freed once gone), and an outside
// taker holds what it took.
type writingDisk struct {
	root    string
	capMiB  int
	ckptMiB int
	diskMiB int
	rt      *idleRuntime
	mu      sync.Mutex
	held    map[*idleClone]int // written and kept: what the clone's disk holds now
	life    map[*idleClone]int // written in the VM's current active life (0 while paused)
	jobs    map[*doorJob]int   // written by each live job VM on the shared disk
	taker   int
}

type doorJob struct {
	diskMiB int
	release func()
}

func (d *writingDisk) free() (int64, error) {
	es, err := os.ReadDir(d.root)
	if err != nil {
		return 0, err
	}
	used := 0
	for _, e := range es {
		if e.IsDir() && !strings.Contains(e.Name(), ".") {
			used += d.ckptMiB
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rt.mu.Lock()
	clones := append([]*idleClone(nil), d.rt.clones...)
	d.rt.mu.Unlock()
	for _, c := range clones {
		if c.gone.Load() {
			delete(d.held, c)
			delete(d.life, c)
			continue
		}
		used += d.held[c]
	}
	for _, n := range d.jobs {
		used += n
	}
	return int64(d.capMiB-used-d.taker) << 20, nil
}

// baseFree is the free space if no currently-active VM or job VM had written in its current life (what the count owes
// for): checkpoints, what local or paused sandboxes' disks keep and the taker still count.
func (d *writingDisk) baseFree() int {
	b, _ := d.free()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rt.mu.Lock()
	clones := append([]*idleClone(nil), d.rt.clones...)
	d.rt.mu.Unlock()
	life := 0
	for _, c := range clones {
		if !c.gone.Load() && !c.inLocalNow() {
			life += d.life[c]
		}
	}
	for _, n := range d.jobs {
		life += n
	}
	return int(b>>20) + life
}

// write has a running clone's guest write up to mib more in its VM's current active life, within its disk's size.
func (d *writingDisk) write(c *idleClone, mib int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	mib = min(mib, d.diskMiB-d.life[c])
	d.life[c] += mib
	d.held[c] += mib
}

// writeJob has a running job VM write up to mib more, within its disk's size.
func (d *writingDisk) writeJob(j *doorJob, mib int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cur, ok := d.jobs[j]
	if !ok {
		return
	}
	d.jobs[j] = min(j.diskMiB, cur+mib)
}

// pauseLife ends a VM's active writing window when it pauses in memory: what it already wrote stays in held (and
// free), and while paused it cannot write again until it resumes through the door (issue 586).
func (d *writingDisk) pauseLife(c *idleClone) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.life[c] = 0
}

// newLife starts a VM's active life (a wake or resume): what it held stays, compacted to its disk's size, and it may
// write a whole disk again before its next pause or checkpoint.
func (d *writingDisk) newLife(c *idleClone) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.held[c] = min(d.held[c], d.diskMiB)
	d.life[c] = 0
}

// Issue 534, last round; issues 585 and 586: one door admits every VM start (creates, refills, wakes, resumes of
// paused sandboxes and job VMs), and a seeded random sequence of creates, refills, guest and job writes, pauses,
// resumes, moves to local, wakes, job VMs, deletes and an outside taker never takes the free space under the reserve
// unless the taker was drawn, and refuses a request only when the room is short even after every move. Every VM start
// passed the door. ODR_DOOR_SEEDS sets how many seeds run (200 by default).
func TestEveryVMStartPassesTheDoorAndTheDiskHoldsItsReserve(t *testing.T) {
	n := 200
	if v := os.Getenv("ODR_DOOR_SEEDS"); v != "" {
		n, _ = strconv.Atoi(v)
	}
	if testing.Short() {
		n = 20
	}
	out := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(out) })
	counts := map[string]int{}
	for seed := int64(1); seed <= int64(n); seed++ {
		if !t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) { doorHistory(t, seed, counts) }) {
			return
		}
	}
	t.Logf("drawn over %d seeds: %v", n, counts)
	for _, k := range []string{"create", "create refused", "wake", "wake refused", "wake failed", "refill",
		"refill skipped", "pause", "resume", "resume refused", "move", "job", "job refused", "job stop",
		"delete", "write", "taker"} {
		if counts[k] == 0 {
			t.Errorf("no %s was drawn", k)
		}
	}
}

func doorHistory(t *testing.T, seed int64, counts map[string]int) {
	const diskMiB, memMiB, reserve, jobDiskMiB = 2000, 1000, 1000, 2500
	rnd := rand.New(rand.NewSource(seed))
	root := t.TempDir()
	ready := map[string]int{}
	if rnd.Intn(2) == 0 {
		ready["t2"] = 1 + rnd.Intn(2)
	}
	o := Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, DiskReserveMiB: reserve, Max: 12,
		Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: memMiB}}, DiskMiB: map[string]int{"t2": diskMiB}, Ready: ready}
	h := newIdleHarness(t, root, o)
	d := &writingDisk{root: root, capMiB: reserve + (3+rnd.Intn(4))*(diskMiB+memMiB+diskSlackMiB) + rnd.Intn(2000),
		ckptMiB: memMiB, diskMiB: diskMiB, rt: h.rt, held: map[*idleClone]int{}, life: map[*idleClone]int{},
		jobs: map[*doorJob]int{}}
	h.m.o.DiskFree = d.free
	ctx := context.Background()
	fail := func(format string, a ...any) {
		t.Helper()
		t.Fatalf("seed %d: "+format+"\nrun it again with go test -run 'TestEveryVMStartPassesTheDoor/seed=%d$'",
			append([]any{seed}, append(a, seed)...)...)
	}
	// legit says a refusal was right: even moving every warm sandbox (and, for a wake or resume, dropping every ready
	// clone) could not make the room.
	legit := func(self *sandbox, need int) bool {
		h.m.mu.Lock()
		free, _ := h.m.diskFreeLocked()
		room := free - h.m.diskReserve() - h.m.diskOwedLocked()
		readyDisk := 0
		if self != nil {
			for t, l := range h.m.ready {
				readyDisk += len(l) * h.m.o.DiskMiB[t]
			}
		}
		h.m.mu.Unlock()
		_, movDisk := h.m.movable(self)
		return room+readyDisk+movDisk < need
	}
	settle := func() {
		waitFor(t, func() bool { h.m.mu.Lock(); defer h.m.mu.Unlock(); return h.fillingAllLocked() == 0 })
	}
	// syncPausedLives zeroes d.life for every paused-in-memory sandbox so baseFree never counts writes it cannot do.
	syncPausedLives := func() {
		for _, i := range h.m.List(me) {
			if i.State == StateWarm || i.State == StatePaused {
				if s, err := h.m.get(me, i.ID); err == nil {
					s.mu.Lock()
					c, _ := s.clone.(*idleClone)
					s.mu.Unlock()
					if c != nil {
						d.pauseLife(c)
					}
				}
			}
		}
	}
	var liveJobs []*doorJob
	jobsStarted := 0
	for step := 0; step < 70; step++ {
		switch op := rnd.Intn(14); op {
		case 0, 1:
			movedBefore := countLocal(h)
			_, err := h.m.Create(ctx, me, "t2", rnd.Intn(2) == 0)
			switch {
			case err == nil:
				counts["create"]++
			case errors.Is(err, ErrDiskFull):
				counts["create refused"]++
				if !legit(nil, h.m.diskOf("t2")) {
					fail("a create was refused for disk with room to make")
				}
				if countLocal(h) != movedBefore {
					fail("warm sandboxes moved to local for a create that was then refused")
				}
			}
		case 2:
			before := h.rt.starts.Load()
			h.m.refill(ctx)
			settle()
			if h.rt.starts.Load() > before {
				counts["refill"]++
			} else if len(ready) > 0 {
				counts["refill skipped"]++
			}
		case 3:
			// Only running (active, not paused) sandboxes, ready clones, and live job VMs can write to disk.
			pausedClones := map[*idleClone]bool{}
			for _, i := range h.m.List(me) {
				if i.State != StateActive {
					if s, err := h.m.get(me, i.ID); err == nil {
						s.mu.Lock()
						if c, ok := s.clone.(*idleClone); ok {
							pausedClones[c] = true
						}
						s.mu.Unlock()
					}
				}
			}
			h.rt.mu.Lock()
			clones := append([]*idleClone(nil), h.rt.clones...)
			h.rt.mu.Unlock()
			var running []*idleClone
			for _, c := range clones {
				if !c.gone.Load() && !c.inLocalNow() && !pausedClones[c] {
					running = append(running, c)
				}
			}
			wrote := false
			if len(running) > 0 {
				if rnd.Intn(2) == 0 {
					for _, c := range running { // every active guest rewrites its whole disk
						d.write(c, diskMiB)
					}
				} else {
					d.write(running[rnd.Intn(len(running))], 200+rnd.Intn(diskMiB))
				}
				wrote = true
			}
			if len(liveJobs) > 0 {
				if rnd.Intn(2) == 0 {
					for _, j := range liveJobs {
						d.writeJob(j, j.diskMiB)
					}
				} else {
					j := liveJobs[rnd.Intn(len(liveJobs))]
					d.writeJob(j, 200+rnd.Intn(j.diskMiB))
				}
				wrote = true
			}
			if wrote {
				counts["write"]++
			}
		case 4:
			// Active sandboxes pause (either idle -> warm or API Pause); paused ones owe only moveOf (#586).
			var active []string
			for _, i := range h.m.List(me) {
				if i.State == StateActive {
					active = append(active, i.ID)
				}
			}
			if len(active) == 0 {
				continue
			}
			if rnd.Intn(2) == 0 {
				id := active[rnd.Intn(len(active))]
				if err := h.m.Pause(ctx, me, id); err == nil {
					counts["pause"]++
					syncPausedLives()
				}
			} else {
				for _, id := range active {
					if s, err := h.m.get(me, id); err == nil {
						s.mu.Lock()
						c, _ := s.clone.(*idleClone)
						s.mu.Unlock()
						if c != nil && c.guest != nil {
							c.guest.ReportIdle(nil)
						}
					}
				}
				h.now = h.now.Add(31 * time.Second)
				h.step()
				syncPausedLives()
				counts["pause"]++
			}
		case 5:
			// Move paused/warm sandboxes to local (as under memory pressure).
			before := countLocal(h)
			h.now = h.now.Add(61 * time.Second)
			h.stepMemoryLow()
			syncPausedLives()
			if countLocal(h) > before {
				counts["move"]++
			}
		case 6, 7:
			// Wake a local sandbox through the door.
			var local []string
			for _, i := range h.m.List(me) {
				if s, err := h.m.get(me, i.ID); err == nil {
					s.mu.Lock()
					isLocal := s.idle.state == StateLocal && !s.paused
					s.mu.Unlock()
					if isLocal {
						local = append(local, i.ID)
					}
				}
			}
			if len(local) == 0 {
				continue
			}
			id := local[rnd.Intn(len(local))]
			s, _ := h.m.get(me, id)
			s.mu.Lock()
			wc, _ := s.clone.(*idleClone)
			s.mu.Unlock()
			failing := wc != nil && rnd.Intn(4) == 0
			if failing {
				wc.failWake.Store(true) // a VM that cannot be loaded: its reservation must go back
				counts["wake failed"]++
			}
			done, _, err := h.m.Use(ctx, me, id)
			if failing {
				wc.failWake.Store(false)
			}
			switch {
			case err == nil:
				done()
				counts["wake"]++
				s.mu.Lock()
				c, _ := s.clone.(*idleClone)
				s.mu.Unlock()
				if c != nil {
					d.newLife(c)
				}
			case errors.Is(err, ErrDiskFull):
				counts["wake refused"]++
				if !legit(s, h.m.diskOf("t2")) {
					fail("a wake was refused for disk with room to make")
				}
			}
		case 8, 9:
			// Resume a paused-in-memory sandbox (warm or API-paused) through the door (#586).
			var paused []string
			for _, i := range h.m.List(me) {
				if s, err := h.m.get(me, i.ID); err == nil {
					s.mu.Lock()
					inMemPaused := s.idle.state != StateLocal && (s.idle.state == StateWarm || s.paused)
					s.mu.Unlock()
					if inMemPaused {
						paused = append(paused, i.ID)
					}
				}
			}
			if len(paused) == 0 {
				continue
			}
			id := paused[rnd.Intn(len(paused))]
			s, _ := h.m.get(me, id)
			s.mu.Lock()
			apiPaused := s.paused
			need := s.diskCredit
			s.mu.Unlock()
			var err error
			if apiPaused {
				err = h.m.Resume(ctx, me, id)
			} else {
				var done func()
				done, _, err = h.m.Use(ctx, me, id)
				if err == nil {
					done()
				}
			}
			switch {
			case err == nil:
				counts["resume"]++
				s.mu.Lock()
				c, _ := s.clone.(*idleClone)
				s.mu.Unlock()
				if c != nil {
					d.newLife(c)
				}
			case errors.Is(err, ErrDiskFull):
				counts["resume refused"]++
				if !legit(s, need) {
					fail("a resume was refused for disk with room to make")
				}
			}
		case 10:
			// Start a runner pool job VM through the door (#585).
			movedBefore := countLocal(h)
			sz := jobDiskMiB
			if rnd.Intn(2) == 0 {
				sz = 1500
			}
			rel, err := h.m.AdmitJob(ctx, sz)
			switch {
			case err == nil:
				j := &doorJob{diskMiB: sz, release: rel}
				d.mu.Lock()
				d.jobs[j] = 0
				d.mu.Unlock()
				liveJobs = append(liveJobs, j)
				jobsStarted++
				counts["job"]++
			case errors.Is(err, ErrDiskFull):
				counts["job refused"]++
				if !legit(nil, sz) {
					fail("a job VM was refused for disk with room to make")
				}
				if countLocal(h) != movedBefore {
					fail("warm sandboxes moved to local for a job VM that was then refused")
				}
			}
		case 11:
			// End a live job VM and release its disk reservation (#585).
			if len(liveJobs) > 0 {
				idx := rnd.Intn(len(liveJobs))
				j := liveJobs[idx]
				liveJobs = append(liveJobs[:idx], liveJobs[idx+1:]...)
				d.mu.Lock()
				delete(d.jobs, j)
				d.mu.Unlock()
				j.release()
				counts["job stop"]++
			}
		case 12:
			l := h.m.List(me)
			if len(l) > 0 {
				_ = h.m.Destroy(me, l[rnd.Intn(len(l))].ID)
				counts["delete"]++
			}
		case 13:
			if rnd.Intn(2) == 0 {
				d.mu.Lock()
				if d.taker == 0 {
					d.taker = 500 + rnd.Intn(3000)
					counts["taker"]++
				} else {
					d.taker = 0
				}
				d.mu.Unlock()
			} else {
				h.now = h.now.Add(time.Duration(rnd.Intn(40)) * time.Second)
				h.step()
				syncPausedLives()
			}
		}
		settle()
		d.mu.Lock()
		taker := d.taker
		d.mu.Unlock()
		if free, _ := d.free(); taker == 0 && free>>20 < reserve {
			fail("the free space fell to %d MiB, under the %d MiB reserve, with no outside taker (step %d)", free>>20, reserve, step)
		}
		// Every admission fits: the free space, as if no active VM or live job VM had written in its current life,
		// holds the reserve and everything owed.
		if base := d.baseFree(); taker == 0 {
			h.m.mu.Lock()
			owed := h.m.diskOwedLocked()
			h.m.mu.Unlock()
			if base-reserve-owed < 0 {
				fail("admitted past the room: %d MiB free before this life's writes, %d reserved, %d owed (step %d)", base, reserve, owed, step)
			}
		}
		// What the disk is owed is exactly what the VMs owe now: every active sandbox its worst case, every
		// paused-in-memory sandbox its moveOf (#586), every ready clone its disk, and every live job VM its disk
		// (#585). A reservation that leaked shows here.
		want := 0
		for _, i := range h.m.List(me) {
			s, err := h.m.get(me, i.ID)
			if err != nil {
				continue
			}
			s.mu.Lock()
			switch {
			case s.idle.state == StateLocal:
			case s.idle.state == StateWarm || s.paused:
				want += h.m.moveOf("t2")
			default:
				want += h.m.diskOf("t2")
			}
			s.mu.Unlock()
		}
		for _, j := range liveJobs {
			want += j.diskMiB
		}
		h.m.mu.Lock()
		for t, l := range h.m.ready {
			want += len(l) * h.m.o.DiskMiB[t]
		}
		got := h.m.diskOwedLocked()
		h.m.mu.Unlock()
		if got != want {
			fail("the disk is owed %d MiB, and the VMs owe %d (step %d)", got, want, step)
		}
	}
	// Release any remaining live job VMs at the end of the history.
	for _, j := range liveJobs {
		d.mu.Lock()
		delete(d.jobs, j)
		d.mu.Unlock()
		j.release()
	}
	// Every VM start passed the door: each restore was a create or a refill it admitted, each load a wake, each job
	// VM start a startJob.
	h.m.mu.Lock()
	passes := map[startKind]int{}
	for k, v := range h.m.doorPasses {
		passes[k] = v
	}
	h.m.mu.Unlock()
	if got, want := h.rt.starts.Load(), int64(passes[startCreate]+passes[startRefill]); got != want {
		fail("%d VMs restored, and the door admitted %d creates and refills", got, want)
	}
	if got, want := h.rt.loads.Load(), int64(passes[startWake]); got != want {
		fail("%d wakes loaded a VM, and the door admitted %d", got, want)
	}
	if got, want := jobsStarted, passes[startJob]; got != want {
		fail("%d job VMs started, and the door admitted %d", got, want)
	}
}

func countLocal(h *idleHarness) int {
	n := 0
	for _, i := range h.m.List(me) {
		if i.State == StateLocal {
			n++
		}
	}
	return n
}

// fillingAllLocked is how many ready clones are being made; the caller holds m.mu.
func (h *idleHarness) fillingAllLocked() int { return h.m.fillingAll() }

// inLocalNow says the clone's sandbox is local (its VM ended).
func (c *idleClone) inLocalNow() bool {
	c.mu2.Lock()
	defer c.mu2.Unlock()
	return c.inLocal
}
