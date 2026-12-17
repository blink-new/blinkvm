package sbx

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"strconv"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/guestmux"
)

// The guest watch: when a server inside a sandbox stops answering, the controller can tell whether BlinkVM ended it
// (control.SandboxEvent). The host reads each running sandbox's guest over its open data-plane connection, at most
// every guestWatchEvery and first within guestWatchTick of its start: the guest kernel's OOM kills (oom_kill in
// /proc/vmstat, by fs.read) and its root filesystem's use (sys.metrics). Each is reported once when it changes. The
// first count read only sets where the sandbox's count starts: a guest restored from a golden or a checkpoint carries
// that image's kills, and a restarted daemon may have reported the rest. The exits of the processes the exec API
// started come from procs.go, and a VM the host's own kernel killed from watchVM.
//
// The watch costs a sandbox nothing it would notice:
//   - It never wakes, dials or waits on a sandbox. Right before each read it checks the sandbox without waiting
//     (TryLock): one that is paused, warm, local, waking or gone is skipped, and so is one whose lock a call, a move or
//     a checkpoint holds or whose connection is being dialled; the next round reads it. Each read is bounded by
//     guestWatchTimeout, and guestWatchParallel sandboxes are read at a time. A read whose guest connection does not
//     even take its request (its writes block) gives its place back after guestWatchBound and ends on its own; its
//     sandbox is skipped until then, so one stuck guest holds up neither the round nor any other sandbox.
//   - Its reads are not calls. They touch neither the host's idle clock (lastCall, inflight) nor the sandbox's
//     lifetime, and the guest's agent counts neither fs.read nor sys.metrics as activity (engine/mux/SPEC.md section
//     5.5), so a sandbox the watch reads still idles and pauses on schedule.

const (
	// guestWatchTick is how often the watch looks for sandboxes due a read; guestWatchEvery is the least time between
	// two reads of one sandbox (less half a tick, so a read due between ticks is not put off a whole tick).
	guestWatchTick     = 10 * time.Second
	guestWatchEvery    = 30 * time.Second
	guestWatchTimeout  = 2 * time.Second
	guestWatchBound    = 2*guestWatchTimeout + time.Second
	guestWatchParallel = 4
	// guestWatchForget: a sandbox the watch has not read for this long (gone, or paused for hours) is forgotten.
	guestWatchForget = 6 * time.Hour
	// vmstatMax bounds the read of /proc/vmstat (about 5 KiB on Linux 6.1).
	vmstatMax = 64 << 10
	// diskRearm: a disk threshold is reported again once the use fell this many points below it.
	diskRearm = 5
)

// diskThresholds are the root filesystem's use, in percent, reported on its way up (ascending).
var diskThresholds = [...]int{90, 98}

// errNoFigure is a guest whose answer lacks the figure the watch reads (a kernel without oom_kill in /proc/vmstat, an
// agent without the disk figures): it is not asked again.
var errNoFigure = errors.New("the guest does not report this figure")

// peekDataPlane is a clone whose open data-plane connection can be had without waiting: nil while it is not open or
// another caller holds it (a dial).
type peekDataPlane interface {
	peekMux() *guestmux.Client
}

// guestWatch is what the watch knows of each sandbox it read.
type guestWatch struct {
	mu sync.Mutex
	by map[string]*watchedGuest
}

// watchedGuest is one sandbox's last reading. reading says a read of it runs (only that read changes the rest).
type watchedGuest struct {
	read     time.Time
	reading  bool
	oomKnown bool
	oomKills int64
	// disk is the highest threshold reported and not yet armed again (0 for none).
	disk int
	// noOOM and noDisk: the guest cannot answer that read; it is not asked again.
	noOOM, noDisk bool
}

// guestTarget is one running sandbox the watch reads this round.
type guestTarget struct {
	id, team string
	mc       *guestmux.Client
}

// OnGuestEvent sets where what happens inside the sandboxes goes (the daemon sends it to the controller). f must not
// block: it may run under a sandbox's or the process table's lock.
func (m *Manager) OnGuestEvent(f func(control.SandboxEvent)) {
	if f == nil {
		m.guestEvents.Store(nil)
		return
	}
	m.guestEvents.Store(&f)
}

// guestEvent hands e to OnGuestEvent's function, stamped now if it has no time.
func (m *Manager) guestEvent(e control.SandboxEvent) {
	f := m.guestEvents.Load()
	if f == nil {
		return
	}
	if e.UnixMs == 0 {
		e.UnixMs = m.clock().UnixMilli()
	}
	(*f)(e)
}

// WatchGuests reads the running sandboxes' guests (the guest watch, above) until ctx ends.
func (m *Manager) WatchGuests(ctx context.Context) {
	t := time.NewTicker(guestWatchTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.watchGuests(ctx)
		}
	}
}

// watchGuests is one round of the watch: every running sandbox due a read is read once, guestWatchParallel at a time.
func (m *Manager) watchGuests(ctx context.Context) {
	if m.guestEvents.Load() == nil {
		return
	}
	m.mu.Lock()
	if m.stopping {
		m.mu.Unlock()
		return
	}
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()
	slots := make(chan struct{}, guestWatchParallel)
	var wg sync.WaitGroup
	due := m.clock().Add(-(guestWatchEvery - guestWatchTick/2))
	for _, s := range all {
		if ctx.Err() != nil {
			break
		}
		if !m.guests.claim(s.id, due) {
			continue // not due, or a read of it still runs
		}
		slots <- struct{}{} // a slot comes back within guestWatchBound at most
		done := make(chan struct{})
		go func() {
			defer close(done)
			m.watchGuest(ctx, s)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTimer(guestWatchBound)
			defer t.Stop()
			select {
			case <-done:
			case <-t.C:
			}
			<-slots
		}()
	}
	wg.Wait()
	m.guests.forgetBefore(m.clock().Add(-guestWatchForget))
}

// guestTarget checks, without waiting, that sandbox s runs now on an open guest connection.
func (m *Manager) guestTarget(s *sandbox) (guestTarget, bool) {
	if !s.mu.TryLock() {
		return guestTarget{}, false // a call, a move or a checkpoint holds it: the next round reads it
	}
	running := !s.gone && !s.paused && s.idle.wakePending == "" && (s.idle.state == StateActive || s.idle.state == "")
	pd, ok := s.clone.(peekDataPlane)
	t := guestTarget{id: s.id, team: s.owner.Team}
	s.mu.Unlock()
	if !running || !ok {
		return t, false
	}
	t.mc = pd.peekMux()
	return t, t.mc != nil
}

// watchGuest reads one sandbox's guest, if it runs now, and reports what changed since its last reading. Each read
// checks the sandbox again first.
func (m *Manager) watchGuest(ctx context.Context, s *sandbox) {
	w := m.guests.take(s.id)
	now, read := m.clock(), false
	defer func() { m.guests.finish(s.id, w, read, now) }()
	if !w.noOOM {
		t, ok := m.guestTarget(s)
		if !ok {
			return
		}
		read = true
		n, err := readOOMKills(ctx, t.mc)
		switch {
		case err == nil:
			// The first count only sets the start (above); a count below the last one is another guest's (a rollback
			// to a checkpoint), which starts there too.
			if w.oomKnown && n > w.oomKills {
				m.guestEvent(control.SandboxEvent{ID: t.id, Team: t.team, Kind: control.SandboxEventOOM,
					Scope: "guest", Count: n - w.oomKills, Total: n})
			}
			w.oomKnown, w.oomKills = true, n
		case unanswerable(err):
			w.noOOM = true
		}
	}
	if !w.noDisk {
		t, ok := m.guestTarget(s)
		if !ok {
			return
		}
		read = true
		used, total, err := readDiskUse(ctx, t.mc)
		switch {
		case err == nil:
			// The thresholds are met by the use itself; only the reported figure is rounded.
			var crossed int
			crossed, w.disk = diskStep(w.disk, float64(used)/float64(total)*100)
			if crossed > 0 {
				m.guestEvent(control.SandboxEvent{ID: t.id, Team: t.team, Kind: control.SandboxEventDisk,
					Threshold: crossed, Percent: math.Floor(float64(used)/float64(total)*1000) / 10, UsedBytes: used,
					TotalBytes: total})
			}
		case unanswerable(err):
			w.noDisk = true
		}
	}
}

// diskStep is the disk's use pct after level (the highest threshold reported and not yet armed again): the highest
// threshold it crossed on its way up (0 for none) and its new level. A threshold is armed again once the use falls
// diskRearm points below it.
func diskStep(level int, pct float64) (crossed, next int) {
	next = level
	for next > 0 && pct < float64(next-diskRearm) {
		lower := 0
		for _, th := range diskThresholds {
			if th < next {
				lower = th
			}
		}
		next = lower
	}
	for _, th := range diskThresholds {
		if th > next && pct >= float64(th) {
			crossed = th
		}
	}
	if crossed > 0 {
		next = crossed
	}
	return crossed, next
}

// unanswerable says the guest can never answer that read: an agent without the op, a missing file or figure.
func unanswerable(err error) bool {
	if errors.Is(err, errNoFigure) {
		return true
	}
	var e *guestmux.Error
	return errors.As(err, &e) && (e.Code == "unknown_op" || e.Code == "not_found")
}

// readOOMKills reads how many processes the guest's kernel killed for memory since it booted.
func readOOMKills(ctx context.Context, mc *guestmux.Client) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, guestWatchTimeout)
	defer cancel()
	b, err := readGuestFile(ctx, mc, "/proc/vmstat", vmstatMax)
	if err != nil {
		return 0, err
	}
	n, ok := oomKillsOf(b)
	if !ok {
		return 0, errNoFigure
	}
	return n, nil
}

// oomKillsOf is the oom_kill counter in a /proc/vmstat (Linux 4.13 and later).
func oomKillsOf(vmstat []byte) (int64, bool) {
	for line := range bytes.SplitSeq(vmstat, []byte{'\n'}) {
		k, v, ok := bytes.Cut(line, []byte{' '})
		if !ok || string(k) != "oom_kill" {
			continue
		}
		n, err := strconv.ParseInt(string(bytes.TrimSpace(v)), 10, 64)
		if err != nil || n < 0 {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// readGuestFile reads at most max bytes of a guest file (a /proc file reports size 0, so it is read to its end).
func readGuestFile(ctx context.Context, mc *guestmux.Client, path string, max int) ([]byte, error) {
	st, err := mc.OpenContext(ctx, "fs.read", map[string]any{"path": path, "offset": 0, "length": max}, nil, false)
	if err != nil {
		return nil, err
	}
	defer st.Abort()
	if _, err := st.Reply(ctx); err != nil {
		return nil, err
	}
	var b []byte
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			return b, nil
		}
		if err != nil {
			return nil, err
		}
		b = append(b, c.Data...)
		if len(b) > max {
			return nil, errNoFigure
		}
	}
}

// readDiskUse reads the guest's root filesystem's use: the bytes it holds that an unprivileged writer cannot use, of
// its size (sys.metrics).
func readDiskUse(ctx context.Context, mc *guestmux.Client) (used, total int64, err error) {
	ctx, cancel := context.WithTimeout(ctx, guestWatchTimeout)
	defer cancel()
	st, err := mc.OpenContext(ctx, "sys.metrics", map[string]any{}, nil, false)
	if err != nil {
		return 0, 0, err
	}
	defer st.Abort()
	res, err := st.Result(ctx)
	if err != nil {
		return 0, 0, err
	}
	u, uok := res["diskUsed"].(float64)
	t, tok := res["diskTotal"].(float64)
	if !uok || !tok || t <= 0 || u < 0 || u > t {
		return 0, 0, errNoFigure
	}
	return int64(u), int64(t), nil
}

// claim marks a sandbox's read as running, if it is due (not read since t) and no read of it runs.
func (g *guestWatch) claim(id string, t time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.by == nil {
		g.by = map[string]*watchedGuest{}
	}
	w := g.by[id]
	if w == nil {
		w = &watchedGuest{}
		g.by[id] = w
	}
	if w.reading || w.read.After(t) {
		return false
	}
	w.reading = true
	return true
}

// take returns a claimed sandbox's last reading.
func (g *guestWatch) take(id string) watchedGuest {
	g.mu.Lock()
	defer g.mu.Unlock()
	if w := g.by[id]; w != nil {
		return *w
	}
	return watchedGuest{}
}

// finish keeps a claimed sandbox's reading and ends its claim; read says the guest was read at now.
func (g *guestWatch) finish(id string, w watchedGuest, read bool, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	cur := g.by[id]
	if cur == nil {
		return // forgotten meanwhile
	}
	w.reading = false
	if read {
		w.read = now
	} else {
		w.read = cur.read
	}
	*cur = w
}

// forgetBefore forgets the sandboxes last read before t that no read runs for.
func (g *guestWatch) forgetBefore(t time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, w := range g.by {
		if !w.reading && w.read.Before(t) {
			delete(g.by, id)
		}
	}
}

// vmKilled reports a sandbox whose VM was killed while it should run (the host's OOM killer, most likely, but a kill
// is all that is known): everything in it ended at once.
func (m *Manager) vmKilled(id, team, reason string) {
	m.guestEvent(control.SandboxEvent{ID: id, Team: team, Kind: control.SandboxEventVMKilled, Detail: reason})
}
