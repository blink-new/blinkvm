package sbx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/redact"
)

// Runtime logs (issue 1143): the host keeps, per sandbox, the newest lines that the processes the exec API started
// printed, beside the sandbox's own lifecycle events, and serves them from its memory without waking the sandbox or
// touching its idle timer (GET /v1/sandboxes/{id}/runtime-logs). A line is kept only after the sandbox's values from
// `secrets` are masked in it (the Redactor, issue 1214), so the log never holds one in clear; a read masks again with
// the values set since. The log lives in the host's memory: it ends with the sandbox, and a host restart loses it.
// Processes started inside the guest by other means (a terminal, a shell's own background jobs) are not captured.
//
// A foreground command's output is kept as the host relays it. A background command's is read from the guest's output
// ring every 5 s (drainEvery) while the sandbox runs (drainLogs), from the offset already read, rather than over a held
// stream: an attached stream that carries data counts as guest activity (engine/mux/SPEC.md section 5.5), so a held one
// would keep a sandbox whose process prints now and then from ever going idle. A sandbox that pauses stops the reads;
// they start again when it wakes (OnWake), from the same offset, so nothing printed before the pause is lost.

// runtimeLogCap is how many bytes of lines a sandbox's runtime log keeps, its newest; runtimeLogLine is the longest
// line kept whole (a longer one is kept in pieces of that size); runtimeLogTaps caps the background processes read
// per sandbox.
const (
	runtimeLogCap  = 256 << 10
	runtimeLogLine = 4 << 10
	runtimeLogTaps = 32
)

// drainEvery is how often a running sandbox's background processes' output is read: 5 s, or what a test set.
func drainEvery() time.Duration {
	if d := runtimeLogDrainNs.Load(); d > 0 {
		return time.Duration(d)
	}
	return 5 * time.Second
}

var runtimeLogDrainNs atomic.Int64

// RuntimeLogEntry is one line of a sandbox's runtime log as a read answers it: what a process printed (source stdout
// or stderr, its pid) or one of the sandbox's lifecycle events (source lifecycle).
type RuntimeLogEntry struct {
	At      time.Time `json:"at"`
	Level   string    `json:"level"`
	Source  string    `json:"source"`
	PID     int       `json:"pid,omitempty"`
	Message string    `json:"message"`
}

// A kept line's source and level.
const (
	srcStdout uint8 = iota
	srcStderr
	srcLifecycle
)

const (
	lvlInfo uint8 = iota
	lvlWarn
	lvlError
)

var (
	sourceNames = [...]string{"stdout", "stderr", "lifecycle"}
	levelNames  = [...]string{"info", "warn", "error"}
)

// logRec is a kept line. Its message is its only pointer, so a log of many short lines costs the collector little.
type logRec struct {
	seq int64
	at  int64 // Unix nanoseconds
	pid int32
	src uint8
	lvl uint8
	msg string
}

func recSize(r *logRec) int { return len(r.msg) + 64 }

// runtimeLog is a sandbox's runtime log: its newest lines, oldest first, in a ring (n of them in buf from start), each
// numbered (seq, one after another) for a reader's cursor. The numbers start at the wall clock's microseconds when the
// log keeps its first line, so a cursor from before a host restart reads the new log's lines rather than wait past
// its old number. Its zero value is empty and ready; it has its own lock, which may be taken under s.mu.
type runtimeLog struct {
	mu    sync.Mutex
	buf   []logRec
	start int
	n     int
	bytes int
	seq   int64
}

func (l *runtimeLog) rec(i int) *logRec { return &l.buf[(l.start+i)%len(l.buf)] }

// add keeps lines, and lets the oldest go past runtimeLogCap: each line costs O(1), however fast they come.
func (l *runtimeLog) add(rs ...logRec) {
	if len(rs) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seq == 0 {
		l.seq = time.Now().UnixMicro()
	}
	for _, r := range rs {
		if l.n == len(l.buf) {
			grown := make([]logRec, max(64, 2*len(l.buf)))
			for i := 0; i < l.n; i++ {
				grown[i] = *l.rec(i)
			}
			l.buf, l.start = grown, 0
		}
		l.seq++
		r.seq = l.seq
		*l.rec(l.n) = r
		l.n++
		l.bytes += recSize(&r)
		for l.bytes > runtimeLogCap && l.n > 1 {
			old := l.rec(0)
			l.bytes -= recSize(old)
			*old = logRec{}
			l.start = (l.start + 1) % len(l.buf)
			l.n--
		}
	}
}

// levelOf is a level's rank, for a reader's filter.
func levelOf(level string) uint8 {
	switch level {
	case "warn":
		return lvlWarn
	case "error":
		return lvlError
	default:
		return lvlInfo
	}
}

// query answers up to limit lines after cursor (a seq) at or after since and at level min or above, and the cursor
// that continues after them (past lines the filters skipped too).
func (l *runtimeLog) query(since time.Time, cursor int64, limit int, min uint8) ([]RuntimeLogEntry, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []RuntimeLogEntry{}
	next := cursor
	from := int64(math.MinInt64)
	if !since.IsZero() {
		from = since.UnixNano()
	}
	i := 0
	if l.n > 0 && cursor >= l.rec(0).seq {
		i = int(min64(cursor-l.rec(0).seq+1, int64(l.n)))
	}
	for ; i < l.n && len(out) < limit; i++ {
		r := l.rec(i)
		next = r.seq
		if r.at < from || r.lvl < min {
			continue
		}
		out = append(out, RuntimeLogEntry{At: time.Unix(0, r.at).UTC(), Level: levelNames[r.lvl],
			Source: sourceNames[r.src], PID: int(r.pid), Message: r.msg})
	}
	return out, next
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// lifecycleLevel is an event's level: a sandbox interrupted, rolled back or failed is an error; any other is info.
func lifecycleLevel(typ string) uint8 {
	if strings.Contains(typ, "interrupted") || strings.Contains(typ, "rolled_back") || strings.Contains(typ, "failed") {
		return lvlError
	}
	return lvlInfo
}

// logEvent keeps a lifecycle event in the sandbox's runtime log; the caller holds s.mu (addEvent).
func (s *sandbox) logEvent(e Event) {
	msg := e.Type
	if e.Message != "" {
		msg += ": " + e.Message
	}
	s.runtime.add(logRec{at: e.At.UnixNano(), src: srcLifecycle, lvl: lifecycleLevel(e.Type), msg: msg})
}

// ProcessLog writes one process's output to its sandbox's runtime log: masked with the sandbox's values from `secrets`
// as it arrives, by one masker over stdout and stderr (a value split across chunks, or between the two, included),
// then kept a line at a time. One goroutine writes to it at a time. A nil one writes nothing.
type ProcessLog struct {
	log   *runtimeLog
	pid   int
	clock func() time.Time
	red   func() *redact.Redactor
	mask  *redact.Masker
	part  [2][]byte
	// skip is how much of each output's masked bytes to leave out after a gap, up to its first newline: a value the
	// gap cut into ends there, and its end alone matches nothing the masker knows.
	skip [2]int
	// q is set on a relay's log (Async): Write queues a copy of the chunk, and a goroutine keeps it.
	q *logQueue
}

// logBacklog is how many bytes a relay's log lets wait for its goroutine; past it a chunk is not kept, so a process
// that prints faster than its lines are kept never slows the client its output streams to.
const logBacklog = 1 << 20

type logQueue struct {
	mu    sync.Mutex
	max   int
	items []logItem
	bytes int
	// in is the input offset after the last chunk written; gap and dropped say chunks since the last one queued were
	// not kept, and how many bytes.
	in       int64
	gap      bool
	dropped  int64
	closed   bool
	handover bool // closed for a tap to go on writing (sync), not ended
	cut      bool // closed before the output ended (Cut)
	kick     chan struct{}
	done     chan struct{}
}

type logItem struct {
	at      time.Time
	stderr  bool
	data    []byte
	gapAt   int64 // ≥ 0: the input goes on here after dropped bytes
	dropped int64
}

// ProcessLog is a writer of process pid's output to sandbox id's runtime log, or nil when the sandbox is not here.
func (m *Manager) ProcessLog(id string, pid int) *ProcessLog {
	s, err := m.getByID(id)
	if err != nil {
		return nil
	}
	return &ProcessLog{log: &s.runtime, pid: pid, clock: m.clock, red: s.redactor.Load, mask: redact.NewMasker(s.redactor.Load, 0)}
}

// Async makes p keep its lines in a goroutine of its own, for a writer that relays the output to a client: Write
// copies the chunk and returns, and Close returns at once (the goroutine keeps what is queued, then the rest).
func (p *ProcessLog) Async() *ProcessLog { return p.async(logBacklog) }

func (p *ProcessLog) async(backlog int) *ProcessLog {
	if p == nil {
		return nil
	}
	p.q = &logQueue{max: backlog, kick: make(chan struct{}, 1), done: make(chan struct{})}
	go p.run()
	return p
}

// Write keeps what the process printed on stdout (or stderr): masked, the lines it completes.
func (p *ProcessLog) Write(stderr bool, data []byte) {
	if p == nil || len(data) == 0 {
		return
	}
	at := p.clock()
	q := p.q
	if q == nil {
		p.writeAt(at, stderr, data)
		return
	}
	q.mu.Lock()
	off := q.in
	q.in += int64(len(data))
	if q.closed {
		q.mu.Unlock()
		return
	}
	if q.bytes+len(data) > q.max {
		q.gap = true
		q.dropped += int64(len(data))
		q.mu.Unlock()
		return
	}
	it := logItem{at: at, stderr: stderr, data: append([]byte(nil), data...), gapAt: -1}
	if q.gap {
		it.gapAt, it.dropped = off, q.dropped
		q.gap, q.dropped = false, 0
	}
	q.items = append(q.items, it)
	q.bytes += len(data)
	q.mu.Unlock()
	select {
	case q.kick <- struct{}{}:
	default:
	}
}

// run keeps a relay's queued chunks, until Close (then the rest is kept too) or sync.
func (p *ProcessLog) run() {
	q := p.q
	defer close(q.done)
	for {
		q.mu.Lock()
		items := q.items
		q.items = nil
		closed, handover, cut := q.closed, q.handover, q.cut
		tail, in, dropped := q.gap, q.in, q.dropped
		q.mu.Unlock()
		for _, it := range items {
			if it.gapAt >= 0 {
				p.skipped(it.at, it.gapAt, it.dropped)
			}
			p.writeAt(it.at, it.stderr, it.data)
			q.mu.Lock()
			q.bytes -= len(it.data)
			q.mu.Unlock()
		}
		if closed {
			// Nothing is queued after a close: what was not kept at the end is noted, and the input goes on (a tap's) or
			// ends.
			if tail {
				p.skipped(p.clock(), in, dropped)
			}
			switch {
			case handover:
			case cut:
				p.cut()
			default:
				p.flush()
			}
			return
		}
		if len(items) == 0 {
			<-q.kick
		}
	}
}

// release hands a relay's log over: its goroutine keeps what is queued, then ends on its own, so nothing waits on a
// later writer (a tap whose sandbox may be gone before it reads).
func (p *ProcessLog) release() {
	if p == nil || p.q == nil {
		return
	}
	q := p.q
	q.mu.Lock()
	q.closed, q.handover = true, true
	q.mu.Unlock()
	select {
	case q.kick <- struct{}{}:
	default:
	}
}

// sync waits until a relay's log has kept what was queued, so its new writer can go on writing directly (a tap).
func (p *ProcessLog) sync() {
	if p == nil || p.q == nil {
		return
	}
	p.release()
	<-p.q.done
	p.q = nil
}

// skipped says n bytes of the output were not kept, and it goes on at offset from: the lines held so far are kept as
// they are, and what the masker held goes with the bytes it never got.
func (p *ProcessLog) skipped(at time.Time, from, n int64) {
	p.gap(from)
	p.note(at, lvlWarn, fmt.Sprintf("%d bytes of pid %d's output were not kept, and the rest of the line they ended in: it printed faster than its log keeps lines", n, p.pid))
}

func (p *ProcessLog) writeAt(at time.Time, stderr bool, data []byte) {
	if p == nil || len(data) == 0 {
		return
	}
	p.keep(at, p.mask.Push(channelOf(stderr), data), false)
}

// keep adds the masked pieces to their streams and keeps the lines they complete (every line when final).
func (p *ProcessLog) keep(at time.Time, pieces []redact.Piece, final bool) {
	for _, pc := range pieces {
		d := pc.Data
		if n := p.skip[pc.Tag]; n > 0 {
			k := min(n, len(d))
			if i := bytes.IndexByte(d[:k], '\n'); i >= 0 {
				k, p.skip[pc.Tag] = i+1, 0
			} else {
				p.skip[pc.Tag] -= k
			}
			d = d[k:]
		}
		p.part[pc.Tag] = append(p.part[pc.Tag], d...)
	}
	for ch := range p.part {
		p.lines(at, ch, final)
	}
}

// gap says the process's output goes on at offset from after bytes it never got: the lines held so far are kept as
// they are, what the masker held goes with the bytes it never got, and each output's first bytes after it, up to a
// newline or a value's longest form, are left out (skip).
func (p *ProcessLog) gap(from int64) {
	if p == nil {
		return
	}
	p.keep(p.clock(), nil, true)
	p.mask.Gap(from)
	if p.red == nil {
		return
	}
	if n := p.red().MaxLen(); n > 1 {
		p.skip = [2]int{n - 1, n - 1}
	}
}

// Close keeps what is left: the masked bytes a stream held back, and each stream's last line.
func (p *ProcessLog) Close() {
	if p == nil {
		return
	}
	if q := p.q; q != nil {
		q.mu.Lock()
		q.closed = true
		q.mu.Unlock()
		select {
		case q.kick <- struct{}{}:
		default:
		}
		return
	}
	p.flush()
}

func (p *ProcessLog) flush() { p.keep(p.clock(), p.mask.Flush(), true) }

// Cut keeps the lines so far, for an output cut before it ended (its reader left, or the guest no longer has it): what
// the masker held back as the possible start of a value is never kept, since the rest of it may have followed (review
// of #1321: a client that left mid-value had the value's start kept in clear).
func (p *ProcessLog) Cut() {
	if p == nil {
		return
	}
	if q := p.q; q != nil {
		q.mu.Lock()
		q.closed, q.cut = true, true
		q.mu.Unlock()
		select {
		case q.kick <- struct{}{}:
		default:
		}
		return
	}
	p.cut()
}

func (p *ProcessLog) cut() { p.keep(p.clock(), nil, true) }

// note keeps a line about the process that it did not print.
func (p *ProcessLog) note(at time.Time, level uint8, msg string) {
	if p != nil {
		p.log.add(logRec{at: at.UnixNano(), src: srcLifecycle, lvl: level, pid: int32(p.pid), msg: msg})
	}
}

func (p *ProcessLog) lines(at time.Time, ch int, all bool) {
	b := p.part[ch]
	var rs []logRec
	defer func() { p.log.add(rs...) }()
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		var line []byte
		switch {
		case i >= 0 && i <= runtimeLogLine:
			line, b = b[:i], b[i+1:]
		case len(b) >= runtimeLogLine:
			line, b = b[:runtimeLogLine], b[runtimeLogLine:]
		case all:
			line, b = b, nil
		default:
			p.part[ch] = append(p.part[ch][:0], b...)
			return
		}
		rs = append(rs, logRec{at: at.UnixNano(), src: uint8(ch), lvl: uint8(ch), pid: int32(p.pid),
			msg: strings.ToValidUTF8(strings.TrimSuffix(string(line), "\r"), "�")})
	}
	p.part[ch] = p.part[ch][:0]
}

// RuntimeLogs answers sandbox id's runtime log for its owner (since, after cursor, at level min or above, up to limit),
// from the host's memory: the guest is not reached and the sandbox's idle timer is not touched. Each line is masked
// again with the sandbox's values from `secrets` now, so a value set after a line was kept is masked in it too.
func (m *Manager) RuntimeLogs(o Owner, id string, since time.Time, cursor int64, limit int, min string) ([]RuntimeLogEntry, int64, error) {
	s, err := m.get(o, id)
	if err != nil {
		return nil, 0, err
	}
	logs, next := s.runtime.query(since, cursor, limit, levelOf(min))
	red := s.redactor.Load()
	for i := range logs {
		logs[i].Message = red.String(logs[i].Message)
	}
	return logs, next, nil
}

// runtimeLogs serves GET /v1/sandboxes/{id}/runtime-logs?since=<ms>&cursor=&limit=&level=.
func (s *Server) runtimeLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var since time.Time
	if v := q.Get("since"); v != "" {
		ms, err := strconv.ParseInt(v, 10, 64)
		if err != nil || ms < 0 {
			badRequest(w, "since must be a time in milliseconds since 1970")
			return
		}
		since = time.UnixMilli(ms)
	}
	var cursor int64
	if v := q.Get("cursor"); v != "" {
		c, err := strconv.ParseInt(v, 10, 64)
		if err != nil || c < 0 {
			badRequest(w, "cursor must be a cursor this route answered with")
			return
		}
		cursor = c
	}
	limit := 200
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			badRequest(w, "limit must be 1 to 1000")
			return
		}
		limit = n
	}
	level := q.Get("level")
	if level != "" && level != "info" && level != "warn" && level != "error" {
		badRequest(w, "level must be info, warn or error")
		return
	}
	logs, next, err := s.M.RuntimeLogs(owner(r), r.PathValue("id"), since, cursor, limit, level)
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"logs": logs, "next": strconv.FormatInt(next, 10)})
}

// logTap is a background process whose output goes on into its sandbox's runtime log: offset is how much of the
// session's output was read, pl the writer with its masks' and lines' state.
type logTap struct {
	session string
	pid     int
	offset  int64
	pl      *ProcessLog
}

// logDrainer reads one sandbox's taps while it runs. kicked says the sandbox woke while the reads were stopping, so
// they go on; last is when they last ran, the time given to what a read after a pause finds (it was printed after
// that read and before the pause, at most drainEvery later).
type logDrainer struct {
	taps    []*logTap
	running bool
	kicked  bool
	last    time.Time
}

type logTaps struct {
	mu sync.Mutex
	by map[string]*logDrainer // sandbox ID → its taps
}

// tapLogs has a background process's output kept in its sandbox's runtime log from offset on: with pl's state when
// the host kept its output until then (a foreground call whose client left), or with a new writer.
func (s *Server) tapLogs(id, session string, pid int, offset int64, pl *ProcessLog) {
	// A relay's log ends its goroutine on its own now, whatever becomes of the tap (issue 1143 review: a sandbox ended
	// before the tap's first read would otherwise keep it, and the sandbox's log, for good).
	pl.release()
	if s.M == nil {
		pl.sync()
		pl.Cut()
		return
	}
	if pl == nil {
		if pl = s.M.ProcessLog(id, pid); pl == nil {
			return
		}
	}
	s.logTaps.mu.Lock()
	if s.logTaps.by == nil {
		s.logTaps.by = map[string]*logDrainer{}
	}
	d := s.logTaps.by[id]
	if d == nil {
		d = &logDrainer{}
		s.logTaps.by[id] = d
	}
	if len(d.taps) >= runtimeLogTaps {
		s.logTaps.mu.Unlock()
		pl.sync()
		pl.Cut()
		pl.note(s.M.clock(), lvlWarn, fmt.Sprintf("pid %d's output is not kept: the output of at most %d background processes is", pid, runtimeLogTaps))
		return
	}
	d.taps = append(d.taps, &logTap{session: session, pid: pid, offset: offset, pl: pl})
	start := !d.running
	d.running = true
	s.logTaps.mu.Unlock()
	if start {
		go s.drainLogs(id, d, false)
	}
}

// wokeLogs starts sandbox id's reads again when it wakes.
func (s *Server) wokeLogs(id string) {
	s.logTaps.mu.Lock()
	d := s.logTaps.by[id]
	if d == nil || len(d.taps) == 0 {
		s.logTaps.mu.Unlock()
		return
	}
	if d.running {
		d.kicked = true
		s.logTaps.mu.Unlock()
		return
	}
	d.running = true
	s.logTaps.mu.Unlock()
	go s.drainLogs(id, d, true)
}

// dropLogTaps forgets sandbox id's taps: it is gone, or back at a checkpoint whose processes' output differs.
func (s *Server) dropLogTaps(id string) {
	s.logTaps.mu.Lock()
	delete(s.logTaps.by, id)
	s.logTaps.mu.Unlock()
}

// drainLogs reads d's taps every drainEvery while sandbox id runs, and stops when it is not running (wokeLogs
// starts it again), when it is gone, or when no tap is left. woke reads at once: what was printed before a pause.
func (s *Server) drainLogs(id string, d *logDrainer, woke bool) {
	wait := drainEvery()
	if woke {
		wait = 0
	}
	for {
		if wait > 0 {
			time.Sleep(wait)
		}
		wait = drainEvery()
		mc, alive := s.M.releaseMux(id)
		// A sandbox that runs but whose guest connection could not be dialled is read again next time; one that does
		// not run is read again when it runs (wokeLogs).
		retry := mc == nil && alive && s.M.runsNow(id)
		s.logTaps.mu.Lock()
		if s.logTaps.by[id] != d || !alive {
			if s.logTaps.by[id] == d {
				delete(s.logTaps.by, id)
			}
			d.running = false
			s.logTaps.mu.Unlock()
			return
		}
		if mc == nil && retry {
			s.logTaps.mu.Unlock()
			continue
		}
		if mc == nil {
			// Not running (paused, warm or local): its output waits in its guest. A wake that came meanwhile reads on.
			if d.kicked {
				d.kicked = false
				s.logTaps.mu.Unlock()
				woke, wait = true, 0
				continue
			}
			d.running = false
			s.logTaps.mu.Unlock()
			return
		}
		d.kicked = false
		taps := append([]*logTap(nil), d.taps...)
		at := s.M.clock()
		if woke && !d.last.IsZero() {
			at = d.last
		}
		s.logTaps.mu.Unlock()
		woke = false
		var done []*logTap
		for _, t := range taps {
			switch got, res := s.drainTap(mc, t, at); got {
			case tapExited:
				t.pl.Close()
				// The exit is the process table's too, so it is known (and reported) without a client asking. Its output
				// ends where the guest says, or else where this read reached.
				end := outBytesOf(res)
				if end < 0 {
					end = t.offset
				}
				s.procs.exitResultIfRunning(id, t.pid, t.session, res, end)
				done = append(done, t)
			case tapGone:
				t.pl.Cut()
				done = append(done, t)
			}
		}
		s.logTaps.mu.Lock()
		d.last = s.M.clock()
		kept := d.taps[:0]
		for _, t := range d.taps {
			if !containsTap(done, t) {
				kept = append(kept, t)
			}
		}
		d.taps = kept
		if len(d.taps) == 0 || s.logTaps.by[id] != d {
			if s.logTaps.by[id] == d {
				delete(s.logTaps.by, id)
			}
			d.running = false
			s.logTaps.mu.Unlock()
			return
		}
		s.logTaps.mu.Unlock()
	}
}

func containsTap(ts []*logTap, t *logTap) bool {
	for _, x := range ts {
		if x == t {
			return true
		}
	}
	return false
}

// How a tap's read ended: more may come, the process exited (its output ended), or the guest no longer has its session.
const (
	tapMore = iota
	tapExited
	tapGone
)

// drainTap reads what t's process printed since t.offset into the runtime log, stamped at, without waiting for more;
// with tapExited, the guest's result for the exit.
func (s *Server) drainTap(mc *guestmux.Client, t *logTap, at time.Time) (int, map[string]any) {
	t.pl.sync() // a relay's log handed over: its queue is kept first
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := mc.Open("attach", map[string]any{"session": t.session, "offset": t.offset, "follow": false}, nil, false)
	if err != nil {
		return tapMore, nil
	}
	// Detach, never reset: a reset ends a running process (engine/mux/SPEC.md section 5.1).
	defer st.Close()
	rep, err := st.Reply(ctx)
	if err != nil {
		var e *guestmux.Error
		if errors.As(err, &e) && e.Code == "session_not_found" {
			return tapGone, nil
		}
		return tapMore, nil
	}
	if from := int64(num(rep["offset"])); from > t.offset {
		t.pl.note(at, lvlWarn, fmt.Sprintf("%d bytes of pid %d's output were dropped before they were read, and the rest of the line they ended in", from-t.offset, t.pid))
		t.pl.gap(from)
		t.offset = from
	}
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			return tapMore, nil // read on from t.offset next time
		}
		t.offset += int64(len(c.Data))
		t.pl.writeAt(at, c.Stderr, c.Data)
	}
	res, err := st.Result(ctx)
	if err != nil {
		return tapMore, nil
	}
	if res["exitCode"] != nil || res["signal"] != nil {
		return tapExited, res
	}
	return tapMore, nil
}
