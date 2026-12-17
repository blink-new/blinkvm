// Package fakeguest serves the guest mux's file and exec operations from a directory on the test machine, for tests
// of the host's data plane without a VM. It follows engine/mux/SPEC.md for the operations it serves, windows
// included, and answers anything else with a reset `unknown_op`.
package fakeguest

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	mux "github.com/blink-new/blinkvm/engine/mux/go"
)

const initialWindow = 262144

// Guest is one connection's guest side; Root stands for the guest's "/".
type Guest struct {
	Root       string
	failMu     sync.Mutex
	failOps    map[string]int
	c          net.Conn
	r          *bufio.Reader
	wmu        sync.Mutex
	mu         sync.Mutex
	win        map[uint32]int64
	hostClosed map[uint32]bool
	in         map[uint32]chan []byte
	// exitCloses are the streams this connection closed with a session's exit: a normal host close or reset
	// acknowledges it and the session goes, while a detach close ({"detach":true}) clears the unacknowledged close
	// without marking the session delivered.
	exitCloses map[uint32]exitClose
	// followers are the streams of this connection following a session's output (guarded by sh.mu).
	followers map[uint32]exitClose
	// Resets are the codes of the resets the host sent, in order.
	Resets chan string
	// Released are the sessions the host released; Resized the resize arguments it sent.
	Released chan string
	// ReleaseAsked is every session.release the host sent, for a session the guest has or not (the newest 64).
	ReleaseAsked chan string
	Resized      []string
	// Reclaimed is the arguments of every sys.reclaim the host sent on this connection, in order.
	Reclaimed []string
	// The pause and wake clock arguments received on this connection.
	pauseDeadlines bool
	pausedNs       int64
	// reclaimGate, when set (HoldReclaims), holds every sys.reclaim's answer until it is closed, as a guest whose sync
	// takes a while.
	reclaimGate chan struct{}
	// idleStreams are the host's open sys.idle subscriptions.
	idleStreams []uint32
	// sh is what outlives a connection, as in the agent: the sessions.
	sh   *shared
	dead atomic.Bool
	// replaced is set (under sh.mu) once a new connection serves the guest: as in the agent, which serves one
	// connection at a time, input this connection still holds is dropped, never queued after the new one's.
	replaced bool
	// frozen is a snapshot's reset as the host sees it: the guest has dropped the connection, but the host's end
	// stays open and nothing on it says so; the guest sends nothing more and ignores what arrives.
	frozen atomic.Bool
}

type shared struct {
	mu sync.Mutex
	// idleNow is the guest's idle report while it believes itself idle (nil while active). As the agent does, the
	// fake reports only changes, and a new subscription gets the current state first.
	idleNow  map[string]any
	sessions map[string]*sess
	// boot and generation are in the hello, as the agent sends them: a restore changes generation.
	boot       string
	generation int
	// dropNextOpen ignores the next open, as a reset can lose it in flight; loseNextClose runs the next operation
	// but never sends its close.
	dropNextOpen bool
	// metricsReads counts sys.metrics opens; each read reports half a CPU second more.
	metricsReads int
	// noIdleOp answers sys.idle unknown_op, as an agent older than idle reports does.
	noIdleOp      bool
	loseNextClose bool
	dropNextReply bool
	// opened counts the opens served, by operation, across connections.
	opened map[string]int
	// forgotten are names of sessions forgotten before the host read their exit, oldest first in forgottenOrder.
	forgotten      map[string]bool
	forgottenOrder []string
	// kept are exited sessions kept for an acknowledgement; current is the live connection, the one whose ticks count.
	kept    keeper
	current *Guest
	// records are read-only records of exited commands whose exit the host read, oldest first, readable until their
	// window ends (the agent's linger.rs); linger is how long a window lasts (Linger when the guest started).
	records []exitClose
	linger  time.Duration
	// cutNextRecordRead makes the next read of a record send its first chunk, then lose the rest under the read
	// ("output_dropped": the record gives up its output; "session_not_found": the record ends) and reset it.
	cutNextRecordRead string
	// clockBehind is how far the guest's wall clock is behind the test machine's (a snapshot's clock); sys.time sets
	// it as the agent does (engine/guest/src/sys.rs set_clock).
	clockBehind time.Duration
	// noClockInInfo answers sys.info without the guest's clock, as an agent that does not report it would; infoDelay
	// answers it that late, as a busy agent does.
	noClockInInfo bool
	infoDelay     time.Duration
	// diskUsed and diskTotal are the root filesystem's figures sys.metrics reports (300 MiB of 4 GiB when unset);
	// readGate, when set, holds every fs.read until it is closed, as a guest too busy to answer would.
	diskUsed, diskTotal int64
	readGate            chan struct{}
	// readStop, when set, stops the guest taking the host's frames after the one it is reading, until it is closed:
	// the host's writes then block, as on a connection the guest does not drain.
	readStop chan struct{}
}

// Serve answers the host's hello and serves operations until the connection ends.
func Serve(c net.Conn, root string) *Guest {
	g := &Guest{Root: root, c: c, r: bufio.NewReader(c), win: map[uint32]int64{}, hostClosed: map[uint32]bool{}, in: map[uint32]chan []byte{}, exitCloses: map[uint32]exitClose{}, followers: map[uint32]exitClose{}, Resets: make(chan string, 64), Released: make(chan string, 64), ReleaseAsked: make(chan string, 64),
		sh: &shared{sessions: map[string]*sess{}, boot: "boot-1", generation: 1, opened: map[string]int{}, forgotten: map[string]bool{}, linger: Linger}}
	go g.loop()
	return g
}

func (g *Guest) markHostClosedLocked(id uint32) {
	if g.hostClosed == nil {
		g.hostClosed = map[uint32]bool{}
	}
	g.hostClosed[id] = true
}

func (g *Guest) read() (mux.Frame, error) {
	var h [mux.HeaderSize]byte
	if _, err := io.ReadFull(g.r, h[:]); err != nil {
		return mux.Frame{}, err
	}
	buf := make([]byte, mux.HeaderSize+int(binary.LittleEndian.Uint32(h[8:12])))
	copy(buf, h[:])
	if _, err := io.ReadFull(g.r, buf[mux.HeaderSize:]); err != nil {
		return mux.Frame{}, err
	}
	f, _, err := mux.Parse(buf)
	f.Payload = append([]byte(nil), f.Payload...)
	return f, err
}

func (g *Guest) send(b []byte) {
	if g.frozen.Load() {
		return
	}
	g.wmu.Lock()
	defer g.wmu.Unlock()
	_, _ = g.c.Write(b)
}

func (g *Guest) loop() {
	if f, err := g.read(); err != nil || f.Type != mux.TypeOpen {
		return
	}
	g.sh.mu.Lock()
	hello, _ := json.Marshal(map[string]any{"mux": 1, "role": "guest", "agent": "fakeguest", "boot": g.sh.boot, "generation": g.sh.generation,
		"features": []string{"exec.pause"}})
	g.sh.mu.Unlock()
	g.send(mux.AppendFrame(nil, 0, mux.TypeOpen, 0, hello))
	g.sh.mu.Lock()
	if g.sh.current == nil {
		g.sh.current = g
	}
	g.sh.mu.Unlock()
	go g.ticker()
	for {
		g.sh.mu.Lock()
		stop := g.sh.readStop
		g.sh.mu.Unlock()
		if stop != nil {
			<-stop
		}
		f, err := g.read()
		if err != nil {
			// As the agent does on connection loss: every stream ends, unfinished writes are discarded (no FIN),
			// and the sessions live on for the next connection.
			g.dead.Store(true)
			g.sh.mu.Lock()
			ids := make([]uint32, 0, len(g.followers))
			for id := range g.followers {
				ids = append(ids, id)
			}
			g.sh.mu.Unlock()
			for _, id := range ids {
				g.doneReading(id)
			}
			g.mu.Lock()
			for id := range g.win {
				g.win[id] = -1 << 40
				g.markHostClosedLocked(id)
			}
			for id, ch := range g.in {
				g.win[id] = -1 << 40
				g.markHostClosedLocked(id)
				close(ch)
				delete(g.in, id)
			}
			for id := range g.exitCloses {
				g.markHostClosedLocked(id)
			}
			g.mu.Unlock()
			return
		}
		if g.frozen.Load() {
			continue
		}
		switch f.Type {
		case mux.TypeOpen:
			var o struct {
				Op   string          `json:"op"`
				Args json.RawMessage `json:"args"`
			}
			_ = json.Unmarshal(f.Payload, &o)
			g.sh.mu.Lock()
			drop := g.sh.dropNextOpen
			g.sh.dropNextOpen = false
			if !drop {
				g.sh.opened[o.Op]++
			}
			g.sh.mu.Unlock()
			if drop {
				continue // lost in flight
			}
			in := make(chan []byte, 4096)
			g.mu.Lock()
			g.win[f.Stream] = initialWindow
			g.in[f.Stream] = in
			g.mu.Unlock()
			go g.op(f.Stream, o.Op, o.Args, in)
		case mux.TypeData:
			g.mu.Lock()
			in := g.in[f.Stream]
			if in != nil && f.Flags&mux.FlagFIN != 0 {
				delete(g.in, f.Stream)
			}
			g.mu.Unlock()
			if in != nil {
				if len(f.Payload) > 0 {
					in <- f.Payload
				}
				if f.Flags&mux.FlagFIN != 0 {
					close(in)
				}
			}
		case mux.TypeWindow:
			g.mu.Lock()
			g.win[f.Stream] += int64(binary.LittleEndian.Uint32(f.Payload))
			g.mu.Unlock()
		case mux.TypeClose:
			detach := closeDetach(f.Payload)
			// The host is done with the stream: pop any pending exit close and mark hostClosed under g.mu so a
			// concurrent closeExit either sees hostClosed and skips, or records exitCloses before we read it.
			// Input ends without FIN (standard input stays open) only if FIN has not already arrived; leaving g.win
			// non-negative after FlagFIN lets feed and fs.write deliver buffered input EOF cleanly.
			g.mu.Lock()
			e, wasExitClose := g.exitCloses[f.Stream]
			delete(g.exitCloses, f.Stream)
			g.markHostClosedLocked(f.Stream)
			if in := g.in[f.Stream]; in != nil {
				delete(g.in, f.Stream)
				close(in)
				g.win[f.Stream] = -1 << 40
			}
			g.mu.Unlock()
			if wasExitClose {
				g.finishExitClose(e, detach)
			}
			g.doneReading(f.Stream)
		case mux.TypeReset:
			var e struct {
				Code string `json:"code"`
			}
			_ = json.Unmarshal(f.Payload, &e)
			g.mu.Lock()
			ec, wasExitClose := g.exitCloses[f.Stream]
			delete(g.exitCloses, f.Stream)
			g.markHostClosedLocked(f.Stream)
			if in := g.in[f.Stream]; in != nil {
				delete(g.in, f.Stream)
				close(in)
			}
			g.win[f.Stream] = -1 << 40
			g.mu.Unlock()
			if wasExitClose {
				g.finishExitClose(ec, false)
			}
			g.doneReading(f.Stream)
			g.Resets <- e.Code
		}
	}
}

func (g *Guest) path(p string) string {
	if !filepath.IsAbs(p) {
		p = "/" + p
	}
	return filepath.Join(g.Root, filepath.Clean(p))
}

func (g *Guest) reset(id uint32, code, msg string) {
	b, _ := json.Marshal(map[string]string{"code": code, "message": msg})
	g.send(mux.AppendFrame(nil, id, mux.TypeReset, 0, b))
}

func (g *Guest) resetErr(id uint32, err error) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		g.reset(id, "not_found", err.Error())
	case errors.Is(err, fs.ErrExist):
		g.reset(id, "already_exists", err.Error())
	case errors.Is(err, syscall.EISDIR):
		g.reset(id, "is_a_directory", err.Error())
	default:
		g.reset(id, "io_error", err.Error())
	}
}

// DropNextOpen makes the guest ignore the next open it reads, as a reset can lose one in flight.
func (g *Guest) DropNextOpen() { g.sh.mu.Lock(); g.sh.dropNextOpen = true; g.sh.mu.Unlock() }

// LoseNextClose makes the guest run the next operation but never send its close.
func (g *Guest) LoseNextClose() { g.sh.mu.Lock(); g.sh.loseNextClose = true; g.sh.mu.Unlock() }

// DropNextReply makes the guest run the next streaming operation but lose its reply, as a reset can.
func (g *Guest) DropNextReply() { g.sh.mu.Lock(); g.sh.dropNextReply = true; g.sh.mu.Unlock() }

// HoldReclaims holds every sys.reclaim's answer from now until gate is closed.
func (g *Guest) HoldReclaims(gate chan struct{}) {
	g.mu.Lock()
	g.reclaimGate = gate
	g.mu.Unlock()
}

// ReclaimArgs is the arguments of every sys.reclaim the host sent on this connection, in order.
func (g *Guest) ReclaimArgs() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.Reclaimed...)
}

// DeadlinePause reports whether the host prepared a pause and the duration it sent at wake.
func (g *Guest) DeadlinePause() (bool, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pauseDeadlines, time.Duration(g.pausedNs)
}

// HasSession reports whether the guest still keeps the session.
func (g *Guest) HasSession(name string) bool { return g.session(name) != nil }

// Opened is how many opens of op the guest has served, on every connection.
func (g *Guest) Opened(op string) int { g.sh.mu.Lock(); defer g.sh.mu.Unlock(); return g.sh.opened[op] }

// Restore gives the guest a new generation, as a clone or a restore does.
func (g *Guest) Restore() { g.sh.mu.Lock(); g.sh.generation++; g.sh.mu.Unlock() }

// KillSessions kills the process group of every session the guest still runs: a test's cleanup for a command that
// never ends, whose output the guest would otherwise keep collecting for the rest of the test binary.
func (g *Guest) KillSessions() {
	g.sh.mu.Lock()
	var pids []int
	for _, x := range g.sh.sessions {
		if x.proc != nil {
			pids = append(pids, x.proc.Pid)
		}
	}
	g.sh.mu.Unlock()
	for _, pid := range pids {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}

// SetClockBehind puts the guest's wall clock d behind the test machine's, as a VM restored from a snapshot taken d ago
// wakes.
// FailOp has the guest answer op with an op-specific error (e.g. unavailable for sys.time, unknown_op for sys.reclaim)
// for its next n calls (n < 0: every call, n = 0: none): a test of a caller that must handle an error reply.
func (g *Guest) FailOp(op string, n int) {
	g.failMu.Lock()
	defer g.failMu.Unlock()
	if g.failOps == nil {
		g.failOps = map[string]int{}
	}
	g.failOps[op] = n
}

func (g *Guest) opFails(op string) bool {
	g.failMu.Lock()
	defer g.failMu.Unlock()
	n := g.failOps[op]
	if n > 0 {
		g.failOps[op] = n - 1
	}
	return n != 0
}

// SetDiskUse sets the root filesystem's figures sys.metrics reports.
func (g *Guest) SetDiskUse(used, total int64) {
	g.sh.mu.Lock()
	g.sh.diskUsed, g.sh.diskTotal = used, total
	g.sh.mu.Unlock()
}

// StopReading stops the guest taking the host's frames, after the one it is waiting for, until gate is closed.
func (g *Guest) StopReading(gate chan struct{}) {
	g.sh.mu.Lock()
	g.sh.readStop = gate
	g.sh.mu.Unlock()
}

// HoldReads holds every fs.read until gate is closed (nil answers them at once again).
func (g *Guest) HoldReads(gate chan struct{}) {
	g.sh.mu.Lock()
	g.sh.readGate = gate
	g.sh.mu.Unlock()
}

func (g *Guest) SetClockBehind(d time.Duration) {
	g.sh.mu.Lock()
	g.sh.clockBehind = d
	g.sh.mu.Unlock()
}

// WithoutClockInInfo makes sys.info leave out the guest's clock, as an agent that does not report it would.
func (g *Guest) WithoutClockInInfo() {
	g.sh.mu.Lock()
	g.sh.noClockInInfo = true
	g.sh.mu.Unlock()
}

// DelayInfo makes the guest answer sys.info d late, reading its clock as it answers, as a busy agent does.
func (g *Guest) DelayInfo(d time.Duration) {
	g.sh.mu.Lock()
	g.sh.infoDelay = d
	g.sh.mu.Unlock()
}

// ClockBehind is how far the guest's wall clock is behind the test machine's now (negative: ahead).
func (g *Guest) ClockBehind() time.Duration {
	g.sh.mu.Lock()
	defer g.sh.mu.Unlock()
	return g.sh.clockBehind
}

// clockLeadKept is how far the agent lets a guest clock lead the host's stamp and keeps its time (sys.rs).
const clockLeadKept = time.Second

// setClock is the agent's sys.time: the clock moves to the host's stamp t forward always, back only when it leads by
// more than clockLeadKept.
func (g *Guest) setClock(t int64) {
	g.sh.mu.Lock()
	defer g.sh.mu.Unlock()
	now := time.Now().Add(-g.sh.clockBehind).UnixNano()
	if t > 0 && (t > now || now-t > int64(clockLeadKept)) {
		g.sh.clockBehind = time.Since(time.Unix(0, t))
	}
}

func (g *Guest) close(id uint32, v any) {
	g.sh.mu.Lock()
	lose := g.sh.loseNextClose
	g.sh.loseNextClose = false
	g.sh.mu.Unlock()
	if lose {
		return
	}
	b, _ := json.Marshal(v)
	g.send(mux.AppendFrame(nil, id, mux.TypeClose, 0, b))
}

func (g *Guest) replyOpen(id uint32, v any) {
	g.sh.mu.Lock()
	drop := g.sh.dropNextReply
	g.sh.dropNextReply = false
	g.sh.mu.Unlock()
	if drop {
		return
	}
	b, _ := json.Marshal(v)
	g.send(mux.AppendFrame(nil, id, mux.TypeOpen, mux.FlagReply, b))
}

// data sends p within the host's window; false when the host closed or reset the stream.
func (g *Guest) data(id uint32, p []byte, flags uint8) bool {
	for {
		g.mu.Lock()
		closed := g.hostClosed[id]
		w := g.win[id]
		n := min(w, int64(len(p)), 64<<10)
		if !closed && n > 0 {
			g.win[id] -= n
		}
		g.mu.Unlock()
		if closed || w < 0 || g.dead.Load() {
			return false
		}
		if n == 0 && len(p) > 0 {
			time.Sleep(200 * time.Microsecond)
			continue
		}
		f := uint8(0)
		if int64(len(p)) == n {
			f = flags
		}
		g.send(mux.AppendFrame(nil, id, mux.TypeData, f, p[:n]))
		p = p[n:]
		if len(p) == 0 {
			return true
		}
	}
}

// grant returns input credit to the host once the bytes are passed on.
func (g *Guest) grant(id uint32, n int) {
	g.send(mux.AppendFrame(nil, id, mux.TypeWindow, 0, binary.LittleEndian.AppendUint32(nil, uint32(n))))
}

func entry(p, name string, info fs.FileInfo) map[string]any {
	t := "other"
	switch {
	case info.Mode().IsRegular():
		t = "file"
	case info.IsDir():
		t = "dir"
	case info.Mode()&fs.ModeSymlink != 0:
		t = "symlink"
	}
	return map[string]any{"name": name, "path": p, "type": t, "size": info.Size(),
		"mode": "0" + strconv.FormatUint(uint64(info.Mode().Perm()), 8), "modifiedAt": info.ModTime().UnixNano()}
}

func (g *Guest) op(id uint32, op string, raw json.RawMessage, in chan []byte) {
	var a struct {
		Path, Mode, From, To  string
		Parents, Recursive    *bool
		Atomic, Follow        *bool
		Offset, Length, Depth int64
		Cmd                   json.RawMessage
		Cwd                   string
		Env                   map[string]string
		Stdin                 bool
		Session               string
		Tag                   string
		PauseDeadlines        bool
		PausedNs              *int64
	}
	_ = json.Unmarshal(raw, &a)
	if op == "sys.info" || op == "sys.time" || op == "sys.reclaim" {
		g.mu.Lock()
		g.pauseDeadlines = g.pauseDeadlines || a.PauseDeadlines
		if a.PausedNs != nil {
			g.pausedNs = *a.PausedNs
		}
		g.mu.Unlock()
	}
	switch op {
	case "fs.stat":
		info, err := os.Lstat(g.path(a.Path))
		if err == nil && a.Follow != nil && *a.Follow {
			info, err = os.Stat(g.path(a.Path))
		}
		if err != nil {
			g.resetErr(id, err)
			return
		}
		g.close(id, entry(a.Path, filepath.Base(a.Path), info))
	case "fs.read":
		g.sh.mu.Lock()
		gate := g.sh.readGate
		g.sh.mu.Unlock()
		if gate != nil {
			<-gate
		}
		b, err := os.ReadFile(g.path(a.Path))
		if err != nil {
			g.resetErr(id, err)
			return
		}
		info, _ := os.Stat(g.path(a.Path))
		end := int64(len(b))
		if a.Length > 0 {
			end = min(end, a.Offset+a.Length)
		}
		b = b[min(a.Offset, int64(len(b))):end]
		g.replyOpen(id, map[string]any{"size": info.Size(), "mode": "0644", "modifiedAt": info.ModTime().UnixNano()})
		if !g.data(id, b, mux.FlagFIN) {
			return
		}
		g.close(id, map[string]any{"bytes": len(b)})
	case "fs.write":
		g.replyOpen(id, map[string]any{})
		var buf bytes.Buffer
		for p := range in {
			buf.Write(p)
			g.grant(id, len(p))
		}
		g.mu.Lock()
		reset := g.win[id] < 0
		g.mu.Unlock()
		if reset {
			return // an atomic write that never finished leaves the file untouched
		}
		dst := g.path(a.Path)
		if a.Parents != nil && *a.Parents {
			_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		}
		if err := os.WriteFile(dst, buf.Bytes(), 0o644); err != nil {
			g.resetErr(id, err)
			return
		}
		g.close(id, map[string]any{"bytes": buf.Len(), "size": buf.Len()})
	case "fs.list":
		root := g.path(a.Path)
		ents, err := os.ReadDir(root)
		if err != nil {
			g.resetErr(id, err)
			return
		}
		g.replyOpen(id, map[string]any{})
		var out []byte
		for _, e := range ents {
			info, _ := e.Info()
			b, _ := json.Marshal(entry(filepath.Join(a.Path, e.Name()), e.Name(), info))
			out = append(append(out, b...), '\n')
		}
		if !g.data(id, out, mux.FlagFIN) {
			return
		}
		g.close(id, map[string]any{"count": len(ents)})
	case "fs.mkdir":
		var err error
		if a.Parents == nil || *a.Parents {
			err = os.MkdirAll(g.path(a.Path), 0o755)
		} else {
			err = os.Mkdir(g.path(a.Path), 0o755)
		}
		if err != nil {
			g.resetErr(id, err)
			return
		}
		g.close(id, map[string]any{})
	case "fs.remove":
		var err error
		if a.Recursive != nil && *a.Recursive {
			if _, err = os.Lstat(g.path(a.Path)); err == nil {
				err = os.RemoveAll(g.path(a.Path))
			}
		} else {
			err = os.Remove(g.path(a.Path))
		}
		if err != nil {
			g.resetErr(id, err)
			return
		}
		g.close(id, map[string]any{})
	case "fs.move":
		if err := os.Rename(g.path(a.From), g.path(a.To)); err != nil {
			g.resetErr(id, err)
			return
		}
		g.close(id, map[string]any{})
	case "exec":
		g.exec(id, a.Cmd, a.Cwd, a.Env, a.Stdin, a.Session, a.Tag, true, in)
	case "attach":
		var at attachArgs
		_ = json.Unmarshal(raw, &at)
		g.attach(id, at, in)
	case "signal":
		g.signal(id, raw)
	case "resize":
		g.mu.Lock()
		g.Resized = append(g.Resized, string(raw))
		g.mu.Unlock()
		g.close(id, map[string]any{})
	case "session.list":
		g.lines(id, g.sessionRows(false))
	case "proc.list":
		g.lines(id, g.sessionRows(true))
	case "session.release":
		g.release(id, raw)
	case "fs.archive.read":
		cmd, _ := json.Marshal([]string{"tar", "-czf", "-", "-C", g.path(a.Path), "."})
		g.exec(id, cmd, "", nil, false, "", "", false, in)
	case "fs.archive.write":
		_ = os.MkdirAll(g.path(a.Path), 0o755)
		cmd, _ := json.Marshal([]string{"tar", "-xzf", "-", "-C", g.path(a.Path)})
		g.exec(id, cmd, "", nil, true, "", "", false, in)
	case "sys.metrics":
		g.sh.mu.Lock()
		g.sh.metricsReads++
		n := g.sh.metricsReads
		used, total := g.sh.diskUsed, g.sh.diskTotal
		g.sh.mu.Unlock()
		if total == 0 {
			used, total = 300<<20, 4<<30
		}
		g.close(id, map[string]any{"cpuNs": float64(n) * 5e8, "memUsed": 64 << 20, "memTotal": 1 << 30,
			"diskUsed": used, "diskTotal": total, "load1": 0.25})
	case "fs.watch":
		g.replyOpen(id, map[string]any{})
		g.data(id, []byte(`{"type":"create","path":"`+a.Path+`/new"}`+"\n"), 0)
	case "sys.idle":
		g.sh.mu.Lock()
		old := g.sh.noIdleOp
		g.sh.mu.Unlock()
		if old {
			g.reset(id, "unknown_op", op)
			return
		}
		g.replyOpen(id, map[string]any{})
		g.mu.Lock()
		// The agent keeps one watch: a new subscription replaces the old one.
		g.idleStreams = []uint32{id}
		g.mu.Unlock()
		g.sh.mu.Lock()
		now := g.sh.idleNow
		g.sh.mu.Unlock()
		if now != nil {
			b, _ := json.Marshal(now)
			g.data(id, append(b, '\n'), 0)
		}
	case "port.connect":
		var a struct {
			Port int `json:"port"`
		}
		_ = json.Unmarshal(raw, &a)
		g.portConnect(id, a.Port, in)
	case "sys.info":
		g.sh.mu.Lock()
		boot, gen, noClock, delay := g.sh.boot, g.sh.generation, g.sh.noClockInInfo, g.sh.infoDelay
		g.sh.mu.Unlock()
		time.Sleep(delay) // a busy agent: it reads its clock when it gets to the request
		g.sh.mu.Lock()
		behind := g.sh.clockBehind
		g.sh.mu.Unlock()
		info := map[string]any{"agent": "fakeguest", "boot": boot, "generation": gen}
		if !noClock {
			info["unixNano"] = time.Now().Add(-behind).UnixNano()
		}
		g.close(id, info)
	case "sys.reclaim":
		g.mu.Lock()
		g.Reclaimed = append(g.Reclaimed, string(raw))
		gate := g.reclaimGate
		g.mu.Unlock()
		if g.opFails(op) {
			g.reset(id, "unknown_op", "sys.reclaim")
			return
		}
		if gate != nil {
			go func() {
				<-gate
				g.close(id, map[string]any{"freedBytes": 0})
			}()
			return
		}
		g.close(id, map[string]any{"freedBytes": 0})
	case "sys.time":
		if g.opFails(op) {
			g.reset(id, "unavailable", "sys.time refused by the test")
			return
		}
		var a struct {
			UnixNano *int64 `json:"unixNano"`
		}
		_ = json.Unmarshal(raw, &a)
		if a.UnixNano == nil {
			g.reset(id, "bad_request", "unixNano is required")
			return
		}
		// "sys.time:late" answers as the agent does but leaves the clock alone: a stamp that landed too late to matter.
		if !g.opFails("sys.time:late") {
			g.setClock(*a.UnixNano)
		}
		g.close(id, map[string]any{})
	default:
		g.reset(id, "unknown_op", op)
	}
}

type chunk struct {
	data   []byte
	stderr bool
}

// sess is a command's session: its output kept by byte offset, as the agent keeps it.
type sess struct {
	mu        sync.Mutex
	pid       int
	cmd       json.RawMessage
	tag       string
	out       []chunk
	exited    bool
	code      int
	signal    string
	startedAt time.Time
	exitedAt  time.Time
	stdin     io.WriteCloser
	proc      *os.Process
	changed   chan struct{}
	// readers are the streams following its output, and delivered says the host acknowledged a close with its exit;
	// both need sh.mu. The session goes once it is delivered, nothing reads it, and no close of it is unacknowledged.
	readers   int
	delivered bool
	// firstRead is when the host first acknowledged a close with its exit, record says the API started it (exec, not
	// an archive helper), and recordEnd is when its record's window ends (all need sh.mu).
	firstRead time.Time
	record    bool
	recordEnd time.Time
	// recordFrom is the offset of the first output byte the record still keeps (it needs sh.mu).
	recordFrom int64
	// input is standard input waiting for the session's one writer, in the order the guest received it, across
	// connections, as the agent keeps it.
	inMu   sync.Mutex
	inCond *sync.Cond
	input  []stdinChunk
	inDone bool // the process exited: the writer stops
}

// stdinChunk is input received on stream id of connection g, granted back there once written; fin ends the input.
type stdinChunk struct {
	p   []byte
	g   *Guest
	id  uint32
	fin bool
}

func (x *sess) add(c chunk) {
	x.mu.Lock()
	x.out = append(x.out, c)
	close(x.changed)
	x.changed = make(chan struct{})
	x.mu.Unlock()
}

// follow sends the session's output from offset on; with wait, until it exits. False when the host reset the stream.
func (g *Guest) follow(id uint32, x *sess, offset int64, wait bool) bool {
	var pos int64
	i := 0
	for {
		x.mu.Lock()
		cs := x.out[i:]
		i = len(x.out)
		exited, changed := x.exited, x.changed
		x.mu.Unlock()
		for _, c := range cs {
			d := c.data
			if pos+int64(len(d)) <= offset {
				pos += int64(len(d))
				continue
			}
			if pos < offset {
				d = d[offset-pos:]
				pos = offset
			}
			pos += int64(len(d))
			f := uint8(0)
			if c.stderr {
				f = mux.FlagStderr
			}
			if !g.data(id, d, f) {
				return false
			}
		}
		g.mu.Lock()
		detached := g.hostClosed[id] || g.win[id] < 0
		g.mu.Unlock()
		if detached {
			return false // the host closed or reset the stream: nothing is attached any more
		}
		if exited || !wait {
			return true
		}
		select {
		case <-changed:
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (g *Guest) result(x *sess) map[string]any {
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.exited {
		return map[string]any{}
	}
	if x.signal != "" {
		return map[string]any{"exitCode": nil, "signal": x.signal}
	}
	return map[string]any{"exitCode": x.code, "durationUs": 1}
}

func (g *Guest) exec(id uint32, raw json.RawMessage, cwd string, env map[string]string, stdin bool, session, tag string, record bool, in chan []byte) {
	var str string
	var argv []string
	var cmd *exec.Cmd
	if json.Unmarshal(raw, &str) == nil && str != "" {
		cmd = exec.Command("/bin/sh", "-c", str)
	} else if json.Unmarshal(raw, &argv) == nil && len(argv) > 0 {
		cmd = exec.Command(argv[0], argv[1:]...)
	} else {
		g.reset(id, "bad_request", "cmd")
		return
	}
	cmd.Dir = g.Root
	if cwd != "" {
		cmd.Dir = g.path(cwd)
	}
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	g.sh.mu.Lock()
	forgotten := g.sh.forgotten[session] || g.sh.recordLocked(session) != nil
	g.sh.mu.Unlock()
	if session != "" && (g.session(session) != nil || forgotten) {
		g.reset(id, "session_exists", session) // as the agent does: an exec retried after a reset is safe
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	x := &sess{cmd: raw, tag: tag, record: record, startedAt: time.Now(), changed: make(chan struct{})}
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	x.inCond = sync.NewCond(&x.inMu)
	if stdin {
		x.stdin, _ = cmd.StdinPipe()
	}
	if err := cmd.Start(); err != nil {
		g.reset(id, "not_found", err.Error())
		return
	}
	x.pid, x.proc = cmd.Process.Pid, cmd.Process
	if x.stdin != nil {
		go x.writeStdin()
	}
	if session == "" {
		session = "s" + strconv.Itoa(x.pid)
	}
	g.sh.mu.Lock()
	g.sh.sessions[session] = x
	g.sh.mu.Unlock()
	var readers sync.WaitGroup
	for _, p := range []struct {
		r   io.Reader
		err bool
	}{{stdout, false}, {stderr, true}} {
		readers.Add(1)
		go func() {
			defer readers.Done()
			buf := make([]byte, 32<<10)
			for {
				n, err := p.r.Read(buf)
				if n > 0 {
					x.add(chunk{append([]byte(nil), buf[:n]...), p.err})
				}
				if err != nil {
					return
				}
			}
		}()
	}
	go func() {
		readers.Wait()
		err := cmd.Wait()
		x.mu.Lock()
		x.exited, x.exitedAt = true, time.Now()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				x.signal = "SIG" + strings.ToUpper(strings.TrimPrefix(ws.Signal().String(), "signal "))
				x.signal = sigName(ws.Signal())
			}
			x.code = ee.ExitCode()
		}
		close(x.changed)
		x.changed = make(chan struct{})
		x.mu.Unlock()
		x.inMu.Lock()
		x.inDone = true
		x.inCond.Broadcast()
		x.inMu.Unlock()
	}()
	// The stream follows the session from before its reply, as in the agent: a host that closes it right after the
	// reply (a background command) must find it registered.
	g.reading(id, session, x)
	g.replyOpen(id, map[string]any{"session": session, "pid": x.pid, "offset": 0})
	if x.stdin != nil {
		go g.feed(id, x, in)
	}
	if !g.follow(id, x, 0, true) {
		g.doneReading(id)
		return // the host detached or gave up; the session runs on
	}
	g.send(mux.AppendFrame(nil, id, mux.TypeData, mux.FlagFIN, nil))
	g.closeExit(id, session, x, g.result(x))
	g.doneReading(id)
}

// KeepTick is the period of the tick that counts how long an unacknowledged exit has waited on a connection (the
// agent's keep.rs); 0 stops the automatic tick, and a test calls Tick instead.
var KeepTick = 5 * time.Second

const (
	keepTicks = 5  // ticks on one live connection before an unacknowledged exit is forgotten
	keepCap   = 64 // exited sessions kept for an acknowledgement at once; the oldest goes first
)

type exitClose struct {
	session string
	x       *sess
}

// keeper keeps exited sessions for a host that has not acknowledged their exit, as the agent's keep.rs: a session
// goes when the host acknowledges the close, or on its fifth counted tick on one connection. Ticks count only while a
// connection is up and restart at each new one; a tick more than two periods after the one before it is a jump, and
// restarts every count instead of firing the missed ticks. It needs sh.mu.
type keeper struct {
	order []*keptExit
}

type keptExit struct {
	exitClose
	ticks int
	// unacked are the closes with the exit sent on the current connection and not yet acknowledged, one per stream.
	unacked int
}

// closed keeps the session and returns the ones the cap pushes out, oldest first.
func (k *keeper) closed(e exitClose) []exitClose {
	found := false
	for _, o := range k.order {
		if o.x == e.x {
			o.ticks, found = 0, true
			o.unacked++
		}
	}
	if !found {
		k.order = append(k.order, &keptExit{exitClose: e, unacked: 1})
	}
	var out []exitClose
	for len(k.order) > keepCap {
		out = append(out, k.order[0].exitClose)
		k.order = k.order[1:]
	}
	return out
}

// acked counts one stream's acknowledgement; true when none of the session's closes is left unacknowledged.
func (k *keeper) acked(x *sess) bool {
	for _, o := range k.order {
		if o.x == x {
			if o.unacked--; o.unacked > 0 {
				return false
			}
			k.remove(x)
			return true
		}
	}
	return true
}

func (k *keeper) contains(x *sess) bool {
	for _, o := range k.order {
		if o.x == x {
			return true
		}
	}
	return false
}

// lost: no close sent on the connection that ended will be acknowledged; the sessions stay kept.
func (k *keeper) lost() {
	for _, o := range k.order {
		o.unacked = 0
	}
}

func (k *keeper) remove(x *sess) {
	for i, o := range k.order {
		if o.x == x {
			k.order = append(k.order[:i:i], k.order[i+1:]...)
			return
		}
	}
}

func (k *keeper) restart() {
	for _, o := range k.order {
		o.ticks = 0
	}
}

func (k *keeper) tick(periods int) []exitClose {
	if periods == 0 {
		return nil
	}
	if periods > 2 {
		k.restart()
		return nil
	}
	var out []exitClose
	rest := k.order[:0:0]
	for _, o := range k.order {
		if o.ticks++; o.ticks >= keepTicks {
			out = append(out, o.exitClose)
		} else {
			rest = append(rest, o)
		}
	}
	k.order = rest
	return out
}

// closeExit closes stream id with the session's exit and keeps the session until the host acknowledges that close.
func (g *Guest) closeExit(id uint32, session string, x *sess, res map[string]any) {
	// Everything about the close (detaching this reader, recording the unacknowledged exit, and queueing it in kept)
	// happens before it goes out, as the agent does in one step: neither an immediate acknowledgement nor a keep tick
	// may observe this stream still reading once kept holds its exit. Holding g.mu across the hostClosed check and
	// kept update also serializes against a concurrent host close so a detach never races past closeExit.
	g.mu.Lock()
	if g.hostClosed[id] || g.win[id] < 0 {
		g.mu.Unlock()
		return
	}
	g.exitCloses[id] = exitClose{session, x}
	g.sh.mu.Lock()
	if f, ok := g.followers[id]; ok {
		delete(g.followers, id)
		f.x.readers--
	}
	for _, e := range g.sh.kept.closed(exitClose{session, x}) {
		if e.x.readers == 0 {
			g.sh.forgetUnreadLocked(e)
		}
	}
	g.sh.mu.Unlock()
	g.mu.Unlock()
	g.close(id, res)
}

// reading registers stream id of this connection as following the session's output.
func (g *Guest) reading(id uint32, session string, x *sess) {
	g.sh.mu.Lock()
	x.readers++
	g.followers[id] = exitClose{session, x}
	g.sh.mu.Unlock()
}

// doneReading: stream id stopped following its session; the session goes if it is delivered and nothing else holds
// it. As in the agent, the stream stops at once when the host closes or resets it, or the connection ends, not when
// its goroutine next looks; a second call for the stream does nothing.
func (g *Guest) doneReading(id uint32) {
	g.sh.mu.Lock()
	defer g.sh.mu.Unlock()
	f, ok := g.followers[id]
	if !ok {
		return
	}
	delete(g.followers, id)
	f.x.readers--
	if f.x.delivered && f.x.readers == 0 && !g.sh.kept.contains(f.x) {
		g.sh.retireLocked(f)
	}
}

func closeDetach(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	var body map[string]any
	if json.Unmarshal(payload, &body) != nil {
		return false
	}
	detach, _ := body["detach"].(bool)
	return detach
}

// finishExitClose handles the host closing or resetting a stream after closeExit: a normal close or reset acknowledges
// the exit and forgets the session once nothing else holds it, while a detach close ({"detach":true}) clears this
// stream's unacknowledged close without marking the exit delivered.
func (g *Guest) finishExitClose(e exitClose, detach bool) {
	g.sh.mu.Lock()
	if !detach {
		e.x.delivered = true
		if e.x.firstRead.IsZero() {
			e.x.firstRead = time.Now()
		}
	}
	if g.sh.kept.acked(e.x) && e.x.delivered && e.x.readers == 0 {
		g.sh.retireLocked(e)
	}
	g.sh.mu.Unlock()
}

// Linger is how long a record of an exited command stays readable after the host first read its exit, as the agent's
// linger.rs; a guest takes the value when it starts. 0 leaves no records.
var Linger = 5 * time.Minute

// recordCap bounds the records, as in the agent: past it the oldest goes first.
const recordCap = 64

// retireLocked lets a session whose exit the host read, and that nothing holds, go, as the agent does; a command the
// API started leaves a read-only record until the window after the host first read its exit ends. It needs sh.mu.
func (sh *shared) retireLocked(e exitClose) {
	sh.forgetLocked(e)
	end := e.x.firstRead.Add(sh.linger)
	if !e.x.record || sh.linger <= 0 || !time.Now().Before(end) {
		return
	}
	e.x.recordEnd = end
	sh.records = append(sh.records, e)
	if len(sh.records) > recordCap {
		sh.records = sh.records[len(sh.records)-recordCap:]
	}
	time.AfterFunc(time.Until(end), func() {
		sh.mu.Lock()
		defer sh.mu.Unlock()
		sh.expireLocked(time.Now())
	})
}

// expireLocked drops the records whose window ended by now. It needs sh.mu.
func (sh *shared) expireLocked(now time.Time) {
	rest := sh.records[:0:0]
	for _, e := range sh.records {
		if now.Before(e.x.recordEnd) {
			rest = append(rest, e)
		}
	}
	sh.records = rest
}

// recordLocked is the record of session name, if one is kept. It needs sh.mu.
func (sh *shared) recordLocked(name string) *sess {
	for _, e := range sh.records {
		if e.session == name {
			return e.x
		}
	}
	return nil
}

func (g *Guest) record(name string) *sess {
	g.sh.mu.Lock()
	defer g.sh.mu.Unlock()
	return g.sh.recordLocked(name)
}

// DropRecordOutputBefore makes every record give up its output before offset, as the agent's ring does when it is
// full: a read from earlier starts there and says how much it missed.
func (g *Guest) DropRecordOutputBefore(offset int64) {
	g.sh.mu.Lock()
	defer g.sh.mu.Unlock()
	for _, r := range g.sh.records {
		r.x.recordFrom = max(r.x.recordFrom, offset)
	}
}

// CutNextRecordRead makes the next read of a record send its first chunk, then lose the rest under the read and
// reset it, as the agent does when a record gives up its output ("output_dropped") or ends ("session_not_found").
func (g *Guest) CutNextRecordRead(code string) {
	g.sh.mu.Lock()
	g.sh.cutNextRecordRead = code
	g.sh.mu.Unlock()
}

// cutRecordRead sends the record's chunk at from, then gives up the record's output or drops the record, and resets
// the read.
func (g *Guest) cutRecordRead(id uint32, name string, r *sess, from int64, code string) {
	r.mu.Lock()
	var pos int64
	var first *chunk
	for i := range r.out {
		c := &r.out[i]
		if first == nil && pos+int64(len(c.data)) > from {
			first = &chunk{data: c.data[from-pos:], stderr: c.stderr}
		}
		pos += int64(len(c.data))
	}
	r.mu.Unlock()
	if first != nil {
		f := uint8(0)
		if first.stderr {
			f = mux.FlagStderr
		}
		g.data(id, first.data, f)
	}
	g.sh.mu.Lock()
	if code == "output_dropped" {
		r.recordFrom = pos
	} else {
		rest := g.sh.records[:0:0]
		for _, e := range g.sh.records {
			if e.session != name {
				rest = append(rest, e)
			}
		}
		g.sh.records = rest
	}
	g.sh.mu.Unlock()
	g.reset(id, code, "the record lost output this read had not received")
}

// EndLingerWindows ends every record's window now, as if Linger had passed.
func (g *Guest) EndLingerWindows() {
	g.sh.mu.Lock()
	defer g.sh.mu.Unlock()
	g.sh.records = nil
}

// exitAcked forgets the session whose exit went out on stream id, now that the host has closed or reset it.
func (g *Guest) exitAcked(id uint32) {
	g.mu.Lock()
	e, ok := g.exitCloses[id]
	delete(g.exitCloses, id)
	g.mu.Unlock()
	if ok {
		g.finishExitClose(e, false)
	}
}

// forgetUnreadLocked forgets a session whose exit the host may not have read (the keep cap or ticks) and remembers
// its name, as the agent does: an exec sent again for it (its reply was lost) is refused with session_exists instead
// of running the command a second time. It needs sh.mu.
func (sh *shared) forgetUnreadLocked(e exitClose) {
	if sh.sessions[e.session] == e.x && !e.x.delivered && !sh.forgotten[e.session] {
		sh.forgotten[e.session] = true
		sh.forgottenOrder = append(sh.forgottenOrder, e.session)
		for len(sh.forgottenOrder) > forgottenMax {
			delete(sh.forgotten, sh.forgottenOrder[0])
			sh.forgottenOrder = sh.forgottenOrder[1:]
		}
	}
	sh.forgetLocked(e)
}

// forgottenMax bounds the remembered names, as in the agent.
const forgottenMax = 4096

// forgetLocked drops the session, unless its name belongs to another session by now. It needs sh.mu.
func (sh *shared) forgetLocked(e exitClose) {
	if sh.sessions[e.session] == e.x {
		delete(sh.sessions, e.session)
	}
}

// Tick is one wakeup of the keep timer on this connection, periods after the one before it (more than two: the clock
// jumped). It counts only while this is the guest's live connection.
func (g *Guest) Tick(periods int) {
	g.sh.mu.Lock()
	defer g.sh.mu.Unlock()
	if g.sh.current != g || g.dead.Load() {
		return
	}
	for _, e := range g.sh.kept.tick(periods) {
		if e.x.readers == 0 {
			g.sh.forgetUnreadLocked(e)
		}
	}
}

func (g *Guest) ticker() {
	if KeepTick <= 0 {
		return
	}
	t := time.NewTicker(KeepTick)
	defer t.Stop()
	last := time.Now()
	for now := range t.C {
		if g.dead.Load() {
			return
		}
		g.Tick(int((now.Sub(last) + KeepTick/2) / KeepTick))
		last = now
	}
}

// feed queues the stream's input for the session's standard input, and its end at FIN.
func (g *Guest) feed(id uint32, x *sess, in chan []byte) {
	for p := range in {
		g.queueStdin(x, stdinChunk{p: p, g: g, id: id})
	}
	g.mu.Lock()
	reset := g.win[id] < 0
	g.mu.Unlock()
	if !reset {
		g.queueStdin(x, stdinChunk{g: g, id: id, fin: true})
	}
}

// queueStdin adds input to the session's queue unless a new connection has replaced this one: such input is never
// granted back, so the host sends it again on the new connection.
func (g *Guest) queueStdin(x *sess, c stdinChunk) {
	g.sh.mu.Lock()
	defer g.sh.mu.Unlock()
	if g.replaced {
		return
	}
	x.inMu.Lock()
	x.input = append(x.input, c)
	x.inCond.Signal()
	x.inMu.Unlock()
}

// writeStdin is the session's one writer: it writes the queued input in order, grants each chunk back on the
// connection it came on, and closes standard input at its end.
func (x *sess) writeStdin() {
	for {
		x.inMu.Lock()
		for len(x.input) == 0 && !x.inDone {
			x.inCond.Wait()
		}
		if len(x.input) == 0 {
			x.inMu.Unlock()
			return
		}
		c := x.input[0]
		x.input = x.input[1:]
		x.inMu.Unlock()
		if c.fin {
			_ = x.stdin.Close()
			return
		}
		_, _ = x.stdin.Write(c.p)
		c.g.grant(c.id, len(c.p))
	}
}

func sigName(s syscall.Signal) string {
	switch s {
	case syscall.SIGKILL:
		return "SIGKILL"
	case syscall.SIGTERM:
		return "SIGTERM"
	case syscall.SIGINT:
		return "SIGINT"
	}
	return "SIG" + strconv.Itoa(int(s))
}

func (g *Guest) session(name string) *sess {
	g.sh.mu.Lock()
	defer g.sh.mu.Unlock()
	return g.sh.sessions[name]
}

func (g *Guest) attach(id uint32, a attachArgs, in chan []byte) {
	x := g.session(a.Session)
	if x == nil {
		// A record is read-only: its output from the offset, then its result; nothing goes to a process, and the close
		// is no exit waiting for an acknowledgement.
		if r := g.record(a.Session); r != nil && (a.Output == nil || *a.Output) {
			g.sh.mu.Lock()
			cut := g.sh.cutNextRecordRead
			g.sh.cutNextRecordRead = ""
			from, dropped := a.Offset, int64(0)
			if r.recordFrom > from {
				from, dropped = r.recordFrom, r.recordFrom-a.Offset
			}
			g.sh.mu.Unlock()
			g.replyOpen(id, map[string]any{"session": a.Session, "pid": r.pid, "offset": from, "dropped": dropped, "exited": true})
			if cut != "" {
				g.cutRecordRead(id, a.Session, r, from, cut)
				return
			}
			if g.follow(id, r, from, false) {
				g.send(mux.AppendFrame(nil, id, mux.TypeData, mux.FlagFIN, nil))
				g.close(id, g.result(r))
			}
			return
		}
		g.reset(id, "session_not_found", a.Session)
		return
	}
	x.mu.Lock()
	exited := x.exited
	stdinOpen := x.stdin != nil
	// As the agent does: an offset past the output so far reads from its end (want.clamp(ring.start, ring.end)).
	var end int64
	for _, c := range x.out {
		end += int64(len(c.data))
	}
	x.mu.Unlock()
	from := min(a.Offset, end)
	output := a.Output == nil || *a.Output
	if output {
		g.reading(id, a.Session, x) // registered before the reply, as for exec
		defer g.doneReading(id)
	}
	g.replyOpen(id, map[string]any{"session": a.Session, "pid": x.pid, "offset": from, "dropped": 0, "exited": exited, "stdin": stdinOpen})
	if !output {
		if x.stdin == nil {
			g.reset(id, "stdin_closed", "standard input is closed")
			return
		}
		g.feed(id, x, in)
		// As the agent does: an input-only attach is not closed by the guest; the host closes it.
		return
	}
	// Data the host sends on any attach goes to standard input (spec 5.1).
	if x.stdin != nil {
		go g.feed(id, x, in)
	}
	wait := a.Follow == nil || *a.Follow
	if !g.follow(id, x, from, wait) {
		return
	}
	g.send(mux.AppendFrame(nil, id, mux.TypeData, mux.FlagFIN, nil))
	res := g.result(x)
	if _, done := res["exitCode"]; done {
		g.closeExit(id, a.Session, x, res)
	} else {
		g.close(id, res)
	}
}

type attachArgs struct {
	Session string `json:"session"`
	Offset  int64  `json:"offset"`
	Follow  *bool  `json:"follow"`
	Output  *bool  `json:"output"`
}

func (g *Guest) lines(id uint32, rows []map[string]any) {
	g.replyOpen(id, map[string]any{})
	var out []byte
	for _, r := range rows {
		b, _ := json.Marshal(r)
		out = append(append(out, b...), '\n')
	}
	if !g.data(id, out, mux.FlagFIN) {
		return
	}
	g.close(id, map[string]any{"count": len(rows)})
}

func (g *Guest) sessionRows(withProcs bool) []map[string]any {
	g.sh.mu.Lock()
	defer g.sh.mu.Unlock()
	var rows []map[string]any
	all := map[string]*sess{}
	for name, x := range g.sh.sessions {
		all[name] = x
	}
	if !withProcs {
		for _, e := range g.sh.records {
			all[e.session] = e.x
		}
	}
	for name, x := range all {
		x.mu.Lock()
		_, live := g.sh.sessions[name]
		if withProcs {
			if !x.exited {
				rows = append(rows, map[string]any{"pid": x.pid, "ppid": 1, "user": "runner", "cmd": string(x.cmd), "session": name})
			}
		} else {
			r := map[string]any{"session": name, "pid": x.pid, "cmd": x.cmd, "startedAt": x.startedAt.UnixNano()}
			if x.tag != "" {
				r["tag"] = x.tag
			}
			if !live {
				r["record"] = true
			}
			if x.exited {
				r["exitedAt"] = x.exitedAt.UnixNano()
				r["exitCode"] = x.code
				if x.signal != "" {
					r["signal"] = x.signal
					r["exitCode"] = nil
				}
			}
			rows = append(rows, r)
		}
		x.mu.Unlock()
	}
	if withProcs {
		rows = append(rows, map[string]any{"pid": 1, "ppid": 0, "user": "root", "cmd": "/sbin/init"})
	}
	return rows
}

func (g *Guest) signal(id uint32, raw json.RawMessage) {
	var a struct {
		Session string `json:"session"`
		Pid     int    `json:"pid"`
		Signal  string `json:"signal"`
	}
	_ = json.Unmarshal(raw, &a)
	sig := map[string]syscall.Signal{"SIGKILL": syscall.SIGKILL, "SIGINT": syscall.SIGINT, "": syscall.SIGTERM, "SIGTERM": syscall.SIGTERM}[a.Signal]
	if sig == 0 {
		g.reset(id, "bad_request", "signal "+a.Signal)
		return
	}
	pid := a.Pid
	if a.Session != "" {
		x := g.session(a.Session)
		if x == nil {
			if g.record(a.Session) != nil {
				g.reset(id, "not_found", "the process exited") // its process ID may name another process by now
				return
			}
			g.reset(id, "session_not_found", a.Session)
			return
		}
		pid = -x.pid
	}
	if err := syscall.Kill(pid, sig); err != nil {
		g.reset(id, "not_found", err.Error())
		return
	}
	g.close(id, map[string]any{})
}

func (g *Guest) release(id uint32, raw json.RawMessage) {
	var a struct {
		Session string `json:"session"`
		Kill    bool   `json:"kill"`
	}
	_ = json.Unmarshal(raw, &a)
	select {
	case g.ReleaseAsked <- a.Session:
	default:
	}
	x := g.session(a.Session)
	if x != nil && a.Kill {
		_ = syscall.Kill(-x.pid, syscall.SIGKILL)
	}
	g.sh.mu.Lock()
	if x != nil {
		g.sh.forgetLocked(exitClose{a.Session, x})
	} else {
		// Releasing a record drops it at once.
		rest := g.sh.records[:0:0]
		for _, e := range g.sh.records {
			if e.session != a.Session {
				rest = append(rest, e)
			}
		}
		g.sh.records = rest
	}
	g.sh.mu.Unlock()
	if x != nil {
		g.Released <- a.Session
	}
	g.close(id, map[string]any{})
}

// portConnect joins the stream to a TCP connection on the test machine's port.
func (g *Guest) portConnect(id uint32, port int, in chan []byte) {
	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		g.reset(id, "connection_refused", err.Error())
		return
	}
	g.replyOpen(id, map[string]any{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 32<<10)
		for {
			n, err := c.Read(buf)
			if n > 0 && !g.data(id, append([]byte(nil), buf[:n]...), 0) {
				return
			}
			if err != nil {
				g.send(mux.AppendFrame(nil, id, mux.TypeData, mux.FlagFIN, nil))
				return
			}
		}
	}()
	for p := range in {
		_, _ = c.Write(p)
		g.grant(id, len(p))
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	<-done
	_ = c.Close()
	g.close(id, map[string]any{})
}

// ReportIdle makes the guest idle, with the workload's next timer (nil: none). As the agent does, it reports only a
// change: a guest already idle sends nothing.
func (g *Guest) ReportIdle(next *time.Time) { g.ReportIdleShort(next, false) }

// ReportIdleShort is ReportIdle with the agent's shortTimers flag: a workload timer is due sooner than the floor.
func (g *Guest) ReportIdleShort(next *time.Time, short bool) {
	ev := map[string]any{"type": "idle", "since": time.Now().UnixNano(), "nextTimerUnixNano": nil,
		"shortTimers": short, "awake": false}
	if next != nil {
		ev["nextTimerUnixNano"] = next.UnixNano()
	}
	g.sh.mu.Lock()
	was := g.sh.idleNow != nil
	g.sh.idleNow = ev
	g.sh.mu.Unlock()
	if !was {
		g.report(ev)
	}
}

// ReportActive makes the guest active again; only a guest that was idle reports it.
func (g *Guest) ReportActive(reason string) {
	g.sh.mu.Lock()
	was := g.sh.idleNow != nil
	g.sh.idleNow = nil
	g.sh.mu.Unlock()
	if was {
		g.report(map[string]any{"type": "active", "reason": reason})
	}
}

// WithoutIdleReports makes the guest an agent older than idle reports: sys.idle answers unknown_op.
func (g *Guest) WithoutIdleReports() { g.sh.mu.Lock(); g.sh.noIdleOp = true; g.sh.mu.Unlock() }

// IdleSubscribers is how many sys.idle streams the host holds open.
func (g *Guest) IdleSubscribers() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.idleStreams)
}

func (g *Guest) report(ev map[string]any) {
	b, _ := json.Marshal(ev)
	g.mu.Lock()
	ids := append([]uint32(nil), g.idleStreams...)
	g.mu.Unlock()
	for _, id := range ids {
		g.data(id, append(b, '\n'), 0)
	}
}

// Resizes returns the resize arguments the host sent so far.
func (g *Guest) Resizes() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.Resized...)
}

// Reconnect serves a new connection from the same guest, as the agent does after a reset: the sessions it holds
// carry over; streams do not.
func (g *Guest) Reconnect(c net.Conn) *Guest {
	n := &Guest{Root: g.Root, c: c, r: bufio.NewReader(c), win: map[uint32]int64{}, hostClosed: map[uint32]bool{}, in: map[uint32]chan []byte{}, exitCloses: map[uint32]exitClose{}, followers: map[uint32]exitClose{},
		Resets: g.Resets, Released: g.Released, ReleaseAsked: g.ReleaseAsked, sh: g.sh}
	g.sh.mu.Lock()
	g.sh.current = n // a new connection: every keep count starts again
	g.sh.kept.restart()
	g.sh.kept.lost()
	g.replaced = true
	g.sh.mu.Unlock()
	go n.loop()
	return n
}

// Freeze drops the connection on the guest's side only, as a snapshot of a running VM does: its streams end and its
// sessions live on, but the host's end stays open, so a host that only reads is never told.
func (g *Guest) Freeze() {
	g.frozen.Store(true)
	g.dead.Store(true)
}

// Conn is the guest's end of the connection (a test closes it to reset the connection).
func (g *Guest) Conn() net.Conn { return g.c }

// Ops lists what the fake serves, for test names.
var Ops = strings.Fields("fs.stat fs.read fs.write fs.list fs.mkdir fs.remove fs.move exec attach signal session.list proc.list session.release port.connect")
