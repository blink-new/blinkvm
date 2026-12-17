package sbx

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
)

// Terminals outlive their connections (pty.go): the keeper knows each terminal's shell session, who opened it, and
// which connection holds it now, and ends a shell left without a connection for ptyKeep.

// ptyHeartbeat is how often an attached terminal says it is alive (the SDKs' silence limit is 20 s).
const ptyHeartbeat = 5 * time.Second

// ptyKeepMs is how long a shell outlives its cut connection: the SDKs' re-attach budget (60 s). Tests shorten it.
var ptyKeepMs atomic.Int64

func init() { ptyKeepMs.Store(int64(60 * time.Second / time.Millisecond)) }

func ptyKeep() time.Duration { return time.Duration(ptyKeepMs.Load()) * time.Millisecond }

type ptyTerm struct {
	sandbox string
	owner   Owner
	// conn is the connection that holds the terminal now (0: none; it waits for a re-attach), and stop ends it.
	conn  uint64
	stop  context.CancelFunc
	timer *time.Timer
	// offsets maps the offsets its clients count (output masked, issue 1214) to the guest's, for a re-attach.
	offsets termOffsets
}

// offsets is a kept terminal's offset map; a terminal the keeper no longer has gets a new, empty one.
func (k *ptyKeeper) offsets(session string) *termOffsets {
	k.mu.Lock()
	defer k.mu.Unlock()
	if t := k.terms[session]; t != nil {
		return &t.offsets
	}
	return &termOffsets{}
}

type ptyKeeper struct {
	mu    sync.Mutex
	seq   uint64
	terms map[string]*ptyTerm
}

// add records a new terminal held by a new connection, and returns that connection's number.
func (k *ptyKeeper) add(session, sandbox string, o Owner, stop context.CancelFunc) uint64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.terms == nil {
		k.terms = map[string]*ptyTerm{}
	}
	k.seq++
	k.terms[session] = &ptyTerm{sandbox: sandbox, owner: Owner{Team: o.Team, Session: o.Session}, conn: k.seq, stop: stop}
	return k.seq
}

// take hands a kept terminal to a new connection of the same team and session: the shell's end is called off, and a
// connection that still held it (its cut not noticed yet) is ended. False when there is no such terminal.
func (k *ptyKeeper) take(session, sandbox string, o Owner, stop context.CancelFunc) (uint64, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	t := k.terms[session]
	if t == nil || t.sandbox != sandbox || t.owner.Team != o.Team || t.owner.Session != o.Session {
		return 0, false
	}
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
	if t.conn != 0 && t.stop != nil {
		t.stop()
	}
	k.seq++
	t.conn, t.stop = k.seq, stop
	return t.conn, true
}

// detach ends connection conn's hold: the shell is kept for ptyKeep, then end runs, unless a re-attach takes it
// first. A connection that no longer holds the terminal changes nothing.
func (k *ptyKeeper) detach(session string, conn uint64, end func()) {
	k.mu.Lock()
	defer k.mu.Unlock()
	t := k.terms[session]
	if t == nil || t.conn != conn {
		return
	}
	t.conn, t.stop = 0, nil
	var timer *time.Timer
	timer = time.AfterFunc(ptyKeep(), func() {
		k.mu.Lock()
		cur := k.terms[session]
		if cur != t || t.timer != timer || t.conn != 0 {
			k.mu.Unlock()
			return
		}
		delete(k.terms, session)
		k.mu.Unlock()
		end()
	})
	t.timer = timer
}

// end drops a terminal that connection conn holds (its shell exited, or its client hung up) and says whether it did; a
// connection that no longer holds it changes nothing and leaves the terminal to the one that does.
func (k *ptyKeeper) end(session string, conn uint64) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	t := k.terms[session]
	if t == nil || t.conn != conn {
		return false
	}
	if t.timer != nil {
		t.timer.Stop()
	}
	delete(k.terms, session)
	return true
}

// forget drops a terminal whose shell exited.
func (k *ptyKeeper) forget(session string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if t := k.terms[session]; t != nil && t.timer != nil {
		t.timer.Stop()
	}
	delete(k.terms, session)
}

// dropSandbox forgets every terminal of a sandbox that is gone: its shells went with it.
func (k *ptyKeeper) dropSandbox(sandbox string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for id, t := range k.terms {
		if t.sandbox != sandbox {
			continue
		}
		if t.timer != nil {
			t.timer.Stop()
		}
		delete(k.terms, id)
	}
}

// kept reports how many terminals are kept or held (tests).
func (k *ptyKeeper) kept() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.terms)
}

// releasePty ends a terminal's session in the guest: with kill, its shell goes too (a terminal nobody came back to).
// A session the guest no longer has is ended already.
func releasePty(mc *guestmux.Client, session string, kill bool) error {
	bg, done := context.WithTimeout(context.Background(), 2*time.Second)
	defer done()
	_, err := mc.Unary(bg, "session.release", map[string]any{"session": session, "kill": kill})
	var e *guestmux.Error
	if errors.As(err, &e) && e.Code == "session_not_found" {
		return nil
	}
	return err
}

// ptyReleaseRetry is how soon releaseKept tries a kept terminal's end again while its sandbox is not running (tests
// shorten it): a sandbox that resumes runs a shell left to end for at most about this long.
var ptyReleaseRetry = 2 * time.Second

// releaseKept ends a kept terminal's session once its window is over, through the sandbox's current guest connection:
// the one the terminal was opened on may be gone (the VM paused and woke, or the connection was made again). The end
// stays pending until the guest takes it or the sandbox ends (its shells go with it): while the sandbox is not running,
// or its guest does not answer, it tries again every ptyReleaseRetry. tries counts the attempts, for the log.
func (s *Server) releaseKept(sandboxID, session string, kill bool, tries int) {
	mc, alive := s.M.releaseMux(sandboxID)
	if !alive {
		return
	}
	if mc != nil && releasePty(mc, session, kill) == nil {
		return
	}
	if tries == 30 {
		log.Printf("sandbox %s: terminal %s is still to end after %d tries; trying until the sandbox runs or ends",
			sandboxID, session, tries)
	}
	time.AfterFunc(ptyReleaseRetry, func() { s.releaseKept(sandboxID, session, kill, tries+1) })
}

// releaseOrphanTerminals ends the terminals a sandbox restored after a daemon restart still keeps: their clients were
// cut with the old daemon and this one has no keeper entry to give them back (a re-attach answers terminal_gone), so
// their shells would otherwise run on unseen. Terminal sessions are named "t…" (pty.go); commands' are not touched.
// Until one list of its sessions is read, it tries again every ptyReleaseRetry while the sandbox lives.
func (s *Server) releaseOrphanTerminals(id string) {
	mc, alive := s.M.releaseMux(id)
	if !alive {
		return
	}
	retry := func() { time.AfterFunc(ptyReleaseRetry, func() { s.releaseOrphanTerminals(id) }) }
	if mc == nil {
		retry()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	list, err := sessions(ctx, mc)
	if err != nil {
		log.Printf("sandbox %s: its terminals from before the restart could not be listed yet: %v", id, err)
		retry()
		return
	}
	for name := range list {
		if strings.HasPrefix(name, "t") && !s.ptys.held(name) {
			s.releaseKept(id, name, true, 0)
		}
	}
}

// held reports whether a terminal session is kept or held by this daemon (a new terminal since the restart).
func (k *ptyKeeper) held(session string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.terms[session] != nil
}
