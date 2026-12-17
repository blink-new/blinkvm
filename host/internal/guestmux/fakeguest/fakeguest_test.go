package fakeguest

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"

	mux "github.com/blink-new/blinkvm/engine/mux/go"
)

// The fake keeps unacknowledged exits by the agent's rule (engine/guest/src/keep.rs): five ticks on one live
// connection, counted only while it is up, restarted at each new one.

func liveGuest(t *testing.T) (*Guest, *sess) {
	t.Helper()
	g := &Guest{sh: &shared{sessions: map[string]*sess{}, forgotten: map[string]bool{}}}
	g.sh.current = g
	x := &sess{}
	g.sh.sessions["s"] = x
	g.sh.kept.closed(exitClose{"s", x})
	return g, x
}

func kept(g *Guest) bool { return g.sh.sessions["s"] != nil }

func TestAnUnacknowledgedExitGoesAfterTwentySecondsOfOneLiveConnection(t *testing.T) {
	g, _ := liveGuest(t)
	for i := 1; i < keepTicks; i++ {
		g.Tick(1)
	}
	if !kept(g) {
		t.Fatal("forgotten before its fifth tick")
	}
	g.Tick(1)
	if kept(g) {
		t.Fatal("kept after five ticks of one live connection")
	}
}

func TestAClockAnHourAheadWhileTheHostIsAwayCountsNothing(t *testing.T) {
	g, _ := liveGuest(t)
	g.dead.Store(true) // the host's connection is gone
	for i := 0; i < 720; i++ {
		g.Tick(1)
	}
	n := &Guest{sh: g.sh}
	g.sh.current = n
	g.sh.kept.restart()
	for i := 1; i < keepTicks; i++ {
		n.Tick(1)
	}
	if !kept(g) {
		t.Fatal("ticks while the host was away counted")
	}
}

func TestAJumpThenAResetAtOnceKeepsTheSession(t *testing.T) {
	g, _ := liveGuest(t)
	for i := 1; i < keepTicks; i++ {
		g.Tick(1)
	}
	g.Tick(720) // an hour ahead at once: a jump, which restarts the count
	n := &Guest{sh: g.sh}
	g.sh.current = n
	g.sh.kept.restart()
	for i := 1; i < keepTicks; i++ {
		n.Tick(1)
		g.Tick(1) // the old connection's ticks count for nothing
	}
	if !kept(g) {
		t.Fatal("forgotten after a jump and a reset")
	}
}

func TestTheKeepCapPushesOutTheOldestFirst(t *testing.T) {
	var k keeper
	xs := make([]*sess, keepCap+2)
	for i := range xs {
		xs[i] = &sess{}
	}
	for i := 0; i < keepCap; i++ {
		if out := k.closed(exitClose{"s", xs[i]}); len(out) != 0 {
			t.Fatalf("pushed out %d under the cap", len(out))
		}
	}
	if out := k.closed(exitClose{"s", xs[keepCap]}); len(out) != 1 || out[0].x != xs[0] {
		t.Fatalf("the cap pushed out %v, want the oldest", out)
	}
	if out := k.closed(exitClose{"s", xs[keepCap+1]}); len(out) != 1 || out[0].x != xs[1] {
		t.Fatalf("the cap pushed out %v, want the next oldest", out)
	}
}

func TestAJumpRestartsTheCountAndNeverFiresMissedTicks(t *testing.T) {
	g, _ := liveGuest(t)
	for i := 1; i < keepTicks; i++ {
		g.Tick(1)
	}
	g.Tick(6) // 30 s due at once
	for i := 1; i < keepTicks; i++ {
		g.Tick(1)
	}
	if !kept(g) {
		t.Fatal("a jump fired its missed ticks")
	}
	g.Tick(2)
	if kept(g) {
		t.Fatal("kept after five counted ticks")
	}
}

func TestAWarmPauseJumpWithTheConnectionUpKeepsTheSession(t *testing.T) {
	g, _ := liveGuest(t)
	for i := 1; i < keepTicks; i++ {
		g.Tick(1)
	}
	g.Tick(12) // a 60 s pause in memory: no reset, the same connection, every period due at once
	if !kept(g) {
		t.Fatal("a warm pause's jump forgot the session")
	}
	for i := 1; i < keepTicks; i++ {
		g.Tick(1)
	}
	if !kept(g) {
		t.Fatal("the jump's missed ticks counted")
	}
}

func TestAWakeupThatReadsNoPeriodIsNoTick(t *testing.T) {
	g, _ := liveGuest(t)
	for i := 0; i < 100; i++ {
		g.Tick(0)
	}
	for i := 1; i < keepTicks; i++ {
		g.Tick(1)
	}
	if !kept(g) {
		t.Fatal("wakeups with no period counted as ticks")
	}
}

func TestTheKeepCapIsSixtyFour(t *testing.T) {
	var k keeper
	first := &sess{}
	k.closed(exitClose{"s", first})
	for i := 1; i < 64; i++ {
		if out := k.closed(exitClose{"s", &sess{}}); len(out) != 0 {
			t.Fatalf("the cap pushed out a session at %d kept", i+1)
		}
	}
	if out := k.closed(exitClose{"s", &sess{}}); len(out) != 1 || out[0].x != first {
		t.Fatalf("the 65th kept session pushed out %v, want the first", out)
	}
}

// ackConn is a host that acknowledges a close the moment it is written.
type ackConn struct {
	net.Conn
	g *Guest
}

func (c *ackConn) Write(b []byte) (int, error) {
	if f, _, err := mux.Parse(b); err == nil && f.Type == mux.TypeClose {
		c.g.exitAcked(f.Stream)
	}
	return len(b), nil
}

// The close with the exit is recorded before it goes out: an acknowledgement that arrives at once finds it, and the
// session goes when its last reader stops, as in the agent.
func TestAnAcknowledgementAsTheCloseGoesOutStillLetsTheSessionGo(t *testing.T) {
	g := &Guest{win: map[uint32]int64{}, exitCloses: map[uint32]exitClose{}, followers: map[uint32]exitClose{},
		sh: &shared{sessions: map[string]*sess{}, forgotten: map[string]bool{}, opened: map[string]int{}}}
	g.c = &ackConn{g: g}
	g.sh.current = g
	x := &sess{}
	g.sh.sessions["s"] = x
	g.reading(5, "s", x)
	g.closeExit(5, "s", x, map[string]any{"exitCode": 0})
	g.doneReading(5)
	if g.sh.sessions["s"] != nil {
		t.Fatal("the session is kept for good after an acknowledgement that came as its close went out")
	}
}

func TestASessionForgottenUnreadKeepsItsName(t *testing.T) {
	g, x := liveGuest(t)
	for i := 0; i < keepTicks; i++ {
		g.Tick(1)
	}
	if kept(g) || !g.sh.forgotten["s"] {
		t.Fatalf("forgotten by the ticks: kept %v, name remembered %v", kept(g), g.sh.forgotten["s"])
	}
	_ = x
}

// tickConn fires keepTicks wakeups the moment a close frame goes out, before the caller returns from closeExit.
type tickConn struct {
	net.Conn
	g *Guest
}

func (c *tickConn) Write(b []byte) (int, error) {
	if f, _, err := mux.Parse(b); err == nil && f.Type == mux.TypeClose {
		for range keepTicks {
			c.g.Tick(1)
		}
	}
	return len(b), nil
}

func TestTicksAsTheCloseGoesOutStillForgetTheSession(t *testing.T) {
	g := &Guest{win: map[uint32]int64{}, exitCloses: map[uint32]exitClose{}, followers: map[uint32]exitClose{},
		sh: &shared{sessions: map[string]*sess{}, forgotten: map[string]bool{}, opened: map[string]int{}}}
	g.c = &tickConn{g: g}
	g.sh.current = g
	x := &sess{}
	g.sh.sessions["s"] = x
	g.reading(5, "s", x)
	g.closeExit(5, "s", x, map[string]any{"exitCode": 0})
	g.doneReading(5)
	if g.sh.sessions["s"] != nil || !g.sh.forgotten["s"] {
		t.Fatalf("after ticks during closeExit: session present %v, name remembered %v", g.sh.sessions["s"] != nil, g.sh.forgotten["s"])
	}
}

// A host detach close ({"detach":true}) that crosses closeExit in flight clears the unacknowledged exit without
// marking the session delivered, so the session stays kept until another stream reads or releases it; if another
// stream already acknowledged the exit, the detach still lets the session go.
func TestADetachCloseAfterExitKeepsAnUndeliveredSession(t *testing.T) {
	g := &Guest{win: map[uint32]int64{}, exitCloses: map[uint32]exitClose{}, followers: map[uint32]exitClose{},
		sh: &shared{sessions: map[string]*sess{}, forgotten: map[string]bool{}, opened: map[string]int{}}}
	g.c = &ackConn{g: g}
	g.sh.current = g

	// Single stream: closeExit then detach close -> session stays, not delivered, removed from kept.
	x := &sess{}
	g.sh.sessions["s1"] = x
	g.exitCloses[5] = exitClose{"s1", x}
	g.sh.kept.closed(exitClose{"s1", x})
	if !closeDetach([]byte(`{"detach":true}`)) || closeDetach(nil) || closeDetach([]byte(`{}`)) ||
		closeDetach([]byte(`{"DETACH":true}`)) || closeDetach([]byte(`{"detach":"true"}`)) {
		t.Fatal("closeDetach mismatch")
	}
	e := g.exitCloses[5]
	delete(g.exitCloses, 5)
	g.finishExitClose(e, true)
	if g.sh.sessions["s1"] == nil || x.delivered || g.sh.kept.contains(x) {
		t.Fatalf("after detach close: present=%v delivered=%v inKept=%v", g.sh.sessions["s1"] != nil, x.delivered, g.sh.kept.contains(x))
	}

	// Two streams: one acknowledges, the second detaches -> session is cleaned up.
	x2 := &sess{}
	g.sh.sessions["s2"] = x2
	g.exitCloses[7] = exitClose{"s2", x2}
	g.exitCloses[9] = exitClose{"s2", x2}
	g.sh.kept.closed(exitClose{"s2", x2})
	g.sh.kept.closed(exitClose{"s2", x2})
	g.exitAcked(7)
	if g.sh.sessions["s2"] == nil || !x2.delivered {
		t.Fatalf("after first ack: present=%v delivered=%v", g.sh.sessions["s2"] != nil, x2.delivered)
	}
	e2 := g.exitCloses[9]
	delete(g.exitCloses, 9)
	g.finishExitClose(e2, true)
	if g.sh.sessions["s2"] != nil {
		t.Fatal("already-delivered session leaked after second stream detached")
	}
}

// TypeData(FlagFIN) immediately followed by TypeClose({"detach":true}) before feed drains in must still deliver
// stdin EOF, while keeping data, follow, and closeExit aware that the host closed the stream. A detach without
// FlagFIN must leave standard input open.
func TestADetachCloseAfterInputFINStillDeliversStdinEOF(t *testing.T) {
	hostConn, guestConn := net.Pipe()
	t.Cleanup(func() {
		_ = hostConn.Close()
		_ = guestConn.Close()
	})
	g := Serve(guestConn, t.TempDir())

	if _, err := hostConn.Write(mux.AppendFrame(nil, 0, mux.TypeOpen, 0, []byte(`{"mux":1,"role":"host"}`))); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	var helloHdr [mux.HeaderSize]byte
	if _, err := io.ReadFull(hostConn, helloHdr[:]); err != nil {
		t.Fatalf("read hello header: %v", err)
	}
	helloBody := make([]byte, binary.LittleEndian.Uint32(helloHdr[8:12]))
	if _, err := io.ReadFull(hostConn, helloBody); err != nil {
		t.Fatalf("read hello body: %v", err)
	}
	go func() { _, _ = io.Copy(io.Discard, hostConn) }()

	in1 := make(chan []byte, 4)
	in3 := make(chan []byte, 4)
	g.mu.Lock()
	g.win[1] = initialWindow
	g.in[1] = in1
	g.win[3] = initialWindow
	g.in[3] = in3
	g.mu.Unlock()

	var wire []byte
	wire = mux.AppendFrame(wire, 1, mux.TypeData, 0, []byte("hello"))
	wire = mux.AppendFrame(wire, 1, mux.TypeData, mux.FlagFIN, nil)
	wire = mux.AppendFrame(wire, 1, mux.TypeClose, 0, []byte(`{"detach":true}`))
	wire = mux.AppendFrame(wire, 3, mux.TypeData, 0, []byte("partial"))
	wire = mux.AppendFrame(wire, 3, mux.TypeClose, 0, []byte(`{"detach":true}`))
	wire = mux.AppendFrame(wire, 99, mux.TypeReset, 0, []byte(`{"code":"barrier"}`))
	if _, err := hostConn.Write(wire); err != nil {
		t.Fatalf("write frames: %v", err)
	}
	if got := <-g.Resets; got != "barrier" {
		t.Fatalf("barrier reset = %q, want barrier", got)
	}

	x1 := &sess{changed: make(chan struct{})}
	x1.inCond = sync.NewCond(&x1.inMu)
	g.feed(1, x1, in1)
	x1.inMu.Lock()
	got1 := append([]stdinChunk(nil), x1.input...)
	x1.inMu.Unlock()
	if len(got1) != 2 || string(got1[0].p) != "hello" || got1[0].fin || !got1[1].fin {
		t.Fatalf("stream 1 stdin chunks after FIN+detach = %+v, want [\"hello\", fin]", got1)
	}

	if g.data(1, []byte("out"), 0) {
		t.Fatal("data returned true after host detach close")
	}
	if g.follow(1, x1, 0, false) {
		t.Fatal("follow returned true after host detach close")
	}
	g.sh.mu.Lock()
	g.sh.sessions["s1"] = x1
	g.sh.mu.Unlock()
	g.closeExit(1, "s1", x1, map[string]any{"exitCode": 0})
	g.mu.Lock()
	_, recorded := g.exitCloses[1]
	g.mu.Unlock()
	g.sh.mu.Lock()
	inKept := g.sh.kept.contains(x1)
	g.sh.mu.Unlock()
	if recorded || inKept {
		t.Fatalf("closeExit acted on detached stream: exitCloses=%v inKept=%v", recorded, inKept)
	}

	x3 := &sess{changed: make(chan struct{})}
	x3.inCond = sync.NewCond(&x3.inMu)
	g.feed(3, x3, in3)
	x3.inMu.Lock()
	got3 := append([]stdinChunk(nil), x3.input...)
	x3.inMu.Unlock()
	if len(got3) != 1 || string(got3[0].p) != "partial" || got3[0].fin {
		t.Fatalf("stream 3 stdin chunks after detach without FIN = %+v, want [\"partial\"] without fin", got3)
	}
}
