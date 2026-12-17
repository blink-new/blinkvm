package sbx

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/guestmux/fakeguest"
	"github.com/coder/websocket"
)

// readTerm reads a terminal's messages until its output holds want: the session message's fields, and the output.
func readTerm(t *testing.T, ctx context.Context, ws *websocket.Conn, want string) (map[string]any, string) {
	t.Helper()
	var hello map[string]any
	out := ""
	for !strings.Contains(out, want) {
		typ, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("read: %v (output %q)", err, out)
		}
		if typ == websocket.MessageBinary {
			out += string(b)
			continue
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if m["type"] == "session" {
			hello = m
		}
	}
	return hello, out
}

// A cut terminal keeps its shell: the same team and session re-attach with ?session=&from= and get the output from
// that byte; anyone else, or a terminal no longer kept, gets terminal_gone (4404).
func TestATerminalSurvivesACutAndReattaches(t *testing.T) {
	keep := ptyKeepMs.Load()
	ptyKeepMs.Store(int64(5 * time.Second / time.Millisecond))
	t.Cleanup(func() { ptyKeepMs.Store(keep) })
	rt := &muxRuntime{t: t}
	srv, priv, api := dpServerS(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	url := strings.Replace(srv.URL, "http", "ws", 1) + "/v1/sandboxes/" + sb["id"].(string) + "/pty"
	opts := &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.tok}}}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ws, _, err := websocket.Dial(ctx, url+"?cmd=cat", opts)
	if err != nil {
		t.Fatal(err)
	}
	_ = ws.Write(ctx, websocket.MessageBinary, []byte("one\n"))
	hello, out := readTerm(t, ctx, ws, "one\n")
	id, _ := hello["id"].(string)
	if id == "" || hello["offset"] != float64(0) {
		t.Fatalf("session message %v", hello)
	}
	_ = ws.CloseNow()
	g := rt.clones[0].guest
	select {
	case s := <-g.Released:
		t.Fatalf("the shell %s ended with its connection", s)
	case <-time.After(300 * time.Millisecond):
	}

	// Another session of the same team cannot take it.
	other := signToken(priv, Claims{Team: "acme", Session: "s2", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	stranger, _, err := websocket.Dial(ctx, url+"?session="+id+"&from=0",
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + other}}})
	if err == nil {
		_, b, _ := stranger.Read(ctx)
		if !strings.Contains(string(b), "terminal_gone") {
			t.Fatalf("a stranger re-attached: %s", b)
		}
		_, _, err = stranger.Read(ctx)
		if websocket.CloseStatus(err) != 4404 {
			t.Fatalf("stranger close %v", err)
		}
	}

	// The owner re-attaches from the bytes it had, and the same shell answers.
	ws2, _, err := websocket.Dial(ctx, url+"?session="+id+"&from="+strconv.Itoa(len(out)), opts)
	if err != nil {
		t.Fatal(err)
	}
	_ = ws2.Write(ctx, websocket.MessageBinary, []byte("two\n"))
	hello2, out2 := readTerm(t, ctx, ws2, "two\n")
	if hello2["id"] != id || hello2["offset"] != float64(len(out)) || strings.Contains(out2, "one") {
		t.Fatalf("re-attach %v %q", hello2, out2)
	}
	// Leaving for good: the shell ends once the keep runs out.
	ptyKeepMs.Store(100)
	_ = ws2.CloseNow()
	select {
	case s := <-g.Released:
		if s != id {
			t.Fatalf("released %s", s)
		}
	case <-ctx.Done():
		t.Fatal("the kept shell was never ended")
	}
	waitFor(t, func() bool { return api.ptys.kept() == 0 })

	// A terminal no longer kept answers terminal_gone.
	ws3, _, err := websocket.Dial(ctx, url+"?session="+id+"&from=0", opts)
	if err != nil {
		t.Fatal(err)
	}
	_, b, _ := ws3.Read(ctx)
	if !strings.Contains(string(b), "terminal_gone") {
		t.Fatalf("gone terminal: %s", b)
	}
}

func TestTheKeeperHandsATerminalToOneConnection(t *testing.T) {
	keep := ptyKeepMs.Load()
	ptyKeepMs.Store(50)
	t.Cleanup(func() { ptyKeepMs.Store(keep) })
	var k ptyKeeper
	o := Owner{Team: "a", Session: "s"}
	stopped := 0
	first := k.add("p1", "sb", o, func() { stopped++ })
	// A re-attach while the first still holds it ends the first; the first's late detach changes nothing.
	second, ok := k.take("p1", "sb", o, func() {})
	if !ok || second == first || stopped != 1 {
		t.Fatalf("take %v %d %d", ok, second, stopped)
	}
	ended := make(chan struct{}, 2)
	k.detach("p1", first, func() { ended <- struct{}{} })
	time.Sleep(120 * time.Millisecond)
	if len(ended) != 0 || k.kept() != 1 {
		t.Fatal("a superseded connection's detach ended the terminal")
	}
	if _, ok := k.take("p1", "other", o, func() {}); ok {
		t.Fatal("taken for another sandbox")
	}
	if _, ok := k.take("p1", "sb", Owner{Team: "a", Session: "x"}, func() {}); ok {
		t.Fatal("taken by another session")
	}
	k.detach("p1", second, func() { ended <- struct{}{} })
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("not ended after the keep")
	}
	if k.kept() != 0 {
		t.Fatal("still kept")
	}
}

// A sandbox's metrics are the guest's own figures in the relay's shape, with the CPU percent between two reads.
func TestSandboxMetricsAreTheGuestsInTheRelaysShape(t *testing.T) {
	srv, priv := dpServer(t, &muxRuntime{t: t})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	path := "/v1/sandboxes/" + sb["id"].(string) + "/metrics"
	code, m := c.json("GET", path, nil)
	if code != 200 || m["cpuSeconds"] != 0.5 || m["memoryBytes"] != float64(64<<20) || m["memoryLimitBytes"] != float64(1<<30) ||
		m["diskUsedBytes"] != float64(300<<20) || m["diskTotalBytes"] != float64(4<<30) || m["load1"] != 0.25 {
		t.Fatalf("metrics %d %v", code, m)
	}
	if _, ok := m["cpuPercent"]; ok {
		t.Fatalf("a first read has no percent: %v", m)
	}
	time.Sleep(20 * time.Millisecond)
	if _, m = c.json("GET", path, nil); m["cpuPercent"] == nil || m["cpuPercent"].(float64) <= 0 {
		t.Fatalf("second read %v", m)
	}
	other := dpClient{t, srv.URL, signToken(priv, Claims{Team: "other", Session: "s9", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	if code, _ := other.json("GET", path, nil); code != 404 {
		t.Fatalf("another team read the metrics: %d", code)
	}
}

// {"type":"close"} hangs up at once, as at the relay: the shell is not kept for a re-attach.
func TestAnExplicitCloseHangsUpAtOnce(t *testing.T) {
	keep := ptyKeepMs.Load()
	ptyKeepMs.Store(int64(30 * time.Second / time.Millisecond))
	t.Cleanup(func() { ptyKeepMs.Store(keep) })
	rt := &muxRuntime{t: t}
	srv, priv, api := dpServerS(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	url := strings.Replace(srv.URL, "http", "ws", 1) + "/v1/sandboxes/" + sb["id"].(string) + "/pty?cmd=cat"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.tok}}})
	if err != nil {
		t.Fatal(err)
	}
	_ = ws.Write(ctx, websocket.MessageBinary, []byte("x\n"))
	readTerm(t, ctx, ws, "x\n")
	_ = ws.Write(ctx, websocket.MessageText, []byte(`{"type":"close"}`))
	select {
	case <-rt.clones[0].guest.Released:
	case <-time.After(3 * time.Second):
		t.Fatal("the shell was kept after an explicit close")
	}
	if api.ptys.kept() != 0 {
		t.Fatal("still kept")
	}
}

// Only the connection that holds a terminal ends it: one a re-attach took over cannot end the newer one's.
func TestOnlyTheHoldingConnectionEndsATerminal(t *testing.T) {
	var k ptyKeeper
	o := Owner{Team: "a", Session: "s"}
	old := k.add("p1", "sb", o, func() {})
	cur, ok := k.take("p1", "sb", o, func() {})
	if !ok {
		t.Fatal("take")
	}
	if k.end("p1", old) {
		t.Fatal("a superseded connection ended the terminal")
	}
	if k.kept() != 1 || !k.end("p1", cur) || k.kept() != 0 {
		t.Fatal("the holder could not end it")
	}
}

// A terminal the controller carries ignores a token in the socket's own data: only the link's renewal extends it.
func TestACarriedTerminalIgnoresInBandAuth(t *testing.T) {
	srv, priv, api := dpServerS(t, &muxRuntime{t: t})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	lf := startLinkFrames(t, api)
	tok := "Bearer " + signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Carried: true, Exp: time.Now().Add(2 * time.Second).Unix()})
	lf.send(tunnel.Control{T: "req", S: 1, M: "GET", P: "/v1/sandboxes/" + sb["id"].(string) + "/pty?cmd=cat", WS: true,
		H: map[string]string{"authorization": tok}})
	if e := lf.next(1, 10*time.Second); e.ctl == nil || e.ctl.St != 101 {
		t.Fatalf("upgrade %+v", e.ctl)
	}
	// A longer token of the same team and session, sent in the socket's data, renews nothing.
	longer := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Add(5 * time.Minute).Unix()})
	lf.data(tunnel.KindWSText, 1, []byte(`{"type":"auth","token":"`+longer+`"}`))
	for {
		e := lf.next(1, 10*time.Second)
		if e.ctl == nil {
			continue
		}
		if e.ctl.T != "end" || e.ctl.St != 4401 {
			t.Fatalf("ended %+v", e.ctl)
		}
		return
	}
}

// readExit reads a terminal's messages until its exit, and returns the session message, the output and the exit code.
func readExit(t *testing.T, ctx context.Context, ws *websocket.Conn) (map[string]any, string, float64) {
	t.Helper()
	var hello map[string]any
	out := ""
	for {
		typ, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("read before the exit: %v (output %q)", err, out)
		}
		if typ == websocket.MessageBinary {
			out += string(b)
			continue
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		switch m["type"] {
		case "session":
			hello = m
		case "exit":
			code, _ := m["exitCode"].(float64)
			return hello, out, code
		}
	}
}

// A written exit does not prove the client got it (through the controller it lands in the link's bridge), so the
// terminal keeps its exit and output for the re-attach window: a client cut before the exit arrived re-attaches and
// gets it again; the session is released, without a kill, once the window ends.
func TestATerminalsExitIsKeptForAReattachAfterItWasWritten(t *testing.T) {
	keep := ptyKeepMs.Load()
	ptyKeepMs.Store(int64(5 * time.Second / time.Millisecond))
	t.Cleanup(func() { ptyKeepMs.Store(keep) })
	rt := &muxRuntime{t: t}
	srv, priv, api := dpServerS(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	url := strings.Replace(srv.URL, "http", "ws", 1) + "/v1/sandboxes/" + sb["id"].(string) + "/pty"
	opts := &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.tok}}}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ws, _, err := websocket.Dial(ctx, url+"?cmd=echo+done%3B+exit+3", opts)
	if err != nil {
		t.Fatal(err)
	}
	hello, out, code := readExit(t, ctx, ws)
	id, _ := hello["id"].(string)
	if id == "" || !strings.Contains(out, "done") || code != 3 {
		t.Fatalf("first run %v %q %v", hello, out, code)
	}
	_ = ws.CloseNow()
	g := rt.clones[0].guest
	select {
	case s := <-g.Released:
		t.Fatalf("the session %s was released as soon as its exit was written", s)
	case <-time.After(300 * time.Millisecond):
	}
	if api.ptys.kept() != 1 {
		t.Fatalf("%d terminals kept after the exit", api.ptys.kept())
	}

	// The client never got the exit: it re-attaches from the start and gets the output and the exit again.
	ws2, _, err := websocket.Dial(ctx, url+"?session="+id+"&from=0", opts)
	if err != nil {
		t.Fatal(err)
	}
	hello2, out2, code2 := readExit(t, ctx, ws2)
	if hello2["id"] != id || !strings.Contains(out2, "done") || code2 != 3 {
		t.Fatalf("re-attach %v %q %v", hello2, out2, code2)
	}
	ptyKeepMs.Store(100)
	_ = ws2.CloseNow()
	select {
	case s := <-g.Released:
		if s != id {
			t.Fatalf("released %s", s)
		}
	case <-ctx.Done():
		t.Fatal("the exited session was never released")
	}
	waitFor(t, func() bool { return api.ptys.kept() == 0 })
}

// Every change the controller's directory mirrors takes a larger revision, and the answers and Info carry it: the
// directory orders late answers by it. A pause of a sandbox already paused still answers with one.
func TestLifecycleAnswersCarryIncreasingRevisions(t *testing.T) {
	rt := &fakeRuntime{}
	m := New(rt, Options{Max: 2}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	c, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	p1, err := m.PauseRev(ctx, me, c.ID)
	if err != nil || p1 <= 0 {
		t.Fatalf("pause rev %d %v", p1, err)
	}
	p2, err := m.PauseRev(ctx, me, c.ID)
	if err != nil || p2 != p1 {
		t.Fatalf("a second pause changed nothing but answered %d (first %d) %v", p2, p1, err)
	}
	r1, err := m.ResumeRev(ctx, me, c.ID)
	if err != nil || r1 <= p1 {
		t.Fatalf("resume rev %d after pause %d %v", r1, p1, err)
	}
	e1, _, _, err := m.ExpireRev(me, c.ID, time.Now().Add(time.Hour))
	if err != nil || e1 <= r1 {
		t.Fatalf("expire rev %d after resume %d %v", e1, r1, err)
	}
	for _, info := range m.List(me) {
		if info.ID == c.ID && info.Rev != e1 {
			t.Fatalf("info rev %d, want %d", info.Rev, e1)
		}
	}
}

// An extend-only expiry keeps a later one: two calls never shorten each other's lifetime, whatever their order.
func TestExtendRevOnlyExtends(t *testing.T) {
	rt := &fakeRuntime{}
	m := New(rt, Options{Max: 2}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	c, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	long := time.Now().Add(time.Hour).Truncate(time.Second)
	short := time.Now().Add(time.Minute).Truncate(time.Second)
	// No expiry at all is the longest lifetime: an extend-only call keeps it.
	if _, at, _, err := m.ExtendRev(me, c.ID, short); err != nil || !at.IsZero() {
		t.Fatalf("an extend-only call set an expiry on a sandbox without one: %v %v", at, err)
	}
	if _, _, _, err := m.ExpireRev(me, c.ID, short); err != nil {
		t.Fatal(err)
	}
	r1, at, _, err := m.ExtendRev(me, c.ID, long)
	if err != nil || !at.Equal(long) {
		t.Fatalf("extend to an hour: %v %v", at, err)
	}
	// Its length too, which a resume of an onTimeout "pause" sandbox reuses.
	for _, info := range m.List(me) {
		if info.ID == c.ID && (info.LifeSeconds < 3590 || info.LifeSeconds > 3600) {
			t.Fatalf("an extension left the lifetime's length at %d s", info.LifeSeconds)
		}
	}
	r2, at, _, err := m.ExtendRev(me, c.ID, short)
	if err != nil || !at.Equal(long) || r2 != r1 {
		t.Fatalf("a shorter extend changed the expiry: %v (rev %d, was %d) %v", at, r2, r1, err)
	}
	if _, at, _, err = m.ExpireRev(me, c.ID, short); err != nil || !at.Equal(short) {
		t.Fatalf("a plain expiry still sets it: %v %v", at, err)
	}
}

// A conditional expiry changes the lifetime only while it still ends where the caller left it.
func TestExpireIfRevOnlyWhileUnchanged(t *testing.T) {
	rt := &fakeRuntime{}
	m := New(rt, Options{Max: 2}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	c, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	mine := time.Now().Add(8 * time.Minute).Truncate(time.Millisecond)
	if _, _, _, err := m.ExpireRev(me, c.ID, mine); err != nil {
		t.Fatal(err)
	}
	short := time.Now().Add(time.Minute).Truncate(time.Second)
	// Another caller's change since: the conditional set leaves it.
	if _, at, _, err := m.ExpireIfRev(me, c.ID, short, mine.UnixMilli()-1); err != nil || !at.Equal(mine) {
		t.Fatalf("a stale conditional set changed the expiry: %v %v", at, err)
	}
	if _, at, life, err := m.ExpireIfRev(me, c.ID, short, mine.UnixMilli()); err != nil || !at.Equal(short) ||
		life > time.Minute {
		t.Fatalf("a current conditional set did not apply: %v %v %v", at, life, err)
	}
	// An extend-only call covered by the expiry still sets a floor a later conditional set keeps.
	floor := time.Now().Add(5 * time.Minute).Truncate(time.Second)
	if _, _, _, err := m.ExpireRev(me, c.ID, time.Now().Add(9*time.Minute).Truncate(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := m.ExtendRev(me, c.ID, floor); err != nil {
		t.Fatal(err)
	}
	var now time.Time
	for _, info := range m.List(me) {
		if info.ID == c.ID && info.Expires != nil {
			now = *info.Expires
		}
	}
	if _, at, _, err := m.ExpireIfRev(me, c.ID, time.Now().Add(30*time.Second), now.UnixMilli()); err != nil ||
		!at.Equal(floor) {
		t.Fatalf("a conditional set went below an extend-only call's floor: %v %v", at, err)
	}
}

// A connect's resume (extendOnly) keeps a later deadline set meanwhile, under the lock; a plain resume replaces it.
func TestResumeForExtendOnlyKeepsALaterDeadline(t *testing.T) {
	rt := &fakeRuntime{}
	m := New(rt, Options{Max: 2}, "h1")
	// No Run loop: its expiry pass drops a paused sandbox's deadline (issue 1099), so a pass between the ExpireRev and
	// the ResumeFor below would leave nothing for the resume to keep.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PauseRev(ctx, me, c.ID); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(10 * time.Minute).Truncate(time.Second)
	if _, _, _, err := m.ExpireRev(me, c.ID, later); err != nil {
		t.Fatal(err)
	}
	_, at, life, kept, err := m.ResumeFor(ctx, me, c.ID, time.Minute, true)
	if err != nil || at == nil || !at.Equal(later) || life < 590*time.Second || !kept {
		t.Fatalf("an extend-only resume did not keep the later deadline: %v %v %v %v", at, life, kept, err)
	}
	if _, err := m.PauseRev(ctx, me, c.ID); err != nil {
		t.Fatal(err)
	}
	_, at, life, kept, err = m.ResumeFor(ctx, me, c.ID, time.Minute, false)
	if err != nil || at == nil || at.After(time.Now().Add(2*time.Minute)) || life != time.Minute || kept {
		t.Fatalf("a plain resume did not set the asked lifetime: %v %v %v %v", at, life, kept, err)
	}
	// An extend-only resume whose deadline ends sooner installs the asked one, and says it kept nothing.
	if _, err := m.PauseRev(ctx, me, c.ID); err != nil {
		t.Fatal(err)
	}
	_, at, life, kept, err = m.ResumeFor(ctx, me, c.ID, 5*time.Minute, true)
	if err != nil || at == nil || life != 5*time.Minute || kept {
		t.Fatalf("an extend-only resume of a sooner deadline did not install the asked one: %v %v %v %v", at, life, kept, err)
	}
}

// reconnClone is a mux clone whose guest connection can be cut: the next Mux connects again to the same guest, whose
// sessions carry over, as the agent's do after a reset.
type reconnClone struct {
	fakeClone
	root  string
	mu    sync.Mutex
	mc    *guestmux.Client
	guest *fakeguest.Guest
}

func (c *reconnClone) Mux(context.Context) (*guestmux.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mc == nil || c.mc.Err() != nil {
		a, b := net.Pipe()
		if c.guest == nil {
			c.guest = fakeguest.Serve(b, c.root)
		} else {
			c.guest = c.guest.Reconnect(b)
		}
		mc, err := guestmux.New(a)
		if err != nil {
			return nil, err
		}
		c.mc = mc
	}
	return c.mc, nil
}

func (c *reconnClone) cut() {
	c.mu.Lock()
	mc := c.mc
	c.mu.Unlock()
	_ = mc.Close()
}

type reconnRuntime struct {
	fakeRuntime
	t      *testing.T
	clones []*reconnClone
}

func (r *reconnRuntime) Restore(context.Context, string, string) (Clone, error) {
	c := &reconnClone{fakeClone: fakeClone{rt: &r.fakeRuntime}, root: r.t.TempDir()}
	r.clones = append(r.clones, c)
	return c, nil
}

// A kept terminal's end goes through the sandbox's current guest connection: when the one it was opened on is gone,
// the shell is still ended once its window is over, never left running with no way back to it.
func TestAKeptTerminalEndsThroughTheCurrentGuestConnection(t *testing.T) {
	keep := ptyKeepMs.Load()
	t.Cleanup(func() { ptyKeepMs.Store(keep) })
	rt := &reconnRuntime{t: t}
	srv, priv, api := dpServerS(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	url := strings.Replace(srv.URL, "http", "ws", 1) + "/v1/sandboxes/" + sb["id"].(string) + "/pty?cmd=cat"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.tok}}})
	if err != nil {
		t.Fatal(err)
	}
	_ = ws.Write(ctx, websocket.MessageBinary, []byte("x\n"))
	hello, _ := readTerm(t, ctx, ws, "x\n")
	id, _ := hello["id"].(string)
	ptyKeepMs.Store(200)
	cl := rt.clones[0]
	released := cl.guest.Released
	// The guest connection drops (the terminal's stream with it), and the client is gone too.
	cl.cut()
	_ = ws.CloseNow()
	select {
	case s := <-released:
		if s != id {
			t.Fatalf("released %s, want %s", s, id)
		}
	case <-ctx.Done():
		t.Fatal("the kept shell was never ended after its guest connection changed")
	}
	waitFor(t, func() bool { return api.ptys.kept() == 0 })
}

// A sandbox's record keeps its lifecycle revision, so a restore starts above it whatever the clock says.
func TestTheRecordKeepsTheLifecycleRevision(t *testing.T) {
	m := New(&fakeRuntime{}, Options{Max: 2}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	c, err := m.Create(ctx, me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := m.PauseRev(ctx, me, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	s, err := m.getByID(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	rec := recordOf(s)
	s.mu.Unlock()
	var got localRecord
	if err := json.Unmarshal(rec, &got); err != nil || got.LifeRev != rev {
		t.Fatalf("record lifeRev %d, want %d (%v)", got.LifeRev, rev, err)
	}
}

// The host saves a revision floor above every revision it answers (a write a minute at most), so a restart starts above
// them whatever its clock says.
func TestTheRevisionFloorIsSavedAheadOfEveryAnswer(t *testing.T) {
	root := t.TempDir()
	m := New(&localWireRuntime{root: root}, Options{Max: 2}, "h1")
	m.reserveRev(1000)
	if got := savedRevFloor(root); got != 1000+revReserve {
		t.Fatalf("floor %d", got)
	}
	m.reserveRev(2000) // under the floor: no write
	if got := savedRevFloor(root); got != 1000+revReserve {
		t.Fatalf("floor moved to %d", got)
	}
	m.reserveRev(1000 + revReserve + 5)
	if got := savedRevFloor(root); got != 1000+2*revReserve+5 {
		t.Fatalf("floor %d", got)
	}
}

// After a daemon restart a sandbox's terminals have no client and no keeper entry: they are ended, and its commands'
// sessions are not.
func TestTerminalsFromBeforeARestartAreEnded(t *testing.T) {
	rt := &muxRuntime{t: t}
	srv, priv, api := dpServerS(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	id := sb["id"].(string)
	url := strings.Replace(srv.URL, "http", "ws", 1) + "/v1/sandboxes/" + id + "/pty?cmd=cat"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.tok}}})
	if err != nil {
		t.Fatal(err)
	}
	_ = ws.Write(ctx, websocket.MessageBinary, []byte("x\n"))
	hello, _ := readTerm(t, ctx, ws, "x\n")
	term, _ := hello["id"].(string)
	if !strings.HasPrefix(term, "t") {
		t.Fatalf("a terminal's session is %q", term)
	}
	// The daemon that held it is gone: its keeper with it.
	api.ptys.forget(term)
	api.releaseOrphanTerminals(id)
	select {
	case s := <-rt.clones[0].guest.Released:
		if s != term {
			t.Fatalf("released %s", s)
		}
	case <-ctx.Done():
		t.Fatal("the orphaned terminal was not ended")
	}
}

// A terminal is the keeper's before its shell starts, so a sweep of terminals left from a restart never ends it.
func TestASweepAfterARestartLeavesANewTerminal(t *testing.T) {
	rt := &muxRuntime{t: t}
	srv, priv, api := dpServerS(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	id := sb["id"].(string)
	url := strings.Replace(srv.URL, "http", "ws", 1) + "/v1/sandboxes/" + id + "/pty?cmd=cat"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.tok}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	_ = ws.Write(ctx, websocket.MessageBinary, []byte("x\n"))
	readTerm(t, ctx, ws, "x\n")
	api.releaseOrphanTerminals(id)
	select {
	case s := <-rt.clones[0].guest.Released:
		t.Fatalf("the sweep ended a terminal this daemon holds: %s", s)
	case <-time.After(300 * time.Millisecond):
	}
	// It still answers.
	_ = ws.Write(ctx, websocket.MessageBinary, []byte("y\n"))
	readTerm(t, ctx, ws, "y\n")
}
