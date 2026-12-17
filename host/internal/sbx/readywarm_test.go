package sbx

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/guestmux/fakeguest"
)

func TestParseListeningKeepsListeningPortsFrom1024(t *testing.T) {
	procNet := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2 1 0000000000000000 100 0 0 10 0
   2: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 100 0 0 10 0
   3: 0100007F:0BB8 0100007F:A1B2 01 00000000:00000000 00:00000000 00000000  1000        0 4 1 0000000000000000 20 4 30 10 -1
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 5 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000000000000:C383 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 6 1 0000000000000000 100 0 0 10 0
`
	// 3000 (twice, IPv4 and IPv6) and 8080 and 50051 listen; 22 is below 1024; the 3000 connection is no listener.
	if got, want := parseListening([]byte(procNet)), []int{3000, 8080, 50051}; !reflect.DeepEqual(got, want) {
		t.Fatalf("parseListening = %v, want %v", got, want)
	}
	if got := parseListening(nil); len(got) != 0 {
		t.Fatalf("parseListening(nil) = %v, want none", got)
	}
}

func TestParseListeningWarmsAtMostTheCap(t *testing.T) {
	var b []byte
	for p := 2000; p < 2000+readyPortWarmMaxPorts+5; p++ {
		b = append(b, []byte("0: 00000000:"+strconv.FormatInt(int64(p), 16)+" 00000000:0000 0A x\n")...)
	}
	if got := parseListening(b); len(got) != readyPortWarmMaxPorts || got[0] != 2000 {
		t.Fatalf("parseListening = %v, want the %d lowest ports", got, readyPortWarmMaxPorts)
	}
}

// guestWithMux is a fake guest and a mux client to it, the guest's handle kept (to make its agent slow).
func guestWithMux(t *testing.T) (*fakeguest.Guest, *guestmux.Client) {
	t.Helper()
	a, b := net.Pipe()
	g := fakeguest.Serve(b, t.TempDir())
	mc, err := guestmux.New(a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mc.Close() })
	return g, mc
}

// listOnly makes warmReadyPorts see exactly these listeners, never the test machine's own.
func listOnly(t *testing.T, ports ...int) {
	t.Helper()
	prev := listListeningPorts
	listListeningPorts = func(context.Context, *guestmux.Client) ([]int, error) { return ports, nil }
	t.Cleanup(func() { listListeningPorts = prev })
}

func portOf(t *testing.T, addr net.Addr) int {
	t.Helper()
	return addr.(*net.TCPAddr).Port
}

// A listed server gets one "GET /" through port.connect, and the warm-up reads its answer.
func TestWarmReadyPortsAsksEachListedServerForItsRootOnce(t *testing.T) {
	var hits atomic.Int32
	var gotPath, gotAgent atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotPath.Store(r.URL.Path)
		gotAgent.Store(r.UserAgent())
		_, _ = w.Write([]byte("<!doctype html><title>app</title>"))
	}))
	defer srv.Close()
	listOnly(t, portOf(t, srv.Listener.Addr()))
	_, mc := guestWithMux(t)
	if err := warmReadyPorts(context.Background(), context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 || gotPath.Load() != "/" || gotAgent.Load() != "blinkvm-ready-warm" {
		t.Fatalf("hits=%d path=%v agent=%v, want one GET / from blinkvm-ready-warm", hits.Load(), gotPath.Load(), gotAgent.Load())
	}
}

// neverAnswers accepts connections and never writes.
func neverAnswers(t *testing.T) net.Listener {
	t.Helper()
	return neverAnswersNotify(t, nil)
}

// neverAnswersNotify is neverAnswers that also signals accepted (if not nil) at each connection it accepts.
func neverAnswersNotify(t *testing.T, accepted chan<- struct{}) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		var held []net.Conn
		defer func() {
			for _, c := range held {
				c.Close()
			}
		}()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
			if accepted != nil {
				select {
				case accepted <- struct{}{}:
				default:
				}
			}
		}
	}()
	return ln
}

// capFor sets readyWarmInFlightCap for one test.
func capFor(t *testing.T, d time.Duration) {
	t.Helper()
	prev := readyWarmInFlightCap
	readyWarmInFlightCap = d
	t.Cleanup(func() { readyWarmInFlightCap = prev })
}

// A started answer (headers read) still open at the warm-up's budget is read to its end, and a clone whose agent
// answers is then kept.
func TestWarmReadyPortsWaitsForAStartedAnswerPastItsBudget(t *testing.T) {
	prev := readyPortWarmTimeout
	readyPortWarmTimeout = 200 * time.Millisecond
	t.Cleanup(func() { readyPortWarmTimeout = prev })
	body := strings.Repeat("b", 1024)
	headers, wrote := make(chan struct{}, 1), make(chan error, 1)
	listOnly(t, portOf(t, headersThenBody(t, 400*time.Millisecond, body, headers, wrote).Addr()))
	_, mc := guestWithMux(t)
	before := warmedBytes.Load()
	if err := warmReadyPorts(context.Background(), context.Background(), mc); err != nil {
		t.Fatalf("warmReadyPorts = %v, want nil (the body ended within the cap, the agent answers)", err)
	}
	if got := warmedBytes.Load() - before; got < int64(len(body)) {
		t.Fatalf("read %d bytes of a %d-byte body: the budget cut a started answer", got, len(body))
	}
	if err := <-wrote; err != nil {
		t.Fatalf("the server's body failed: %v", err)
	}
}

// A started answer whose body never ends holds the warm-up to its budget plus readyWarmInFlightCap, and then fails the
// fill: a clone whose server is mid-answer is never stocked.
func TestWarmReadyPortsFailsAFillWhoseStartedAnswerOutlastsItsBudgetAndCap(t *testing.T) {
	prev := readyPortWarmTimeout
	readyPortWarmTimeout = 200 * time.Millisecond
	t.Cleanup(func() { readyPortWarmTimeout = prev })
	capFor(t, 200*time.Millisecond)
	headers := make(chan struct{}, 1)
	listOnly(t, portOf(t, headersThenBody(t, -1, "never", headers, nil).Addr()))
	_, mc := guestWithMux(t)
	start := time.Now()
	if err := warmReadyPorts(context.Background(), context.Background(), mc); err != errReadyWarmCut {
		t.Fatalf("warmReadyPorts = %v, want errReadyWarmCut", err)
	}
	if d := time.Since(start); d < readyPortWarmTimeout+readyWarmInFlightCap-50*time.Millisecond || d > readyWarmHardDeadline() {
		t.Fatalf("warmReadyPorts ended after %v, want about the budget plus the cap (%v)", d, readyPortWarmTimeout+readyWarmInFlightCap)
	}
}

// A silent port (it accepts and never writes: a database, a raw TCP service waiting for its client) is cut at the
// warm-up's budget as before, and the clone IS stocked: such a template keeps its ready pool.
func TestASilentPortIsCutAtTheBudgetAndTheCloneIsStocked(t *testing.T) {
	prev := readyPortWarmTimeout
	readyPortWarmTimeout = 200 * time.Millisecond
	t.Cleanup(func() { readyPortWarmTimeout = prev })
	listOnly(t, portOf(t, neverAnswers(t).Addr()))
	_, mc := guestWithMux(t)
	start := time.Now()
	if err := warmReadyPorts(context.Background(), context.Background(), mc); err != nil {
		t.Fatalf("warmReadyPorts = %v, want nil (a silent port never fails the fill)", err)
	}
	if d := time.Since(start); d > readyPortWarmTimeout+readyPortCheckTimeout {
		t.Fatalf("a silent port held the warm-up %v, past its budget (%v)", d, readyPortWarmTimeout)
	}
}

// After a warm-up that ran out of time (its answer came late, within the cap), a clone whose agent no longer answers
// is not stocked.
func TestWarmReadyPortsRefusesAClonWhoseAgentStoppedAnswering(t *testing.T) {
	prevW, prevC := readyPortWarmTimeout, readyPortCheckTimeout
	readyPortWarmTimeout, readyPortCheckTimeout = 200*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { readyPortWarmTimeout, readyPortCheckTimeout = prevW, prevC })
	requested := make(chan struct{}, 1)
	listOnly(t, portOf(t, answersAfter(t, 300*time.Millisecond, "late", requested, nil).Addr()))
	g, mc := guestWithMux(t)
	g.DelayInfo(5 * time.Second)
	if err := warmReadyPorts(context.Background(), context.Background(), mc); err != errReadyAgentStuck {
		t.Fatalf("warmReadyPorts = %v, want errReadyAgentStuck", err)
	}
}

// A server that sends more than the cap (an endless header here) is read only to readyPortWarmMaxBytes.
func TestWarmPortReadsAtMostTheCap(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nX-Big: "))
		chunk := []byte(strings.Repeat("a", 64<<10))
		for i := 0; i < 64; i++ { // 4 MiB of one header line, four times the cap
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	}()
	_, mc := guestWithMux(t)
	before := warmedBytes.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	warmPort(ctx, ctx, mc, portOf(t, ln.Addr()), &warmRun{})
	if got := warmedBytes.Load() - before; got > readyPortWarmMaxBytes {
		t.Fatalf("read %d bytes, want at most %d", got, readyPortWarmMaxBytes)
	}
}

// Only the listed teams' ready clones are warmed.
func TestWarmsReadyPortsOnlyForListedTeams(t *testing.T) {
	m := &Manager{o: Options{WarmReadyPortsTeams: []string{"blink", "eval"}}}
	for team, want := range map[string]bool{"blink": true, "eval": true, "customer": false, "": false} {
		if got := m.warmsReadyPorts(team); got != want {
			t.Errorf("warmsReadyPorts(%q) = %v, want %v", team, got, want)
		}
	}
	if (&Manager{}).warmsReadyPorts("blink") {
		t.Error("a manager with no list warmed a team")
	}
}

// A create that waits on a fill ends that fill's warm-up at once, and only that key's.
func TestAWaitingCreateEndsTheFillsWarmUp(t *testing.T) {
	m := &Manager{}
	k, other := teamTemplate{team: "blink", template: "vite"}, teamTemplate{team: "blink", template: "next"}
	ctx, done := m.startReadyWarm(context.Background(), k)
	octx, odone := m.startReadyWarm(context.Background(), other)
	defer odone()
	m.mu.Lock()
	m.yieldReadyWarmsLocked(k)
	m.mu.Unlock()
	if ctx.Err() == nil {
		t.Fatal("the waiting create did not end its fill's warm-up")
	}
	if octx.Err() != nil {
		t.Fatal("another template's warm-up ended too")
	}
	done()
	m.mu.Lock()
	_, left := m.readyWarms[k]
	m.yieldAllReadyWarmsLocked()
	m.mu.Unlock()
	if left {
		t.Fatal("an ended warm-up stayed registered")
	}
	if octx.Err() == nil {
		t.Fatal("a start short of disk did not end every warm-up")
	}
}

// A warm-up cut short by a waiting create before its server started answering keeps a clone whose agent answers,
// without waiting out its budget.
func TestAYieldedWarmUpEndsAtOnce(t *testing.T) {
	listOnly(t, portOf(t, neverAnswers(t).Addr()))
	_, mc := guestWithMux(t)
	yield, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	start := time.Now()
	if err := warmReadyPorts(yield, context.Background(), mc); err != nil {
		t.Fatalf("warmReadyPorts = %v, want nil (the agent answers)", err)
	}
	if d := time.Since(start); d >= readyWarmYieldGrace+100*time.Millisecond {
		t.Fatalf("a yielded warm-up whose server never started held %v", d)
	}
}

// A create already waiting on the fill, or a start already reserving, gets no warm-up at all.
func TestNoWarmUpWhileACreateWaitsOrAStartReserves(t *testing.T) {
	k := teamTemplate{team: "blink", template: "vite"}
	m := &Manager{fillWaiting: map[teamTemplate]int{k: 1}}
	if ctx, done := m.startReadyWarm(context.Background(), k); ctx.Err() == nil {
		done()
		t.Fatal("a warm-up began while a create waited on its fill")
	}
	m = &Manager{reserving: 1}
	if ctx, done := m.startReadyWarm(context.Background(), k); ctx.Err() == nil {
		done()
		t.Fatal("a warm-up began while a start reserved room")
	}
	m = &Manager{}
	ctx, done := m.startReadyWarm(context.Background(), k)
	defer done()
	if ctx.Err() != nil {
		t.Fatal("a warm-up with nothing waiting was given way at once")
	}
}

// writesThatStall is a client-side connection whose writes block, once stalled, until it is closed: a guest that
// stopped reading its mux.
type writesThatStall struct {
	net.Conn
	stalled     atomic.Bool
	closed      chan struct{}
	once        sync.Once
	blocked     chan struct{} // closed when a write first blocks
	blockedOnce sync.Once
}

func stallingConn(c net.Conn) *writesThatStall {
	return &writesThatStall{Conn: c, closed: make(chan struct{}), blocked: make(chan struct{})}
}

func (c *writesThatStall) Write(b []byte) (int, error) {
	if c.stalled.Load() {
		c.blockedOnce.Do(func() { close(c.blocked) })
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

func (c *writesThatStall) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// A mux whose writes stall cannot hold a fill past the hard deadline: its mux is closed and the clone is refused.
func TestAStalledMuxCannotHoldTheWarmUp(t *testing.T) {
	prevW, prevC := readyPortWarmTimeout, readyPortCheckTimeout
	readyPortWarmTimeout, readyPortCheckTimeout = 100*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { readyPortWarmTimeout, readyPortCheckTimeout = prevW, prevC })
	listOnly(t, portOf(t, neverAnswers(t).Addr()))
	var conn *writesThatStall
	mc := newPipeMuxClient(t, func(c net.Conn) net.Conn {
		conn = stallingConn(c)
		return conn
	})
	conn.stalled.Store(true)
	start := time.Now()
	if err := warmReadyPorts(context.Background(), context.Background(), mc); err != errReadyAgentStuck {
		t.Fatalf("warmReadyPorts = %v, want errReadyAgentStuck", err)
	}
	if d := time.Since(start); d > readyWarmHardDeadline()+2*readyPortCheckTimeout+time.Second {
		t.Fatalf("a stalled mux held the warm-up %v", d)
	}
}

// A warm-up given way before it began asks nothing of the guest.
func TestAWarmUpGivenWayBeforeItBeganAsksNothing(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	listOnly(t, portOf(t, srv.Listener.Addr()))
	_, mc := guestWithMux(t)
	yield, cancel := context.WithCancel(context.Background())
	cancel()
	if err := warmReadyPorts(yield, context.Background(), mc); err != nil || hits.Load() != 0 {
		t.Fatalf("err=%v hits=%d, want nothing asked", err, hits.Load())
	}
}

// A create that waits on a fill whose warm-up is held by a stalled write ends that fill within readyWarmYieldGrace, not
// at the hard deadline: the mux is closed and the clone refused, well inside the create's fillWaitCap.
func TestAGivenWayWarmUpHeldByAStalledWriteEndsWithinItsGrace(t *testing.T) {
	prevW := readyPortWarmTimeout
	readyPortWarmTimeout = 5 * time.Second // a hard deadline of 7 s, far past the create's wait
	t.Cleanup(func() { readyPortWarmTimeout = prevW })
	listOnly(t, portOf(t, neverAnswers(t).Addr()))
	var conn *writesThatStall
	mc := newPipeMuxClient(t, func(c net.Conn) net.Conn {
		conn = stallingConn(c)
		return conn
	})
	conn.stalled.Store(true)
	yield, cancel := context.WithCancel(context.Background())
	cancelled := make(chan time.Time, 1)
	go func() { // the create arrives once a write to the guest is stuck
		<-conn.blocked
		cancelled <- time.Now()
		cancel()
	}()
	if err := warmReadyPorts(yield, context.Background(), mc); err != errReadyAgentStuck {
		t.Fatalf("warmReadyPorts = %v, want errReadyAgentStuck", err)
	}
	ended := time.Now()
	at := <-cancelled
	if d := ended.Sub(at); d > readyWarmYieldGrace+500*time.Millisecond || d >= fillWaitCap {
		t.Fatalf("the fill ended %v after the create arrived; want within the grace (%v), well inside fillWaitCap (%v)", d, readyWarmYieldGrace, fillWaitCap)
	}
}

// A healthy warm-up that gives way after its server started answering keeps its clone (the create then takes it) as
// soon as the quick body is in.
func TestAGivenWayHealthyWarmUpKeepsItsClone(t *testing.T) {
	headers := make(chan struct{}, 1)
	listOnly(t, portOf(t, headersThenBody(t, 30*time.Millisecond, "ok", headers, nil).Addr()))
	_, mc := guestWithMux(t)
	yield, cancel := context.WithCancel(context.Background())
	at := make(chan time.Time, 1)
	go func() { <-headers; at <- time.Now(); cancel() }() // the create arrives after the headers
	if err := warmReadyPorts(yield, context.Background(), mc); err != nil {
		t.Fatalf("warmReadyPorts = %v, want nil (the body ended, the agent answers)", err)
	}
	if d := time.Since(<-at); d >= readyWarmYieldGrace {
		t.Fatalf("the warm-up held the create %v after a 30 ms body", d)
	}
}

// answersAfter accepts one connection, reads its request to the blank line, signals requested, then answers with a
// complete response of body after delay (or never, when delay < 0). wrote reports whether the response went out whole.
func answersAfter(t *testing.T, delay time.Duration, body string, requested chan<- struct{}, wrote chan<- error) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break
			}
		}
		requested <- struct{}{}
		if delay < 0 {
			time.Sleep(10 * time.Second)
			return
		}
		time.Sleep(delay)
		_, err = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body))
		if wrote != nil {
			wrote <- err
		}
	}()
	return ln
}

// headersThenBody accepts one connection, reads its request, sends a 200 status line and headers at once (as
// agent-browser-v1's ab-warm-start does), signals headers once the client has had them for 50 ms, then ends the body
// after bodyDelay (never, when bodyDelay < 0). wrote reports whether the body went out.
func headersThenBody(t *testing.T, bodyDelay time.Duration, body string, headers chan<- struct{}, wrote chan<- error) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break
			}
		}
		if _, err := c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n")); err != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
		headers <- struct{}{}
		if bodyDelay < 0 {
			time.Sleep(10 * time.Second)
			return
		}
		time.Sleep(bodyDelay)
		_, err = c.Write([]byte(body))
		if wrote != nil {
			wrote <- err
		}
	}()
	return ln
}

// (a) A create that arrives after a server started its answer (headers read) waits for the body's end, past the old
// 250 ms grace: the clone is stocked or handed over only after its warm-up's server finished (agent-browser-v1 ends
// its body once its warm tab is gone).
func TestAYieldAfterHeadersWaitsForTheBodyEnd(t *testing.T) {
	body := strings.Repeat("w", 4096)
	headers, wrote := make(chan struct{}, 1), make(chan error, 1)
	listOnly(t, portOf(t, headersThenBody(t, 600*time.Millisecond, body, headers, wrote).Addr()))
	_, mc := guestWithMux(t)
	yield, cancel := context.WithCancel(context.Background())
	at := make(chan time.Time, 1)
	go func() { <-headers; at <- time.Now(); cancel() }() // the create arrives once the answer has started
	before := warmedBytes.Load()
	if err := warmReadyPorts(yield, context.Background(), mc); err != nil {
		t.Fatalf("warmReadyPorts = %v, want nil", err)
	}
	d := time.Since(<-at)
	if got := warmedBytes.Load() - before; got < int64(len(body)) {
		t.Fatalf("the warm-up read %d bytes of a %d-byte body: the create cut a started answer", got, len(body))
	}
	if err := <-wrote; err != nil {
		t.Fatalf("the server's body failed: %v", err)
	}
	if d < 550*time.Millisecond {
		t.Fatalf("the warm-up returned %v after the create arrived, before the body's end at 600 ms", d)
	}
	if d > readyWarmInFlightCap {
		t.Fatalf("the warm-up held the create %v after a 600 ms body", d)
	}
}

// (b) A started answer whose body does not end within readyWarmInFlightCap fails the fill: nobody gets a clone whose
// server is still mid-answer.
func TestAStartedAnswerWithNoBodyEndWithinTheCapFailsTheFill(t *testing.T) {
	capFor(t, 300*time.Millisecond)
	headers := make(chan struct{}, 1)
	listOnly(t, portOf(t, headersThenBody(t, 2*time.Second, "too late", headers, nil).Addr()))
	_, mc := guestWithMux(t)
	yield, cancel := context.WithCancel(context.Background())
	at := make(chan time.Time, 1)
	go func() { <-headers; at <- time.Now(); cancel() }()
	if err := warmReadyPorts(yield, context.Background(), mc); err != errReadyWarmCut {
		t.Fatalf("warmReadyPorts = %v, want errReadyWarmCut (the clone must not be stocked or handed over)", err)
	}
	if d := time.Since(<-at); d < readyWarmInFlightCap-50*time.Millisecond || d > readyWarmInFlightCap+400*time.Millisecond {
		t.Fatalf("the fill failed %v after the create arrived, want at the cap (%v)", d, readyWarmInFlightCap)
	}
}

// (c) A create that arrives before any request is out still ends the warm-up at once: no server is dialed or asked.
func TestAYieldBeforeTheRequestEndsTheWarmUpAtOnce(t *testing.T) {
	var accepts atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			c.Close()
		}
	}()
	yield, cancel := context.WithCancel(context.Background())
	prev := listListeningPorts
	listListeningPorts = func(context.Context, *guestmux.Client) ([]int, error) {
		cancel() // the create arrives while the listeners are listed
		return []int{portOf(t, ln.Addr())}, nil
	}
	t.Cleanup(func() { listListeningPorts = prev })
	_, mc := guestWithMux(t)
	start := time.Now()
	if err := warmReadyPorts(yield, context.Background(), mc); err != nil {
		t.Fatalf("warmReadyPorts = %v, want nil", err)
	}
	if d := time.Since(start); d >= readyWarmYieldGrace {
		t.Fatalf("a warm-up that asked nothing held the create %v", d)
	}
	time.Sleep(50 * time.Millisecond)
	if n := accepts.Load(); n != 0 {
		t.Fatalf("the server was dialed %d times after the create arrived", n)
	}
}

// (d) A waiting create's extra wait is bounded by readyWarmInFlightCap (the default 1.25 s), however long a started body
// would take: then the fill fails, before the create's own fillWaitCap timer.
func TestAWaitingCreatesExtraWaitIsBoundedByTheCap(t *testing.T) {
	headers := make(chan struct{}, 1)
	listOnly(t, portOf(t, headersThenBody(t, -1, "never", headers, nil).Addr()))
	_, mc := guestWithMux(t)
	yield, cancel := context.WithCancel(context.Background())
	at := make(chan time.Time, 1)
	go func() { <-headers; at <- time.Now(); cancel() }()
	err := warmReadyPorts(yield, context.Background(), mc)
	d := time.Since(<-at)
	if err != errReadyWarmCut {
		t.Fatalf("warmReadyPorts = %v, want errReadyWarmCut", err)
	}
	if d < readyWarmInFlightCap-100*time.Millisecond || d > readyWarmInFlightCap+200*time.Millisecond {
		t.Fatalf("the waiting create waited %v, want about the cap (%v) and no more", d, readyWarmInFlightCap)
	}
	// The fill fails well before the waiter's own timer (fillWaitCap, started at the same yield): the waiter is woken by
	// the failure, after the clone's room is given back, not by its timer while the clone still holds that room.
	if d > fillWaitCap-150*time.Millisecond {
		t.Fatalf("the fill failed %v after the create arrived, too close to its fillWaitCap (%v)", d, fillWaitCap)
	}
}

// The in-flight cap stays below the waiter's own timer, which starts at the same yield.
func TestTheInFlightCapStaysBelowTheWaitersTimer(t *testing.T) {
	if readyWarmInFlightCap+readyWarmReturnSlack >= fillWaitCap {
		t.Fatalf("readyWarmInFlightCap %v (+%v) is not below fillWaitCap %v", readyWarmInFlightCap, readyWarmReturnSlack, fillWaitCap)
	}
}

// A started body that ends just before the give-way's grace runs out keeps a healthy clone: the agent check that
// follows is waited for, not cut by the grace and the clone destroyed as errReadyAgentStuck.
func TestABodyEndingJustBeforeTheGraceKeepsAHealthyClone(t *testing.T) {
	headers := make(chan struct{}, 1)
	listOnly(t, portOf(t, headersThenBody(t, readyWarmYieldGrace-20*time.Millisecond, "late", headers, nil).Addr()))
	g, mc := guestWithMux(t)
	g.DelayInfo(150 * time.Millisecond) // the agent answers, a little slowly
	yield, cancel := context.WithCancel(context.Background())
	go func() { <-headers; cancel() }()
	if err := warmReadyPorts(yield, context.Background(), mc); err != nil {
		t.Fatalf("warmReadyPorts = %v, want nil (the body ended within the grace, the agent answers)", err)
	}
}

// An agent check that follows a started body read past the warm-up's budget gets its whole readyPortCheckTimeout, even
// past the base hard deadline (extended by at most readyWarmInFlightCap).
func TestALateBodyStillGetsItsWholeAgentCheck(t *testing.T) {
	prev := readyPortWarmTimeout
	readyPortWarmTimeout = 200 * time.Millisecond // base hard deadline 2.2 s
	t.Cleanup(func() { readyPortWarmTimeout = prev })
	capFor(t, 2*time.Second)
	headers := make(chan struct{}, 1)
	// the body ends at about 1.8 s, past the budget; the agent check then takes 0.7 s, ending past 2.2 s
	listOnly(t, portOf(t, headersThenBody(t, 1750*time.Millisecond, "late", headers, nil).Addr()))
	g, mc := guestWithMux(t)
	g.DelayInfo(700 * time.Millisecond)
	start := time.Now()
	if err := warmReadyPorts(context.Background(), context.Background(), mc); err != nil {
		t.Fatalf("warmReadyPorts = %v, want nil (the agent answered within its own timeout)", err)
	}
	if d := time.Since(start); d < readyWarmHardDeadline() {
		t.Fatalf("the warm-up ended after %v, before the base hard deadline %v: the case did not run", d, readyWarmHardDeadline())
	}
}
