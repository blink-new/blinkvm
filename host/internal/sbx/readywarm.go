package sbx

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
)

// readyPortWarmTimeout bounds warming a team ready clone's servers (warmReadyPorts) before their requests are out. It
// holds a refill slot and the clone's room meanwhile, and a create that waits for this fill falls back to a fresh
// restore after fillWaitCap, so it stays short: a dev server's first answer usually comes inside it.
var readyPortWarmTimeout = 2 * time.Second

// readyPortCheckTimeout bounds the agent round trip that follows a warm-up that ran out of time (agentStillAnswers).
var readyPortCheckTimeout = time.Second

// readyWarmYieldGrace is how long a warm-up that gave way to a waiting create, with no answer in flight, has to end on
// its own: a warm-up not yet asked of a server (listing, dialing, writing its request) ends at once. Only a write to the
// guest that does not return, or an agent that does not answer, holds it past this, and then the clone's mux is closed
// so the fill ends well inside the create's wait (fillWaitCap).
var readyWarmYieldGrace = 250 * time.Millisecond

// readyWarmInFlightCap bounds how long, after a warm-up gives way to a waiting create or reaches readyPortWarmTimeout,
// an answer the server has already started (status line and headers read) may still take to end its body. The host
// never hands over or stocks a clone whose started warm-up answer is still in flight: the server is mid-work that must
// not run across the pause and into a user's session. agent-browser-v1's ab-warm-start sends its headers at once and
// ends its body only after its warm tab is destroyed: usually 0.35-0.65 s, at worst ~2.4 s (its 1.3 s budget, the
// destroy wait and the log clears), and a body past this cap fails the fill rather than being handed over.
// A body still open at the cap fails the fill (errReadyWarmCut): the clone is destroyed and a waiting create takes the
// fill-failure path, so it waits for the warm's remainder, at most this. It stays below fillWaitCap, whose timer starts
// at the same yield: the waiter is woken by the fill's own failure (after the clone's room is given back), not by its
// timer while the clone still holds that room. An answer not yet started is cut at once, as before: a server that
// accepts but never answers (a database, a raw TCP service waiting for its client) keeps its ready pool, and a dev
// server that renders before its headers (Vite) has no state to carry across the pause.
var readyWarmInFlightCap = 1250 * time.Millisecond

// readyWarmReturnSlack is how long warmReadyPorts allows its work to return after a bound it waits on (a started
// body's cap, the agent check) before it closes the clone's mux.
const readyWarmReturnSlack = 100 * time.Millisecond

// readyPortWarmMaxPorts bounds the servers one fill warms.
const readyPortWarmMaxPorts = 8

// readyPortWarmMaxBytes bounds everything one warm-up reads from a server, head and body together.
const readyPortWarmMaxBytes = 1 << 20

// errReadyAgentStuck fails a fill whose guest agent stopped answering after a warm-up ran out of time: the clone is
// destroyed rather than stocked.
var errReadyAgentStuck = errors.New("ready clone's guest agent did not answer after warming its servers")

// errReadyWarmCut fails a fill whose started warm-up answer (headers read) had not ended at readyWarmInFlightCap: the
// clone is destroyed rather than stocked or handed over with its server mid-work.
var errReadyWarmCut = errors.New("ready clone's warm-up answer was still in flight at its cap")

// listListeningPorts reads the guest's listening TCP ports (warmReadyPorts); tests replace it.
var listListeningPorts = func(ctx context.Context, mc *guestmux.Client) ([]int, error) {
	out, err := execOutput(ctx, mc, []string{"/bin/sh", "-c", "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null"}, 1<<20)
	if err != nil {
		return nil, err
	}
	return parseListening(out), nil
}

// warmRun is one fill's warm-up state shared with warmReadyPorts' watch: started answers in flight (headers read,
// bodies not yet ended), whether any started answer was read past the start of its warm-up's give-way, and when the
// agent check began (unix ns, 0 before it).
type warmRun struct {
	inFlight   atomic.Int32
	waitedBody atomic.Bool
	checkAt    atomic.Int64
}

// watchDeadline is when warmReadyPorts gives up on its work and closes the clone's mux, read afresh at each wake-up:
//   - always within readyWarmHardDeadline of began, extended (at most by readyWarmInFlightCap) so an agent check that
//     follows a started body read past the warm-up's budget still gets its whole readyPortCheckTimeout;
//   - after a give-way (yieldedAt set): readyWarmYieldGrace, or the started body's cap while one is in flight, or the
//     whole agent check once a started body was waited for.
func (w *warmRun) watchDeadline(began, yieldedAt time.Time) time.Time {
	var checkEnd time.Time
	if at := w.checkAt.Load(); at != 0 {
		checkEnd = time.Unix(0, at).Add(readyPortCheckTimeout + readyWarmReturnSlack)
	}
	hard := began.Add(readyWarmHardDeadline())
	if w.waitedBody.Load() && checkEnd.After(hard) {
		hard = checkEnd
	}
	if max := began.Add(readyWarmHardDeadline() + readyWarmInFlightCap); hard.After(max) {
		hard = max
	}
	if yieldedAt.IsZero() {
		return hard
	}
	d := yieldedAt.Add(readyWarmYieldGrace)
	if w.inFlight.Load() > 0 {
		if c := yieldedAt.Add(readyWarmInFlightCap + readyWarmReturnSlack); c.After(d) {
			d = c
		}
	}
	if w.waitedBody.Load() && checkEnd.After(d) {
		d = checkEnd
	}
	if d.After(hard) {
		d = hard
	}
	return d
}

// warmReadyPorts asks every server listening in a team ready clone (on a port from 1024 up) for "/" once, through the
// port.connect path a preview takes, and drops the answer. The clone is then paused with that first answer's work done:
// the dev server's first transform, and the pages it touched resident. A create's first preview does not pay for it.
// The clone is no sandbox yet, so nothing counts it: no idle clock, meter, grant or usage record sees the request.
// A server whose answer has not started (no headers yet) is let go at readyPortWarmTimeout, or at once when yield ends
// (a create waits on this fill). An answer already started is read to its end, for at most readyWarmInFlightCap after
// that; one still open then fails the fill (errReadyWarmCut). A warm-up that fails only ends; one cut short is followed by an agent round trip (within
// fill), and a clone whose agent no longer answers is not stocked (errReadyAgentStuck).
func warmReadyPorts(yield, fill context.Context, mc *guestmux.Client) error {
	if yield.Err() != nil {
		return nil // given way before it began: nothing was asked of the guest
	}
	// Writes to the guest have no deadline of their own: a warm-up and its check that outlast their watch deadline
	// (watchDeadline) close the clone's mux (unblocking any write), and the clone is not stocked.
	w := &warmRun{}
	done := make(chan error, 1)
	go func() { done <- warmReadyPortsWithin(yield, fill, mc, w) }()
	began := time.Now()
	var yieldedAt time.Time
	yielded := yield.Done()
	for {
		// A create waits on this fill (or the fill ends): with no started answer in flight the work ends on its own within
		// readyWarmYieldGrace; a started answer is waited for up to readyWarmInFlightCap (then the fill fails), and the
		// agent check after it gets its whole readyPortCheckTimeout, unless a write to the guest or the agent holds it.
		timer := time.NewTimer(time.Until(w.watchDeadline(began, yieldedAt)))
		select {
		case err := <-done:
			timer.Stop()
			return err
		case <-yielded:
			timer.Stop()
			yieldedAt, yielded = time.Now(), nil
			continue
		case <-timer.C:
		}
		if time.Now().Before(w.watchDeadline(began, yieldedAt)) {
			continue // a body started, ended or the agent check began meanwhile: the deadline moved
		}
		break
	}
	// Closing the mux unblocks any write and fails what is left of the work at once; the clone is not stocked.
	_ = mc.Close()
	select {
	case <-done:
	case <-time.After(100 * time.Millisecond):
	}
	return errReadyAgentStuck
}

// readyWarmHardDeadline bounds a warm-up and its agent check together, writes to the guest included; watchDeadline
// extends it, by at most readyWarmInFlightCap, only for an agent check that follows a started body read past the budget.
func readyWarmHardDeadline() time.Duration {
	return readyPortWarmTimeout + readyPortCheckTimeout + time.Second
}

// warmReadyPortsWithin is warmReadyPorts' work: the warm-ups, then the agent check when they were cut short.
func warmReadyPortsWithin(yield, fill context.Context, mc *guestmux.Client, w *warmRun) error {
	// start bounds a warm-up until its server starts answering (dial, request, status line and headers): it ends with
	// yield or at readyPortWarmTimeout. answer bounds the rest of a started answer: readyWarmInFlightCap after start
	// ends, and never past the hard deadline (less a grace for this fill to end on its own before the mux is closed).
	start, cancelStart := context.WithTimeout(yield, readyPortWarmTimeout)
	defer cancelStart()
	hardCtx, cancelHard := context.WithTimeout(fill, readyWarmHardDeadline()-readyWarmYieldGrace)
	defer cancelHard()
	answer, cancelAnswer := withGraceAfter(hardCtx, start, readyWarmInFlightCap)
	defer cancelAnswer()
	var cut atomic.Bool
	ports, err := listListeningPorts(start, mc)
	if err == nil {
		var wg sync.WaitGroup
		for _, port := range ports {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if warmPort(start, answer, mc, port, w) {
					cut.Store(true)
				}
			}()
		}
		wg.Wait()
	}
	if fill.Err() != nil {
		return nil
	}
	if cut.Load() {
		return errReadyWarmCut
	}
	if start.Err() == nil {
		return nil
	}
	w.checkAt.Store(time.Now().UnixNano())
	if !agentStillAnswers(fill, mc) {
		return errReadyAgentStuck
	}
	return nil
}

// withGraceAfter is parent, also ended grace after trigger ends.
func withGraceAfter(parent, trigger context.Context, grace time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(trigger, func() {
		t := time.NewTimer(grace)
		defer t.Stop()
		select {
		case <-t.C:
			cancel()
		case <-ctx.Done():
		}
	})
	return ctx, func() {
		stop()
		cancel()
	}
}

// agentStillAnswers asks the guest agent for its info within readyPortCheckTimeout.
func agentStillAnswers(ctx context.Context, mc *guestmux.Client) bool {
	cctx, cancel := context.WithTimeout(ctx, readyPortCheckTimeout)
	defer cancel()
	st, err := mc.OpenContext(cctx, "sys.info", map[string]any{}, nil, false)
	if err != nil {
		return false
	}
	defer st.Abort()
	_, err = st.Result(cctx)
	return err == nil
}

// parseListening reads /proc/net/tcp and tcp6: the local ports (1024 and up) of sockets in LISTEN (st 0A), each once,
// in order, at most readyPortWarmMaxPorts.
func parseListening(b []byte) []int {
	seen := map[int]bool{}
	var ports []int
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		i := strings.LastIndexByte(f[1], ':')
		if i < 0 {
			continue
		}
		v, err := strconv.ParseUint(f[1][i+1:], 16, 16)
		if err != nil || v < 1024 || seen[int(v)] {
			continue
		}
		seen[int(v)] = true
		ports = append(ports, int(v))
	}
	sort.Ints(ports)
	if len(ports) > readyPortWarmMaxPorts {
		ports = ports[:readyPortWarmMaxPorts]
	}
	return ports
}

// warmedBytes counts what warm-ups read, for tests.
var warmedBytes atomic.Int64

// warmPort sends one "GET /" to a port in the guest and reads its answer, as a preview's first request would, reading
// at most readyPortWarmMaxBytes in all (head included) before it closes the connection. Until the server has started
// its answer (status line and headers read) it ends with start, as a cut warm-up always has; from then on the answer is
// in flight (counted in w) and its body has until answer ends. It reports whether answer ended with a started body still
// open (cut), not a server that never started, answered, closed or failed.
func warmPort(start, answer context.Context, mc *guestmux.Client, port int, w *warmRun) (cut bool) {
	conn, err := dialPort(start, answer, mc, port)
	if err != nil {
		return false
	}
	defer conn.Close()
	stopAnswer := context.AfterFunc(answer, func() { _ = conn.Close() })
	defer stopAnswer()
	stopStart := context.AfterFunc(start, func() { _ = conn.Close() })
	req := "GET / HTTP/1.1\r\nHost: 127.0.0.1:" + strconv.Itoa(port) +
		"\r\nUser-Agent: blinkvm-ready-warm\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	lr := &warmCountReader{r: io.LimitReader(conn, readyPortWarmMaxBytes)}
	defer func() { warmedBytes.Add(lr.n) }()
	if _, err := io.WriteString(conn, req); err != nil {
		stopStart()
		return false
	}
	res, err := http.ReadResponse(bufio.NewReader(lr), nil)
	if !stopStart() || err != nil {
		return false // cut before the server started its answer (the connection is closed), or no answer
	}
	w.inFlight.Add(1)
	defer w.inFlight.Add(-1)
	stopWaited := context.AfterFunc(start, func() { w.waitedBody.Store(true) })
	defer stopWaited()
	_, err = io.Copy(io.Discard, res.Body)
	return err != nil && answer.Err() != nil
}

type warmCountReader struct {
	r io.Reader
	n int64
}

func (c *warmCountReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// execOutput runs a command in the guest to its end and returns its standard output (at most max bytes).
func execOutput(ctx context.Context, mc *guestmux.Client, argv []string, max int) ([]byte, error) {
	st, err := mc.OpenContext(ctx, "exec", map[string]any{"cmd": argv, "session": newSessionID()}, nil, false)
	if err != nil {
		return nil, err
	}
	defer st.Abort()
	if _, err := st.Reply(ctx); err != nil {
		return nil, err
	}
	var out []byte
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if !c.Stderr && len(out) < max {
			out = append(out, c.Data...)
		}
	}
	if _, err := st.Result(ctx); err != nil {
		return nil, err
	}
	return out, nil
}
