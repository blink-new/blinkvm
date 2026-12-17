package guestmux

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux/fakeguest"
)

// resettable is a client on a fake guest whose connection the test can reset, as a checkpoint of a running VM does:
// the guest keeps its sessions and serves the next connection.
type resettable struct {
	m  *Client
	mu sync.Mutex
	g  *fakeguest.Guest
	// onRedial, when set, runs on each new connection's guest before the host's handshake.
	onRedial func(*fakeguest.Guest)
}

func newResettable(t *testing.T) *resettable { t.Helper(); return newResettableWith(t, false) }

// sockConn is the host's end of a connection with a socket's receive buffer: what the guest sends is taken at once,
// and the host reads it later, or never when it closes the connection first.
type sockConn struct {
	net.Conn
	mu   sync.Mutex
	cond *sync.Cond
	buf  bytes.Buffer
	err  error
}

func newSockConn(c net.Conn) *sockConn {
	s := &sockConn{Conn: c}
	s.cond = sync.NewCond(&s.mu)
	go func() {
		p := make([]byte, 64<<10)
		for {
			n, err := c.Read(p)
			s.mu.Lock()
			s.buf.Write(p[:n])
			if err != nil {
				s.err = err
			}
			s.cond.Broadcast()
			s.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return s
}

func (s *sockConn) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.buf.Len() == 0 && s.err == nil {
		s.cond.Wait()
	}
	if s.buf.Len() > 0 {
		return s.buf.Read(p)
	}
	return 0, s.err
}

// newResettableWith is newResettable whose host end buffers like a socket when sock is true.
func newResettableWith(t *testing.T, sock bool) *resettable {
	t.Helper()
	rs := &resettable{}
	host := func(c net.Conn) net.Conn {
		if sock {
			return newSockConn(c)
		}
		return c
	}
	a, b := net.Pipe()
	rs.g = fakeguest.Serve(b, t.TempDir())
	redial := func(context.Context) (net.Conn, *bufio.Reader, error) {
		a, b := net.Pipe()
		rs.mu.Lock()
		rs.g = rs.g.Reconnect(b)
		g, on := rs.g, rs.onRedial
		rs.mu.Unlock()
		if on != nil {
			on(g)
		}
		c := host(a)
		return c, bufio.NewReaderSize(c, 1<<20), nil
	}
	m, err := New(host(a), redial)
	if err != nil {
		t.Fatal(err)
	}
	rs.m = m
	t.Cleanup(func() { _ = m.Close() })
	return rs
}

// reset drops the connection from the guest's side, as the VMM does when it writes a snapshot.
func (rs *resettable) reset() {
	rs.mu.Lock()
	g := rs.g
	rs.mu.Unlock()
	_ = g.Conn().Close()
}

// freeze drops the connection on the guest's side only, as a snapshot of a running VM really does: the host's end
// stays open and says nothing.
func (rs *resettable) freeze() {
	rs.mu.Lock()
	g := rs.g
	rs.mu.Unlock()
	g.Freeze()
}

func (rs *resettable) root() string {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.g.Root
}

func TestAStreamingCommandCrossesAResetWithNoByteLostOrRepeatedAndKeepsRunning(t *testing.T) {
	rs := newResettable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	want, err := exec.Command("seq", "1", "200000").Output()
	if err != nil {
		t.Skip("no seq")
	}
	st, err := rs.m.Open("exec", map[string]any{"cmd": []string{"seq", "1", "200000"}, "session": "s-reset"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	resets := 0
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("after %d bytes: %v", got.Len(), err)
		}
		got.Write(c.Data)
		// Two resets while the output streams.
		if (resets == 0 && got.Len() > 100_000) || (resets == 1 && got.Len() > 600_000) {
			resets++
			rs.reset()
		}
	}
	res, err := st.Result(ctx)
	if err != nil || res["exitCode"] != float64(0) {
		t.Fatalf("result %v %v", res, err)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatalf("output: %d bytes, want %d; equal prefix %d", got.Len(), len(want), commonPrefix(got.Bytes(), want))
	}
	if resets != 2 || rs.m.Resets < 2 {
		t.Fatalf("%d resets made, %d resumed", resets, rs.m.Resets)
	}
}

// A snapshot of a running VM ends the guest's connection but leaves the host's end open: a command's output stops
// with nothing to say why. The host knows when it took the snapshot, and Reset resumes the stream from there.
func TestASilentResetStallsAReadOnlyStreamUntilResetResumesIt(t *testing.T) {
	rs := newResettable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	want, err := exec.Command("seq", "1", "200000").Output()
	if err != nil {
		t.Skip("no seq")
	}
	st, err := rs.m.Open("exec", map[string]any{"cmd": []string{"seq", "1", "200000"}, "session": "s-silent"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	stalled, healthy := false, false
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("after %d bytes: %v", got.Len(), err)
		}
		got.Write(c.Data)
		if !stalled && got.Len() > 100_000 {
			stalled = true
			rs.freeze()
			// The output stops, and nothing ends the stream: without Reset it would wait for ever.
			for {
				short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
				c, err := st.Next(short)
				stop()
				if errors.Is(err, context.DeadlineExceeded) {
					break
				}
				if err != nil {
					t.Fatalf("a silent reset ended the stream: %v", err)
				}
				got.Write(c.Data)
			}
			rs.m.Reset()
		}
		// A Reset on a healthy connection costs a reconnect and nothing else.
		if stalled && !healthy && got.Len() > 600_000 {
			healthy = true
			rs.m.Reset()
		}
	}
	if res, err := st.Result(ctx); err != nil || res["exitCode"] != float64(0) {
		t.Fatalf("result %v %v", res, err)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatalf("output: %d bytes, want %d; equal prefix %d", got.Len(), len(want), commonPrefix(got.Bytes(), want))
	}
	if !healthy || rs.m.Resets < 2 {
		t.Fatalf("healthy reset %v, %d resumed", healthy, rs.m.Resets)
	}
}

func commonPrefix(a, b []byte) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}

func TestALargeUploadCrossesAResetAndArrivesWhole(t *testing.T) {
	rs := newResettable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	data := make([]byte, 8<<20)
	for i := range data {
		data[i] = byte(i*31 + i>>11)
	}
	st, err := rs.m.Open("fs.write", map[string]any{"path": "/up/big.bin", "parents": true, "atomic": true}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(data); off += 256 << 10 {
		end := min(off+256<<10, len(data))
		if err := st.Write(ctx, data[off:end], end == len(data)); err != nil {
			t.Fatalf("write at %d: %v", off, err)
		}
		if off == 3<<20 {
			rs.reset()
		}
	}
	res, err := st.Result(ctx)
	if err != nil {
		t.Fatalf("result %v %v", res, err)
	}
	b, err := os.ReadFile(filepath.Join(rs.root(), "up", "big.bin"))
	if err != nil || sha256.Sum256(b) != sha256.Sum256(data) {
		t.Fatalf("the file after the reset: %d bytes, %v", len(b), err)
	}
}

func TestAReadCrossesAResetAndAPortConnectionEnds(t *testing.T) {
	rs := newResettable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	data := bytes.Repeat([]byte("0123456789abcdef"), 1<<18) // 4 MiB
	if err := os.WriteFile(filepath.Join(rs.root(), "r.bin"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := rs.m.Open("fs.read", map[string]any{"path": "/r.bin"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	reset := false
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got.Write(c.Data)
		if !reset && got.Len() > 1<<20 {
			reset = true
			rs.reset()
		}
	}
	if _, err := st.Result(ctx); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("read %d bytes across the reset, want %d", got.Len(), len(data))
	}

	// A port connection's TCP socket is gone with the connection: the stream ends, the client reconnects.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(10 * time.Second)
		}
	}()
	pc, err := rs.m.Open("port.connect", map[string]any{"port": l.Addr().(*net.TCPAddr).Port}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	rs.reset()
	if _, err := pc.Next(ctx); !errors.Is(err, ErrConnectionLost) {
		t.Fatalf("a port stream after the reset: %v", err)
	}
	// The client itself is connected again: a new call works.
	if _, err := rs.m.Unary(ctx, "fs.stat", map[string]any{"path": "/r.bin"}); err != nil {
		t.Fatalf("a call after the reset: %v", err)
	}
}

func readAll(t *testing.T, ctx context.Context, st *Stream) []byte {
	t.Helper()
	var b bytes.Buffer
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			return b.Bytes()
		}
		if err != nil {
			t.Fatalf("after %d bytes: %v", b.Len(), err)
		}
		b.Write(c.Data)
	}
}

func TestAnExecWhoseOpenOrReplyWasLostRunsOnceAcrossTheReset(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The open never reached the guest: the exec is sent again and runs.
	rs := newResettable(t)
	rs.g.DropNextOpen()
	st, _ := rs.m.Open("exec", map[string]any{"cmd": "echo lost-open", "session": "s-open"}, nil, false)
	time.Sleep(30 * time.Millisecond)
	rs.reset()
	if out := readAll(t, ctx, st); string(out) != "lost-open\n" {
		t.Fatalf("output %q", out)
	}
	if res, err := st.Result(ctx); err != nil || res["exitCode"] != float64(0) {
		t.Fatalf("result %v %v", res, err)
	}
	// The exec ran but its reply was lost: sent again, it finds its session (session_exists) and attaches from 0.
	rs2 := newResettable(t)
	rs2.g.DropNextReply()
	st2, _ := rs2.m.Open("exec", map[string]any{"cmd": "sleep 0.2; echo ran-once", "session": "s-reply"}, nil, false)
	time.Sleep(50 * time.Millisecond)
	rs2.reset()
	if out := readAll(t, ctx, st2); string(out) != "ran-once\n" {
		t.Fatalf("output %q", out)
	}
	if _, err := st2.Result(ctx); err != nil {
		t.Fatal(err)
	}
}

// Input is at least once, in order, across a reset: the process reads every byte the guest received before it, then
// the bytes the guest had not granted back again, then the rest. The repeat is one run, right after its first copy.
func TestInputInFlightAtAResetArrives(t *testing.T) {
	rs := newResettable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st, _ := rs.m.Open("exec", map[string]any{"cmd": "cat", "session": "s-in", "stdin": true}, nil, false)
	if _, err := st.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	first, second := bytes.Repeat([]byte("a"), 100_000), bytes.Repeat([]byte("b"), 100_000)
	if err := st.Write(ctx, first, false); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	ungranted := len(st.out) // what the guest had not granted back: all a replay may hold
	st.mu.Unlock()
	rs.reset()
	if err := st.Write(ctx, second, true); err != nil {
		t.Fatal(err)
	}
	out := readAll(t, ctx, st)
	input := append(append([]byte(nil), first...), second...)
	r, g, ok := replayedOnce(out, input)
	if !ok || r-g > ungranted {
		t.Fatalf("output is not the input with one replayed run of at most %d ungranted bytes: %d bytes, a %d, b %d, ends with the second part %v",
			ungranted, len(out), bytes.Count(out, []byte("a")), bytes.Count(out, []byte("b")), bytes.HasSuffix(out, second))
	}
}

// replayedOnce reports whether got is input[:r] followed by input[g:] for some g <= r: the input in order, with the
// run input[g:r] read a second time right after its first copy (no repeat when g == r).
func replayedOnce(got, input []byte) (r, g int, ok bool) {
	d := len(got) - len(input) // the replayed run's length
	if d < 0 {
		return 0, 0, false
	}
	prefix := commonPrefix(got, input)
	suffix := 0
	for suffix < len(got) && suffix < len(input) && got[len(got)-1-suffix] == input[len(input)-1-suffix] {
		suffix++
	}
	// got[:r] == input[:r] needs r <= prefix; got[r:] == input[r-d:] needs len(got)-r <= suffix.
	r = max(d, len(got)-suffix)
	if r > min(prefix, len(input)) {
		return 0, 0, false
	}
	return r, r - d, true
}

func TestARetriedRemoveIsDoneAndAnotherVMFailsTheStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rs := newResettable(t)
	_ = os.WriteFile(filepath.Join(rs.root(), "gone.txt"), []byte("x"), 0o644)
	rs.g.LoseNextClose()
	done := make(chan error, 1)
	go func() { _, err := rs.m.Unary(ctx, "fs.remove", map[string]any{"path": "/gone.txt"}); done <- err }()
	time.Sleep(50 * time.Millisecond)
	rs.reset()
	if err := <-done; err != nil {
		t.Fatalf("a remove retried after a reset: %v", err)
	}
	// A restore gives the guest a new generation: its sessions are not these streams', so they fail.
	st, _ := rs.m.Open("exec", map[string]any{"cmd": "sleep 5", "session": "s-gen"}, nil, false)
	if _, err := st.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	rs.mu.Lock()
	rs.g.Restore()
	rs.mu.Unlock()
	rs.reset()
	if _, err := st.Next(ctx); err == nil || !strings.Contains(err.Error(), "generation") {
		t.Fatalf("a stream after the VM changed: %v", err)
	}
}

func TestPastTheSpoolBudgetAnUploadKeepsNothingAndFailsOnAReset(t *testing.T) {
	old := spoolBudget
	spoolBudget = 1 << 20
	defer func() { spoolBudget = old }()
	rs := newResettable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st, _ := rs.m.Open("fs.write", map[string]any{"path": "/big", "atomic": true}, nil, false)
	chunk := bytes.Repeat([]byte("z"), 256<<10)
	var err error
	for i := 0; i < 12 && err == nil; i++ {
		if i == 8 {
			rs.reset()
		}
		err = st.Write(ctx, chunk, i == 11)
	}
	if err == nil {
		_, err = st.Result(ctx)
	}
	if !errors.Is(err, ErrConnectionLost) {
		t.Fatalf("an upload past the budget across a reset: %v", err)
	}
	spooled := rs.m.spooled.Load()
	st.Abort()
	if spooled > 1<<20 {
		t.Fatalf("%d bytes spooled past the budget", spooled)
	}
}

// Uploads that write while checkpoints reset the connection under them: the spool accounting must not take the
// client's lock in the opposite order from the reconnect, or every operation on the VM hangs.
func TestUploadsWritingThroughRepeatedResetsNeverDeadlock(t *testing.T) {
	rs := newResettable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stop := make(chan struct{})
	var resets sync.WaitGroup
	resets.Add(1)
	go func() {
		defer resets.Done()
		// 300 resets, then none: an upload restarts from its first byte on each, so they finish once the resets stop,
		// unless a lock cycle has stopped the client.
		for range 300 {
			select {
			case <-stop:
				return
			default:
			}
			rs.m.Reset()
			time.Sleep(300 * time.Microsecond)
		}
	}()
	chunk := bytes.Repeat([]byte("u"), 256)
	// Many streams and many small writes: the reconnect holds the client lock while it walks every stream, and each
	// write takes its stream's lock, so the two meet often.
	const uploads, chunks = 24, 2000
	errs := make(chan error, uploads)
	for u := 0; u < uploads; u++ {
		go func() {
			name := fmt.Sprintf("/up-%d", u)
			st, err := rs.m.Open("fs.write", map[string]any{"path": name, "atomic": true}, nil, false)
			if err != nil {
				errs <- err
				return
			}
			for i := 0; i < chunks && err == nil; i++ {
				err = st.Write(ctx, chunk, i == chunks-1)
			}
			if err == nil {
				_, err = st.Result(ctx)
			}
			errs <- err
		}()
	}
	for u := 0; u < uploads; u++ {
		if err := <-errs; err != nil {
			close(stop)
			t.Fatalf("an upload through resets: %v", err)
		}
	}
	close(stop)
	resets.Wait()
	if rs.m.Resets < 10 {
		t.Fatalf("only %d resets resumed: the uploads did not cross enough of them", rs.m.Resets)
	}
	for u := 0; u < uploads; u++ {
		b, err := os.ReadFile(filepath.Join(rs.root(), fmt.Sprintf("up-%d", u)))
		if err != nil || len(b) != chunks*len(chunk) {
			t.Fatalf("upload %d: %d bytes, %v", u, len(b), err)
		}
	}
	if n := rs.m.spooled.Load(); n != 0 {
		t.Fatalf("%d bytes still counted against the spool budget", n)
	}
}

// An upload the guest refuses gives back its share of the spool budget, as every other end does.
func TestARefusedUploadGivesBackItsSpool(t *testing.T) {
	rs := newResettable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := rs.m.Open("fs.write", map[string]any{"path": "/no/such/dir/file", "atomic": true}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("r"), 64<<10)
	for i := 0; i < 4; i++ {
		_ = st.Write(ctx, chunk, i == 3)
	}
	if _, err := st.Result(ctx); err == nil {
		t.Fatal("an upload to a missing directory succeeded")
	}
	if n := rs.m.spooled.Load(); n != 0 {
		t.Fatalf("a refused upload keeps %d bytes counted", n)
	}
	// Aborting it afterwards changes nothing.
	st.Abort()
	if n := rs.m.spooled.Load(); n != 0 {
		t.Fatalf("after Abort: %d bytes counted", n)
	}
}

func TestTheInputPromiseAcceptsOnlyOneReplayRightAfterItsFirstCopy(t *testing.T) {
	in := []byte("aaaabbbb")
	for _, c := range []struct {
		got string
		ok  bool
	}{
		{"aaaabbbb", true},
		{"aaaaaabbbb", true},   // "aa" read again right after its first copy
		{"aaaabbabbbb", true},  // "abb" read again
		{"aaaaaaaabbbb", true}, // all of "aaaa" again
		{"aaaabbbbaaaa", false},
		{"aaabbbb", false},    // a byte lost
		{"aaaabbbbb", true},   // the last "b" again
		{"aaaabbabbb", false}, // "ab" again, but not right after its first copy
		{"abaaaabbbb", false},
	} {
		if _, _, ok := replayedOnce([]byte(c.got), in); ok != c.ok {
			t.Errorf("%q: %v, want %v", c.got, ok, c.ok)
		}
	}
}
