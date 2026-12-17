package guestmux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mux "github.com/blink-new/blinkvm/engine/mux/go"
	"github.com/blink-new/blinkvm/host/internal/guestmux/fakeguest"
)

// The old connection's reader can still hold frames when the client resumes on a new connection (issue 496). These
// tests hand the reader a frame, resume the client under it, and only then let the reader deliver it.

func (rs *resettable) onFrame(t *testing.T, h func(gen int, f mux.Frame, handled bool)) {
	rs.m.frameHook.Store(&h)
	t.Cleanup(func() { rs.m.frameHook.Store(nil) })
}

// resumeUnder resets the connection from its own reader and waits until every stream has resumed on the new one. It
// reports nothing itself: the reader can wake here after its test has finished and closed the client, and a test whose
// streams did not resume fails on its own checks.
func (rs *resettable) resumeUnder(ctx context.Context, _ *testing.T) {
	rs.m.Reset()
	_, _ = rs.m.connected(ctx)
}

// inject writes a frame on the guest's end of the current connection, as if the guest had sent it.
func (rs *resettable) inject(t *testing.T, b []byte) {
	rs.mu.Lock()
	c := rs.g.Conn()
	rs.mu.Unlock()
	if _, err := c.Write(b); err != nil {
		t.Fatal(err)
	}
}

func TestAStaleDataFrameAfterAResumeIsNeitherRepeatedNorCounted(t *testing.T) {
	rs := newResettable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	want, err := exec.Command("seq", "1", "200000").Output()
	if err != nil {
		t.Skip("no seq")
	}
	var armed, fired atomic.Bool
	held := false // touched only by the first connection's reader
	rs.onFrame(t, func(gen int, f mux.Frame, handled bool) {
		if gen != 0 || f.Type != mux.TypeData || len(f.Payload) == 0 {
			return
		}
		if !handled && armed.CompareAndSwap(true, false) {
			held = true
			rs.resumeUnder(ctx, t)
		} else if handled && held {
			held = false
			fired.Store(true)
		}
	})
	st, err := rs.m.Open("exec", map[string]any{"cmd": []string{"seq", "1", "200000"}, "session": "s-stale-data"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	armedOnce, second := false, false
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("after %d bytes: %v", got.Len(), err)
		}
		got.Write(c.Data)
		if !armedOnce && got.Len() > 100_000 {
			armedOnce = true
			armed.Store(true)
		}
		// A second reset resumes from the received count: a stale frame counted would skip bytes here.
		if fired.Load() && !second && got.Len() > 600_000 {
			second = true
			rs.reset()
		}
	}
	if res, err := st.Result(ctx); err != nil || res["exitCode"] != float64(0) {
		t.Fatalf("result %v %v", res, err)
	}
	if !fired.Load() || !second || rs.m.Resets < 2 {
		t.Fatalf("stale frame delivered %v, second reset %v, %d resumed", fired.Load(), second, rs.m.Resets)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatalf("output: %d bytes, want %d; equal prefix %d", got.Len(), len(want), commonPrefix(got.Bytes(), want))
	}
	st.mu.Lock()
	total := st.resumeAt + st.recv
	st.mu.Unlock()
	if total != int64(len(want)) {
		t.Fatalf("resumed at %d plus %d received is %d, want %d", st.resumeAt, st.recv, total, len(want))
	}
}

func TestAStaleWindowCreditAfterAResumeAddsNoCreditAndTrimsNoInput(t *testing.T) {
	rs := newResettable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The process never reads its input, so the guest grants none of it back: the stream keeps all of it.
	st, err := rs.m.Open("exec", map[string]any{"cmd": "sleep 20", "session": "s-stale-win", "stdin": true}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = rs.m.Unary(context.Background(), "signal", map[string]any{"session": "s-stale-win", "signal": "SIGKILL"})
	}()
	if _, err := st.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	input := bytes.Repeat([]byte("w"), 200_000)
	if err := st.Write(ctx, input, false); err != nil {
		t.Fatal(err)
	}
	const credit = 7777
	type state struct{ window, sent, granted, kept, outSent int64 }
	after := make(chan state, 1)
	held := false
	rs.onFrame(t, func(gen int, f mux.Frame, handled bool) {
		if gen != 0 || f.Type != mux.TypeWindow || binary.LittleEndian.Uint32(f.Payload) != credit {
			return
		}
		if !handled {
			held = true
			rs.resumeUnder(ctx, t)
			// The resumed stream sends its whole input again before the stale credit lands, so a trim would show.
			for {
				st.mu.Lock()
				done := st.outSent == len(st.out)
				st.mu.Unlock()
				if done || ctx.Err() != nil {
					break
				}
				time.Sleep(time.Millisecond)
			}
			return
		}
		if held {
			st.mu.Lock()
			after <- state{st.window, st.sent, st.granted, int64(len(st.out)), int64(st.outSent)}
			st.mu.Unlock()
		}
	})
	rs.inject(t, mux.AppendFrame(nil, st.ID(), mux.TypeWindow, 0, binary.LittleEndian.AppendUint32(nil, credit)))
	var s state
	select {
	case s = <-after:
	case <-ctx.Done():
		t.Fatal("the stale credit never reached the stream")
	}
	if s.granted != 0 || s.window+s.sent != initialWindow {
		t.Fatalf("the stale credit counted: granted %d, window %d + sent %d, want granted 0 and %d", s.granted, s.window, s.sent, initialWindow)
	}
	if s.kept != int64(len(input)) || s.outSent != int64(len(input)) {
		t.Fatalf("the stale credit trimmed the input: %d kept, %d sent of it, want %d both", s.kept, s.outSent, len(input))
	}
}

func TestAStaleCloseAfterAResumeLeavesTheResumedStreamOpen(t *testing.T) {
	rs := newResettable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st, err := rs.m.Open("exec", map[string]any{"cmd": "sleep 20", "session": "s-stale-close"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	first := st.ID()
	handled := make(chan struct{})
	rs.onFrame(t, func(gen int, f mux.Frame, done bool) {
		if gen != 0 || f.Type != mux.TypeClose || f.Stream != first {
			return
		}
		if !done {
			rs.resumeUnder(ctx, t)
		} else {
			close(handled)
		}
	})
	rs.inject(t, mux.AppendFrame(nil, first, mux.TypeClose, 0, []byte(`{"exitCode":0}`)))
	select {
	case <-handled:
	case <-ctx.Done():
		t.Fatal("the stale close never reached the stream")
	}
	st.mu.Lock()
	closed, id := st.closed, st.id
	st.mu.Unlock()
	if closed || id == first {
		t.Fatalf("after a stale close: closed %v, stream %d (was %d)", closed, id, first)
	}
	short, stop := context.WithTimeout(ctx, 200*time.Millisecond)
	_, err = st.Next(short)
	stop()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the resumed stream is not open: %v", err)
	}
	// It still ends the way the process does.
	if _, err := rs.m.Unary(ctx, "signal", map[string]any{"session": "s-stale-close", "signal": "SIGKILL"}); err != nil {
		t.Fatal(err)
	}
	readAll(t, ctx, st)
	if res, err := st.Result(ctx); err != nil || res["signal"] != "SIGKILL" {
		t.Fatalf("result %v %v", res, err)
	}
}

// A connection-level reset the guest sent on an older connection, still in that connection's reader after the client
// moved on, leaves the new connection and its streams working.
func TestAStaleConnectionResetLeavesTheNewConnectionWorking(t *testing.T) {
	rs := newResettable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st, err := rs.m.Open("exec", map[string]any{"cmd": "sleep 20", "session": "s-stale-conn"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	handled := make(chan struct{})
	rs.onFrame(t, func(gen int, f mux.Frame, done bool) {
		if gen != 0 || f.Stream != 0 || f.Type != mux.TypeReset {
			return
		}
		if !done {
			rs.resumeUnder(ctx, t)
		} else {
			close(handled)
		}
	})
	rs.inject(t, mux.AppendFrame(nil, 0, mux.TypeReset, 0, []byte(`{"code":"shutdown","message":"the old connection"}`)))
	select {
	case <-handled:
	case <-rs.m.done:
	case <-ctx.Done():
		t.Fatal("the stale reset never reached the client")
	}
	if err := rs.m.Err(); err != nil {
		t.Fatalf("a stale connection reset ended the client: %v", err)
	}
	if _, err := rs.m.Unary(ctx, "fs.stat", map[string]any{"path": "/"}); err != nil {
		t.Fatalf("a call after the stale reset: %v", err)
	}
	short, stop := context.WithTimeout(ctx, 200*time.Millisecond)
	_, err = st.Next(short)
	stop()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the resumed stream is not open: %v", err)
	}
	if _, err := rs.m.Unary(ctx, "signal", map[string]any{"session": "s-stale-conn", "signal": "SIGKILL"}); err != nil {
		t.Fatal(err)
	}
	readAll(t, ctx, st)
	if res, err := st.Result(ctx); err != nil || res["signal"] != "SIGKILL" {
		t.Fatalf("result %v %v", res, err)
	}
}

// An exec sent again after a reset finds its session (session_exists) and is to attach instead; when a second reset
// resumes the stream before that reopen runs, the stream has its one attach on the newest connection and the reopen
// opens no other.
func TestAReopenAfterASecondResetOpensNoSecondAttach(t *testing.T) {
	rs := newResettable(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rs.g.DropNextReply()
	var first atomic.Bool
	rs.onFrame(t, func(gen int, f mux.Frame, handled bool) {
		// The exec ran but its reply was lost: on its first output, reset; the exec goes again and finds its session.
		if gen == 0 && f.Type == mux.TypeData && !handled && first.CompareAndSwap(false, true) {
			rs.resumeUnder(ctx, t)
		}
	})
	reopened := make(chan int, 1)
	var started atomic.Bool
	h := func(gen int, done bool) {
		if !done && started.CompareAndSwap(false, true) {
			rs.resumeUnder(ctx, t) // the second reset, before the reopen takes its locks
		} else if done {
			reopened <- gen
		}
	}
	rs.m.reopenHook.Store(&h)
	t.Cleanup(func() { rs.m.reopenHook.Store(nil) })
	st, err := rs.m.Open("exec", map[string]any{"cmd": "echo ran; sleep 20", "session": "s-reopen"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case gen := <-reopened:
		if gen != 1 {
			t.Fatalf("the reopen was for connection %d, want 1", gen)
		}
	case <-ctx.Done():
		t.Fatal("no reopen")
	}
	// A call answered after the reopen returned: the guest has read every open the reopen could have sent.
	if _, err := rs.m.Unary(ctx, "fs.stat", map[string]any{"path": "/"}); err != nil {
		t.Fatal(err)
	}
	rs.mu.Lock()
	attaches := rs.g.Opened("attach")
	rs.mu.Unlock()
	if attaches != 1 || rs.m.Resets != 2 {
		t.Fatalf("%d attaches opened on the guest after %d resets, want 1 after 2", attaches, rs.m.Resets)
	}
	if _, err := rs.m.Unary(ctx, "signal", map[string]any{"session": "s-reopen", "signal": "SIGKILL"}); err != nil {
		t.Fatal(err)
	}
	if out := readAll(t, ctx, st); string(out) != "ran\n" {
		t.Fatalf("output %q", out)
	}
	if res, err := st.Result(ctx); err != nil || res["signal"] != "SIGKILL" {
		t.Fatalf("result %v %v", res, err)
	}
}

// A process exits while the host has not yet read its last output and close, and the connection resets: the guest
// keeps the exited session until the host acknowledges that close, so the resumed stream still gets the output and
// the exit code. Once the host has them, the guest lets the session go.
func TestAnExitDuringAResetArrivesWithItsLastOutputAndExitCode(t *testing.T) {
	rs := newResettableWith(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var held atomic.Bool
	rs.onFrame(t, func(gen int, f mux.Frame, handled bool) {
		// The last output is in the old reader, and the guest has sent its FIN and close with the exit behind it,
		// unread. Reset then.
		if gen == 0 && f.Type == mux.TypeData && !handled && held.CompareAndSwap(false, true) {
			// The guest sends the close right after the output; give it the time it takes (an agent that forgets the
			// session as it queues the close has forgotten it by then).
			for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end) && rs.g.HasSession("s-exit"); {
				time.Sleep(time.Millisecond)
			}
			rs.resumeUnder(ctx, t)
		}
	})
	st, err := rs.m.Open("exec", map[string]any{"cmd": "sleep 0.1; echo tail-output", "session": "s-exit"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	if out := readAll(t, ctx, st); string(out) != "tail-output\n" {
		t.Fatalf("output %q", out)
	}
	res, err := st.Result(ctx)
	if err != nil || res["exitCode"] != float64(0) {
		t.Fatalf("result %v %v", res, err)
	}
	if !held.Load() || rs.m.Resets != 1 {
		t.Fatalf("output held %v, %d resets", held.Load(), rs.m.Resets)
	}
	// The host closed the stream after the exit: the guest keeps the session only for its linger window, for other
	// readers, and lets it go when the window ends.
	listed := func() []byte {
		list, err := rs.m.Open("session.list", nil, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		return readAll(t, ctx, list)
	}
	if rows := listed(); !bytes.Contains(rows, []byte("s-exit")) {
		t.Fatalf("the session went at the host's first read of its exit: %s", rows)
	}
	rs.g.EndLingerWindows()
	if rows := listed(); bytes.Contains(rows, []byte("s-exit")) {
		t.Fatalf("the session is still kept after its linger window: %s", rows)
	}
}

// A wake from disk after the process exited: every guest clock jumps forward by the stored time (30 s here, more than
// the 20 s the guest keeps an unread exit), with the keep ticks due at once, before the guest sees the reset and again
// on the new connection. The jump counts nothing, so the resumed attach still gets the last output and exit code.
func TestAWakeFromDiskAfterAnExitStillDeliversItsOutputAndExitCode(t *testing.T) {
	rs := newResettableWith(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rs.mu.Lock()
	rs.onRedial = func(g *fakeguest.Guest) {
		g.Tick(6) // the jump again, seen on the new connection before the host's re-attach
		for i := 1; i < 5; i++ {
			g.Tick(1)
		}
	}
	rs.mu.Unlock()
	var held atomic.Bool
	rs.onFrame(t, func(gen int, f mux.Frame, handled bool) {
		if gen == 0 && f.Type == mux.TypeData && !handled && held.CompareAndSwap(false, true) {
			for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end) && rs.g.HasSession("s-wake"); {
				time.Sleep(time.Millisecond)
			}
			// Four ticks of the live connection, then the jump, before the guest sees the reset.
			for i := 1; i < 5; i++ {
				rs.g.Tick(1)
			}
			rs.g.Tick(6)
			rs.resumeUnder(ctx, t)
		}
	})
	st, err := rs.m.Open("exec", map[string]any{"cmd": "sleep 0.1; echo tail-output", "session": "s-wake"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	if out := readAll(t, ctx, st); string(out) != "tail-output\n" {
		t.Fatalf("output %q", out)
	}
	if res, err := st.Result(ctx); err != nil || res["exitCode"] != float64(0) {
		t.Fatalf("result %v %v", res, err)
	}
	if !held.Load() || rs.m.Resets != 1 {
		t.Fatalf("output held %v, %d resets", held.Load(), rs.m.Resets)
	}
}

// A warm pause: the VM is paused in memory with no vsock reset, and at the resume every guest clock has moved forward
// by the whole pause (60 s here) while the host's connection still looks up. The unread exit is kept, and the host
// then reads its output and exit code on the same connection.
func TestAWarmPauseJumpKeepsAnUnreadExitOnTheSameConnection(t *testing.T) {
	rs := newResettableWith(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var held atomic.Bool
	kept := make(chan bool, 1)
	rs.onFrame(t, func(gen int, f mux.Frame, handled bool) {
		if gen == 0 && f.Type == mux.TypeData && !handled && held.CompareAndSwap(false, true) {
			// The output, FIN and close are sent and unread; the guest's keep timer runs on, then the clock jumps.
			for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end) && rs.g.HasSession("s-pause"); {
				time.Sleep(time.Millisecond)
			}
			for i := 1; i < 5; i++ {
				rs.g.Tick(1)
			}
			rs.g.Tick(12)
			kept <- rs.g.HasSession("s-pause")
		}
	})
	st, err := rs.m.Open("exec", map[string]any{"cmd": "sleep 0.1; echo tail-output", "session": "s-pause"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	if out := readAll(t, ctx, st); string(out) != "tail-output\n" {
		t.Fatalf("output %q", out)
	}
	if res, err := st.Result(ctx); err != nil || res["exitCode"] != float64(0) {
		t.Fatalf("result %v %v", res, err)
	}
	if !<-kept {
		t.Fatal("the warm pause's clock jump forgot the unread exit")
	}
	if rs.m.Resets != 0 {
		t.Fatalf("%d resets, want none", rs.m.Resets)
	}
}

// Two streams read one command: the exec stream and an attach. The exec stream acknowledges the exit; a reset comes
// before the attach's close is read. The guest keeps the session until every stream acknowledged its own close, so
// the resumed attach still gets the exit code.
func TestASecondReaderStillGetsTheExitAfterTheFirstAcknowledgedIt(t *testing.T) {
	rs := newResettableWith(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	first, err := rs.m.Open("exec", map[string]any{"cmd": "echo tail", "session": "s-two"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if out := readAll(t, ctx, first); string(out) != "tail\n" {
		t.Fatalf("first reader: output %q", out)
	}
	if err := first.wait(ctx, func() bool { return first.closed }); err != nil {
		t.Fatal(err)
	}
	firstID := first.ID()
	var held atomic.Bool
	rs.onFrame(t, func(gen int, f mux.Frame, handled bool) {
		// The second reader's close is in the old reader: the first reader acknowledges its own close now, then the
		// connection resets.
		if gen == 0 && f.Type == mux.TypeClose && f.Stream != firstID && !handled && held.CompareAndSwap(false, true) {
			if res, err := first.Result(ctx); err != nil || res["exitCode"] != float64(0) {
				t.Errorf("first reader: result %v %v", res, err)
			}
			// Give the guest the time to act on that acknowledgement (one that forgets the session at the first
			// acknowledgement has forgotten it by then).
			for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end) && rs.g.HasSession("s-two"); {
				time.Sleep(time.Millisecond)
			}
			rs.resumeUnder(ctx, t)
		}
	})
	second, err := rs.m.Open("attach", map[string]any{"session": "s-two", "offset": 0, "follow": true}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	if out := readAll(t, ctx, second); string(out) != "tail\n" {
		t.Fatalf("second reader: output %q", out)
	}
	if res, err := second.Result(ctx); err != nil || res["exitCode"] != float64(0) {
		t.Fatalf("second reader: result %v %v", res, err)
	}
	if !held.Load() || rs.m.Resets != 1 {
		t.Fatalf("close held %v, %d resets", held.Load(), rs.m.Resets)
	}
}

// An exec's reply is lost, the command runs and exits, and its kept session is forgotten (here the keep ticks run out)
// before the host is back. The host sends the same exec again: the guest remembers the name, refuses it with
// session_exists, and the attach that follows gets session_not_found. The command ran once.
func TestAnExecWhoseSessionWasForgottenBeforeItsReplyArrivedRunsOnce(t *testing.T) {
	rs := newResettableWith(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rs.g.DropNextReply()
	var held atomic.Bool
	rs.onFrame(t, func(gen int, f mux.Frame, handled bool) {
		if gen == 0 && f.Type == mux.TypeData && !handled && held.CompareAndSwap(false, true) {
			// The close with the exit follows the output; once it is out, five ticks of this connection forget the
			// session, as the host has not read it.
			for end := time.Now().Add(2 * time.Second); rs.g.HasSession("s-once") && time.Now().Before(end); {
				for i := 0; i < 5; i++ {
					rs.g.Tick(1)
				}
				time.Sleep(5 * time.Millisecond)
			}
			if rs.g.HasSession("s-once") {
				t.Errorf("the session was not forgotten")
			}
			rs.resumeUnder(ctx, t)
		}
	})
	st, err := rs.m.Open("exec", map[string]any{"cmd": "echo ran >> runs; echo done", "session": "s-once"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for err == nil {
		_, err = st.Next(ctx)
	}
	if !held.Load() {
		t.Fatal("the output was never held")
	}
	if !strings.Contains(err.Error(), "session_not_found") {
		t.Fatalf("the stream ended with %v, want session_not_found", err)
	}
	b, _ := os.ReadFile(filepath.Join(rs.root(), "runs"))
	if n := strings.Count(string(b), "ran\n"); n != 1 {
		t.Fatalf("the command ran %d times", n)
	}
}

// A watch that resumes on a new connection starts with nothing queued on the guest: its reader is told to list the
// tree again before the new watch's first event.
func TestAResumedWatchTellsItsReaderToListAgain(t *testing.T) {
	s := &Stream{op: "fs.watch", args: map[string]any{"path": "/w", "recursive": true}, changed: make(chan struct{})}
	if _, _, ok := s.resumeAs(9, 2); !ok {
		t.Fatal("the watch did not resume")
	}
	// Nothing is queued until the replacement watch is in place (its OPEN reply).
	if len(s.chunks) != 0 || !s.relist {
		t.Fatalf("before the reply: chunks %+v, owed %v", s.chunks, s.relist)
	}
}
