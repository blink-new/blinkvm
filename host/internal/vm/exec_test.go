package vm

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// fakeAgent answers the VMM's vsock handshake and the guest agent's exec requests on each connection of its own, as
// the agent does. A command "sleep <ms> <word>" answers <word> after <ms> milliseconds, on the connection it came on.
func fakeAgent(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "v.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(line, "CONNECT ") {
					return
				}
				_, _ = c.Write([]byte("OK 1\n"))
				dec := json.NewDecoder(r)
				for {
					var req protocol.Request
					if dec.Decode(&req) != nil {
						return
					}
					f := strings.Fields(req.Commands[0])
					ms, _ := strconv.Atoi(f[1])
					time.Sleep(time.Duration(ms) * time.Millisecond)
					// A reply to a connection the host closed is lost, as on a real vsock.
					_ = json.NewEncoder(c).Encode(protocol.Event{Kind: "exit", Detail: f[2]})
				}
			}()
		}
	}()
	return path
}

func agentInstance(t *testing.T) *Instance {
	t.Helper()
	in := &Instance{vsock: fakeAgent(t)}
	if err := in.Reconnect(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.conn.Close() })
	return in
}

// Issue 331: a command longer than the old 30 s cap returns its output, and a timed-out command's late reply never
// answers the next call.
func TestExecWaitsForItsTimeoutAndALateReplyNeverAnswersTheNextCall(t *testing.T) {
	in := agentInstance(t)

	// A command that outlasts a short timeout fails with ErrExecTimeout...
	if _, err := in.ExecTimeout("sleep 400 late", 100*time.Millisecond); !errors.Is(err, ErrExecTimeout) {
		t.Fatalf("a command past its timeout: %v", err)
	}
	// ...and its reply, which arrives while the next call waits, is not that call's answer.
	time.Sleep(50 * time.Millisecond)
	ev, err := in.ExecTimeout("sleep 500 next", 2*time.Second)
	if err != nil || ev.Detail != "next" {
		t.Fatalf("the call after a timeout got %q, %v", ev.Detail, err)
	}
	// A command longer than a fixed cap returns its output within the default timeout.
	ev, err = in.Exec("sleep 1200 long")
	if err != nil || ev.Detail != "long" {
		t.Fatalf("a long command got %q, %v", ev.Detail, err)
	}
}

// Execs never wait on one another: one that runs while another holds the open connection gets a connection of its
// own. And the caller's cancellation ends the wait, leaving the open connection usable.
func TestConcurrentExecsDoNotWaitAndCancellationEndsTheWait(t *testing.T) {
	in := agentInstance(t)
	slow := make(chan string, 1)
	go func() {
		ev, err := in.ExecTimeout("sleep 800 slow", 5*time.Second)
		if err != nil {
			slow <- err.Error()
			return
		}
		slow <- ev.Detail
	}()
	time.Sleep(50 * time.Millisecond)
	t0 := time.Now()
	ev, err := in.ExecTimeout("sleep 0 quick", 5*time.Second)
	if err != nil || ev.Detail != "quick" {
		t.Fatalf("an exec beside a running one got %q, %v", ev.Detail, err)
	}
	if d := time.Since(t0); d > 400*time.Millisecond {
		t.Fatalf("an exec beside a running one waited %v", d)
	}
	if got := <-slow; got != "slow" {
		t.Fatalf("the running exec got %q", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	t0 = time.Now()
	if _, err := in.ExecContext(ctx, "sleep 1000 cancelled", time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled exec: %v", err)
	}
	if d := time.Since(t0); d > 600*time.Millisecond {
		t.Fatalf("cancellation took %v", d)
	}
	if ev, err := in.ExecTimeout("sleep 0 after", 5*time.Second); err != nil || ev.Detail != "after" {
		t.Fatalf("the exec after a cancelled one got %q, %v", ev.Detail, err)
	}
}
