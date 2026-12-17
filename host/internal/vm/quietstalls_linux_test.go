//go:build linux

package vm

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// fakeAgentSocket is a VMM's vsock socket with a guest agent behind it: it answers the CONNECT handshake, records each
// request's op, and answers each one, or none if silent.
func fakeAgentSocket(t *testing.T, silent bool) (string, chan string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "vsock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "v.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	ops := make(chan string, 8)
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
				line, err := r.ReadBytes('\n')
				if err != nil {
					return
				}
				var req protocol.Request
				_ = json.Unmarshal(line, &req)
				ops <- req.Op
				if silent {
					time.Sleep(2 * time.Second)
					return
				}
				_ = json.NewEncoder(c).Encode(protocol.Event{Kind: "quiet"})
			}()
		}
	}()
	return sock, ops
}

// Before a pause the host asks the guest agent to hold its stall warning (issue 576), on a connection of its own; an
// agent that does not answer delays the pause by 300 ms at most, and a VM without an agent is not asked.
func TestAPauseAsksTheAgentToQuietStalls(t *testing.T) {
	prev := HoldStallsOnPause
	HoldStallsOnPause = true // as on an arm64 host
	defer func() { HoldStallsOnPause = prev }()
	sock, ops := fakeAgentSocket(t, false)
	in := &Instance{vsock: sock}
	in.quietStalls(context.Background())
	select {
	case op := <-ops:
		if op != "quiet-stalls" {
			t.Fatalf("asked %q", op)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the agent was not asked")
	}
	if in.QuietTook() <= 0 {
		t.Fatal("the request's time was not recorded")
	}
	// Off (an x86-64 host's default): no request.
	HoldStallsOnPause = false
	in.quietStalls(context.Background())
	select {
	case op := <-ops:
		t.Fatalf("asked %q with the hold off", op)
	case <-time.After(200 * time.Millisecond):
	}
	HoldStallsOnPause = true

	silentSock, silentOps := fakeAgentSocket(t, true)
	in = &Instance{vsock: silentSock}
	t0 := time.Now()
	in.quietStalls(context.Background())
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("a silent agent held the pause back %s", d)
	}
	<-silentOps

	in = &Instance{vsock: sock, noAgent: true}
	in.quietStalls(context.Background())
	select {
	case op := <-ops:
		t.Fatalf("a VM without an agent was asked %q", op)
	case <-time.After(200 * time.Millisecond):
	}
}
