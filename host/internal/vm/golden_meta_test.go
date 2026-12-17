package vm

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

func TestWaitGoldenReadyCapturesE2bMeta(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "v.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var pings atomic.Int32
	var handlers sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			handlers.Add(1)
			go func(conn net.Conn) {
				defer handlers.Done()
				defer conn.Close()
				r := bufio.NewReader(conn)
				line, err := r.ReadString('\n')
				if err != nil || !strings.HasPrefix(line, "CONNECT ") {
					return
				}
				_, _ = conn.Write([]byte("OK 1\n"))
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				n := pings.Add(1)
				ev := protocol.Event{Kind: "pong", Ready: false}
				if n >= 2 {
					ev.Ready = true
					ev.E2bMeta = &protocol.E2bMeta{
						User:         "user",
						Home:         "/home/user",
						Workdir:      "/home/user",
						HasStartHook: true,
						StartReady:   true,
						HasEnvHelper: true,
					}
				}
				_ = json.NewEncoder(conn).Encode(ev)
			}(c)
		}
	}()

	timings := map[string]time.Duration{}
	meta, err := waitGoldenReady(context.Background(), sock, nil, time.Now(), 2*time.Second, "/tmp/console.log", timings)
	_ = ln.Close()
	<-done
	handlers.Wait()
	if err != nil {
		t.Fatalf("waitGoldenReady returned error: %v", err)
	}
	if meta == nil {
		t.Fatal("expected E2bMeta from ready pong, got nil")
	}
	if meta.User != "user" || meta.Home != "/home/user" || meta.Workdir != "/home/user" ||
		!meta.HasStartHook || !meta.StartReady || !meta.HasEnvHelper {
		t.Fatalf("unexpected E2bMeta: %+v", meta)
	}
	if _, ok := timings["agent_up"]; !ok {
		t.Fatal("expected agent_up timing to be recorded")
	}
}

func TestWaitGoldenReadyReturnsNilE2bMetaWhenAbsent(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "v.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		line, err := r.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "CONNECT ") {
			return
		}
		_, _ = c.Write([]byte("OK 1\n"))
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
		_ = json.NewEncoder(c).Encode(protocol.Event{Kind: "pong", Ready: true})
	}()

	meta, err := waitGoldenReady(context.Background(), sock, nil, time.Now(), 2*time.Second, "/tmp/console.log", map[string]time.Duration{})
	_ = ln.Close()
	<-done
	if err != nil {
		t.Fatalf("waitGoldenReady returned error: %v", err)
	}
	if meta != nil {
		t.Fatalf("expected nil E2bMeta for non-E2B golden, got %+v", meta)
	}
}
