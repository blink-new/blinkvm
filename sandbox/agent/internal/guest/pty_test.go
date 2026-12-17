package guest

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// runPTY runs cmd on a terminal and returns its output and its exit message, failing if any output comes after the
// exit.
func runPTY(t *testing.T, ctx context.Context, srv *httptest.Server, cmd string) (string, map[string]any) {
	t.Helper()
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/pty?cmd=" + url.QueryEscape(cmd)
	ws, _, err := websocket.Dial(ctx, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	ws.SetReadLimit(4 << 20)
	var out strings.Builder
	var exit map[string]any
	for {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			if exit == nil {
				t.Fatalf("no exit message: %v (output %q)", err, out.String())
			}
			return out.String(), exit
		}
		if typ == websocket.MessageBinary {
			if exit != nil {
				t.Fatalf("output after the exit message: %q", data)
			}
			out.Write(data)
			continue
		}
		var m map[string]any
		if json.Unmarshal(data, &m) == nil && m["type"] == "exit" {
			exit = m
		}
	}
}

// The exit message goes out only after the terminal's last output: a client reads the whole output, then the exit.
// A slow client (each piece of output takes 20 ms to send) makes the process exit while its output is still going out.
func TestAPTYSendsAllItsOutputBeforeTheExit(t *testing.T) {
	slow := func() { time.Sleep(20 * time.Millisecond) }
	ptyOutputHook.Store(&slow)
	defer ptyOutputHook.Store(nil)
	srv := httptest.NewServer(NewServer())
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var want strings.Builder
	for i := 1; i <= 3000; i++ {
		want.WriteString(strconv.Itoa(i) + "\n")
	}
	for run := 0; run < 5; run++ {
		out, exit := runPTY(t, ctx, srv, "seq 1 3000")
		// The terminal turns each newline into CR LF (macOS's sometimes adds a CR more): compare the lines.
		out = strings.ReplaceAll(out, "\r", "")
		if out != want.String() {
			i := 0
			for i < len(out) && i < want.Len() && out[i] == want.String()[i] {
				i++
			}
			t.Fatalf("run %d: %d bytes before the exit, want %d; they differ at %d: %q", run, len(out), want.Len(), i, out[max(0, i-10):min(len(out), i+10)])
		}
		if exit["exitCode"] != float64(0) {
			t.Fatalf("run %d: exit %v", run, exit)
		}
	}
}

// A client slower than the quiet window (each piece of output takes 300 ms to send) still gets all of it before the
// exit: the quiet check never passes while a piece is being sent.
func TestAPTYWithAClientSlowerThanTheQuietWindowSendsAllItsOutputBeforeTheExit(t *testing.T) {
	slow := func() { time.Sleep(300 * time.Millisecond) }
	ptyOutputHook.Store(&slow)
	defer ptyOutputHook.Store(nil)
	srv := httptest.NewServer(NewServer())
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var want strings.Builder
	for i := 1; i <= 3000; i++ {
		want.WriteString(strconv.Itoa(i) + "\n")
	}
	for run := 0; run < 1; run++ {
		out, exit := runPTY(t, ctx, srv, "seq 1 3000")
		if out = strings.ReplaceAll(out, "\r", ""); out != want.String() {
			t.Fatalf("run %d: %d bytes before the exit, want %d", run, len(out), want.Len())
		}
		if exit["exitCode"] != float64(0) {
			t.Fatalf("run %d: exit %v", run, exit)
		}
	}
}

// A background process that keeps the terminal open after the command exits does not hold the exit back.
func TestAPTYExitIsNotHeldByABackgroundProcessKeepingTheTerminal(t *testing.T) {
	srv := httptest.NewServer(NewServer())
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	// The background sleep ignores the hangup the terminal sends when its session leader exits, so it keeps the
	// terminal open for 3 s.
	out, exit := runPTY(t, ctx, srv, "(trap '' HUP; exec sleep 3) & echo started")
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the exit took %v with a background process holding the terminal", took)
	}
	if !strings.Contains(out, "started") || exit["exitCode"] != float64(0) {
		t.Fatalf("output %q, exit %v", out, exit)
	}
}

// A client that stays connected but stops reading does not hold the terminal: once a write to it has waited its
// deadline, the stream ends, the command gets SIGHUP, and the handler and its terminal end.
func TestAPTYClientThatStopsReadingDoesNotHoldTheTerminal(t *testing.T) {
	s := NewServer()
	s.ptyWrite = 300 * time.Millisecond
	s.ptyKeep = time.Second // the shell outlives the stalled connection for a reconnect, then is hung up
	srv := httptest.NewServer(s)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/pty?cmd=" + url.QueryEscape("exec yes")
	ws, _, err := websocket.Dial(ctx, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	// The client reads nothing: the output fills every buffer, and the next write waits.
	deadline := time.Now().Add(10 * time.Second)
	for s.ptys.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the terminal is still held 10 s after its client stopped reading (write deadline %v)", s.ptyWrite)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
