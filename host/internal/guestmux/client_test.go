package guestmux

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	mux "github.com/blink-new/blinkvm/engine/mux/go"
)

// fakeGuest serves a few operations the way the data-plane agent does, honouring the host's windows.
type fakeGuest struct {
	c  net.Conn
	r  *bufio.Reader
	mu sync.Mutex
	// windows are what the guest may still send on each stream; owed is input taken and not yet granted back.
	windows      map[uint32]int64
	windowFrames map[uint32]int
	inputs       map[uint32]chan []byte
	resets       chan string
	pings        chan []byte
}

func newPair(t *testing.T) (*Client, *fakeGuest) {
	t.Helper()
	a, b := net.Pipe()
	g := &fakeGuest{c: b, r: bufio.NewReader(b), windows: map[uint32]int64{}, windowFrames: map[uint32]int{},
		inputs: map[uint32]chan []byte{}, resets: make(chan string, 8), pings: make(chan []byte, 1)}
	go g.serve()
	m, err := New(a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m, g
}

func (g *fakeGuest) read() (mux.Frame, error) {
	var h [mux.HeaderSize]byte
	if _, err := io.ReadFull(g.r, h[:]); err != nil {
		return mux.Frame{}, err
	}
	buf := make([]byte, mux.HeaderSize+int(binary.LittleEndian.Uint32(h[8:12])))
	copy(buf, h[:])
	if _, err := io.ReadFull(g.r, buf[mux.HeaderSize:]); err != nil {
		return mux.Frame{}, err
	}
	f, _, err := mux.Parse(buf)
	f.Payload = append([]byte(nil), f.Payload...)
	return f, err
}

func (g *fakeGuest) send(b []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, _ = g.c.Write(b)
}

// sendData sends p on a stream within the host's window, waiting for grants.
func (g *fakeGuest) sendData(id uint32, p []byte, flags uint8) {
	for len(p) > 0 {
		g.mu.Lock()
		n := min(g.windows[id], int64(len(p)), 64<<10)
		if n > 0 {
			g.windows[id] -= n
		}
		g.mu.Unlock()
		if n <= 0 {
			time.Sleep(time.Millisecond)
			continue
		}
		f := uint8(0)
		if int64(len(p)) == n {
			f = flags
		}
		g.send(mux.AppendFrame(nil, id, mux.TypeData, f, p[:n]))
		p = p[n:]
	}
}

func (g *fakeGuest) serve() {
	// net.Pipe has no buffer: read the host's hello before answering it.
	if f, err := g.read(); err != nil || f.Type != mux.TypeOpen {
		return
	}
	g.send(mux.AppendFrame(nil, 0, mux.TypeOpen, 0, []byte(`{"mux":1,"role":"guest"}`)))
	for {
		f, err := g.read()
		if err != nil {
			return
		}
		switch f.Type {
		case mux.TypeOpen:
			var o struct {
				Op   string         `json:"op"`
				Args map[string]any `json:"args"`
			}
			_ = json.Unmarshal(f.Payload, &o)
			g.mu.Lock()
			g.windows[f.Stream] = initialWindow
			in := make(chan []byte, 1024)
			g.inputs[f.Stream] = in
			g.mu.Unlock()
			go g.op(f.Stream, o.Op, o.Args, in)
		case mux.TypeData:
			g.mu.Lock()
			in := g.inputs[f.Stream]
			g.mu.Unlock()
			if in != nil {
				in <- f.Payload
				if f.Flags&mux.FlagFIN != 0 {
					close(in)
				}
			}
		case mux.TypeWindow:
			g.mu.Lock()
			g.windows[f.Stream] += int64(binary.LittleEndian.Uint32(f.Payload))
			g.windowFrames[f.Stream]++
			g.mu.Unlock()
		case mux.TypeReset:
			var e Error
			_ = json.Unmarshal(f.Payload, &e)
			g.resets <- e.Code
		case mux.TypePing:
			if f.Flags&mux.FlagACK != 0 {
				g.pings <- f.Payload
			}
		}
	}
}

func (g *fakeGuest) op(id uint32, op string, args map[string]any, in chan []byte) {
	switch op {
	case "fs.stat":
		g.send(mux.AppendFrame(nil, id, mux.TypeClose, 0, []byte(`{"name":"a","type":"file","size":3}`)))
	case "fs.remove":
		g.send(mux.AppendFrame(nil, id, mux.TypeReset, 0, []byte(`{"code":"not_found","message":"no such file","errno":2}`)))
	case "echo":
		// Streaming: every input byte back, with a STDERR flag on odd frames, then the total.
		g.send(mux.AppendFrame(nil, id, mux.TypeOpen, mux.FlagReply, []byte(`{"session":"s1","pid":7}`)))
		total, n := 0, 0
		for p := range in {
			total += len(p)
			flags := uint8(0)
			if n%2 == 1 {
				flags = mux.FlagStderr
			}
			n++
			g.sendData(id, p, flags)
			// Grant the input back once it is passed on.
			g.send(mux.AppendFrame(nil, id, mux.TypeWindow, 0, binary.LittleEndian.AppendUint32(nil, uint32(len(p)))))
		}
		g.send(mux.AppendFrame(nil, id, mux.TypeData, mux.FlagFIN, nil))
		g.send(mux.AppendFrame(nil, id, mux.TypeClose, 0, []byte(`{"exitCode":0,"bytes":`+itoa(total)+`}`)))
	case "hang":
		g.send(mux.AppendFrame(nil, id, mux.TypeOpen, mux.FlagReply, []byte(`{}`)))
	case "ping":
		g.send(mux.AppendFrame(nil, 0, mux.TypePing, 0, []byte("12345678")))
	case "oneshot":
		g.send(mux.AppendFrame(nil, id, mux.TypeOpen, mux.FlagReply, []byte(`{"size":4096}`)))
		g.send(mux.AppendFrame(nil, id, mux.TypeData, mux.FlagFIN, bytes.Repeat([]byte("a"), 4096)))
		g.send(mux.AppendFrame(nil, id, mux.TypeClose, 0, []byte(`{}`)))
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestUnaryResultAndResetError(t *testing.T) {
	m, _ := newPair(t)
	ctx := context.Background()
	res, err := m.Unary(ctx, "fs.stat", map[string]any{"path": "/a"})
	if err != nil || res["size"] != float64(3) {
		t.Fatalf("fs.stat = %v, %v", res, err)
	}
	_, err = m.Unary(ctx, "fs.remove", map[string]any{"path": "/nope"})
	var e *Error
	if !errors.As(err, &e) || e.Code != "not_found" || e.Status() != 404 || e.Errno != 2 {
		t.Fatalf("fs.remove error = %#v", err)
	}
}

// Three MiB each way: more than either side's initial window, so it completes only if both sides grant credit.
func TestStreamingMovesMoreThanTheWindowBothWays(t *testing.T) {
	m, _ := newPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s, err := m.Open("echo", nil, []byte("hi"), false)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := s.Reply(ctx)
	if err != nil || reply["pid"] != float64(7) {
		t.Fatalf("reply = %v, %v", reply, err)
	}
	in := bytes.Repeat([]byte("0123456789abcdef"), 3<<16)
	go func() {
		if err := s.Write(ctx, in, true); err != nil {
			t.Error(err)
		}
	}()
	var out bytes.Buffer
	stderr := 0
	for {
		c, err := s.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if c.Stderr {
			stderr++
		}
		out.Write(c.Data)
	}
	if out.Len() != len(in)+2 || !bytes.Equal(out.Bytes()[2:], in) {
		t.Fatalf("echoed %d bytes, want %d", out.Len(), len(in)+2)
	}
	if stderr == 0 {
		t.Error("no STDERR frames reported")
	}
	res, err := s.Result(ctx)
	if err != nil || res["bytes"] != float64(len(in)+2) {
		t.Fatalf("result = %v, %v", res, err)
	}
	if n := len(m.streams); n != 0 {
		t.Errorf("%d streams left open", n)
	}
}

func TestAbortResetsAnOpenStreamAndALostConnectionEndsTheRest(t *testing.T) {
	m, g := newPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, _ := m.Open("hang", nil, nil, false)
	if _, err := s.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	s.Abort()
	select {
	case code := <-g.resets:
		if code != "cancelled" {
			t.Fatalf("reset %q, want cancelled", code)
		}
	case <-ctx.Done():
		t.Fatal("no reset reached the guest")
	}
	s2, _ := m.Open("hang", nil, nil, false)
	if _, err := s2.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	_ = g.c.Close()
	if _, err := s2.Next(ctx); !errors.Is(err, ErrConnectionLost) {
		t.Fatalf("after the connection ended: %v", err)
	}
	if _, err := m.Open("fs.stat", nil, nil, false); err == nil {
		t.Fatal("open on a lost connection succeeded")
	}
}

func TestTheGuestsPingIsAnswered(t *testing.T) {
	m, g := newPair(t)
	_, _ = m.Open("ping", nil, nil, false)
	select {
	case p := <-g.pings:
		if string(p) != "12345678" {
			t.Fatalf("ack payload %q", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no ping ack")
	}
}

func TestNextSkipsWindowGrantAfterFIN(t *testing.T) {
	m, g := newPair(t)
	ctx := context.Background()
	st, err := m.Open("oneshot", map[string]any{"path": "/a"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reply(ctx); err != nil {
		t.Fatal(err)
	}
	c, err := st.Next(ctx)
	if err != nil || len(c.Data) != 4096 {
		t.Fatalf("chunk: len=%d err=%v", len(c.Data), err)
	}
	if _, err := st.Next(ctx); err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}
	if _, err := st.Result(ctx); err != nil {
		t.Fatal(err)
	}
	// Do a subsequent unary call so any pending client writes flush to fakeGuest before we inspect windowFrames.
	if _, err := m.Unary(ctx, "fs.stat", map[string]any{"path": "/a"}); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	wf := g.windowFrames[st.id]
	g.mu.Unlock()
	if wf != 0 {
		t.Fatalf("sent %d WINDOW frames after FlagFIN, want 0", wf)
	}
}

func BenchmarkOpenUnary(b *testing.B) {
	a, gconn := net.Pipe()
	g := &fakeGuest{c: gconn, r: bufio.NewReader(gconn), windows: map[uint32]int64{}, windowFrames: map[uint32]int{},
		inputs: map[uint32]chan []byte{}, resets: make(chan string, 8), pings: make(chan []byte, 1)}
	go g.serve()
	m, err := New(a)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = m.Close() })
	ctx := context.Background()
	args := map[string]any{"path": "/work/app/src/index.ts", "follow": true}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := m.Unary(ctx, "fs.stat", args); err != nil {
			b.Fatal(err)
		}
	}
}
