package fanout

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mux "github.com/blink-new/blinkvm/engine/mux/go"
	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/pool"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

func TestRefusal(t *testing.T) {
	cases := []struct {
		job  Job
		n    int
		want bool
	}{
		{Job{Max: 0}, 1, true},   // no allowance
		{Job{Max: 16}, 17, true}, // above the allowance
		{Job{Max: 16}, 16, false},
		{Job{Max: 16}, 1, false},
	}
	for _, c := range cases {
		if got := Refusal(c.job, c.n) != ""; got != c.want {
			t.Errorf("Refusal(max %d, n %d) refused=%v, want %v", c.job.Max, c.n, got, c.want)
		}
	}
}

type mockMux struct {
	path   string
	ln     net.Listener
	events chan string
	mu     sync.Mutex
	onOpen func(stream uint32, op string, args map[string]any, send func(t mux.Type, flags uint8, body any))
	ops    []string
	wg     sync.WaitGroup
}

func startMockMux(t *testing.T, onOpen func(stream uint32, op string, args map[string]any, send func(t mux.Type, flags uint8, body any))) *mockMux {
	t.Helper()
	// Short path to stay comfortably under macOS's 104-byte Unix socket limit.
	dir, err := os.MkdirTemp("", "fanout-mux-")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "v.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	m := &mockMux{path: path, ln: ln, events: make(chan string, 16), onOpen: onOpen}
	t.Cleanup(func() {
		_ = ln.Close()
		m.wg.Wait()
		_ = os.RemoveAll(dir)
	})
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			m.wg.Add(1)
			go func(c net.Conn) {
				defer m.wg.Done()
				defer c.Close()
				m.serve(c)
			}(c)
		}
	}()
	return m
}

func (m *mockMux) serve(c net.Conn) {
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "CONNECT ") {
		return
	}
	if _, err := io.WriteString(c, "OK 1\n"); err != nil {
		return
	}
	var wmu sync.Mutex
	writeFrame := func(stream uint32, typ mux.Type, flags uint8, body any) {
		var payload []byte
		switch v := body.(type) {
		case nil:
			if typ == mux.TypeOpen || typ == mux.TypeClose || typ == mux.TypeReset {
				payload = []byte("{}")
			}
		case []byte:
			payload = v
		default:
			payload, _ = json.Marshal(v)
		}
		wmu.Lock()
		_, _ = c.Write(mux.AppendFrame(nil, stream, typ, flags, payload))
		wmu.Unlock()
	}
	readOne := func() (mux.Frame, error) {
		var hdr [mux.HeaderSize]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return mux.Frame{}, err
		}
		n := uint32(hdr[8]) | uint32(hdr[9])<<8 | uint32(hdr[10])<<16 | uint32(hdr[11])<<24
		buf := make([]byte, mux.HeaderSize+n)
		copy(buf, hdr[:])
		if _, err := io.ReadFull(r, buf[mux.HeaderSize:]); err != nil {
			return mux.Frame{}, err
		}
		f, _, err := mux.Parse(buf)
		return f, err
	}
	// Stream 0 hello.
	f, err := readOne()
	if err != nil || f.Stream != 0 || f.Type != mux.TypeOpen {
		return
	}
	writeFrame(0, mux.TypeOpen, mux.FlagReply, map[string]any{"mux": 1, "role": "guest", "ops": mux.GuestOps})
	done := make(chan struct{})
	defer close(done)
	for {
		f, err := readOne()
		if err != nil {
			return
		}
		if f.Type != mux.TypeOpen || f.Flags&mux.FlagReply != 0 {
			continue
		}
		var req struct {
			Op   string         `json:"op"`
			Args map[string]any `json:"args"`
		}
		if json.Unmarshal(f.Payload, &req) != nil {
			continue
		}
		m.mu.Lock()
		m.ops = append(m.ops, req.Op)
		handler := m.onOpen
		m.mu.Unlock()
		stream := f.Stream
		send := func(typ mux.Type, flags uint8, body any) { writeFrame(stream, typ, flags, body) }
		if req.Op == "sys.events" {
			send(mux.TypeOpen, mux.FlagReply, map[string]any{})
			m.wg.Add(1)
			go func() {
				defer m.wg.Done()
				for {
					select {
					case ev := <-m.events:
						send(mux.TypeData, 0, []byte(ev+"\n"))
					case <-done:
						return
					}
				}
			}()
			continue
		}
		if handler != nil {
			m.wg.Add(1)
			go func() {
				defer m.wg.Done()
				handler(stream, req.Op, req.Args, send)
			}()
		}
	}
}

type fakeParent struct {
	vsock      string
	mu         sync.Mutex
	fanoutDirs []string
	forkDirs   []string
	plainDirs  []string
	resumed    int
}

func (p *fakeParent) makeLocal(dir string) (vm.Local, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return vm.Local{}, err
	}
	return vm.Local{Dir: dir, VCPUs: 2, MemMiB: 2048}, nil
}

func (p *fakeParent) Checkpoint(_ context.Context, dir string, _ bool) (vm.Local, error) {
	p.mu.Lock()
	p.plainDirs = append(p.plainDirs, dir)
	p.mu.Unlock()
	return p.makeLocal(dir)
}

func (p *fakeParent) CheckpointForFanout(_ context.Context, dir string) (vm.Local, error) {
	p.mu.Lock()
	p.fanoutDirs = append(p.fanoutDirs, dir)
	p.mu.Unlock()
	return p.makeLocal(dir)
}

func (p *fakeParent) CheckpointForFork(_ context.Context, dir string) (vm.Local, error) {
	p.mu.Lock()
	p.forkDirs = append(p.forkDirs, dir)
	p.mu.Unlock()
	return p.makeLocal(dir)
}

func (p *fakeParent) Resume(context.Context) error {
	p.mu.Lock()
	p.resumed++
	p.mu.Unlock()
	return nil
}

func (p *fakeParent) VsockPath() string { return p.vsock }

type fakeChild struct {
	vsock     string
	cgroup    string
	opened    atomic.Bool
	destroyed atomic.Bool
	onOpen    func()
	onDestroy func()
}

func (c *fakeChild) VsockPath() string { return c.vsock }
func (c *fakeChild) Open() error {
	c.opened.Store(true)
	if c.onOpen != nil {
		c.onOpen()
	}
	return nil
}
func (c *fakeChild) Destroy() error {
	if c.destroyed.CompareAndSwap(false, true) && c.onDestroy != nil {
		c.onDestroy()
	}
	return nil
}
func (c *fakeChild) MeterTarget() (string, int, string) { return c.cgroup, 0, "" }

type fakeHost struct {
	fn func(ctx context.Context, l vm.Local, job Job, id string, slot *netslot.Slot) (Child, error)
}

func (h fakeHost) Restore(ctx context.Context, l vm.Local, job Job, id string, slot *netslot.Slot) (Child, error) {
	return h.fn(ctx, l, job, id, slot)
}

type stubLender struct {
	mu       sync.Mutex
	slots    []*netslot.Slot
	lent     int
	children map[string]pool.ChildGuest
	err      error
}

func newStubLender(n int) *stubLender {
	// Index-only placeholder slots (Net() == nil), matching a jailed host's pool slots.
	slots := make([]*netslot.Slot, n)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	return &stubLender{slots: slots, children: map[string]pool.ChildGuest{}}
}

func (l *stubLender) Grant(_ context.Context, n int) ([]*netslot.Slot, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return nil, l.err
	}
	k := min(n, len(l.slots))
	out := append([]*netslot.Slot(nil), l.slots[:k]...)
	l.slots = l.slots[k:]
	l.lent += k
	return out, nil
}

func (l *stubLender) Child(id string, g pool.ChildGuest) {
	l.mu.Lock()
	l.children[id] = g
	l.mu.Unlock()
}

func (l *stubLender) ChildGone(id string) {
	l.mu.Lock()
	delete(l.children, id)
	l.mu.Unlock()
}

func (l *stubLender) Return(slots []*netslot.Slot) {
	l.mu.Lock()
	l.slots = append(l.slots, slots...)
	l.lent -= len(slots)
	l.mu.Unlock()
}

func (l *stubLender) lentCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lent
}

func waitCond(t *testing.T, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

// Issue 507: when sys.quiesce fails (for example freezing a later shard-stop cgroup fails or times out), the host
// immediately sends sys.thaw, refuses the fan-out, restores zero children, and returns every lent slot.
func TestQuiesceFailureThawsAndRefuses(t *testing.T) {
	var thawed atomic.Bool
	replyErr := make(chan string, 1)
	pmux := startMockMux(t, func(_ uint32, op string, args map[string]any, send func(mux.Type, uint8, any)) {
		switch op {
		case "sys.quiesce":
			send(mux.TypeReset, 0, map[string]string{"code": "io_error", "message": "cgroup /b did not freeze"})
		case "sys.thaw":
			thawed.Store(true)
			send(mux.TypeOpen, mux.FlagReply, map[string]any{})
			send(mux.TypeClose, 0, map[string]any{})
		case "fanout.reply":
			send(mux.TypeOpen, mux.FlagReply, map[string]any{})
			send(mux.TypeClose, 0, map[string]any{})
			if e, ok := args["error"].(map[string]any); ok {
				replyErr <- fmt.Sprint(e["message"])
			}
		}
	})
	var restored atomic.Int32
	svc := &Service{
		WorkRoot: t.TempDir(),
		Logf:     func(string, ...any) {},
		Host: fakeHost{fn: func(context.Context, vm.Local, Job, string, *netslot.Slot) (Child, error) {
			restored.Add(1)
			return nil, errors.New("should not restore")
		}},
	}
	parent := &fakeParent{vsock: pmux.path}
	lend := newStubLender(4)
	exited := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Watch(context.Background(), parent, Job{VMID: "vm1", Team: "1001", Max: 4}, lend, exited)
	}()
	pmux.events <- `{"type":"fanout","id":"f-1-1","n":2,"cwd":"/w"}`
	select {
	case msg := <-replyErr:
		if !strings.Contains(msg, "quiesce:") {
			t.Fatalf("reply error = %q, want quiesce failure", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for fanout.reply error")
	}
	if !thawed.Load() {
		t.Fatal("sys.thaw was not called after sys.quiesce failed")
	}
	if restored.Load() != 0 {
		t.Fatalf("restored %d children after failed quiesce, want 0", restored.Load())
	}
	waitCond(t, "lent slots returned", func() bool { return lend.lentCount() == 0 })
	close(exited)
	<-done
}

// Verifies closed-until-open ordering around sys.clone (including leaving the network closed if sys.clone fails),
// placeholder nil-Net slots on jailed hosts, job binding, ephemeral bare-metal checkpoints, and checkpoint cleanup
// when replaced by a second fan-out and when the watcher exits.
func TestChildClosedUntilSysCloneAndCheckpointLifecycle(t *testing.T) {
	var failClone atomic.Bool
	shardsDone := make(chan map[string]any, 4)
	pmux := startMockMux(t, func(_ uint32, op string, args map[string]any, send func(mux.Type, uint8, any)) {
		send(mux.TypeOpen, mux.FlagReply, map[string]any{})
		send(mux.TypeClose, 0, map[string]any{})
		if op == "fanout.shard" {
			shardsDone <- args
		}
	})
	var mu sync.Mutex
	var events []string
	var seenJobs []Job
	var children []*fakeChild
	cmux := startMockMux(t, func(_ uint32, op string, _ map[string]any, send func(mux.Type, uint8, any)) {
		mu.Lock()
		events = append(events, op)
		mu.Unlock()
		if op == "sys.clone" && failClone.Load() {
			send(mux.TypeReset, 0, map[string]string{"code": "internal", "message": "runner still alive"})
			return
		}
		send(mux.TypeOpen, mux.FlagReply, map[string]any{})
		send(mux.TypeClose, 0, map[string]any{})
	})
	svc := &Service{
		WorkRoot: t.TempDir(),
		Logf:     func(string, ...any) {},
		BeforeOpen: func(context.Context, int, *guestmux.Client) error {
			mu.Lock()
			events = append(events, "before-open")
			for _, ch := range children {
				if ch.opened.Load() {
					mu.Unlock()
					return errors.New("child network opened before BeforeOpen returned")
				}
			}
			mu.Unlock()
			return nil
		},
		Host: fakeHost{fn: func(_ context.Context, _ vm.Local, job Job, id string, _ *netslot.Slot) (Child, error) {
			ch := &fakeChild{
				vsock:  cmux.path,
				cgroup: "/sys/fs/cgroup/odr/d810000/" + id,
				onOpen: func() {
					mu.Lock()
					events = append(events, "open")
					mu.Unlock()
				},
			}
			mu.Lock()
			seenJobs = append(seenJobs, job)
			children = append(children, ch)
			mu.Unlock()
			return ch, nil
		}},
	}
	parent := &fakeParent{vsock: pmux.path}
	job := Job{VMID: "vm7", Team: "1001", Max: 4}
	lend := newStubLender(2)
	exited := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Watch(context.Background(), parent, job, lend, exited)
	}()

	// Run 1: succeeds and opens strictly after sys.clone and BeforeOpen.
	pmux.events <- `{"type":"fanout","id":"f-1-1","n":1,"cwd":"/w"}`
	<-shardsDone
	waitCond(t, "run 1 slots returned", func() bool { return lend.lentCount() == 0 })
	mu.Lock()
	gotOrder := strings.Join(events, ",")
	gotJob := seenJobs[0]
	firstChild := children[0]
	mu.Unlock()
	if gotOrder != "sys.clone,before-open,open,fanout.run" {
		t.Fatalf("child startup order = %q, want sys.clone,before-open,open,fanout.run", gotOrder)
	}
	if gotJob != job {
		t.Fatalf("Restore saw job %+v, want %+v", gotJob, job)
	}
	waitCond(t, "first child destroyed", firstChild.destroyed.Load)

	// Run 2: sys.clone fails -> Open is never called, child is destroyed, and Run 1's checkpoint directory is removed.
	failClone.Store(true)
	pmux.events <- `{"type":"fanout","id":"f-1-2","n":1,"cwd":"/w"}`
	<-shardsDone
	mu.Lock()
	secondChild := children[1]
	mu.Unlock()
	waitCond(t, "second child destroyed", secondChild.destroyed.Load)
	if secondChild.opened.Load() {
		t.Fatal("child network opened even though sys.clone failed")
	}
	parent.mu.Lock()
	fdirs := append([]string(nil), parent.fanoutDirs...)
	plainCount := len(parent.plainDirs)
	parent.mu.Unlock()
	if len(fdirs) != 2 || plainCount != 0 {
		t.Fatalf("fanoutDirs=%v plainCount=%d, want 2 ephemeral fan-out checkpoints and 0 plain checkpoints", fdirs, plainCount)
	}
	if _, err := os.Stat(fdirs[0]); !os.IsNotExist(err) {
		t.Fatalf("previous checkpoint %s was not removed after second fan-out (err=%v)", fdirs[0], err)
	}

	close(exited)
	<-done
	if _, err := os.Stat(fdirs[1]); !os.IsNotExist(err) {
		t.Fatalf("latest checkpoint %s was not removed when watcher exited (err=%v)", fdirs[1], err)
	}
}

// Verifies forged guest events naming foreign checkpoints, teams or VMs are refused immediately, and a cancel event on
// owner B's connection cannot touch owner A's active fan-out.
func TestForgedEventsRefusedAndCrossConnectionIsolated(t *testing.T) {
	refusals := make(chan string, 8)
	pmuxA := startMockMux(t, func(_ uint32, op string, args map[string]any, send func(mux.Type, uint8, any)) {
		send(mux.TypeOpen, mux.FlagReply, map[string]any{})
		send(mux.TypeClose, 0, map[string]any{})
		if op == "fanout.reply" {
			if e, ok := args["error"].(map[string]any); ok {
				refusals <- fmt.Sprint(e["code"])
			}
		}
	})
	pmuxB := startMockMux(t, func(_ uint32, _ string, _ map[string]any, send func(mux.Type, uint8, any)) {
		send(mux.TypeOpen, mux.FlagReply, map[string]any{})
		send(mux.TypeClose, 0, map[string]any{})
	})
	releaseChild := make(chan struct{})
	childRunning := make(chan struct{}, 1)
	cmuxA := startMockMux(t, func(_ uint32, op string, _ map[string]any, send func(mux.Type, uint8, any)) {
		send(mux.TypeOpen, mux.FlagReply, map[string]any{})
		if op == "fanout.run" {
			select {
			case childRunning <- struct{}{}:
			default:
			}
			<-releaseChild
		}
		send(mux.TypeClose, 0, map[string]any{})
	})
	var childA *fakeChild
	var mu sync.Mutex
	svc := &Service{
		WorkRoot: t.TempDir(),
		Logf:     func(string, ...any) {},
		Host: fakeHost{fn: func(_ context.Context, _ vm.Local, _ Job, _ string, _ *netslot.Slot) (Child, error) {
			ch := &fakeChild{vsock: cmuxA.path}
			mu.Lock()
			childA = ch
			mu.Unlock()
			return ch, nil
		}},
	}
	exitedA, exitedB := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		svc.Watch(context.Background(), &fakeParent{vsock: pmuxA.path}, Job{VMID: "vm-a", Team: "1001", Max: 4}, newStubLender(2), exitedA)
	}()
	go func() {
		defer wg.Done()
		svc.Watch(context.Background(), &fakeParent{vsock: pmuxB.path}, Job{VMID: "vm-b", Team: "1002", Max: 4}, newStubLender(2), exitedB)
	}()

	forged := []string{
		`{"type":"fanout","id":"f-1","n":2,"checkpoint":"/srv/jail/other/ckpt/x"}`,
		`{"type":"fanout","id":"f-2","n":2,"team":"1002"}`,
		`{"type":"fanout","id":"f-3","n":2,"vmId":"vm-b"}`,
		`{"type":"fanout","id":"f-4","n":2,"from":"vm-a2"}`,
		`{"type":"fanout","id":"../escape","n":2}`,
	}
	for _, ev := range forged {
		pmuxA.events <- ev
	}
	for range forged {
		select {
		case code := <-refusals:
			if code != "fanout_refused" {
				t.Fatalf("forged event got code %q, want fanout_refused", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for forged event refusal")
		}
	}

	// Start a legitimate fan-out on A, then try cancelling the exact same ID from B's connection.
	pmuxA.events <- `{"type":"fanout","id":"shared-id","n":1,"cwd":"/w"}`
	select {
	case <-childRunning:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for A's child to start")
	}
	pmuxB.events <- `{"type":"fanout.cancel","id":"shared-id"}`
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	destroyedByB := childA.destroyed.Load()
	mu.Unlock()
	if destroyedByB {
		t.Fatal("a cancel event on owner B's connection destroyed owner A's child")
	}

	// Exiting A (simulating a parent VMM kill) immediately destroys A's running child and finishes cleanly.
	close(exitedA)
	waitCond(t, "A's child destroyed on parent exit", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return childA.destroyed.Load()
	})
	close(releaseChild)
	close(exitedB)
	wg.Wait()
}

func TestValidateEventAllowlistAndSanitizedRefusalLog(t *testing.T) {
	check := func(line string) string {
		var raw map[string]json.RawMessage
		var r request
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		return validateEvent(raw, r)
	}
	if why := check(`{"type":"fanout","id":"ok-1","n":2,"timeoutMs":1000,"collect":["a"],"cwd":"/w"}`); why != "" {
		t.Fatalf("valid request refused: %s", why)
	}
	if why := check(`{"type":"fanout","id":"ok-2","n":2,"extra":"nope"}`); !strings.Contains(why, "unexpected fan-out request field") {
		t.Fatalf("unexpected field reason = %q", why)
	}
	longID := "bad\nid\r\t" + strings.Repeat("x", 80)
	formatted := formatReqID(longID)
	if strings.ContainsAny(formatted, "\n\r\t") || !strings.HasSuffix(formatted, "...") {
		t.Fatalf("formatReqID did not quote and truncate control characters: %q", formatted)
	}
}

func TestBackToBackFanoutAndRepeatedIDPreserveActiveCheckpoint(t *testing.T) {
	var sendEvent func(string)
	var secondSent atomic.Bool
	shardsDone := make(chan string, 4)
	refusals := make(chan string, 4)
	pmux := startMockMux(t, func(_ uint32, op string, args map[string]any, send func(mux.Type, uint8, any)) {
		send(mux.TypeOpen, mux.FlagReply, map[string]any{})
		send(mux.TypeClose, 0, map[string]any{})
		switch op {
		case "fanout.shard":
			if secondSent.CompareAndSwap(false, true) {
				// Emit the next fan-out with the exact same r.ID immediately upon receiving the final shard frame.
				sendEvent(`{"type":"fanout","id":"repeat-id","n":1,"cwd":"/w"}`)
			}
			shardsDone <- fmt.Sprint(args["id"])
		case "fanout.reply":
			if e, ok := args["error"].(map[string]any); ok {
				refusals <- fmt.Sprint(e["message"])
			}
		}
	})
	sendEvent = func(ev string) { pmux.events <- ev }
	cmux := startMockMux(t, func(_ uint32, _ string, _ map[string]any, send func(mux.Type, uint8, any)) {
		send(mux.TypeOpen, mux.FlagReply, map[string]any{})
		send(mux.TypeClose, 0, map[string]any{})
	})
	parent := &unjailedParent{vsock: pmux.path}
	svc := &Service{
		WorkRoot: t.TempDir(),
		Logf:     func(string, ...any) {},
		Host: fakeHost{fn: func(context.Context, vm.Local, Job, string, *netslot.Slot) (Child, error) {
			return &fakeChild{vsock: cmux.path}, nil
		}},
	}
	exited := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Watch(context.Background(), parent, Job{VMID: "vm9", Team: "1001", Max: 2}, newStubLender(1), exited)
	}()
	pmux.events <- `{"type":"fanout","id":"repeat-id","n":1,"cwd":"/w"}`
	for i := range 2 {
		select {
		case <-shardsDone:
		case msg := <-refusals:
			t.Fatalf("run %d unexpectedly refused: %s", i+1, msg)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for run %d", i+1)
		}
	}
	parent.mu.Lock()
	dirs := append([]string(nil), parent.dirs...)
	prevIntact := parent.prevIntactOnSecond
	parent.mu.Unlock()
	if len(dirs) != 2 || dirs[0] == dirs[1] {
		t.Fatalf("expected two distinct checkpoint dirs, got %v", dirs)
	}
	if !prevIntact {
		t.Fatal("previous checkpoint directory was deleted before the second checkpoint ran")
	}
	close(exited)
	<-done
}

type unjailedParent struct {
	vsock              string
	mu                 sync.Mutex
	dirs               []string
	prevIntactOnSecond bool
}

func (p *unjailedParent) Checkpoint(_ context.Context, dir string, _ bool) (vm.Local, error) {
	p.mu.Lock()
	if len(p.dirs) == 1 {
		_, err := os.Stat(filepath.Join(p.dirs[0], "mem"))
		p.prevIntactOnSecond = err == nil
	}
	p.dirs = append(p.dirs, dir)
	p.mu.Unlock()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return vm.Local{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, "mem"), []byte("x"), 0o600); err != nil {
		return vm.Local{}, err
	}
	return vm.Local{Dir: dir, VCPUs: 1, MemMiB: 128}, nil
}

func (p *unjailedParent) CheckpointForFork(ctx context.Context, dir string) (vm.Local, error) {
	return p.Checkpoint(ctx, dir, true)
}

func (p *unjailedParent) Resume(context.Context) error { return nil }
func (p *unjailedParent) VsockPath() string            { return p.vsock }

func TestQuiesceFailureLogsThawError(t *testing.T) {
	var logMu sync.Mutex
	var logs []string
	replyErr := make(chan string, 1)
	pmux := startMockMux(t, func(_ uint32, op string, args map[string]any, send func(mux.Type, uint8, any)) {
		switch op {
		case "sys.quiesce":
			send(mux.TypeReset, 0, map[string]string{"code": "io_error", "message": "freeze failed"})
		case "sys.thaw":
			send(mux.TypeReset, 0, map[string]string{"code": "io_error", "message": "thaw stuck"})
		case "fanout.reply":
			send(mux.TypeOpen, mux.FlagReply, map[string]any{})
			send(mux.TypeClose, 0, map[string]any{})
			if e, ok := args["error"].(map[string]any); ok {
				replyErr <- fmt.Sprint(e["message"])
			}
		}
	})
	svc := &Service{
		WorkRoot: t.TempDir(),
		Logf: func(format string, args ...any) {
			logMu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			logMu.Unlock()
		},
		Host: fakeHost{fn: func(context.Context, vm.Local, Job, string, *netslot.Slot) (Child, error) {
			return nil, errors.New("unexpected restore")
		}},
	}
	exited := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Watch(context.Background(), &fakeParent{vsock: pmux.path}, Job{VMID: "vm2", Team: "1001", Max: 2}, newStubLender(1), exited)
	}()
	pmux.events <- `{"type":"fanout","id":"f-thaw","n":1,"cwd":"/w"}`
	select {
	case <-replyErr:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for refusal")
	}
	close(exited)
	<-done
	logMu.Lock()
	joined := strings.Join(logs, "\n")
	logMu.Unlock()
	if !strings.Contains(joined, "thaw after failed quiesce") || !strings.Contains(joined, "thaw stuck") {
		t.Fatalf("expected logged thaw failure, got %q", joined)
	}
}

func TestFloodedInvalidEventsStaySerializedAndExitPromptly(t *testing.T) {
	var inFlight, maxInFlight atomic.Int32
	firstSeen := make(chan struct{}, 1)
	unblock := make(chan struct{})
	defer close(unblock)
	pmux := startMockMux(t, func(_ uint32, op string, _ map[string]any, _ func(mux.Type, uint8, any)) {
		if op != "fanout.reply" {
			return
		}
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		select {
		case firstSeen <- struct{}{}:
		default:
		}
		<-unblock
		inFlight.Add(-1)
	})
	svc := &Service{
		WorkRoot: t.TempDir(),
		Logf:     func(string, ...any) {},
		Host: fakeHost{fn: func(context.Context, vm.Local, Job, string, *netslot.Slot) (Child, error) {
			return nil, errors.New("unexpected restore")
		}},
	}
	exited := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Watch(context.Background(), &fakeParent{vsock: pmux.path}, Job{VMID: "vm-flood", Team: "1001", Max: 2}, newStubLender(1), exited)
	}()
	for i := range 32 {
		pmux.events <- fmt.Sprintf(`{"type":"fanout","id":"bad-%d","n":1,"extra":true}`, i)
	}
	select {
	case <-firstSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first refusal reply")
	}
	time.Sleep(50 * time.Millisecond)
	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("max concurrent refusal replies = %d, want 1", got)
	}
	close(exited)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Watch stalled exiting while refusal reply was unanswered")
	}
}
