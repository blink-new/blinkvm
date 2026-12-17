// Package fanout is the host's half of fan-out inside a job (engine/mux/SPEC.md section 5.6, architecture section
// 4.9). It watches a job VM's guest agent for a step's request, checks the job's allowance, borrows slots and capacity
// from the pool (pool.Lender: the manager's own accounting), checkpoints the VM through the engine, restores children
// with their network closed, gives each its shard identity, opens its network, runs its shard, and copies each shard's
// output, files and result back to the waiting step. A full host lends fewer slots: the shards run in waves.
package fanout

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/pool"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// DefaultMax is the deployment's default allowance: how many shards one fan-out may ask for.
const DefaultMax = 16

// Parent is the job VM: the engine's instance, loaded checkpointable.
type Parent interface {
	Checkpoint(ctx context.Context, dir string, keepRunning bool) (vm.Local, error)
	CheckpointForFork(ctx context.Context, dir string) (vm.Local, error)
	// Resume restarts the VM's vCPUs: a checkpoint that fails while the VM is paused leaves it paused.
	Resume(ctx context.Context) error
	VsockPath() string
}

// Child is one restored fan-out child, its network closed until Open.
type Child interface {
	VsockPath() string
	Open() error
	pool.ChildGuest
}

// Host restores a child from a checkpoint into a slot the pool lent, bound to the requesting parent job.
type Host interface {
	Restore(ctx context.Context, l vm.Local, job Job, id string, slot *netslot.Slot) (Child, error)
}

// fanoutCheckpointer is implemented by vm.Instance so bare-metal fan-out checkpoints stay ephemeral inside a parent
// jail's ckpt/ directory and are wiped with the parent instead of promoted to the domain's kept checkpoint directory.
type fanoutCheckpointer interface {
	CheckpointForFanout(ctx context.Context, dir string) (vm.Local, error)
}

// Job is the job VM being watched.
type Job struct {
	VMID string
	Team string
	// Max is the job's allowance (the deployment's setting, overridden per team).
	Max int
}

// Service runs fan-outs for the job VMs it watches.
type Service struct {
	Host     Host
	WorkRoot string
	// Nested selects the engine's checkpoint for children on a nested host (vm.CheckpointForFork: the parent's pages
	// are mapped into each child up front); bare metal uses the plain checkpoint, where faults are cheap.
	Nested bool
	Logf   func(format string, args ...any)
	// BeforeOpen, when set, runs on each shard after its sys.clone and before its network opens; an error ends the
	// shard with its network never opened (fanoutcheck inspects the shard's processes here).
	BeforeOpen func(ctx context.Context, shard int, agent *guestmux.Client) error
	seq        atomic.Uint64
}

func (s *Service) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
		return
	}
	log.Printf("fanout: "+format, args...)
}

// request is a step's fan-out, from the `fanout` event.
type request struct {
	ID        string   `json:"id"`
	N         int      `json:"n"`
	TimeoutMs int64    `json:"timeoutMs"`
	Collect   []string `json:"collect"`
	Cwd       string   `json:"cwd"`
}

// conn holds the job VM's one agent connection; a checkpoint on a stock VMM ends it and the watcher dials again.
type conn struct {
	mu sync.Mutex
	m  *guestmux.Client
	up chan struct{}
}

func (c *conn) set(m *guestmux.Client) {
	c.mu.Lock()
	c.m = m
	close(c.up)
	c.up = make(chan struct{})
	c.mu.Unlock()
}

// client returns a live connection, waiting up to the context for the watcher's next one.
func (c *conn) client(ctx context.Context) (*guestmux.Client, error) {
	for {
		c.mu.Lock()
		m, up := c.m, c.up
		c.mu.Unlock()
		if m != nil && m.Err() == nil {
			return m, nil
		}
		select {
		case <-up:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func dial(ctx context.Context, uds string, limit time.Duration) (*guestmux.Client, error) {
	deadline := time.Now().Add(limit)
	for {
		dctx, cancel := context.WithTimeout(ctx, time.Second)
		m, err := guestmux.Dial(dctx, uds)
		cancel()
		if err == nil {
			return m, nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return nil, err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Watch serves fan-outs for one job VM until ctx ends or the VM exits.
func (s *Service) Watch(ctx context.Context, p Parent, job Job, l pool.Lender, exited <-chan struct{}) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-exited:
			cancel()
		case <-ctx.Done():
		}
	}()
	c := &conn{up: make(chan struct{})}
	// The engine's next checkpoint is a diff against the last one, so the last checkpoint stays until the VM ends.
	// Wait for active fan-out runs (and their shard destroys) before removing the last checkpoint handle.
	last := &lastCheckpoint{}
	defer last.drop()
	var runWG sync.WaitGroup
	defer runWG.Wait()
	type refusal struct {
		id, why string
	}
	refusals := make(chan refusal, 16)
	runWG.Add(1)
	go func() {
		defer runWG.Done()
		for {
			select {
			case ref, ok := <-refusals:
				if !ok {
					return
				}
				s.refuse(ctx, c, job.VMID, ref.id, ref.why)
			case <-ctx.Done():
				return
			}
		}
	}()
	defer close(refusals)
	enqueueRefusal := func(id, why string) {
		select {
		case refusals <- refusal{id: id, why: why}:
		default:
		}
	}
	runs := map[string]context.CancelFunc{}
	var runsMu sync.Mutex
	for ctx.Err() == nil {
		m, err := dial(ctx, p.VsockPath(), time.Minute)
		if err != nil {
			continue
		}
		c.set(m)
		ev, err := m.Open("sys.events", nil, nil, false)
		if err == nil {
			_, err = ev.Reply(ctx)
		}
		if err != nil {
			_ = m.Close()
			time.Sleep(100 * time.Millisecond)
			continue
		}
		var buf []byte
		for {
			ch, err := ev.Next(ctx)
			if err != nil {
				break
			}
			buf = append(buf, ch.Data...)
			for {
				i := bytes.IndexByte(buf, '\n')
				if i < 0 {
					break
				}
				line := buf[:i]
				buf = buf[i+1:]
				var e struct {
					Type string `json:"type"`
					ID   string `json:"id"`
				}
				if json.Unmarshal(line, &e) != nil {
					continue
				}
				switch e.Type {
				case "fanout":
					var raw map[string]json.RawMessage
					var r request
					if json.Unmarshal(line, &raw) != nil || json.Unmarshal(line, &r) != nil {
						continue
					}
					if why := validateEvent(raw, r); why != "" {
						enqueueRefusal(r.ID, why)
						continue
					}
					rctx, rcancel := context.WithCancel(ctx)
					runsMu.Lock()
					busy := len(runs) > 0
					if !busy {
						runs[r.ID] = rcancel
					}
					runsMu.Unlock()
					if busy {
						rcancel()
						enqueueRefusal(r.ID, "another fan-out is already running for this VM")
						continue
					}
					runWG.Add(1)
					go func(r request) {
						defer runWG.Done()
						var clearOnce sync.Once
						clearRun := func() {
							clearOnce.Do(func() {
								runsMu.Lock()
								delete(runs, r.ID)
								runsMu.Unlock()
							})
						}
						defer clearRun()
						s.run(ctx, rctx, c, p, job, l, last, r, clearRun)
						rcancel()
					}(r)
				case "fanout.cancel":
					runsMu.Lock()
					if f := runs[e.ID]; f != nil {
						s.logf("%s: %s cancelled by the step", job.VMID, e.ID)
						f()
					}
					runsMu.Unlock()
				}
			}
		}
		_ = m.Close()
	}
}

// Refusal is the reason a job may not fan out n ways, or "".
func Refusal(job Job, n int) string {
	switch {
	case job.Max <= 0:
		return "this job may not fan out"
	case n > job.Max:
		return fmt.Sprintf("%d shards asked; this job may fan out at most %d ways", n, job.Max)
	}
	return ""
}

func unary(ctx context.Context, c *conn, op string, args any) (map[string]any, error) {
	var last error
	for range 50 {
		m, err := c.client(ctx)
		if err != nil {
			return nil, err
		}
		uctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		res, err := m.Unary(uctx, op, args)
		cancel()
		if err == nil || !errors.Is(err, guestmux.ErrConnectionLost) {
			return res, err
		}
		last = err
		time.Sleep(20 * time.Millisecond)
	}
	return nil, last
}

// allowedEventFields lists the only keys a guest fan-out event may contain.
var allowedEventFields = map[string]bool{
	"type":      true,
	"id":        true,
	"n":         true,
	"timeoutMs": true,
	"collect":   true,
	"cwd":       true,
}

// forbiddenEventFields are selectors that receive a tailored refusal explaining VM binding.
var forbiddenEventFields = []string{"checkpoint", "from", "team", "vmId", "vm"}

func validateEvent(raw map[string]json.RawMessage, r request) string {
	for _, k := range forbiddenEventFields {
		if _, ok := raw[k]; ok {
			return "a fan-out request is bound to its own VM and may not name a team, VM or checkpoint"
		}
	}
	for k := range raw {
		if !allowedEventFields[k] {
			return fmt.Sprintf("unexpected fan-out request field %q", k)
		}
	}
	if !validRequestID(r.ID) {
		return "invalid fan-out request id"
	}
	if r.N <= 0 {
		return "fan-out shard count must be positive"
	}
	return ""
}

func validRequestID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

const refuseTimeout = 5 * time.Second

func formatReqID(id string) string {
	const maxLen = 64
	if len(id) > maxLen {
		return strconv.Quote(id[:maxLen]) + "..."
	}
	return strconv.Quote(id)
}

func (s *Service) refuse(ctx context.Context, c *conn, vmID, reqID, why string) {
	rctx, cancel := context.WithTimeout(ctx, refuseTimeout)
	defer cancel()
	if m, err := c.client(rctx); err == nil {
		_, _ = m.Unary(rctx, "fanout.reply", map[string]any{"id": reqID, "error": map[string]string{"code": "fanout_refused", "message": why}})
	}
	s.logf("%s: %s refused: %s", vmID, formatReqID(reqID), why)
}

// lastCheckpoint is the job VM's latest checkpoint: the base of its next one. Storing vm.Local lets Remove delete a
// jailed checkpoint through its open descriptor inside ckpt/ as well as an unjailed directory on disk.
type lastCheckpoint struct {
	mu  sync.Mutex
	has bool
	lc  vm.Local
}

// replace keeps lc as the latest checkpoint and removes the one before it.
func (k *lastCheckpoint) replace(lc vm.Local, has bool) {
	k.mu.Lock()
	prevHas, prev := k.has, k.lc
	k.has, k.lc = has, lc
	k.mu.Unlock()
	if prevHas && (!has || prev.Dir != lc.Dir) {
		_ = prev.Remove()
	}
}

func (k *lastCheckpoint) matchesDir(dir string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.has && k.lc.Dir == dir
}

func (k *lastCheckpoint) drop() { k.replace(vm.Local{}, false) }

func (s *Service) run(parentCtx, ctx context.Context, c *conn, p Parent, job Job, l pool.Lender, last *lastCheckpoint, r request, clearRun func()) {
	if why := Refusal(job, r.N); why != "" {
		clearRun()
		s.refuse(ctx, c, job.VMID, r.ID, why)
		return
	}
	// Slots and capacity from the pool: n when they fit, else what fits now; a full host means waiting, not failing.
	var slots []*netslot.Slot
	for len(slots) == 0 {
		got, err := l.Grant(ctx, r.N)
		if errors.Is(err, pool.ErrNoFanout) {
			clearRun()
			s.refuse(ctx, c, job.VMID, r.ID, err.Error())
			return
		}
		if err != nil {
			s.logf("%s: %s: no slots: %v", job.VMID, r.ID, err)
			return
		}
		if slots = got; len(slots) == 0 {
			select {
			case <-time.After(time.Second):
			case <-ctx.Done():
				return
			}
		}
	}
	var returnOnce sync.Once
	returnSlots := func() {
		returnOnce.Do(func() { l.Return(slots) })
	}
	defer returnSlots()
	defer clearRun()
	t0 := time.Now()
	// Give every attempt its own directory name so repeating r.ID never collides with or removes the active last checkpoint.
	dir := filepath.Join(s.WorkRoot, "fanout", fmt.Sprintf("%s-%s-%d-%s", job.VMID, r.ID, s.seq.Add(1), randomHex(4)))
	if !last.matchesDir(dir) {
		_ = os.RemoveAll(dir)
	}
	_ = os.MkdirAll(filepath.Dir(dir), 0o750)
	// The checkpoint: quiesce, the engine's capture with the VM kept running, thaw (on a new connection when the
	// capture ended the old one). Thaw on quiesce error too (issue 507) so a partial freeze or timeout never leaves
	// the job frozen while the parent VM is still alive.
	thawParent := func() error {
		tctx, tcancel := context.WithTimeout(parentCtx, 10*time.Second)
		defer tcancel()
		_, err := unary(tctx, c, "sys.thaw", nil)
		return err
	}
	if _, err := unary(ctx, c, "sys.quiesce", map[string]any{"freeze": true}); err != nil {
		if terr := thawParent(); terr != nil {
			s.logf("%s: %s: thaw after failed quiesce: %v", job.VMID, r.ID, terr)
		}
		returnSlots()
		clearRun()
		s.refuseAll(ctx, c, r, "quiesce: "+err.Error())
		return
	}
	var lc vm.Local
	var err error
	if s.Nested {
		lc, err = p.CheckpointForFork(ctx, dir)
	} else if fc, ok := p.(fanoutCheckpointer); ok {
		lc, err = fc.CheckpointForFanout(ctx, dir)
	} else {
		lc, err = p.Checkpoint(ctx, dir, true)
	}
	if err != nil {
		// A checkpoint that failed after the pause leaves the VM paused: the job must go on.
		rctx, rcancel := context.WithTimeout(parentCtx, 10*time.Second)
		if rerr := p.Resume(rctx); rerr != nil {
			s.logf("%s: %s: resume after failed checkpoint: %v", job.VMID, r.ID, rerr)
		}
		rcancel()
		if terr := thawParent(); terr != nil {
			s.logf("%s: %s: thaw after failed checkpoint: %v", job.VMID, r.ID, terr)
		}
		returnSlots()
		clearRun()
		s.refuseAll(ctx, c, r, "checkpoint: "+err.Error())
		return
	}
	last.replace(lc, true)
	if err := thawParent(); err != nil {
		s.logf("%s: thaw after the checkpoint: %v", job.VMID, err)
	}
	if _, err := unary(ctx, c, "fanout.reply", map[string]any{"id": r.ID, "concurrent": len(slots)}); err != nil {
		s.logf("%s: %s reply: %v", job.VMID, r.ID, err)
		return
	}
	s.logf("%s: %s: %d shards, %d at once; checkpoint %v (paused %v)", job.VMID, r.ID, r.N, len(slots), lc.Took.Round(time.Millisecond), lc.Paused.Round(time.Millisecond))
	free := make(chan *netslot.Slot, len(slots))
	for _, sl := range slots {
		free <- sl
	}
	type shardReport struct {
		shard     int
		out       [][]byte
		collected []byte
		result    map[string]any
	}
	var remaining atomic.Int32
	remaining.Store(int32(r.N))
	var finalMu sync.Mutex
	var finalRep *shardReport
	deliver := func(rep shardReport) {
		if remaining.Add(-1) == 0 {
			finalMu.Lock()
			finalRep = &rep
			finalMu.Unlock()
			return
		}
		s.report(ctx, c, r, rep.shard, rep.out, rep.collected, rep.result)
	}
	var wg sync.WaitGroup
	for i := 1; i <= r.N; i++ {
		var sl *netslot.Slot
		select {
		case sl = <-free:
		case <-ctx.Done():
		}
		if sl == nil {
			// Cancelled: the shards not started end with an error each.
			deliver(shardReport{shard: i, result: map[string]any{"error": "cancelled"}})
			continue
		}
		wg.Add(1)
		go func(i int, sl *netslot.Slot) {
			defer wg.Done()
			out, collected, result := s.shard(ctx, c, lc, job, l, r, i, sl)
			// The slot is clean for the next child or for the pool: open again, its connections forgotten. On a jailed
			// host the pool lends index-only placeholders (Net() is nil); each child owns and destroys its own slot.
			if net := sl.Net(); net != nil {
				_ = net.Release()
			}
			_ = sl.Reset()
			free <- sl
			deliver(shardReport{shard: i, out: out, collected: collected, result: result})
		}(i, sl)
	}
	wg.Wait()
	// Return lent slots and drop the active-run entry before emitting the final shard report so an immediate
	// back-to-back fan-out from the guest never races clearRun.
	returnSlots()
	clearRun()
	if finalRep != nil {
		s.report(ctx, c, r, finalRep.shard, finalRep.out, finalRep.collected, finalRep.result)
	}
	s.logf("%s: %s done in %v", job.VMID, r.ID, time.Since(t0).Round(time.Millisecond))
}

// refuseAll answers a fan-out that could not start.
func (s *Service) refuseAll(ctx context.Context, c *conn, r request, why string) {
	_, _ = unary(ctx, c, "fanout.reply", map[string]any{"id": r.ID, "error": map[string]string{"code": "internal", "message": why}})
	s.logf("%s failed: %s", r.ID, why)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// shard runs shard i in a new child in slot sl and returns its output, collected archive bytes, and result.
func (s *Service) shard(ctx context.Context, _ *conn, lc vm.Local, job Job, lend pool.Lender, r request, i int, sl *netslot.Slot) (out [][]byte, collected []byte, result map[string]any) {
	t0 := time.Now()
	result = map[string]any{}
	sctx := ctx
	if r.TimeoutMs > 0 {
		var cancel context.CancelFunc
		sctx, cancel = context.WithTimeout(ctx, time.Duration(r.TimeoutMs)*time.Millisecond)
		defer cancel()
	}
	err := func() error {
		id := fmt.Sprintf("%s-%s-%d", job.VMID, r.ID, i)
		child, err := s.Host.Restore(sctx, lc, job, id, sl)
		if err != nil {
			return fmt.Errorf("restore: %w", err)
		}
		lend.Child(id, child)
		defer func() {
			_ = child.Destroy()
			lend.ChildGone(id)
		}()
		m, err := dial(sctx, child.VsockPath(), 10*time.Second)
		if err != nil {
			return fmt.Errorf("agent: %w", err)
		}
		defer m.Close()
		entropy := make([]byte, 64)
		_, _ = rand.Read(entropy)
		cctx, cancel := context.WithTimeout(sctx, 10*time.Second)
		_, err = m.Unary(cctx, "sys.clone", map[string]any{
			"role": "shard", "keep": 0, "fanout": map[string]any{"id": r.ID, "shard": i},
			"unixNano": time.Now().UnixNano(), "hostname": fmt.Sprintf("shard-%d", i), "machineId": randomHex(16),
			"entropy": base64.StdEncoding.EncodeToString(entropy),
		})
		cancel()
		if err != nil {
			return fmt.Errorf("sys.clone: %w", err)
		}
		if s.BeforeOpen != nil {
			if err := s.BeforeOpen(sctx, i, m); err != nil {
				return fmt.Errorf("before the network opens: %w", err)
			}
		}
		if err := child.Open(); err != nil {
			return fmt.Errorf("open the network: %w", err)
		}
		st, err := m.Open("fanout.run", map[string]any{"id": r.ID}, nil, false)
		if err != nil {
			return err
		}
		if _, err := st.Reply(sctx); err != nil {
			return fmt.Errorf("fanout.run: %w", err)
		}
		for {
			ch, err := st.Next(sctx)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			out = append(out, ch.Data)
		}
		res, err := st.Result(sctx)
		if err != nil {
			return err
		}
		result = res
		if len(r.Collect) > 0 {
			collected = collect(sctx, m, r.Cwd, r.Collect)
		}
		return nil
	}()
	if err != nil {
		if errors.Is(sctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			result["timedOut"] = true
			result["error"] = "the shard passed its timeout"
		} else {
			result["error"] = err.Error()
		}
	}
	result["durationUs"] = time.Since(t0).Microseconds()
	return out, collected, result
}

// collect makes a gzipped tar of the files matching the patterns in the shard's directory.
func collect(ctx context.Context, m *guestmux.Client, cwd string, patterns []string) []byte {
	args := append([]string{"/bin/sh", "-c", `cd "$1" && shift && tar -czf - -- $@ 2>/dev/null`, "sh", cwd}, patterns...)
	st, err := m.Open("exec", map[string]any{"cmd": args}, nil, false)
	if err != nil {
		return nil
	}
	defer st.Abort()
	if _, err := st.Reply(ctx); err != nil {
		return nil
	}
	var b bytes.Buffer
	for {
		ch, err := st.Next(ctx)
		if err != nil {
			break
		}
		if !ch.Stderr {
			b.Write(ch.Data)
		}
	}
	return b.Bytes()
}

// report sends one shard's output, files and result to the parent.
func (s *Service) report(ctx context.Context, c *conn, r request, i int, out [][]byte, files []byte, result map[string]any) {
	m, err := c.client(ctx)
	if err != nil {
		return
	}
	if len(files) > 0 {
		dest := filepath.Join(r.Cwd, ".blink-fanout", strconv.Itoa(i))
		if st, err := m.Open("fs.archive.write", map[string]any{"path": dest}, nil, false); err == nil {
			for off := 0; off < len(files); off += 256 << 10 {
				end := min(off+256<<10, len(files))
				_ = st.Write(ctx, files[off:end], end == len(files))
			}
			if _, err := st.Result(ctx); err != nil {
				s.logf("%s shard %d: collect: %v", r.ID, i, err)
			}
		}
	}
	st, err := m.Open("fanout.shard", map[string]any{"id": r.ID, "shard": i}, nil, false)
	if err != nil {
		s.logf("%s shard %d: report: %v", r.ID, i, err)
		return
	}
	for _, d := range out {
		for off := 0; off < len(d); off += 256 << 10 {
			if err := st.Write(ctx, d[off:min(off+256<<10, len(d))], false); err != nil {
				s.logf("%s shard %d: output: %v", r.ID, i, err)
				break
			}
		}
	}
	if err := st.CloseWith(result); err != nil {
		s.logf("%s shard %d: result: %v", r.ID, i, err)
	}
}
