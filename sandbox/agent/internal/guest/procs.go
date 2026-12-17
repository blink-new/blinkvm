package guest

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// maxBuffered is how much output a process keeps for later readers. Older output is dropped first.
const maxBuffered = 8 << 20

// Event is one piece of a process's life: output on a stream, or its exit. Output is numbered in bytes across stdout
// and stderr together: Seq is the byte offset just past the event's data (for exit, the total), so a client that has
// received output up to Seq resumes with from=Seq. Byte offsets survive a clone, fork, resume or daemon restart.
type Event struct {
	Seq    int64  `json:"seq"`
	Type   string `json:"type"` // "stdout", "stderr", "exit"
	Data   []byte `json:"-"`
	Exit   *int   `json:"exitCode,omitempty"`
	Signal string `json:"signal,omitempty"`
}

// Proc is a process started through the API. Its output is kept in a bounded buffer so a client can attach later,
// and every reader sees the same sequence numbers.
type Proc struct {
	Pid       int               `json:"pid"`
	Cmd       []string          `json:"cmd"`
	Cwd       string            `json:"cwd"`
	Tag       string            `json:"tag,omitempty"`
	StartedAt time.Time         `json:"startedAt"`
	EndedAt   *time.Time        `json:"endedAt,omitempty"`
	ExitCode  *int              `json:"exitCode,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	// CallID is the client's id for the call that started the process: a second exec with it starts nothing.
	CallID string `json:"callId,omitempty"`

	mu       sync.Mutex
	events   []Event
	buffered int
	// dropped counts output bytes that left the buffer; offset is the total output so far.
	dropped int64
	offset  int64
	changed chan struct{}
	stdin   io.WriteCloser
	cmd     *exec.Cmd
	done    chan struct{}
}

func (p *Proc) append(e Event) {
	p.mu.Lock()
	p.offset += int64(len(e.Data))
	e.Seq = p.offset
	p.events = append(p.events, e)
	p.buffered += len(e.Data)
	for p.buffered > maxBuffered && len(p.events) > 1 {
		p.buffered -= len(p.events[0].Data)
		p.dropped += int64(len(p.events[0].Data))
		p.events = p.events[1:]
	}
	close(p.changed)
	p.changed = make(chan struct{})
	p.mu.Unlock()
}

// Since returns the output after byte offset `from` (an event that straddles it is cut to the unsent part) and the
// exit event, plus a channel closed when more arrive.
func (p *Proc) Since(from int64) ([]Event, <-chan struct{}, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []Event
	for _, e := range p.events {
		if e.Type == "exit" {
			if e.Seq >= from {
				out = append(out, e)
			}
			continue
		}
		if e.Seq <= from {
			continue
		}
		if start := e.Seq - int64(len(e.Data)); start < from {
			e.Data = e.Data[from-start:]
		}
		out = append(out, e)
	}
	return out, p.changed, p.ExitCode != nil
}

// Oldest is the offset of the oldest output byte still buffered: everything before it was dropped.
func (p *Proc) Oldest() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dropped
}

type streamWriter struct {
	p    *Proc
	kind string
}

func (w streamWriter) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	w.p.append(Event{Type: w.kind, Data: append([]byte(nil), b...)})
	return len(b), nil
}

// ExecSpec is what a client asks to run.
type ExecSpec struct {
	Cmd     []string
	Shell   string
	Cwd     string
	Env     map[string]string
	User    string
	Timeout time.Duration
	// LeaderTimeout kills the command's own process alone, not its process group as Timeout does.
	LeaderTimeout time.Duration
	Stdin         []byte
	// KeepStdin leaves stdin open for later writes (background processes).
	KeepStdin bool
	Tag       string
	Labels    map[string]string
	// CallID makes the start happen at most once: see Procs.StartOnce. CallFirst marks a call's first send, and
	// CallAgeMs is a repeat's age on the client's monotonic clock, for the rule in callonce.go.
	CallID    string
	CallFirst bool
	CallAgeMs int64
}

// Procs tracks every process started through the API.
type Procs struct {
	mu    sync.Mutex
	procs map[int]*Proc
	// calls maps a call id to the process it started, for as long as the process is kept; starting holds the ids
	// whose start is under way, so a second call with the same id waits for it instead of starting another.
	calls    map[string]*Proc
	starting map[string]chan struct{}
	env      func() []string
	// started is when the agent started, and now its clock (tests set it), for the call rule (callonce.go).
	started time.Time
	now     func() time.Time
}

func NewProcs(env func() []string) *Procs {
	return &Procs{procs: map[int]*Proc{}, calls: map[string]*Proc{}, starting: map[string]chan struct{}{}, env: env,
		started: time.Now(), now: time.Now}
}

// forget drops a finished process and its call id, callKeep after it exited.
func (ps *Procs) forget(p *Proc) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	delete(ps.procs, p.Pid)
	if p.CallID != "" && ps.calls[p.CallID] == p {
		delete(ps.calls, p.CallID)
	}
}

// ByCall returns the process a call id started, while it is kept.
func (ps *Procs) ByCall(id string) *Proc {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.calls[id]
}

// StartOnce starts a process at most once per call id: a call id the agent already started a process for (or is
// starting one for) answers with that process and existing=true, whatever the rest of the spec says. The id is kept
// as long as the process is (until 10 minutes after it exits). A spec without a call id always starts.
func (ps *Procs) StartOnce(spec ExecSpec) (p *Proc, existing bool, err error) {
	if spec.CallID == "" {
		p, err = ps.Start(spec)
		return p, false, err
	}
	for {
		ps.mu.Lock()
		if q := ps.calls[spec.CallID]; q != nil {
			ps.mu.Unlock()
			return q, true, nil
		}
		wait, busy := ps.starting[spec.CallID]
		if !busy && !callMayStart(spec.CallFirst, spec.CallAgeMs, ps.now().Sub(ps.started)) {
			ps.mu.Unlock()
			return nil, false, ErrCallExpired
		}
		if !busy {
			done := make(chan struct{})
			ps.starting[spec.CallID] = done
			ps.mu.Unlock()
			p, err = ps.Start(spec)
			ps.mu.Lock()
			delete(ps.starting, spec.CallID)
			close(done)
			ps.mu.Unlock()
			return p, false, err
		}
		ps.mu.Unlock()
		<-wait
	}
}

func (ps *Procs) Get(pid int) *Proc {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.procs[pid]
}

func (ps *Procs) List() []*Proc {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	out := make([]*Proc, 0, len(ps.procs))
	for _, p := range ps.procs {
		out = append(out, p)
	}
	return out
}

// credential returns the uid, gid, supplementary groups and home of a user name or numeric id.
func credential(name string) (*syscall.Credential, string, error) {
	if name == "" {
		return nil, "", nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		u, err = user.LookupId(name)
		if err != nil {
			return nil, "", errors.New("unknown user " + name)
		}
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groupsOf(groupFile, u.Username, uint32(gid))},
		u.HomeDir, nil
}

// groupFile is the container's group database (a variable so tests can point it elsewhere).
var groupFile = "/etc/group"

// groupsOf is the groups a command run as user name takes, as login(1) and a container's runtime give them: its own
// group first, then every group the group file lists name in, each once. Without them the command would have none (a
// Credential with no Groups clears them), and E2B's user would not be in sudo.
func groupsOf(path, name string, gid uint32) []uint32 {
	out := []uint32{gid}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		g, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil || g == math.MaxUint32 || slices.Contains(out, uint32(g)) {
			continue
		}
		if slices.Contains(strings.Split(f[3], ","), name) {
			out = append(out, uint32(g))
		}
	}
	return out
}

// BuildCmd prepares a command with the sandbox's environment, the request's additions, its user and directory.
func (ps *Procs) BuildCmd(spec ExecSpec) (*exec.Cmd, error) {
	argv := spec.Cmd
	if spec.Shell != "" {
		argv = []string{shell(), "-c", spec.Shell}
	}
	if len(argv) == 0 {
		return nil, errors.New("cmd is empty")
	}
	c := exec.Command(argv[0], argv[1:]...)
	env := ps.env()
	cred, home, err := credential(spec.User)
	if err != nil {
		return nil, err
	}
	if home != "" {
		env = append(env, "HOME="+home, "USER="+spec.User)
	}
	for k, v := range spec.Env {
		env = append(env, k+"="+v)
	}
	c.Env = env
	// A command with no directory of its own (or a relative one) starts in the sandbox's working directory, never the
	// guest's own ("/").
	c.Dir = spec.Cwd
	if c.Dir == "" || !filepath.IsAbs(c.Dir) {
		c.Dir = filepath.Join(workDir(), c.Dir)
	}
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if cred != nil {
		c.SysProcAttr.Credential = cred
	}
	return c, nil
}

func shell() string {
	if _, err := os.Stat("/bin/bash"); err == nil {
		return "/bin/bash"
	}
	return "/bin/sh"
}

// Start runs a process whose output goes to its buffer. It returns once the process has started.
func (ps *Procs) Start(spec ExecSpec) (*Proc, error) {
	c, err := ps.BuildCmd(spec)
	if err != nil {
		return nil, err
	}
	p := &Proc{
		Cmd:       c.Args,
		Cwd:       c.Dir,
		Tag:       spec.Tag,
		Labels:    spec.Labels,
		CallID:    spec.CallID,
		StartedAt: time.Now(),
		changed:   make(chan struct{}),
		done:      make(chan struct{}),
		cmd:       c,
	}
	c.Stdout = streamWriter{p, "stdout"}
	c.Stderr = streamWriter{p, "stderr"}
	// A command that starts something in the background ("server &") leaves a child holding its output pipes. The
	// command is done when its own process exits; output still arriving a second later is dropped.
	c.WaitDelay = time.Second
	var stdin io.WriteCloser
	if spec.KeepStdin || len(spec.Stdin) > 0 {
		stdin, err = c.StdinPipe()
		if err != nil {
			return nil, err
		}
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	p.Pid = c.Process.Pid
	p.stdin = stdin
	if stdin != nil && len(spec.Stdin) > 0 {
		go func() {
			_, _ = stdin.Write(spec.Stdin)
			if !spec.KeepStdin {
				_ = stdin.Close()
			}
		}()
	}
	ps.mu.Lock()
	ps.procs[p.Pid] = p
	if p.CallID != "" {
		ps.calls[p.CallID] = p
	}
	ps.mu.Unlock()
	var timer, leaderTimer *time.Timer
	if spec.Timeout > 0 {
		timer = time.AfterFunc(spec.Timeout, func() { _ = syscall.Kill(-p.Pid, syscall.SIGKILL) })
	}
	if spec.LeaderTimeout > 0 {
		// By the process handle (a pidfd), never a pid that may have been reused once the leader was reaped.
		leaderTimer = time.AfterFunc(spec.LeaderTimeout, func() { _ = c.Process.Kill() })
	}
	go func() {
		err := c.Wait()
		if timer != nil {
			timer.Stop()
		}
		if leaderTimer != nil {
			leaderTimer.Stop()
		}
		code := 0
		sig := ""
		var ee *exec.ExitError
		if errors.Is(err, exec.ErrWaitDelay) && c.ProcessState != nil {
			err = nil
			if !c.ProcessState.Success() {
				err = &exec.ExitError{ProcessState: c.ProcessState}
			}
		}
		if errors.As(err, &ee) {
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				sig = ws.Signal().String()
				code = 128 + int(ws.Signal())
			} else {
				code = ee.ExitCode()
			}
		} else if err != nil {
			code = -1
		}
		now := time.Now()
		p.mu.Lock()
		p.EndedAt = &now
		p.ExitCode = &code
		p.mu.Unlock()
		p.append(Event{Type: "exit", Exit: &code, Signal: sig})
		close(p.done)
		// Finished processes stay listed for 10 minutes so a client can still read their output.
		time.AfterFunc(callKeep, func() { ps.forget(p) })
	}()
	return p, nil
}

// Wait blocks until the process exits or ctx ends.
func (p *Proc) Wait(ctx context.Context) error {
	select {
	case <-p.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// WriteStdin writes to a background process's stdin; close ends it.
func (p *Proc) WriteStdin(b []byte, closeAfter bool) error {
	if p.stdin == nil {
		return errors.New("process has no open stdin")
	}
	if len(b) > 0 {
		if _, err := p.stdin.Write(b); err != nil {
			return err
		}
	}
	if closeAfter {
		return p.stdin.Close()
	}
	return nil
}

// Snapshot returns a copy safe to serialize.
func (p *Proc) Snapshot() map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := map[string]any{
		"pid":       p.Pid,
		"cmd":       p.Cmd,
		"cwd":       p.Cwd,
		"startedAt": p.StartedAt,
		"running":   p.ExitCode == nil,
		"managed":   true,
	}
	if p.Tag != "" {
		m["tag"] = p.Tag
	}
	if p.ExitCode != nil {
		m["exitCode"] = *p.ExitCode
		m["endedAt"] = p.EndedAt
	}
	if len(p.Labels) > 0 {
		m["labels"] = p.Labels
	}
	if p.CallID != "" {
		m["callId"] = p.CallID
	}
	return m
}
