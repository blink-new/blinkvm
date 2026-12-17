// Command odr-guest is the agent inside each runner microVM.
//
// It runs once per golden boot: it warms the page cache with everything a job touches first (the runner, its Node
// runtimes, Docker), then listens on vsock. The host snapshots the guest while it waits. Every clone restored from that
// snapshot resumes inside accept(): the host connects, sends the clone's single-use runner configuration and the time,
// and the agent starts the runner, reports its progress, and powers the clone off when the runner exits.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

const (
	runnerDir  = "/opt/actions-runner"
	runnerUser = "runner"
	// warmList holds extra paths (one per line) whose files are read into the page cache before the snapshot, such as
	// tool caches and dependency stores baked into the image.
	warmList = "/etc/odr/warm-paths"
)

var (
	console   *os.File
	consoleMu sync.Mutex
)

func logf(format string, args ...any) {
	line := fmt.Sprintf("odr-guest: "+format+"\n", args...)
	consoleMu.Lock()
	defer consoleMu.Unlock()
	if console != nil {
		_, _ = console.WriteString(line)
	}
	_, _ = os.Stderr.WriteString(line)
}

func main() {
	console, _ = os.OpenFile("/dev/console", os.O_WRONLY|os.O_APPEND, 0)
	if os.Getpid() == 1 {
		children.startReaping()
	}
	superviseGuestAgent()
	ensureDevShm()
	ensureDevStdio()
	isTeamImage = teamImage()
	if isTeamImage {
		applyImageGroups()
	}
	a := &agent{volumes: newVolumeManager(defaultVolumeOps())}
	go a.warm()
	if err := a.serve(); err != nil {
		logf("fatal: %v", err)
		os.Exit(1)
	}
}

type agent struct {
	mu      sync.Mutex
	ready   bool
	e2bMeta *protocol.E2bMeta
	started bool
	startAt time.Time
	conn    io.Writer
	encMu   sync.Mutex
	// output keeps the runner's output until it listens for jobs, for the host when the runner exits before that.
	output earlyOutput
	// stallGen counts quiet-stalls requests, so only the last one gives the warnings back; stallPrev is each switch's
	// setting before the first of a run of them.
	stallGen   int
	stallPrev  map[string][]byte
	runnerCred *syscall.Credential
	runnerEnv  []string
	// cache is how a start order that turns the S3 actions cache on starts its agent (cache.go); set by the golden
	// boot's warm-up.
	cache   *cacheSetup
	volumes *volumeManager
}

// earlyOutput is the runner's output before "Listening for Jobs": its first lines and its last ones. Only lines that
// say "error" reach the host as they come, and a runner that dies while starting often never says it, so the host
// gets all of this when the runner exits before it listens (issue 454).
type earlyOutput struct {
	mu      sync.Mutex
	done    bool
	first   []string
	last    []string
	dropped int
}

const (
	earlyFirstLines = 50
	earlyLastLines  = 20
)

func (o *earlyOutput) add(line string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.done {
		return
	}
	if len(o.first) < earlyFirstLines {
		o.first = append(o.first, line)
		return
	}
	if len(o.last) == earlyLastLines {
		o.last = o.last[1:]
		o.dropped++
	}
	o.last = append(o.last, line)
}

// listening drops what was kept: a runner that listens started fine.
func (o *earlyOutput) listening() {
	o.mu.Lock()
	o.done, o.first, o.last = true, nil, nil
	o.mu.Unlock()
}

// beforeListening is what the runner said before it exited, when it never listened for jobs; nothing otherwise.
func (o *earlyOutput) beforeListening() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.done {
		return nil
	}
	o.done = true
	out := make([]string, 0, len(o.first)+len(o.last)+2)
	out = append(out, fmt.Sprintf("runner exited before listening for jobs; its output (%d lines):", len(o.first)+o.dropped+len(o.last)))
	out = append(out, o.first...)
	if o.dropped > 0 {
		out = append(out, fmt.Sprintf("... %d lines ...", o.dropped))
	}
	return append(out, o.last...)
}

// warm reads the files a job's first seconds need into the page cache and starts the runner once to load its runtime,
// so a clone restored from the snapshot finds them in memory instead of on disk.
func (a *agent) warm() {
	t0 := time.Now()
	// A team's own image is snapshotted as it boots: none of its programs runs before a sandbox's first command, as on
	// a machine. The runner and Docker probes, the warm list and their clean-up are a built-in template's.
	if isTeamImage {
		meta := readE2bMeta("")
		a.mu.Lock()
		a.e2bMeta = meta
		a.ready = true
		a.mu.Unlock()
		logf("warm: a team's image, nothing run")
		return
	}
	waitForDocker(30 * time.Second)
	// The S3 actions cache's runner patch, ready beside the runner for a clone whose start order turns it on, and the
	// Node.js and account its agent runs with, looked up once before the snapshot.
	patched := prepareCachePatch(runnerDir)
	node := cacheNode(runnerDir, exec.LookPath)
	cacheCred, _, _ := credentialFor(cacheUser)
	setup := defaultCacheSetup(node, cacheCred)
	a.mu.Lock()
	a.cache = &setup
	a.mu.Unlock()
	logf("cache: %d patched runner workers ready, node %q", patched, node)
	// One run of the agent's Node before the snapshot, so a start that waits for the agent to listen pays no cold load.
	if node != "" {
		run(cacheUser, node, "-e", "0")
	}
	paths := []string{
		filepath.Join(runnerDir, "bin"),
		filepath.Join(runnerDir, "externals"),
		"/usr/bin/git", "/usr/lib/git-core", "/usr/bin/docker", "/usr/bin/containerd",
	}
	if b, err := os.ReadFile(warmList); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				paths = append(paths, l)
			}
		}
	}
	var n int64
	for _, p := range paths {
		n += readTree(p)
	}
	for _, f := range runnerRuntimeWarmFiles() {
		n += readFileWarm(f)
	}
	// Resolve the unprivileged runner account once before snapshot freeze so clone start skips /etc/passwd and /etc/group scans.
	_, _, _ = a.cachedRunnerCredential()
	// One run of each runtime the first job step uses: the .NET runner and the Node versions actions run on.
	run(runnerUser, filepath.Join(runnerDir, "bin", "Runner.Listener"), "--version")
	run(runnerUser, filepath.Join(runnerDir, "bin", "Runner.Worker"), "--version")
	// Remove diagnostic logs emitted by the version probes so they are not baked into the golden rootfs snapshot.
	_ = os.RemoveAll(filepath.Join(runnerDir, "_diag"))
	for _, node := range globNodes() {
		run(runnerUser, node, "-e", "0")
	}
	run("", "/usr/bin/git", "--version")
	run("", "/usr/bin/docker", "version")
	meta := readConfiguredE2bMeta("")
	a.mu.Lock()
	a.e2bMeta = meta
	a.ready = true
	a.mu.Unlock()
	logf("warm: %d MiB in %.1fs", n>>20, time.Since(t0).Seconds())
}

func globNodes() []string { return globNodesIn(runnerDir) }

// runnerRuntimeWarmFiles returns read-only, non-secret resolver, CA trust, environment, and OpenSSL files that
// Runner.Listener opens while establishing its initial HTTPS session to GitHub.
func runnerRuntimeWarmFiles() []string {
	files := []string{
		filepath.Join(runnerDir, ".env"),
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/resolv.conf",
		"/etc/hosts",
		"/etc/nsswitch.conf",
	}
	for _, pattern := range []string{
		"/usr/lib/*-linux-gnu/libssl.so*",
		"/usr/lib/*-linux-gnu/libcrypto.so*",
	} {
		matches, _ := filepath.Glob(pattern)
		files = append(files, matches...)
	}
	return files
}

// readFileWarm reads path (following symlinks, unlike WalkDir's IsRegular check) to populate the kernel page cache.
func readFileWarm(path string) int64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return 0
	}
	n, _ := io.Copy(io.Discard, f)
	return n
}

func cloneCredential(cred *syscall.Credential, env []string) (*syscall.Credential, []string) {
	c := *cred
	if len(cred.Groups) > 0 {
		c.Groups = append([]uint32(nil), cred.Groups...)
	}
	return &c, append([]string(nil), env...)
}

func (a *agent) cachedRunnerCredential() (*syscall.Credential, []string, error) {
	a.mu.Lock()
	if a.runnerCred != nil {
		cred, env := cloneCredential(a.runnerCred, a.runnerEnv)
		a.mu.Unlock()
		return cred, env, nil
	}
	a.mu.Unlock()
	cred, env, err := credentialFor(runnerUser)
	if err != nil {
		return nil, nil, err
	}
	a.mu.Lock()
	if a.runnerCred == nil {
		a.runnerCred, a.runnerEnv = cloneCredential(cred, env)
	}
	outCred, outEnv := cloneCredential(a.runnerCred, a.runnerEnv)
	a.mu.Unlock()
	return outCred, outEnv, nil
}

func waitForDocker(limit time.Duration) {
	// An image without Docker (a sandbox template) has nothing to wait for.
	if _, err := os.Stat("/usr/bin/docker"); err != nil {
		return
	}
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if _, err := os.Stat("/run/docker.sock"); err == nil {
			if children.run(exec.Command("/usr/bin/docker", "info", "--format", "{{.ServerVersion}}")) == nil {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	logf("docker not ready after %s", limit)
}

// readTree reads every regular file under p once and returns the bytes read.
func readTree(p string) int64 {
	var total int64
	buf := make([]byte, 1<<20)
	_ = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		for {
			k, err := f.Read(buf)
			total += int64(k)
			if err != nil {
				break
			}
		}
		_ = f.Close()
		return nil
	})
	return total
}

func run(as string, name string, args ...string) {
	cmd := exec.Command(name, args...)
	if as != "" {
		if cred, env, err := credentialFor(as); err == nil {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
			cmd.Env = env
		}
	}
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	_ = children.run(cmd)
}

// The runner writes its registration into its own directory, which is on the VM's disk: a reflinked file on the host.
// These names point into a tmpfs instead, so the registration lives only in the guest's memory and never reaches the
// host's disk (rule A9 of a host shared by teams).
var registrationFiles = []string{".runner", ".credentials", ".credentials_rsaparams"}

const registrationDir = "/run/odr-runner"

// registrationName is a file name a JIT config may carry: one dot-file in the runner's directory, never a path.
var registrationName = regexp.MustCompile(`^\.[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)

// jitFiles decodes a runner JIT config, as GitHub's generate-jitconfig returns it: base64 of a JSON object that maps each
// registration file's name to its base64 content. These are the files Runner.Listener writes before it starts.
func jitFiles(jitConfig string) (map[string][]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(jitConfig)
	if err != nil {
		return nil, fmt.Errorf("the runner configuration is not base64: %w", err)
	}
	var encoded map[string]string
	if err := json.Unmarshal(raw, &encoded); err != nil {
		return nil, fmt.Errorf("the runner configuration is not a JSON object of files: %w", err)
	}
	if len(encoded) == 0 {
		return nil, errors.New("the runner configuration names no files")
	}
	files := make(map[string][]byte, len(encoded))
	for name, content := range encoded {
		if !registrationName.MatchString(name) {
			return nil, fmt.Errorf("the runner configuration names the file %q, which is not a dot-file", name)
		}
		b, err := base64.StdEncoding.DecodeString(content)
		if err != nil {
			return nil, fmt.Errorf("the runner configuration's %s is not base64: %w", name, err)
		}
		files[name] = b
	}
	return files, nil
}

// keepRegistrationInMemory mounts a tmpfs at mem for the runner user, writes the registration files of the runner's
// JIT config into it, and points their names in dir at those copies. A runner is not started when this fails.
//
// Every link resolves before the runner starts: Runner.Listener reads .credentials and .runner while it starts up,
// before it writes its JIT config, whenever File.Exists says they exist, and .NET's File.Exists is true for a dangling
// symlink, so a link into an empty tmpfs made it read a file that is not there and die (issue 454). The runner then
// rewrites the same bytes through the links.
func keepRegistrationInMemory(dir, mem, jitConfig string, uid, gid int, mount func(target string, uid, gid int) error) error {
	files, err := jitFiles(jitConfig)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(mem, 0o700); err != nil {
		return err
	}
	if err := mount(mem, uid, gid); err != nil {
		return fmt.Errorf("tmpfs for the runner's registration: %w", err)
	}
	// A registration left on the disk from an earlier boot is removed, never reused.
	for _, name := range registrationFiles {
		if _, ok := files[name]; !ok {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	for name, content := range files {
		target := filepath.Join(mem, name)
		if err := os.WriteFile(target, content, 0o600); err != nil {
			return fmt.Errorf("write the runner's %s into memory: %w", name, err)
		}
		if err := os.Chown(target, uid, gid); err != nil {
			return err
		}
		p := filepath.Join(dir, name)
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := os.Symlink(target, p); err != nil {
			return err
		}
	}
	return nil
}

func mountTmpfs(target string, uid, gid int) error {
	opts := fmt.Sprintf("size=1m,mode=0700,uid=%d,gid=%d", uid, gid)
	return unix.Mount("tmpfs", target, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, opts)
}

func credentialFor(name string) (*syscall.Credential, []string, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, nil, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	var groups []uint32
	if ids, err := u.GroupIds(); err == nil {
		for _, g := range ids {
			if n, err := strconv.Atoi(g); err == nil {
				groups = append(groups, uint32(n))
			}
		}
	}
	env := []string{
		"HOME=" + u.HomeDir,
		"USER=" + name,
		"LOGNAME=" + name,
		"SHELL=/bin/bash",
		"LANG=C.UTF-8",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}, env, nil
}

func (a *agent) serve() error {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("vsock socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: protocol.GuestPort}); err != nil {
		return fmt.Errorf("vsock bind: %w", err)
	}
	if err := unix.Listen(fd, 8); err != nil {
		return fmt.Errorf("vsock listen: %w", err)
	}
	logf("listening on vsock port %d", protocol.GuestPort)
	for {
		nfd, _, err := unix.Accept4(fd, unix.SOCK_CLOEXEC)
		if err != nil {
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.ECONNABORTED) {
				continue
			}
			logf("accept: %v", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go a.handle(os.NewFile(uintptr(nfd), "vsock"))
	}
}

func (a *agent) send(w io.Writer, e protocol.Event) {
	if e.UnixNano == 0 {
		e.UnixNano = time.Now().UnixNano()
	}
	a.mu.Lock()
	if !a.startAt.IsZero() {
		e.SinceStartMs = time.Since(a.startAt).Milliseconds()
	}
	a.mu.Unlock()
	b, _ := json.Marshal(e)
	a.encMu.Lock()
	defer a.encMu.Unlock()
	if w != nil {
		_, _ = w.Write(append(b, '\n'))
	}
}

// emit sends an event to the host connection that started the runner, if it is still open.
func (a *agent) emit(e protocol.Event) {
	a.mu.Lock()
	w := a.conn
	a.mu.Unlock()
	logf("event %s %s%s", e.Kind, e.Job, e.Detail)
	a.send(w, e)
}

func (a *agent) handle(c *os.File) {
	defer func() {
		a.mu.Lock()
		if a.conn == io.Writer(c) {
			a.conn = nil
		}
		a.mu.Unlock()
		_ = c.Close()
	}()
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var req protocol.Request
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			a.send(c, protocol.Event{Kind: "error", Detail: "bad request: " + err.Error()})
			continue
		}
		switch req.Op {
		case "ping":
			a.mu.Lock()
			ready := a.ready
			meta := a.e2bMeta
			a.mu.Unlock()
			a.send(c, protocol.Event{Kind: "pong", Ready: ready, E2bMeta: meta})
		case "warm":
			a.warmCommands(c, req.Commands)
		case "exec":
			a.exec(c, req)
		case "quiet-stalls":
			a.quietStalls()
			a.send(c, protocol.Event{Kind: "quiet"})
		case "install-ca":
			if err := installEgressCA(req.CACertPEM, defaultCAPaths); err != nil {
				a.send(c, protocol.Event{Kind: "error", Detail: "install-ca: " + err.Error()})
			} else {
				a.send(c, protocol.Event{Kind: "ca-installed"})
			}
		case "mount-volume":
			if ev, err := a.volumeMgr().mountVolume(req); err != nil {
				a.send(c, protocol.Event{Kind: "error", Detail: err.Error()})
			} else {
				a.send(c, ev)
			}
		case "umount-volume":
			if ev, err := a.volumeMgr().umountVolume(req); err != nil {
				a.send(c, protocol.Event{Kind: "error", Detail: err.Error()})
			} else {
				a.send(c, ev)
			}
		case "freeze-volume":
			if ev, err := a.volumeMgr().freezeVolume(req); err != nil {
				a.send(c, protocol.Event{Kind: "error", Detail: err.Error()})
			} else {
				a.send(c, ev)
			}
		case "thaw-volume":
			if ev, err := a.volumeMgr().thawVolume(req); err != nil {
				a.send(c, protocol.Event{Kind: "error", Detail: err.Error()})
			} else {
				a.send(c, ev)
			}
		case "start":
			if err := a.start(c, req); err != nil {
				a.send(c, protocol.Event{Kind: "error", Detail: err.Error()})
			}
		default:
			a.send(c, protocol.Event{Kind: "error", Detail: "unknown op " + req.Op})
		}
	}
	// Keep the runner going if the host connection drops; the host reconnects or kills the VM.
}

// warmCommands runs the host's warm-up commands (prefetching dependencies, toolchains, repositories) in the golden VM
// before its snapshot, so every clone starts with their results on disk and in the page cache. Refused once a runner
// has started: a clone never runs warm-up code.
func (a *agent) warmCommands(c *os.File, cmds []string) {
	a.mu.Lock()
	started := a.started
	a.mu.Unlock()
	if started {
		a.send(c, protocol.Event{Kind: "error", Detail: "warm refused: a runner already started"})
		return
	}
	cred, env, err := credentialFor(runnerUser)
	if err != nil {
		a.send(c, protocol.Event{Kind: "error", Detail: err.Error()})
		return
	}
	failed := 0
	for _, cmdline := range cmds {
		t0 := time.Now()
		cmd := exec.Command("/bin/bash", "-lc", cmdline)
		cmd.Dir = "/home/" + runnerUser
		cmd.Env = append(env, "CI=true")
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
		out, err := children.combinedOutput(cmd)
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			code = -1
		}
		if code != 0 {
			failed++
		}
		tail := string(out)
		if len(tail) > 600 {
			tail = tail[len(tail)-600:]
		}
		logf("warm: exit %d in %.1fs: %s", code, time.Since(t0).Seconds(), cmdline)
		a.send(c, protocol.Event{Kind: "warm", Code: code, Detail: fmt.Sprintf("%.1fs %s :: %s", time.Since(t0).Seconds(), cmdline, tail)})
	}
	unix.Sync()
	a.send(c, protocol.Event{Kind: "warmed", Code: failed})
}

// setClockForward sets the guest's wall clock to the host's time t (ns since the epoch) unless the guest's clock leads it
// by at most clockLeadKept. The host stamps t when it sends the request, so it arrives behind by the request's own time:
// after a pause in memory the guest's clock is already right, and a step back to the late stamp made journald start a
// new file (issue 576; measured lateness up to 138 ms). A restored clone, whose clock is the snapshot's, is moved
// forward; a clock that leads by more (a host clock corrected backwards, a guest that set its own date) is set back.
func setClockForward(t int64) {
	if !clockForward(t, time.Now().UnixNano()) {
		return
	}
	ts := unix.NsecToTimespec(t)
	if err := unix.ClockSettime(unix.CLOCK_REALTIME, &ts); err != nil {
		logf("set clock: %v", err)
	}
}

// clockLeadKept is how far a guest clock may run ahead of the host's stamp and keep its time: about 7 times the
// largest lateness measured.
const clockLeadKept = time.Second

// clockForward says whether a host time t moves a guest clock that reads now: forward always, back only when the guest
// leads by more than clockLeadKept.
func clockForward(t, now int64) bool { return t > 0 && (t > now || now-t > int64(clockLeadKept)) }

// stallSwitches are the kernel's switches for the warnings a pause sets off, each with the value that holds it: RCU's
// CPU stall warning, and the soft-lockup watchdog (which reports every vCPU "stuck" for the whole pause). stallSpan and
// stallAfter are how long they stay held: a first sleep that the pause spans, then the time for the interrupted grace
// period to end. Tests change them.
var (
	stallSwitches = [][2]string{
		{"/sys/module/rcupdate/parameters/rcu_cpu_stall_suppress", "1"},
		{"/proc/sys/kernel/soft_watchdog", "0"},
	}
	stallSpan  = time.Second
	stallAfter = 2 * time.Second
)

// quietStalls holds the kernel's stall and soft-lockup warnings across the pause the host is about to make (issue
// 576). A paused VM's counter runs on, so on the first tick after the resume a grace period that was in progress looks
// stalled, and every vCPU stuck, for the whole pause, and the kernel prints a backtrace of each; on x86-64 the VMM's
// KVM_KVMCLOCK_CTRL tells the kernel about a pause in memory, on arm64 nothing does. Each switch is given back as it was
// 2 s after the agent next runs: the first sleep spans the pause (after a resume, it has long passed), the second lets
// the interrupted grace period end. So real stalls and lockups are reported again within seconds of every pause, and
// within 3 s if no pause comes. A switch the kernel does not have is left alone.
func (a *agent) quietStalls() {
	a.mu.Lock()
	if a.stallPrev == nil {
		a.stallPrev = map[string][]byte{}
		for _, sw := range stallSwitches {
			if prev, err := os.ReadFile(sw[0]); err == nil {
				a.stallPrev[sw[0]] = prev
			}
		}
	}
	a.stallGen++
	gen := a.stallGen
	held := a.stallPrev
	a.mu.Unlock()
	for _, sw := range stallSwitches {
		if _, ok := held[sw[0]]; ok {
			if err := os.WriteFile(sw[0], []byte(sw[1]), 0); err != nil {
				logf("quiet stalls: %v", err)
			}
		}
	}
	go func() {
		time.Sleep(stallSpan)
		time.Sleep(stallAfter)
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.stallGen != gen {
			return // a later request holds them
		}
		for f, prev := range a.stallPrev {
			_ = os.WriteFile(f, prev, 0)
		}
		a.stallPrev = nil
	}()
}

// exec runs one command as the runner user and answers with its exit code and output: the sandbox primitive. The clock
// is set first when the request carries the time, since a restored clone resumes with the snapshot's clock.
func (a *agent) exec(c *os.File, req protocol.Request) {
	t0 := time.Now()
	setClockForward(req.UnixNano)
	if len(req.Commands) == 0 {
		a.send(c, protocol.Event{Kind: "error", Detail: "exec needs a command"})
		return
	}
	cmd := exec.Command("/bin/sh", "-c", req.Commands[0])
	if isTeamImage {
		// A team's own template runs its commands as its image does on a machine: root, with the image's groups and
		// environment, which this agent holds from the init.
		cmd.Env = append(os.Environ(), egressCAEnv()...)
	} else {
		cred, env, err := a.cachedRunnerCredential()
		if err != nil {
			a.send(c, protocol.Event{Kind: "error", Detail: err.Error()})
			return
		}
		cmd.Env = append(env, egressCAEnv()...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	out, err := children.combinedOutput(cmd)
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		code = -1
	}
	a.send(c, protocol.Event{Kind: "exec", Code: code, Detail: string(out), SinceStartMs: time.Since(t0).Milliseconds()})
}

func (a *agent) start(c *os.File, req protocol.Request) error {
	a.mu.Lock()
	if a.started {
		a.mu.Unlock()
		return errors.New("already started: a clone runs one runner")
	}
	a.started = true
	a.startAt = time.Now()
	a.conn = c
	a.mu.Unlock()

	setClockForward(req.UnixNano)
	if req.MachineID != "" && len(req.MachineID) == 32 {
		_ = os.WriteFile("/etc/machine-id", []byte(req.MachineID+"\n"), 0o444)
	}
	if req.Hostname != "" {
		_ = unix.Sethostname([]byte(req.Hostname))
	}
	if req.MaxLifetimeSec > 0 {
		go func() {
			time.Sleep(time.Duration(req.MaxLifetimeSec) * time.Second)
			a.emit(protocol.Event{Kind: "error", Detail: "maximum lifetime reached"})
			powerOff()
		}()
	}
	if strings.ContainsAny(req.JitConfig, " \n\t'\"") || req.JitConfig == "" {
		return errors.New("invalid runner configuration")
	}

	cred, env, err := a.cachedRunnerCredential()
	if err != nil {
		return err
	}
	if err := keepRegistrationInMemory(runnerDir, registrationDir, req.JitConfig, int(cred.Uid), int(cred.Gid), mountTmpfs); err != nil {
		return err
	}
	runnerEnv, controller := runnerCacheEnv(req.Env)
	for k, v := range runnerEnv {
		env = append(env, k+"="+v)
	}
	if controller != "" {
		env = append(env, a.startCache(controller)...)
	}
	cmd := exec.Command(filepath.Join(runnerDir, "bin", "Runner.Listener"), "run", "--jitconfig", req.JitConfig)
	cmd.Dir = runnerDir
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred, Setpgid: true}
	// The agent's own pipe, not StdoutPipe: Wait closes a StdoutPipe at once, losing what the scanner has not read yet,
	// which for a runner that dies at start is everything that says why.
	out, w, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = w, w
	if err := children.start(cmd); err != nil {
		_ = out.Close()
		_ = w.Close()
		return fmt.Errorf("start runner: %w", err)
	}
	_ = w.Close()
	a.emit(protocol.Event{Kind: "started"})
	scanned := make(chan struct{})
	go func() {
		defer close(scanned)
		defer out.Close()
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			a.onRunnerLine(sc.Text())
		}
	}()
	go func() {
		err := children.wait(cmd)
		// The runner's last lines, unless a child it left behind still holds the pipe open.
		select {
		case <-scanned:
		case <-time.After(2 * time.Second):
		}
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
		for _, line := range a.output.beforeListening() {
			a.emit(protocol.Event{Kind: "log", Detail: line})
		}
		a.emit(protocol.Event{Kind: "exit", Code: code})
		time.Sleep(200 * time.Millisecond) // let the event reach the host
		powerOff()
	}()
	return nil
}

// startCache starts the S3 actions cache's agent for a start order that turns it on and returns the runner's
// environment for it; nil (GitHub's cache) when it cannot start.
func (a *agent) startCache(controller string) []string {
	a.mu.Lock()
	setup := a.cache
	a.mu.Unlock()
	if setup == nil {
		// A golden whose warm-up did not finish: look it up now.
		cred, _, _ := credentialFor(cacheUser)
		s := defaultCacheSetup(cacheNode(runnerDir, exec.LookPath), cred)
		setup = &s
	}
	env, err := setup.startFor(controller)
	if err != nil {
		logf("cache: %v; jobs use GitHub's cache", err)
		return nil
	}
	logf("cache: agent listening; %s", env[0])
	return env
}

func (a *agent) onRunnerLine(line string) {
	consoleMu.Lock()
	if console != nil {
		_, _ = console.WriteString("runner: " + line + "\n")
	}
	consoleMu.Unlock()
	a.output.add(line)
	switch {
	case strings.Contains(line, "Listening for Jobs"):
		a.output.listening()
		a.emit(protocol.Event{Kind: "online"})
	case strings.Contains(line, "Running job: "):
		a.emit(protocol.Event{Kind: "job", Job: strings.TrimSpace(line[strings.Index(line, "Running job: ")+13:])})
	case strings.Contains(line, " completed with result: "):
		i := strings.Index(line, " completed with result: ")
		job := line[:i]
		if j := strings.Index(job, "Job "); j >= 0 {
			job = job[j+4:]
		}
		a.emit(protocol.Event{Kind: "done", Job: job, Result: strings.TrimSpace(line[i+24:])})
	case strings.Contains(line, "Error") || strings.Contains(line, "error"):
		a.emit(protocol.Event{Kind: "log", Detail: line})
	}
}

// powerOff ends the microVM: Firecracker exits when the guest resets (reboot=k on the kernel command line).
func powerOff() {
	unix.Sync()
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_RESTART)
	os.Exit(0)
}

// isTeamImage is teamImage as the agent started: a command that later removes or replaces /etc/odr does not change
// who the agent's commands run as.
var isTeamImage bool

// ensureDevShm mounts a tmpfs at /dev/shm when none is there, as a container's runtime gives one (Chrome needs it): a
// template whose init predates it mounts none. At most half the guest's memory, the tmpfs default.
func ensureDevShm() {
	if b, err := os.ReadFile("/proc/mounts"); err == nil && strings.Contains(string(b), " /dev/shm ") {
		return
	}
	if err := os.MkdirAll("/dev/shm", 0o1777); err != nil {
		logf("/dev/shm: %v", err)
		return
	}
	if err := unix.Mount("shm", "/dev/shm", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=1777"); err != nil {
		logf("/dev/shm: %v", err)
	}
}

var devStdioLinks = []struct {
	name, target string
}{
	{"fd", "/proc/self/fd"},
	{"stdin", "/proc/self/fd/0"},
	{"stdout", "/proc/self/fd/1"},
	{"stderr", "/proc/self/fd/2"},
}

// ensureDevStdio creates the standard /dev/fd, /dev/stdin, /dev/stdout and /dev/stderr symlinks when missing, as udev
// and container runtimes do, so bash process substitution (<(...)) and tools like `nft -f -` work on every template
// (including existing team templates and built-ins whose init predates them).
func ensureDevStdio() { ensureDevStdioIn("/dev") }

func ensureDevStdioIn(devDir string) {
	for _, link := range devStdioLinks {
		p := filepath.Join(devDir, link.name)
		if _, err := os.Lstat(p); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			logf("%s: %v", p, err)
			continue
		}
		if err := os.Symlink(link.target, p); err != nil && !errors.Is(err, os.ErrExist) {
			logf("%s: %v", p, err)
		}
	}
}

// teamImage says the template is a team's own (POST /v1/templates): its init read the image's settings.
func teamImage() bool {
	_, err := os.Stat("/etc/odr/image.env")
	return err == nil
}

// applyImageGroups gives this agent, and so every command it starts, the supplementary groups a team's image gives its
// user (/etc/odr/groups, comma-separated gids, written by template-rootfs.sh), as a machine's container runtime does.
// A list it cannot read or install stops the agent: the template is never ready rather than running with other groups.
func applyImageGroups() {
	b, err := os.ReadFile("/etc/odr/groups")
	if err != nil {
		logf("fatal: image groups: %v", err)
		os.Exit(1)
	}
	gids, ok := parseImageGroups(string(b))
	if !ok {
		logf("fatal: image groups %q: not a list of gids with 0", string(b))
		os.Exit(1)
	}
	if err := syscall.Setgroups(gids); err != nil {
		logf("fatal: image groups: %v", err)
		os.Exit(1)
	}
}

// parseImageGroups reads the list as template-rootfs.sh writes it: one line of gids in canonical form (no sign, no
// leading zero, below 2^32 - 1), comma-separated, sorted and unique, starting with 0 (the primary group). Anything else
// is no list.
func parseImageGroups(text string) ([]int, bool) {
	var gids []int
	for _, f := range strings.Split(strings.TrimSuffix(text, "\n"), ",") {
		if f == "" || (len(f) > 1 && f[0] == '0') || strings.Trim(f, "0123456789") != "" {
			return nil, false
		}
		g, err := strconv.ParseUint(f, 10, 32)
		if err != nil || g == 1<<32-1 {
			return nil, false
		}
		if (len(gids) == 0 && g != 0) || (len(gids) > 0 && int(g) <= gids[len(gids)-1]) {
			return nil, false
		}
		gids = append(gids, int(g))
	}
	return gids, true
}
