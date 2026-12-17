package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A first-create golden (issue 1250) is a public template's golden that a team with no golden of its own on a host
// starts its first sandbox from, so that create takes a restore instead of a golden boot. The controller has the
// public template's owner team prepare it (POST /v1/team-templates/prepare, carried as the owner): it is the owner's,
// charged to the owner's places as any golden of the owner's, and only the owner's own creates may evict it. It holds no
// state one team's sandbox must not share with another's: a template with no start command boots as usual, and one
// with a start command (/etc/e2b/start) boots with goldenStartMarker, which an init from this release honours by not
// starting it, so each sandbox's create starts it afresh with its own environment. A template whose start command an
// older init would run, or whose disk leaves anything in doubt, gets none.
//
// A carried create of a team template that names one (firstGolden) and finds the team's own golden not ready here
// starts from it, in the team's own trust domain, from its own copy of the golden's files, as a create of the team's;
// no ready clone of it is kept, and the team's own golden is prepared by the controller's one-minute prepare.

// firstCreateTemplateName matches a first-create golden's name: "f" and 32 lowercase hex digits.
var firstCreateTemplateName = regexp.MustCompile(`^f[0-9a-f]{32}$`)

// FirstCreateTemplateName is the name of the first-create golden of the template whose root filesystem has sha256
// rootfsSHA256: from its content alone, so the host checks it against the source it is given.
func FirstCreateTemplateName(rootfsSHA256 string) string {
	d := sha256.Sum256([]byte("first-create\n" + rootfsSHA256))
	return "f" + hex.EncodeToString(d[:])[:32]
}

// IsFirstCreateTemplateName says whether name is a first-create golden's (FirstCreateTemplateName).
func IsFirstCreateTemplateName(name string) bool { return firstCreateTemplateName.MatchString(name) }

// isFirstCreateGolden says whether name is a first-create golden's, at the host's size or at a shape (f…~<v>c<MiB>m:
// a template whose create runs at a shape gets its first-create golden at that shape, as its team's own golden is).
func isFirstCreateGolden(name string) bool {
	if IsFirstCreateTemplateName(name) {
		return true
	}
	base, _, ok := ParseShapedTemplate(name)
	return ok && IsFirstCreateTemplateName(base)
}

// firstCreateBase is a first-create golden's name without its shape.
func firstCreateBase(name string) string {
	if base, _, ok := ParseShapedTemplate(name); ok {
		return base
	}
	return name
}

// PrewarmUnsupported answers a prepare of a first-create golden this host does not make for the template: it has a
// start command and an init from before goldenStartMarker, or its disk leaves that in doubt.
const PrewarmUnsupported = "unsupported"

// errNoFirstCreate says a template gets no first-create golden (PrewarmUnsupported).
var errNoFirstCreate = errors.New("first_create_unsupported: this template's start command would run in its golden")

// goldenStartMarker is the file the host writes into a first-create golden's disk before it boots: an init that carries
// initFeatureGoldenStartMarker skips the template's golden start when it is there (template-rootfs.sh).
const goldenStartMarker = "/etc/odr/no-golden-start"

// initFeatureGoldenStartMarker is the line an init that honours goldenStartMarker carries.
const initFeatureGoldenStartMarker = "# odr-init-features: golden-start-marker"

// templateFacts is what the host reads from a template's root filesystem before its first-create golden boots.
type templateFacts struct {
	// noStartHook: the disk certainly has no /etc/e2b/start.
	noStartHook bool
	// initSkipsGoldenStart: its /sbin/odr-init carries initFeatureGoldenStartMarker.
	initSkipsGoldenStart bool
}

// inspectTemplateFn reads a template's facts (inspectTemplate; tests replace it).
var inspectTemplateFn = inspectTemplate

// debugfsBanner is the one line debugfs writes on stderr when nothing went wrong.
var debugfsBanner = regexp.MustCompile(`^debugfs [0-9][0-9.]* \([^)]*\)\n?$`)

// debugfsRead runs one read-only debugfs request on rootfs, as installAgents runs debugfs (never mounting the team's
// file system), and returns its output. debugfs reports a lookup's errors on stderr and still exits 0, so anything on
// stderr but its banner is an error.
func debugfsRead(ctx context.Context, rootfs, request string) (string, error) {
	img, err := os.Open(rootfs)
	if err != nil {
		return "", err
	}
	defer img.Close()
	cmd := exec.CommandContext(ctx, "debugfs", "-R", request, "/proc/self/fd/3")
	if os.Getuid() == 0 {
		cmd = exec.CommandContext(ctx, "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs",
			"--", "debugfs", "-R", request, "/proc/self/fd/3")
	}
	cmd.ExtraFiles = []*os.File{img}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("debugfs %s: %v", request, err)
	}
	if e := errOut.String(); e != "" && !debugfsBanner.MatchString(e) {
		return "", fmt.Errorf("debugfs %s: %s", request, lastLine(e))
	}
	return out.String(), nil
}

// inspectTemplate reads whether rootfs certainly has no /etc/e2b/start (it lists /, /etc and /etc/e2b in turn: the
// start command is absent only when a listing lacks the next name) and, when it has one, whether its /sbin/odr-init
// carries initFeatureGoldenStartMarker. Anything in doubt is an error, so the template gets no first-create golden
// (fails closed): debugfs failing or writing anything on stderr but its banner, a link anywhere on either path, a name
// that is not a directory where one must be, an init that is not a regular file, or a listing it cannot parse.
func inspectTemplate(ctx context.Context, rootfs string) (templateFacts, error) {
	if os.Getuid() == 0 {
		if err := os.Chown(rootfs, 65534, 65534); err != nil {
			return templateFacts{}, err
		}
		defer os.Chown(rootfs, 0, 0)
	}
	// list returns the entries of directory dir, by name, with their modes.
	list := func(dir string) (map[string]uint32, error) {
		out, err := debugfsRead(ctx, rootfs, "ls -p "+dir)
		if err != nil {
			return nil, err
		}
		entries := map[string]uint32{}
		for _, line := range strings.Split(out, "\n") {
			if line == "" {
				continue
			}
			// "/inode/mode/uid/gid/name/size/": a name never holds a slash, so any other shape is not understood.
			f := strings.Split(line, "/")
			if len(f) != 8 || f[0] != "" || f[7] != "" || f[5] == "" {
				return nil, fmt.Errorf("debugfs ls -p %s: a line it cannot read: %q", dir, line)
			}
			mode, err := strconv.ParseUint(f[2], 8, 32)
			if err != nil {
				return nil, fmt.Errorf("debugfs ls -p %s: a mode it cannot read: %q", dir, line)
			}
			entries[f[5]] = uint32(mode)
		}
		if _, ok := entries["."]; !ok {
			return nil, fmt.Errorf("debugfs ls -p %s: no listing", dir)
		}
		return entries, nil
	}
	const typeMask, dirType, fileType, linkType = 0o170000, 0o040000, 0o100000, 0o120000
	dir := "/"
	hook := false
	for _, name := range []string{"etc", "e2b", "start"} {
		entries, err := list(dir)
		if err != nil {
			return templateFacts{}, err
		}
		mode, ok := entries[name]
		if !ok {
			break
		}
		if name == "start" {
			hook = true
			break
		}
		if mode&typeMask != dirType {
			return templateFacts{}, fmt.Errorf("%s%s is not a directory (mode %o)", dir, name, mode)
		}
		dir = strings.TrimSuffix(dir, "/") + "/" + name
	}
	if !hook {
		return templateFacts{noStartHook: true}, nil
	}
	// The init the host boots (init=/sbin/odr-init): a regular file in /sbin, or in /usr/sbin on a merged-/usr image
	// where /sbin is a symlink to usr/sbin or /usr/sbin (with /usr and /usr/sbin real directories). Any other symlink
	// target, "..", or non-directory fails closed.
	root, err := list("/")
	if err != nil {
		return templateFacts{}, err
	}
	sbinDir := "/sbin"
	mode, ok := root["sbin"]
	if !ok {
		return templateFacts{}, errors.New("/sbin is missing")
	}
	switch mode & typeMask {
	case dirType:
	case linkType:
		target, err := readSymlinkTarget(ctx, rootfs, "/sbin")
		if err != nil {
			return templateFacts{}, fmt.Errorf("/sbin symlink target could not be read: %w", err)
		}
		if target != "usr/sbin" && target != "/usr/sbin" {
			return templateFacts{}, fmt.Errorf("/sbin symlink target %q is not usr/sbin or /usr/sbin", target)
		}
		if um, ok := root["usr"]; !ok || um&typeMask != dirType {
			return templateFacts{}, fmt.Errorf("/usr is not a directory (mode %o)", um)
		}
		usr, err := list("/usr")
		if err != nil {
			return templateFacts{}, err
		}
		if sm, ok := usr["sbin"]; !ok || sm&typeMask != dirType {
			return templateFacts{}, fmt.Errorf("/usr/sbin is not a directory (mode %o)", sm)
		}
		sbinDir = "/usr/sbin"
	default:
		return templateFacts{}, fmt.Errorf("/sbin is not a directory or merged-/usr symlink (mode %o)", mode)
	}
	sbin, err := list(sbinDir)
	if err != nil {
		return templateFacts{}, err
	}
	if mode, ok := sbin["odr-init"]; !ok || mode&typeMask != fileType {
		return templateFacts{}, fmt.Errorf("%s/odr-init is not a regular file (mode %o)", sbinDir, mode)
	}
	init, err := debugfsRead(ctx, rootfs, "cat "+sbinDir+"/odr-init")
	if err != nil {
		return templateFacts{}, err
	}
	for _, line := range strings.Split(init, "\n") {
		if line == initFeatureGoldenStartMarker {
			return templateFacts{initSkipsGoldenStart: true}, nil
		}
	}
	return templateFacts{}, nil
}

// readSymlinkTarget reads a short inline ext4 symlink's destination from debugfs stat output, failing closed on any
// unexpected shape.
func readSymlinkTarget(ctx context.Context, rootfs, path string) (string, error) {
	out, err := debugfsRead(ctx, rootfs, "stat "+path)
	if err != nil {
		return "", err
	}
	isSymlink := false
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Type: symlink") {
			isSymlink = true
		}
		trimmed := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trimmed, "Fast link dest: "); ok {
			if !isSymlink {
				return "", fmt.Errorf("debugfs stat %s: Fast link dest without Type: symlink", path)
			}
			if len(rest) < 2 || rest[0] != '"' || rest[len(rest)-1] != '"' {
				return "", fmt.Errorf("debugfs stat %s: unexpected link destination %q", path, rest)
			}
			return rest[1 : len(rest)-1], nil
		}
	}
	return "", fmt.Errorf("debugfs stat %s: no fast symlink destination found", path)
}

// firstCreateStartHeldBack says whether a first-create golden found on disk at start held its template's start command
// back: by the metadata its boot captured (it has /etc/e2b/start), and so when that is unknown. Any other golden: no.
func (m *Manager) firstCreateStartHeldBack(team, name string) bool {
	if !isFirstCreateGolden(name) {
		return false
	}
	meta := m.E2bMetaOf(team, name)
	return meta == nil || meta.HasStartHook
}

// keepFirstCreateSize remembers an evicted first-create golden's size: the sandboxes made from it before run on their
// own reflinked copies of its memory and disk, and checkpoint, wake, fork and recover from their own state, never from
// the golden; this keeps them counted, held and admitted at their size without it (sizeOf).
func (m *Manager) keepFirstCreateSize(name string, size Size) {
	if size == (Size{}) {
		return
	}
	m.keptSizeMu.Lock()
	defer m.keptSizeMu.Unlock()
	if m.keptSizes == nil {
		m.keptSizes = map[string]Size{}
	}
	m.keptSizes[name] = size
}

// firstCreateHook runs once the server chose a first-create golden for a create, before the create restores from it
// (tests evict the golden there).
var firstCreateHook func()

// firstCreateGone says a create from a first-create golden failed because the golden went (evicted) after it was
// chosen: unknown by then, or its files missing as the restore placed them.
func firstCreateGone(err error) bool {
	return errors.Is(err, ErrUnknownTemplate) || errors.Is(err, fs.ErrNotExist)
}

// reuseFirstCreateID frees sandbox ID id for the create's own fallback, after its attempt from a first-create golden
// failed before any sandbox had it: the attempt spent it (CreateWithOptions), and the fallback must create under the
// controller's ID. Never an ID a sandbox has or had.
func (m *Manager) reuseFirstCreateID(id string) {
	if id == "" {
		return
	}
	marked := idMarkedDeleted(m.localRoot(), id)
	m.mu.Lock()
	defer m.mu.Unlock()
	_, live := m.live[id]
	_, ending := m.endingID[id]
	_, ended := m.endings[id]
	if live || ending || ended || marked || m.claimed[id] || m.spentPerm[id] || m.adoptingID[id] != nil {
		return
	}
	delete(m.spent, id)
}

// firstCreateFor says whether first is the first-create golden that serves team's create of golden own: both of the
// template src names, at the same shape, or both at the host's size.
func firstCreateFor(team, own, first string, src TemplateSource) bool {
	ownBase, ownSize, ownShaped := ParseShapedTemplate(own)
	firstBase, firstSize, firstShaped := ParseShapedTemplate(first)
	if !ownShaped {
		ownBase = own
	}
	if !firstShaped {
		firstBase = first
	}
	return ownShaped == firstShaped && ownSize == firstSize && ownBase == TeamTemplateName(team, src.SHA256) &&
		firstBase == FirstCreateTemplateName(src.SHA256)
}

// firstCreateReady says whether team may start a create from first-create golden name (at the host's size or at a
// shape), made from src: the name is src's, and the golden is ready here for new sandboxes. It refreshes lastUsed so
// active shared first-create goldens stay hot in LRU order.
func (m *Manager) firstCreateReady(team, name string, src TemplateSource) bool {
	if m.tt == nil || !isFirstCreateGolden(name) || checkTemplateSource(src) != nil ||
		firstCreateBase(name) != FirstCreateTemplateName(src.SHA256) {
		return false
	}
	if m.templateFor(team, name) != nil {
		return false
	}
	m.tt.mu.Lock()
	if info, ok := m.tt.ready[name]; ok && !info.recoverOnly && !info.evicting {
		info.lastUsed = time.Now()
		m.tt.ready[name] = info
	}
	m.tt.mu.Unlock()
	return true
}

// PrewarmFirstCreateTemplate prepares first-create golden name of the template src names, as team's (the public
// template's owner, whose carried call it is), as PrewarmTeamTemplate prepares one of the team's own: within the room
// prepares may take of the team's places, answering at once. It answers PrewarmUnsupported for a template that gets
// none.
func (m *Manager) PrewarmFirstCreateTemplate(team, name string, src TemplateSource) (string, error) {
	if m.tt == nil || m.o.TeamTemplates == nil {
		return "", fmt.Errorf("%w: this host takes no team templates", ErrUnknownTemplate)
	}
	m.tt.mu.Lock()
	unsupported := m.tt.noFirstCreate[name]
	roomReason := m.prewarmRoomReasonLocked(team, name)
	notifyCh := m.tt.notify
	m.tt.mu.Unlock()
	if unsupported {
		return PrewarmUnsupported, nil
	}
	if roomReason != "" {
		log.Printf("team template %s: prepare for team %s skipped: %s", name, team, roomReason)
		return PrewarmSkipped, nil
	}
	if reason := m.prepareTakesRoomReason(name); reason != "" {
		log.Printf("team template %s: prepare for team %s skipped: %s", name, team, reason)
		return PrewarmSkipped, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	err := m.ensureFirstCreateTemplate(ctx, team, name, src, true)
	cancel()
	switch {
	case err == nil:
		return PrewarmReady, nil
	case errors.Is(err, errNoFirstCreate):
		return PrewarmUnsupported, nil
	case errors.Is(err, context.DeadlineExceeded):
		return PrewarmPreparing, nil // started (or running): it finishes in the background
	case errors.Is(err, errPrewarmNoRoom), errors.Is(err, ErrTemplateCapacity):
		log.Printf("team template %s: prepare for team %s skipped: %v", name, team, err)
		return PrewarmSkipped, nil
	case !errors.Is(err, ErrTemplatePreparing):
		return "", err
	}
	// Another of the owner's templates is being prepared: queue and start as soon as a slot opens.
	return m.queuePrewarm(team, name, notifyCh, func() error {
		if reason := m.prepareTakesRoomReason(name); reason != "" {
			return fmt.Errorf("%w: %s", errPrewarmNoRoom, reason)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		return m.ensureFirstCreateTemplate(ctx, team, name, src, true)
	})
}

// PrepareFirstCreateTemplateAsCreate prepares first-create golden name on demand for a live create on a cold host
// (using live-create slots rather than background prewarm slots and able to evict an idle golden at the host limit).
func (m *Manager) PrepareFirstCreateTemplateAsCreate(team, name string, src TemplateSource) (string, error) {
	if m.tt == nil || m.o.TeamTemplates == nil {
		return "", fmt.Errorf("%w: this host takes no team templates", ErrUnknownTemplate)
	}
	m.tt.mu.Lock()
	unsupported := m.tt.noFirstCreate[name]
	m.tt.mu.Unlock()
	if unsupported {
		return PrewarmUnsupported, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	err := m.ensureFirstCreateTemplate(ctx, team, name, src, false)
	cancel()
	switch {
	case err == nil:
		return PrewarmReady, nil
	case errors.Is(err, errNoFirstCreate):
		return PrewarmUnsupported, nil
	case errors.Is(err, ErrTemplateCapacity):
		log.Printf("team template %s: prepare as create for team %s skipped: %v", name, team, err)
		return PrewarmSkipped, nil
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, ErrTemplatePreparing):
		return PrewarmPreparing, nil
	}
	return "", err
}

// ensureFirstCreateTemplate starts (or finds) the preparation of first-create golden name, as a prepare of team's: at
// the host's team-template size, or at the shape its name gives (f…~<v>c<MiB>m), made and counted as a shaped golden of
// team's is.
func (m *Manager) ensureFirstCreateTemplate(ctx context.Context, team, name string, src TemplateSource, prewarm bool) error {
	if !isFirstCreateGolden(name) {
		return fmt.Errorf("%w: %q is not a first-create golden's name", ErrUnknownTemplate, name)
	}
	if err := checkTemplateSource(src); err != nil {
		return err
	}
	if firstCreateBase(name) != FirstCreateTemplateName(src.SHA256) {
		return fmt.Errorf("%w: %q is not this template's first-create golden", ErrUnknownTemplate, name)
	}
	if !m.TakesTeamTemplates() {
		return fmt.Errorf("%w: this host boots no team templates", ErrUnknownTemplate)
	}
	if err := m.checkTeam(team); err != nil {
		return err
	}
	if IsFirstCreateTemplateName(name) {
		cfg := m.o.TeamTemplates
		return m.ensureTemplate(ctx, team, name, cfg.Wait, prewarm, func(ctx context.Context) (teamTemplateInfo, error) {
			return m.buildFirstCreateTemplate(ctx, team, name, src, cfg.Size, m.rt.(TeamTemplateMaker).MakeTeamTemplate)
		})
	}
	if m.o.Shapes == nil {
		return fmt.Errorf("%w: this host takes no shaped team templates", ErrUnknownTemplate)
	}
	_, size, _, ok := m.shapedTemplate(name)
	maker, makes := m.rt.(ShapedTemplateMaker)
	if !ok || !makes {
		return fmt.Errorf("%w: unsupported shaped template %q", ErrUnknownTemplate, name)
	}
	return m.ensureTemplate(ctx, team, name, m.o.Shapes.Wait, prewarm, func(ctx context.Context) (teamTemplateInfo, error) {
		return m.buildFirstCreateTemplate(ctx, team, name, src, size, func(ctx context.Context, team, name, rootfs string, size Size) (int, error) {
			return maker.MakeShapedTemplate(ctx, team, name, rootfs, size, "")
		})
	})
}

// buildFirstCreateTemplate makes a first-create golden as buildTeamTemplate makes a team's: fetched, checked, fitted
// with the agents and booted in team's trust domain (makeGolden), at size. Before the agents go in, its disk is read
// (inspectTemplateFn): one with a start command gets goldenStartMarker, so its golden starts nothing; one whose init
// would run the start command anyway, or whose disk is in doubt, gets no golden (errNoFirstCreate).
func (m *Manager) buildFirstCreateTemplate(ctx context.Context, team, name string, src TemplateSource, size Size,
	makeGolden func(context.Context, string, string, string, Size) (int, error)) (teamTemplateInfo, error) {
	cfg := m.o.TeamTemplates
	rootMiB := bootRootMiB(src.Bytes, cfg.RootfsTargetBytes)
	release, err := m.reserveBoot(ctx, name, size, 3*rootMiB+2*size.MemMiB+diskSlackMiB)
	if err != nil {
		return teamTemplateInfo{}, fmt.Errorf("%w: %v", ErrTemplateCapacity, err)
	}
	defer release()
	dir := filepath.Join(cfg.Dir, name)
	if err := os.RemoveAll(dir); err != nil {
		return teamTemplateInfo{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return teamTemplateInfo{}, err
	}
	defer os.RemoveAll(dir)
	rootfs := filepath.Join(dir, "rootfs.ext4")
	if err := m.obtainTemplateRootfs(ctx, src, rootfs); err != nil {
		return teamTemplateInfo{}, err
	}
	facts, err := inspectTemplateFn(ctx, rootfs)
	if err != nil {
		log.Printf("sandbox: first-create golden %s: the template's start command and init could not be read (%v): none made", name, err)
		return teamTemplateInfo{}, errNoFirstCreate
	}
	agents := cfg.Agents
	marked := false
	switch {
	case facts.noStartHook:
	case facts.initSkipsGoldenStart:
		marker := filepath.Join(dir, "no-golden-start")
		// World-readable inside the 0700 working dir so installAgents' setpriv --reuid=65534 debugfs child can open
		// /proc/self/fd/N (Linux checks the inode's DAC mode bits on procfs fd reopen).
		if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
			return teamTemplateInfo{}, err
		}
		if err := os.Chmod(marker, 0o644); err != nil {
			return teamTemplateInfo{}, err
		}
		agents = make(map[string]string, len(cfg.Agents)+1)
		for k, v := range cfg.Agents {
			agents[k] = v
		}
		agents[goldenStartMarker] = marker
		marked = true
	default:
		log.Printf("sandbox: first-create golden %s: the template has a start command and an init from before %q: none made", name, initFeatureGoldenStartMarker)
		return teamTemplateInfo{}, errNoFirstCreate
	}
	if err := installAgentsFn(ctx, rootfs, agents); err != nil {
		return teamTemplateInfo{}, fmt.Errorf("install the guest agents: %w", err)
	}
	if cfg.RootfsTargetBytes > 0 {
		if _, err := expandRootfsFn(ctx, rootfs, cfg.RootfsTargetBytes); err != nil {
			return teamTemplateInfo{}, fmt.Errorf("expand the root filesystem: %w", err)
		}
	}
	disk, err := makeGolden(ctx, team, name, rootfs, size)
	if err != nil {
		return teamTemplateInfo{}, err
	}
	log.Printf("sandbox: first-create golden %s of team %s: %d MiB disk (start command held back: %v)", name, team, disk, marked)
	return teamTemplateInfo{team: team, size: size, diskMiB: disk, lastUsed: time.Now(), startHeldBack: marked, cacheKey: rootfsCacheKey(src)}, nil
}
