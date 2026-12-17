package sbx

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"time"
)

const (
	DefaultMaxShapedGoldens        = 8
	DefaultMaxShapedGoldensPerTeam = 4
)

var ErrShapedAutoRecover = errors.New("auto-recovery is unavailable for shaped templates")

// ErrShapedCheckpoints refuses a periodic checkpoint interval for a shaped template: shaped sandboxes take no periodic
// checkpoints. Their pause checkpoints, and a drain's or Spot notice's flush, still go to the store (issue 2059).
var ErrShapedCheckpoints = errors.New("periodic checkpoints are unavailable for shaped templates")

func isShapedTemplate(name string) bool {
	_, _, ok := ParseShapedTemplate(name)
	return ok
}

// isShapedTeamTemplate says name is a team template's golden at a shape: its base is a team template's name.
func isShapedTeamTemplate(name string) bool {
	base, _, ok := ParseShapedTemplate(name)
	return ok && IsTeamTemplateName(base)
}

var shapedTemplateName = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,63})~([1248])c([1-9][0-9]{2,4})m$`)

// ValidShape reports whether a size can be named in a shaped template.
func (s Size) ValidShape() bool {
	return (s.VCPUs == 1 || s.VCPUs == 2 || s.VCPUs == 4 || s.VCPUs == 8) &&
		s.MemMiB >= 512 && s.MemMiB <= 16384 && s.MemMiB%256 == 0
}

// ParseShapedTemplate parses a canonical, path-safe template name. The manager checks that
// the host serves the base and supports the size.
func ParseShapedTemplate(name string) (base string, size Size, ok bool) {
	match := shapedTemplateName.FindStringSubmatch(name)
	if match == nil {
		return "", Size{}, false
	}
	cpu, _ := strconv.Atoi(match[2])
	mem, _ := strconv.Atoi(match[3])
	size = Size{VCPUs: cpu, MemMiB: mem}
	if !size.ValidShape() {
		return "", Size{}, false
	}
	return match[1], size, true
}

// FormatShapedTemplate names a configured or team base at size, or rejects an invalid name or size.
func FormatShapedTemplate(base string, size Size) (string, error) {
	name := fmt.Sprintf("%s~%dc%dm", base, size.VCPUs, size.MemMiB)
	if _, _, ok := ParseShapedTemplate(name); !ok {
		return "", fmt.Errorf("invalid shaped template %q", name)
	}
	return name, nil
}

// ShapesConfig lets the manager prepare goldens at additional sizes. Rootfs lists configured
// bases; team bases instead use the source carried by the controller.
type ShapesConfig struct {
	Max               Size
	MaxGoldens        int
	MaxGoldensPerTeam int
	Rootfs            map[string]string
	BaseVersions      map[string]string
	Wait              time.Duration
}

func (c *ShapesConfig) maxGoldens() int {
	if c.MaxGoldens > 0 {
		return c.MaxGoldens
	}
	return DefaultMaxShapedGoldens
}

func (c *ShapesConfig) maxGoldensPerTeam() int {
	if c.MaxGoldensPerTeam > 0 {
		return c.MaxGoldensPerTeam
	}
	return DefaultMaxShapedGoldensPerTeam
}

// ShapedTemplateMaker boots a golden at the requested size. An empty team identifies a configured base.
// The host never deletes a shaped golden on its own: a checkpoint on the host, or one an operator restores, may need it.
type ShapedTemplateMaker interface {
	MakeShapedTemplate(ctx context.Context, team, name, rootfs string, size Size, baseVersion string) (diskMiB int, err error)
	LoadShapedTemplates() []LoadedTeamTemplate
}

// ShapeLimits is the largest shape this manager can prepare. Zero means disabled.
func (m *Manager) ShapeLimits() Size {
	if _, ok := m.rt.(ShapedTemplateMaker); ok && m.o.Shapes != nil && m.o.Shapes.Max.ValidShape() {
		return m.o.Shapes.Max
	}
	return Size{}
}

// ShapeBaseDiskMiB is each configured shaped base's root disk in MiB as admission counts it: a prepared shaped golden
// is a copy of its base's root disk, so a prepared shape of the base needs this plus its memMiB plus a checkpoint's
// slack on the disk (diskFor). Nil when the host gives no shapes.
func (m *Manager) ShapeBaseDiskMiB() map[string]int {
	if m.ShapeLimits().VCPUs == 0 {
		return nil
	}
	out := map[string]int{}
	for base, rootfs := range m.o.Shapes.Rootfs {
		if d, ok := m.o.DiskMiB[base]; ok && rootfs != "" && m.known[base] && !m.o.NoAgent[base] {
			out[base] = d
		}
	}
	return out
}

func (m *Manager) shapedTemplate(name string) (base string, size Size, teamTemplate, ok bool) {
	base, size, ok = ParseShapedTemplate(name)
	limits := m.ShapeLimits()
	if !ok || size.VCPUs > limits.VCPUs || size.MemMiB > limits.MemMiB {
		return "", Size{}, false, false
	}
	if m.o.Shapes.Rootfs[base] != "" && m.known[base] && !m.o.NoAgent[base] {
		return base, size, false, true
	}
	return base, size, true, !m.known[base] && (IsTeamTemplateName(base) || IsFirstCreateTemplateName(base)) &&
		m.TakesTeamTemplates()
}

// EnsureShapedTemplate starts or joins preparation of a golden for name. A prepared
// team golden can be used without downloading its source again.
func (m *Manager) EnsureShapedTemplate(ctx context.Context, team, name string, src *TemplateSource) error {
	return m.ensureShapedTemplate(ctx, team, name, src, false)
}

// PrewarmShapedTemplate prepares a team template's golden at a shape of its own (u…~<v>c<MiB>m) on this host before any
// create names it, as PrewarmTeamTemplate does for one at the host's size: it answers at once (ready, preparing or
// skipped) and the preparation goes on in the background. One waiting behind another of the team's shaped
// preparations queues via queuePrewarm and starts as soon as a preparation finishes.
func (m *Manager) PrewarmShapedTemplate(team, name string, src TemplateSource) (string, error) {
	return m.PrewarmShapedTemplateWithOptions(team, name, src, PrewarmOptions{})
}

// PrewarmShapedTemplateWithOptions is PrewarmShapedTemplate with optional same-team eviction policy for newly
// published or pinned builds (PrewarmOptions).
func (m *Manager) PrewarmShapedTemplateWithOptions(team, name string, src TemplateSource, opts PrewarmOptions) (string, error) {
	if m.tt == nil || m.o.Shapes == nil || !m.TakesTeamTemplates() {
		return "", fmt.Errorf("%w: this host takes no shaped team templates", ErrUnknownTemplate)
	}
	var protected map[string]bool
	if opts.EvictOwn {
		protected = m.templatesProtectedFromEviction()
	}
	m.tt.mu.Lock()
	var roomReason string
	if opts.EvictOwn {
		_, roomReason = m.prewarmEvictPlanLocked(true, team, name, opts, protected, protected)
	} else {
		roomReason = m.prewarmRoomReasonLocked(team, name)
	}
	notifyCh := m.tt.notify
	m.tt.mu.Unlock()
	if roomReason != "" {
		log.Printf("team template %s: prepare for team %s skipped: %s", name, team, roomReason)
		return PrewarmSkipped, nil
	}
	if reason := m.prepareTakesRoomReason(name); reason != "" {
		log.Printf("team template %s: prepare for team %s skipped: %s", name, team, reason)
		return PrewarmSkipped, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	err := m.ensureShapedTemplateOpts(ctx, team, name, &src, true, opts)
	cancel()
	switch {
	case err == nil:
		return PrewarmReady, nil
	case errors.Is(err, errPrewarmNoRoom), errors.Is(err, ErrTemplateCapacity):
		log.Printf("team template %s: prepare for team %s skipped: %v", name, team, err)
		return PrewarmSkipped, nil
	case errors.Is(err, context.DeadlineExceeded):
		return PrewarmPreparing, nil
	case !errors.Is(err, ErrTemplatePreparing):
		return "", err
	}
	return m.queuePrewarmOpts(team, name, notifyCh, opts, func() error {
		if reason := m.prepareTakesRoomReason(name); reason != "" {
			return fmt.Errorf("%w: %s", errPrewarmNoRoom, reason)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		return m.ensureShapedTemplateOpts(ctx, team, name, &src, true, opts)
	})
}

func (m *Manager) ensureShapedTemplate(ctx context.Context, team, name string, src *TemplateSource, prewarm bool) error {
	return m.ensureShapedTemplateOpts(ctx, team, name, src, prewarm, PrewarmOptions{})
}

func (m *Manager) ensureShapedTemplateOpts(ctx context.Context, team, name string, src *TemplateSource, prewarm bool, opts PrewarmOptions) error {
	base, size, teamTemplate, ok := m.shapedTemplate(name)
	if !ok {
		return fmt.Errorf("%w: unsupported shaped template %q", ErrUnknownTemplate, name)
	}
	if err := m.checkTeam(team); err != nil {
		return err
	}
	cfg := m.o.Shapes
	maker := m.rt.(ShapedTemplateMaker)
	if !teamTemplate {
		if src != nil {
			return fmt.Errorf("%w: %q uses a configured root filesystem", ErrUnknownTemplate, name)
		}
		if prewarm {
			return fmt.Errorf("%w: %q uses a configured root filesystem", ErrUnknownTemplate, name)
		}
		return m.ensureTemplate(ctx, "", name, cfg.Wait, false, func(ctx context.Context) (teamTemplateInfo, error) {
			return m.buildShapedTemplate(ctx, name, cfg.Rootfs[base], cfg.BaseVersions[base], size, maker)
		})
	}
	var build func(context.Context) (teamTemplateInfo, error)
	if src != nil {
		source := *src
		if err := checkTemplateSource(source); err != nil {
			return err
		}
		if !IsTeamTemplateName(base) || base != TeamTemplateName(team, source.SHA256) {
			return fmt.Errorf("%w: %q is not this team's template", ErrUnknownTemplate, name)
		}
		build = func(ctx context.Context) (teamTemplateInfo, error) {
			return m.buildTeamTemplate(ctx, team, name, source, size, func(ctx context.Context, team, name, rootfs string, size Size) (int, error) {
				return maker.MakeShapedTemplate(ctx, team, name, rootfs, size, "")
			})
		}
	}
	if prewarm && build == nil {
		return fmt.Errorf("%w: %q requires a template source", ErrUnknownTemplate, name)
	}
	return m.ensureTemplateOpts(ctx, team, name, cfg.Wait, prewarm, opts, build)
}

func (m *Manager) buildShapedTemplate(ctx context.Context, name, rootfs, baseVersion string, size Size, maker ShapedTemplateMaker) (teamTemplateInfo, error) {
	// The base's disk at its apparent size: the golden's warm-up may fill its holes before the rewrite makes the second
	// copy, so the build may take the whole disk twice.
	rootMiB, err := apparentMiBOf(rootfs)
	if err != nil {
		return teamTemplateInfo{}, err
	}
	// The golden's disk and memory may each have a second copy during rewrite or working set recording.
	release, err := m.reserveBoot(ctx, name, size, 2*rootMiB+2*size.MemMiB+diskSlackMiB)
	if err != nil {
		return teamTemplateInfo{}, fmt.Errorf("%w: %v", ErrTemplateCapacity, err)
	}
	defer release()
	disk, err := maker.MakeShapedTemplate(ctx, "", name, rootfs, size, baseVersion)
	if err != nil {
		return teamTemplateInfo{}, err
	}
	return teamTemplateInfo{size: size, diskMiB: disk, lastUsed: time.Now()}, nil
}

func (m *Manager) reloadShapedTemplates() {
	maker, ok := m.rt.(ShapedTemplateMaker)
	if !ok {
		return
	}
	loaded := maker.LoadShapedTemplates()
	var seed []teamTemplate
	m.tt.mu.Lock()
	for _, l := range loaded {
		base, size, valid := ParseShapedTemplate(l.Name)
		if !valid || l.Size != size || m.known[l.Name] ||
			(l.Team != "" && !IsTeamTemplateName(base) && !IsFirstCreateTemplateName(base)) {
			continue
		}
		_, _, teamTemplateFlag, enabled := m.shapedTemplate(l.Name)
		stale := enabled && !teamTemplateFlag && l.Team == "" &&
			(l.BaseVersion == "" || l.BaseVersion != m.o.Shapes.BaseVersions[base])
		recoverOnly := !enabled || teamTemplateFlag != (l.Team != "") || stale
		m.tt.ready[l.Name] = teamTemplateInfo{team: l.Team, size: l.Size, diskMiB: l.DiskMiB, lastUsed: time.Now(),
			recoverOnly: recoverOnly, stale: stale, startHeldBack: m.firstCreateStartHeldBack(l.Team, l.Name)}
		if !recoverOnly && l.Team != "" && !isFirstCreateGolden(l.Name) {
			seed = append(seed, teamTemplate{team: l.Team, template: l.Name})
		}
	}
	m.tt.mu.Unlock()
	// Seed prewarmed ready clones after releasing m.tt.mu so notePrewarmed keeps m.mu -> m.tt.mu lock order.
	for _, k := range seed {
		m.notePrewarmed(k.team, k.template)
	}
}

// shapedTemplatesInUse is the shaped templates of the sandboxes on this host (running, warm, paused or local). New
// sandboxes never start from a recovery-only golden, so one missing here stays unused: a snapshot read before tt.mu
// may only overstate what is in use.
func (m *Manager) shapedTemplatesInUse() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	used := map[string]bool{}
	for _, s := range m.live {
		if isShapedTemplate(s.template) {
			used[s.template] = true
		}
	}
	for k, n := range m.teamFilling {
		if n > 0 && isShapedTemplate(k.template) {
			used[k.template] = true
		}
	}
	return used
}
