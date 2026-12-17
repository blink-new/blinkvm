package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

const (
	defaultIMDSBaseURL  = "http://169.254.169.254"
	defaultSpotPollRate = 5 * time.Second
	spotSendTimeout     = 10 * time.Second
)

// validateIMDSBaseURL restricts ODR_IMDS_URL overrides to the EC2 IMDS address or loopback hosts.
func validateIMDSBaseURL(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return defaultIMDSBaseURL
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		log.Printf("warning: ignoring invalid ODR_IMDS_URL %q", raw)
		return defaultIMDSBaseURL
	}
	host := strings.ToLower(u.Hostname())
	if host == "169.254.169.254" || host == "localhost" {
		return trimmed
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsLoopback() {
		return trimmed
	}
	log.Printf("warning: ignoring non-loopback ODR_IMDS_URL host %q", host)
	return defaultIMDSBaseURL
}

// SpotNotice represents an EC2 IMDSv2 Spot two-minute interruption notice
// (`GET /latest/meta-data/spot/instance-action`).
type SpotNotice struct {
	Action string    `json:"action"`
	Time   time.Time `json:"time"`
	Raw    string    `json:"-"`
}

func (n SpotNotice) summary() string {
	if n.Action != "" {
		return "Spot " + n.Action + " notice"
	}
	if s := strings.TrimSpace(n.Raw); s != "" {
		return "Spot interruption: " + s
	}
	return "Spot interruption notice"
}

func parseSpotNotice(body string) SpotNotice {
	n := SpotNotice{Raw: strings.TrimSpace(body)}
	var payload struct {
		Action string `json:"action"`
		Time   string `json:"time"`
	}
	if json.Unmarshal([]byte(body), &payload) == nil {
		n.Action = strings.TrimSpace(payload.Action)
		if payload.Time != "" {
			if parsed, err := time.Parse(time.RFC3339, payload.Time); err == nil {
				n.Time = parsed.UTC()
			}
		}
	}
	return n
}

// SpotWatcher polls AWS IMDSv2 for a two-minute Spot interruption notice and also exposes a deterministic Trigger hook
// for unit and lab tests (issue 118).
type SpotWatcher struct {
	BaseURL      string
	PollInterval time.Duration
	Client       *http.Client
	OnInterrupt  func(SpotNotice)

	once sync.Once
}

func newSpotWatcher(onInterrupt func(SpotNotice)) *SpotWatcher {
	return &SpotWatcher{
		BaseURL:      validateIMDSBaseURL(os.Getenv("ODR_IMDS_URL")),
		PollInterval: defaultSpotPollRate,
		Client:       &http.Client{Timeout: 2 * time.Second},
		OnInterrupt:  onInterrupt,
	}
}

// Trigger delivers a simulated or observed Spot interruption notice at most once.
func (w *SpotWatcher) Trigger(notice SpotNotice) bool {
	fired := false
	w.once.Do(func() {
		fired = true
		if w.OnInterrupt != nil {
			w.OnInterrupt(notice)
		}
	})
	return fired
}

func (w *SpotWatcher) client() *http.Client {
	if w.Client != nil {
		return w.Client
	}
	return &http.Client{Timeout: 2 * time.Second}
}

func (w *SpotWatcher) baseURL() string {
	if w.BaseURL != "" {
		return validateIMDSBaseURL(w.BaseURL)
	}
	return defaultIMDSBaseURL
}

func (w *SpotWatcher) fetchToken(ctx context.Context) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, w.baseURL()+"/latest/api/token", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "21600")
	res, err := w.client().Do(req)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	return strings.TrimSpace(string(b))
}

func (w *SpotWatcher) pollAction(ctx context.Context, token string) (string, int) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.baseURL()+"/latest/meta-data/spot/instance-action", nil)
	if err != nil {
		return "", 0
	}
	if token != "" {
		req.Header.Set("X-aws-ec2-metadata-token", token)
	}
	res, err := w.client().Do(req)
	if err != nil {
		return "", 0
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	return string(b), res.StatusCode
}

// Run polls IMDSv2 until a Spot interruption notice arrives or ctx is canceled.
func (w *SpotWatcher) Run(ctx context.Context) {
	interval := w.PollInterval
	if interval <= 0 {
		interval = defaultSpotPollRate
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	token := w.fetchToken(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			body, code := w.pollAction(ctx, token)
			if code == http.StatusUnauthorized {
				token = w.fetchToken(ctx)
				if token != "" {
					body, code = w.pollAction(ctx, token)
				}
			}
			if code == http.StatusOK {
				notice := parseSpotNotice(body)
				log.Printf("spot interruption notice: %s", notice.Raw)
				w.Trigger(notice)
				return
			}
		}
	}
}

// flushAndMarkInterrupted writes a final best-effort incremental checkpoint for every sandbox on this host, marks them
// interrupted while preserving their checkpoint pointers, triggers an immediate host report, and sends a
// spot-interrupted control frame to the controller.
func flushAndMarkInterrupted(
	ctx context.Context,
	deadline time.Time,
	notice SpotNotice,
	sandboxes *sbx.Manager,
	sto *stored.Stored,
	send func(context.Context, control.Msg) error,
	reportNow func(),
) (interruptedIDs, incompleteIDs []string) {
	sendBounded := func(msg control.Msg) {
		if send == nil {
			return
		}
		if !notice.Time.IsZero() {
			msg.NoticeTime = notice.Time.UTC().Format(time.RFC3339)
		}
		sctx, scancel := context.WithTimeout(context.WithoutCancel(ctx), spotSendTimeout)
		defer scancel()
		if err := send(sctx, msg); err != nil {
			log.Printf("spot-interrupted: send to controller: %v", err)
		}
	}
	// Alert the controller immediately so it marks the host draining right away instead of waiting out the flush window.
	// State "flushing" lets the controller drain placement without fencing final checkpoint uploads mid-flight.
	var initialIDs []string
	if sandboxes != nil {
		// No idle pause or timer wake from here on: the flush's two passes (warm and paused sandboxes to local, then
		// running checkpoints of the active ones) must each find a sandbox as it is.
		sandboxes.StopIdling()
		for _, owned := range sandboxes.All() {
			initialIDs = append(initialIDs, owned.ID)
		}
		slices.Sort(initialIDs)
	}
	sendBounded(control.Msg{
		Type:   "spot-interrupted",
		State:  "flushing",
		Reason: notice.summary(),
		IDs:    initialIDs,
	})
	fctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if sto != nil {
		left := checkpointAllAndFlush(fctx, deadline, sandboxes, sto)
		incompleteIDs = make([]string, 0, len(left))
		for _, r := range left {
			incompleteIDs = append(incompleteIDs, r.ID)
		}
		slices.Sort(incompleteIDs)
	} else if sandboxes != nil {
		sandboxes.CheckpointAll(fctx)
	}
	if sandboxes != nil {
		interruptedIDs = sandboxes.MarkInterrupted(notice.summary(), notice.Time)
	}
	if reportNow != nil {
		reportNow()
	}
	sendBounded(control.Msg{
		Type:       "spot-interrupted",
		State:      sbx.StateInterrupted,
		Reason:     notice.summary(),
		IDs:        interruptedIDs,
		Incomplete: incompleteIDs,
	})
	return interruptedIDs, incompleteIDs
}
