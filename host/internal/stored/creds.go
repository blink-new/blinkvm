package stored

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// InstanceCredentials hands blink-store the host's instance role credentials. blink-store reads only
// AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN, and a launched host has no credentials but its
// instance role, so the daemon reads them from the instance metadata service (IMDSv2: a session token first) and passes
// them in blink-store's environment only, never on a command line or a disk. From 10 minutes before they expire (the
// role's credentials last about 6 hours) they are read again in the background, one read at a time and less often
// after each failure, while the ones held still serve every call at once; only a call with none valid waits for a read.
type InstanceCredentials struct {
	// BaseURL is the metadata service (tests); "" is http://169.254.169.254.
	BaseURL string
	// Client is the HTTP client (tests); nil uses imdsClient.
	Client *http.Client

	mu  sync.Mutex
	env []string
	exp time.Time
	now func() time.Time
	// refreshing is a background read running; failures and retryAt space the next one after a failed read.
	refreshing bool
	failures   int
	retryAt    time.Time
	// reading is held by every read of the metadata service, so there is one at a time.
	reading sync.Mutex
}

const (
	imdsBaseURL = "http://169.254.169.254"
	// credsEarly reads credentials again this long before they expire.
	credsEarly = 10 * time.Minute
	// credsRetry and credsRetryMax space background reads after a failure: 5 seconds, doubling, at most a minute.
	credsRetry    = 5 * time.Second
	credsRetryMax = time.Minute
)

func (c *InstanceCredentials) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// Env is blink-store's credential environment: the three AWS_* variables of the instance role. Credentials held and
// not expired answer at once; from 10 minutes before they expire a background read replaces them.
func (c *InstanceCredentials) Env(ctx context.Context) ([]string, error) {
	c.mu.Lock()
	now := c.clock()
	if c.env != nil && now.Before(c.exp) {
		env := c.env
		if !now.Before(c.exp.Add(-credsEarly)) && !c.refreshing && !now.Before(c.retryAt) {
			c.refreshing = true
			go c.refresh()
		}
		c.mu.Unlock()
		return env, nil
	}
	c.mu.Unlock()
	// None valid: read them now, one read at a time; a read that finished meanwhile serves this call too.
	c.reading.Lock()
	defer c.reading.Unlock()
	c.mu.Lock()
	if c.env != nil && c.clock().Before(c.exp) {
		env := c.env
		c.mu.Unlock()
		return env, nil
	}
	c.mu.Unlock()
	env, exp, err := c.fetch(ctx)
	if err != nil {
		return nil, fmt.Errorf("instance role credentials: %w", err)
	}
	c.mu.Lock()
	c.env, c.exp, c.failures, c.retryAt = env, exp, 0, time.Time{}
	c.mu.Unlock()
	return env, nil
}

// refresh reads the credentials again in the background; a failure keeps the ones held, which serve until they expire.
func (c *InstanceCredentials) refresh() {
	c.reading.Lock()
	defer c.reading.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	env, exp, err := c.fetch(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refreshing = false
	if err != nil {
		c.failures++
		wait := credsRetry << min(c.failures-1, 4)
		c.retryAt = c.clock().Add(min(wait, credsRetryMax))
		log.Printf("stored: instance role credentials not read again (%v); the ones held serve until %s", err,
			c.exp.UTC().Format(time.RFC3339))
		return
	}
	c.env, c.exp, c.failures, c.retryAt = env, exp, 0, time.Time{}
}

// imdsClient talks to the metadata service directly: never through a proxy the environment names, and never
// following a redirect, so the credentials it answers go nowhere else.
var imdsClient = &http.Client{
	Timeout:       2 * time.Second,
	Transport:     &http.Transport{Proxy: nil},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (c *InstanceCredentials) base() string {
	if c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return imdsBaseURL
}

func (c *InstanceCredentials) client() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return imdsClient
}

func (c *InstanceCredentials) get(ctx context.Context, method, path, token string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base()+path, nil)
	if err != nil {
		return nil, err
	}
	if token == "" {
		req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "21600")
	} else {
		req.Header.Set("X-aws-ec2-metadata-token", token)
	}
	res, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s %s: HTTP %d", method, path, res.StatusCode)
	}
	return b, nil
}

func (c *InstanceCredentials) fetch(ctx context.Context) ([]string, time.Time, error) {
	tok, err := c.get(ctx, http.MethodPut, "/latest/api/token", "")
	if err != nil {
		return nil, time.Time{}, err
	}
	token := strings.TrimSpace(string(tok))
	roles, err := c.get(ctx, http.MethodGet, "/latest/meta-data/iam/security-credentials/", token)
	if err != nil {
		return nil, time.Time{}, err
	}
	role := strings.TrimSpace(strings.SplitN(strings.TrimSpace(string(roles)), "\n", 2)[0])
	if role == "" || strings.ContainsAny(role, "/?#") {
		return nil, time.Time{}, errors.New("the instance has no role")
	}
	raw, err := c.get(ctx, http.MethodGet, "/latest/meta-data/iam/security-credentials/"+role, token)
	if err != nil {
		return nil, time.Time{}, err
	}
	var v struct {
		Code            string
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string
		Token           string
		Expiration      time.Time
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, time.Time{}, errors.New("the role's credentials do not parse")
	}
	if v.Code != "Success" || v.AccessKeyID == "" || v.SecretAccessKey == "" {
		return nil, time.Time{}, fmt.Errorf("the role's credentials are not usable (%q)", v.Code)
	}
	env := []string{"AWS_ACCESS_KEY_ID=" + v.AccessKeyID, "AWS_SECRET_ACCESS_KEY=" + v.SecretAccessKey}
	if v.Token != "" {
		env = append(env, "AWS_SESSION_TOKEN="+v.Token)
	}
	return env, v.Expiration, nil
}
