package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Config is the CLI's saved login (~/.config/blinkvm/config.json on Linux, mode 0600).
type Config struct {
	URL          string `json:"url,omitempty"`
	Token        string `json:"token,omitempty"`
	RunnersToken string `json:"runnersToken,omitempty"`
	// TeamName is the team the saved key belongs to, from the one-click sign-in (the usage answer has only its id).
	TeamName string `json:"teamName,omitempty"`
}

// oldCLINames are the names the CLI was released under before (sdk-v0.1.0 shipped as blink-sandbox). A login saved
// in their folder is read when the current folder has none; `login` writes the current folder.
var oldCLINames = []string{"blink-sandbox"}

func userConfigDir() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		dir = filepath.Join(os.Getenv("HOME"), ".config")
	}
	return dir
}

func configPath() string {
	if p := os.Getenv("BLINK_SANDBOX_CONFIG"); p != "" {
		return p
	}
	return filepath.Join(userConfigDir(), cliName, "config.json")
}

func loadConfig() Config {
	var c Config
	paths := []string{configPath()}
	if os.Getenv("BLINK_SANDBOX_CONFIG") == "" {
		for _, n := range oldCLINames {
			paths = append(paths, filepath.Join(userConfigDir(), n, "config.json"))
		}
	}
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(b, &c)
			return c
		}
	}
	return c
}

func saveConfig(c Config) error {
	p := configPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(p, append(b, '\n'), 0o600)
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// APIError is an error answer from the API. Fix is the API's one-sentence remedy, when it sends one.
type APIError struct {
	Status    int
	Code      string
	Message   string
	Fix       string
	Retryable bool
	Scope     string
}

func (e *APIError) Error() string { return fmt.Sprintf("%s (%d): %s", e.Code, e.Status, e.Message) }

type Client struct {
	URL          string
	Token        string
	RunnersToken string
	HTTP         *http.Client
	Verbose      bool
	VerboseOut   io.Writer
	Masker       *secretMasker
}

func (c *Client) masker() *secretMasker {
	if c == nil {
		return nil
	}
	return c.Masker
}

func (c *Client) addSecrets(secrets map[string]string) {
	if c == nil || len(secrets) == 0 {
		return
	}
	if c.Masker == nil {
		c.Masker = newSecretMasker()
	}
	c.Masker.addMap(secrets)
}

func (c *Client) maskError(s string) string {
	if c == nil || c.Masker == nil {
		return scrubAuthTokens(s)
	}
	return c.Masker.maskError(s)
}

func (c *Client) logVerbose(format string, args ...any) {
	if c == nil || !c.Verbose {
		return
	}
	out := c.VerboseOut
	if out == nil {
		out = os.Stderr
	}
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintln(out, c.maskError(msg))
}

func newClient(g globals) (*Client, error) {
	cfg := loadConfig()
	m := g.masker
	if m == nil {
		m = newSecretMasker()
	}
	// After --token and the environment, a key in ./.env.local or ./.env (what `init` writes) comes before the saved
	// login. The project file gives only the key: the URL resolves as it always has.
	fileKey := ""
	if firstNonEmpty(g.token, os.Getenv("BLINK_SANDBOX_API_KEY"), os.Getenv("SANDBOX_API_KEY")) == "" {
		fileKey, _ = projectKey()
	}
	c := &Client{
		URL:          strings.TrimRight(firstNonEmpty(g.url, os.Getenv("BLINK_SANDBOX_URL"), os.Getenv("SANDBOX_API_URL"), cfg.URL), "/"),
		Token:        firstNonEmpty(g.token, os.Getenv("BLINK_SANDBOX_API_KEY"), os.Getenv("SANDBOX_API_KEY"), fileKey, cfg.Token),
		RunnersToken: firstNonEmpty(os.Getenv("BLINK_RUNNERS_TOKEN"), os.Getenv("USAGE_TOKEN"), cfg.RunnersToken),
		HTTP:         &http.Client{Timeout: 0},
		Verbose:      g.verbose,
		Masker:       m,
	}
	m.addCredential(c.Token)
	m.addCredential(c.RunnersToken)
	// A key from --token or BLINK_SANDBOX_API_KEY with no URL anywhere is a hosted key: use the hosted API, as the SDKs
	// do. The older SANDBOX_API_KEY belongs to a self-hosted deployment and still needs its URL.
	if c.URL == "" && firstNonEmpty(g.token, os.Getenv("BLINK_SANDBOX_API_KEY"), fileKey) != "" {
		c.URL = hostedAPIURL
	}
	if c.URL == "" {
		return nil, errNoLogin
	}
	return c, nil
}

// hostedAPIURL is the hosted API, used when a hosted key comes with no URL and by `login` without --url.
const hostedAPIURL = "https://api.blinkvm.dev"

// errNoLogin is a CLI with no key: hosted first (most users), a self-hosted controller's URL only in the fix after it.
var errNoLogin = errors.New("not logged in: run `" + cliName + " login` (one Approve click in the browser) or set BLINK_SANDBOX_API_KEY")

// do sends one request with retries for transient failures on idempotent methods.
func (c *Client) do(method, path string, query url.Values, body any, token string) (*http.Response, error) {
	return c.doCtx(context.Background(), method, path, query, body, token)
}

func (c *Client) doCtx(ctx context.Context, method, path string, query url.Values, body any, token string) (*http.Response, error) {
	if token == "" {
		token = c.Token
	}
	u := c.URL + path
	if strings.HasPrefix(path, "http") {
		u = path
	}
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var payload []byte
	var reader io.Reader
	contentType := ""
	switch b := body.(type) {
	case nil:
	case []byte:
		payload, contentType = b, "application/octet-stream"
	case io.Reader:
		reader, contentType = b, "application/octet-stream"
	default:
		payload, _ = json.Marshal(b)
		contentType = "application/json"
	}
	idempotent := method == "GET" || method == "DELETE" || method == "PUT"
	attempts := 1
	if idempotent && reader == nil {
		attempts = 4
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			time.Sleep(time.Duration(250<<i) * time.Millisecond)
		}
		r := reader
		if payload != nil {
			r = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, r)
		if err != nil {
			return nil, errors.New(c.maskError(err.Error()))
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		req.Header.Set("User-Agent", cliName+"-cli/"+version)
		res, err := c.HTTP.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			c.logVerbose("%s %s -> error: %s", method, redactURL(u), err.Error())
			lastErr = errors.New(c.maskError(err.Error()))
			continue
		}
		c.logVerbose("%s %s -> %d", method, redactURL(u), res.StatusCode)
		if (res.StatusCode == 429 || res.StatusCode >= 502) && i < attempts-1 {
			res.Body.Close()
			lastErr = fmt.Errorf("HTTP %d", res.StatusCode)
			continue
		}
		if res.StatusCode >= 400 {
			defer res.Body.Close()
			raw, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
			var e struct {
				Error struct {
					Code      string `json:"code"`
					Message   string `json:"message"`
					Fix       string `json:"fix"`
					Retryable bool   `json:"retryable"`
					Scope     string `json:"scope"`
				} `json:"error"`
			}
			if json.Unmarshal(raw, &e) == nil && e.Error.Code != "" {
				return nil, &APIError{
					Status:    res.StatusCode,
					Code:      e.Error.Code,
					Message:   c.maskError(e.Error.Message),
					Fix:       c.maskError(e.Error.Fix),
					Retryable: e.Error.Retryable,
					Scope:     e.Error.Scope,
				}
			}
			return nil, &APIError{Status: res.StatusCode, Code: "error", Message: c.maskError(strings.TrimSpace(string(raw)))}
		}
		return res, nil
	}
	return nil, lastErr
}

func (c *Client) json(method, path string, query url.Values, body, out any) error {
	return c.jsonCtx(context.Background(), method, path, query, body, out)
}

func (c *Client) jsonCtx(ctx context.Context, method, path string, query url.Values, body, out any) error {
	res, err := c.doCtx(ctx, method, path, query, body, "")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if out == nil || res.StatusCode == 204 {
		_, _ = io.Copy(io.Discard, res.Body)
		return nil
	}
	return json.NewDecoder(res.Body).Decode(out)
}

// stream reads NDJSON events until the body ends.
func stream(r io.Reader, fn func(map[string]any) bool) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev map[string]any
		if json.Unmarshal(line, &ev) != nil {
			continue
		}
		if !fn(ev) {
			return nil
		}
	}
	return sc.Err()
}
