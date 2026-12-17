package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"

	"golang.org/x/term"
)

const maxSecretRuleValueBytes = 16 << 10

var (
	secretRuleNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,127}$`)
	sandboxIDRe      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,80}$`)
	readPassword     = term.ReadPassword
	errBadArgCount   = errors.New("unexpected number of arguments")
)

// secretRuleOutput deliberately omits any `Value` field so `--json` can never echo a secret value.
type secretRuleOutput struct {
	Name        string   `json:"name"`
	Placeholder string   `json:"placeholder"`
	Hosts       []string `json:"hosts"`
	Header      string   `json:"header"`
	Prefix      string   `json:"prefix"`
	Kind        string   `json:"kind"`
	Provider    string   `json:"provider,omitempty"`
	CreatedAt   string   `json:"createdAt"`
	UpdatedAt   string   `json:"updatedAt"`
}

type secretRuleListOutput struct {
	Rules     []secretRuleOutput `json:"rules"`
	AIEnabled bool               `json:"aiEnabled"`
}

type aiProviderUsageOutput struct {
	Provider        string `json:"provider"`
	Requests        int64  `json:"requests"`
	BlockedRequests int64  `json:"blockedRequests,omitempty"`
	InputTokens     int64  `json:"inputTokens"`
	OutputTokens    int64  `json:"outputTokens"`
	TotalTokens     int64  `json:"totalTokens"`
}

type aiModelUsageOutput struct {
	Provider     string `json:"provider"`
	Model        string `json:"model"`
	Requests     int64  `json:"requests"`
	InputTokens  int64  `json:"inputTokens"`
	OutputTokens int64  `json:"outputTokens"`
	TotalTokens  int64  `json:"totalTokens"`
}

type aiUsageOutput struct {
	SandboxID       string                           `json:"sandboxId"`
	AIEnabled       bool                             `json:"aiEnabled"`
	Requests        int64                            `json:"requests"`
	BlockedRequests int64                            `json:"blockedRequests"`
	InputTokens     int64                            `json:"inputTokens"`
	OutputTokens    int64                            `json:"outputTokens"`
	TotalTokens     int64                            `json:"totalTokens"`
	ByProvider      map[string]aiProviderUsageOutput `json:"byProvider"`
	ByModel         map[string]aiModelUsageOutput    `json:"byModel,omitempty"`
	UpdatedAt       string                           `json:"updatedAt,omitempty"`
}

func validateSecretRuleName(name string) error {
	if !secretRuleNameRe.MatchString(name) {
		return usageErr("invalid secret rule name: must start with a letter or underscore and use letters, digits, underscores or hyphens (1-128 chars)")
	}
	return nil
}

func validateSandboxID(id string) error {
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\") || !sandboxIDRe.MatchString(id) {
		return usageErr("invalid sandbox id")
	}
	return nil
}

func redactSecretError(err error, values ...string) error {
	if err == nil {
		return nil
	}
	hasShort := false
	seen := map[string]struct{}{}
	add := func(s string) {
		if len(s) >= 4 {
			seen[s] = struct{}{}
		}
	}
	for _, v := range values {
		if len(v) >= 1 && len(v) < 4 {
			hasShort = true
			continue
		}
		if len(v) < 4 {
			continue
		}
		add(v)
		if jb, jerr := json.Marshal(v); jerr == nil && len(jb) >= 2 {
			add(string(jb[1 : len(jb)-1]))
		}
		add(url.QueryEscape(v))
		add(url.PathEscape(v))
		add(base64.StdEncoding.EncodeToString([]byte(v)))
		add(base64.RawURLEncoding.EncodeToString([]byte(v)))
	}
	needles := make([]string, 0, len(seen))
	for n := range seen {
		needles = append(needles, n)
	}
	sort.Slice(needles, func(i, j int) bool { return len(needles[i]) > len(needles[j]) })
	scrub := func(s string) string {
		for _, n := range needles {
			if strings.Contains(s, n) {
				s = strings.ReplaceAll(s, n, "[REDACTED]")
			}
		}
		return s
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		cp := *apiErr
		if hasShort {
			cp.Message = fmt.Sprintf("request failed (HTTP %d)", cp.Status)
			cp.Fix = ""
		} else {
			cp.Message = scrub(cp.Message)
			cp.Fix = scrub(cp.Fix)
		}
		return &cp
	}
	if hasShort {
		return errors.New("request failed")
	}
	return errors.New(scrub(err.Error()))
}

// resolveOptionalID extracts an optional sandbox id from positionals when `restCount` trailing arguments are expected.
// Accepts explicit sbx_* or host sandbox ids, `@last`, or falls back to the terminal's last sandbox when omitted.
// Preserves takeID's hint error when no sandbox id is supplied and none is stored.
func resolveOptionalID(pos []string, restCount int) (string, []string, error) {
	if len(pos) == restCount+1 {
		if pos[0] == "@last" {
			return takeID(pos)
		}
		return pos[0], pos[1:], nil
	}
	if len(pos) == restCount {
		if restCount > 0 && (strings.HasPrefix(pos[0], "sbx_") || pos[0] == "@last") {
			return "", nil, errBadArgCount
		}
		id, _, err := takeID(nil)
		if err != nil {
			return "", nil, err
		}
		return id, pos, nil
	}
	return "", nil, errBadArgCount
}

// readSecretValue reads a write-only secret value from `--value` (`-` reads stdin without echo on a TTY),
// piped stdin, or a hidden TTY prompt.
func readSecretValue(flagVal string, flagSet bool, stdin io.Reader, isTTY bool) (string, error) {
	if flagSet && flagVal != "-" {
		if flagVal == "" {
			return "", usageErr("secret value must not be empty")
		}
		if len(flagVal) > maxSecretRuleValueBytes {
			return "", usageErr(fmt.Sprintf("secret value exceeds maximum length of %d bytes", maxSecretRuleValueBytes))
		}
		fmt.Fprintln(os.Stderr, "warning: passing --value on the command line may expose the secret in shell history or process lists; prefer --value -")
		return flagVal, nil
	}
	if (!flagSet || flagVal == "-") && isTTY {
		fmt.Fprint(os.Stderr, "Secret value: ")
		b, err := readPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		val := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
		if val == "" {
			return "", usageErr("secret value must not be empty")
		}
		if len(val) > maxSecretRuleValueBytes {
			return "", usageErr(fmt.Sprintf("secret value exceeds maximum length of %d bytes", maxSecretRuleValueBytes))
		}
		return val, nil
	}
	b, err := io.ReadAll(io.LimitReader(stdin, maxSecretRuleValueBytes+3))
	if err != nil {
		return "", err
	}
	val := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if len(val) > maxSecretRuleValueBytes {
		return "", usageErr(fmt.Sprintf("secret value from stdin exceeds maximum length of %d bytes", maxSecretRuleValueBytes))
	}
	if val == "" {
		return "", usageErr("secret value from stdin is empty")
	}
	return val, nil
}

func secretRuleCmd(g globals, c *Client, args []string) error {
	return secretRuleCmdWithStdin(g, c, args, os.Stdin, term.IsTerminal(int(os.Stdin.Fd())))
}

func secretRuleCmdWithStdin(g globals, c *Client, args []string, stdin io.Reader, isTTY bool) error {
	if len(args) == 0 {
		return usageErr("usage: " + cliName + " secret-rule set|list|delete ...")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "set":
		return secretRuleSet(g, c, rest, stdin, isTTY)
	case "list", "ls":
		return secretRuleList(g, c, rest)
	case "delete", "rm":
		return secretRuleDelete(g, c, rest)
	}
	return usageErr("usage: " + cliName + " secret-rule set|list|delete ...")
}

func secretRuleSet(g globals, c *Client, args []string, stdin io.Reader, isTTY bool) error {
	fs := flag.NewFlagSet("secret-rule set", flag.ContinueOnError)
	var hostsFlag, hostFlag multi
	fs.Var(&hostsFlag, "hosts", "")
	fs.Var(&hostFlag, "host", "")
	valFlag := fs.String("value", "", "")
	placeholder := fs.String("placeholder", "", "")
	header := fs.String("header", "", "")
	prefix := fs.String("prefix", "", "")
	kind := fs.String("kind", "", "")
	provider := fs.String("provider", "", "")

	pos, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	id, trailing, err := resolveOptionalID(pos, 1)
	if err != nil {
		if errors.Is(err, errBadArgCount) {
			return usageErr("usage: " + cliName + " secret-rule set [id] NAME --hosts HOST[,HOST...] [--value VAL|-] [--header HDR] [--prefix PFX] [--placeholder TOK] [--kind header|ai-provider] [--provider NAME]")
		}
		return err
	}
	if err := validateSandboxID(id); err != nil {
		return err
	}
	name := trailing[0]
	if err := validateSecretRuleName(name); err != nil {
		return err
	}

	var hosts []string
	for _, group := range hostsFlag {
		for _, part := range strings.Split(group, ",") {
			if part != "" {
				hosts = append(hosts, part)
			}
		}
	}
	for _, h := range hostFlag {
		if h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		return usageErr("at least one host is required (--hosts api.openai.com)")
	}

	valueProvided := false
	prefixProvided := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "value" {
			valueProvided = true
		}
		if f.Name == "prefix" {
			prefixProvided = true
		}
	})

	value, err := readSecretValue(*valFlag, valueProvided, stdin, isTTY)
	if err != nil {
		return err
	}

	body := map[string]any{
		"value": value,
		"hosts": hosts,
	}
	if *placeholder != "" {
		body["placeholder"] = *placeholder
	}
	if *header != "" {
		body["header"] = *header
	}
	if prefixProvided {
		body["prefix"] = *prefix
	}
	if *kind != "" {
		body["kind"] = *kind
	}
	if *provider != "" {
		body["provider"] = *provider
	}

	var v secretRuleOutput
	path := "/v1/sandboxes/" + url.PathEscape(id) + "/secret-rules/" + url.PathEscape(name)
	if err := c.json("PUT", path, nil, body, &v); err != nil {
		return redactSecretError(err, value)
	}
	if g.json {
		printJSON(v)
		return nil
	}
	extra := ""
	if v.Provider != "" {
		extra = " provider=" + v.Provider
	}
	fmt.Printf("%s  placeholder=%s  hosts=%s  header=%s  kind=%s%s\n",
		v.Name, v.Placeholder, strings.Join(v.Hosts, ","), v.Header, v.Kind, extra)
	return nil
}

func secretRuleList(g globals, c *Client, args []string) error {
	pos, _, err := parse(flag.NewFlagSet("secret-rule list", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	id, _, err := resolveOptionalID(pos, 0)
	if err != nil {
		if errors.Is(err, errBadArgCount) {
			return usageErr("usage: " + cliName + " secret-rule list [id]")
		}
		return err
	}
	if err := validateSandboxID(id); err != nil {
		return err
	}
	var v secretRuleListOutput
	if err := c.json("GET", "/v1/sandboxes/"+url.PathEscape(id)+"/secret-rules", nil, nil, &v); err != nil {
		return err
	}
	if v.Rules == nil {
		v.Rules = []secretRuleOutput{}
	}
	if g.listJSON() {
		printJSON(v)
		return nil
	}
	if len(v.Rules) == 0 {
		fmt.Printf("no secret rules (ai-access=%s)\n", enabledWord(v.AIEnabled))
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tPLACEHOLDER\tHOSTS\tHEADER\tKIND\tPROVIDER")
	for _, r := range v.Rules {
		provider := r.Provider
		if provider == "" {
			provider = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			r.Name, r.Placeholder, strings.Join(r.Hosts, ","), r.Header, r.Kind, provider)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "ai-access: %s\n", enabledWord(v.AIEnabled))
	return nil
}

func secretRuleDelete(g globals, c *Client, args []string) error {
	pos, _, err := parse(flag.NewFlagSet("secret-rule delete", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	id, trailing, err := resolveOptionalID(pos, 1)
	if err != nil {
		if errors.Is(err, errBadArgCount) {
			return usageErr("usage: " + cliName + " secret-rule delete [id] NAME")
		}
		return err
	}
	if err := validateSandboxID(id); err != nil {
		return err
	}
	name := trailing[0]
	if err := validateSecretRuleName(name); err != nil {
		return err
	}
	var v struct {
		Deleted string `json:"deleted"`
	}
	path := "/v1/sandboxes/" + url.PathEscape(id) + "/secret-rules/" + url.PathEscape(name)
	if err := c.json("DELETE", path, nil, nil, &v); err != nil {
		return err
	}
	if g.json {
		printJSON(v)
		return nil
	}
	fmt.Println(name, "deleted")
	return nil
}

func aiAccessCmd(g globals, c *Client, args []string) error {
	pos, _, err := parse(flag.NewFlagSet("ai-access", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	id, trailing, err := resolveOptionalID(pos, 1)
	if err != nil {
		if errors.Is(err, errBadArgCount) {
			return usageErr("usage: " + cliName + " ai-access [id] on|off")
		}
		return err
	}
	if err := validateSandboxID(id); err != nil {
		return err
	}
	var enabled bool
	switch strings.ToLower(trailing[0]) {
	case "on", "enable", "enabled", "true":
		enabled = true
	case "off", "disable", "disabled", "false":
		enabled = false
	default:
		return usageErr("usage: " + cliName + " ai-access [id] on|off")
	}
	var v map[string]any
	if err := c.json("PATCH", "/v1/sandboxes/"+url.PathEscape(id)+"/ai-access", nil, map[string]any{"enabled": enabled}, &v); err != nil {
		return err
	}
	if g.json {
		printJSON(v)
		return nil
	}
	fmt.Printf("%s ai-access %s\n", id, enabledWord(enabled))
	return nil
}

func aiUsageCmd(g globals, c *Client, args []string) error {
	pos, _, err := parse(flag.NewFlagSet("ai-usage", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	id, _, err := resolveOptionalID(pos, 0)
	if err != nil {
		if errors.Is(err, errBadArgCount) {
			return usageErr("usage: " + cliName + " ai-usage [id]")
		}
		return err
	}
	if err := validateSandboxID(id); err != nil {
		return err
	}
	var v aiUsageOutput
	if err := c.json("GET", "/v1/sandboxes/"+url.PathEscape(id)+"/ai-usage", nil, nil, &v); err != nil {
		return err
	}
	if v.ByProvider == nil {
		v.ByProvider = map[string]aiProviderUsageOutput{}
	}
	if g.listJSON() {
		printJSON(v)
		return nil
	}
	fmt.Printf("sandbox %s  ai-access=%s  requests=%d  input=%d  output=%d  total=%d  blocked=%d\n",
		id, enabledWord(v.AIEnabled),
		v.Requests, v.InputTokens, v.OutputTokens, v.TotalTokens, v.BlockedRequests)
	if len(v.ByProvider) > 0 {
		names := make([]string, 0, len(v.ByProvider))
		for k := range v.ByProvider {
			names = append(names, k)
		}
		sort.Strings(names)
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "PROVIDER\tREQUESTS\tINPUT\tOUTPUT\tTOTAL\tBLOCKED")
		for _, p := range names {
			m := v.ByProvider[p]
			label := m.Provider
			if label == "" {
				label = p
			}
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\n",
				label, m.Requests, m.InputTokens, m.OutputTokens, m.TotalTokens, m.BlockedRequests)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if len(v.ByModel) > 0 {
		keys := make([]string, 0, len(v.ByModel))
		for k := range v.ByModel {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "MODEL\tPROVIDER\tREQUESTS\tINPUT\tOUTPUT\tTOTAL")
		for _, k := range keys {
			m := v.ByModel[k]
			model := m.Model
			if model == "" {
				model = k
			}
			fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%d\n",
				model, m.Provider, m.Requests, m.InputTokens, m.OutputTokens, m.TotalTokens)
		}
		return tw.Flush()
	}
	return nil
}

func enabledWord(b bool) string {
	if b {
		return "enabled"
	}
	return "disabled"
}
