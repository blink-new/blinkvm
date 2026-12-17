package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

var validTokenScopes = []string{"create", "read", "exec", "write", "lifecycle", "fork", "secrets"}

var defaultAgentScopes = []string{"read", "exec", "write"}

const (
	defaultTokenExpires    = "1h"
	maxTokenExpiresSeconds = 30 * 24 * 3600
)

// tokenCmd manages scoped, expiring child tokens (issue 597):
// token create|rotate|self|list|revoke.
func tokenCmd(g globals, c *Client, args []string) error {
	if len(args) == 0 {
		return usageErr("usage: " + cliName + " token create|rotate|self|list|revoke")
	}
	sub, rest := args[0], args[1:]
	if sub == "-h" || sub == "--help" || sub == "help" {
		printCommandHelp("token")
		return nil
	}
	for _, a := range rest {
		if a == "-h" || a == "--help" {
			printCommandHelp("token")
			return nil
		}
	}
	switch sub {
	case "create", "new":
		return tokenCreateCmd(g, c, rest)
	case "rotate":
		return tokenRotateCmd(g, c, rest)
	case "self":
		return tokenSelfCmd(g, c, rest)
	case "list", "ls":
		return tokenListCmd(g, c, rest)
	case "revoke", "rm", "delete":
		return tokenRevokeCmd(g, c, rest)
	}
	return usageErr("usage: " + cliName + " token create|rotate|self|list|revoke")
}

func tokenCreateCmd(g globals, c *Client, args []string) error {
	fs := flag.NewFlagSet("token create", flag.ContinueOnError)
	readOnly := fs.Bool("read-only", false, "")
	expires := fs.String("expires", defaultTokenExpires, "")
	var sandboxes, scopes multi
	fs.Var(&sandboxes, "sandbox", "")
	fs.Var(&scopes, "scope", "")
	pos, after, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || len(after) > 0 {
		return usageErr("usage: " + cliName + " token create --sandbox <id|created|*> [--sandbox <id> ...] [--scope ...] [--read-only] [--expires 1h]")
	}
	if len(sandboxes) == 0 {
		return usageErr("--sandbox is required: pass one or more sandbox ids (@last works), 'created', or '*'")
	}
	if *readOnly && len(scopes) > 0 {
		return usageErr("use --read-only or --scope, not both")
	}

	sbxVal, err := parseTokenSandboxes(sandboxes)
	if err != nil {
		return err
	}

	var scopeList []string
	switch {
	case *readOnly:
		scopeList = []string{"read"}
	case len(scopes) > 0:
		scopeList, err = parseTokenScopes(scopes)
		if err != nil {
			return err
		}
	default:
		scopeList = append([]string(nil), defaultAgentScopes...)
	}

	expiresIn, err := parseTokenExpires(*expires)
	if err != nil {
		return err
	}

	body := map[string]any{
		"sandboxes": sbxVal,
		"scopes":    scopeList,
		"expiresIn": expiresIn,
	}

	var v map[string]any
	if err := c.json("POST", "/v1/tokens", nil, body, &v); err != nil {
		return err
	}
	if g.json {
		printJSON(v)
		return nil
	}
	fmt.Println(v["token"])
	fmt.Fprintf(os.Stderr, "kid %v · scopes %s · sandboxes %s · expires %s (shown once)\n",
		v["kid"], formatStringList(v["scopes"]), formatSandboxes(v["sandboxes"]), formatTokenTime(firstPresent(v["exp"], v["expiresAt"])))
	return nil
}

func tokenRotateCmd(g globals, c *Client, args []string) error {
	fs := flag.NewFlagSet("token rotate", flag.ContinueOnError)
	readOnly := fs.Bool("read-only", false, "")
	expires := fs.String("expires", defaultTokenExpires, "")
	name := fs.String("name", "", "")
	revokePrevious := fs.Bool("revoke-previous", false, "")
	var scopes multi
	fs.Var(&scopes, "scope", "")
	pos, after, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || len(after) > 0 {
		return usageErr("usage: " + cliName + " token rotate <kid> [--scope ...] [--read-only] [--expires 1h] [--name NAME] [--revoke-previous]")
	}
	kid := pos[0]
	if err := validateTokenKid(kid); err != nil {
		return err
	}
	if *readOnly && len(scopes) > 0 {
		return usageErr("use --read-only or --scope, not both")
	}

	expiresIn, err := parseTokenExpires(*expires)
	if err != nil {
		return err
	}

	body := map[string]any{
		"expiresIn": expiresIn,
	}
	switch {
	case *readOnly:
		body["scopes"] = []string{"read"}
	case len(scopes) > 0:
		scopeList, err := parseTokenScopes(scopes)
		if err != nil {
			return err
		}
		body["scopes"] = scopeList
	}
	if strings.TrimSpace(*name) != "" {
		body["name"] = strings.TrimSpace(*name)
	}
	if *revokePrevious {
		body["revokePrevious"] = true
	}

	var v map[string]any
	if err := c.json("POST", "/v1/tokens/"+url.PathEscape(kid)+"/rotate", nil, body, &v); err != nil {
		return err
	}
	if g.json {
		printJSON(v)
		return nil
	}
	fmt.Println(v["token"])
	fmt.Fprintf(os.Stderr, "kid %v · rotated from %v · scopes %s · sandboxes %s · expires %s (shown once)\n",
		v["kid"], firstPresent(v["rotatedFrom"], kid), formatStringList(v["scopes"]),
		formatSandboxes(v["sandboxes"]), formatTokenTime(firstPresent(v["exp"], v["expiresAt"])))
	return nil
}

func tokenSelfCmd(g globals, c *Client, args []string) error {
	pos, after, err := parse(flag.NewFlagSet("token self", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || len(after) > 0 {
		return usageErr("usage: " + cliName + " token self")
	}
	var v map[string]any
	if err := c.json("GET", "/v1/tokens/self", nil, nil, &v); err != nil {
		return err
	}
	if g.listJSON() {
		printJSON(v)
		return nil
	}
	parent := "none (team token)"
	if p, ok := v["parent"].(string); ok && p != "" {
		parent = p
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "kid\t%v\n", v["kid"])
	if team, ok := v["team"].(string); ok && team != "" {
		fmt.Fprintf(tw, "team\t%s\n", team)
	}
	if name, ok := v["name"].(string); ok && name != "" {
		fmt.Fprintf(tw, "name\t%s\n", name)
	}
	fmt.Fprintf(tw, "parent\t%s\n", parent)
	fmt.Fprintf(tw, "scopes\t%s\n", formatStringList(v["scopes"]))
	fmt.Fprintf(tw, "sandboxes\t%s\n", formatSandboxes(v["sandboxes"]))
	fmt.Fprintf(tw, "expires\t%s\n", formatTokenTime(firstPresent(v["exp"], v["expiresAt"])))
	fmt.Fprintf(tw, "created\t%s\n", formatTokenTime(v["createdAt"]))
	fmt.Fprintf(tw, "last used\t%s\n", formatTokenTime(v["lastUsedAt"]))
	return tw.Flush()
}

func tokenListCmd(g globals, c *Client, args []string) error {
	pos, after, err := parse(flag.NewFlagSet("token list", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || len(after) > 0 {
		return usageErr("usage: " + cliName + " token list")
	}
	var raw json.RawMessage
	if err := c.json("GET", "/v1/tokens", nil, nil, &raw); err != nil {
		return err
	}
	tokens, err := decodeTokenList(raw)
	if err != nil {
		return err
	}
	if g.listJSON() {
		printJSON(tokens)
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "KID\tSCOPES\tSANDBOXES\tEXPIRES\tLAST USED\tCREATED")
	for _, t := range tokens {
		fmt.Fprintf(tw, "%v\t%s\t%s\t%s\t%s\t%s\n",
			t["kid"],
			formatStringList(t["scopes"]),
			formatSandboxes(t["sandboxes"]),
			formatTokenTime(firstPresent(t["exp"], t["expiresAt"])),
			formatTokenTime(t["lastUsedAt"]),
			formatTokenTime(t["createdAt"]),
		)
	}
	return tw.Flush()
}

func tokenRevokeCmd(g globals, c *Client, args []string) error {
	pos, after, err := parse(flag.NewFlagSet("token revoke", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	kids := append(pos, after...)
	if len(kids) == 0 {
		return usageErr("usage: " + cliName + " token revoke <kid>...")
	}
	for _, kid := range kids {
		if err := validateTokenKid(kid); err != nil {
			return err
		}
	}
	var out []map[string]any
	for _, kid := range kids {
		var v map[string]any
		if err := c.json("DELETE", "/v1/tokens/"+url.PathEscape(kid), nil, nil, &v); err != nil {
			return err
		}
		if g.json {
			if v == nil {
				v = map[string]any{"kid": kid, "revoked": true}
			}
			out = append(out, v)
		} else {
			fmt.Println(kid, "revoked")
		}
	}
	if g.json {
		if len(out) == 1 {
			printJSON(out[0])
		} else {
			printJSON(out)
		}
	}
	return nil
}

func parseTokenScopes(raw []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			s := strings.TrimSpace(part)
			if s == "" {
				continue
			}
			if !contains(validTokenScopes, s) {
				return nil, usageErr("unknown scope " + s + " (valid scopes: " + strings.Join(validTokenScopes, ", ") + ")")
			}
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	if len(out) == 0 {
		return nil, usageErr("at least one scope is required (valid scopes: " + strings.Join(validTokenScopes, ", ") + ")")
	}
	return out, nil
}

func parseTokenSandboxes(raw []string) (any, error) {
	seen := map[string]bool{}
	var items []string
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			s := strings.TrimSpace(part)
			if s == "" {
				continue
			}
			if s == "@last" {
				id, _ := lastID()
				if id == "" {
					return nil, usageErr("no sandbox was created from this terminal, so @last names nothing")
				}
				s = id
			}
			if !seen[s] {
				seen[s] = true
				items = append(items, s)
			}
		}
	}
	if len(items) == 0 {
		return nil, usageErr("--sandbox needs a sandbox id, 'created', or '*'")
	}
	if len(items) == 1 && (items[0] == "*" || items[0] == "created") {
		return items[0], nil
	}
	for _, item := range items {
		if item == "*" || item == "created" {
			return nil, usageErr("cannot combine --sandbox " + item + " with other sandbox ids")
		}
	}
	return items, nil
}

func validateTokenKid(kid string) error {
	trimmed := strings.TrimSpace(kid)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return usageErr(fmt.Sprintf("invalid token kid %q", kid))
	}
	return nil
}

// parseTokenExpires accepts positive unsigned integer seconds (e.g. "3600") or unsigned compound
// duration strings using s, m, h, d units (e.g. "30s", "30m", "1h", "1h30m", "8h", "7d", "30d"),
// capped at 30 days (2592000 seconds). Signed (+ / -) and sub-second/fractional durations are rejected.
func parseTokenExpires(s string) (any, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, usageErr("--expires needs a positive duration such as 1h, 8h, 7d, or seconds")
	}
	if s[0] == '+' || s[0] == '-' {
		return nil, usageErr("invalid --expires duration " + s + " (signed durations are not allowed; examples: 30m, 1h, 8h, 7d)")
	}
	allDigits := true
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n <= 0 {
			return nil, usageErr("--expires must be a positive number of seconds (at most 30d)")
		}
		if n > maxTokenExpiresSeconds {
			return nil, usageErr("--expires cannot exceed 30d (2592000s)")
		}
		return int(n), nil
	}

	lower := strings.ToLower(s)
	var totalSeconds int64
	i := 0
	for i < len(lower) {
		numStart := i
		for i < len(lower) && lower[i] >= '0' && lower[i] <= '9' {
			i++
		}
		if i == numStart || i >= len(lower) {
			return nil, usageErr("invalid --expires duration " + s + " (use whole units s, m, h, d; examples: 30m, 1h, 8h, 7d)")
		}
		n, err := strconv.ParseInt(lower[numStart:i], 10, 64)
		if err != nil || n <= 0 {
			return nil, usageErr("invalid --expires duration " + s + " (each unit value must be positive)")
		}
		var mult int64
		switch lower[i] {
		case 's':
			mult = 1
		case 'm':
			mult = 60
		case 'h':
			mult = 3600
		case 'd':
			mult = 86400
		default:
			return nil, usageErr("invalid --expires duration " + s + " (use whole units s, m, h, d; examples: 30m, 1h, 8h, 7d)")
		}
		i++
		if n > maxTokenExpiresSeconds/mult || totalSeconds > maxTokenExpiresSeconds-n*mult {
			return nil, usageErr("--expires cannot exceed 30d")
		}
		totalSeconds += n * mult
	}
	if totalSeconds <= 0 {
		return nil, usageErr("--expires must be positive")
	}
	return lower, nil
}

func decodeTokenList(raw json.RawMessage) ([]map[string]any, error) {
	var arr []map[string]any
	if err := json.Unmarshal(raw, &arr); err == nil {
		if arr == nil {
			return []map[string]any{}, nil
		}
		return arr, nil
	}
	var env struct {
		Tokens []map[string]any `json:"tokens"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.Tokens == nil {
		return []map[string]any{}, nil
	}
	return env.Tokens, nil
}

func formatStringList(v any) string {
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(list))
	for _, x := range list {
		parts = append(parts, fmt.Sprint(x))
	}
	return strings.Join(parts, ",")
}

func formatSandboxes(v any) string {
	switch s := v.(type) {
	case string:
		if s == "" {
			return "-"
		}
		return s
	case []any:
		return formatStringList(s)
	default:
		return "-"
	}
}

func firstPresent(vals ...any) any {
	for _, v := range vals {
		if v == nil {
			continue
		}
		if s, ok := v.(string); ok && s == "" {
			continue
		}
		return v
	}
	return nil
}

func formatTokenTime(v any) string {
	switch t := v.(type) {
	case nil:
		return "never"
	case string:
		if t == "" {
			return "never"
		}
		return t
	case float64:
		if t == 0 {
			return "never"
		}
		// Epoch milliseconds (>= 1e12) vs epoch seconds (< 1e12).
		if t >= 1e12 {
			return time.UnixMilli(int64(t)).UTC().Format(time.RFC3339)
		}
		return time.Unix(int64(t), 0).UTC().Format(time.RFC3339)
	default:
		return fmt.Sprint(v)
	}
}
