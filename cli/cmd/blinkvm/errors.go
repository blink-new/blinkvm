package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// hintErr carries a one-sentence fix next to an error; errors.As still finds the wrapped usageErr.
type hintErr struct {
	err error
	fix string
}

func (h hintErr) Error() string { return h.err.Error() }
func (h hintErr) Unwrap() error { return h.err }

func withFix(err error, fix string) error { return hintErr{err, fix} }

// cliFixes are the CLI's own remedies for API error codes, used when the API sends no fix of its own.
var cliFixes = map[string]string{
	"unauthorized":   "log in again with `" + cliName + " login` (add --url for a self-hosted controller) and a valid API key, or set BLINK_SANDBOX_API_KEY",
	"token_expired":  "mint a new scoped token with `" + cliName + " token create --sandbox <id>`, or log in again with `" + cliName + " login`",
	"token_revoked":  "mint a new token from a valid team token, or log in again with `" + cliName + " login`",
	"scope_required": "mint a token with the required scope using `" + cliName + " token create --scope <scope> --sandbox <id>`, or use a parent team token",
	"not_found":      "list live sandboxes with `" + cliName + " ls`; a deleted sandbox cannot come back",
	"not_running":    "resume it first with `" + cliName + " resume <id>`",
	"conflict":       "check its state with `" + cliName + " get <id>`; resume a paused sandbox with `" + cliName + " resume <id>`",
	"capacity":       "retry in a minute, or pass --size with another size (`" + cliName + " sizes`)",
	"rate_limited":   "wait and retry, or delete idle sandboxes (`" + cliName + " ls --status running`)",
}

// describe turns an error into the code, message and fix the CLI prints.
// For an API error the JSON message is the API's own; the text line also shows the code and HTTP status.
func describe(err error) (code, message, fix string) {
	message = err.Error()
	var h hintErr
	if errors.As(err, &h) {
		fix = h.fix
	}
	var api *APIError
	var u usageErr
	switch {
	case errors.As(err, &api):
		code = api.Code
		if fix == "" {
			fix = api.Fix
		}
		if fix == "" && api.Code == "not_found" && strings.HasPrefix(api.Message, "no route") {
			fix = "the controller predates this command; deploy a newer controller version"
		}
		if fix == "" && api.Code == "scope_required" && api.Scope != "" {
			fix = fmt.Sprintf("mint a token with the %q scope using `%s token create --scope %s --sandbox <id>`, or use a parent team token", api.Scope, cliName, api.Scope)
		}
		if fix == "" {
			fix = cliFixes[api.Code]
			if fix == "" && strings.HasPrefix(api.Code, "quota_") {
				fix = "delete idle sandboxes (`" + cliName + " ls --status running`) or ask an operator to raise the team's limit"
			}
		}
	case errors.Is(err, errNoLogin):
		code = "not_logged_in"
		if fix == "" {
			fix = "run: " + cliName + " login (add --url <controller> for a self-hosted one)"
		}
	case errors.As(err, &u):
		code = "usage"
	default:
		code = "error"
	}
	return code, message, fix
}

// printError writes the error to w: `<cli>: <message>` and `  fix: <fix>`, or one JSON line with --json.
func printError(w io.Writer, err error, asJSON bool) {
	printErrorMasked(w, err, asJSON, nil)
}

// printErrorMasked is printError with known secrets and auth tokens masked out of message and fix.
func printErrorMasked(w io.Writer, err error, asJSON bool, m *secretMasker) {
	code, message, fix := describe(err)
	mask := func(s string) string {
		if m != nil {
			return m.maskError(s)
		}
		return scrubAuthTokens(s)
	}
	if asJSON {
		var api *APIError
		var scope string
		if errors.As(err, &api) {
			message = api.Message
			scope = api.Scope
		}
		message = mask(message)
		fix = mask(fix)
		e := map[string]string{"code": code, "message": message}
		if scope != "" {
			e["scope"] = scope
		}
		if fix != "" {
			e["fix"] = fix
		}
		b, _ := json.Marshal(map[string]any{"error": e})
		fmt.Fprintln(w, string(b))
		return
	}
	message = mask(message)
	fix = mask(fix)
	fmt.Fprintf(w, "%s: %s\n", cliName, message)
	if fix != "" {
		fmt.Fprintf(w, "  fix: %s\n", fix)
	}
}

// closest returns the known verb nearest to s, or "" when none is close.
func closest(s string, verbs []string) string {
	best, bestD := "", 3
	for _, v := range verbs {
		if strings.HasPrefix(v, s) && len(s) >= 2 {
			return v
		}
		if d := editDistance(s, v); d < bestD {
			best, bestD = v, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}
