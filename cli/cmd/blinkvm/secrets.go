package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"

	"golang.org/x/term"
)

const (
	secretMask     = "[REDACTED]"
	maxSecretBytes = 1 << 20
)

var (
	bearerTokenRe = regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s"'<>]+)`)
	accessTokenRe = regexp.MustCompile(`([?&]access_token=)([^&\s"'<>]+)`)
	// keyInTextRe is every BlinkVM key wherever text holds one: a sandbox key (odr_sk_...), an API key (odr_...), a SCIM
	// token (scim_...) and a sandbox key's E2B form (e2b_ and the key in hex, either letter case). KEY_IN_TEXT in
	// src/secret-keys.ts.
	keyInTextRe = regexp.MustCompile(`(?:odr|scim)_[A-Za-z0-9_-]{32,}|[eE]2[bB]_[0-9A-Fa-f]{40,}`)
)

// secretMasker replaces known secret values with [REDACTED] across outputs, logs and errors.
// Methods are safe for concurrent use.
type secretMasker struct {
	mu      sync.RWMutex
	values  []string  // explicit sandbox secret values (longest first, deduplicated)
	first   [256]bool // first bytes of values
	creds   []string  // auth tokens (>= 8 chars) redacted in errors and verbose logs only
	credSet map[string]struct{}
	valSet  map[string]struct{}
}

func newSecretMasker() *secretMasker {
	return &secretMasker{
		valSet:  map[string]struct{}{},
		credSet: map[string]struct{}{},
	}
}

// add registers secret values to mask in outputs, logs and errors. Empty strings are ignored.
func (m *secretMasker) add(vals ...string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.valSet == nil {
		m.valSet = map[string]struct{}{}
	}
	changed := false
	insert := func(s string) {
		if s == "" {
			return
		}
		if _, ok := m.valSet[s]; ok {
			return
		}
		m.valSet[s] = struct{}{}
		changed = true
	}
	for _, v := range vals {
		if v == "" {
			continue
		}
		insert(v)
		variants := []string{v}
		if strings.Contains(v, "\n") {
			lf := strings.ReplaceAll(v, "\r\n", "\n")
			crlf := strings.ReplaceAll(lf, "\n", "\r\n")
			if lf != v {
				insert(lf)
				variants = append(variants, lf)
			}
			if crlf != v {
				insert(crlf)
				variants = append(variants, crlf)
			}
		}
		for _, cand := range variants {
			if len(cand) >= 4 {
				if escaped := jsonStringContent(cand, true); escaped != "" && escaped != cand {
					insert(escaped)
				}
				if escaped := jsonStringContent(cand, false); escaped != "" && escaped != cand {
					insert(escaped)
				}
			}
		}
	}
	if !changed {
		return
	}
	next := make([]string, 0, len(m.valSet))
	var first [256]bool
	for s := range m.valSet {
		next = append(next, s)
		first[s[0]] = true
	}
	sort.Slice(next, func(i, j int) bool {
		if len(next[i]) != len(next[j]) {
			return len(next[i]) > len(next[j])
		}
		return next[i] < next[j]
	})
	m.values = next
	m.first = first
}

// addMap registers every value in secrets.
func (m *secretMasker) addMap(secrets map[string]string) {
	if m == nil || len(secrets) == 0 {
		return
	}
	vals := make([]string, 0, len(secrets))
	for _, v := range secrets {
		vals = append(vals, v)
	}
	m.add(vals...)
}

// addCredential registers an auth token (at least 8 bytes) to redact in errors and verbose logs.
func (m *secretMasker) addCredential(tok string) {
	if m == nil || len(tok) < 8 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.credSet == nil {
		m.credSet = map[string]struct{}{}
	}
	if _, ok := m.credSet[tok]; ok {
		return
	}
	m.credSet[tok] = struct{}{}
	next := make([]string, 0, len(m.credSet))
	for s := range m.credSet {
		next = append(next, s)
	}
	sort.Slice(next, func(i, j int) bool {
		if len(next[i]) != len(next[j]) {
			return len(next[i]) > len(next[j])
		}
		return next[i] < next[j]
	})
	m.creds = next
}

func (m *secretMasker) snapshot() ([]string, [256]bool) {
	if m == nil {
		return nil, [256]bool{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.values, m.first
}

func (m *secretMasker) empty() bool {
	if m == nil {
		return true
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.values) == 0
}

// mask replaces known sandbox secret values in s.
func (m *secretMasker) mask(s string) string {
	if s == "" || m == nil {
		return s
	}
	values, first := m.snapshot()
	if len(values) == 0 {
		return s
	}
	out, _ := scanMaskBytes([]byte(s), values, first, true)
	return string(out)
}

// maskError masks sandbox secrets, auth tokens and bearer/access_token credentials in an error or log message, then
// any BlinkVM key left in either form: known values first, so a registered secret that holds a key (a JSON credential
// bundle) is still masked whole.
func (m *secretMasker) maskError(s string) string {
	if s == "" {
		return s
	}
	return scrubKeyForms(m.maskKnown(scrubBearerAndAccess(s)))
}

// maskKnown masks the registered secrets and credentials in s.
func (m *secretMasker) maskKnown(out string) string {
	if m == nil {
		return out
	}
	m.mu.RLock()
	values, first := m.values, m.first
	creds := m.creds
	m.mu.RUnlock()
	if len(values) > 0 && len(creds) == 0 {
		b, _ := scanMaskBytes([]byte(out), values, first, true)
		return string(b)
	}
	if len(values) > 0 || len(creds) > 0 {
		combined := make([]string, 0, len(values)+len(creds))
		combined = append(combined, values...)
		combined = append(combined, creds...)
		sort.Slice(combined, func(i, j int) bool {
			if len(combined[i]) != len(combined[j]) {
				return len(combined[i]) > len(combined[j])
			}
			return combined[i] < combined[j]
		})
		var combFirst [256]bool
		for _, c := range combined {
			if len(c) > 0 {
				combFirst[c[0]] = true
			}
		}
		b, _ := scanMaskBytes([]byte(out), combined, combFirst, true)
		return string(b)
	}
	return out
}

// maskAny recursively masks string values in a decoded JSON structure before printing.
func (m *secretMasker) maskAny(v any) any {
	if m == nil || m.empty() || v == nil {
		return v
	}
	switch x := v.(type) {
	case string:
		return m.mask(x)
	case []string:
		out := make([]string, len(x))
		for i, e := range x {
			out[i] = m.mask(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = m.maskAny(e)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, val := range x {
			out[k] = m.mask(val)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = m.maskAny(val)
		}
		return out
	default:
		return v
	}
}

// maskJSONBytes walks valid serialized JSON and masks only string value tokens (leaving object keys,
// numbers, booleans, and null literals untouched) so short or special secrets can never corrupt JSON.
func (m *secretMasker) maskJSONBytes(b []byte) []byte {
	if m == nil || m.empty() || len(b) == 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	i := 0
	for i < len(b) {
		if b[i] != '"' {
			out = append(out, b[i])
			i++
			continue
		}
		start := i
		i++
		for i < len(b) {
			if b[i] == '\\' {
				i += 2
				continue
			}
			if b[i] == '"' {
				i++
				break
			}
			i++
		}
		end := i
		if end > len(b) {
			end = len(b)
		}
		j := end
		for j < len(b) && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r' || b[j] == '\n') {
			j++
		}
		isKey := j < len(b) && b[j] == ':'
		if isKey {
			out = append(out, b[start:end]...)
			continue
		}
		var s string
		if err := json.Unmarshal(b[start:end], &s); err == nil {
			masked := m.mask(s)
			if masked != s {
				if enc, err := json.Marshal(masked); err == nil {
					out = append(out, enc...)
					continue
				}
			}
		}
		out = append(out, b[start:end]...)
	}
	return out
}

// newWriter returns a streaming io.Writer that masks known secrets across arbitrary Write chunk boundaries.
// Call Flush when the stream ends so any held-back non-matching suffix is written out.
func (m *secretMasker) newWriter(dst io.Writer) *maskWriter {
	return &maskWriter{dst: dst, m: m}
}

type maskWriter struct {
	dst     io.Writer
	m       *secretMasker
	pending []byte
}

func (w *maskWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	values, first := w.m.snapshot()
	if len(values) == 0 {
		if len(w.pending) > 0 {
			if _, err := w.dst.Write(w.pending); err != nil {
				return 0, err
			}
			w.pending = nil
		}
		return w.dst.Write(p)
	}
	buf := make([]byte, 0, len(w.pending)+len(p))
	buf = append(buf, w.pending...)
	buf = append(buf, p...)
	out, rem := scanMaskBytes(buf, values, first, false)
	if len(rem) > 0 {
		w.pending = append(w.pending[:0], rem...)
	} else {
		w.pending = w.pending[:0]
	}
	if len(out) > 0 {
		if _, err := w.dst.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (w *maskWriter) Flush() error {
	if len(w.pending) == 0 {
		return nil
	}
	values, first := w.m.snapshot()
	pending := w.pending
	w.pending = nil
	if len(values) == 0 {
		_, err := w.dst.Write(pending)
		return err
	}
	out, _ := scanMaskBytes(pending, values, first, true)
	if len(out) == 0 {
		return nil
	}
	_, err := w.dst.Write(out)
	return err
}

// scanMaskBytes performs leftmost single-pass redaction, merging overlapping secret match spans.
// When final is false, any suffix that is a proper prefix of a secret (or an in-progress match span
// whose interior suffix could still extend into an overlapping secret) is returned in rem so the
// caller holds it for the next chunk.
func scanMaskBytes(buf []byte, values []string, first [256]bool, final bool) (out []byte, rem []byte) {
	n := len(buf)
	out = make([]byte, 0, n)
	i := 0
	for i < n {
		if !first[buf[i]] {
			j := i + 1
			for j < n && !first[buf[j]] {
				j++
			}
			out = append(out, buf[i:j]...)
			i = j
			continue
		}
		tail := buf[i:]
		if !final && isProperPrefixOfAny(tail, values) {
			return out, tail
		}
		matched := longestMatchAt(tail, values)
		if matched == 0 {
			out = append(out, buf[i])
			i++
			continue
		}
		spanEnd := i + matched
		for k := i + 1; k < spanEnd; k++ {
			if !first[buf[k]] {
				continue
			}
			ktail := buf[k:]
			if !final && isProperPrefixOfAny(ktail, values) {
				return out, buf[i:]
			}
			if m2 := longestMatchAt(ktail, values); k+m2 > spanEnd {
				spanEnd = k + m2
			}
		}
		out = append(out, secretMask...)
		i = spanEnd
	}
	return out, nil
}

func isProperPrefixOfAny(tail []byte, values []string) bool {
	for _, s := range values {
		if len(tail) < len(s) && hasPrefixBytes(s, tail) {
			return true
		}
	}
	return false
}

func longestMatchAt(tail []byte, values []string) int {
	for _, s := range values {
		if len(tail) >= len(s) && bytesHasPrefixString(tail, s) {
			return len(s)
		}
	}
	return 0
}

func hasPrefixBytes(s string, prefix []byte) bool {
	if len(prefix) > len(s) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if s[i] != prefix[i] {
			return false
		}
	}
	return true
}

func bytesHasPrefixString(b []byte, prefix string) bool {
	if len(prefix) > len(b) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if b[i] != prefix[i] {
			return false
		}
	}
	return true
}

func jsonStringContent(s string, escapeHTML bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(s); err != nil {
		return ""
	}
	b := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(b) < 2 {
		return ""
	}
	return string(b[1 : len(b)-1])
}

func scrubAuthTokens(s string) string {
	return scrubKeyForms(scrubBearerAndAccess(s))
}

// scrubBearerAndAccess masks a bearer token and an access_token query value.
func scrubBearerAndAccess(s string) string {
	out := bearerTokenRe.ReplaceAllString(s, "${1}"+secretMask)
	return accessTokenRe.ReplaceAllString(out, "${1}"+secretMask)
}

// scrubKeyForms masks every BlinkVM key in either form (keyInTextRe).
func scrubKeyForms(s string) string {
	return keyInTextRe.ReplaceAllLiteralString(s, secretMask)
}

// redactURL removes userinfo and access_token query values from a URL before logging or printing errors.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return scrubAuthTokens(raw)
	}
	if u.User != nil {
		u.User = url.User(secretMask)
	}
	q := u.Query()
	if q.Has("access_token") {
		q.Set("access_token", secretMask)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func printJSONMasked(w io.Writer, v any, m *secretMasker) {
	b, _ := json.MarshalIndent(v, "", "  ")
	if m != nil && !m.empty() {
		b = m.maskJSONBytes(b)
	}
	fmt.Fprintln(w, string(b))
}

// secretIO abstracts stdin/stderr and TTY password prompts so secret parsing is race-free and testable.
type secretIO struct {
	in       io.Reader
	errOut   io.Writer
	isTTY    func() bool
	readPass func() ([]byte, error)
}

func defaultSecretIO() secretIO {
	return secretIO{
		in:     os.Stdin,
		errOut: os.Stderr,
		isTTY:  func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		readPass: func() ([]byte, error) {
			return term.ReadPassword(int(os.Stdin.Fd()))
		},
	}
}

func validSecretKey(k string) bool {
	return k != "" && !strings.ContainsAny(k, " \t\r\n=")
}

// trimSingleTrailingNewline removes at most one trailing \r\n or \n while preserving internal newlines and spaces.
func trimSingleTrailingNewline(s string) string {
	if strings.HasSuffix(s, "\r\n") {
		return s[:len(s)-2]
	}
	if strings.HasSuffix(s, "\n") {
		return s[:len(s)-1]
	}
	return s
}

// parseSecrets resolves --secret-file, --secret-from-env and --secret flags without echoing secret values in
// errors or warnings.
func parseSecrets(secretFlags, secretFiles, secretFromEnv []string, suppressWarn bool, sio secretIO) (map[string]string, error) {
	if len(secretFlags) == 0 && len(secretFiles) == 0 && len(secretFromEnv) == 0 {
		return nil, nil
	}
	if sio.in == nil {
		sio.in = os.Stdin
	}
	if sio.errOut == nil {
		sio.errOut = os.Stderr
	}
	out := map[string]string{}
	stdinUsed := false

	readStdinStream := func(what string) ([]byte, error) {
		if stdinUsed {
			return nil, withFix(
				usageErr("stdin can supply only one secret input"),
				"use --secret-file - (KEY=VALUE lines on stdin), --secret-file PATH, or --secret-from-env KEY for multiple secrets",
			)
		}
		stdinUsed = true
		b, err := io.ReadAll(io.LimitReader(sio.in, maxSecretBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read %s from stdin: %w", what, err)
		}
		if len(b) > maxSecretBytes {
			return nil, usageErr(what + " exceeds 1 MiB")
		}
		return b, nil
	}

	readOneFromStdin := func(key string) (string, error) {
		if sio.isTTY != nil && sio.isTTY() && sio.readPass != nil {
			fmt.Fprintf(sio.errOut, "Secret %s: ", key)
			b, err := sio.readPass()
			fmt.Fprintln(sio.errOut)
			if err != nil {
				return "", fmt.Errorf("read secret %s: %w", key, err)
			}
			val := trimSingleTrailingNewline(string(b))
			if val == "" {
				return "", usageErr("secret " + key + ": value was empty")
			}
			return val, nil
		}
		b, err := readStdinStream("secret " + key)
		if err != nil {
			return "", err
		}
		val := trimSingleTrailingNewline(string(b))
		if val == "" {
			return "", withFix(
				usageErr("secret "+key+": stdin was empty"),
				"pipe a value (printf '%s' \"$VAL\" | "+cliName+" create --secret "+key+"=-), or use --secret-from-env "+key,
			)
		}
		return val, nil
	}

	for _, path := range secretFiles {
		var data []byte
		var err error
		if path == "-" {
			data, err = readStdinStream("--secret-file -")
			if err != nil {
				return nil, err
			}
		} else {
			f, openErr := os.Open(path)
			if openErr != nil {
				return nil, fmt.Errorf("read secret file %s: %w", path, openErr)
			}
			data, err = io.ReadAll(io.LimitReader(f, maxSecretBytes+1))
			_ = f.Close()
			if err != nil {
				return nil, fmt.Errorf("read secret file %s: %w", path, err)
			}
			if len(data) > maxSecretBytes {
				return nil, usageErr("secret file " + path + " exceeds 1 MiB")
			}
		}
		parsed, err := parseSecretFile(path, data)
		if err != nil {
			return nil, err
		}
		for k, v := range parsed {
			out[k] = v
		}
	}

	for _, spec := range secretFromEnv {
		k, envName, hasEq := strings.Cut(spec, "=")
		if !hasEq {
			envName = k
		}
		if !validSecretKey(k) || !validSecretKey(envName) {
			return nil, usageErr("expected --secret-from-env KEY or NAME=ENV_VAR")
		}
		v, ok := os.LookupEnv(envName)
		if !ok {
			return nil, withFix(
				usageErr("environment variable "+envName+" is not set"),
				"export "+envName+" or pass --secret "+k+"=-",
			)
		}
		out[k] = v
	}

	for _, spec := range secretFlags {
		k, v, hasEq := strings.Cut(spec, "=")
		if !hasEq {
			if !validSecretKey(k) {
				return nil, usageErr("expected --secret KEY or --secret KEY=- (invalid secret name)")
			}
			val, err := readOneFromStdin(k)
			if err != nil {
				return nil, err
			}
			out[k] = val
			continue
		}
		if !validSecretKey(k) {
			// Never include spec or v in the error: the caller may have written --secret =<secret>.
			return nil, usageErr("expected --secret KEY=- or --secret KEY (invalid secret name)")
		}
		if v == "-" {
			val, err := readOneFromStdin(k)
			if err != nil {
				return nil, err
			}
			out[k] = val
			continue
		}
		if !suppressWarn {
			fmt.Fprintf(
				sio.errOut,
				"warning: --secret %s=<value> exposes the value in shell history and process lists; use --secret %s=-, --secret-from-env %s, or --secret-file PATH instead\n",
				k, k, k,
			)
		}
		out[k] = v
	}

	return out, nil
}

// parseSecretFile parses KEY=VALUE lines (blank lines and # comments skipped; optional "export " prefix and
// matching single or double quotes). Parse errors name the path and line number, never the value.
func parseSecretFile(path string, data []byte) (map[string]string, error) {
	out := map[string]string{}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}) // UTF-8 BOM
	lines := strings.Split(string(data), "\n")
	for idx, raw := range lines {
		line := strings.TrimSuffix(raw, "\r")
		left := strings.TrimLeft(line, " \t")
		if left == "" || strings.HasPrefix(left, "#") {
			continue
		}
		work := left
		if strings.HasPrefix(work, "export ") || strings.HasPrefix(work, "export\t") {
			work = strings.TrimLeft(work[len("export"):], " \t")
		}
		k, v, ok := strings.Cut(work, "=")
		k = strings.TrimSpace(k)
		if !ok || !validSecretKey(k) {
			return nil, usageErr(fmt.Sprintf("%s:%d: expected KEY=VALUE", path, idx+1))
		}
		val, err := unquoteSecretValue(v)
		if err != nil {
			return nil, usageErr(fmt.Sprintf("%s:%d: %s", path, idx+1, err.Error()))
		}
		out[k] = val
	}
	return out, nil
}

func unquoteSecretValue(v string) (string, error) {
	if len(v) > 0 && v[0] == '\'' {
		if len(v) < 2 || v[len(v)-1] != '\'' {
			return "", errors.New("unclosed single-quoted value")
		}
		if strings.IndexByte(v[1:len(v)-1], '\'') >= 0 {
			return "", errors.New("unexpected characters after closing quote")
		}
		return v[1 : len(v)-1], nil
	}
	if len(v) > 0 && v[0] == '"' {
		var b strings.Builder
		b.Grow(len(v))
		closed := false
		for i := 1; i < len(v); i++ {
			if v[i] == '\\' {
				if i+1 >= len(v) {
					return "", errors.New("unclosed double-quoted value")
				}
				i++
				switch v[i] {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '"':
					b.WriteByte('"')
				case '\\':
					b.WriteByte('\\')
				default:
					b.WriteByte('\\')
					b.WriteByte(v[i])
				}
				continue
			}
			if v[i] == '"' {
				if i != len(v)-1 {
					return "", errors.New("unexpected characters after closing quote")
				}
				closed = true
				break
			}
			b.WriteByte(v[i])
		}
		if !closed {
			return "", errors.New("unclosed double-quoted value")
		}
		return b.String(), nil
	}
	return v, nil
}
