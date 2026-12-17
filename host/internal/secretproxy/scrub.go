package secretproxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

const (
	// redactedMarker replaces any real secret echoed back in an upstream response body, header value, or error string.
	redactedMarker = "[REDACTED]"
	// redactedHeaderNameToken replaces real secrets echoed inside HTTP response header names using RFC 7230 token bytes.
	redactedHeaderNameToken = "REDACTED"
	// maxBodyInspectBytes is the request body prefix buffered for placeholder exfiltration checks
	// before any byte is forwarded to a disallowed destination.
	maxBodyInspectBytes = 1 << 20
)

// errPlaceholderInStream is returned by placeholderGuardReader when a large streaming request body
// carries a disallowed placeholder past maxBodyInspectBytes.
var errPlaceholderInStream = errors.New("placeholder blocked in request body")

// expandSecrets returns deduplicated raw and encoded variants (URL query/path escaped with upper
// and lower hex digits, Base64 std/raw/URL forms for secrets >= 4 bytes, JSON-escaped, and
// HTML-escaped forms) sorted longest-first so longer encodings match before shorter substrings.
func expandSecrets(secrets []string) []string {
	seen := make(map[string]bool, len(secrets)*4)
	add := func(v string) {
		if v != "" && !seen[v] {
			seen[v] = true
		}
	}
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		add(sec)
		qEsc := url.QueryEscape(sec)
		add(qEsc)
		add(lowercasePercentHex(qEsc))
		pEsc := url.PathEscape(sec)
		add(pEsc)
		add(lowercasePercentHex(pEsc))
		if len(sec) >= 4 {
			raw := []byte(sec)
			add(base64.StdEncoding.EncodeToString(raw))
			add(base64.RawStdEncoding.EncodeToString(raw))
			add(base64.URLEncoding.EncodeToString(raw))
			add(base64.RawURLEncoding.EncodeToString(raw))
		}
		if jb, err := json.Marshal(sec); err == nil && len(jb) >= 2 {
			jStr := string(jb[1 : len(jb)-1])
			add(jStr)
			jPlus := strings.ReplaceAll(jStr, "+", `\u002b`)
			add(jPlus)
			add(strings.ReplaceAll(jPlus, "/", `\/`))
			jUpper := strings.NewReplacer(
				`\u002b`, `\u002B`,
				`\u003c`, `\u003C`,
				`\u003e`, `\u003E`,
				`\u0026`, `\u0026`,
			).Replace(jPlus)
			add(jUpper)
			add(strings.ReplaceAll(jStr, "/", `\/`))
		}
		hEsc := html.EscapeString(sec)
		add(hEsc)
		add(strings.NewReplacer("&#34;", "&quot;", "&#39;", "&apos;").Replace(hEsc))
		add(strings.NewReplacer("&#34;", "&quot;", "&#39;", "&#x27;").Replace(hEsc))
	}
	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	return sortLongestFirst(out)
}

func sortLongestFirst(items []string) []string {
	sort.Slice(items, func(i, j int) bool {
		if len(items[i]) != len(items[j]) {
			return len(items[i]) > len(items[j])
		}
		return items[i] < items[j]
	})
	return items
}

func lowercasePercentHex(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && isHexDigit(b[i+1]) && isHexDigit(b[i+2]) {
			b[i+1] = toLowerASCII(b[i+1])
			b[i+2] = toLowerASCII(b[i+2])
			i += 2
		}
	}
	return string(b)
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func fromHexDigit(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

func toLowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func asciiLower(s string) string {
	b := []byte(s)
	for i := range b {
		b[i] = toLowerASCII(b[i])
	}
	return string(b)
}

// lenientPercentUnescape decodes every valid %XX sequence even when malformed escapes (such as %ZZ)
// appear elsewhere in s, preventing attackers from disabling URL exfiltration decoding with one bad escape.
func lenientPercentUnescape(s string, plusAsSpace bool) string {
	if !strings.ContainsRune(s, '%') && (!plusAsSpace || !strings.ContainsRune(s, '+')) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if plusAsSpace && c == '+' {
			b.WriteByte(' ')
			continue
		}
		if c == '%' && i+2 < len(s) && isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			b.WriteByte(fromHexDigit(s[i+1])<<4 | fromHexDigit(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// scrubString replaces every occurrence of any real secret (or encoded variant) in s with redactedMarker.
func scrubString(s string, secrets []string) string {
	return scrubStringNeedles(s, expandSecrets(secrets))
}

// scrubStringNeedles redacts every occurrence of the needles in s in one pass (needleSet.redact): the markers it writes
// are never scanned again, so no needle can make s grow past len(redactedMarker) bytes per byte (issue 2167).
func scrubStringNeedles(s string, needles []string) string {
	return newNeedleSet(needles).redactString(s)
}

// replaceNeedlesCaseInsensitive replaces every ASCII case-insensitive match of any needle in s with
// replacement, preferring the longest match at each position while preserving the casing of
// non-matching bytes and never re-scanning inserted replacement text.
func replaceNeedlesCaseInsensitive(s string, needles []string, replacement string) string {
	if s == "" || len(needles) == 0 {
		return s
	}
	lowerS := asciiLower(s)
	var active []string
	for _, n := range needles {
		if n == "" {
			continue
		}
		ln := asciiLower(n)
		if strings.Contains(lowerS, ln) {
			active = append(active, ln)
		}
	}
	if len(active) == 0 {
		return s
	}
	sortLongestFirst(active)
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		matchedLen := 0
		for _, ln := range active {
			if len(ln) <= matchedLen {
				break
			}
			if strings.HasPrefix(lowerS[i:], ln) {
				matchedLen = len(ln)
				break
			}
		}
		if matchedLen > 0 {
			b.WriteString(replacement)
			i += matchedLen
		} else {
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String()
}

// scrubHeaders replaces any real secret (or encoded variant) echoed in response header names and values.
func scrubHeaders(h http.Header, secrets []string) {
	scrubHeadersNeedles(h, expandSecrets(secrets))
}

func scrubHeadersNeedles(h http.Header, needles []string) {
	scrubHeadersSet(h, newNeedleSet(needles))
}

// scrubHeadersSet is scrubHeadersNeedles with a needle set built once per policy (compiledPolicy.scrubSet).
func scrubHeadersSet(h http.Header, ns *needleSet) {
	if ns == nil || len(h) == 0 {
		return
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	scrubbed := make(http.Header, len(h))
	for _, k := range keys {
		vals := h[k]
		newKey := replaceNeedlesCaseInsensitive(k, ns.strs, redactedHeaderNameToken)
		if newKey != k && newKey != "" && k == http.CanonicalHeaderKey(k) {
			newKey = http.CanonicalHeaderKey(newKey)
		}
		newVals := make([]string, len(vals))
		for i, v := range vals {
			newVals[i] = ns.redactString(v)
		}
		if newKey != "" {
			scrubbed[newKey] = append(scrubbed[newKey], newVals...)
		}
	}
	clear(h)
	for k, vals := range scrubbed {
		h[k] = vals
	}
}

// detectExfiltration checks whether req (headers, raw/decoded URL, or bodyPreview) contains
// the placeholder of any rule that is NOT allowed for this request. It returns the first
// offending rule, if any.
func detectExfiltration(req *http.Request, bodyPreview []byte, disallowed []compiledRule) (compiledRule, bool) {
	if len(disallowed) == 0 {
		return compiledRule{}, false
	}
	rawURL := ""
	if req.URL != nil {
		rawURL = req.URL.RequestURI()
	}
	unescapedURL := lenientPercentUnescape(rawURL, true)
	pathUnescaped := lenientPercentUnescape(rawURL, false)

	for _, rule := range disallowed {
		ph := rule.Placeholder
		if ph == "" {
			continue
		}
		if strings.Contains(rawURL, ph) || strings.Contains(unescapedURL, ph) || strings.Contains(pathUnescaped, ph) {
			return rule, true
		}
		lowerPH := asciiLower(ph)
		for k, vals := range req.Header {
			if strings.Contains(asciiLower(k), lowerPH) {
				return rule, true
			}
			for _, v := range vals {
				if strings.Contains(v, ph) {
					return rule, true
				}
			}
		}
		if len(bodyPreview) > 0 && bytes.Contains(bodyPreview, []byte(ph)) {
			return rule, true
		}
	}
	return compiledRule{}, false
}

// placeholderGuardReader inspects a large streaming request body with a sliding window so
// disallowed placeholders past maxBodyInspectBytes abort the upstream stream before leaving.
type placeholderGuardReader struct {
	rc           io.ReadCloser
	placeholders [][]byte
	maxLen       int
	tail         []byte
	onBlock      func(idx int)
}

func newPlaceholderGuardReader(rc io.ReadCloser, rules []compiledRule, onBlock func(compiledRule)) io.ReadCloser {
	var phs [][]byte
	var active []compiledRule
	maxLen := 0
	for _, r := range rules {
		if r.Placeholder == "" {
			continue
		}
		b := []byte(r.Placeholder)
		phs = append(phs, b)
		active = append(active, r)
		if len(b) > maxLen {
			maxLen = len(b)
		}
	}
	if len(phs) == 0 {
		return rc
	}
	return &placeholderGuardReader{
		rc:           rc,
		placeholders: phs,
		maxLen:       maxLen,
		onBlock: func(idx int) {
			if onBlock != nil {
				onBlock(active[idx])
			}
		},
	}
}

func (g *placeholderGuardReader) Read(p []byte) (int, error) {
	n, err := g.rc.Read(p)
	if n > 0 {
		window := append(g.tail, p[:n]...)
		for i, ph := range g.placeholders {
			if bytes.Contains(window, ph) {
				if g.onBlock != nil {
					g.onBlock(i)
				}
				return 0, errPlaceholderInStream
			}
		}
		keep := g.maxLen - 1
		if keep > len(window) {
			keep = len(window)
		}
		if keep > 0 {
			g.tail = append(g.tail[:0], window[len(window)-keep:]...)
		} else {
			g.tail = g.tail[:0]
		}
	}
	return n, err
}

func (g *placeholderGuardReader) Close() error { return g.rc.Close() }

// needleSet is the needles a scrub matches, indexed by their first byte. It is read-only once built, so one set serves
// every response of a policy at once.
type needleSet struct {
	strs    []string
	needles [][]byte
	byFirst [256][]int
}

func newNeedleSet(needles []string) *needleSet {
	ns := &needleSet{}
	for _, n := range needles {
		if n == "" {
			continue
		}
		ns.byFirst[n[0]] = append(ns.byFirst[n[0]], len(ns.needles))
		ns.needles = append(ns.needles, []byte(n))
		ns.strs = append(ns.strs, n)
	}
	if len(ns.needles) == 0 {
		return nil
	}
	return ns
}

// partialSuffix is the length of the longest suffix of in that is a proper prefix of a needle: bytes that may still
// begin a secret the next read completes.
func (ns *needleSet) partialSuffix(in []byte) int {
	hold := 0
	for _, n := range ns.needles {
		for k := min(len(n)-1, len(in)); k > hold; k-- {
			if in[len(in)-k] == n[0] && bytes.Equal(in[len(in)-k:], n[:k]) {
				hold = k
				break
			}
		}
	}
	return hold
}

// redact appends to dst the scrubbed form of the first bytes of in, and reports how many bytes of in it decided and how
// many bytes after them a marker it wrote already covers (the carry of the next call, whose in starts with the bytes
// that waited). The first carry bytes of in are covered by a marker an earlier call wrote. Every occurrence of a needle
// that lies wholly in in is found, overlapping occurrences join into one run, and each run is written as one
// redactedMarker as soon as its start is decided; every other byte is copied. The input is scanned once and the
// markers written are never scanned again, so no needle, not even one found inside the marker, can make the output grow
// past len(redactedMarker) bytes per input byte. With final, all of in is decided. Otherwise only the longest suffix
// that may still begin a needle waits for more input (less than the longest needle), never a whole run: a value that
// repeats itself ("00") over a long body costs time and memory linear in the body. Every occurrence a later read
// completes starts inside what waits, so the bytes decided never change, however the input is split.
func (ns *needleSet) redact(dst, in []byte, carry int, final bool) ([]byte, int, int) {
	type run struct{ start, end int }
	var runs []run
	if carry > 0 {
		// Its marker went out already: occurrences overlapping it join it, as they would have in one pass.
		runs = append(runs, run{0, min(carry, len(in))})
	}
	for i := 0; i < len(in); i++ {
		end := -1
		for _, k := range ns.byFirst[in[i]] {
			n := ns.needles[k]
			if len(n) <= len(in)-i && i+len(n) > end && bytes.Equal(in[i:i+len(n)], n) {
				end = i + len(n)
			}
		}
		if end < 0 {
			continue
		}
		if last := len(runs) - 1; last >= 0 && i < runs[last].end {
			runs[last].end = max(runs[last].end, end)
			continue
		}
		runs = append(runs, run{i, end})
	}
	cut := len(in)
	if !final {
		cut -= ns.partialSuffix(in)
	}
	pos, next := 0, 0
	for k, r := range runs {
		written := k == 0 && carry > 0
		if r.start >= cut && !written {
			break
		}
		dst = append(dst, in[pos:r.start]...)
		if !written {
			dst = append(dst, redactedMarker...)
		}
		if r.end > cut {
			next = r.end - cut
		}
		pos = min(r.end, cut)
	}
	return append(dst, in[pos:cut]...), cut, next
}

// redactString is redact over all of s.
func (ns *needleSet) redactString(s string) string {
	if ns == nil || s == "" {
		return s
	}
	out, _, _ := ns.redact(make([]byte, 0, len(s)), []byte(s), 0, true)
	return string(out)
}

// scrubReader is a streaming reader that replaces every occurrence of configured real secret values in an upstream
// response body with redactedMarker, including occurrences split across read boundaries (needleSet.redact). It holds
// back only the bytes that may still begin a secret, and passes everything before them on at once, so a streamed
// event (SSE, NDJSON) reaches the guest as it arrives, no byte of a secret leaves, and each input byte is decided once:
// the markers it writes are never scanned again (issue 2167).
type scrubReader struct {
	rc    io.ReadCloser
	ns    *needleSet
	in    []byte // read and not yet decided
	carry int    // bytes at the start of in that a marker already decided covers
	out   []byte // decided and not yet returned
	tmp   []byte
	eof   bool
	err   error
}

func newScrubReader(rc io.ReadCloser, secrets []string) io.ReadCloser {
	return newScrubReaderNeedles(rc, expandSecrets(secrets))
}

func newScrubReaderNeedles(rc io.ReadCloser, needles []string) io.ReadCloser {
	return newScrubReaderSet(rc, newNeedleSet(needles))
}

// newScrubReaderSet scrubs rc with a needle set built once per policy (compiledPolicy.scrubSet).
func newScrubReaderSet(rc io.ReadCloser, ns *needleSet) io.ReadCloser {
	if ns == nil {
		return rc
	}
	return &scrubReader{rc: rc, ns: ns}
}

func (s *scrubReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(s.out) == 0 {
		if s.err != nil {
			return 0, s.err
		}
		if s.eof {
			if len(s.in) == 0 {
				return 0, io.EOF
			}
			s.decide(true)
			continue
		}
		if len(s.tmp) < max(4096, len(p)) {
			s.tmp = make([]byte, max(4096, len(p)))
		}
		n, err := s.rc.Read(s.tmp)
		s.in = append(s.in, s.tmp[:n]...)
		switch {
		case err == io.EOF:
			s.eof = true
			s.decide(true)
		case err != nil:
			// What may begin a secret is dropped, never sent: a truncated secret prefix cannot leak on an abrupt
			// upstream error or reset. The decided bytes go first, then the error.
			s.decide(false)
			s.in, s.carry = nil, 0
			s.err = err
		default:
			s.decide(false)
		}
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	return n, nil
}

// decide moves what can be decided of s.in to s.out (all of it when final).
func (s *scrubReader) decide(final bool) {
	var n int
	s.out, n, s.carry = s.ns.redact(s.out, s.in, s.carry, final)
	s.in = append(s.in[:0], s.in[n:]...)
}

func (s *scrubReader) Close() error { return s.rc.Close() }
