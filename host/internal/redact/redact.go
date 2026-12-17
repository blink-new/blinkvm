// Package redact masks a sandbox's secret values in what the host sends back from the guest: command output (buffered
// and streamed), background process output, terminals and file-watch events (issue 1214). It follows the relay's
// redactor (src/sandbox/redact.ts) rule for rule, so a host sandbox and a relay sandbox mask the same text the same way:
//
//   - a value shorter than MinLength characters is never masked, so short words ("1", "ok", "true") never corrupt
//     output;
//   - each value is also matched in its JSON-escaped, URL-encoded, base64 and base64url forms (plus the base64 of the
//     value with a trailing newline, as `echo "$SECRET" | base64` prints), and each line of a multiline value (a PEM
//     key printed line by line) on its own;
//   - overlapping or adjacent matches collapse into one Marker, and bytes outside a match (invalid UTF-8 included) pass
//     through untouched;
//   - a stream holds back only the longest trailing run of bytes that could still begin a secret, so a value split
//     across chunks is masked whole.
//
// Matching is one byte-level Aho-Corasick automaton: linear in the output, whatever the number of values.
package redact

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
)

// Marker replaces every masked value. It holds no quote or backslash, so it is safe inside JSON strings.
const Marker = "[REDACTED]"

// MinLength is the shortest value masked, in UTF-16 code units as the relay counts it.
const MinLength = 6

const (
	// minMultilineLine is the shortest line of a multiline value masked on its own.
	minMultilineLine = 8
	// maxMultilineVariants caps the lines taken from one multiline value.
	maxMultilineVariants = 256
	// maxVariantInput is the longest value whose URL-encoded and base64 forms are added; raw and JSON forms always are.
	maxVariantInput = 16_384
)

var marker = []byte(Marker)

// armorLine is a PEM boundary line, which carries no secret material.
var armorLine = regexp.MustCompile(`^-{3,}(?:BEGIN|END) [A-Z0-9 ]+-{3,}$`)

// Redactor masks a fixed set of values. The zero value and nil mask nothing.
type Redactor struct {
	ac *automaton
	// needles are every form matched, for tailLen.
	needles []string
}

// New is a redactor for values (duplicates and values too short to mask are ignored).
func New(values []string) *Redactor {
	needles := map[string]struct{}{}
	for _, v := range values {
		expand(v, needles)
	}
	if len(needles) == 0 {
		return &Redactor{}
	}
	list := make([]string, 0, len(needles))
	for n := range needles {
		list = append(list, n)
	}
	return &Redactor{ac: compile(needles), needles: list}
}

// MaxLen is the length in bytes of the longest form of a value: how far back a match can begin.
func (r *Redactor) MaxLen() int {
	if r.Empty() {
		return 0
	}
	return r.ac.maxLen
}

// ContextLen is how much output before a resume point to read again as context, so a value that crosses the point,
// in either of two interleaved outputs, is masked after it: 0 for a redactor that masks nothing.
func (r *Redactor) ContextLen() int64 {
	if r.Empty() {
		return 0
	}
	return int64(max(4096, 2*r.ac.maxLen))
}

// tailLen is the length of the longest start of b that could be the end of a value cut off before it (a proper suffix
// of a form of a value): what output that begins after dropped output masks, since what came before it is gone.
func (r *Redactor) tailLen(b []byte) int {
	best := 0
	for _, n := range r.needles {
		for k := min(len(n)-1, len(b)); k > best; k-- {
			if string(b[:k]) == n[len(n)-k:] {
				best = k
				break
			}
		}
	}
	return best
}

// Empty reports whether the redactor masks nothing.
func (r *Redactor) Empty() bool { return r == nil || r.ac == nil }

// Match reports whether b holds a masked value.
func (r *Redactor) Match(b []byte) bool {
	if r.Empty() {
		return false
	}
	s := int32(0)
	for _, c := range b {
		s = r.ac.step(s, c)
		if r.ac.out[s] > 0 {
			return true
		}
	}
	return false
}

// Bytes masks every value in b. It returns b itself when nothing matches.
func (r *Redactor) Bytes(b []byte) []byte {
	if r.Empty() || len(b) == 0 {
		return b
	}
	ivs, _ := r.ac.scan(b, nil)
	if len(ivs) == 0 {
		return b
	}
	return apply(nil, b, len(b), ivs, false)
}

// String masks every value in s.
func (r *Redactor) String(s string) string {
	if r.Empty() || s == "" {
		return s
	}
	out := r.Bytes([]byte(s))
	return string(out)
}

// Value masks the strings inside a decoded JSON value (maps, slices and strings), leaving the input as it was.
func (r *Redactor) Value(v any) any {
	if r.Empty() {
		return v
	}
	switch t := v.(type) {
	case string:
		return r.String(t)
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = r.Value(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = r.Value(e)
		}
		return out
	default:
		return v
	}
}

// jsLen is the length of s in UTF-16 code units, as the relay's checks count it.
func jsLen(s string) int {
	n := 0
	for _, c := range s {
		if c >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

func add(set map[string]struct{}, s string, min int) {
	if jsLen(s) >= min {
		set[s] = struct{}{}
	}
}

// expand adds one value's forms, as the relay's expandSecret does.
func expand(raw string, out map[string]struct{}) {
	if jsLen(raw) < MinLength {
		return
	}
	add(out, raw, MinLength)
	// JSON string body, as JavaScript's JSON.stringify writes it; and as Go's encoding/json does (which also escapes
	// <, >, & and U+2028/U+2029), for output a Go program in the guest wrote.
	if j := jsJSON(raw); j != raw {
		add(out, j, MinLength)
	}
	if g := goJSON(raw); g != raw {
		add(out, g, MinLength)
	}
	if jsLen(raw) <= maxVariantInput {
		if u := encodeURIComponent(raw); u != raw {
			add(out, u, MinLength)
			if l := lowerHex(u); l != u {
				add(out, l, MinLength)
			}
			if strings.Contains(u, "%20") {
				f := strings.ReplaceAll(u, "%20", "+")
				add(out, f, MinLength)
				if l := lowerHex(f); l != f {
					add(out, l, MinLength)
				}
			}
		}
		b64 := base64.StdEncoding.EncodeToString([]byte(raw))
		add(out, b64, MinLength)
		noPad := strings.TrimRight(b64, "=")
		add(out, noPad, MinLength)
		add(out, strings.NewReplacer("+", "-", "/", "_").Replace(noPad), MinLength)
		nl := base64.StdEncoding.EncodeToString([]byte(raw + "\n"))
		add(out, nl, MinLength)
		add(out, strings.TrimRight(nl, "="), MinLength)
	}
	if strings.ContainsAny(raw, "\r\n") {
		lineMin := max(MinLength, minMultilineLine)
		added := 0
		for _, part := range strings.Split(raw, "\n") {
			if added >= maxMultilineVariants {
				break
			}
			line := strings.TrimFunc(part, jsSpace)
			if jsLen(line) < lineMin || armorLine.MatchString(line) {
				continue
			}
			added++
			add(out, line, lineMin)
			if j := jsJSON(line); j != line {
				add(out, j, lineMin)
			}
		}
	}
}

// jsSpace is a character String.prototype.trim removes.
func jsSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// jsJSON is JSON.stringify(s) without its quotes.
func jsJSON(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte("0123456789abcdef"[r>>4])
				b.WriteByte("0123456789abcdef"[r&0xf])
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// goJSON is encoding/json's string body for s.
func goJSON(s string) string {
	b, err := json.Marshal(s)
	if err != nil || len(b) < 2 {
		return s
	}
	return string(b[1 : len(b)-1])
}

// encodeURIComponent is JavaScript's: every byte but A-Z a-z 0-9 - _ . ! ~ * ' ( ) percent-encoded, in upper hex.
func encodeURIComponent(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0xf])
	}
	return b.String()
}

// lowerHex lowers the hex digits of every %XX escape.
func lowerHex(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && isHex(b[i+1]) && isHex(b[i+2]) {
			b[i+1], b[i+2] = lower(b[i+1]), lower(b[i+2])
			i += 2
		}
	}
	return string(b)
}

func isHex(c byte) bool { return '0' <= c && c <= '9' || 'A' <= c && c <= 'F' || 'a' <= c && c <= 'f' }

func lower(c byte) byte {
	if 'A' <= c && c <= 'F' {
		return c + 'a' - 'A'
	}
	return c
}

// interval is a masked span [start, end) of the scanned bytes.
type interval struct{ start, end int }

// push adds [start, end) to sorted, merged intervals, merging any it overlaps or touches.
func push(ivs []interval, start, end int) []interval {
	for len(ivs) > 0 && start <= ivs[len(ivs)-1].end {
		last := ivs[len(ivs)-1]
		start, end = min(start, last.start), max(end, last.end)
		ivs = ivs[:len(ivs)-1]
	}
	return append(ivs, interval{start, end})
}

// apply writes b[:limit] to dst with each interval (cut at limit) replaced by Marker. joined says the output before
// b already ended with a Marker that an interval starting at 0 continues, so that interval writes none.
func apply(dst, b []byte, limit int, ivs []interval, joined bool) []byte {
	pos := 0
	for _, iv := range ivs {
		if iv.start >= limit {
			break
		}
		dst = append(dst, b[pos:iv.start]...)
		if iv.start != 0 || !joined {
			dst = append(dst, marker...)
		}
		pos = min(iv.end, limit)
	}
	if pos < limit {
		dst = append(dst, b[pos:limit]...)
	}
	return dst
}

// automaton is a byte-level Aho-Corasick automaton over the needles. Node 0 is the root, whose transitions are a
// 256-entry table; other nodes keep their few children in a list.
type automaton struct {
	root  [256]int32
	kids  [][]edge
	fail  []int32
	depth []int32
	// out is the length of the longest needle ending at the node (0: none).
	out []int32
	// pp is the length of the longest suffix at the node that is a proper prefix of a needle: what a stream holds.
	pp []int32
	// maxLen is the longest needle's length.
	maxLen int
}

type edge struct {
	b  byte
	to int32
}

func (a *automaton) child(n int32, b byte) int32 {
	if n == 0 {
		if t := a.root[b]; t != 0 {
			return t
		}
		return -1
	}
	for _, e := range a.kids[n] {
		if e.b == b {
			return e.to
		}
	}
	return -1
}

func (a *automaton) step(n int32, b byte) int32 {
	for {
		if t := a.child(n, b); t >= 0 {
			return t
		}
		if n == 0 {
			return 0
		}
		n = a.fail[n]
	}
}

// scan returns the merged masked intervals of b, starting with those in front, and the state after b.
func (a *automaton) scan(b []byte, front []interval) ([]interval, int32) {
	ivs := append([]interval(nil), front...)
	s := int32(0)
	for i, c := range b {
		s = a.step(s, c)
		if n := int(a.out[s]); n > 0 {
			ivs = push(ivs, i+1-n, i+1)
		}
	}
	return ivs, s
}

func compile(needles map[string]struct{}) *automaton {
	a := &automaton{kids: [][]edge{nil}, fail: []int32{0}, depth: []int32{0}, out: []int32{0}, pp: []int32{0}}
	terminal := []bool{false}
	for n := range needles {
		a.maxLen = max(a.maxLen, len(n))
		cur := int32(0)
		for i := 0; i < len(n); i++ {
			next := a.child(cur, n[i])
			if next < 0 {
				next = int32(len(a.kids))
				a.kids = append(a.kids, nil)
				a.fail = append(a.fail, 0)
				a.depth = append(a.depth, a.depth[cur]+1)
				a.out = append(a.out, 0)
				a.pp = append(a.pp, 0)
				terminal = append(terminal, false)
				if cur == 0 {
					a.root[n[i]] = next
				} else {
					a.kids[cur] = append(a.kids[cur], edge{n[i], next})
				}
			}
			cur = next
		}
		terminal[cur] = true
	}
	// Breadth first, so a node's failure target is done before it.
	queue := make([]int32, 0, len(a.kids))
	for b := 0; b < 256; b++ {
		if t := a.root[b]; t != 0 {
			queue = append(queue, t)
		}
	}
	for i := 0; i < len(queue); i++ {
		n := queue[i]
		if terminal[n] {
			a.out[n] = a.depth[n]
		} else {
			a.out[n] = a.out[a.fail[n]]
		}
		if len(a.kids[n]) > 0 {
			a.pp[n] = a.depth[n]
		} else {
			a.pp[n] = a.pp[a.fail[n]]
		}
		// A child's failure target is the longest proper suffix of its prefix that is also a prefix: found from this
		// node's own. The root's children fail to the root.
		for _, e := range a.kids[n] {
			a.fail[e.to] = a.step(a.fail[n], e.b)
			queue = append(queue, e.to)
		}
	}
	return a
}
