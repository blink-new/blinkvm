package vm

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

const (
	goldenStartHookPath     = "/etc/e2b/start"
	goldenStartHookMaxBytes = 64 << 10 // 64 KiB
	goldenHTTPWarmTimeout   = 15 * time.Second
	goldenHTTPWarmMaxBytes  = 1 << 20 // 1 MiB (headers + body)
)

var (
	// Any HTTP check in the ready command means the golden boot already warmed the service via HTTP (e.g. waitForURL).
	reReadyHTTP = regexp.MustCompile(`(?i)\b(?:curl|wget)\b|https?://`)

	// Optional tool-availability guard emitted inside BlinkVM SDK's waitForPort() fallback branches.
	reToolGuard = regexp.MustCompile(`^command\s+-v\s+(?:bash|nc|ss)\s*>/dev/null\s*&&\s*(.+)$`)

	// Anchored bare-TCP waitForPort checks (whole branch must match; custom compound &&/; checks are rejected).
	reBareDevTCP  = regexp.MustCompile(`^(?:bash\s+-c\s+['"]?)?(?:echo\s*>|exec\s+[0-9]+<>)\s*/dev/tcp/(?:127\.0\.0\.1|localhost)/([0-9]+)['"]?$`)
	reBareNcZero  = regexp.MustCompile(`^nc\s+(?:-[a-zA-Z0-9]+\s+)*-[a-zA-Z]*z[a-zA-Z]*(?:\s+-[a-zA-Z0-9]+(?:\s+[0-9]+)?)*\s+(?:127\.0\.0\.1|localhost)\s+([0-9]+)$`)
	reBareSSSport = regexp.MustCompile(`^(?:(?:\[|test)\s+-n\s+"?\$\()?\s*ss\s+(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*t[a-zA-Z]*\b[^|;&\n]*\bsport\s*=\s*:([0-9]+)\s*(?:\)"?\s*\]?)?$`)
	reBareSSGrep  = regexp.MustCompile(`^ss\s+(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*t[a-zA-Z]*\s*\|\s*grep(?:\s+-[a-zA-Z]+)*\s+['"]?(?:127\.0\.0\.1|localhost|0\.0\.0\.0)?:([0-9]+)\s*['"]?$`)

	// Loopback HTTP URL inside waitForURL ready commands (used for post-snapshot working-set probing only).
	reLoopbackHTTPURL = regexp.MustCompile(`http://(?:127\.0\.0\.1|localhost):([0-9]+)(/[^\s'"|;&)]*)?`)

	// First same-origin script/bundle src attribute inside an HTML response (e.g. Metro /index.bundle or Vite /src/main.tsx).
	reHTMLScriptSrc = regexp.MustCompile(`(?i)<script\b[^>]*\bsrc=["'](/[^"']+)["']`)
)

// extractHTMLBundlePath extracts the first same-origin script path from an HTML body so working-set probing warms
// both the initial HTML page and the primary JS/TS bundle (e.g. Metro entry.bundle or Vite main.tsx).
func extractHTMLBundlePath(html []byte) string {
	m := reHTMLScriptSrc.FindSubmatch(html)
	if len(m) < 2 {
		return ""
	}
	p := strings.ReplaceAll(string(m[1]), "&amp;", "&")
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return ""
	}
	return p
}

// goldenProbeHTTPTarget extracts a loopback HTTP target (port and request path) for post-snapshot working-set
// recording from either a bare-TCP waitForPort check or a loopback waitForURL check. Returns (0, "") when no
// unambiguous loopback HTTP target is found.
func goldenProbeHTTPTarget(startHook string) (int, string) {
	if p := goldenWarmPort(startHook); p > 0 {
		return p, "/"
	}
	cmd := extractReadyCommand(startHook)
	if cmd == "" {
		return 0, ""
	}
	matches := reLoopbackHTTPURL.FindAllStringSubmatch(cmd, -1)
	if len(matches) == 0 {
		return 0, ""
	}
	port := 0
	reqPath := ""
	for _, m := range matches {
		p, err := strconv.Atoi(m[1])
		if err != nil || p < 1 || p > 65535 {
			return 0, ""
		}
		path := m[2]
		if path == "" {
			path = "/"
		}
		if port == 0 {
			port, reqPath = p, path
		} else if port != p || reqPath != path {
			// Ambiguous multiple URLs.
			return 0, ""
		}
	}
	return port, reqPath
}

// goldenWarmPort extracts a single loopback TCP port from a template's /etc/e2b/start script if and only if its
// ready command is exclusively a bare-TCP waitForPort check (never waitForURL, waitForProcess, waitForFile,
// waitForTimeout, ambiguous multi-port checks, or custom compound readiness commands). Returns 0 when warmup must be
// skipped.
func goldenWarmPort(startHook string) int {
	cmd := extractReadyCommand(startHook)
	if cmd == "" || reReadyHTTP.MatchString(cmd) {
		return 0
	}

	branches := strings.Split(cmd, "||")
	port := 0
	for _, b := range branches {
		p := parseBarePortBranch(b)
		if p == 0 {
			return 0
		}
		if port == 0 {
			port = p
		} else if port != p {
			return 0
		}
	}
	return port
}

func parseBarePortBranch(branch string) int {
	s := strings.TrimSpace(branch)
	s = strings.TrimSpace(strings.TrimSuffix(s, "2>/dev/null"))
	if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if m := reToolGuard.FindStringSubmatch(s); m != nil {
		s = strings.TrimSpace(m[1])
	}
	for _, re := range []*regexp.Regexp{reBareDevTCP, reBareNcZero, reBareSSSport, reBareSSGrep} {
		if m := re.FindStringSubmatch(s); m != nil {
			p, err := strconv.Atoi(m[1])
			if err != nil || p < 1 || p > 65535 {
				return 0
			}
			return p
		}
	}
	return 0
}

// extractReadyCommand unwraps the ready command from /etc/e2b/start:
//   - E2B front-door scripts: `ready() { as_user '<loginShell(ready)>' >/dev/null 2>&1; }`
//   - BlinkVM SDK scripts:    `until sh -c '<ready>' >/dev/null 2>&1; do`
//     or `until su -s /bin/sh '<user>' -c '<ready>' >/dev/null 2>&1; do`
//
// Returns "" for any unrecognized or multi-line script so ports mentioned in startCmd or comments are never matched.
func extractReadyCommand(startHook string) string {
	var untilLine string
	for _, line := range strings.Split(startHook, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "ready()") {
			return unwrapE2bReadyLine(trimmed)
		}
		if untilLine == "" && strings.HasPrefix(trimmed, "until ") &&
			!strings.HasPrefix(trimmed, "until ready;") &&
			!strings.HasPrefix(trimmed, "until ready ") {
			untilLine = trimmed
		}
	}
	if untilLine != "" {
		return unwrapSDKUntilLine(untilLine)
	}
	return ""
}

func unwrapE2bReadyLine(line string) string {
	const marker = "as_user '"
	idx := strings.Index(line, marker)
	if idx < 0 {
		return ""
	}
	loginCmd, rest, ok := unquoteShellSingle(line[idx+len("as_user "):])
	if !ok {
		return ""
	}
	rest = strings.TrimSpace(rest)
	if !strings.HasPrefix(rest, ">/dev/null") && !strings.HasPrefix(rest, ";") && rest != "}" {
		return ""
	}
	// loginShell(ready) = `/bin/sh -c '<START>' '<KEEP_PATH><ready>'`
	const prefix = "/bin/sh -c "
	if !strings.HasPrefix(loginCmd, prefix) {
		return strings.TrimSpace(loginCmd)
	}
	afterStart, ok := skipShellSingle(strings.TrimSpace(loginCmd[len(prefix):]))
	if !ok {
		return ""
	}
	body, tail, ok := unquoteShellSingle(strings.TrimSpace(afterStart))
	if !ok || strings.TrimSpace(tail) != "" {
		return ""
	}
	body = stripKeepPathPrefix(body)
	return strings.TrimSpace(body)
}

func unwrapSDKUntilLine(line string) string {
	s := strings.TrimSpace(strings.TrimPrefix(line, "until "))
	switch {
	case strings.HasPrefix(s, "sh -c "):
		s = strings.TrimSpace(s[len("sh -c "):])
	case strings.HasPrefix(s, "su -s /bin/sh "):
		rest, ok := skipShellSingle(strings.TrimSpace(s[len("su -s /bin/sh "):]))
		if !ok {
			return ""
		}
		rest = strings.TrimSpace(rest)
		if !strings.HasPrefix(rest, "-c ") {
			return ""
		}
		s = strings.TrimSpace(rest[len("-c "):])
	default:
		return ""
	}
	cmd, tail, ok := unquoteShellSingle(s)
	if !ok {
		return ""
	}
	tail = strings.TrimSpace(tail)
	if !strings.HasPrefix(tail, ">/dev/null") && !strings.HasPrefix(tail, ";") {
		return ""
	}
	return strings.TrimSpace(cmd)
}

func stripKeepPathPrefix(s string) string {
	for _, pair := range [][2]string{
		{`if [ -n "${BLINKVM_STEP_PATH-}" ];`, "unset BLINKVM_STEP_PATH;"},
		{`if [ -n "${E2B_STEP_PATH-}" ];`, "unset E2B_STEP_PATH;"},
	} {
		if strings.HasPrefix(s, pair[0]) {
			if idx := strings.Index(s, pair[1]); idx >= 0 {
				return strings.TrimSpace(s[idx+len(pair[1]):])
			}
		}
	}
	return s
}

// unquoteShellSingle parses one POSIX single-quoted word (allowing '\” for embedded single quotes) from the start of
// s, returning the decoded string and the remaining suffix of s.
func unquoteShellSingle(s string) (decoded, rest string, ok bool) {
	if !strings.HasPrefix(s, "'") {
		return "", "", false
	}
	var out strings.Builder
	i := 1
	for i < len(s) {
		if s[i] != '\'' {
			out.WriteByte(s[i])
			i++
			continue
		}
		// End of single-quoted segment; check for adjacent escaped quote \' followed by another '.
		if strings.HasPrefix(s[i:], `'\''`) {
			out.WriteByte('\'')
			i += 4
			continue
		}
		return out.String(), s[i+1:], true
	}
	return "", "", false
}

func skipShellSingle(s string) (rest string, ok bool) {
	_, rest, ok = unquoteShellSingle(s)
	return rest, ok
}

// maybeWarmGoldenHTTP performs a best-effort single loopback HTTP GET / against a warm golden's waitForPort service
// so dev servers (Vite, Next.js) cache first-request transforms in the snapshot. It returns true if a warm request was
// attempted, and never fails golden boot.
func maybeWarmGoldenHTTP(ctx context.Context, mc *guestmux.Client, e2bMeta *protocol.E2bMeta, t map[string]time.Duration) bool {
	return maybeWarmGoldenHTTPWithTimeout(ctx, mc, e2bMeta, t, goldenHTTPWarmTimeout)
}

func maybeWarmGoldenHTTPWithTimeout(ctx context.Context, mc *guestmux.Client, e2bMeta *protocol.E2bMeta, t map[string]time.Duration, timeout time.Duration) bool {
	if e2bMeta == nil || !e2bMeta.HasStartHook || !e2bMeta.StartReady || e2bMeta.ProbeError {
		return false
	}
	wctx, wcancel := context.WithTimeout(ctx, timeout)
	defer wcancel()

	hook, err := readGuestStartHook(wctx, mc)
	if err != nil {
		return false
	}
	port := goldenWarmPort(hook)
	if port == 0 {
		return false
	}
	warmStart := time.Now()
	status, nread, werr := warmGoldenHTTP(wctx, mc, port)
	dur := time.Since(warmStart)
	if t != nil {
		t["http_warm"] = dur
	}
	if werr != nil {
		log.Printf("vm: golden http warm port %d skipped/failed after %s (%d B): %v", port, dur.Round(time.Millisecond), nread, werr)
		return true
	}
	log.Printf("vm: golden http warm port %d -> %d (%d B in %s)", port, status, nread, dur.Round(time.Millisecond))
	return true
}

func readGuestStartHook(ctx context.Context, mc *guestmux.Client) (string, error) {
	st, err := mc.OpenContext(ctx, "fs.read", map[string]any{
		"path":   goldenStartHookPath,
		"offset": int64(0),
		"length": int64(goldenStartHookMaxBytes),
	}, nil, false)
	if err != nil {
		return "", err
	}
	stopAbort := context.AfterFunc(ctx, st.Abort)
	closed := false
	defer func() {
		stopAbort()
		if !closed {
			st.Abort()
		}
	}()
	if _, err := st.Reply(ctx); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	for buf.Len() < goldenStartHookMaxBytes {
		ch, err := st.Next(ctx)
		if errors.Is(err, io.EOF) {
			closed = true
			st.Close()
			return buf.String(), nil
		}
		if err != nil {
			return "", err
		}
		rem := goldenStartHookMaxBytes - buf.Len()
		if len(ch.Data) > rem {
			buf.Write(ch.Data[:rem])
			break
		}
		buf.Write(ch.Data)
	}
	return buf.String(), nil
}

func looksLikeHTTPPrefix(p []byte) bool {
	const want = "HTTP/"
	if len(p) >= len(want) {
		return bytes.HasPrefix(p, []byte(want))
	}
	return bytes.HasPrefix([]byte(want), p)
}

type warmStreamReader struct {
	st   *guestmux.Stream
	ctx  context.Context
	rest []byte
}

func (r *warmStreamReader) Read(p []byte) (int, error) {
	for len(r.rest) == 0 {
		ch, err := r.st.Next(r.ctx)
		if err != nil {
			return 0, err
		}
		r.rest = ch.Data
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}

// warmGoldenHTTP sends a single HTTP/1.1 GET / to 127.0.0.1:<port> inside the guest over guestmux port.connect and
// drains up to goldenHTTPWarmMaxBytes of the response. Non-HTTP services, connection errors, non-2xx statuses, and
// timeouts all close/abort cleanly without hanging.
func warmGoldenHTTP(ctx context.Context, mc *guestmux.Client, port int) (status int, nread int64, err error) {
	return warmGoldenHTTPPath(ctx, mc, port, "/")
}

func warmGoldenHTTPPath(ctx context.Context, mc *guestmux.Client, port int, reqPath string) (status int, nread int64, err error) {
	if reqPath == "" || !strings.HasPrefix(reqPath, "/") || strings.ContainsAny(reqPath, "\r\n ") {
		reqPath = "/"
	}
	st, err := mc.OpenContext(ctx, "port.connect", map[string]any{"port": port}, nil, false)
	if err != nil {
		return 0, 0, err
	}
	stopAbort := context.AfterFunc(ctx, st.Abort)
	aborted := false
	abort := func() {
		if !aborted {
			aborted = true
			st.Abort()
		}
	}
	defer func() {
		stopAbort()
		if aborted {
			return
		}
		if err != nil || ctx.Err() != nil {
			st.Abort()
			return
		}
		_ = st.Write(ctx, nil, true)
		st.Close()
	}()

	if _, err = st.Reply(ctx); err != nil {
		return 0, 0, err
	}
	reqWire := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: localhost:%d\r\nUser-Agent: blinkvm-golden-warm/1\r\nConnection: close\r\n\r\n", reqPath, port)
	// fin=false: Node.js HTTP servers default to allowHalfOpen=false and may tear down the socket before replying if
	// the client sends TCP FIN immediately after the request.
	if err = st.Write(ctx, []byte(reqWire), false); err != nil {
		return 0, 0, err
	}

	// Inspect the first chunk before http.ReadResponse so a non-HTTP TCP service that emits a short banner without a
	// newline and waits (Redis, SSH, binary protocols) aborts immediately instead of waiting for ctx.
	var first []byte
	for len(first) == 0 {
		ch, rerr := st.Next(ctx)
		if rerr != nil {
			err = rerr
			return 0, 0, err
		}
		first = ch.Data
	}
	if !looksLikeHTTPPrefix(first) {
		abort()
		err = errors.New("non-HTTP response")
		return 0, int64(len(first)), err
	}

	sr := &warmStreamReader{st: st, ctx: ctx, rest: first}
	lr := &io.LimitedReader{R: sr, N: goldenHTTPWarmMaxBytes}
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://localhost:%d%s", port, reqPath), nil)
	resp, rerr := http.ReadResponse(bufio.NewReader(lr), req)
	if rerr != nil {
		abort()
		err = rerr
		return 0, goldenHTTPWarmMaxBytes - lr.N, err
	}
	status = resp.StatusCode
	_, cerr := io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	nread = goldenHTTPWarmMaxBytes - lr.N
	if cerr != nil && !errors.Is(cerr, io.EOF) && !(lr.N == 0 && errors.Is(cerr, io.ErrUnexpectedEOF)) {
		abort()
		err = cerr
		return status, nread, err
	}
	if lr.N == 0 {
		// Response exceeded the 1 MiB cap (e.g. streaming/SSE): abort so the guest closes the socket immediately.
		abort()
	}
	return status, nread, nil
}

// warmGoldenHTTPWithBundle fetches reqPath and, if the HTML response references a same-origin <script src="/...">,
// fetches that primary bundle too (up to 8 MiB) so ProbeTeamGoldenWorkingSet captures both first-page and first-bundle
// working-set pages into golden/working-set.list.
func warmGoldenHTTPWithBundle(ctx context.Context, mc *guestmux.Client, port int, reqPath string) {
	if reqPath == "" {
		reqPath = "/"
	}
	body, ok := fetchGoldenLoopbackHTTP(ctx, mc, port, reqPath, goldenHTTPWarmMaxBytes, 256<<10)
	if !ok {
		return
	}
	if bundle := extractHTMLBundlePath(body); bundle != "" && bundle != reqPath {
		_, _ = fetchGoldenLoopbackHTTP(ctx, mc, port, bundle, 8<<20, 0)
	}
}

func fetchGoldenLoopbackHTTP(ctx context.Context, mc *guestmux.Client, port int, reqPath string, maxRead, captureBytes int64) ([]byte, bool) {
	st, err := mc.OpenContext(ctx, "port.connect", map[string]any{"port": port}, nil, false)
	if err != nil {
		return nil, false
	}
	stopAbort := context.AfterFunc(ctx, st.Abort)
	aborted := false
	abort := func() {
		if !aborted {
			aborted = true
			st.Abort()
		}
	}
	defer func() {
		stopAbort()
		if aborted {
			return
		}
		if ctx.Err() != nil {
			st.Abort()
			return
		}
		_ = st.Write(ctx, nil, true)
		st.Close()
	}()
	if _, err = st.Reply(ctx); err != nil {
		abort()
		return nil, false
	}
	reqWire := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: localhost:%d\r\nUser-Agent: blinkvm-golden-warm/1\r\nConnection: close\r\n\r\n", reqPath, port)
	if err = st.Write(ctx, []byte(reqWire), false); err != nil {
		abort()
		return nil, false
	}
	var first []byte
	for len(first) == 0 {
		ch, rerr := st.Next(ctx)
		if rerr != nil {
			abort()
			return nil, false
		}
		first = ch.Data
	}
	if !looksLikeHTTPPrefix(first) {
		abort()
		return nil, false
	}
	sr := &warmStreamReader{st: st, ctx: ctx, rest: first}
	lr := &io.LimitedReader{R: sr, N: maxRead}
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://localhost:%d%s", port, reqPath), nil)
	resp, rerr := http.ReadResponse(bufio.NewReader(lr), req)
	if rerr != nil {
		abort()
		return nil, false
	}
	var captured []byte
	if captureBytes > 0 {
		captured, _ = io.ReadAll(io.LimitReader(resp.Body, captureBytes))
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if lr.N == 0 {
		abort()
	}
	return captured, resp.StatusCode >= 200 && resp.StatusCode < 400
}
