package host

import (
	"net/url"
	"strings"
)

// clientPathOK reports whether a client may send this path (escaped, as on the wire, without the query) to the agent.
// The router unescapes each segment before it matches, so the check runs on the decoded path: no malformed escape,
// backslash or control character, no empty, "." or ".." segment (an escaped slash can make one), and no first segment
// starting with "_", which names the host's and the guest's internal endpoints. The controller's relay applies the
// same rule before a request reaches the agent (src/sandbox/relay-guard.ts).
func clientPathOK(escaped string) bool {
	if !strings.HasPrefix(escaped, "/") || strings.Contains(escaped, `\`) {
		return false
	}
	decoded, err := url.PathUnescape(escaped)
	if err != nil {
		return false
	}
	for _, c := range decoded {
		if c == '\\' || c < 0x20 || c == 0x7f {
			return false
		}
	}
	segments := strings.Split(decoded, "/")[1:]
	for i, s := range segments {
		// A trailing slash leaves one empty segment at the end; anywhere else it is a doubled slash.
		if s == "" && i != len(segments)-1 {
			return false
		}
		if s == "." || s == ".." {
			return false
		}
	}
	return !strings.HasPrefix(segments[0], "_")
}

// pathOf is the path part of a tunnelled request target ("/exec?stream=1" → "/exec").
func pathOf(target string) string {
	p, _, _ := strings.Cut(target, "?")
	return p
}
