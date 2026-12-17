package sbx

import (
	"net/http"
	"strings"
)

// cdnCacheHeaders are response headers that a shared cache (a CDN, or a Cloudflare Worker's subrequest cache) obeys
// ahead of Cache-Control.
var cdnCacheHeaders = []string{"CDN-Cache-Control", "Cloudflare-CDN-Cache-Control", "Surrogate-Control"}

// ForcePrivateCache keeps an answer from a sandbox's private port out of every shared cache and leaves the app's own
// browser caching alone. Cache-Control gets "private" in place of "public", "s-maxage" and "proxy-revalidate" (which
// only shared caches read), every other directive the app sent stays, and the CDN-only cache headers go. A Cloudflare
// Worker that fetches a preview caches it by URL alone, not by the token that opened it, so a cacheable answer could
// otherwise reach a caller that has no token.
func ForcePrivateCache(h http.Header) {
	directives := []string{"private"}
	for _, v := range h.Values("Cache-Control") {
		for _, d := range splitCacheDirectives(v) {
			name, _, _ := strings.Cut(d, "=")
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "public", "private", "s-maxage", "proxy-revalidate":
				continue
			}
			directives = append(directives, d)
		}
	}
	h.Set("Cache-Control", strings.Join(directives, ", "))
	for _, k := range cdnCacheHeaders {
		h.Del(k)
	}
}

// splitCacheDirectives splits a Cache-Control value at the commas outside quoted strings (no-cache="a, b" is one
// directive; inside quotes a backslash escapes the next byte, so "a\"b" stays one string) and drops empty ones.
func splitCacheDirectives(v string) []string {
	var out []string
	start, quoted := 0, false
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case quoted && c == '\\':
			i++ // an escaped byte never ends the string or splits the value
		case c == '"':
			quoted = !quoted
		case c == ',' && !quoted:
			if d := strings.TrimSpace(v[start:i]); d != "" {
				out = append(out, d)
			}
			start = i + 1
		}
	}
	if start < len(v) {
		if d := strings.TrimSpace(v[start:]); d != "" {
			out = append(out, d)
		}
	}
	return out
}
