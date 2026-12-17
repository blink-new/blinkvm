package sbx

import (
	"net/http"
	"testing"
)

func TestForcePrivateCache(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want string
	}{
		{"none", nil, "private"},
		{"vite deps", []string{"public, max-age=31536000, immutable"}, "private, max-age=31536000, immutable"},
		{"shared-only directives", []string{"s-maxage=600, max-age=60, proxy-revalidate"}, "private, max-age=60"},
		{"no-store kept", []string{"no-store"}, "private, no-store"},
		{"already private", []string{"private, no-cache"}, "private, no-cache"},
		{"field-named private", []string{`private="set-cookie, x-a", max-age=5`}, "private, max-age=5"},
		{"quoted comma kept", []string{`no-cache="set-cookie, x-a"`}, `private, no-cache="set-cookie, x-a"`},
		{"several values", []string{"PUBLIC", "max-age=10", ""}, "private, max-age=10"},
		{"escaped quote", []string{`example="a\"b", public, s-maxage=60`}, `private, example="a\"b"`},
		{"escaped quote then quoted comma", []string{`example="a\"b"`, `other="x, public, y"`}, `private, example="a\"b", other="x, public, y"`},
		{"escaped backslash", []string{`x="a\\", public`}, `private, x="a\\"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tc.in {
				h.Add("Cache-Control", v)
			}
			h.Set("CDN-Cache-Control", "max-age=600")
			h.Set("Cloudflare-CDN-Cache-Control", "max-age=600")
			h.Set("Surrogate-Control", "max-age=600")
			ForcePrivateCache(h)
			if got := h.Values("Cache-Control"); len(got) != 1 || got[0] != tc.want {
				t.Fatalf("Cache-Control = %q, want %q", got, tc.want)
			}
			for _, k := range cdnCacheHeaders {
				if v := h.Get(k); v != "" {
					t.Fatalf("%s = %q, want it removed", k, v)
				}
			}
			// Idempotent: the edge and the host may both apply it to one answer.
			ForcePrivateCache(h)
			if got := h.Get("Cache-Control"); got != tc.want {
				t.Fatalf("second pass Cache-Control = %q, want %q", got, tc.want)
			}
		})
	}
}
