package sbx

import "strings"

// StoredZeroBaseCompatible reports whether a stored empty-base chain (`z1.<label>[~<shape>][.<mem>.<disk>]`) is
// compatible with a host whose current template base is hostBase (`z1.<label>[~<shape>]`).
//
// An empty-base (`z1.`) chain starts from sparse zero files sized from the chain's name and carries the full rootfs
// and memory delta, never reading the destination host's template rootfs. It therefore restores cleanly across a
// template `.version` bump (`<family>:<verA>` -> `<family>:<verB>`) as long as the template family and optional shape
// suffix (`~<v>c<m>m`) match; shape, architecture and stored-format checks still apply. Content-addressed team
// templates and unversioned pinned bases (no `:`) require an exact match.
func StoredZeroBaseCompatible(chainBase, hostBase string) bool {
	if hostBase == "" || !strings.HasPrefix(chainBase, "z1.") || !strings.HasPrefix(hostBase, "z1.") {
		return false
	}
	chainLabel := stripZeroBaseSizes(strings.TrimPrefix(chainBase, "z1."))
	hostLabel := strings.TrimPrefix(hostBase, "z1.")
	if chainLabel == "" || hostLabel == "" {
		return false
	}
	if chainLabel == hostLabel {
		return true
	}
	return sameVersionedTemplateLabel(chainLabel, hostLabel)
}

// stripZeroBaseSizes removes a trailing ".<mem>.<disk>" positive-integer size pair from a z1. base label, matching
// parseZeroBase. Labels without a trailing size pair (e.g. a kept base prefix) are returned unchanged.
func stripZeroBaseSizes(rest string) string {
	parts := strings.Split(rest, ".")
	if len(parts) >= 3 && isPosIntString(parts[len(parts)-2]) && isPosIntString(parts[len(parts)-1]) {
		return strings.Join(parts[:len(parts)-2], ".")
	}
	return rest
}

func isPosIntString(s string) bool {
	if s == "" || s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// sameVersionedTemplateLabel reports whether two template labels (with optional identical "~<v>c<m>m" shape suffix)
// share the same "<family>:<version>" family with non-empty family and version parts.
func sameVersionedTemplateLabel(chainLabel, hostLabel string) bool {
	ci := strings.IndexByte(chainLabel, '~')
	hi := strings.IndexByte(hostLabel, '~')
	if (ci >= 0) != (hi >= 0) {
		return false
	}
	if ci >= 0 {
		if chainLabel[ci:] != hostLabel[hi:] {
			return false
		}
		chainLabel = chainLabel[:ci]
		hostLabel = hostLabel[:hi]
	}
	cc := strings.LastIndexByte(chainLabel, ':')
	hc := strings.LastIndexByte(hostLabel, ':')
	if cc <= 0 || cc == len(chainLabel)-1 || hc <= 0 || hc == len(hostLabel)-1 {
		return false
	}
	chainVer := chainLabel[cc+1:]
	hostVer := hostLabel[hc+1:]
	if strings.ContainsAny(chainVer, " \t\r\n~") || strings.ContainsAny(hostVer, " \t\r\n~") {
		return false
	}
	return chainLabel[:cc] == hostLabel[:hc]
}
