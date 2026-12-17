package vmnet

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
)

// MaxIPRules is the most prefixes a sandbox's allow or deny list holds (issue 968).
const MaxIPRules = 64

// IPRange is an inclusive IPv4 range: one element of a slot's cidrallow or cidrdeny interval set.
type IPRange struct{ From, To netip.Addr }

// Ranges turns IPv4 prefixes into sorted ranges that do not overlap, as an interval set takes them (it refuses
// overlapping elements): a prefix inside another is dropped. Prefixes that only touch stay apart, so each element stays
// one aligned prefix, which the kernel holds as one entry (an unaligned range splits into many). An IPv6 prefix is
// refused, never dropped: a slot carries no IPv6 at all, so a rule for it would be a promise the slot cannot keep.
func Ranges(ps []netip.Prefix) ([]IPRange, error) {
	if len(ps) > MaxIPRules {
		return nil, fmt.Errorf("vmnet: at most %d IP rules, got %d", MaxIPRules, len(ps))
	}
	type span struct{ from, to uint32 }
	spans := make([]span, 0, len(ps))
	for _, p := range ps {
		if !p.IsValid() || !p.Addr().Is4() {
			return nil, fmt.Errorf("vmnet: IP rules take IPv4 prefixes only, got %v", p)
		}
		p = p.Masked()
		from := binary.BigEndian.Uint32(p.Addr().AsSlice())
		to := from | uint32(uint64(1)<<(32-p.Bits())-1)
		spans = append(spans, span{from, to})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].from < spans[j].from })
	var out []IPRange
	for i := 0; i < len(spans); {
		cur := spans[i]
		j := i + 1
		// Two prefixes overlap only when one holds the other: the later ones inside cur go with it.
		for ; j < len(spans) && spans[j].from <= cur.to; j++ {
			if spans[j].to > cur.to {
				cur.to = spans[j].to
			}
		}
		out = append(out, IPRange{From: addr4(cur.from), To: addr4(cur.to)})
		i = j
	}
	return out, nil
}

func addr4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
