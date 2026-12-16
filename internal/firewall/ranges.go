package firewall

import (
	"bufio"
	"bytes"
	"container/heap"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Range is an inclusive address range of a single family.
type Range struct{ Lo, Hi netip.Addr }

// String formats the range the way nft accepts it in an interval set: an address, a prefix or lo-hi.
func (r Range) String() string {
	if r.Lo == r.Hi {
		return r.Lo.String()
	}
	if p, ok := r.prefix(); ok {
		return p.String()
	}
	return r.Lo.String() + "-" + r.Hi.String()
}

func (r Range) prefix() (netip.Prefix, bool) {
	// The range is a prefix when lo and hi share their first n bits, lo has only zeros after them and hi only ones.
	lo, hi := r.Lo.AsSlice(), r.Hi.AsSlice()
	n := 0
	for n < len(lo)*8 && bit(lo, n) == bit(hi, n) {
		n++
	}
	for i := n; i < len(lo)*8; i++ {
		if bit(lo, i) != 0 || bit(hi, i) != 1 {
			return netip.Prefix{}, false
		}
	}
	return netip.PrefixFrom(r.Lo, n), true
}

func bit(b []byte, i int) byte { return b[i/8] >> (7 - i%8) & 1 }

// lastAddr returns the highest address of a prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().AsSlice()
	bits := p.Bits()
	for i := range a {
		host := 8 - min(max(bits-i*8, 0), 8)
		a[i] |= byte(1<<host - 1)
	}
	out, _ := netip.AddrFromSlice(a)
	return out
}

// PrefixRange returns the range covered by a prefix (IPv4-mapped IPv6 becomes IPv4).
func PrefixRange(p netip.Prefix) Range {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	return Range{p.Addr(), lastAddr(p)}
}

// ParseRanges reads a country list: one CIDR block (or address, or lo-hi range) per line; '#' starts a comment.
func ParseRanges(b []byte) (v4, v6 []Range, err error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 256), 4096)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		r, err := parseRange(line)
		if err != nil {
			return nil, nil, fmt.Errorf("line %d: %w", n, err)
		}
		if r.Lo.Is4() {
			v4 = append(v4, r)
		} else {
			v6 = append(v6, r)
		}
	}
	return v4, v6, sc.Err()
}

func parseRange(s string) (Range, error) {
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		a, err1 := netip.ParseAddr(lo)
		b, err2 := netip.ParseAddr(hi)
		if err1 != nil || err2 != nil || a.Zone() != "" || b.Zone() != "" {
			return Range{}, fmt.Errorf("invalid range %q", s)
		}
		a, b = a.Unmap(), b.Unmap()
		if a.Is4() != b.Is4() || b.Less(a) {
			return Range{}, fmt.Errorf("invalid range %q", s)
		}
		return Range{a, b}, nil
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			return Range{}, fmt.Errorf("invalid CIDR block %q", s)
		}
		return PrefixRange(p), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return Range{}, fmt.Errorf("invalid address %q", s)
	}
	a = a.Unmap()
	return Range{a, a}, nil
}

// Item is a range with the priority of the rule it came from and its action.
type Item struct {
	Range
	Prio  int
	Allow bool
}

// Priority implements the evaluation order (protocol §17.2): a single IP beats a CIDR block, a longer prefix beats
// a shorter one, a CIDR block beats a country; on equal specificity allow wins.
func Priority(typ string, bits int, allow bool) int {
	class := map[string]int{SourceCountry: 0, SourceCIDR: 1, SourceIP: 2}[typ]
	p := class<<9 | bits<<1
	if allow {
		p |= 1
	}
	return p
}

// Flatten resolves overlapping items by priority and returns disjoint, merged allow and deny ranges, sorted. Every
// address gets the action of the highest-priority item that covers it.
func Flatten(items []Item) (allow, deny []Range) {
	if len(items) == 0 {
		return nil, nil
	}
	type event struct {
		at    netip.Addr
		end   bool // the item stops covering addresses from `at`
		index int
	}
	evs := make([]event, 0, 2*len(items))
	for i, it := range items {
		evs = append(evs, event{at: it.Lo, index: i})
		if next := it.Hi.Next(); next.IsValid() {
			evs = append(evs, event{at: next, end: true, index: i})
		}
	}
	slices.SortFunc(evs, func(a, b event) int { return a.at.Compare(b.at) })

	h := &itemHeap{items: items}
	active := make([]bool, len(items))
	var cur *Range
	curAllow := false
	emit := func(r Range, a bool) {
		dst := &deny
		if a {
			dst = &allow
		}
		if n := len(*dst); n > 0 && (*dst)[n-1].Hi.Next() == r.Lo {
			(*dst)[n-1].Hi = r.Hi
			return
		}
		*dst = append(*dst, r)
	}
	for i := 0; i < len(evs); {
		at := evs[i].at
		for ; i < len(evs) && evs[i].at == at; i++ {
			e := evs[i]
			if e.end {
				active[e.index] = false
			} else {
				active[e.index] = true
				heap.Push(h, e.index)
			}
		}
		for h.Len() > 0 && !active[h.idx[0]] {
			heap.Pop(h)
		}
		// Close the running segment at the address before this event point.
		if cur != nil {
			cur.Hi = at.Prev()
			emit(*cur, curAllow)
			cur = nil
		}
		if h.Len() > 0 {
			top := items[h.idx[0]]
			cur, curAllow = &Range{Lo: at}, top.Allow
		}
	}
	if cur != nil {
		// Only reachable when an item ends at the highest address of the family.
		cur.Hi = maxAddr(cur.Lo)
		emit(*cur, curAllow)
	}
	return allow, deny
}

func maxAddr(a netip.Addr) netip.Addr {
	if a.Is4() {
		return netip.AddrFrom4([4]byte{255, 255, 255, 255})
	}
	var b [16]byte
	for i := range b {
		b[i] = 0xff
	}
	return netip.AddrFrom16(b)
}

// itemHeap is a max-heap of item indexes by priority (ties: lower index first, so the result is deterministic).
type itemHeap struct {
	items []Item
	idx   []int
}

func (h *itemHeap) Len() int { return len(h.idx) }
func (h *itemHeap) Less(i, j int) bool {
	a, b := h.items[h.idx[i]], h.items[h.idx[j]]
	if a.Prio != b.Prio {
		return a.Prio > b.Prio
	}
	return h.idx[i] < h.idx[j]
}
func (h *itemHeap) Swap(i, j int) { h.idx[i], h.idx[j] = h.idx[j], h.idx[i] }
func (h *itemHeap) Push(x any)    { h.idx = append(h.idx, x.(int)) }
func (h *itemHeap) Pop() any {
	n := len(h.idx)
	x := h.idx[n-1]
	h.idx = h.idx[:n-1]
	return x
}
