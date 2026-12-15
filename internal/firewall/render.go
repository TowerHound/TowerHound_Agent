package firewall

import (
	"fmt"
	"net/netip"
	"strings"
)

// Table names the only nftables table the agent manages.
const (
	TableFamily = "inet"
	TableName   = "towerhound"
	// ChainPriority places the input chain in front of the iptables-nft filter chains (priority 0).
	ChainPriority = -5
)

// GeoLists holds the parsed country lists by country code.
type GeoLists map[string]GeoList

// GeoList is one country's ranges.
type GeoList struct{ V4, V6 []Range }

// Compiled is a rule set rendered for nft.
type Compiled struct {
	Script string
	// Elements counts interval set elements (ranges) per family; Empty means no table is needed.
	Elements4, Elements6 int
	Empty                bool
}

// Compile renders the rule set as one nft transaction that replaces the table. Rules whose expires_at is at or
// before now are left out. A rule set without scopes compiles to a script that only removes the table.
func Compile(s *Spec, geo GeoLists, now int64) (*Compiled, error) {
	var b strings.Builder
	// Creating the table first makes the delete valid when it does not exist yet; the whole file is one transaction.
	fmt.Fprintf(&b, "table %s %s\ndelete table %s %s\n", TableFamily, TableName, TableFamily, TableName)
	c := &Compiled{}
	if len(s.Scopes) == 0 {
		c.Script, c.Empty = b.String(), true
		return c, nil
	}

	var sets, chains, jumps strings.Builder
	var allJumps []string
	for i, sc := range s.Scopes {
		var items4, items6 []Item
		for _, r := range sc.Rules {
			if r.ExpiresAt != nil && *r.ExpiresAt <= now {
				continue
			}
			allow := r.Action == ActionAllow
			switch r.Type {
			case SourceIP:
				a := netip.MustParseAddr(r.Source).Unmap()
				it := Item{Range{a, a}, Priority(SourceIP, a.BitLen(), allow), allow}
				items4, items6 = appendFamily(items4, items6, it)
			case SourceCIDR:
				p := netip.MustParsePrefix(r.Source)
				rg := PrefixRange(p)
				bits := p.Bits()
				if p.Addr().Is4In6() {
					bits -= 96
				}
				items4, items6 = appendFamily(items4, items6, Item{rg, Priority(SourceCIDR, bits, allow), allow})
			case SourceCountry:
				g, ok := geo[r.Source]
				if !ok {
					return nil, fmt.Errorf("country list %s is missing", r.Source)
				}
				prio := Priority(SourceCountry, 0, allow)
				for _, rg := range g.V4 {
					items4 = append(items4, Item{rg, prio, allow})
				}
				for _, rg := range g.V6 {
					items6 = append(items6, Item{rg, prio, allow})
				}
			}
		}
		a4, d4 := Flatten(items4)
		a6, d6 := Flatten(items6)
		c.Elements4 += len(a4) + len(d4)
		c.Elements6 += len(a6) + len(d6)

		chain := fmt.Sprintf("scope_%d", i)
		// A file comment, not a chain comment: those need nft 0.9.7 and kernel 5.10.
		fmt.Fprintf(&chains, "\t# scope %s: %s %s %s\n\tchain %s {\n", sc.ID, sc.Protocol, sc.Ports, sc.Mode, chain)
		for _, set := range []struct {
			name, typ, match, verdict string
			ranges                    []Range
		}{
			{fmt.Sprintf("s%d_allow4", i), "ipv4_addr", "ip saddr", "accept", a4},
			{fmt.Sprintf("s%d_allow6", i), "ipv6_addr", "ip6 saddr", "accept", a6},
			{fmt.Sprintf("s%d_deny4", i), "ipv4_addr", "ip saddr", "drop", d4},
			{fmt.Sprintf("s%d_deny6", i), "ipv6_addr", "ip6 saddr", "drop", d6},
		} {
			if len(set.ranges) == 0 {
				continue
			}
			writeSet(&sets, set.name, set.typ, set.ranges)
			fmt.Fprintf(&chains, "\t\t%s @%s %s\n", set.match, set.name, set.verdict)
		}
		if sc.Mode == ModeAllowlist {
			// Not on the list: dropped. A denylist scope returns, so the all-ports scope is consulted next.
			chains.WriteString("\t\tdrop\n")
		}
		chains.WriteString("\t}\n")

		protos, _ := protocols(sc.Protocol)
		ports, _ := ParsePorts(sc.Ports)
		for _, p := range protos {
			if ports == nil {
				allJumps = append(allJumps, fmt.Sprintf("\t\tmeta l4proto %s jump %s\n", protoName(p), chain))
				continue
			}
			fmt.Fprintf(&jumps, "\t\t%s dport %s jump %s\n", protoName(p), portSet(ports), chain)
		}
	}

	fmt.Fprintf(&b, "table %s %s {\n", TableFamily, TableName)
	b.WriteString(sets.String())
	fmt.Fprintf(&b, "\tchain input {\n\t\ttype filter hook input priority %d; policy accept;\n", ChainPriority)
	// Protected rules (protocol §17.3): replies to connections that are already open, loopback and IPv6 neighbour
	// discovery always pass this table; an accept here only means "no objection", the host firewall still decides.
	b.WriteString("\t\tct state established,related accept\n")
	b.WriteString("\t\tiifname \"lo\" accept\n")
	b.WriteString("\t\tmeta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	// Scopes for specific ports first, then the all-ports scope.
	b.WriteString(jumps.String())
	for _, j := range allJumps {
		b.WriteString(j)
	}
	b.WriteString("\t}\n")
	b.WriteString(chains.String())
	b.WriteString("}\n")
	c.Script = b.String()
	return c, nil
}

func appendFamily(v4, v6 []Item, it Item) ([]Item, []Item) {
	if it.Lo.Is4() {
		return append(v4, it), v6
	}
	return v4, append(v6, it)
}

func portSet(ps []PortRange) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		if p.From == p.To {
			parts[i] = fmt.Sprint(p.From)
		} else {
			parts[i] = fmt.Sprintf("%d-%d", p.From, p.To)
		}
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

func writeSet(b *strings.Builder, name, typ string, rs []Range) {
	fmt.Fprintf(b, "\tset %s {\n\t\ttype %s\n\t\tflags interval\n\t\telements = {", name, typ)
	for i, r := range rs {
		if i > 0 {
			b.WriteByte(',')
		}
		if i%8 == 0 {
			b.WriteString("\n\t\t\t")
		} else {
			b.WriteByte(' ')
		}
		b.WriteString(r.String())
	}
	b.WriteString("\n\t\t}\n\t}\n")
}
