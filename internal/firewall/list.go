package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The list of known bad addresses (protocol §21) lives in a table of its own, like the automatically blocked addresses:
// port access rules and their revisions have nothing to do with it. It closes every TCP and UDP port, with these
// exceptions: connections that are open already, loopback, the exempt addresses, and whatever address or CIDR block an
// allow rule of the port access rules lets in on that port.
const (
	ListTableName = "towerhound_list"
	// ListChainPriority is in front of the chain of the automatically blocked addresses.
	ListChainPriority = AutoChainPriority - 1
	// ListLease is how long the kernel applies the list after the agent last confirmed it. When the agent hangs or is
	// killed, everybody is let in again after this time.
	ListLease = 15 * time.Minute
	// MaxList bounds the ranges of a list. 100,000 single addresses took 37 MB of kernel memory (5,000: 2 MB).
	MaxList = 100000

	listRenew = ListLease / 3
)

// List is what SyncList keeps in the firewall.
type List struct {
	// ID changes whenever Block or Exempt does.
	ID     string
	Block  []Range
	Exempt []Range
}

// ListLoaded says what the firewall holds.
type ListLoaded struct {
	V4, V6   int // ranges
	LoadedAt time.Time
}

// listAllow are the sources that may connect to ports whatever the list says.
type listAllow struct {
	protos []int
	ports  []PortRange // nil = all
	v4, v6 []Range
}

// listAllows returns the allow rules for addresses and CIDR blocks, and when the first of them expires (0 = never). A
// country is not an address somebody chose: the list applies inside it.
func listAllows(s *Spec, now int64) (out []listAllow, until int64) {
	for _, sc := range s.Scopes {
		var items4, items6 []Item
		for _, r := range sc.Rules {
			if r.Action != ActionAllow || r.Type == SourceCountry || r.ExpiresAt != nil && *r.ExpiresAt <= now {
				continue
			}
			rg, err := parseRange(r.Source)
			if err != nil {
				continue // validated when it was applied
			}
			items4, items6 = appendFamily(items4, items6, Item{Range: rg, Allow: true})
			if r.ExpiresAt != nil && (until == 0 || *r.ExpiresAt < until) {
				until = *r.ExpiresAt
			}
		}
		if len(items4)+len(items6) == 0 {
			continue
		}
		a := listAllow{}
		a.protos, _ = protocols(sc.Protocol)
		a.ports, _ = ParsePorts(sc.Ports)
		a.v4, _ = Flatten(items4)
		a.v6, _ = Flatten(items6)
		out = append(out, a)
	}
	return out, until
}

var leaseElements = fmt.Sprintf("{ tcp timeout %[1]ds, udp timeout %[1]ds }", int(ListLease/time.Second))

// compileList renders the list as one nft transaction that replaces the table; without a range to block it only removes
// the table.
//
// The drop rules only match while the elements of the set "lease" exist, and the kernel removes those by itself. An
// interval set with a timeout on every range would do the same, but older kernels do not have it, and all of the list would
// have to be loaded again every few minutes.
//
// Of TCP only the packet that opens a connection is dropped. "ct state established" is not enough: the kernel follows
// connections only while a rule needs it, so when this is the first such rule, open connections are unknown to it and the
// administrator's SSH session would be cut.
func compileList(block, exempt []Range, allows []listAllow) (string, ListLoaded) {
	var b strings.Builder
	fmt.Fprintf(&b, "table %s %s\ndelete table %s %s\n", TableFamily, ListTableName, TableFamily, ListTableName)
	var items4, items6 []Item
	for _, r := range block {
		items4, items6 = appendFamily(items4, items6, Item{Range: r})
	}
	for _, r := range exempt {
		items4, items6 = appendFamily(items4, items6, Item{Range: r, Prio: 1, Allow: true})
	}
	_, d4 := Flatten(items4)
	_, d6 := Flatten(items6)
	n := ListLoaded{V4: len(d4), V6: len(d6)}
	if n.V4+n.V6 == 0 {
		return b.String(), n
	}

	var rules strings.Builder
	fmt.Fprintf(&b, "table %s %s {\n\tset lease {\n\t\ttype inet_proto\n\t\tflags timeout\n\t\telements = %s\n\t}\n", TableFamily, ListTableName, leaseElements)
	families := func(name string, v4, v6 []Range, rule func(match string)) {
		for _, f := range []struct {
			suffix, typ, match string
			ranges             []Range
		}{{"4", "ipv4_addr", "ip saddr", v4}, {"6", "ipv6_addr", "ip6 saddr", v6}} {
			if len(f.ranges) > 0 {
				writeSet(&b, name+f.suffix, f.typ, f.ranges)
				rule(f.match + " @" + name + f.suffix)
			}
		}
	}
	for i, a := range allows {
		families(fmt.Sprintf("allow%d_", i), a.v4, a.v6, func(match string) {
			for _, p := range a.protos {
				if a.ports == nil {
					fmt.Fprintf(&rules, "\t\tmeta l4proto %s %s accept\n", protoName(p), match)
				} else {
					fmt.Fprintf(&rules, "\t\t%s dport %s %s accept\n", protoName(p), portSet(a.ports), match)
				}
			}
		})
	}
	families("block", d4, d6, func(match string) {
		fmt.Fprintf(&rules, "\t\tmeta l4proto @lease %s drop\n", match)
	})
	fmt.Fprintf(&b, "\tchain input {\n\t\ttype filter hook input priority %d; policy accept;\n\t\tct state established,related accept\n\t\tiifname \"lo\" accept\n\t\ttcp flags & (syn | ack) != syn accept\n%s\t}\n}\n", ListChainPriority, rules.String())
	return b.String(), n
}

// SyncList keeps the list in the firewall: it loads the list when it, the exempt addresses or the allow rules changed,
// and otherwise renews the lease in time. It is meant to be called every few seconds. nil removes the list.
func (m *Manager) SyncList(ctx context.Context, l *List) (*ListLoaded, *Error) {
	unlock, err := m.lock()
	if err != nil {
		return nil, fail(CodeNft, "firewall state is not available: %v", err)
	}
	defer unlock()
	if l == nil {
		if err := m.dropList(ctx); err != nil {
			return nil, fail(CodeNft, "%v", err)
		}
		return nil, nil
	}
	// Asked under the lock "towerhound-agent firewall off" takes: nothing is loaded after it.
	s, err := m.load()
	if err != nil {
		return nil, fail(CodeNft, "%v", err)
	}
	if by := m.disabledBy(s); by != "" {
		if err := m.dropList(ctx); err != nil {
			return nil, fail(CodeNft, "%v", err)
		}
		return nil, fail(CodeDisabled, "%s", by)
	}
	id, active := l.ID, s.Active()
	if active != nil {
		id += " " + digest(active.Spec)
	}
	now := m.now()
	if m.listLoaded != nil && m.listID == id && (m.listUntil == 0 || now.Unix() < m.listUntil) {
		if now.Sub(m.listRenewed) < listRenew {
			return m.listLoaded, nil
		}
		if m.listLoaded.V4+m.listLoaded.V6 == 0 {
			m.listRenewed = now
			return m.listLoaded, nil
		}
		renew := fmt.Sprintf("flush set %[1]s %[2]s lease\nadd element %[1]s %[2]s lease %[3]s\n", TableFamily, ListTableName, leaseElements)
		if err := m.NFT.Load(ctx, renew); err == nil {
			m.listRenewed = now
			return m.listLoaded, nil
		}
		m.log().Warn("the table of the known bad addresses is gone; loading it again")
	}
	var (
		allows []listAllow
		until  int64
	)
	if active != nil {
		var spec Spec
		if err := json.Unmarshal(active.Spec, &spec); err != nil {
			return nil, fail(CodeNft, "firewall state: %v", err)
		}
		allows, until = listAllows(&spec, now.Unix())
	}
	script, n := compileList(l.Block, l.Exempt, allows)
	m.listThere = true
	if err := m.NFT.Load(ctx, script); err != nil {
		return nil, fail(CodeNft, "%v", err)
	}
	n.LoadedAt = now
	m.listID, m.listLoaded, m.listRenewed, m.listUntil = id, &n, now, until
	return m.listLoaded, nil
}

// dropList removes the table; the caller holds the lock.
func (m *Manager) dropList(ctx context.Context) error {
	if !m.listThere {
		return nil
	}
	script, _ := compileList(nil, nil, nil)
	if err := m.NFT.Load(ctx, script); err != nil {
		return err
	}
	m.listThere, m.listID, m.listLoaded = false, "", nil
	return nil
}

// dropBlocked removes the automatically blocked addresses and the known bad ones; the caller holds the lock.
func (m *Manager) dropBlocked(ctx context.Context) error {
	return errors.Join(m.dropAuto(ctx), m.dropList(ctx))
}
