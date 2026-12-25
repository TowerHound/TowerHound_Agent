package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Addresses blocked automatically (protocol §18.7) live in a table of their own. It has nothing to do with the rule
// sets and revisions of the port access rules: neither can change, roll back or outlive the other. Its chain runs in
// front of every other one and does not look at the connection state, so an address loses the connections it already has
// open too.
const (
	AutoTableName = "towerhound_auto"
	// AutoChainPriority is in front of the chain of the port access rules (ChainPriority).
	AutoChainPriority = ChainPriority - 1
	// AutoLease is how long the kernel keeps an entry that is not confirmed by loading the list again. When the agent
	// hangs or is killed, everybody is let in again after this time.
	AutoLease = 15 * time.Minute
	// MaxAuto bounds the list whatever the policy says.
	MaxAuto = 5000
)

// AutoPort is a port of the web servers.
type AutoPort struct {
	Protocol string // tcp | udp
	Port     uint16
}

// AutoPorts are the only ports the table can close. UDP 443 is HTTP/3.
var AutoPorts = []AutoPort{{"tcp", 80}, {"tcp", 443}, {"udp", 443}}

// AutoEntry is a blocked source: an IPv4 address or an IPv6 /64.
type AutoEntry struct {
	Source netip.Prefix
	Until  time.Time
}

// CompileAuto renders the list as one nft transaction that replaces the table. Entries that are over are left out; an
// empty list only removes the table.
func CompileAuto(entries []AutoEntry, ports []AutoPort, now time.Time) (string, error) {
	var sets [2][]string
	for _, e := range entries {
		left := min(e.Until.Sub(now), AutoLease)
		if left < time.Second {
			continue
		}
		a, bits := e.Source.Addr(), e.Source.Bits()
		if !(a.Is4() && bits == 32 || a.Is6() && !a.Is4In6() && bits == 64) || e.Source.Masked() != e.Source {
			return "", fmt.Errorf("%s is neither an IPv4 address nor an IPv6 /64", e.Source)
		}
		f := 0
		if a.Is6() {
			f = 1
		}
		sets[f] = append(sets[f], fmt.Sprintf("%s timeout %ds", a, int(left/time.Second)))
	}
	if n := len(sets[0]) + len(sets[1]); n > MaxAuto {
		return "", fmt.Errorf("%d addresses are too many", n)
	}
	for _, p := range ports {
		if !slices.Contains(AutoPorts, p) {
			return "", fmt.Errorf("%s port %d must not be closed automatically", p.Protocol, p.Port)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table %s %s\ndelete table %s %s\n", TableFamily, AutoTableName, TableFamily, AutoTableName)
	if len(sets[0])+len(sets[1]) == 0 || len(ports) == 0 {
		return b.String(), nil
	}
	fmt.Fprintf(&b, "table %s %s {\n", TableFamily, AutoTableName)
	var rules strings.Builder
	list := map[string][]PortRange{}
	for _, p := range ports {
		list[p.Protocol] = append(list[p.Protocol], PortRange{p.Port, p.Port})
	}
	for i, f := range []struct{ name, typ, match string }{
		{"block4", "ipv4_addr", "ip saddr"},
		// The first address of a /64 stands for all of it. An interval set could hold the network itself, but not
		// together with timeouts on older kernels.
		{"block6", "ipv6_addr", "ip6 saddr & ffff:ffff:ffff:ffff::"},
	} {
		if len(sets[i]) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype %s\n\t\tflags timeout\n\t\telements = {\n\t\t\t%s\n\t\t}\n\t}\n", f.name, f.typ, strings.Join(sets[i], ",\n\t\t\t"))
		for _, proto := range []string{"tcp", "udp"} {
			if len(list[proto]) > 0 {
				fmt.Fprintf(&rules, "\t\t%s dport %s %s @%s drop\n", proto, portSet(list[proto]), f.match, f.name)
			}
		}
	}
	fmt.Fprintf(&b, "\tchain input {\n\t\ttype filter hook input priority %d; policy accept;\n\t\tiifname \"lo\" accept\n%s\t}\n}\n", AutoChainPriority, rules.String())
	return b.String(), nil
}

// LoadAuto replaces the list of automatically blocked addresses. It is refused while the firewall is switched off here.
func (m *Manager) LoadAuto(ctx context.Context, entries []AutoEntry, ports []AutoPort) *Error {
	unlock, err := m.lock()
	if err != nil {
		return fail(CodeNft, "firewall state is not available: %v", err)
	}
	defer unlock()
	if len(entries) == 0 || len(ports) == 0 {
		if err := m.dropAuto(ctx); err != nil {
			return fail(CodeNft, "%v", err)
		}
		return nil
	}
	// Asked under the lock "towerhound-agent firewall off" takes: nothing is loaded after it.
	s, err := m.load()
	if err != nil {
		return fail(CodeNft, "%v", err)
	}
	if by := m.disabledBy(s); by != "" {
		if err := m.dropAuto(ctx); err != nil {
			return fail(CodeNft, "%v", err)
		}
		return fail(CodeDisabled, "%s", by)
	}
	script, err := CompileAuto(entries, ports, m.now())
	if err != nil {
		return fail(CodeInvalidArgs, "%v", err)
	}
	m.autoLoaded = true
	if err := m.NFT.Load(ctx, script); err != nil {
		return fail(CodeNft, "%v", err)
	}
	return nil
}

// AutoOff returns why no address can be blocked here: the reason the firewall is not supported, "local", "policy" or "".
func (m *Manager) AutoOff(ctx context.Context) string {
	if m.Unsupported != nil {
		if r := m.Unsupported(ctx); r != "" {
			return r
		}
	}
	unlock, err := m.lock()
	if err != nil {
		return ReasonNftError
	}
	defer unlock()
	s, err := m.load()
	if err != nil {
		return ReasonNftError
	}
	return m.disabledBy(s)
}

// dropAuto removes the table; the caller holds the lock.
func (m *Manager) dropAuto(ctx context.Context) error {
	if !m.autoLoaded {
		return nil
	}
	script, _ := CompileAuto(nil, nil, m.now())
	if err := m.NFT.Load(ctx, script); err != nil {
		return err
	}
	m.autoLoaded = false
	return nil
}
