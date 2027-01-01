package packages

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// closedNetworks are never reached from the sandbox: private and special networks, and what leads to them from IPv6.
var closedNetworks = parsePrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "224.0.0.0/3",
	"::/127", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
)

func parsePrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// network is what the sandbox may reach besides the internet.
type network struct {
	closed []netip.Prefix // closedNetworks and the addresses of this server
	// resolvers are the DNS servers inside closed: they are opened, and a firewall rule leaves only port 53 of them.
	resolvers []netip.Addr
	allow     []netip.Prefix // policy.toml [packages] allow_hosts
}

// newNetwork reads /etc/resolv.conf. own are the addresses of this server.
func newNetwork(resolvConf []byte, own []netip.Addr, allow []netip.Prefix) network {
	n := network{closed: slices.Clone(closedNetworks), allow: allow}
	slices.SortFunc(own, netip.Addr.Compare)
	for _, a := range own {
		if a = a.Unmap().WithZone(""); !n.isClosed(a) {
			n.closed = append(n.closed, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	servers := 0
	for line := range strings.Lines(string(resolvConf)) {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" || servers == 3 { // the C library reads three
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		servers++
		n.addResolver(a.Unmap().WithZone(""))
	}
	if servers == 0 {
		n.addResolver(netip.AddrFrom4([4]byte{127, 0, 0, 1}))
	}
	return n
}

func (n *network) addResolver(a netip.Addr) {
	if n.isClosed(a) && !n.isOpened(a) {
		n.resolvers = append(n.resolvers, a)
	}
}

func (n network) isClosed(a netip.Addr) bool {
	return slices.ContainsFunc(n.closed, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (n network) isOpened(a netip.Addr) bool {
	return slices.Contains(n.resolvers, a) || slices.ContainsFunc(n.allow, func(p netip.Prefix) bool { return p.Contains(a) })
}

// metadata is where clouds hand out credentials.
var metadata = netip.AddrFrom4([4]byte{169, 254, 169, 254})

// probes are addresses the worker must not reach: one of every closed network, every address of this server and the
// address where clouds hand out credentials.
func (n network) probes() []netip.Addr {
	out := []netip.Addr{}
	add := func(a netip.Addr) bool {
		if a.IsMulticast() || n.isOpened(a) || slices.Contains(out, a) {
			return false
		}
		out = append(out, a)
		return true
	}
	add(metadata)
	for _, p := range n.closed {
		if p.IsSingleIP() {
			add(p.Addr())
		} else if !add(p.Addr().Next()) {
			add(last(p).Prev()) // the first one belongs to allow_hosts or is the DNS server
		}
	}
	return out
}

// last returns the last address of a network.
func last(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// Slice is the systemd slice of the service. Its name has no dash, which would put it below another slice.
const Slice = "towerhoundpackages.slice"

// Table is the nftables table with the rule for DNS. It is not one of the tables of the port access rules: switching those
// off must not open the sandbox.
const Table = "towerhound_packages"

// rules is the nftables script that leaves only port 53 of the resolvers to the processes in Slice. It matches the slice
// and not the user: the site of the same user must still reach its database.
func (n network) rules() string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %[1]s\ndelete table inet %[1]s\ntable inet %[1]s {\n", Table)
	b.WriteString("\tchain packages {\n")
	for _, a := range n.resolvers {
		family := "ip"
		if a.Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&b, "\t\t%s daddr %s meta l4proto { tcp, udp } th dport 53 accept\n\t\t%s daddr %s drop\n", family, a, family, a)
	}
	b.WriteString("\t}\n\tchain output {\n\t\ttype filter hook output priority -10; policy accept;\n")
	fmt.Fprintf(&b, "\t\tsocket cgroupv2 level 1 %q jump packages\n\t}\n}\n", Slice)
	return b.String()
}

// RemoveRules is the script that takes the table out again, also when it is not there.
const RemoveRules = "table inet " + Table + "\ndelete table inet " + Table + "\n"

// nftLoader runs an nft script.
type nftLoader interface {
	Load(ctx context.Context, script string) error
}

func readResolvConf() []byte {
	b, _ := os.ReadFile("/etc/resolv.conf")
	return b
}
