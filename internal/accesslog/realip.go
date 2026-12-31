package accesslog

import (
	"net/netip"
	"slices"
	"strings"
)

// cloudflareRanges is Cloudflare's published edge address list (cloudflare.com/ips). The API can send a newer list
// with the plan (§16.6); this one is the fallback.
var cloudflareRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
	"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
	"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
	"2a06:98c0::/29", "2c0f:f248::/32",
}

// Proxies tells the edge addresses of a CDN and the local reverse proxies apart from visitors.
type Proxies struct {
	cloudflare []netip.Prefix
	trusted    []netip.Prefix // policy.toml [traffic] trusted_proxies
}

// NewProxies builds the lookup. cf nil = the built-in Cloudflare list. Invalid entries are skipped.
func NewProxies(cf, trusted []string) *Proxies {
	if cf == nil {
		cf = cloudflareRanges
	}
	return &Proxies{cloudflare: prefixes(cf), trusted: prefixes(trusted)}
}

func prefixes(in []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

func contains(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

var cloudflarePrefixes = prefixes(cloudflareRanges)

// IsCloudflare reports whether a is a Cloudflare edge address (built-in list).
func IsCloudflare(a netip.Addr) bool { return contains(cloudflarePrefixes, a) }

// OverlapsCloudflare reports whether a network has addresses in common with Cloudflare's edge (built-in list).
func OverlapsCloudflare(n netip.Prefix) bool {
	return slices.ContainsFunc(cloudflarePrefixes, n.Overlaps)
}

// Client is where a request came from.
type Client struct {
	Addr       netip.Addr // the visitor; invalid when it cannot be known
	Proxied    bool       // the connecting address is a Cloudflare edge or a trusted proxy
	Cloudflare bool       // the request came through a Cloudflare edge
	Unresolved bool       // it came through a proxy but the visitor's address was not logged
}

// Resolve finds the visitor's address. A forwarded header is believed only when the connecting address is a
// Cloudflare edge or a trusted proxy; anyone can send the header directly.
func (p *Proxies) Resolve(e *Entry) Client {
	peer, err := netip.ParseAddr(e.Peer)
	if err != nil {
		return Client{Unresolved: true}
	}
	peer = peer.Unmap()
	cf := contains(p.cloudflare, peer)
	if !cf && !contains(p.trusted, peer) {
		return Client{Addr: peer}
	}
	c := Client{Proxied: true, Cloudflare: cf}
	a, ok := netip.Addr{}, false
	if cf {
		a, ok = parseIP(e.CFIP)
	}
	if !ok {
		a, ok = p.forwarded(e.XFF, cf)
	}
	c.Addr, c.Unresolved = a, !ok
	return c
}

// forwarded reads X-Forwarded-For from the right, where our own proxies append. The entry a Cloudflare edge appended
// is the visitor. What stands left of it was sent by the visitor and can name anyone, so it is never used, not even
// when the visitor's own address belongs to Cloudflare. edge = the header came straight from an edge.
func (p *Proxies) forwarded(xff string, edge bool) (netip.Addr, bool) {
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, ok := parseIP(parts[i])
		if !ok {
			break
		}
		isEdge, isTrusted := contains(p.cloudflare, a), contains(p.trusted, a)
		if !isEdge && !isTrusted {
			return a, true
		}
		if edge {
			break
		}
		edge = isEdge
	}
	return netip.Addr{}, false
}

func parseIP(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}
