package accesslog

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// VHost is one host name of the web server configuration with its document root and the addresses it answers on.
type VHost struct {
	Name   string
	Root   string // as configured: absolute, possibly with links
	Listen []Listen
}

// Listen is an address on port 80 or 443. The unspecified address means every address of the server.
type Listen struct {
	Addr netip.AddrPort
	TLS  bool
}

// VHosts lists the sites of the nginx and Apache configuration, sorted by name and root. Where nginx stands in front of
// Apache, one of them may know the document root and the other the public address, so both are joined by name. Other
// ports than 80 and 443 are left out: what answers there is usually behind something else.
func (d *Discoverer) VHosts(ctx context.Context) []VHost {
	if d.UserMode {
		return nil // the configuration is not readable
	}
	all := append(parseNginxSites(d.nginxDump(ctx)), d.apacheSites()...)
	listen, roots := map[string][]Listen{}, map[string][]string{}
	for _, s := range all {
		for _, l := range s.Listen {
			if !slices.Contains(listen[s.Name], l) {
				listen[s.Name] = append(listen[s.Name], l)
			}
		}
		if r := filepath.Clean(s.Root); filepath.IsAbs(r) && r != "/" && !strings.Contains(r, "$") && !slices.Contains(roots[s.Name], r) {
			roots[s.Name] = append(roots[s.Name], r)
		}
	}
	var out []VHost
	for name, rs := range roots {
		for _, r := range rs {
			out = append(out, VHost{Name: name, Root: r, Listen: listen[name]})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Root < out[j].Root
	})
	return out
}

// literalNames are the plain host names among server_name or ServerName and ServerAlias arguments.
func literalNames(names []string) []string {
	var out []string
	for _, n := range names {
		if i := strings.Index(n, "://"); i >= 0 { // ServerName https://www.example.com:443
			n = n[i+3:]
		}
		if n = NormalizeDomain(n); hostRe.MatchString(n) && len(n) <= 253 && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

func sitesOf(names []string, root string, listen []Listen) []VHost {
	var out []VHost
	for _, n := range literalNames(names) {
		out = append(out, VHost{Name: n, Root: root, Listen: listen})
	}
	return out
}

// parseNginxSites reads server_name, listen and root of the server blocks in an `nginx -T` dump.
func parseNginxSites(dump []byte) []VHost {
	type server struct {
		names  []string
		root   string // of the server block, else of "location /"
		inner  string
		listen []Listen
		any    bool // has a listen directive
		ssl    bool // "ssl on" of old versions
	}
	var servers []*server
	var cur *server
	var stack []string // block names; a location with its argument
	var stmt []string
	httpRoot := ""
	for _, t := range nginxExpanded(dump) {
		switch t {
		case "{":
			name := strings.Join(stmt, " ")
			if name == "server" && contextOf(stack) == "http" {
				cur = &server{}
				servers = append(servers, cur)
			}
			stack, stmt = append(stack, name), nil
		case "}":
			if len(stack) > 0 {
				if stack[len(stack)-1] == "server" {
					cur = nil
				}
				stack = stack[:len(stack)-1]
			}
			stmt = nil
		case ";":
			at := ""
			if len(stack) > 0 {
				at = stack[len(stack)-1]
			}
			switch {
			case len(stmt) < 2:
			case cur == nil:
				if stmt[0] == "root" && at == "http" {
					httpRoot = stmt[1]
				}
			case at == "location /" && stmt[0] == "root":
				cur.inner = stmt[1]
			case at != "server":
			case stmt[0] == "server_name":
				cur.names = append(cur.names, stmt[1:]...)
			case stmt[0] == "root":
				cur.root = stmt[1]
			case stmt[0] == "ssl":
				cur.ssl = stmt[1] == "on"
			case stmt[0] == "listen":
				cur.any = true
				if l, ok := parseListen(stmt[1]); ok && !slices.Contains(stmt, "proxy_protocol") {
					l.TLS = slices.Contains(stmt, "ssl")
					cur.listen = append(cur.listen, l)
				}
			}
			stmt = nil
		default:
			stmt = append(stmt, t)
		}
	}
	var out []VHost
	for _, s := range servers {
		if !s.any {
			l, _ := parseListen("80")
			s.listen = append(s.listen, l)
		}
		for i := range s.listen {
			s.listen[i].TLS = s.listen[i].TLS || s.ssl
		}
		root := s.inner
		if root == "" {
			root = s.root
		}
		if root == "" {
			root = httpRoot
		}
		out = append(out, sitesOf(s.names, root, s.listen)...)
	}
	return out
}

// parseListen reads "80", "*:443", "192.0.2.1:80", "[::]:443" or an address alone; false for other ports.
func parseListen(s string) (Listen, bool) {
	host, port := s, "80"
	if _, err := strconv.Atoi(s); err == nil {
		host, port = "", s
	} else if i := strings.LastIndexByte(s, ':'); i >= 0 && !strings.HasSuffix(s, "]") {
		host, port = s[:i], s[i+1:]
	}
	if port != "80" && port != "443" {
		return Listen{}, false
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		if strings.HasPrefix(host, "unix") {
			return Listen{}, false
		}
		addr = netip.IPv4Unspecified() // "", "*", "_default_", or a host name of this server
	}
	n, _ := strconv.Atoi(port)
	return Listen{Addr: netip.AddrPortFrom(addr.Unmap(), uint16(n))}, true
}

func (d *Discoverer) apacheSites() []VHost {
	var out []VHost
	for _, m := range []string{"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf", "/etc/apache2/conf/httpd.conf"} { // Debian, RHEL, cPanel
		p := d.apacheParser(m)
		p.file(m, 0)
		out = append(out, p.sites...)
	}
	return out
}
