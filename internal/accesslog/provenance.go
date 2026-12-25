package accesslog

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// Blocking an address needs two things a log line alone does not say (protocol §18.6): that the address is the one that
// opened the connection, and that whoever was at that address wanted the request. This file answers both, and says no
// whenever it cannot tell.

// ---- is it the address that connected? ----
//
// nginx (set_real_ip_from) and Apache (mod_remoteip) can replace the connecting address with one from a header before
// they write the log. Whoever connects from a network they trust then chooses the address in the log. Cloudflare's
// networks are trusted that way on many servers, and anyone can connect from them (WARP, Workers). Trusting only this
// server is no better: every hosting account on it can connect from here.

// provenance holds the log files whose first address is known to be the connecting one.
type provenance struct {
	nginx  map[string]bool // path → written only by servers that keep the connecting address
	apache map[string]bool
}

// provenance reads the configuration of the web servers. Files it does not mention are not in the result.
func (d *Discoverer) provenance(ctx context.Context) provenance {
	dump := d.nginxDump(ctx)
	p := provenance{nginx: map[string]bool{}, apache: map[string]bool{}}
	if !d.genuine(dump) {
		return p
	}
	direct, proxies := nginxDirectLogs(dump)
	for f, ok := range direct {
		p.nginx[resolved(filepath.Join(d.Root, f))] = ok
	}
	if proxies || d.exists("/usr/local/lsws") {
		return p // Apache logs what the proxy in front tells it; LiteSpeed has its own setting for that
	}
	for _, m := range []string{"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf", "/etc/apache2/conf/httpd.conf"} {
		a := d.apacheParser(m)
		for name, s := range map[string]string{"combined": apacheCombined, "common": apacheCommon, "vhost_combined": apacheVhostCombined} {
			a.formats[name], _ = ApacheFormat(name, s)
		}
		a.file(m, 0)
		for _, l := range a.out {
			f := resolved(l.Path)
			was, known := p.apache[f]
			p.apache[f] = !a.rewrites && l.Format.startsWithPeer() && (was || !known)
		}
	}
	return p
}

func (d *Discoverer) exists(p string) bool { _, err := os.Stat(d.path(p)); return err == nil }

func resolved(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

// direct reports whether a log's addresses are connecting addresses and whether only the system can write the file.
func (p provenance) direct(s LogSource, owned func(string) bool) bool {
	f := resolved(s.Path)
	return map[string]map[string]bool{"nginx": p.nginx, "apache": p.apache}[s.Server][f] && owned(f)
}

// startsWithPeer reports whether the connecting address comes first in a line, where it is read from when a log's format
// is detected from its lines.
func (f *Format) startsWithPeer() bool { return !f.tokens[0].isLit && f.tokens[0].field == fPeer }

// systemOwned reports whether only system accounts can change the file: neither it nor a directory above it belongs to a
// hosting account. Whoever can write the log can have any address blocked for every site of the server.
func systemOwned(p string) bool {
	for {
		fi, err := os.Stat(p)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		const firstUser = 1000 // UID_MIN of every supported distribution
		sticky := fi.IsDir() && fi.Mode()&os.ModeSticky != 0
		if !ok || st.Uid >= firstUser || fi.Mode().Perm()&0o002 != 0 && !sticky || fi.Mode().Perm()&0o020 != 0 && st.Gid >= firstUser {
			return false
		}
		if p == "/" {
			return true
		}
		p = filepath.Dir(p)
	}
}

var nginxFileMark = regexp.MustCompile(`(?m)^# configuration file (.+):$`)

// genuine reports whether the parts of an `nginx -T` dump are the files they are named after. A comment that looks like
// the mark of another file would otherwise move what follows it out of the server it belongs to; whoever may add
// directives to their own site could hide set_real_ip_from that way.
func (d *Discoverer) genuine(dump []byte) bool {
	marks := nginxFileMark.FindAllSubmatchIndex(dump, -1)
	for i, m := range marks {
		end := len(dump)
		if i+1 < len(marks) {
			end = marks[i+1][0]
		}
		// nginx writes a line break after the mark and another one after the file.
		fi, err := os.Stat(d.path(string(dump[m[2]:m[3]])))
		if err != nil || fi.Size() != int64(end-m[1]-2) {
			return false
		}
	}
	return true
}

// WebPort is a port of the web servers.
type WebPort struct {
	Protocol string // tcp | udp
	Port     uint16
}

// NginxStreamPorts returns which of the ports nginx passes on as they are (stream), to SSH or a VPN for example. known
// is false when its configuration cannot be read.
func (d *Discoverer) NginxStreamPorts(ctx context.Context, ports []WebPort) (stream []WebPort, known bool) {
	dump := d.nginxDump(ctx)
	if len(dump) == 0 || !d.genuine(dump) {
		return nil, false
	}
	nginxStatements(dump, func(stack, stmt []string) {
		if len(stmt) < 2 || stmt[0] != "listen" || !slices.Contains(stack, "stream") {
			return
		}
		addr := stmt[1]
		if i := strings.LastIndexByte(addr, ':'); i >= 0 {
			addr = addr[i+1:]
		}
		lo, hi, isRange := strings.Cut(addr, "-")
		if !isRange {
			hi = lo
		}
		first, err1 := strconv.Atoi(lo)
		last, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil {
			return // a socket file
		}
		for _, p := range ports {
			if n := int(p.Port); n >= first && n <= last && (p.Protocol == "udp") == slices.Contains(stmt[2:], "udp") {
				stream = append(stream, p)
			}
		}
	})
	return stream, true
}

// nginxStatements calls fn for every directive of a dump that ends with ";", with the names of the blocks around it.
func nginxStatements(dump []byte, fn func(stack, stmt []string)) {
	var stack, stmt []string
	for _, t := range nginxExpanded(dump) {
		switch t {
		case "{":
			stack, stmt = append(stack, strings.Join(stmt[:min(len(stmt), 1)], "")), nil
		case "}":
			stack, stmt = stack[:max(len(stack)-1, 0)], nil
		case ";":
			fn(stack, stmt)
			stmt = nil
		default:
			stmt = append(stmt, t)
		}
	}
}

// nginxExpanded returns the tokens of an `nginx -T` dump with every include replaced by the files it names: the dump
// lists the files one after the other, so what stands in an included file is not inside the block that includes it.
func nginxExpanded(dump []byte) []string {
	marks := nginxFileMark.FindAllSubmatchIndex(dump, -1)
	if len(marks) == 0 {
		return nginxTokens(dump)
	}
	files, order := map[string][]string{}, []string{}
	for i, m := range marks {
		end := len(dump)
		if i+1 < len(marks) {
			end = marks[i+1][0]
		}
		name := string(dump[m[2]:m[3]])
		order = append(order, name)
		files[name] = nginxTokens(dump[m[1]:end])
	}
	var out []string
	var add func(name string, depth int)
	add = func(name string, depth int) {
		toks, start := files[name], 0 // start of the statement
		for i, t := range toks {
			switch t {
			case "{", "}":
				start = i + 1
			case ";":
				if i == start+2 && toks[start] == "include" {
					out = out[:len(out)-2]
					pat := toks[start+1]
					if !path.IsAbs(pat) {
						pat = path.Join(path.Dir(order[0]), pat)
					}
					for _, f := range order {
						if ok, _ := path.Match(pat, f); ok && depth < 10 && len(out) < 5_000_000 {
							add(f, depth+1)
						}
					}
					start = i + 1
					continue
				}
				start = i + 1
			}
			out = append(out, t)
		}
	}
	add(order[0], 0)
	return out
}

// nginxDirectLogs returns the log files nginx writes and whether every server that writes one keeps the connecting
// address. proxies: nginx passes requests on to another server.
func nginxDirectLogs(dump []byte) (direct map[string]bool, proxies bool) {
	type logDecl struct{ path, format string }
	type server struct {
		logs     []logDecl
		own      bool // has access_log on its own level
		rewrites bool
	}
	formats := map[string]*Format{"combined": NginxDefault()}
	var servers []*server
	var httpLogs []logDecl
	httpRewrites := false
	var cur *server
	var stack, stmt []string
	for _, t := range nginxExpanded(dump) {
		switch t {
		case "{":
			name := ""
			if len(stmt) > 0 {
				name = stmt[0]
			}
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
			if len(stmt) > 0 {
				switch stmt[0] {
				case "proxy_pass":
					proxies = proxies || contextOf(stack) != "stream"
				case "set_real_ip_from":
					// Whatever it trusts: a proxy on this server passes the visitor's own headers on as well.
					switch {
					case cur != nil:
						cur.rewrites = true
					case contextOf(stack) != "stream":
						httpRewrites = true
					}
				case "log_format":
					if len(stmt) >= 3 {
						parts := stmt[2:]
						if strings.HasPrefix(parts[0], "escape=") {
							parts = parts[1:]
						}
						formats[stmt[1]], _ = NginxFormat(stmt[1], strings.Join(parts, ""))
					}
				case "access_log":
					if len(stmt) < 2 {
						break
					}
					l := logDecl{path: stmt[1], format: "combined"}
					if len(stmt) >= 3 && !strings.Contains(stmt[2], "=") {
						l.format = stmt[2]
					}
					if cur == nil {
						httpLogs = append(httpLogs, l)
						break
					}
					cur.own = cur.own || stack[len(stack)-1] == "server"
					cur.logs = append(cur.logs, l)
				}
			}
			stmt = nil
		default:
			stmt = append(stmt, t)
		}
	}
	direct = map[string]bool{}
	for _, s := range servers {
		logs := s.logs
		if !s.own {
			logs = append(logs, httpLogs...)
		}
		for _, l := range logs {
			f := formats[l.format]
			was, known := direct[l.path]
			direct[l.path] = f != nil && f.startsWithPeer() && !httpRewrites && !s.rewrites && (was || !known)
		}
	}
	return direct, proxies
}

// ---- did they want the request? ----
//
// A page on another site can make its visitor's browser request any address here: an image, a link, a form that sends
// itself, a script. The visitor's address then stands in the log next to an attack they know nothing about. The page can
// leave out the Referer and choose the User-Agent (Firefox lets fetch set it, for sites that allow it and for a name
// that was pointed here after the page was loaded), but not how the browser writes an address.

// Two things show that the visitor wanted a request: a target no browser sends (writtenByHand), and for a login a Referer
// from the site itself (ownLogin). The User-Agent never decides.

// ownLogin reports whether a login was sent from a page of the same site. A form on another site can send one, but not
// with a Referer from here. The host in the line proves nothing (the name of the other site may point to this server), so
// it has to be the log of one configured site.
func ownLogin(e *Entry, domain string) bool {
	return e.siteLog && refererHost(e.Referer) != "" && RefererHost(e.Referer, domain) == ""
}

// writtenByHand reports whether no browser sends a request target like this: browsers encode quotes and angle brackets
// and resolve "." and ".." in the path before they send it (WHATWG URL, percent-encode sets and path state).
func writtenByHand(target string) bool {
	if strings.ContainsAny(target, `"<>`) {
		return true
	}
	p, _, _ := strings.Cut(target, "?")
	if strings.Contains(p, `\`) {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if len(seg) > 6 {
			continue
		}
		if s := strings.ReplaceAll(strings.ToLower(seg), "%2e", "."); s == "." || s == ".." {
			return true
		}
	}
	return false
}
