package accesslog

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// LogSource is one access log file and the site it belongs to.
type LogSource struct {
	Domain string  // "" = the log holds several sites; the site is the logged host
	Path   string  // absolute path on the host
	Server string  // nginx | apache
	Panel  string  // plesk | cpanel | "" (plain configuration)
	Format *Format // nil = detect from the file's lines
	// Direct: the addresses in this log are the ones that connected, and no hosting account can write to it.
	Direct bool
}

// LogInfo is the inventory entry of a log (protocol §16.1): what was found and whether it can be read.
type LogInfo struct {
	Domain string `json:"domain"`
	Path   string `json:"path"`
	Server string `json:"server"`
	Panel  string `json:"panel"`
	Format string `json:"format"` // compiled format name, "" while not known
	State  string `json:"state"`  // ok | unreadable | unsupported_format | waiting
}

// Discoverer finds the access logs of the host.
type Discoverer struct {
	Root     string // prefix for every path (tests); "" = /
	Home     string // the user's home in user mode ("" = system mode)
	UserMode bool
	// NginxDump returns `nginx -T`; nil = run it.
	NginxDump func(ctx context.Context) ([]byte, error)
	Now       func() time.Time
	// SystemOwned reports whether no hosting account can change a file; nil = look at the owners (tests cannot be root).
	SystemOwned func(path string) bool
}

func (d *Discoverer) path(p string) string { return filepath.Join(d.Root, p) }

func (d *Discoverer) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// Discover lists the logs. Panels go first (their layout is known), then the nginx and Apache configuration. A file
// found twice is kept once; a site that has an nginx log is read only from it, because nginx in front of Apache
// (Plesk proxy mode, cPanel ea-nginx) writes every request to both.
func (d *Discoverer) Discover(ctx context.Context) []LogSource {
	var all []LogSource
	if d.UserMode {
		all = append(all, d.cpanelDir(filepath.Join(d.Home, "access-logs"), "apache")...)
	} else {
		all = append(all, d.plesk()...)
		for _, dir := range []string{"/var/log/nginx/domains"} {
			all = append(all, d.cpanelDir(d.path(dir), "nginx")...)
		}
		for _, dir := range []string{"/var/log/apache2/domlogs", "/usr/local/apache/domlogs", "/etc/apache2/logs/domlogs"} {
			all = append(all, d.cpanelDir(d.path(dir), "apache")...)
		}
		all = append(all, d.nginx(ctx)...)
		all = append(all, d.apache()...)
	}

	seen := map[string]bool{}
	var uniq []LogSource
	for _, s := range all {
		key := s.Path
		if r, err := filepath.EvalSymlinks(s.Path); err == nil {
			key = r
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		uniq = append(uniq, s)
	}
	hasNginx := map[string]bool{}
	for _, s := range uniq {
		if s.Server == "nginx" && s.Domain != "" {
			hasNginx[s.Domain] = true
		}
	}
	out := uniq[:0]
	for _, s := range uniq {
		if s.Server == "apache" && hasNginx[s.Domain] {
			continue
		}
		out = append(out, s)
	}
	if !d.UserMode { // without root nothing is blocked
		owned := d.SystemOwned
		if owned == nil {
			owned = systemOwned
		}
		prov := d.provenance(ctx)
		for i := range out {
			out[i].Direct = prov.direct(out[i], owned)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		return out[i].Path < out[j].Path
	})
	return out
}

// plesk lists /var/www/vhosts/system/<domain>/logs. nginx's proxy_access*_log is preferred when nginx serves the
// site; Plesk writes both when nginx proxies to Apache.
func (d *Discoverer) plesk() []LogSource {
	base := d.path("/var/www/vhosts/system")
	ents, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var out []LogSource
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		domain := NormalizeDomain(e.Name())
		dir := filepath.Join(base, e.Name(), "logs")
		ng := existing(dir, "proxy_access_ssl_log", "proxy_access_log")
		ap := existing(dir, "access_ssl_log", "access_log")
		useNginx := len(ng) > 0 && (len(ap) == 0 || !newer(ap, ng, time.Hour))
		files, server := ap, "apache"
		if useNginx {
			files, server = ng, "nginx"
		}
		for _, f := range files {
			out = append(out, LogSource{Domain: domain, Path: f, Server: server, Panel: "plesk"})
		}
	}
	return out
}

func existing(dir string, names ...string) []string {
	var out []string
	for _, n := range names {
		p := filepath.Join(dir, n)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			out = append(out, p)
		}
	}
	return out
}

// newer reports whether the newest file of a was written more than slack after the newest of b.
func newer(a, b []string, slack time.Duration) bool {
	return latest(a).Sub(latest(b)) > slack
}

func latest(files []string) time.Time {
	var t time.Time
	for _, f := range files {
		if fi, err := os.Stat(f); err == nil && fi.ModTime().After(t) {
			t = fi.ModTime()
		}
	}
	return t
}

// cpanelDir lists a cPanel domlogs directory: <domain> and <domain>-ssl_log, in per-user subdirectories too.
func (d *Discoverer) cpanelDir(dir, server string) []LogSource {
	var out []LogSource
	var walk func(string, int)
	walk = func(p string, depth int) {
		ents, err := os.ReadDir(p)
		if err != nil {
			return
		}
		for _, e := range ents {
			name := e.Name()
			full := filepath.Join(p, name)
			if e.IsDir() {
				if depth == 0 {
					walk(full, 1)
				}
				continue
			}
			domain, ok := domlogDomain(name)
			if !ok {
				continue
			}
			fi, err := os.Stat(full)
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			out = append(out, LogSource{Domain: domain, Path: full, Server: server, Panel: "cpanel"})
		}
	}
	walk(dir, 0)
	return out
}

// domlogDomain returns the site of a domlog file name, or false for the side files (byte logs, FTP, archives).
func domlogDomain(name string) (string, bool) {
	l := strings.ToLower(name)
	for _, bad := range []string{"-bytes_log", "-ftp_log", ".gz", ".bz2", ".zip", ".bkup", ".offset", ".tmp", "ftpxferlog", "error"} {
		if strings.Contains(l, bad) {
			return "", false
		}
	}
	l = strings.TrimSuffix(l, "-ssl_log")
	if !hostRe.MatchString(l) {
		return "", false // rotated copies (site-ssl_log.1, site.20261215) and other side files
	}
	return NormalizeDomain(l), true
}

// hostRe is a host name whose last label has a letter (a TLD), so "site.example.1" is not taken for a site.
var hostRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]*[a-z][a-z0-9-]*$`)

func (d *Discoverer) nginx(ctx context.Context) []LogSource {
	b := d.nginxDump(ctx)
	if len(b) == 0 {
		return nil
	}
	return ParseNginxConfig(b, d.Root)
}

// nginxDump returns the whole nginx configuration, nil without nginx.
func (d *Discoverer) nginxDump(ctx context.Context) []byte {
	b, _ := d.nginxConfig(ctx)
	return b
}

// nginxConfig is nginxDump; known is false when there is an nginx that does not show its configuration.
func (d *Discoverer) nginxConfig(ctx context.Context) (b []byte, known bool) {
	dump := d.NginxDump
	if dump == nil {
		if _, err := exec.LookPath("nginx"); err != nil {
			return nil, true
		}
		dump = func(ctx context.Context) ([]byte, error) {
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			return exec.CommandContext(ctx, "nginx", "-T", "-q").Output()
		}
	}
	b, err := dump(ctx)
	if err != nil {
		return nil, false
	}
	return b, true
}

// ParseNginxConfig reads the access_log and log_format directives of an `nginx -T` dump. root prefixes the paths
// (tests).
func ParseNginxConfig(dump []byte, root string) []LogSource {
	toks := nginxTokens(dump)
	formats := map[string]*Format{"combined": NginxDefault()}
	type logDecl struct{ path, format string }
	type server struct {
		names []string
		logs  []logDecl
		off   bool
	}
	var httpLogs []logDecl
	var servers []*server
	var stack []string // block names
	var cur *server
	var stmt []string
	for _, t := range toks {
		switch t {
		case "{":
			name := ""
			if len(stmt) > 0 {
				name = stmt[0]
			}
			stack = append(stack, name)
			if name == "server" && len(stack) >= 1 && contextOf(stack[:len(stack)-1]) == "http" {
				cur = &server{}
				servers = append(servers, cur)
			}
			stmt = nil
		case "}":
			if len(stack) > 0 {
				if stack[len(stack)-1] == "server" {
					cur = nil
				}
				stack = stack[:len(stack)-1]
			}
			stmt = nil
		case ";":
			if len(stmt) == 0 {
				continue
			}
			ctxName := contextOf(stack)
			switch stmt[0] {
			case "log_format":
				if len(stmt) >= 3 {
					parts := stmt[2:]
					if strings.HasPrefix(parts[0], "escape=") {
						parts = parts[1:]
					}
					if f, err := NginxFormat(stmt[1], strings.Join(parts, "")); err == nil {
						formats[stmt[1]] = f
					}
				}
			case "server_name":
				if cur != nil && ctxName == "server" {
					cur.names = append(cur.names, stmt[1:]...)
				}
			case "access_log":
				if len(stmt) < 2 {
					break
				}
				if stmt[1] == "off" {
					if cur != nil && len(stack) > 0 && stack[len(stack)-1] == "server" {
						cur.off = true
					}
					break
				}
				decl := logDecl{path: stmt[1], format: "combined"}
				if len(stmt) >= 3 && !strings.Contains(stmt[2], "=") {
					decl.format = stmt[2]
				}
				switch {
				case cur != nil && ctxName == "server":
					cur.logs = append(cur.logs, decl)
				case ctxName == "http":
					httpLogs = append(httpLogs, decl)
				}
			}
			stmt = nil
		default:
			stmt = append(stmt, t)
		}
	}

	var out []LogSource
	add := func(domain string, l logDecl) {
		if strings.Contains(l.path, "$") || strings.HasPrefix(l.path, "syslog:") || l.path == "/dev/null" ||
			strings.HasPrefix(l.path, "/dev/") {
			return
		}
		f := formats[l.format]
		if f == nil {
			return // unknown or unsupported format: the file is detected or reported as unsupported
		}
		if f.Has(fHost) {
			domain = ""
		}
		out = append(out, LogSource{Domain: domain, Path: filepath.Join(root, l.path), Server: "nginx", Format: f})
	}
	for _, s := range servers {
		domain := primaryName(s.names)
		logs := s.logs
		if len(logs) == 0 && !s.off {
			logs = httpLogs
		}
		if s.off && len(s.logs) == 0 {
			continue
		}
		for _, l := range logs {
			add(domain, l)
		}
	}
	return out
}

func contextOf(stack []string) string {
	for i := len(stack) - 1; i >= 0; i-- {
		switch stack[i] {
		case "http", "server", "stream", "events", "mail":
			return stack[i]
		}
	}
	return ""
}

// primaryName is the first literal server_name ("" for catch-all, wildcard or regex names only).
func primaryName(names []string) string {
	for _, n := range names {
		if n == "" || n == "_" || n == `""` || strings.ContainsAny(n, "~*$") {
			continue
		}
		return NormalizeDomain(n)
	}
	return ""
}

// nginxTokens splits nginx configuration text into words, quoted strings (unquoted), "{", "}" and ";".
// Comments and the "# configuration file …" separators of nginx -T are dropped.
func nginxTokens(b []byte) []string {
	var out []string
	i := 0
	for i < len(b) {
		c := b[i]
		switch {
		case c == '#' || (bytes.HasPrefix(b[i:], []byte("nginx: ")) && (i == 0 || b[i-1] == '\n')):
			// comments, and the "nginx: … syntax is ok" lines if stderr was captured too
			for i < len(b) && b[i] != '\n' {
				i++
			}
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '{' || c == '}' || c == ';':
			out = append(out, string(c))
			i++
		case c == '"' || c == '\'':
			q := c
			i++
			var sb strings.Builder
			for i < len(b) && b[i] != q {
				if b[i] == '\\' && i+1 < len(b) {
					i++
					if b[i] != q && b[i] != '\\' {
						sb.WriteByte('\\')
					}
				}
				sb.WriteByte(b[i])
				i++
			}
			i++
			out = append(out, sb.String())
		default:
			j := i
			for j < len(b) && !bytes.ContainsRune([]byte(" \t\r\n;{}"), rune(b[j])) {
				j++
			}
			out = append(out, string(b[i:j]))
			i = j
		}
	}
	return out
}

// apache reads the Apache configuration files for CustomLog and LogFormat (Debian/Ubuntu and RHEL layouts).
func (d *Discoverer) apache() []LogSource {
	var mains []string
	for _, m := range []string{"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf"} {
		if _, err := os.Stat(d.path(m)); err == nil {
			mains = append(mains, m)
		}
	}
	var out []LogSource
	for _, m := range mains {
		p := d.apacheParser(m)
		for name, s := range map[string]string{"combined": apacheCombined, "common": apacheCommon, "vhost_combined": apacheVhostCombined} {
			p.formats[name], _ = ApacheFormat(name, s)
		}
		p.file(m, 0)
		out = append(out, p.out...)
	}
	return out
}

func (d *Discoverer) apacheParser(main string) *apacheParser {
	serverRoot := filepath.Dir(main)
	if strings.HasSuffix(serverRoot, "/conf") {
		serverRoot = filepath.Dir(serverRoot)
	}
	return &apacheParser{d: d, serverRoot: serverRoot, formats: map[string]*Format{}, seen: map[string]bool{}}
}

type apacheParser struct {
	d          *Discoverer
	serverRoot string
	formats    map[string]*Format
	seen       map[string]bool
	vhost      bool
	names      []string
	pending    []apacheLog
	out        []LogSource
	// The virtual host being read, for VHosts.
	listen  []Listen
	ssl     bool
	docRoot string
	sites   []VHost
	// rewrites: Apache may log another address than the one that connected, or part of the configuration is not known.
	rewrites bool
	// partial: not every site is known.
	partial bool
}

type apacheLog struct{ path, format string }

var rewritingModules = map[string]bool{"cloudflare_module": true, "rpaf_module": true, "extract_forwarded_module": true, "realip_module": true}

var apacheVars = map[string]string{"${APACHE_LOG_DIR}": "/var/log/apache2"}

func (p *apacheParser) file(path string, depth int) {
	if depth > 8 {
		p.rewrites, p.partial = true, true
	}
	if depth > 8 || p.seen[path] {
		return
	}
	p.seen[path] = true
	f, err := os.Open(p.d.path(path))
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var cont string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasSuffix(line, "\\") {
			cont += strings.TrimSuffix(line, "\\") + " "
			continue
		}
		line, cont = cont+line, ""
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for k, v := range apacheVars {
			line = strings.ReplaceAll(line, k, v)
		}
		args := apacheArgs(line)
		if len(args) == 0 {
			continue
		}
		switch strings.ToLower(args[0]) {
		case "include", "includeoptional":
			if len(args) >= 2 {
				pat := args[1]
				if strings.Contains(pat, "${") { // which files that is, is not known
					p.rewrites, p.partial = true, true
				}
				if !filepath.IsAbs(pat) {
					pat = filepath.Join(p.serverRoot, pat)
				}
				matches, _ := filepath.Glob(p.d.path(pat))
				if fi, err := os.Stat(p.d.path(pat)); err == nil && fi.IsDir() {
					matches, _ = filepath.Glob(filepath.Join(p.d.path(pat), "*"))
				}
				sort.Strings(matches)
				for _, m := range matches {
					rel := m
					if p.d.Root != "" {
						rel = strings.TrimPrefix(m, filepath.Clean(p.d.Root))
					}
					p.file(rel, depth+1)
				}
			}
		case "logformat":
			if len(args) >= 3 {
				if f, err := ApacheFormat(args[2], args[1]); err == nil {
					p.formats[args[2]] = f
				}
			}
		case "<virtualhost":
			p.vhost, p.names, p.pending = true, nil, nil
			p.listen, p.ssl, p.docRoot = nil, false, ""
			for _, a := range args[1:] {
				if l, ok := parseListen(strings.TrimSuffix(a, ">")); ok {
					p.listen = append(p.listen, l)
				}
			}
		case "</virtualhost>":
			domain := ""
			if len(p.names) > 0 {
				domain = NormalizeDomain(p.names[0])
			}
			for _, l := range p.pending {
				p.add(domain, l)
			}
			for i := range p.listen {
				p.listen[i].TLS = p.ssl
			}
			p.sites = append(p.sites, sitesOf(p.names, p.docRoot, p.listen)...)
			p.vhost, p.names, p.pending = false, nil, nil
		case "servername", "serveralias":
			if p.vhost && len(args) >= 2 {
				p.names = append(p.names, args[1:]...)
			}
		case "remoteipheader", "remoteipproxyprotocol", "rpafenable", "rpaf_enable", "cloudflareremoteipheader":
			p.rewrites = true
		case "loadmodule":
			// Modules that replace the address without being configured. mod_remoteip is not one of them.
			if len(args) >= 2 && rewritingModules[strings.ToLower(args[1])] {
				p.rewrites = true
			}
		case "documentroot":
			if p.vhost && len(args) >= 2 {
				p.docRoot = args[1]
			}
		case "virtualdocumentroot", "virtualdocumentrootip", "use": // a directory for each host name; a macro
			p.partial = true
		case "sslengine":
			if p.vhost && len(args) >= 2 {
				p.ssl = strings.EqualFold(args[1], "on")
			}
		case "customlog":
			if len(args) >= 3 && !strings.HasPrefix(args[1], "|") && !strings.Contains(strings.ToLower(strings.Join(args[3:], " ")), "env=") {
				l := apacheLog{path: args[1], format: args[2]}
				if p.vhost {
					p.pending = append(p.pending, l)
				} else {
					p.add("", l)
				}
			}
		}
	}
	if sc.Err() != nil { // a directory, or a line that is too long: the rest was not read
		p.rewrites, p.partial = true, true
	}
}

func (p *apacheParser) add(domain string, l apacheLog) {
	f := p.formats[l.format]
	if f == nil && strings.Contains(l.format, "%") {
		f, _ = ApacheFormat("custom", l.format)
	}
	if f == nil {
		return
	}
	if f.Has(fHost) {
		domain = ""
	}
	path := l.path
	if !filepath.IsAbs(path) {
		path = filepath.Join(p.serverRoot, path)
	}
	if domain == "" && !f.Has(fHost) {
		return // the server-wide log of a host with virtual hosts: requests cannot be assigned to a site
	}
	p.out = append(p.out, LogSource{Domain: domain, Path: p.d.path(path), Server: "apache", Format: f})
}

// apacheArgs splits a directive into arguments; double-quoted arguments keep their spaces (\" inside is a quote).
func apacheArgs(line string) []string {
	var out []string
	for i := 0; i < len(line); {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) {
			break
		}
		if line[i] == '"' {
			i++
			var sb strings.Builder
			for i < len(line) && line[i] != '"' {
				if line[i] == '\\' && i+1 < len(line) && (line[i+1] == '"' || line[i+1] == '\\') {
					i++
				}
				sb.WriteByte(line[i])
				i++
			}
			i++
			out = append(out, sb.String())
			continue
		}
		j := i
		for j < len(line) && line[j] != ' ' && line[j] != '\t' {
			j++
		}
		out = append(out, line[i:j])
		i = j
	}
	if len(out) > 0 && strings.HasSuffix(out[len(out)-1], ">") && strings.HasPrefix(out[0], "<") && len(out) > 1 {
		out[len(out)-1] = strings.TrimSuffix(out[len(out)-1], ">")
	}
	return out
}
