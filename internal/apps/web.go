package apps

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Site is a host name the web server of this machine answers to.
type Site struct {
	Name   string
	Root   string // document root
	Listen []Listen
}

// Listen is an address the site answers on. An unspecified address stands for loopback.
type Listen struct {
	Addr netip.AddrPort
	TLS  bool
}

const (
	webTimeout = 5 * time.Second
	// webCompare is how much of a file is compared with the answer.
	webCompare = 4096
	// webProjectTime bounds the time for one project: a site can be slow on purpose.
	webProjectTime = 30 * time.Second
	// maxWebSites and maxWebListen bound the host names tried per project and the addresses per name. When there are
	// more, "not readable" is not certain and is not reported.
	maxWebSites  = 20
	maxWebListen = 8
)

// private are the directories of a framework that must not be readable from the web.
var private = map[string]string{TypeLaravel: "storage", TypeCodeIgniter4: "writable", TypeCodeIgniter3: "application"}

// checkWeb asks this machine's own web server for .env and for a file of the framework's private directory, and compares
// the answer with the file on disk. Only an equal answer counts: many sites answer 200 to every address. The answer is
// compared and thrown away. A file counts as not readable only when every site that might serve it has said so; it
// returns false when that is not known.
func (a *auditor) checkWeb(ctx context.Context, dirFD int, app *App, out map[string]bool) bool {
	type target struct {
		name, file string
		want       []byte
	}
	var targets []target
	add := func(name string, files ...string) {
		for _, f := range files {
			if b := readStart(dirFD, f); len(bytes.TrimSpace(b)) > 0 {
				targets = append(targets, target{name, f, b})
				return
			}
		}
	}
	add(".env", ".env")
	switch dir := private[app.Type]; dir {
	case "storage", "writable":
		// Never a PHP file: asking for one would run it.
		add(dir, append(logFiles(dirFD, dir+"/logs"), dir+"/logs/index.html", dir+"/index.html")...)
	case "application":
		add(dir, dir+"/index.html", dir+"/config/index.html")
	}
	defer func() {
		for _, t := range targets {
			clear(t.want)
		}
	}()
	if len(targets) == 0 {
		return true
	}

	project, known, all := app.at.path(), false, true
	var sites []Site
	var prefixes []string
	for _, s := range a.sites {
		if rel, ok := below(project, s.Root); ok {
			known = true
			if len(sites) == maxWebSites {
				all = false
				break
			}
			sites, prefixes = append(sites, s), append(prefixes, rel)
		} else if _, ok := below(s.Root, project); ok {
			known = true // only a directory of the project is served, such as public/
		}
	}
	if !known {
		for _, root := range a.doubt {
			_, above := below(project, root)
			_, inside := below(root, project)
			if above || inside {
				return false
			}
		}
		return len(a.sites) > 0 // no site serves the project; without any site the configuration could not be read
	}
	ctx, cancel := context.WithTimeout(ctx, webProjectTime)
	defer cancel()
	complete := true
	for _, t := range targets {
		served, sure := false, all
		for i := 0; i < len(sites) && !served; i++ {
			var answered bool
			served, answered = a.askSite(ctx, sites[i], "/"+path.Join(prefixes[i], t.file), t.want)
			sure = sure && answered
		}
		if served || sure {
			out[t.name] = served
		} else {
			complete = false
		}
	}
	return complete
}

// askSite reports whether a site hands out a file, and whether it answered on each of its ports. An address of another
// machine is not asked; where the site has a second one on the same port, that one is enough.
func (a *auditor) askSite(ctx context.Context, s Site, file string, want []byte) (served, answered bool) {
	uri := (&url.URL{Path: file}).EscapedPath()
	ports := map[uint16]bool{}
	for _, l := range s.Listen[:min(len(s.Listen), maxWebListen)] {
		got, ok := a.web.get(ctx, s.Name, l, uri, len(want))
		a.worked = time.Now() // waiting for an answer is no work
		served = ok && bytes.Equal(got, want)
		clear(got)
		if served {
			return true, true
		}
		ports[l.Addr.Port()] = ports[l.Addr.Port()] || ok
	}
	answered = len(ports) > 0 && len(s.Listen) <= maxWebListen
	for _, ok := range ports {
		answered = answered && ok
	}
	return false, answered
}

// fileOwner is the user ID a path belongs to; a test can replace it.
var fileOwner = func(_ string, st *syscall.Stat_t) uint32 { return st.Uid }

// siteRoot resolves the links in a document root. sure is false when a customer's link leads to something that is not
// theirs: an account could otherwise point its site at the directories of others and answer for them. A link belongs to
// its owner, or to the owner of the directory it is in when root made it, because that one can move it.
func siteRoot(root string) (real string, sure bool, err error) {
	links := 0
	var resolve func(at, rest string) (string, bool, error)
	resolve = func(at, rest string) (string, bool, error) {
		sure := true
		if path.IsAbs(rest) {
			at = "/"
		}
		for name := range strings.SplitSeq(rest, "/") {
			switch name {
			case "", ".":
				continue
			case "..":
				at = path.Dir(at) // at has no links
				continue
			}
			var st, dir, end syscall.Stat_t
			next := path.Join(at, name)
			if err := syscall.Lstat(next, &st); err != nil {
				return "", false, err
			}
			if st.Mode&syscall.S_IFMT != syscall.S_IFLNK {
				at = next
				continue
			}
			if links++; links > 40 {
				return "", false, syscall.ELOOP
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", false, err
			}
			if err := syscall.Lstat(at, &dir); err != nil {
				return "", false, err
			}
			to, ok, err := resolve(at, target)
			if err != nil {
				return "", false, err
			}
			if err := syscall.Lstat(to, &end); err != nil {
				return "", false, err
			}
			owner := fileOwner(next, &st)
			if owner == 0 {
				owner = fileOwner(at, &dir)
			}
			sure = sure && ok && (owner == 0 || owner == fileOwner(to, &end))
			at = to
		}
		return at, sure, nil
	}
	return resolve("/", root)
}

// below returns the path of p below dir.
func below(p, dir string) (string, bool) {
	if p == dir {
		return "", true
	}
	return strings.CutPrefix(p, dir+"/")
}

// logFiles are the *.log files of a directory, laravel.log first.
func logFiles(dirFD int, dir string) []string {
	var out []string
	eachEntry(dirFD, dir, maxEntries, func(name string, typ entryType) {
		if typ == entryFile && strings.HasSuffix(name, ".log") && len(out) < 1000 {
			out = append(out, dir+"/"+name)
		}
	})
	slices.SortFunc(out, func(a, b string) int {
		if first := dir + "/laravel.log"; a == first || b == first {
			if a == b {
				return 0
			} else if a == first {
				return -1
			}
			return 1
		}
		return strings.Compare(b, a) // the newest of the ones named by date
	})
	return out[:min(len(out), 3)]
}

// readStart reads the first webCompare bytes of a file; nil when it cannot be read.
func readStart(dirFD int, rel string) []byte {
	f, _, err := openFile(dirFD, rel)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, webCompare))
	if err != nil {
		return nil
	}
	return b
}

// webProbe sends the requests. They go to this machine only: a site whose configured address is not one of its own is
// not asked, and a redirect is not followed.
type webProbe struct {
	agent string
	own   map[netip.Addr]bool
	asked func(host, uri string) // may be nil
	dead  map[string]bool        // sites that did not answer in this scan
}

func newWebProbe(userAgent string, asked func(host, uri string)) *webProbe {
	return &webProbe{agent: userAgent, own: OwnAddrs(), asked: asked, dead: map[string]bool{}}
}

// OwnAddrs are the addresses of this machine's interfaces.
func OwnAddrs() map[netip.Addr]bool {
	own := map[netip.Addr]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			own[p.Addr().Unmap()] = true
		}
	}
	return own
}

// get returns the first n bytes of the answer to GET uri; nil when the answer is not a file. It returns false when the
// site did not answer.
func (w *webProbe) get(ctx context.Context, host string, l Listen, uri string, n int) ([]byte, bool) {
	to, ok := l.here(w.own)
	if !ok {
		return nil, false
	}
	id := host + " " + to
	if w.dead[id] || ctx.Err() != nil {
		return nil, false
	}
	project := ctx
	ctx, cancel := context.WithTimeout(ctx, webTimeout)
	defer cancel()
	// A site that does not answer in time is not asked again, unless it was the time of the project that ended.
	failed := func() ([]byte, bool) {
		w.dead[id] = project.Err() == nil
		return nil, false
	}
	if w.asked != nil {
		w.asked(host, uri)
	}
	res, done, err := ask(ctx, w.agent, host, to, l.TLS, uri)
	if err != nil {
		return failed()
	}
	defer done()
	if res.StatusCode != http.StatusOK {
		return nil, res.StatusCode < 500
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(res.Body, b); err != nil {
		clear(b)
		if err != io.EOF && err != io.ErrUnexpectedEOF { // the file is longer than the answer
			return failed()
		}
		return nil, true
	}
	return b, true
}

// here returns the address on this machine to connect to, false when the site answers on another one.
func (l Listen) here(own map[netip.Addr]bool) (string, bool) {
	addr := l.Addr.Addr().Unmap()
	switch {
	case addr == netip.IPv4Unspecified():
		addr = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	case addr == netip.IPv6Unspecified():
		addr = netip.IPv6Loopback()
	}
	return netip.AddrPortFrom(addr, l.Addr.Port()).String(), addr.IsLoopback() || own[addr]
}

// ask sends one GET request to an address of this machine. It follows no redirect. done releases the answer.
func ask(ctx context.Context, agent, host, to string, useTLS bool, uri string) (res *http.Response, done func(), err error) {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host+uri, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", agent)
	tr := &http.Transport{ // no proxy
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", to)
		},
		// The connection stays on this machine and nothing secret is sent; many sites behind a CDN have a certificate
		// that only the CDN accepts.
		TLSClientConfig:        &tls.Config{ServerName: host, InsecureSkipVerify: true}, // #nosec G402
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	if res, err = tr.RoundTrip(req); err != nil {
		tr.CloseIdleConnections()
		return nil, nil, err
	}
	return res, func() { res.Body.Close(); tr.CloseIdleConnections() }, nil
}

const (
	pageTimeout = 20 * time.Second
	pageSize    = 4 << 20
)

// phpDied is what PHP writes into a page with status 200 when it stops in the middle of it and errors are displayed.
var phpDied = regexp.MustCompile(`(?:<b>|PHP |\n)(?:Fatal|Parse) error(?:</b>)?: `)

// PageStatus asks this machine's own web server for a page of a site and returns the status, 0 when there was no complete
// answer. The answer is thrown away. Encrypted ports come first: on the others many sites only redirect.
func PageStatus(ctx context.Context, userAgent string, s Site, uri string) int {
	own := OwnAddrs()
	listen := slices.Clone(s.Listen)
	slices.SortStableFunc(listen, func(a, b Listen) int {
		switch {
		case a.TLS == b.TLS:
			return 0
		case a.TLS:
			return -1
		}
		return 1
	})
	for _, l := range listen[:min(len(listen), maxWebListen)] {
		to, ok := l.here(own)
		if !ok {
			continue
		}
		if status, connected := page(ctx, userAgent, s.Name, to, l.TLS, uri); connected {
			return status
		}
	}
	return 0
}

func page(ctx context.Context, userAgent, host, to string, useTLS bool, uri string) (status int, connected bool) {
	ctx, cancel := context.WithTimeout(ctx, pageTimeout)
	defer cancel()
	res, done, err := ask(ctx, userAgent, host, to, useTLS, uri)
	if err != nil {
		return 0, !errors.Is(err, syscall.ECONNREFUSED)
	}
	defer done()
	b, err := io.ReadAll(io.LimitReader(res.Body, pageSize))
	if err != nil || phpDied.Match(b) {
		return 0, true
	}
	return res.StatusCode, true
}

type entryType int

const (
	entryOther entryType = iota
	entryFile
	entryDir
)

// eachEntry lists a directory below dirFD without following links; false when it has more than limit entries or cannot
// be read.
func eachEntry(dirFD int, rel string, limit int, fn func(name string, typ entryType)) bool {
	fd, err := openBeneath(dirFD, rel)
	if err != nil {
		return false
	}
	// By this name the type of an entry is found also on file systems that do not list it.
	d := os.NewFile(uintptr(fd), "/proc/self/fd/"+strconv.Itoa(fd))
	defer d.Close()
	for total := 0; ; {
		entries, err := d.ReadDir(1024)
		for _, e := range entries {
			typ := entryOther
			if e.IsDir() {
				typ = entryDir
			} else if e.Type().IsRegular() {
				typ = entryFile
			}
			fn(e.Name(), typ)
		}
		if err != nil {
			return err == io.EOF
		}
		if total += len(entries); total >= limit {
			return false
		}
	}
}
