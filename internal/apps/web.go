package apps

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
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
	// maxWebSites and maxWebListen bound the host names tried per project and the addresses per name.
	maxWebSites  = 3
	maxWebListen = 4
)

// private are the directories of a framework that must not be readable from the web.
var private = map[string]string{TypeLaravel: "storage", TypeCodeIgniter4: "writable", TypeCodeIgniter3: "application"}

// checkWeb asks this machine's own web server for .env and for a file of the framework's private directory, and compares
// the answer with the file on disk. Only an equal answer counts: many sites answer 200 to every address. The answer is
// compared and thrown away. It returns false when a file could not be asked for although a site might serve it.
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

	project, known, sites := app.at.path(), false, []Site{}
	var prefixes []string
	for _, s := range a.sites {
		if rel, ok := below(project, s.Root); ok {
			known = true
			if len(sites) < maxWebSites {
				sites, prefixes = append(sites, s), append(prefixes, rel)
			}
		} else if _, ok := below(s.Root, project); ok {
			known = true // only a directory of the project is served, such as public/
		}
	}
	if !known {
		return len(a.sites) > 0 // no site serves the project; without any site the configuration could not be read
	}
	complete := true
	for _, t := range targets {
		served, answered := false, len(sites) == 0
		for i, s := range sites {
			u := (&url.URL{Path: "/" + path.Join(prefixes[i], t.file)}).EscapedPath()
			for _, l := range s.Listen[:min(len(s.Listen), maxWebListen)] {
				got, ok := a.web.get(ctx, s.Name, l, u, len(t.want))
				a.worked = time.Now() // waiting for an answer is no work
				answered = answered || ok
				served = ok && bytes.Equal(got, t.want)
				clear(got)
				if served {
					break
				}
			}
			if served {
				break
			}
		}
		if answered {
			out[t.name] = served
		} else {
			complete = false
		}
	}
	return complete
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
	dead  map[string]bool // sites that did not answer in this scan
}

func newWebProbe(userAgent string) *webProbe {
	w := &webProbe{agent: userAgent, own: map[netip.Addr]bool{}, dead: map[string]bool{}}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			w.own[p.Addr().Unmap()] = true
		}
	}
	return w
}

// get returns the first n bytes of the answer to GET uri; nil when the answer is not a file. It returns false when the
// site did not answer.
func (w *webProbe) get(ctx context.Context, host string, l Listen, uri string, n int) ([]byte, bool) {
	addr := l.Addr.Addr().Unmap()
	switch {
	case addr == netip.IPv4Unspecified():
		addr = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	case addr == netip.IPv6Unspecified():
		addr = netip.IPv6Loopback()
	}
	if !addr.IsLoopback() && !w.own[addr] {
		return nil, false
	}
	to := netip.AddrPortFrom(addr, l.Addr.Port()).String()
	id := host + " " + to
	if w.dead[id] || ctx.Err() != nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, webTimeout)
	defer cancel()
	scheme := "http"
	if l.TLS {
		scheme = "https"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host+uri, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("User-Agent", w.agent)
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
	defer tr.CloseIdleConnections()
	res, err := tr.RoundTrip(req) // follows no redirect
	if err != nil {
		w.dead[id] = true
		return nil, false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, res.StatusCode < 500
	}
	b := make([]byte, n)
	if got, err := io.ReadFull(res.Body, b); err != nil {
		clear(b)
		return nil, got == 0 || err == io.ErrUnexpectedEOF
	}
	return b, true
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
