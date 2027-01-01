package packages

import (
	"context"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/apps"
)

// Page is a page of the site that was asked for before and after the change. A status is 0 when there was no complete answer.
type Page struct {
	Host   string `json:"host"`
	Path   string `json:"path"`
	Before int    `json:"before"`
	After  int    `json:"after"`
	// Restored is the status with the earlier packages back in place.
	Restored int `json:"restored,omitempty"`

	site apps.Site
	uri  string
}

// Why Outcome.Pages says nothing about the site.
const (
	UncheckedNoSite  = "no_site" // no site of the web server belongs to the project
	UncheckedOPcache = "opcache" // PHP does not notice new files until it is restarted
)

const (
	maxCheckedSites = 3
	maxCheckedNames = 5 // per document root
	checkTries      = 3
	askEvery        = 2500 * time.Millisecond // OPcache looks for new files every 2 seconds
)

func works(status int) bool { return status > 0 && status < 500 }

// pages asks for the home page of each site of the project, and for extra, before anything changes.
func (p *Planner) pages(ctx context.Context, pr *project, extra string) []Page {
	type root struct {
		home  string
		names []apps.Site
	}
	var roots []*root
	at := map[string]*root{}
	for _, s := range pr.sites {
		home := "/"
		if rel, ok := under(pr.Path, s.Root); ok && rel != "" {
			home = "/" + rel + "/"
		} else if _, inside := under(s.Root, pr.Path); !ok && !inside {
			continue
		}
		r := at[s.Root]
		if r == nil {
			if len(roots) == maxCheckedSites {
				continue
			}
			r = &root{home: home}
			at[s.Root], roots = r, append(roots, r)
		}
		if len(r.names) < maxCheckedNames {
			r.names = append(r.names, s)
		}
	}
	var out []Page
	for _, r := range roots {
		// One of the names of a site often only redirects to another, and PHP is not asked at all.
		var best *Page
		for _, s := range r.names {
			uri := (&url.URL{Path: r.home}).EscapedPath()
			pg := Page{Host: s.Name, Path: r.home, Before: p.Ask(ctx, s, uri), site: s, uri: uri}
			if best == nil || rank(pg.Before) < rank(best.Before) {
				best = &pg
			}
			if rank(best.Before) == 0 {
				break
			}
		}
		out = append(out, *best)
		if extra != "" && extra != r.home {
			out = append(out, Page{Host: best.Host, Path: extra, Before: p.Ask(ctx, best.site, extra), site: best.site, uri: extra})
		}
	}
	return out
}

func rank(status int) int {
	switch {
	case status >= 200 && status < 300:
		return 0
	case works(status) && status/100 != 3:
		return 1
	case works(status):
		return 2
	}
	return 3
}

// broken asks for the pages again and reports whether one that worked does not any more. A single failure is not enough: a
// server that is busy or just restarts PHP must not undo an update.
func (p *Planner) broken(ctx context.Context, pages []Page) bool {
	broken := false
	for i := range pages {
		pg := &pages[i]
		failed := 0
		for try := range checkTries {
			if try > 0 && !sleepFor(ctx, p.every()) {
				break
			}
			if pg.After = p.Ask(ctx, pg.site, pg.uri); !works(pg.After) {
				failed++
			}
			if !works(pg.Before) {
				break // it says nothing about the change
			}
		}
		broken = broken || works(pg.Before) && (failed >= 2 || !works(pg.After))
	}
	return broken
}

func (p *Planner) restored(ctx context.Context, pages []Page) {
	sleepFor(ctx, p.every())
	for i := range pages {
		pages[i].Restored = p.Ask(ctx, pages[i].site, pages[i].uri)
	}
}

func (p *Planner) every() time.Duration {
	if p.wait > 0 {
		return p.wait
	}
	return askEvery
}

var validateTimestamps = regexp.MustCompile(`(?im)^\s*(?:php_(?:admin_)?(?:value|flag)\[)?opcache\.validate_timestamps\]?\s*=\s*"?\s*([a-z0-9]+)`)

// frozen reports whether PHP keeps using the files it has read until it is restarted. Root does not restart it.
func frozen(root, version string, o *Owner) bool {
	short := strings.ReplaceAll(version, ".", "")
	state := false
	read := func(file string, ours func(string) bool) {
		f, err := os.Open(file)
		if err != nil {
			return
		}
		b, _ := io.ReadAll(io.LimitReader(f, 1<<20))
		f.Close()
		if ours != nil && !ours(string(b)) {
			return
		}
		for _, m := range validateTimestamps.FindAllStringSubmatch(string(b), -1) {
			state = slices.Contains([]string{"0", "off", "no", "false"}, strings.ToLower(m[1]))
		}
	}
	for _, pattern := range []string{
		"/opt/plesk/php/" + version + "/etc/php.ini", "/opt/plesk/php/" + version + "/etc/php.d/*.ini",
		"/opt/cpanel/ea-php" + short + "/root/etc/php.ini", "/opt/cpanel/ea-php" + short + "/root/etc/php.d/*.ini",
		"/etc/php/" + version + "/fpm/php.ini", "/etc/php/" + version + "/fpm/conf.d/*.ini",
		"/etc/opt/remi/php" + short + "/php.ini", "/etc/opt/remi/php" + short + "/php.d/*.ini",
		"/etc/php.ini", "/etc/php.d/*.ini",
	} {
		files, _ := filepath.Glob(root + pattern)
		for _, f := range files {
			read(f, nil)
		}
	}
	// The pool of the site has the last word. Only the ones of this user say something about it.
	user := regexp.MustCompile(`(?m)^\s*user\s*=\s*["']?` + regexp.QuoteMeta(o.Name) + `["']?\s*$`)
	for _, l := range phpLayouts {
		for _, f := range glob(root, l.pools) {
			if l.versionOf(f) == version {
				read(root+f, user.MatchString)
			}
		}
	}
	return state
}
