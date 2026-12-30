package realtime

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/TowerHound/TowerHound_Agent/internal/command"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
)

// interest says how much of a directory is watched.
type interest int

const (
	watchNothing interest = iota
	watchCode             // only files a web server or a shell may run
	watchAll
)

type baseKind int

const (
	baseHomes  baseKind = iota // /home*/: one directory per account
	baseWeb                    // /var/www/: one directory per site
	baseVhosts                 // /var/www/vhosts/: one directory per domain
	baseExtra                  // a root from policy.toml
)

// base is a directory that holds sites, by its real path without a trailing slash.
type base struct {
	path string
	kind baseKind
}

// layout knows where the sites of this server are and which files in them are of interest.
type layout struct{ bases []base }

var homesDir = regexp.MustCompile(`^home[0-9]*$`)

// readLayout finds the directories that hold sites: the built-in scan roots and extra_scan_roots of policy.toml.
func readLayout(extra []string) layout {
	var l layout
	add := func(dir string, kind baseKind) {
		// The kernel reports real paths, and so do the findings of commanded scans.
		real, err := filepath.EvalSymlinks(dir)
		if err != nil || real == "/" || slices.ContainsFunc(l.bases, func(b base) bool { return b.path == real }) {
			return
		}
		if st, err := os.Stat(real); err != nil || !st.IsDir() {
			return
		}
		l.bases = append(l.bases, base{real, kind})
	}
	if entries, err := os.ReadDir("/"); err == nil {
		for _, e := range entries {
			if homesDir.MatchString(e.Name()) {
				add("/"+e.Name(), baseHomes)
			}
		}
	}
	add("/var/www", baseWeb)
	add("/var/www/vhosts", baseVhosts)
	for _, r := range extra {
		add(r, baseExtra)
	}
	l.sort()
	return l
}

// sort puts the most specific base first.
func (l layout) sort() {
	slices.SortStableFunc(l.bases, func(a, b base) int { return len(b.path) - len(a.path) })
}

// skipInAccount are the directories of an account that hold no site: mail, logs, statistics and private data of the
// control panel, of the shell and of tools.
var skipInAccount = map[string]bool{
	"mail": true, "maildir": true, "imap": true, "etc": true, "ssl": true,
	"logs": true, "log": true, "access-logs": true, "statistics": true, "stats": true, "awstats": true, "webalizer": true,
	"tmp": true, "conf": true, "backup": true, "backups": true,
	".cpanel": true, ".cphorde": true, ".cagefs": true, ".cl.selector": true, ".clwpos": true, ".spamassassin": true, ".trash": true,
	".cache": true, ".npm": true, ".composer": true, ".nvm": true, ".ssh": true, ".gnupg": true,
}

// scratchDirs are directories below a site that applications fill all the time (cache, sessions, logs). They would keep
// the scanner busy, yet a hidden shell in one of them can still be called, so the files that can be run are kept.
var scratchDirs = map[string]bool{
	"caches": true, "sessions": true, "session": true, "logs": true, "log": true, "tmp": true, "temp": true, "stats": true,
}

// place is where a directory is: the account it belongs to and how much of it is watched.
type place struct {
	account  string
	interest interest
}

// under returns the path of p below dir; ok is false when p is not in dir.
func under(p, dir string) (rel string, ok bool) {
	if p == dir {
		return "", true
	}
	return strings.CutPrefix(p, dir+"/")
}

// dir classifies the directory p (a real path).
func (l layout) dir(p string) place {
	for _, b := range l.bases {
		rel, ok := under(p, b.path)
		if !ok {
			continue
		}
		var parts []string
		if rel != "" {
			parts = strings.Split(rel, "/")
		}
		account := b.path
		if b.kind == baseExtra {
			return place{account, scratch(parts)}
		}
		if len(parts) == 0 {
			if b.kind == baseWeb {
				return place{account, watchAll} // a site right in /var/www
			}
			return place{account, watchNothing}
		}
		name := parts[0]
		switch b.kind {
		case baseHomes:
			if hostinfo.NoHome(name) || !command.ValidUser(name) {
				return place{}
			}
		case baseVhosts:
			if !command.ValidDomain(name) {
				return place{}
			}
		}
		account += "/" + name
		// A directory of /var/www is often itself the site, so nothing in it is private.
		if b.kind != baseWeb && len(parts) > 1 && skipInAccount[strings.ToLower(parts[1])] {
			return place{account, watchNothing}
		}
		return place{account, scratch(parts[1:])}
	}
	return place{}
}

func scratch(parts []string) interest {
	for _, part := range parts {
		if part = strings.ToLower(part); scratchDirs[part] || strings.HasSuffix(part, "cache") {
			return watchCode
		}
	}
	return watchAll
}

// parent reports whether dir holds accounts or is above a base: a directory moved there is itself an account or holds some.
func (l layout) parent(dir string) bool {
	return slices.ContainsFunc(l.bases, func(b base) bool { return b.path == dir || strings.HasPrefix(b.path, strings.TrimSuffix(dir, "/")+"/") })
}

var codeSuffixes = []string{".phtml", ".pht", ".phar", ".phps", ".inc", ".cgi", ".pl", ".py", ".sh", ".bash", ".rb", ".so", ".asp", ".aspx", ".jsp"}

// runnable reports whether a web server or a shell may run a file with this name.
func runnable(name string) bool {
	name = strings.ToLower(name)
	if strings.Contains(name, ".php") || name == ".htaccess" || name == ".user.ini" {
		return true
	}
	return slices.ContainsFunc(codeSuffixes, func(s string) bool { return strings.HasSuffix(name, s) })
}

// wants reports whether a file with this name in a directory of that interest is scanned.
func (i interest) wants(name string) bool {
	return i == watchAll || i == watchCode && runnable(name)
}

// listable reports whether p can be written into a list of one path per line without being read as something else.
func listable(p string) bool {
	if len(p) >= maxPath || !path.IsAbs(p) || !utf8.ValidString(p) { // tools of the engine drop or change other bytes
		return false
	}
	for i := range len(p) {
		if p[i] < 0x20 || p[i] == 0x7f {
			return false
		}
	}
	return true
}

// scratchOutside are the directories outside the sites where uploads and archives are written before they are moved into
// place. Limited mode follows files from there.
var scratchOutside = []string{"/tmp", "/var/tmp"}

// mayMoveIn reports whether a file written to p may still be moved into a site.
func (l layout) mayMoveIn(p string) bool {
	for _, d := range scratchOutside {
		if strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	pl := l.dir(path.Dir(p))
	if pl.interest.wants(path.Base(p)) {
		return true
	}
	if pl.account == "" {
		return false
	}
	rel, _ := under(p, pl.account)
	first, _, _ := strings.Cut(rel, "/")
	return strings.EqualFold(first, "tmp") || pl.interest == watchCode
}
