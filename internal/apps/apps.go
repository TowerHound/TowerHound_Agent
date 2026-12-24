// Package apps finds the PHP and Node.js projects below the scan roots and reads which package versions they use
// (protocol §19). It then checks the PHP projects (§19.5): settings that should not be on a live site, files the web
// server hands out, and PHP files that changed without a deployment.
//
// The agent runs as root and these directories belong to customers, so the package only ever reads files: it starts no
// process (a package manager or git run inside a customer's directory would execute that customer's configuration as
// root, see TestStartsNoProcess) and follows no symbolic link. It opens the fixed file names listed here and, for their
// checksums, PHP files. What .env and the other settings files hold never leaves this package, not even in an error.
// Everything it reads is untrusted input: file sizes, counts, depth and time are bounded.
package apps

import (
	"cmp"
	"context"
	"path"
	"slices"
	"strings"
	"time"
)

// Project types.
const (
	TypeLaravel      = "laravel"
	TypeCodeIgniter4 = "codeigniter4"
	TypeCodeIgniter3 = "codeigniter3"
	TypeComposer     = "composer" // any other Composer project
	TypeNPM          = "npm"      // package-lock.json, yarn.lock or pnpm-lock.yaml
)

// Package is one installed package version.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Dev: used for development only, says the project file. False also when the file does not tell (yarn.lock).
	Dev bool `json:"dev,omitempty"`
}

// App is one project. A directory with both PHP and Node.js packages yields two.
type App struct {
	Path     string    `json:"path"` // absolute, without a trailing slash
	Type     string    `json:"type"`
	Packages []Package `json:"packages"`
	Audit    *Audit    `json:"audit,omitempty"` // PHP projects only

	at location
}

// Limits bound one scan; of the totals each root can use at most half of what is left. The zero value of a field means
// its default.
type Limits struct {
	Depth       int           // directory levels below a root
	DirsPerRoot int           // directories read per root, so one customer cannot use up the scan of the others
	Dirs        int           // directories read in total
	RootTime    time.Duration // time per root
	Time        time.Duration // total time
	FileBytes   int64         // largest file read
	Apps        int           // projects in the result
	AppPackages int           // packages per project
	Packages    int           // packages in the result
	AuditTime   time.Duration // total time of the checks that follow the walk
	Files       int           // PHP files watched in total, at most half of what is left per root
	AppFiles    int           // PHP files watched per project
	// Settle: files that changed more recently may belong to a deployment that is still running. They are reported by the
	// next scan if they still differ.
	Settle time.Duration
}

// DefaultLimits are used by the agent.
var DefaultLimits = Limits{
	Depth: 6, DirsPerRoot: 20_000, Dirs: 300_000, RootTime: 5 * time.Minute, Time: 30 * time.Minute,
	FileBytes: 16 << 20, Apps: 2_000, AppPackages: 10_000, Packages: 300_000,
	AuditTime: 30 * time.Minute, Files: 2_000_000, AppFiles: 60_000, Settle: 30 * time.Minute,
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits
	return Limits{
		Depth: cmp.Or(l.Depth, d.Depth), DirsPerRoot: cmp.Or(l.DirsPerRoot, d.DirsPerRoot), Dirs: cmp.Or(l.Dirs, d.Dirs),
		RootTime: cmp.Or(l.RootTime, d.RootTime), Time: cmp.Or(l.Time, d.Time), FileBytes: cmp.Or(l.FileBytes, d.FileBytes),
		Apps: cmp.Or(l.Apps, d.Apps), AppPackages: cmp.Or(l.AppPackages, d.AppPackages), Packages: cmp.Or(l.Packages, d.Packages),
		AuditTime: cmp.Or(l.AuditTime, d.AuditTime), Files: cmp.Or(l.Files, d.Files), AppFiles: cmp.Or(l.AppFiles, d.AppFiles),
		Settle: cmp.Or(l.Settle, d.Settle),
	}
}

// Scanner finds the projects below Roots.
type Scanner struct {
	Roots []string
	// ExcludePaths are absolute paths or path.Match patterns; a matching directory is not entered.
	ExcludePaths []string
	// ExcludePackages are lower-case package names or path.Match patterns ("acme/*") left out of the result.
	ExcludePackages []string
	// SkipDirs are directories never entered (mount points of network and pseudo file systems).
	SkipDirs map[string]bool
	Limits   Limits
	// Turn is a number that changes from scan to scan. Among roots of the same depth it picks the one to start with, so
	// that it is not always the same ones that get nothing when the time or another total runs out.
	Turn int

	// Settings switches on the checks of the debug mode and of what the web server hands out (Audit.Debug, Audit.Web).
	// Sites are the sites of this machine's web server, UserAgent names the requests to it. Asked, if set, is called
	// before every request with the host name and the path as it is sent.
	Settings  bool
	Sites     []Site
	UserAgent string
	Asked     func(host, uri string)
	// StateDir switches on the watch over PHP files (Audit.Core, Audit.Files) and keeps their checksums between scans.
	StateDir string
}

// Result is one snapshot.
type Result struct {
	Apps []App // sorted by path and type
	// Incomplete means a limit was reached or a project file could not be read: a project that is not listed may
	// still exist.
	Incomplete bool
	Dirs       int // directories read
	Unreadable int // project files that were too large or not valid
}

// Scan walks the roots. It returns early, with Incomplete set, when ctx is done.
func (s Scanner) Scan(ctx context.Context) Result {
	lim := s.Limits.withDefaults()
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, lim.Time)
	defer cancel()

	w := &walker{Scanner: s, lim: lim, roots: map[string]bool{}, seen: map[inode]bool{}}
	roots := make([]string, 0, len(s.Roots))
	depth := func(root string) int { return strings.Count(root, "/") }
	for _, r := range s.Roots {
		if r = path.Clean(r); path.IsAbs(r) && r != "/" && !w.roots[r] {
			w.roots[r] = true
			roots = append(roots, r)
		}
	}
	// The most specific root first: each has its own share of the limits, and a root that contains others
	// (/var/www/ over /var/www/vhosts/<domain>/) only adds what is not covered yet.
	slices.SortFunc(roots, func(a, b string) int {
		return cmp.Or(cmp.Compare(depth(b), depth(a)), cmp.Compare(a, b))
	})
	for len(roots) > 0 {
		n := 1
		for n < len(roots) && depth(roots[n]) == depth(roots[0]) {
			n++
		}
		for i := range n {
			w.walkRoot(ctx, roots[(i+s.Turn%n+n)%n])
		}
		roots = roots[n:]
	}
	if ctx.Err() != nil {
		w.res.Incomplete = true
	}
	slices.SortFunc(w.res.Apps, func(a, b App) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Type, b.Type))
	})
	s.audit(parent, lim, &w.res)
	return w.res
}

// excludedPath reports whether dir or a directory above it matches an exclusion.
func (s Scanner) excludedPath(dir string) bool {
	for ; dir != "/" && dir != "."; dir = path.Dir(dir) {
		if matchAny(s.ExcludePaths, dir) {
			return true
		}
	}
	return false
}

func matchAny(patterns []string, s string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, s); ok || p == s {
			return true
		}
	}
	return false
}
