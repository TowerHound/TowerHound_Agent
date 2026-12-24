package apps

import (
	"cmp"
	"context"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Audit is what the checks of one PHP project found (protocol §19.5): settings that should not be on a live site, files
// the web server hands out, and PHP files that changed without a deployment. It never holds a value of a setting.
type Audit struct {
	// Debug: the debug mode is on; nil when the project does not tell.
	Debug *bool `json:"debug"`
	// Web: files and directories of the project that must not be readable from the web, and whether they are. Only
	// what exists and was looked at is listed.
	Web   map[string]bool `json:"web"`
	Core  *Core           `json:"core"`  // CodeIgniter 3 without Composer
	Files *Files          `json:"files"` // nil: not watched
	// Unchecked names the checks (CheckWeb, …) that gave no answer this time: what they found before still stands.
	Unchecked []string `json:"unchecked,omitempty"`
}

// Names of checks in Audit.Unchecked.
const (
	CheckWeb   = "web"
	CheckCore  = "core"
	CheckFiles = "files"
)

// Changes is a set of files. Digest changes with every file and every content in it.
type Changes struct {
	Total  int    `json:"total"`
	Digest string `json:"digest,omitempty"`
	List   []File `json:"list"` // the newest ones, at most maxListed
}

// File is one changed file, relative to the project.
type File struct {
	Path  string `json:"path"`
	Added bool   `json:"added,omitempty"` // false: it was there before with another content
}

const (
	// maxListed bounds the files named per set.
	maxListed = 20
	// maxShownPath bounds a file name in the result.
	maxShownPath = 512
)

// location is where a project really is: the root without links and the path below it. App.Path can differ from it by
// links above the root and by the link "current".
type location struct{ root, rel string }

func (l location) path() string { return path.Join(l.root, l.rel) }

// open opens the project directory; no link below the root is followed.
func (l location) open() (int, error) {
	fd, err := syscall.Open("/", openFlags|syscall.O_DIRECTORY, 0)
	if err != nil {
		return -1, err
	}
	defer syscall.Close(fd)
	return openBeneath(fd, l.path()[1:])
}

// auditor checks the projects of one scan.
type auditor struct {
	Scanner
	lim   Limits
	php   map[string]bool // real paths of all PHP projects: one inside another is checked on its own
	sites []Site          // Root without links
	web   *webProbe
	files int             // files looked at
	seen  map[string]bool // baselines in use
	// worked is when the current stretch of work began, see rest.
	worked time.Time
}

// audit fills in App.Audit. A project that is not reached before the time ends has none. Scan roots take turns like in
// the walk, each with at most half of what is left, so that one account cannot use up the checks of the others.
func (s Scanner) audit(ctx context.Context, lim Limits, res *Result) {
	if !s.Settings && s.StateDir == "" {
		// An empty result, not a missing one: what the checks found before they were switched off no longer stands.
		for i := range res.Apps {
			if res.Apps[i].Type != TypeNPM {
				res.Apps[i].Audit = &Audit{Web: map[string]bool{}}
			}
		}
		return
	}
	ctx, cancel := context.WithTimeout(ctx, lim.AuditTime)
	defer cancel()
	a := &auditor{Scanner: s, lim: lim, php: map[string]bool{}, seen: map[string]bool{}, worked: time.Now()}
	byRoot, roots := map[string][]*App{}, []string{}
	for i := range res.Apps {
		app := &res.Apps[i]
		if app.Type == TypeNPM {
			continue
		}
		a.php[app.at.path()] = true
		if byRoot[app.at.root] == nil {
			roots = append(roots, app.at.root)
		}
		byRoot[app.at.root] = append(byRoot[app.at.root], app)
	}
	if s.Settings {
		a.web = newWebProbe(s.UserAgent)
		for _, site := range s.Sites {
			if real, err := filepath.EvalSymlinks(site.Root); err == nil && real != "/" {
				site.Root = real
				a.sites = append(a.sites, site)
			}
		}
	}
	for i := range roots {
		n := len(roots)
		a.auditRoot(ctx, byRoot[roots[(i+s.Turn%n+n)%n]])
	}
	if s.StateDir != "" {
		pruneBaselines(s.StateDir, a.seen, time.Now())
	}
}

func (a *auditor) auditRoot(ctx context.Context, list []*App) {
	if end, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Until(end)/2)
		defer cancel()
	}
	maxFiles := half(a.files, a.lim.Files)
	for i := range list {
		app := list[(i+a.Turn%len(list)+len(list))%len(list)]
		if app.at.path() == "/" || ctx.Err() != nil {
			continue
		}
		fd, err := app.at.open()
		if err != nil {
			continue
		}
		app.Audit = a.project(ctx, fd, app, maxFiles)
		syscall.Close(fd)
	}
}

// project runs the checks of one project; nil when the time ended.
func (a *auditor) project(ctx context.Context, fd int, app *App, maxFiles int) *Audit {
	out := &Audit{Web: map[string]bool{}}
	if a.Settings {
		out.Debug = debugMode(fd, app.Type)
		if !a.checkWeb(ctx, fd, app, out.Web) {
			out.Unchecked = append(out.Unchecked, CheckWeb)
		}
	}
	if a.StateDir != "" {
		a.checkFiles(ctx, fd, app, maxFiles, out)
	}
	if ctx.Err() != nil {
		return nil
	}
	return out
}

// rest pauses for as long as the work since the last pause took, like the walk.
func (a *auditor) rest(ctx context.Context) {
	if d := time.Since(a.worked); d > workSlice {
		pause(ctx, d)
		a.worked = time.Now()
	}
}

// changed is a file that differs, before it is put into Changes.
type changed struct {
	path  string
	added bool
	hash  digest
	at    time.Time // last change
}

func newChanges(list []changed) Changes {
	out := Changes{Total: len(list), List: []File{}}
	if len(list) == 0 {
		return out
	}
	slices.SortFunc(list, func(a, b changed) int { return cmp.Compare(a.path, b.path) })
	h := newDigest()
	for _, c := range list {
		h.Write([]byte(c.path))
		h.Write([]byte{0})
		h.Write(c.hash[:])
	}
	out.Digest = sum(h).String()
	slices.SortStableFunc(list, func(a, b changed) int { return b.at.Compare(a.at) })
	for _, c := range list[:min(len(list), maxListed)] {
		out.List = append(out.List, File{Path: shownPath(c.path), Added: c.added})
	}
	return out
}

// shownPath makes a file name safe to send: its owner chooses it.
func shownPath(p string) string {
	p = strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r < 0xa0 {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(p, "?"))
	if len(p) > maxShownPath {
		p = strings.ToValidUTF8(p[:maxShownPath-3], "") + "…"
	}
	return p
}
