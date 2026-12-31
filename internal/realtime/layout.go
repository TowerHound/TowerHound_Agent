package realtime

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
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
	baseHomes   baseKind = iota // /home*/: one directory per account
	baseWeb                     // /var/www/: one directory per site
	baseVhosts                  // /var/www/vhosts/: one directory per domain
	baseExtra                   // a root from policy.toml
	baseAccount                 // the home directory of the user the agent runs as without root
)

// base is a directory that holds sites, by its real path without a trailing slash.
type base struct {
	path string
	kind baseKind
}

// layout knows where the sites of this server are and which files in them are of interest.
type layout struct {
	bases []base
	own   []string // directories of the agent in them
	users users
	uid   func(p string) (uid uint32, ok bool) // tests: the owner of a file or directory
}

var homesDir = regexp.MustCompile(`^home[0-9]*$`)

// readLayout finds the directories that hold sites: the built-in scan roots and extra_scan_roots of policy.toml.
func readLayout(own, extra []string) layout {
	l := layout{users: readUsers()}
	l.leaveOut(own)
	add := l.add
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

// add puts a directory with sites into the layout, unless it does not exist.
func (l *layout) add(dir string, kind baseKind) {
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

// userLayout is the layout without root: the home directory of the user and extra_scan_roots, without the directories of
// the agent itself.
func userLayout(home string, own, extra []string) layout {
	l := layout{users: readUsers()}
	l.leaveOut(own)
	l.add(home, baseAccount)
	for _, r := range extra {
		l.add(r, baseExtra)
	}
	l.sort()
	return l
}

// leaveOut sets the directories of the agent.
func (l *layout) leaveOut(own []string) {
	for _, dir := range own {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			dir = real
		}
		l.own = append(l.own, filepath.Clean(dir))
	}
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
	account  string // its directory
	interest interest
	extra    bool // the account is a root from policy.toml
}

// Many customers can have their sites below one directory: /var/www/clients/client1/web1, or a root from policy.toml. Such
// a directory is an account for each of them, named "/var/www/clients//5001" after the user the customer's own directory
// belongs to, or "/var/www/clients//./client1/web1" after that directory when there is no such user. Files of another
// user in there (a web server that runs as one user for all) are "/var/www/clients//5001//33", so that they are not held
// up together with those in the directories of others. A customer must not be able to have any number of these names.
const (
	userMark    = "//" // in no real path
	unknownUser = "?"  // all of them together
)

// splitAccount returns the directory of an account, and the customer when it is only the part of one.
func splitAccount(account string) (dir, name string) {
	dir, name, _ = strings.Cut(account, userMark)
	name, _, _ = strings.Cut(name, userMark)
	return dir, name
}

// customer returns the account without the distinction between the users who write to its directories.
func customer(account string) string {
	if dir, name := splitAccount(account); name != "" {
		return dir + userMark + name
	}
	return account
}

func (l layout) owner(p string) (uint32, bool) {
	if l.uid != nil {
		return l.uid(p)
	}
	var st syscall.Stat_t
	err := syscall.Lstat(p, &st)
	return st.Uid, err == nil
}

// shared reports whether the account's directory may hold the sites of several customers: it is a root from policy.toml or
// belongs to root. The directory of a hosting account belongs to its user.
func (l layout) shared(pl place) bool {
	if pl.account == "" {
		return false
	}
	uid, ok := l.owner(pl.account)
	return ok && (uid == 0 || pl.extra)
}

// accountOfDir returns the account of the directory p at pl. In a shared one the topmost directory that belongs neither to
// root nor to the owner of the whole tells the customer: nobody but these two can put it there or replace it. Those above
// are nobody's, and the result is pl.account.
func (l layout) accountOfDir(pl place, p string) string {
	rel, ok := under(p, pl.account)
	if !ok || rel == "" || !l.shared(pl) {
		return pl.account
	}
	uid, _ := l.owner(pl.account)
	whole, _ := l.users.real(uid)
	top := "."
	for name := range strings.SplitSeq(rel, "/") {
		top += "/" + name
		uid, ok := l.owner(path.Join(pl.account, top))
		if !ok {
			break
		}
		user, known := l.users.real(uid)
		switch {
		case uid == 0 || user == whole:
		case known:
			return pl.account + userMark + strconv.Itoa(int(user))
		default:
			return pl.account + userMark + top
		}
	}
	return pl.account
}

// accountOf returns the account of the file p in a directory at pl.
func (l layout) accountOf(pl place, p string) string {
	if !l.shared(pl) {
		return pl.account
	}
	account := l.accountOfDir(pl, path.Dir(p))
	uid, ok := l.owner(p)
	if !ok {
		return account // gone; its events are the only trace
	}
	writer := unknownUser
	if user, known := l.users.real(uid); known {
		writer = strconv.Itoa(int(user))
	}
	if _, name := splitAccount(account); name == writer || writer == unknownUser && strings.HasPrefix(name, "./") {
		return account
	}
	return account + userMark + writer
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
	for _, o := range l.own {
		if _, in := under(p, o); in {
			return place{}
		}
	}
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
			return place{account, scratch(parts), true}
		}
		if b.kind == baseAccount {
			if len(parts) > 0 && skipInAccount[strings.ToLower(parts[0])] {
				return place{account: account}
			}
			return place{account: account, interest: scratch(parts)}
		}
		if len(parts) == 0 {
			if b.kind == baseWeb {
				return place{account: account, interest: watchAll} // a site right in /var/www
			}
			return place{account: account}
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
			return place{account: account}
		}
		return place{account: account, interest: scratch(parts[1:])}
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
