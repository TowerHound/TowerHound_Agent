package scanner

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// ServerFiles says where the control panel keeps files of the server next to those of the sites: logs of the web server,
// whose lines quote attacks, and copies of system programs for accounts with a restricted shell. They belong to root, like
// many files of the sites, so the owner does not tell them apart.
type ServerFiles struct {
	Homes []string // directory names below /home* that are no accounts
	Home  string   // user mode: the only account
	Extra []string // extra_scan_roots
	Root  string   // a fake root directory in tests

	device func(p string) bool // tests: whether p is a character device
}

const vhosts = "/var/www/vhosts"

// logName are the names of logs. Anything else in a directory for logs is scanned: it may be a script.
const logName = `([^/.]+|[^/]*(log|log[-_][^/.]+|\.([0-9]+|gz|bz2|xz|zst|zip|tgz|old|txt|processed|stat|webstat)))`

// writtenBy marks the lines of the agent in the engine's list of ignored paths. It is an alternative of the pattern that
// matches no path, since these start with a slash.
const writtenBy = "|^# written by TowerHound"

// systemDirs are the directories of a restricted shell.
var systemDirs = []string{"bin", "dev", "etc", "lib", "lib32", "lib64", "libx32", "proc", "sbin", "usr"}

// patterns returns the lines for the engine's list.
func (s ServerFiles) patterns() []string {
	anyOf := func(dirs []string) string {
		for i, d := range dirs {
			dirs[i] = regexp.QuoteMeta(d)
		}
		return "(" + strings.Join(dirs, "|") + ")"
	}
	const name = "/[^/]+"
	const site = "(/(domains|web|var)" + name + ")?" // where some control panels keep the domains of an account
	var logs, lines []string
	if s.Home != "" {
		logs = append(logs, anyOf(s.spellings(s.Home))+site)
	} else {
		homes := `/home[0-9]*`
		for _, dir := range s.glob("/home*") {
			if real := s.spellings(dir); len(real) > 1 {
				homes += "|" + regexp.QuoteMeta(real[1])
			}
		}
		web, domains := anyOf(s.spellings("/var/www")), anyOf(s.spellings(vhosts))
		logs = append(logs, "("+homes+")"+name+site, web+name+"(/data)?", web+"/clients"+name+name, domains+name)
		lines = append(lines, domains+"/(chroot|system)/")
		if len(s.Homes) > 0 {
			lines = append(lines, "("+homes+")/"+anyOf(slices.Sorted(slices.Values(s.Homes)))+"/")
		}
		lines = append(lines, s.shells()...)
	}
	for _, dir := range s.Extra {
		logs = append(logs, anyOf(s.spellings(dir))+"("+name+")?")
	}
	lines = append(lines, "("+strings.Join(logs, "|")+")/(logs?|access-logs)/(.*/)?"+logName+"$")
	for i, l := range lines {
		lines[i] = "^" + l + writtenBy
	}
	return lines
}

// spellings returns the directory and, if that is another one, its real path. Scans see either.
func (s ServerFiles) spellings(dir string) []string {
	dir = path.Clean(dir)
	out := []string{dir}
	if real, err := filepath.EvalSymlinks(s.Root + dir); err == nil {
		if real = strings.TrimPrefix(real, s.Root); real != dir && real != "" && real != "/" {
			out = append(out, real)
		}
	}
	return out
}

func (s ServerFiles) glob(pattern string) []string {
	found, _ := filepath.Glob(s.Root + pattern)
	for i, p := range found {
		found[i] = strings.TrimPrefix(p, s.Root)
	}
	return found
}

// shells returns patterns for the system directories of accounts with a restricted shell. A directory with such a name may
// as well be a part of the site. It is left out only if there is a device file next to it, which nobody but root can
// create, and if it is one that only root can write to.
func (s ServerFiles) shells() []string {
	accounts := map[string][]string{} // by their system directories, to have few lines
	for _, where := range []string{vhosts + "/*", "/var/www/clients/*/*"} {
		for _, null := range s.glob(where + "/dev/null") {
			dir := path.Dir(path.Dir(null))
			if !s.isDevice(null) || !s.onlyRootWrites(path.Dir(null)) || strings.ContainsFunc(dir, func(r rune) bool { return r < ' ' || r == 0x7f }) {
				continue
			}
			var own []string
			for _, d := range systemDirs {
				if s.onlyRootWrites(path.Join(dir, d)) {
					own = append(own, d)
				}
			}
			if len(own) > 0 {
				key := "/(" + strings.Join(own, "|") + ")/"
				for _, p := range s.spellings(dir) {
					accounts[key] = append(accounts[key], regexp.QuoteMeta(p))
				}
			}
		}
	}
	var lines []string
	for key, dirs := range accounts {
		slices.Sort(dirs)
		lines = append(lines, "("+strings.Join(slices.Compact(dirs), "|")+")"+key)
	}
	slices.Sort(lines)
	return lines
}

func (s ServerFiles) isDevice(p string) bool {
	if s.device != nil {
		return s.device(p)
	}
	st, err := os.Lstat(s.Root + p)
	return err == nil && st.Mode()&fs.ModeCharDevice != 0
}

// onlyRootWrites reports whether p is a directory, not a link to one, that no other user can put a file into.
func (s ServerFiles) onlyRootWrites(p string) bool {
	info, err := os.Lstat(s.Root + p)
	if err != nil || !info.IsDir() {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	owner := uint32(0)
	if s.Root != "" {
		owner = uint32(os.Getuid())
	}
	return ok && st.Uid == owner && info.Mode().Perm()&0o002 == 0 && (st.Gid == 0 || s.Root != "" || info.Mode().Perm()&0o020 == 0)
}

// SkipServerFiles leaves the files of the server that lie next to the sites out of every scan. It replaces the agent's own
// lines in the engine's list of ignored paths; the others stay as they are. Nothing is done while the engine is not
// installed. Reports whether the list was changed.
func (m Engine) SkipServerFiles(s ServerFiles) (bool, error) {
	if !m.Available() {
		return false, nil
	}
	list := m.IgnoreListFile()
	b, err := os.ReadFile(list)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	mode := os.FileMode(0o640)
	if st, err := os.Stat(list); err == nil {
		mode = st.Mode().Perm()
	}
	var lines []string
	if text := strings.TrimSuffix(string(b), "\n"); text != "" {
		lines = strings.Split(text, "\n")
	}
	lines = slices.DeleteFunc(lines, func(l string) bool { return strings.HasSuffix(l, writtenBy) })
	text := strings.Join(append(lines, s.patterns()...), "\n") + "\n"
	if text == string(b) {
		return false, nil
	}
	return true, fsutil.WriteFileAtomic(list, []byte(text), mode)
}
