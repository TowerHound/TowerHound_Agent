package apps

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

// lockFiles are the only files opened in a project directory, besides vendor/composer/installed.json and the
// CodeIgniter core file.
var lockFiles = map[string]bool{"composer.lock": true, "package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true}

// Framework packages that decide the project type.
const (
	pkgLaravel      = "laravel/framework"
	pkgCodeIgniter4 = "codeigniter4/framework"
	pkgCodeIgniter3 = "codeigniter/framework"
)

// detect records the projects of one directory and reports whether it holds a PHP framework.
func (w *walker) detect(ctx context.Context, dirFD int, shown string, files map[string]bool, dirs []string) (framework bool) {
	if set, typ := w.php(ctx, dirFD, files, dirs); set != nil {
		framework = typ != TypeComposer
		w.add(shown, typ, set)
	}
	// A project that moved to pnpm or yarn often still has its old package-lock.json, hence the order.
	for _, src := range []struct {
		file  string
		parse func(context.Context, []byte, *packageSet) error
	}{{"pnpm-lock.yaml", parsePnpm}, {"yarn.lock", parseYarn}, {"package-lock.json", parseNPM}} {
		if !files[src.file] {
			continue
		}
		if set := w.read(ctx, dirFD, src.file, validNPMName, src.parse); set != nil {
			w.add(shown, TypeNPM, set)
			break
		}
	}
	return framework
}

// php returns the packages and the type of the PHP project in the directory, or nil.
func (w *walker) php(ctx context.Context, dirFD int, files map[string]bool, dirs []string) (*packageSet, string) {
	var set *packageSet
	// installed.json lists what is installed, composer.lock what should be: after a deployment that skipped
	// "composer install" only the first is true.
	if slices.Contains(dirs, "vendor") {
		set = w.read(ctx, dirFD, "vendor/composer/installed.json", validComposerName, parseComposer)
	}
	if set == nil && files["composer.lock"] {
		set = w.read(ctx, dirFD, "composer.lock", validComposerName, parseComposer)
	}
	if ctx.Err() != nil {
		return nil, "" // without its packages the project would look as if it had lost them
	}
	// CodeIgniter 3, and CodeIgniter 4 without Composer, are unpacked into the project: the version is in the core.
	if slices.Contains(dirs, "system") {
		for _, core := range []struct{ file, major, pkg string }{
			{"system/core/CodeIgniter.php", "3.", pkgCodeIgniter3}, {"system/CodeIgniter.php", "4.", pkgCodeIgniter4},
		} {
			b, err := readFile(dirFD, core.file, maxCoreBytes)
			if err != nil {
				continue
			}
			if m := ciVersion.FindSubmatch(b); m != nil && strings.HasPrefix(string(m[1]), core.major) {
				if set == nil {
					set = w.newSet(validComposerName)
				}
				if !set.names[core.pkg] {
					set.add(core.pkg, string(m[1]), false)
				}
				break
			}
		}
	}
	switch {
	case set == nil:
		return nil, ""
	case set.names[pkgLaravel]:
		return set, TypeLaravel
	case set.names[pkgCodeIgniter4]:
		return set, TypeCodeIgniter4
	case set.names[pkgCodeIgniter3]:
		return set, TypeCodeIgniter3
	}
	return set, TypeComposer
}

// ciVersion matches "const CI_VERSION = '3.1.13';" and "define('CI_VERSION', '3.0.0');".
var ciVersion = regexp.MustCompile(`\bCI_VERSION['"]?\s*[=,]\s*['"]([0-9][0-9A-Za-z.+-]{0,31})['"]`)

// read parses one project file; nil if it does not exist or cannot be used.
func (w *walker) read(ctx context.Context, dirFD int, file string, valid *regexp.Regexp, parse func(context.Context, []byte, *packageSet) error) *packageSet {
	b, err := readFile(dirFD, file, w.lim.FileBytes)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
		return nil // absent, or behind a link
	}
	set := w.newSet(valid)
	if err == nil {
		err = parse(ctx, b, set)
	}
	if ctx.Err() != nil {
		w.res.Incomplete = true
		return nil
	}
	if err != nil {
		// Too large, not valid, or being written right now.
		w.res.Unreadable++
		w.res.Incomplete = true
		return nil
	}
	return set
}

func (w *walker) newSet(valid *regexp.Regexp) *packageSet {
	return &packageSet{valid: valid, exclude: w.ExcludePackages, max: w.lim.AppPackages, names: map[string]bool{}, pkgs: map[Package]bool{}}
}

// packageSet collects the packages of one project.
type packageSet struct {
	valid   *regexp.Regexp
	exclude []string
	max     int
	names   map[string]bool  // every valid name, also excluded ones: they still tell the project type
	pkgs    map[Package]bool // key without Dev; value: for development only
	full    bool
}

var (
	validComposerName = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,99}/[a-z0-9][a-z0-9_.-]{0,99}$`)
	validNPMName      = regexp.MustCompile(`^(@[A-Za-z0-9~_-][A-Za-z0-9._~-]{0,99}/)?[A-Za-z0-9~_-][A-Za-z0-9._~-]{0,213}$`)
	// validVersion leaves out branches ("dev-main"), links and URLs: no advisory names them, and a branch name or a
	// URL is not a version to send.
	validVersion = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+_-]{0,63}$`)
)

// add stores a package; one that is listed more than once is for development only if every entry says so.
func (s *packageSet) add(name, version string, dev bool) {
	if !s.valid.MatchString(name) || !validVersion.MatchString(version) {
		return
	}
	p := Package{Name: name, Version: version}
	if old, ok := s.pkgs[p]; ok {
		s.pkgs[p] = old && dev
		return
	}
	if len(s.names) >= s.max && !s.names[name] || len(s.pkgs) >= s.max {
		s.full = true
		return
	}
	// The strings may be parts of a much longer line, which they would keep in memory.
	name, version = strings.Clone(name), strings.Clone(version)
	p = Package{Name: name, Version: version}
	s.names[name] = true
	if !matchAny(s.exclude, strings.ToLower(name)) {
		s.pkgs[p] = dev
	}
}

func (s *packageSet) sorted() []Package {
	out := make([]Package, 0, len(s.pkgs))
	for p, dev := range s.pkgs {
		p.Dev = dev
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Package) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version)) })
	return out
}

// ValidPattern reports whether p can be used in ExcludePaths or ExcludePackages.
func ValidPattern(p string) bool {
	_, err := path.Match(p, "")
	return err == nil && p != ""
}
