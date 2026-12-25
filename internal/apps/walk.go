package apps

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// maxEntries bounds the listing of one directory; the project files are then looked up by name.
	maxEntries = 20_000
	// maxPathBytes bounds a reported project path.
	maxPathBytes = 1024
	// maxCoreBytes bounds the framework core file the CodeIgniter version is read from.
	maxCoreBytes = 256 << 10
	// workSlice is how long the walk works before it rests for the same time.
	workSlice = 100 * time.Millisecond
)

// skipNames are directories never entered: installed packages (their versions are in the project's lock file), WordPress
// core and content (plugins ship their own vendor directories, which the site owner cannot update), mail, and cPanel's
// virtfs mounts. Hidden directories are skipped as well.
var skipNames = map[string]bool{
	"node_modules": true, "vendor": true, "bower_components": true,
	"wp-content": true, "wp-includes": true, "wp-admin": true,
	"mail": true, "Maildir": true, "virtfs": true, "lost+found": true,
}

// skipInProject are directories of a PHP framework project that hold runtime data or the framework itself.
var skipInProject = map[string]bool{"storage": true, "writable": true, "system": true}

type inode struct{ dev, ino uint64 }

type walker struct {
	Scanner
	lim      Limits
	root     rootLimits
	at       location // the directory being looked at
	roots    map[string]bool
	seen     map[inode]bool // directories already read; bind mounts and overlapping roots
	res      Result
	packages int
}

// rootLimits are the counts at which the walk of the current root ends. Each root gets at most half of what is left, so
// that one customer with thousands of made-up projects cannot keep those of the others out of the result.
type rootLimits struct{ dirs, apps, packages int }

func half(used, limit int) int { return used + (limit-used+1)/2 }

// node is a directory to visit: rel is its real place below the root, shown the path to report.
type node struct {
	rel, shown string
	depth      int
}

func (w *walker) walkRoot(ctx context.Context, root string) {
	if ctx.Err() != nil || w.excludedPath(root) {
		return
	}
	// The root itself comes from the server's layout or from policy.toml, so an administrator's link such as
	// /var/www -> /data/www is followed here. Below the root no link is.
	real, err := filepath.EvalSymlinks(root)
	if err != nil || real == "/" || w.excludedPath(real) {
		return
	}
	rootFD, err := syscall.Open("/", openFlags|syscall.O_DIRECTORY, 0)
	if err != nil {
		return
	}
	defer syscall.Close(rootFD)
	base, err := openBeneath(rootFD, real[1:])
	if err != nil {
		return
	}
	defer syscall.Close(base)

	w.root = rootLimits{
		dirs: min(half(w.res.Dirs, w.lim.Dirs), w.res.Dirs+w.lim.DirsPerRoot),
		apps: half(len(w.res.Apps), w.lim.Apps), packages: half(w.packages, w.lim.Packages),
	}
	budget := w.lim.RootTime
	if end, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(end)/2)
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	queue := []node{{shown: root}}
	worked := time.Now()
	for len(queue) > 0 {
		if d := time.Since(worked); d > workSlice {
			pause(ctx, d)
			worked = time.Now()
		}
		if ctx.Err() != nil || w.res.Dirs >= w.root.dirs {
			w.res.Incomplete = true
			return
		}
		next := queue[0]
		queue = queue[1:]
		for _, sub := range w.visit(ctx, base, real, next) {
			if len(queue) >= w.lim.DirsPerRoot {
				w.res.Incomplete = true
				break
			}
			queue = append(queue, sub)
		}
	}
}

func pause(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// visit records the projects in one directory and returns the directories below it to visit.
func (w *walker) visit(ctx context.Context, base int, real string, n node) []node {
	fd, err := openBeneath(base, n.rel)
	if err != nil {
		return nil // not readable, gone, or replaced by a link meanwhile
	}
	full := path.Join(real, n.rel)
	d := os.NewFile(uintptr(fd), full)
	defer d.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil {
		return nil
	}
	id := inode{uint64(st.Dev), st.Ino}
	if w.seen[id] {
		return nil
	}
	w.seen[id] = true
	w.res.Dirs++

	var dirs []string
	current := false
	files := map[string]bool{}
	for total := 0; ; {
		entries, err := d.ReadDir(1024)
		for _, e := range entries {
			switch t := e.Type(); {
			case t.IsDir():
				dirs = append(dirs, e.Name())
			case t&os.ModeSymlink != 0:
				current = current || e.Name() == "current"
			case t.IsRegular() && lockFiles[e.Name()]:
				files[e.Name()] = true
			}
		}
		if total += len(entries); err != nil {
			break
		}
		if total >= maxEntries {
			w.res.Incomplete = true
			for name := range lockFiles {
				files[name] = true
			}
			dirs = append(dirs, "vendor", "system")
			break
		}
	}
	slices.Sort(dirs)
	dirs = slices.Compact(dirs)

	w.at = location{real, n.rel}
	framework := w.detect(ctx, fd, n.shown, files, dirs)
	if n.depth >= w.lim.Depth {
		return nil
	}
	release := ""
	if current && slices.Contains(dirs, "releases") {
		release = currentRelease(full, n.shown)
	}
	var out []node
	add := func(rel, shown string, depth int) {
		realPath := path.Join(real, rel)
		if w.SkipDirs[realPath] || w.roots[shown] || w.excludedPath(shown) || realPath != shown && w.excludedPath(realPath) {
			return
		}
		out = append(out, node{rel: rel, shown: shown, depth: depth})
	}
	if release != "" {
		// Deployment tools keep old releases next to the live one: only the release "current" points to counts, and
		// it is reported under its stable path.
		add(path.Join(n.rel, "releases", release), path.Join(n.shown, "current"), n.depth+1)
	}
	for _, name := range dirs {
		if strings.HasPrefix(name, ".") || skipNames[name] || framework && skipInProject[name] || release != "" && name == "releases" {
			continue
		}
		add(path.Join(n.rel, name), path.Join(n.shown, name), n.depth+1)
	}
	return out
}

// currentRelease returns the name of the directory in releases/ that the link "current" points to, or "". The link is
// read, not followed: the release is then opened like any other directory.
func currentRelease(real, shown string) string {
	target, err := os.Readlink(path.Join(real, "current"))
	if err != nil {
		return ""
	}
	if path.IsAbs(target) {
		target = path.Clean(target)
		rel, ok := strings.CutPrefix(target, real+"/")
		if !ok {
			if rel, ok = strings.CutPrefix(target, shown+"/"); !ok {
				return ""
			}
		}
		target = rel
	}
	name, ok := strings.CutPrefix(path.Clean(target), "releases/")
	if !ok || strings.Contains(name, "/") {
		return ""
	}
	return name
}

// add stores a project unless a limit is reached or its path cannot be reported.
func (w *walker) add(shown, typ string, set *packageSet) {
	if len(shown) > maxPathBytes || !utf8.ValidString(shown) || strings.ContainsFunc(shown, unicode.IsControl) {
		w.res.Incomplete = true
		return
	}
	pkgs := set.sorted()
	if set.full {
		w.res.Incomplete = true
	}
	if len(w.res.Apps) >= w.root.apps || w.packages+len(pkgs) > w.root.packages {
		w.res.Incomplete = true
		return
	}
	w.packages += len(pkgs)
	w.res.Apps = append(w.res.Apps, App{Path: shown, Type: typ, Packages: pkgs, at: w.at})
}

const openFlags = syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC | syscall.O_NOCTTY

func openat(dirFD int, name string, flags int) (int, error) {
	for {
		fd, err := syscall.Openat(dirFD, name, flags, 0)
		if err != syscall.EINTR {
			return fd, err
		}
	}
}

func openDir(dirFD int, name string) (int, error) {
	return openat(dirFD, name, openFlags|syscall.O_DIRECTORY)
}

// openBeneath opens the directory rel one component at a time. No component may be a symbolic link, so whoever owns
// the directories cannot lead the walk out of the root, not even by swapping a directory for a link while it runs.
func openBeneath(base int, rel string) (int, error) {
	fd, err := openDir(base, ".")
	if err != nil || rel == "" {
		return fd, err
	}
	for name := range strings.SplitSeq(rel, "/") {
		if name == "" || name == "." || name == ".." {
			syscall.Close(fd)
			return -1, syscall.EINVAL
		}
		next, err := openDir(fd, name)
		syscall.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

var errTooLarge = errors.New("file too large")

// openFile opens the regular file rel below dirFD. O_NONBLOCK keeps a FIFO placed under the name of a lock file from
// blocking the scan.
func openFile(dirFD int, rel string) (*os.File, os.FileInfo, error) {
	dir, name := path.Split(rel)
	parent, err := openBeneath(dirFD, strings.TrimSuffix(dir, "/"))
	if err != nil {
		return nil, nil, err
	}
	defer syscall.Close(parent)
	return openFileAt(parent, name)
}

func openFileAt(dirFD int, name string) (*os.File, os.FileInfo, error) {
	fd, err := openat(dirFD, name, openFlags)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = syscall.EINVAL
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, st, nil
}

// readFile reads the regular file rel below dirFD, at most limit bytes.
func readFile(dirFD int, rel string, limit int64) ([]byte, error) {
	f, st, err := openFile(dirFD, rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st.Size() > limit {
		return nil, errTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errTooLarge
	}
	return b, err
}
