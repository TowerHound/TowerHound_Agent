package realtime

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Without root the kernel reports changes only for single directories (inotify(7)), so every directory of the account gets
// a watch of its own. Three things follow: a new directory has to be found and watched before files in it are seen, the
// path of a directory has to be kept up to date when one above it is moved, and the kernel limits the number of watches
// per user. A directory over that limit is counted and the state is not "on".

const (
	inotifyMask = syscall.IN_CLOSE_WRITE | syscall.IN_MOVED_TO | syscall.IN_MOVED_FROM | syscall.IN_CREATE |
		syscall.IN_ONLYDIR | syscall.IN_DONT_FOLLOW | syscall.IN_EXCL_UNLINK

	// maxWatches bounds the memory: a watch takes about 1 KB in the kernel and a few hundred bytes in the agent.
	maxWatches = 100_000
	// The directories that could not be watched are tried again after a while: the limit may have been raised, or others
	// may have given up watches.
	retryLimited    = 10 * time.Minute
	retryUnreadable = time.Hour
	retryReadable   = 5 * time.Minute // when one of them can be read now
	// maxGapPaths bounds the paths remembered of the directories that are not watched.
	maxGapPaths = 20
)

// errWatchLimit means that this user may not watch any (more) directories.
var errWatchLimit = errors.New("the limit of watched directories is reached (fs.inotify.max_user_watches, max_user_instances)")

var errRootGone = errors.New("a watched directory was removed or replaced")

// dirNode is a watched directory. Its path follows from the nodes above it, so moving a directory changes one node.
type dirNode struct {
	wd     int32
	root   bool
	name   string // the path of a root
	parent *dirNode
	below  map[string]*dirNode
	pass   uint32 // the last reading of the whole tree that came across it
}

// path returns "" for a directory that was moved out of the tree, or below one.
func (n *dirNode) path() string {
	var names []string
	for ; !n.root; n = n.parent {
		if n.parent == nil {
			return ""
		}
		names = append(names, n.name)
	}
	slices.Reverse(names)
	return path.Join(append([]string{n.name}, names...)...)
}

// gaps are the directories that are not watched.
type gaps struct {
	left       int // over the limit, not counting those below them
	leftPaths  []string
	unreadable []string
}

func (g *gaps) add(p string, limit bool) {
	list := &g.unreadable
	if limit {
		g.left++
		list = &g.leftPaths
	}
	if len(*list) < maxGapPaths && !slices.Contains(*list, p) {
		*list = append(*list, p)
	}
}

// merge adds those found elsewhere.
func (g *gaps) merge(o gaps) {
	for _, p := range o.unreadable {
		g.add(p, false)
	}
	left := g.left + o.left
	for _, p := range o.leftPaths {
		g.add(p, true)
	}
	g.left = left
}

// treeWatcher turns the events of watched directories into changed files.
type treeWatcher struct {
	group *os.File
	sink  sink
	limit int
	now   func() time.Time

	syncing sync.Mutex // one reading of the whole tree at a time

	mu     sync.Mutex
	layout layout
	skip   map[string]bool // file systems of other machines and of the kernel
	nodes  map[int32]*dirNode
	roots  []*dirNode
	// Nodes without a place in the tree: moved away, and not (yet) found again. They are given up one batch of events later.
	loose, looseNow []*dirNode
	pass            uint32
	dirty           bool // something was missed: read the whole tree again
	gaps            gaps
	during          gaps // those found by events while the tree is read
	readAt          time.Time
}

func openTreeWatcher(s sink) (*treeWatcher, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	switch {
	case errors.Is(err, syscall.ENOSYS):
		return nil, errNoMode
	case errors.Is(err, syscall.EMFILE):
		return nil, errWatchLimit
	case err != nil:
		return nil, os.NewSyscallError("inotify_init1", err)
	}
	return &treeWatcher{group: os.NewFile(uintptr(fd), "inotify"), sink: s, limit: watchLimit(), now: time.Now,
		nodes: map[int32]*dirNode{}, skip: map[string]bool{}, dirty: true}, nil
}

// watchLimit is the number of directories the agent watches at most. It leaves a tenth of what the user may have to other
// programs of the user.
func watchLimit() int {
	b, err := os.ReadFile("/proc/sys/fs/inotify/max_user_watches")
	if err != nil {
		return maxWatches // the kernel says when it is enough
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n < 1 {
		return maxWatches
	}
	return min(n-n/10, maxWatches)
}

func (w *treeWatcher) mode() string { return ModeFull }
func (w *treeWatcher) close()       { w.group.Close() }

// folders tells how many directories are watched and how many are not because of the limit.
func (w *treeWatcher) folders() Folders {
	w.mu.Lock()
	defer w.mu.Unlock()
	return Folders{Watched: len(w.nodes), Limit: w.limit, LeftOut: w.gaps.left}
}

// refresh takes over the directories with sites, and reads the whole tree if they changed or something was missed.
func (w *treeWatcher) refresh(l layout, mounts []mount) ([]Unwatched, error) {
	w.syncing.Lock()
	defer w.syncing.Unlock()
	var not []Unwatched
	skip := map[string]bool{}
	for _, m := range mounts {
		if m.remote() || m.virtual() {
			skip[m.Dir] = true
		}
	}
	var roots []string
	for _, b := range l.bases {
		if on := mountOf(mounts, b.path); on.remote() {
			not = append(not, Unwatched{b.path, "network file system"})
			continue
		}
		roots = append(roots, b.path)
	}
	for _, m := range mounts {
		if m.remote() && slices.ContainsFunc(roots, func(r string) bool { _, below := under(m.Dir, r); return below }) &&
			l.dir(m.Dir).interest != watchNothing {
			not = append(not, Unwatched{m.Dir, "network file system"})
		}
	}
	if len(l.bases) == 0 {
		return not, nil
	}
	if len(roots) == 0 {
		return not, errNoLocalFS
	}

	w.mu.Lock()
	closed := slices.Clone(w.gaps.unreadable)
	w.mu.Unlock()
	opened := slices.ContainsFunc(closed, func(p string) bool { return readable(p) == nil })
	w.mu.Lock()
	first := w.pass == 0
	since := w.now().Sub(w.readAt)
	due := w.dirty || w.gaps.left > 0 && since >= retryLimited || len(w.gaps.unreadable) > 0 && since >= retryUnreadable ||
		opened && since >= retryReadable
	same := len(w.roots) == len(roots) && !slices.ContainsFunc(w.roots, func(n *dirNode) bool { return !slices.Contains(roots, n.name) })
	w.layout, w.skip = l, skip
	w.dropLoose()
	w.mu.Unlock()
	if due || !same || !w.rootsInPlace() {
		if err := w.readTree(roots, !first); err != nil {
			return not, err
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, p := range w.gaps.unreadable {
		not = append(not, Unwatched{p, "cannot be read"})
	}
	for _, p := range w.gaps.leftPaths {
		not = append(not, Unwatched{p, "too many directories"})
	}
	return not, nil
}

// rootsInPlace reports whether the roots are still the directories that are watched.
func (w *treeWatcher) rootsInPlace() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, r := range w.roots {
		wd, err := w.watch(r.name)
		if err != nil {
			return false
		}
		if w.nodes[wd] == nil {
			w.unwatch(wd)
			return false
		}
	}
	return true
}

// readTree watches everything below the roots. files tells whether the files in directories that were not watched before
// are reported; at the start a catch-up scan looks at all of them.
func (w *treeWatcher) readTree(roots []string, files bool) error {
	w.mu.Lock()
	w.pass++
	pass := w.pass
	w.dirty, w.during, w.readAt = false, gaps{}, w.now()
	old := w.roots
	w.roots = nil
	w.mu.Unlock()
	fail := func(err error) error {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.dirty = true
		if len(w.roots) == 0 {
			w.roots = old
		}
		return err
	}
	var found gaps
	for _, r := range roots {
		n, _, _, err := w.add(nil, r)
		if err != nil {
			return fail(fmt.Errorf("watching %s: %w", r, err))
		}
		w.mu.Lock()
		w.roots = append(w.roots, n)
		w.mu.Unlock()
	}
	for _, r := range roots {
		if err := w.adopt(nil, r, files, &found); err != nil {
			return fail(err)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, n := range w.nodes {
		if n.pass != pass { // gone or moved away while events were lost, or below a former root
			w.loosen(n)
		}
	}
	w.gaps = found
	w.gaps.merge(w.during)
	return nil
}

// errOutside means that a directory is not to be watched, or not there any more.
var errOutside = errors.New("not watched")

// gone tells whether there is no directory of that name.
func gone(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP)
}

// add watches the directory name in parent, or the root name without one. news tells whether it was not watched before.
func (w *treeWatcher) add(parent *dirNode, name string) (n *dirNode, p string, news bool, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	p = name
	if parent != nil {
		dir := parent.path()
		if dir == "" || w.nodes[parent.wd] != parent {
			return nil, "", false, errOutside
		}
		p = path.Join(dir, name)
	}
	if w.layout.dir(p).interest == watchNothing || w.skip[p] {
		return nil, p, false, errOutside
	}
	wd, err := w.watch(p)
	if err != nil {
		if gone(err) && parent != nil && parent.below[name] != nil {
			w.loosen(parent.below[name])
		}
		return nil, p, false, err
	}
	n = w.nodes[wd]
	if n == nil {
		if len(w.nodes) >= w.limit && parent != nil {
			w.unwatch(wd)
			return nil, p, false, errWatchLimit
		}
		n, news = &dirNode{wd: wd}, true
		w.nodes[wd] = n
	}
	n.pass = w.pass
	switch {
	case parent == nil:
		w.detach(n)
		n.root, n.name = true, name
	case !n.root && (n.parent != parent || n.name != name):
		for up := parent; up != nil; up = up.parent {
			if up == n { // the tree is out of date
				w.dirty = true
				return nil, p, false, errOutside
			}
		}
		w.detach(n)
		if there := parent.below[name]; there != nil {
			w.loosen(there)
		}
		if parent.below == nil {
			parent.below = map[string]*dirNode{}
		}
		n.parent, n.name = parent, name
		parent.below[name] = n
	}
	return n, p, news, nil
}

// adopt watches a directory and those below it, the upper ones first: if there are too many, the deepest are left out.
func (w *treeWatcher) adopt(parent *dirNode, name string, files bool, g *gaps) error {
	type dir struct {
		parent *dirNode
		name   string
	}
	for queue := []dir{{parent, name}}; len(queue) > 0; queue = queue[1:] {
		n, p, news, err := w.add(queue[0].parent, queue[0].name)
		if err == nil {
			var below []string
			below, err = w.list(p, files && news)
			if err == nil {
				below = append(below, w.unlisted(n, below)...)
			}
			for _, name := range below {
				queue = append(queue, dir{n, name})
			}
		}
		switch {
		case err == nil:
		case errors.Is(err, os.ErrClosed):
			return err
		case errors.Is(err, errWatchLimit):
			g.add(p, true)
		case errors.Is(err, errOutside), gone(err), errors.Is(err, syscall.ENAMETOOLONG):
		default: // mostly one that this user may not read
			g.add(p, false)
		}
	}
	return nil
}

// unlisted returns the directories that the tree has in n and that are not listed. A directory that is moved while it is read
// can leave some behind.
func (w *treeWatcher) unlisted(n *dirNode, listed []string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(n.below) == 0 {
		return nil
	}
	there := make(map[string]bool, len(listed))
	for _, name := range listed {
		there[name] = true
	}
	var out []string
	for name := range n.below {
		if !there[name] {
			out = append(out, name)
		}
	}
	return out
}

// list returns the directories in p, and reports the files in it if they raised no events.
func (w *treeWatcher) list(p string, files bool) ([]string, error) {
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	w.mu.Lock()
	pl := w.layout.dir(p)
	w.mu.Unlock()
	var dirs []string
	for {
		entries, err := f.ReadDir(256)
		for _, e := range entries {
			switch {
			case e.IsDir():
				dirs = append(dirs, e.Name())
			case files && e.Type().IsRegular() && pl.interest.wants(e.Name()):
				w.sink.file(pl, path.Join(p, e.Name()))
			}
		}
		if err == io.EOF {
			return dirs, nil
		}
		if err != nil {
			return dirs, err
		}
	}
}

// missed asks for another reading of the tree.
func (w *treeWatcher) missed() {
	w.mu.Lock()
	w.dirty = true
	w.mu.Unlock()
}

// watch adds a watch, or returns the one the directory has.
func (w *treeWatcher) watch(p string) (int32, error) {
	var wd int
	var err error
	if e := w.control(func(fd int) { wd, err = syscall.InotifyAddWatch(fd, p, inotifyMask) }); e != nil {
		return 0, os.ErrClosed
	}
	if errors.Is(err, syscall.ENOSPC) {
		return 0, errWatchLimit
	}
	return int32(wd), err
}

func (w *treeWatcher) unwatch(wd int32) {
	_ = w.control(func(fd int) { _, _ = syscall.InotifyRmWatch(fd, uint32(wd)) }) // it may be gone already
}

func (w *treeWatcher) control(f func(fd int)) error {
	rc, err := w.group.SyscallConn()
	if err != nil {
		return err
	}
	return rc.Control(func(fd uintptr) { f(int(fd)) })
}

// ---- the tree; the caller holds mu ----

// detach takes a node out of its place in the tree.
func (w *treeWatcher) detach(n *dirNode) {
	if n.parent != nil && n.parent.below[n.name] == n {
		delete(n.parent.below, n.name)
	}
	n.parent, n.root = nil, false
}

// loosen detaches a directory that was moved. If it turns up in another place it goes on from there.
func (w *treeWatcher) loosen(n *dirNode) {
	w.detach(n)
	w.looseNow = append(w.looseNow, n)
}

// dropLoose gives up the directories that did not turn up again.
func (w *treeWatcher) dropLoose() {
	for _, n := range w.loose {
		if n.parent == nil && !n.root {
			w.drop(n)
		}
	}
	w.loose, w.looseNow = w.looseNow, nil
}

func (w *treeWatcher) drop(n *dirNode) {
	if w.nodes[n.wd] == n {
		delete(w.nodes, n.wd)
		w.unwatch(n.wd)
	}
	for _, b := range n.below {
		w.drop(b)
	}
	n.below = nil
}

// ---- events ----

// run reads events until the context ends or the kernel stops sending them.
func (w *treeWatcher) run(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { w.group.Close() })
	defer stop()
	buf := make([]byte, 64<<10)
	for {
		n, err := w.group.Read(buf)
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, syscall.EINTR):
			continue
		case err == nil && n == 0:
			err = io.ErrUnexpectedEOF
		}
		if err == nil {
			err = w.events(buf[:n])
		}
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading file events: %w", err)
		}
		if n < len(buf)/2 && !pause(ctx, readPause) {
			return nil
		}
	}
}

// events handles what one read returned.
func (w *treeWatcher) events(b []byte) error {
	const head = syscall.SizeofInotifyEvent
	for len(b) > 0 {
		if len(b) < head {
			return errors.New("incomplete event")
		}
		wd, mask := int32(binary.NativeEndian.Uint32(b)), binary.NativeEndian.Uint32(b[4:])
		size := int64(binary.NativeEndian.Uint32(b[12:]))
		if size > int64(len(b)-head) {
			return errors.New("incomplete event")
		}
		name, _, _ := strings.Cut(string(b[head:head+size]), "\x00")
		b = b[head+size:]
		if err := w.event(wd, mask, name); err != nil {
			return err
		}
	}
	w.mu.Lock()
	w.dropLoose()
	w.mu.Unlock()
	return nil
}

func (w *treeWatcher) event(wd int32, mask uint32, name string) error {
	if mask&syscall.IN_Q_OVERFLOW != 0 {
		w.missed() // new directories, too
		w.sink.lost("too many changes at once")
		return nil
	}
	w.mu.Lock()
	n := w.nodes[wd]
	if n == nil {
		w.mu.Unlock()
		return nil
	}
	if mask&syscall.IN_IGNORED != 0 { // the directory was deleted or its file system unmounted
		root := n.root
		w.detach(n)
		delete(w.nodes, wd)
		w.mu.Unlock()
		if root {
			return errRootGone
		}
		return nil
	}
	if mask&syscall.IN_ISDIR != 0 && mask&syscall.IN_MOVED_FROM != 0 {
		if b := n.below[name]; b != nil {
			w.loosen(b)
		}
	}
	dir := n.path()
	l := w.layout
	w.mu.Unlock()
	if dir == "" || name == "" {
		return nil
	}
	p := path.Join(dir, name)
	if mask&syscall.IN_ISDIR == 0 {
		// IN_CREATE is the only event of a new link to an existing file. For a file that is being written it comes on top of
		// IN_CLOSE_WRITE, mostly in the same window.
		if pl := l.dir(dir); mask&(syscall.IN_CLOSE_WRITE|syscall.IN_MOVED_TO|syscall.IN_CREATE) != 0 && pl.interest.wants(name) {
			w.sink.file(pl, p)
		}
		return nil
	}
	// Also after IN_MOVED_FROM: when two directories trade places, the other one has this name already.
	if mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO|syscall.IN_MOVED_FROM) == 0 || l.dir(p).interest == watchNothing {
		return nil
	}
	moved := mask&syscall.IN_MOVED_TO != 0
	var g gaps
	err := w.adopt(n, name, !moved, &g)
	w.mu.Lock()
	w.gaps.merge(g)
	w.during.merge(g)
	w.mu.Unlock()
	if moved {
		w.sink.tree(p) // after it is watched, so that nothing falls in between
	}
	return err
}

// mountOf returns the mount that dir is on.
func mountOf(mounts []mount, dir string) mount {
	var on mount
	for _, m := range mounts {
		if _, in := under(dir, strings.TrimSuffix(m.Dir, "/")); (in || m.Dir == "/") && len(m.Dir) >= len(on.Dir) {
			on = m
		}
	}
	return on
}
