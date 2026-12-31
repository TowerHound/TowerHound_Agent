package realtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Modes of the watcher.
const (
	// ModeFull reports every file written or moved, by directory and name.
	ModeFull = "full"
	// ModeLimited reports open files that were written; a directory moved into a site is not seen.
	ModeLimited = "limited"
)

const (
	// readPause lets events pile up in the kernel while files are being written, so that a busy disk does not wake the
	// agent for each of them. Nothing runs while the disk is quiet.
	readPause = 100 * time.Millisecond
	// maxCachedDirs bounds the directory handles whose path is remembered.
	maxCachedDirs = 8192
	// maxHeld bounds the files limited mode keeps open until the window ends.
	maxHeld = 4096
)

// sink receives what the watcher finds. Its methods never block.
type sink interface {
	// file: p was written or moved into place.
	file(pl place, p string)
	// tree: a directory was moved to p, its content raises no events.
	tree(p string)
	// held: a file is kept open; release must be called when the window ends.
	held()
	// lost: changes were missed.
	lost(reason string)
}

// Unwatched is a directory with sites that cannot be watched.
type Unwatched struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// view is what the reader needs to place an event; refresh replaces it as a whole.
type view struct {
	layout layout
	byFS   map[fsID][]string   // mount points per file system
	byDev  map[uint64][]string // the same by device number, for limited mode
}

// watcher turns kernel events into changed files. It needs root; see treeWatcher for the way without.
type watcher struct {
	k     kernel
	group *os.File
	full  bool
	sink  sink
	log   *slog.Logger

	view  atomic.Pointer[view]
	stale atomic.Bool       // the view changed: forget the cached paths
	dirs  map[string]string // path by file system and handle ("" = gone); used by the reader only

	mu        sync.Mutex
	held      map[inode]int // open descriptors
	heldLimit int
}

type inode struct{ dev, ino uint64 }

// errNoMode means that the kernel can watch no file system.
var errNoMode = errors.New("this kernel cannot watch file systems")

// openWatcher creates the notification group in the best mode the kernel has.
func openWatcher(k kernel, s sink, log *slog.Logger) (*watcher, error) {
	w := &watcher{k: k, full: true, sink: s, log: log, dirs: map[string]string{}, held: map[inode]int{}, heldLimit: heldLimit()}
	w.view.Store(&view{})
	var err error
	if w.group, err = k.Open(true); errors.Is(err, errUnsupportedMode) {
		w.full = false
		w.group, err = k.Open(false)
	}
	if errors.Is(err, errUnsupportedMode) || errors.Is(err, syscall.ENOSYS) {
		return nil, errNoMode
	}
	if err != nil {
		return nil, err
	}
	return w, nil
}

// heldLimit leaves at least half of the allowed open files to the rest of the agent.
func heldLimit() int {
	var lim syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim) == nil && lim.Cur/2 < maxHeld {
		return max(int(lim.Cur/2), 16)
	}
	return maxHeld
}

func (w *watcher) close() { w.group.Close() }

func (w *watcher) mode() string {
	if w.full {
		return ModeFull
	}
	return ModeLimited
}

// refresh watches the file systems the sites are on now. It returns the directories that cannot be watched, and an error
// when nothing can.
func (w *watcher) refresh(l layout, mounts []mount) ([]Unwatched, error) {
	v := &view{layout: l, byFS: map[fsID][]string{}, byDev: map[uint64][]string{}}
	var not []Unwatched
	var last error
	watched := 0
	for _, m := range l.watchedMounts(mounts) {
		if m.remote() {
			not = append(not, Unwatched{m.Dir, "network file system"})
			continue
		}
		id, err := w.k.StatFS(m.Dir)
		if err == nil {
			err = w.k.Mark(w.group, w.full, m.Dir)
		}
		if err != nil {
			last = err
			not = append(not, Unwatched{m.Dir, markReason(err)})
			continue
		}
		watched++
		v.byFS[id] = append(v.byFS[id], m.Dir)
		var st syscall.Stat_t
		if syscall.Stat(m.Dir, &st) == nil {
			v.byDev[uint64(st.Dev)] = append(v.byDev[uint64(st.Dev)], m.Dir)
		}
	}
	w.view.Store(v)
	w.stale.Store(true)
	switch {
	case watched > 0 || len(l.bases) == 0:
		return not, nil
	case errors.Is(last, errUnsupportedMode):
		return not, errNoMode
	case last != nil:
		return not, last
	}
	return not, errNoLocalFS
}

var errNoLocalFS = errors.New("the sites are on file systems that cannot be watched")

func markReason(err error) string {
	switch {
	case errors.Is(err, syscall.ENODEV), errors.Is(err, syscall.EOPNOTSUPP), errors.Is(err, syscall.EXDEV), errors.Is(err, errUnsupportedMode):
		return "file system not supported"
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		return "not permitted"
	case errors.Is(err, syscall.ENOSPC):
		return "too many watched file systems"
	}
	return "cannot be watched"
}

// run reads events until the context ends or the group fails.
func (w *watcher) run(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { w.group.Close() })
	defer stop()
	defer w.drop()
	size := 64 << 10
	if !w.full {
		size = 4 << 10 // each event opens a file
	}
	buf := make([]byte, size)
	for {
		n, err := w.group.Read(buf)
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, syscall.EMFILE), errors.Is(err, syscall.ENFILE):
			w.sink.lost("too many open files")
			w.sinkHeld(w.takeHeld())
			if !pause(ctx, time.Second) {
				return nil
			}
			continue
		case errors.Is(err, syscall.EINTR):
			continue
		case err != nil:
			return fmt.Errorf("reading file events: %w", err)
		case n == 0:
			return fmt.Errorf("reading file events: %w", io.ErrUnexpectedEOF)
		}
		if err := parseEvents(buf[:n], w.handle); err != nil {
			return fmt.Errorf("reading file events: %w", err)
		}
		if n < size/2 && !pause(ctx, readPause) {
			return nil
		}
	}
}

func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (w *watcher) handle(e event) {
	if e.Mask&fanOverflow != 0 {
		w.sink.lost("too many changes at once")
		return
	}
	if !w.full {
		if e.FD >= 0 {
			w.hold(e.FD)
		}
		return
	}
	if e.Name == "" || e.Name == "." || strings.Contains(e.Name, "/") {
		return
	}
	v := w.view.Load()
	if w.stale.Swap(false) || len(w.dirs) > maxCachedDirs || e.Mask&fanOnDir != 0 {
		clear(w.dirs) // a moved directory changes the path of everything below it
	}
	dir := w.dirPath(v, e)
	if dir == "" {
		return
	}
	p := path.Join(dir, e.Name)
	if e.Mask&fanOnDir != 0 {
		if e.Mask&fanMovedTo != 0 && (v.layout.dir(p).interest != watchNothing || v.layout.parent(p)) {
			w.sink.tree(p)
		}
		return
	}
	if pl := v.layout.dir(dir); pl.interest.wants(e.Name) {
		w.sink.file(pl, p)
	}
}

// dirPath returns the path of the directory in the event, or "" when it is gone or outside the watched mounts.
func (w *watcher) dirPath(v *view, e event) string {
	key := string(e.FS[:]) + e.Handle
	if p, ok := w.dirs[key]; ok {
		return p
	}
	found := ""
	for _, m := range v.byFS[e.FS] {
		p, err := w.k.DirPath(m, e.Handle)
		if err != nil {
			continue
		}
		// Seen through a mount of another part of the file system the path would be wrong.
		if _, ok := under(p, strings.TrimSuffix(m, "/")); !ok && m != "/" {
			continue
		}
		if found = p; v.layout.dir(p).interest != watchNothing {
			break
		}
	}
	w.dirs[key] = found
	return found
}

// ---- limited mode ----

// hold keeps a written file open until the window ends: where it is then is where it belongs, also when it was written
// under another name first.
func (w *watcher) hold(fd int) {
	var st syscall.Stat_t
	p, err := pathOf(fd)
	if err != nil || syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || !w.view.Load().layout.mayMoveIn(p) {
		syscall.Close(fd)
		return
	}
	id := inode{uint64(st.Dev), st.Ino}
	w.mu.Lock()
	if _, dup := w.held[id]; dup {
		w.mu.Unlock()
		syscall.Close(fd)
		return
	}
	w.held[id] = fd
	full := len(w.held) >= w.heldLimit
	w.mu.Unlock()
	w.sink.held()
	if full {
		w.sink.lost("too many files at once")
		w.sinkHeld(w.takeHeld())
	}
}

func (w *watcher) takeHeld() map[inode]int {
	w.mu.Lock()
	defer w.mu.Unlock()
	held := w.held
	w.held = map[inode]int{}
	return held
}

// release reports the held files under the path they have now and closes them.
func (w *watcher) release() { w.sinkHeld(w.takeHeld()) }

// drop closes the held files.
func (w *watcher) drop() {
	for _, fd := range w.takeHeld() {
		syscall.Close(fd)
	}
}

func (w *watcher) sinkHeld(held map[inode]int) {
	v := w.view.Load()
	for id, fd := range held {
		for _, p := range w.places(v, id, fd) {
			if pl := v.layout.dir(path.Dir(p)); pl.interest.wants(path.Base(p)) {
				w.sink.file(pl, p)
				break
			}
		}
		syscall.Close(fd)
	}
}

// places returns the current path of an open file: as its writer sees it and, when that is not the path in the agent's
// own view (a writer in a file system of its own), through the mounts of the agent.
func (w *watcher) places(v *view, id inode, fd int) []string {
	var out []string
	p, err := pathOf(fd)
	if errors.Is(err, errDeleted) {
		return nil
	}
	if err == nil && isFile(p, id) {
		return []string{p}
	}
	h, err := handleOf(fd)
	if err != nil {
		return nil
	}
	for _, m := range v.byDev[id.dev] {
		if p, err := w.k.DirPath(m, h); err == nil && !slices.Contains(out, p) && isFile(p, id) {
			out = append(out, p)
		}
	}
	return out
}

func isFile(p string, id inode) bool {
	var st syscall.Stat_t
	return syscall.Lstat(p, &st) == nil && uint64(st.Dev) == id.dev && st.Ino == id.ino
}
