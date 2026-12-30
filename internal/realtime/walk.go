package realtime

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"sync"
	"syscall"
	"time"
)

const (
	maxWalks     = 10000 // moved directories waiting to be read
	maxOwnWalks  = 1000  // of these, below one account
	maxWalkDepth = 32    // open directories of a walk; those below are read afterwards
	maxWalkLater = 1 << 20
	walkEntries  = 64 // directory entries held in memory per open directory
	walkBatch    = 500
	walkSlice    = 50 * time.Millisecond
	readers      = 2                // walks that read at a time
	walkers      = 64               // walks that are open at a time, most of them waiting for room in the queue
	sweepers     = 32               // the same for catch-up scans
	walkReading  = 30 * time.Minute // time a walk may read
	walkDeadline = 3 * time.Hour    // the same with the time it waits
)

// walks reads directories, each account on its own so that none has to wait for the files of another one.
type walks struct {
	s       *Service
	reading chan struct{} // a slot is held while a walk reads
	open    chan struct{}

	mu      sync.Mutex
	pending map[string][]string // moved directories by account
	known   map[string]bool
}

func newWalks(s *Service) *walks {
	return &walks{s: s, reading: make(chan struct{}, readers), open: make(chan struct{}, walkers), pending: map[string][]string{}, known: map[string]bool{}}
}

// add queues a moved directory and never blocks. It returns false when there are too many of them.
func (w *walks) add(ctx context.Context, wg *sync.WaitGroup, dir string) bool {
	account := w.s.layout().dir(dir).account
	if account == "" {
		account = dir // it holds accounts
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.known[dir] {
		return true
	}
	list, runs := w.pending[account]
	if len(w.known) >= maxWalks || len(list) >= maxOwnWalks {
		return false
	}
	w.known[dir] = true
	w.pending[account] = append(list, dir)
	if !runs {
		wg.Go(func() { w.run(ctx, wg, account) })
	}
	return true
}

// run reads the moved directories of one account until there are none.
func (w *walks) run(ctx context.Context, wg *sync.WaitGroup, account string) {
	if !take(ctx, w.open) {
		return
	}
	defer func() { <-w.open }()
	for ctx.Err() == nil {
		w.mu.Lock()
		list := w.pending[account]
		if len(list) == 0 {
			delete(w.pending, account)
			w.mu.Unlock()
			return
		}
		dir := list[0]
		w.pending[account] = list[1:]
		delete(w.known, dir) // moved again from now on: read again
		w.mu.Unlock()
		w.moved(ctx, wg, dir)
	}
}

// moved reads one moved directory.
func (w *walks) moved(ctx context.Context, wg *sync.WaitGroup, dir string) {
	l := w.s.layout()
	if l.parent(dir) { // other accounts came with it
		for _, a := range l.accountsIn(dir) {
			if a != dir && !w.add(ctx, wg, a) {
				w.s.pipe.lost("too many moved directories", "")
				break
			}
		}
	}
	if l.dir(dir).interest == watchNothing {
		return
	}
	if err := w.walk(ctx, dir, time.Time{}); err != nil && ctx.Err() == nil {
		w.s.log.Warn("a moved directory could not be read as a whole", "path", dir, "err", err)
		w.s.pipe.lost("a moved directory could not be read as a whole", l.dir(dir).account)
	}
}

// walk queues the files of one account in a directory and below it, or only those that changed since the given time.
func (w *walks) walk(ctx context.Context, dir string, since time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, walkDeadline)
	defer cancel()
	k := &walk{w: w, root: dir, layout: w.s.layout(), filter: w.s.pipe.filter(), skip: map[string]bool{}, since: since, big: !since.IsZero()}
	k.account = k.layout.dir(dir).account
	mounts, err := w.s.opts.mounts()
	if err != nil {
		return err
	}
	for _, m := range mounts {
		if m.remote() || m.virtual() {
			k.skip[m.Dir] = true
		}
	}
	return errors.Join(k.run(ctx), k.flush(ctx))
}

// walk is the reading of one directory. Links are never followed. It keeps the directories open that lead to the current
// one and a few entries of each, so the memory it takes does not depend on what it reads.
type walk struct {
	w       *walks
	root    string
	account string
	layout  layout
	filter  fileFilter
	skip    map[string]bool // file systems of other machines and of the kernel
	since   time.Time

	paths   []string // files found and not queued yet
	found   int
	big     bool     // a few files go through the window like written ones, more go into the bulk queue
	later   []string // directories below too many others
	bytes   int      // of later
	started time.Time
	spent   time.Duration
	err     error // the first thing that went wrong; the rest is read all the same
}

var (
	errTooDeep = errors.New("too many directories far below others")
	errTooLong = errors.New("it takes too long")
)

func (k *walk) run(ctx context.Context) error {
	if !take(ctx, k.w.reading) {
		return ctx.Err()
	}
	defer func() { <-k.w.reading }()
	k.started = time.Now()
	k.later = []string{k.root}
	k.bytes = len(k.root)
	for len(k.later) > 0 {
		dir := k.later[len(k.later)-1]
		k.later = k.later[:len(k.later)-1]
		k.bytes -= len(dir)
		if !k.wanted(dir) {
			continue
		}
		f, _, err := openReal(dir, syscall.S_IFDIR)
		if err != nil {
			k.failed(err)
			continue
		}
		if err := k.read(ctx, f, dir, 1); err != nil {
			return err
		}
	}
	return k.err
}

// failed remembers that a part could not be read. A directory that is gone or was replaced is no failure.
func (k *walk) failed(err error) {
	for _, gone := range []error{errOther, syscall.ENOENT, syscall.ENOTDIR, syscall.ELOOP} {
		if errors.Is(err, gone) {
			return
		}
	}
	if k.err == nil {
		k.err = err
	}
}

// wanted reports whether files in dir or below it are of interest. Other accounts below this one have a walk of their own.
func (k *walk) wanted(dir string) bool {
	pl := k.layout.dir(dir)
	return pl.interest != watchNothing && pl.account == k.account && !k.skip[dir]
}

// read goes through an open directory and closes it. An error ends the whole walk.
func (k *walk) read(ctx context.Context, f *os.File, dir string, depth int) error {
	defer f.Close()
	in := k.layout.dir(dir).interest
	for {
		if err := k.pace(ctx); err != nil {
			return err
		}
		entries, err := f.ReadDir(walkEntries)
		for _, e := range entries {
			switch p := path.Join(dir, e.Name()); {
			case len(p) >= maxPath: // nothing can open it by its path
			case e.IsDir():
				if err := k.enter(ctx, f, e.Name(), p, depth); err != nil {
					return err
				}
			case e.Type()&fs.ModeType == 0 && in.wants(e.Name()) && k.changed(p):
				if err := k.file(ctx, p); err != nil {
					return err
				}
			}
		}
		if err != nil {
			if err != io.EOF {
				k.failed(err)
			}
			return nil
		}
	}
}

func (k *walk) enter(ctx context.Context, f *os.File, name, p string, depth int) error {
	if !k.wanted(p) {
		return nil
	}
	if depth >= maxWalkDepth {
		if k.bytes+len(p) > maxWalkLater {
			k.failed(errTooDeep)
			return nil
		}
		k.bytes += len(p)
		k.later = append(k.later, p)
		return nil
	}
	below, err := openBelow(f, name, p)
	if err != nil {
		k.failed(err)
		return nil
	}
	return k.read(ctx, below, p, depth+1)
}

func (k *walk) changed(p string) bool {
	var st syscall.Stat_t
	if syscall.Lstat(p, &st) != nil || !k.filter.keepFile(p, &st) {
		return false
	}
	since := k.since.Unix()
	return k.since.IsZero() || int64(st.Mtim.Sec) >= since || int64(st.Ctim.Sec) >= since
}

// file remembers a file and passes on a full batch.
func (k *walk) file(ctx context.Context, p string) error {
	k.paths = append(k.paths, p)
	if k.found++; k.found > bulkFrom {
		k.big = true
	}
	if !k.big || len(k.paths) < walkBatch {
		return nil
	}
	return k.rest(func() error { return k.flush(ctx) })
}

// flush queues the files found so far.
func (k *walk) flush(ctx context.Context) error {
	paths := k.paths
	k.paths = nil
	if k.big && len(paths) > 0 {
		return k.w.s.pipe.addBulk(ctx, k.account, paths)
	}
	for _, p := range paths {
		k.w.s.pipe.add(k.account, p)
	}
	return nil
}

// pace leaves half of the time to others and ends a walk that takes too long.
func (k *walk) pace(ctx context.Context) error {
	d := time.Since(k.started)
	if d < walkSlice {
		return ctx.Err()
	}
	if k.spent+d > walkReading {
		return errTooLong
	}
	return k.rest(func() error { pause(ctx, d); return ctx.Err() })
}

// rest gives the slot of the walk to others while it waits.
func (k *walk) rest(wait func() error) error {
	k.spent += time.Since(k.started)
	<-k.w.reading
	err := wait()
	k.w.reading <- struct{}{} // nobody keeps one for long
	k.started = time.Now()
	return err
}

// take waits for a slot.
func take(ctx context.Context, slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

// accountsIn returns the directories of the accounts and sites in dir and in the bases below it.
func (l layout) accountsIn(dir string) []string {
	var out []string
	for _, b := range l.bases {
		if _, ok := under(b.path, dir); !ok {
			continue
		}
		if l.dir(b.path).interest != watchNothing { // files right in it belong to a site too
			out = append(out, b.path)
		}
		if b.kind == baseExtra {
			continue
		}
		f, _, err := openReal(b.path, syscall.S_IFDIR)
		if err != nil {
			continue
		}
		entries, _ := f.ReadDir(-1)
		f.Close()
		for _, e := range entries {
			if p := path.Join(b.path, e.Name()); e.IsDir() && l.dir(p).interest != watchNothing {
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
