package realtime

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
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
	pending map[string][]part // moved directories by account; a part without an account is to be divided first
	known   map[string]bool
}

func newWalks(s *Service) *walks {
	return &walks{s: s, reading: make(chan struct{}, readers), open: make(chan struct{}, walkers), pending: map[string][]part{}, known: map[string]bool{}}
}

// add queues a moved directory and never blocks. It returns false when there are too many of them.
func (w *walks) add(ctx context.Context, wg *sync.WaitGroup, dir string) bool {
	l := w.s.layout()
	account := l.accountOfDir(l.dir(dir), dir)
	if account == "" {
		account = dir // it holds accounts
	}
	return w.queue(ctx, wg, account, part{dirs: []string{dir}})
}

func (pt part) id() string { return pt.account + "\x00" + pt.dirs[0] }

func (w *walks) queue(ctx context.Context, wg *sync.WaitGroup, account string, pt part) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.known[pt.id()] {
		return true
	}
	list, runs := w.pending[account]
	if len(w.known) >= maxWalks || len(list) >= maxOwnWalks {
		return false
	}
	w.known[pt.id()] = true
	w.pending[account] = append(list, pt)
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
		pt := list[0]
		w.pending[account] = list[1:]
		delete(w.known, pt.id()) // moved again from now on: read again
		w.mu.Unlock()
		if pt.account == "" {
			w.moved(ctx, wg, account, pt.dirs[0])
		} else {
			w.read(ctx, pt)
		}
	}
}

// moved reads one moved directory of the account.
func (w *walks) moved(ctx context.Context, wg *sync.WaitGroup, account, dir string) {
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
	parts, err := w.parts(ctx, dir, "", time.Time{})
	w.check(ctx, dir, account, err)
	for _, pt := range parts {
		if pt.account == account {
			w.read(ctx, pt)
		} else if !w.queue(ctx, wg, pt.account, pt) { // each customer in it waits for its own directories only
			w.s.pipe.lost("too many moved directories", pt.account)
		}
	}
}

func (w *walks) read(ctx context.Context, pt part) {
	w.check(ctx, pt.dirs[0], pt.account, w.walk(ctx, pt, time.Time{}))
}

// check leaves a moved directory that could not be read to a catch-up scan of the account.
func (w *walks) check(ctx context.Context, dir, account string, err error) {
	if err != nil && ctx.Err() == nil {
		w.s.log.Warn("a moved directory could not be read as a whole", "path", dir, "err", err)
		w.s.pipe.lost("a moved directory could not be read as a whole", account)
	}
}

// part is what one walk reads: the files of one account in these directories and below them.
type part struct {
	account string
	dirs    []string
}

// parts divides a directory among the customers with sites in it, or returns the part of one of them. Only a directory
// that belongs to nobody in particular has more than one part; to find them, it is read down to the directories that
// belong to a customer. With an error the parts are those found so far.
func (w *walks) parts(ctx context.Context, dir, account string, since time.Time) ([]part, error) {
	l := w.s.layout()
	pl := l.dir(dir)
	if !l.shared(pl) {
		return []part{{pl.account, []string{dir}}}, nil
	}
	if account == "" {
		account = l.accountOfDir(pl, dir)
	}
	if _, user := splitAccount(account); user != "" {
		return []part{{account, []string{dir}}}, nil
	}
	k, err := w.newWalk(part{account, []string{dir}}, since)
	if err != nil {
		return nil, err
	}
	k.parts = map[string]*part{}
	err = k.run(ctx)
	var out []part
	for _, account := range slices.Sorted(maps.Keys(k.parts)) {
		pt := k.parts[account]
		if pt.dirs == nil {
			pt.dirs = []string{dir}
		}
		out = append(out, *pt)
	}
	return out, err
}

// walk queues the files of a part, or only those that changed since the given time.
func (w *walks) walk(ctx context.Context, pt part, since time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, walkDeadline)
	defer cancel()
	k, err := w.newWalk(pt, since)
	if err != nil {
		return err
	}
	return errors.Join(k.run(ctx), k.flush(ctx))
}

func (w *walks) newWalk(pt part, since time.Time) (*walk, error) {
	k := &walk{w: w, part: pt, layout: w.s.layout(), filter: w.s.pipe.filter(), skip: map[string]bool{}, since: since, big: !since.IsZero()}
	k.place = k.layout.dir(pt.dirs[0])
	k.shared = k.layout.shared(k.place)
	mounts, err := w.s.opts.mounts()
	if err != nil {
		return nil, err
	}
	for _, m := range mounts {
		if m.remote() || m.virtual() {
			k.skip[m.Dir] = true
		}
	}
	return k, nil
}

// walk is the reading of one part. Links are never followed. It keeps the directories open that lead to the current one and
// a few entries of each, so the memory it takes does not depend on what it reads.
type walk struct {
	w      *walks
	part   part
	place  place // of its directories
	shared bool  // other customers have files in there too
	layout layout
	filter fileFilter
	skip   map[string]bool // file systems of other machines and of the kernel
	since  time.Time
	// parts is set while a directory is divided: what is found goes in here and not into a queue. A part without
	// directories has files, or too many directories, in those that are nobody's, so its walk has to go through these.
	parts map[string]*part

	paths   []item // files found and not queued yet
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
	k.later = slices.Clone(k.part.dirs)
	for _, dir := range k.later {
		k.bytes += len(dir)
	}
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
	return pl.interest != watchNothing && pl.account == k.place.account && !k.skip[dir]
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
	if !k.wanted(p) || !k.own(p) {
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

// own reports whether the walk goes into the directory p: it is the customer's or nobody's. While a directory is divided,
// those of customers are left to the walks of their parts.
func (k *walk) own(p string) bool {
	if !k.shared {
		return true
	}
	account := k.layout.accountOfDir(k.place, p)
	if account == k.place.account || k.parts == nil {
		return account == k.place.account || account == k.part.account
	}
	switch pt := k.parts[account]; {
	case pt == nil:
		k.parts[account] = &part{account, []string{p}}
	case len(pt.dirs) >= maxOwnWalks:
		pt.dirs = nil
	case pt.dirs != nil:
		pt.dirs = append(pt.dirs, p)
	}
	return false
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
	account := k.place.account
	if k.shared {
		account = k.layout.accountOf(k.place, p)
		switch of := customer(account); {
		case k.parts != nil:
			k.parts[of] = &part{account: of}
			return nil
		case of != k.part.account:
			return nil
		}
	}
	k.paths = append(k.paths, item{account, p})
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
	if !k.big {
		for _, it := range paths {
			k.w.s.pipe.add(it.account, it.path)
		}
		return nil
	}
	accounts := map[string][]string{}
	for _, it := range paths {
		accounts[it.account] = append(accounts[it.account], it.path)
	}
	for account, list := range accounts {
		if err := k.w.s.pipe.addBulk(ctx, account, list); err != nil {
			return err
		}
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
		if b.kind == baseExtra || b.kind == baseAccount {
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
