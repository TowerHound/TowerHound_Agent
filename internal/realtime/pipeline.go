package realtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

const (
	// defaultWindow is how long changes are collected from the first one on before they are scanned.
	defaultWindow = 15 * time.Second

	// An account with more changed files than this in one window is restoring or deploying a site: its files go into the
	// bulk queue, so that a file uploaded elsewhere meanwhile is still checked within the minute.
	bulkFrom     = 100
	quickChunk   = 200
	bulkChunk    = 1000
	quickWorkers = 1 // workers of the engine per run
	bulkWorkers  = 2
	checkMemory  = "512M"
	quickTimeout = 3 * time.Minute
	bulkTimeout  = 10 * time.Minute

	// A report gets this long, plus a fifth of a second per file. The others wait during the first try and not during the
	// next ones, which have more time.
	reportFirst = 75 * time.Second
	reportAgain = 3 * time.Minute

	// The engine reads copies of the files. These bound the space they take up at a time.
	quickCopies = 64 << 20
	bulkCopies  = 256 << 20

	// maxQueued bounds the memory of the queues, about 100,000 files; one account may fill this part of it with files that
	// are walked rather than reported by the kernel.
	maxQueued    = 16 << 20
	accountShare = 16

	// An account whose files are found again and again gets this many reports at once, then one per reportEvery with
	// everything found meanwhile. A malicious file that rewrites itself would otherwise fill the scan history.
	reportBurst = 10
	reportEvery = 15 * time.Minute
	reportChunk = 1000
	reportTries = 3
	reportRetry = time.Minute

	// maxDenied bounds the files remembered that cannot be read.
	maxDenied = 1000

	// apartFor is how long the files of an account are checked and reported apart from the others after a failure.
	apartFor = time.Hour

	// After so many failed rounds in a row the engine is tried with a file of the agent. If that fails too, the engine is
	// the cause and not a file: the changed files are left to a catch-up scan and the next try is made after a while.
	maxFailing = 4
	brokenWait = 5 * time.Minute
)

// overrides keep these rounds small and harmless whatever the engine is configured to do in its other scans: nothing is
// moved or changed, and the two memory hungry extra engines stay off.
func overrides(workers int) string {
	return "quarantine_hits=0,quarantine_clean=0,scan_clamscan=0,scan_yara=0,scan_workers=" + strconv.Itoa(workers)
}

// pipeline collects changed files, checks them silently and files a scan for those with hits.
type pipeline struct {
	dir      string // private work directory
	readOnly []string
	launch   launcher
	filter   func() fileFilter
	users    func() users
	log      *slog.Logger
	window   time.Duration
	limit    int
	// Rounds of the bulk queue.
	bulkChunk, bulkWorkers int
	bulkCopies             int64
	// release makes the watcher report the files it keeps open; called when a window ends.
	release func()
	// lost asks for a catch-up scan of an account, or with "" of all.
	lost func(reason, account string)
	// reported is called after a scan with findings was filed.
	reported func()
	// recorded returns the files with hits in the scan on record of a list.
	recorded func(ctx context.Context, list string) (map[string]bool, error)
	now      func() time.Time

	mu        sync.Mutex
	open      queue // the current window
	armed     bool
	closing   sync.Mutex // one window is closed at a time
	quick     queue
	bulk      queue
	found     queue
	apart     map[string]*apart // accounts that are checked on their own
	reports   map[string]*allowance
	failing   int                    // failed rounds in a row
	brokenAt  time.Time              // the engine itself failed then and has not worked since
	leftAt    time.Time              // files of an account were last left unchecked or unreported
	missed    map[string]*missed     // files with hits that no scan on record has, by path
	denied    map[string]string      // accounts of the changed files that cannot be read, by path
	misses    map[string][]time.Time // latest scans on record that missed files, by account
	slow      map[string]time.Time   // last failed report, by owner
	room      chan struct{}          // closed when a queue became shorter
	stats     Stats
	wakeQuick chan struct{}
	wakeBulk  chan struct{}
	wakeApart chan struct{}
	wakeSend  chan struct{}
	wakeRetry chan struct{}
}

// apart is an account that took part in a failed round.
type apart struct {
	until time.Time
	fails int       // rounds of its own that failed
	last  time.Time // last round of its own
	// batch are the files of its last failed round that are not checked yet. One of them is the likely cause.
	batch []item
}

// Stats counts what the pipeline did since it was started.
type Stats struct {
	Checked   int64 // files
	Rounds    int64
	Hits      int64 // files with hits
	Failed    int64 // files the engine could not check
	Dropped   int64 // files left to a catch-up scan
	LastRound time.Time
	Waiting   int // files queued now
}

func newPipeline(dir string, l launcher, log *slog.Logger) *pipeline {
	return &pipeline{
		dir: dir, launch: l, log: log, window: defaultWindow, limit: maxQueued, now: time.Now,
		bulkChunk: bulkChunk, bulkWorkers: bulkWorkers, bulkCopies: bulkCopies,
		filter:  func() fileFilter { return fileFilter{} },
		users:   readUsers,
		release: func() {}, lost: func(string, string) {}, reported: func() {},
		recorded: func(context.Context, string) (map[string]bool, error) { return nil, nil },
		denied:   map[string]string{},
		missed:   map[string]*missed{}, misses: map[string][]time.Time{}, slow: map[string]time.Time{},
		apart: map[string]*apart{}, reports: map[string]*allowance{}, room: make(chan struct{}),
		wakeQuick: make(chan struct{}, 1), wakeBulk: make(chan struct{}, 1), wakeApart: make(chan struct{}, 1),
		wakeSend: make(chan struct{}, 1), wakeRetry: make(chan struct{}, 1),
	}
}

// smallRounds makes the rounds of the bulk queue as small as the others. Without root only one round runs at a time, on an
// account that often has a single processor: a new file must not wait long for the current one.
func (p *pipeline) smallRounds() {
	p.bulkChunk, p.bulkWorkers, p.bulkCopies = quickChunk, quickWorkers, quickCopies
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// add puts a changed file into the current window.
func (p *pipeline) add(account, file string) {
	p.mu.Lock()
	p.open.add(account, file)
	p.arm()
	dropped := p.trim()
	p.mu.Unlock()
	p.left(dropped)
}

// touch starts a window without a file (limited mode).
func (p *pipeline) touch() {
	p.mu.Lock()
	p.arm()
	p.mu.Unlock()
}

// arm starts the window's timer; there is none while nothing changes. The caller holds mu.
func (p *pipeline) arm() {
	if !p.armed {
		p.armed = true
		time.AfterFunc(p.window, p.closeWindow)
	}
}

// trim drops the files of the account that takes up the most memory while too much is queued, and returns whose files
// that were. The caller holds mu.
func (p *pipeline) trim() []string {
	var dropped []string
	for p.open.bytes+p.quick.bytes+p.bulk.bytes+p.found.bytes > p.limit {
		q, account, most := &p.open, "", 0
		for _, c := range []*queue{&p.open, &p.bulk, &p.quick, &p.found} {
			if a, n := c.largest(); n > most {
				q, account, most = c, a, n
			}
		}
		if most == 0 {
			break
		}
		p.stats.Dropped += int64(q.drop(account))
		dropped = append(dropped, account)
	}
	if len(dropped) > 0 {
		p.moreRoom()
	}
	return dropped
}

// left leaves the files of these accounts to a catch-up scan.
func (p *pipeline) left(dropped []string) {
	for _, account := range dropped {
		p.lost("too many changed files", account)
	}
}

// moreRoom wakes those who wait for a shorter queue. The caller holds mu.
func (p *pipeline) moreRoom() {
	close(p.room)
	p.room = make(chan struct{})
}

// closeWindow moves the files of the window into the queues.
func (p *pipeline) closeWindow() {
	p.closing.Lock()
	defer p.closing.Unlock()
	p.release()
	p.mu.Lock()
	changed := p.open
	p.open, p.armed = queue{}, false
	p.mu.Unlock()

	filter, dirs := p.filter(), dirCheck{}
	for _, set := range changed.accounts {
		for f := range set.paths {
			if filter.check(f, dirs) == errSkip { // what cannot be read now is sorted out by the round
				delete(set.paths, f)
			}
		}
	}
	// All at once, so that small changes of several accounts share a round.
	p.mu.Lock()
	for account, set := range changed.accounts {
		q := &p.quick
		if len(set.paths) > bulkFrom {
			q = &p.bulk
		}
		for f := range set.paths {
			q.add(account, f)
		}
	}
	p.mu.Unlock()
	p.wake()
}

// wake tells the rounds that there are files.
func (p *pipeline) wake() {
	signal(p.wakeQuick)
	signal(p.wakeBulk)
	signal(p.wakeApart)
}

// addBulk queues files of one account that are walked rather than reported by the kernel. It waits while the account has
// its share of the queue, or anything in it while the queues are half full. The files of others alone are no reason.
func (p *pipeline) addBulk(ctx context.Context, account string, paths []string) error {
	for {
		p.mu.Lock()
		has, total := p.bulk.size(account), p.open.bytes+p.quick.bytes+p.bulk.bytes
		if has == 0 || has < p.limit/accountShare && total < p.limit/2 {
			for _, f := range paths {
				p.bulk.add(account, f)
			}
			dropped := p.trim()
			p.mu.Unlock()
			p.left(dropped)
			signal(p.wakeBulk)
			signal(p.wakeApart)
			return nil
		}
		room := p.room
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-room:
		}
	}
}

// run works off the queues until the context ends.
func (p *pipeline) run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, l := range []lane{
		{name: "quick", next: p.nextQuick, wake: p.wakeQuick, copies: quickCopies, workers: quickWorkers, timeout: quickTimeout, weight: 100, nice: 5},
		{name: "bulk", next: p.nextBulk, wake: p.wakeBulk, copies: p.bulkCopies, workers: p.bulkWorkers, timeout: bulkTimeout, weight: 20, nice: 19},
		{name: "apart", next: p.nextApart, wake: p.wakeApart, copies: quickCopies, workers: quickWorkers, timeout: quickTimeout, weight: 50, nice: 10, apart: true},
	} {
		wg.Go(func() { p.work(ctx, l) })
	}
	wg.Go(func() { p.send(ctx, false, p.wakeSend, "report") })
	wg.Go(func() { p.send(ctx, true, p.wakeRetry, "retry") })
	wg.Wait()
}

// lane is one of the lines of rounds that run side by side.
type lane struct {
	name         string
	next         func() []item // the files of the next round; the caller holds mu
	wake         chan struct{}
	copies       int64 // bytes per round
	workers      int
	timeout      time.Duration
	weight, nice int
	apart        bool // rounds of one account
}

func (p *pipeline) nextQuick() []item { return p.quick.take(quickChunk, bulkFrom, p.isApart) }
func (p *pipeline) nextBulk() []item  { return p.bulk.take(p.bulkChunk, p.bulkChunk, p.isApart) }

func (p *pipeline) isApart(account string) bool { return p.apart[account] != nil }

// nextApart returns the files of one account that took part in a failed round: of the one with the fewest failures of its
// own, so that those who were only in the wrong round are done first. After a failure the half of its files is tried until
// the one that makes the engine fail is alone.
func (p *pipeline) nextApart() []item {
	now := p.now()
	account, best := "", (*apart)(nil)
	for a, s := range p.apart {
		if len(s.batch) == 0 && now.After(s.until) {
			delete(p.apart, a)
			signal(p.wakeQuick)
			signal(p.wakeBulk)
			continue
		}
		if len(s.batch) == 0 && !p.quick.has(a) && !p.bulk.has(a) {
			continue
		}
		if best == nil || s.fails < best.fails || s.fails == best.fails && s.last.Before(best.last) {
			account, best = a, s
		}
	}
	if best == nil {
		return nil
	}
	best.last = now
	if n := len(best.batch); n > 0 {
		half := (n + 1) / 2
		items := best.batch[:half:half]
		best.batch = best.batch[half:]
		return items
	}
	items := p.quick.takeFrom(account, quickChunk)
	return append(items, p.bulk.takeFrom(account, quickChunk-len(items))...)
}

func (p *pipeline) work(ctx context.Context, l lane) {
	for ctx.Err() == nil {
		p.mu.Lock()
		if wait := p.brokenAt.Add(brokenWait).Sub(p.now()); !p.brokenAt.IsZero() && wait > 0 {
			p.mu.Unlock()
			pause(ctx, wait)
			continue
		}
		items := l.next()
		if len(items) > 0 {
			p.moreRoom()
		}
		p.mu.Unlock()
		if len(items) == 0 {
			select {
			case <-ctx.Done():
				return
			case <-l.wake:
			}
			continue
		}
		p.check(ctx, items, l)
	}
}

// check scans copies of the files without leaving a record. The engine gets no path of a site, since what is there can
// change at any moment.
func (p *pipeline) check(ctx context.Context, items []item, l lane) {
	dir := filepath.Join(p.dir, l.name, "files")
	defer os.RemoveAll(dir)
	copied, rest, err := p.copy(items, dir, l.copies)
	if len(rest) > 0 {
		p.mu.Lock()
		for _, it := range rest {
			p.bulk.add(it.account, it.path)
		}
		p.mu.Unlock()
		p.wake()
	}
	if len(copied) == 0 && err == nil {
		return // all gone
	}
	var hits []item
	if err == nil {
		hits, err = p.scan(ctx, dir, copied, l)
	}
	if ctx.Err() != nil {
		return
	}
	if err == nil {
		p.checked(copied, hits, l)
		p.hits(hits)
		return
	}
	// What was found before the engine failed counts; the other files are not checked.
	p.hits(hits)
	p.failed(ctx, slices.DeleteFunc(copied, func(it item) bool { return slices.Contains(hits, it) }), l, err)
}

// copy puts copies of the files into dir, named by their place in the returned list, until limit bytes are reached. The
// rest is left for another round.
func (p *pipeline) copy(items []item, dir string, limit int64) (copied, rest []item, err error) {
	if err := os.RemoveAll(dir); err != nil {
		return items, nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return items, nil, err
	}
	filter, size := p.filter(), int64(0)
	for i, it := range items {
		if size > limit {
			return copied, items[i:], nil
		}
		n, err := copyFile(it.path, copyName(dir, len(copied)), filter)
		switch {
		case errors.Is(err, errSkip):
		case errors.Is(err, errHeld):
			p.add(it.account, it.path)
		case errors.Is(err, errDenied):
			p.deny(it)
		case err != nil:
			return items, nil, fmt.Errorf("copying changed files: %w", err)
		default:
			copied = append(copied, it)
			size += n
		}
	}
	return copied, nil, nil
}

// deny remembers a changed file that the agent may not read. No event tells when it can.
func (p *pipeline) deny(it item) {
	p.mu.Lock()
	_, known := p.denied[it.path]
	full := !known && len(p.denied) >= maxDenied
	if !full {
		p.denied[it.path] = it.account
	}
	p.mu.Unlock()
	if full {
		p.lost("too many changed files cannot be read", it.account)
	}
}

// retryDenied queues those that can be read by now, and forgets those that are gone.
func (p *pipeline) retryDenied() {
	p.mu.Lock()
	files := maps.Clone(p.denied)
	p.mu.Unlock()
	for file, account := range files {
		f, _, err := openReal(file, syscall.S_IFREG)
		if f != nil {
			f.Close()
		}
		if denied(err) {
			continue
		}
		p.mu.Lock()
		delete(p.denied, file)
		p.mu.Unlock()
		p.add(account, file) // sorts out what is no file any more
	}
}

func copyName(dir string, i int) string { return filepath.Join(dir, fmt.Sprintf("%06d", i)) }

// scan runs the engine on the copies in dir and returns the files with hits. With an error these are the ones found until
// then, and nothing is known about the others.
func (p *pipeline) scan(ctx context.Context, dir string, copied []item, l lane) ([]item, error) {
	paths := make([]string, len(copied))
	for i := range copied {
		paths[i] = copyName(dir, i)
	}
	work := filepath.Join(p.dir, l.name)
	// Not the hits of an earlier round, should this one end before the engine starts.
	if err := os.RemoveAll(filepath.Join(work, "sess")); err != nil {
		return nil, err
	}
	_, out, err := p.launchList(ctx, "check-", paths, job{
		kind: "check", args: []string{"--hook-scan", "-co", overrides(l.workers), "-f"}, timeout: min(l.timeout, 2*time.Minute+time.Duration(len(copied))*time.Second/2),
		memory: checkMemory, weight: l.weight, nice: l.nice, private: []string{"tmp", "sess"}, work: work, offline: true, silent: true,
	})
	hit, ok := verdict(out)
	if err == nil && !ok {
		err = errNoVerdict
	}
	if err == nil && !hit {
		return nil, nil
	}
	var hits []item
	seen := map[int]bool{}
	for _, f := range hitPaths(work) {
		if i, err := strconv.Atoi(filepath.Base(f)); err == nil && i >= 0 && i < len(copied) && filepath.Dir(f) == dir && !seen[i] {
			seen[i] = true
			hits = append(hits, copied[i])
		}
	}
	if err == nil && len(hits) == 0 {
		return copied, nil // the scan on record tells which
	}
	return hits, err
}

var errNoVerdict = errors.New("the scanner engine gave no result")

// checked counts a round that worked.
func (p *pipeline) checked(items, hits []item, l lane) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stats.Rounds++
	p.stats.LastRound = p.now()
	p.stats.Checked += int64(len(items))
	if len(p.missed) > 0 {
		for _, it := range items {
			if m := p.missed[it.path]; m != nil && !slices.Contains(hits, it) {
				m.clean = true
			}
		}
	}
	p.failing, p.brokenAt = 0, time.Time{}
	if a := p.apart[items[0].account]; l.apart && a != nil && a.fails == 0 && len(a.batch) == 0 {
		delete(p.apart, items[0].account) // it was only in the wrong round
		signal(p.wakeQuick)
		signal(p.wakeBulk)
	}
}

// failed sorts out a round that did not work. Its accounts go on apart from the others and from each other.
func (p *pipeline) failed(ctx context.Context, items []item, l lane, err error) {
	accounts := map[string][]item{}
	for _, it := range items {
		accounts[it.account] = append(accounts[it.account], it)
	}
	p.mu.Lock()
	now := p.now()
	p.stats.Rounds++
	p.stats.LastRound = now
	p.failing++
	test := p.failing%maxFailing == 0
	for account, list := range accounts {
		a := p.apart[account]
		if a == nil {
			a = &apart{}
			p.apart[account] = a
		}
		a.until = now.Add(apartFor)
		switch {
		case len(accounts) > 1:
			for _, it := range list {
				p.bulk.add(it.account, it.path)
			}
		case len(list) == 1:
			a.fails++
			p.stats.Failed++
			p.leftAt = now
			p.log.Warn("a changed file could not be scanned", "path", list[0].path, "err", err)
		default:
			a.fails++
			for _, it := range a.batch { // the cause is in the half that failed
				p.bulk.add(it.account, it.path)
			}
			a.batch = list
		}
	}
	p.mu.Unlock()
	if len(items) > 1 {
		p.log.Warn("a scan of changed files failed; trying again with fewer files", "files", len(items), "accounts", len(accounts), "err", err)
	}
	if test && !p.works(ctx, l) && ctx.Err() == nil {
		p.mu.Lock()
		p.brokenAt, p.failing = p.now(), 0
		for account, a := range p.apart {
			p.stats.Dropped += int64(len(a.batch))
			delete(p.apart, account)
		}
		p.mu.Unlock()
		p.log.Error("the scanner engine keeps failing; changed files are left to a catch-up scan", "err", err)
		p.lost("the scanner engine failed", "")
	}
	p.wake()
}

// works tries the engine with a file of the agent.
func (p *pipeline) works(ctx context.Context, l lane) bool {
	dir := filepath.Join(p.dir, l.name, "files")
	if os.RemoveAll(dir) != nil || os.MkdirAll(dir, 0o700) != nil || os.WriteFile(copyName(dir, 0), []byte("TowerHound tries the scanner engine.\n"), 0o600) != nil {
		return false
	}
	_, err := p.scan(ctx, dir, []item{{}}, l)
	return err == nil
}

// launchList writes a list of files and runs the job on it. It returns the name the list had, and the output.
func (p *pipeline) launchList(ctx context.Context, prefix string, paths []string, j job) (list string, out []byte, err error) {
	list = filepath.Join(p.dir, prefix+strings.ToLower(ulid.New(time.Now()))+".list")
	if err := os.WriteFile(list, []byte(strings.Join(paths, "\n")+"\n"), 0o600); err != nil {
		return "", nil, err
	}
	defer os.Remove(list)
	j.args = append(j.args, list)
	j.readOnly = p.readOnly
	out, err = p.launch.run(ctx, j)
	return list, out, err
}

// hits queues the files with hits: they are scanned again, now on record and under their own path.
func (p *pipeline) hits(items []item) {
	if len(items) == 0 {
		return
	}
	p.mu.Lock()
	for _, it := range items {
		if listable(it.path) {
			p.found.add(it.account, it.path)
			if p.missed[it.path] != nil {
				p.missedFile(it)
			}
			continue
		}
		p.log.Warn("malware found in a file whose name the scanner engine cannot record", "path", it.path)
		p.missedFile(it)
	}
	p.stats.Hits += int64(len(items))
	dropped := p.trim()
	p.mu.Unlock()
	p.left(dropped)
	signal(p.wakeSend)
	signal(p.wakeRetry)
}

// allowance limits the reports of an account.
type allowance struct {
	left     int
	since    time.Time // when left was last raised
	tries    int       // failed reports in a row
	failedAt time.Time // last failed report
	busy     bool      // a report of it is running
}

func (a *allowance) refill(now time.Time) {
	if n := int(now.Sub(a.since) / reportEvery); n > 0 {
		a.left = min(a.left+n, reportBurst)
		a.since = a.since.Add(time.Duration(n) * reportEvery)
	}
	if a.left == reportBurst {
		a.since = now
	}
}

// retries reports whether reports of the account failed lately, or of another one with the same owner. They are filed apart
// from those of the others. The caller holds mu.
func (p *pipeline) retries(account string) bool {
	if len(p.slow) == 0 {
		return false
	}
	owner := p.users().ownerOf(account)
	at, ok := p.slow[owner]
	if ok && p.now().Sub(at) >= apartFor {
		delete(p.slow, owner)
		ok = false
	}
	return ok
}

// takeFound returns the files of the account whose turn it is, or how long to wait for the next ones (0 = until something
// is found).
func (p *pipeline) takeFound(retry bool) ([]item, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	for account, a := range p.reports {
		if a.refill(now); a.left == reportBurst && !a.busy && a.tries == 0 {
			delete(p.reports, account)
		}
	}
	var wait time.Duration
	for _, account := range p.found.order {
		a := p.reports[account]
		if a == nil {
			a = &allowance{left: reportBurst, since: now}
			p.reports[account] = a
		}
		if a.busy {
			continue
		}
		if p.retries(account) != retry {
			if wait == 0 {
				wait = reportEvery // it may have changed lines by then
			}
			continue
		}
		at := now
		if a.left == 0 {
			at = a.since.Add(reportEvery)
		}
		if again := a.failedAt.Add(reportRetry); a.tries > 1 && again.After(at) {
			at = again
		}
		if d := at.Sub(now); d > 0 {
			if wait == 0 || d < wait {
				wait = d
			}
			continue
		}
		a.left = max(0, a.left-1)
		a.busy = true
		return p.found.takeFrom(account, reportChunk), 0
	}
	return nil, wait
}

// send files the scans with findings, one at a time.
func (p *pipeline) send(ctx context.Context, retry bool, wake chan struct{}, name string) {
	for ctx.Err() == nil {
		items, wait := p.takeFound(retry)
		if len(items) == 0 {
			var timer <-chan time.Time
			if wait > 0 {
				timer = time.After(wait)
			}
			select {
			case <-ctx.Done():
				return
			case <-wake:
			case <-timer:
			}
			continue
		}
		p.report(ctx, items, retry, name)
	}
}

// report scans files of one account on record.
func (p *pipeline) report(ctx context.Context, items []item, retry bool, name string) {
	account := items[0].account
	filter, dirs := p.filter(), dirCheck{}
	var paths []string
	var list string
	var recorded map[string]bool
	for _, it := range items {
		if filter.keep(it.path, dirs) {
			paths = append(paths, it.path)
		}
	}
	var err error
	if len(paths) > 0 {
		timeout := reportFirst
		if retry {
			timeout = reportAgain
		}
		list, _, err = p.launchList(ctx, "found-", paths, job{
			kind: "report", args: []string{"-co", overrides(quickWorkers), "-f"}, timeout: timeout + time.Duration(len(paths))*time.Second/5,
			memory: checkMemory, weight: 100, nice: 5, private: []string{"tmp"}, work: filepath.Join(p.dir, name),
		})
		if err == nil {
			// The files may have changed since they were checked, so having scanned them does not mean they are on record.
			if recorded, err = p.recorded(ctx, list); err != nil {
				err = fmt.Errorf("reading the scan on record: %w", err)
			}
		}
	}
	if ctx.Err() != nil {
		return
	}
	p.mu.Lock()
	a := p.reports[account]
	a.busy = false
	giveUp := false
	var again []item
	if err == nil {
		a.tries = 0
		again = p.compare(items, recorded)
	} else {
		a.failedAt = p.now()
		p.slow[p.users().ownerOf(account)] = a.failedAt
		if a.tries++; a.tries >= reportTries {
			giveUp, a.tries, p.leftAt = true, 0, p.now()
			p.stats.Dropped += int64(len(paths))
		} else {
			for _, f := range paths {
				p.found.add(account, f)
			}
		}
	}
	p.mu.Unlock()
	signal(p.wakeSend)
	signal(p.wakeRetry)
	for _, it := range again {
		p.log.Warn("malware found by a check is not in the scan on record", "path", it.path)
		p.add(it.account, it.path)
	}
	switch {
	case err != nil:
		p.log.Warn("could not file the scan of changed files with findings", "account", account, "err", err)
		if giveUp {
			p.lost("a scan with findings failed", account)
		}
	case len(paths) > 0:
		p.log.Info("malware found in changed files", "files_scanned", len(paths), "files_recorded", len(recorded))
		p.reported()
	}
}

// isFailing reports whether changed files could not be checked or reported lately.
func (p *pipeline) isFailing() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	lately := func(t time.Time) bool { return !t.IsZero() && p.now().Sub(t) < failingFor }
	return lately(p.brokenAt) || lately(p.leftAt)
}

func (p *pipeline) snapshot() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.stats
	s.Waiting = p.open.files + p.quick.files + p.bulk.files + p.found.files
	for _, a := range p.apart {
		s.Waiting += len(a.batch)
	}
	return s
}
