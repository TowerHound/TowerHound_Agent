package realtime

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

const (
	// defaultWindow is how long changes are collected from the first one on before they are scanned.
	defaultWindow = 15 * time.Second

	// An account with more changed files than this in one window is restoring or deploying a site: its files go into the
	// bulk queue, so that a file uploaded elsewhere meanwhile is still checked within the minute.
	bulkFrom      = 100
	quickChunk    = 200
	bulkChunk     = 1000
	quickWorkers  = 1 // workers of the engine per run
	bulkWorkers   = 2
	checkMemory   = "512M"
	quickTimeout  = 2 * time.Minute
	bulkTimeout   = 10 * time.Minute
	reportTimeout = 10 * time.Minute

	// maxQueued bounds the memory of the queues, about 100,000 files.
	maxQueued = 16 << 20

	// An account whose files are found again and again gets this many reports at once, then one per reportEvery with
	// everything found meanwhile. A malicious file that rewrites itself would otherwise fill the scan history.
	reportBurst = 10
	reportEvery = 15 * time.Minute
	reportChunk = 2000
	reportTries = 3
	reportRetry = time.Minute

	// Splitting a round finds one bad file within about ten failures. Longer series mean that the engine itself fails:
	// the files are left to a catch-up scan and the next try is made after a while.
	maxFailing = 12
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
	log      *slog.Logger
	window   time.Duration
	limit    int
	// release makes the watcher report the files it keeps open; called when a window ends.
	release func()
	// lost asks for a catch-up scan.
	lost func(reason string)
	// reported is called after a scan with findings was filed.
	reported func()
	now      func() time.Time

	mu        sync.Mutex
	open      queue // the current window
	armed     bool
	closing   sync.Mutex // one window is closed at a time
	quick     queue
	bulk      queue
	found     queue
	reports   map[string]*allowance
	failing   int  // failed rounds in a row
	broken    bool // too many of them
	tries     int  // failed reports in a row
	retryAt   time.Time
	room      chan struct{} // closed when a queue became shorter
	stats     Stats
	wakeQuick chan struct{}
	wakeBulk  chan struct{}
	wakeSend  chan struct{}
}

// Stats counts what the pipeline did since it was started.
type Stats struct {
	Checked    int64 // files
	Rounds     int64
	Hits       int64 // files with hits
	Failed     int64 // files the engine could not check
	Dropped    int64 // files left to a catch-up scan
	LastRound  time.Time
	LastFailed time.Time // last round that failed
	Waiting    int       // files queued now
}

func newPipeline(dir string, l launcher, log *slog.Logger) *pipeline {
	return &pipeline{
		dir: dir, launch: l, log: log, window: defaultWindow, limit: maxQueued, now: time.Now,
		filter:  func() fileFilter { return fileFilter{} },
		release: func() {}, lost: func(string) {}, reported: func() {},
		reports: map[string]*allowance{}, room: make(chan struct{}),
		wakeQuick: make(chan struct{}, 1), wakeBulk: make(chan struct{}, 1), wakeSend: make(chan struct{}, 1),
	}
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
	reason := p.trim()
	p.mu.Unlock()
	if reason != "" {
		p.lost(reason)
	}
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

// trim drops the files of the busiest account while too many are queued. The caller holds mu.
func (p *pipeline) trim() string {
	reason := ""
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
		q.drop(account)
		p.stats.Dropped += int64(most)
		reason = "too many changed files"
	}
	return reason
}

// closeWindow moves the files of the window into the queues.
func (p *pipeline) closeWindow() {
	p.closing.Lock()
	defer p.closing.Unlock()
	p.release()
	p.mu.Lock()
	files := p.open
	p.open, p.armed = queue{}, false
	p.mu.Unlock()

	filter, dirs := p.filter(), dirCheck{}
	for _, set := range files.accounts {
		for f := range set {
			if !filter.keep(f, dirs) {
				if !listable(f) {
					p.log.Warn("a changed file cannot be scanned because of its name", "path", f)
				}
				delete(set, f)
			}
		}
	}
	// All at once, so that small changes of several accounts share a round.
	p.mu.Lock()
	for account, set := range files.accounts {
		q := &p.quick
		if len(set) > bulkFrom {
			q = &p.bulk
		}
		for f := range set {
			q.add(account, f)
		}
	}
	p.mu.Unlock()
	signal(p.wakeQuick)
	signal(p.wakeBulk)
}

// addBulk queues files that are walked rather than reported by the kernel; it waits while the queues are half full.
func (p *pipeline) addBulk(ctx context.Context, items []item) error {
	for {
		p.mu.Lock()
		if p.open.bytes+p.quick.bytes+p.bulk.bytes < p.limit/2 {
			for _, it := range items {
				p.bulk.add(it.account, it.path)
			}
			p.mu.Unlock()
			signal(p.wakeBulk)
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
	wg.Go(func() {
		p.work(ctx, &p.quick, p.wakeQuick, checkRun{name: "quick", chunk: quickChunk, share: bulkFrom, workers: quickWorkers, timeout: quickTimeout, weight: 100, nice: 5})
	})
	wg.Go(func() {
		p.work(ctx, &p.bulk, p.wakeBulk, checkRun{name: "bulk", chunk: bulkChunk, share: bulkChunk, workers: bulkWorkers, timeout: bulkTimeout, weight: 20, nice: 19})
	})
	wg.Go(func() { p.send(ctx) })
	wg.Wait()
}

// checkRun are the settings of a queue's rounds.
type checkRun struct {
	name         string
	chunk, share int // files per round, and per account of a round
	workers      int
	timeout      time.Duration
	weight, nice int
}

func (p *pipeline) work(ctx context.Context, q *queue, wake chan struct{}, r checkRun) {
	for ctx.Err() == nil {
		p.mu.Lock()
		items := q.take(r.chunk, r.share)
		if len(items) > 0 {
			close(p.room)
			p.room = make(chan struct{})
		}
		p.mu.Unlock()
		if len(items) == 0 {
			select {
			case <-ctx.Done():
				return
			case <-wake:
			}
			continue
		}
		p.check(ctx, items, r)
	}
}

// check scans the files without leaving a record. A round that fails is split until the file that makes the engine fail
// is alone; the halves go through the bulk queue.
func (p *pipeline) check(ctx context.Context, items []item, r checkRun) {
	for ctx.Err() == nil && len(items) > 0 {
		work := filepath.Join(p.dir, r.name)
		out, err := p.scan(ctx, "check-", items, job{
			kind: "check", args: []string{"--hook-scan", "-co", overrides(r.workers), "-f"}, timeout: min(r.timeout, time.Minute+time.Duration(len(items))*time.Second/2),
			memory: checkMemory, weight: r.weight, nice: r.nice, private: []string{"tmp", "sess"}, work: work, offline: true, silent: true,
		})
		if ctx.Err() != nil {
			return
		}
		hit, ok := verdict(out)
		broken := false
		p.mu.Lock()
		p.stats.Rounds++
		p.stats.LastRound = p.now()
		if ok {
			p.stats.Checked += int64(len(items))
			p.failing, p.broken = 0, false
		} else {
			p.stats.LastFailed = p.now()
			if p.failing++; p.failing >= maxFailing {
				broken, p.broken = true, true
				p.failing = 0
				p.stats.Dropped += int64(len(items))
			} else if len(items) == 1 {
				p.stats.Failed++
			}
		}
		p.mu.Unlock()
		switch {
		case ok && hit:
			p.hits(items, hitPaths(work))
			return
		case ok:
			return
		case broken:
			p.log.Error("the scanner engine keeps failing; changed files are left to a catch-up scan", "err", err)
			p.lost("the scanner engine failed")
			pause(ctx, brokenWait)
			return
		case len(items) == 1:
			p.log.Warn("a changed file could not be scanned", "path", items[0].path, "err", err)
			return
		}
		p.log.Warn("a scan of changed files failed; trying again with fewer files", "files", len(items), "err", err)
		if r.name == "quick" {
			p.mu.Lock()
			for _, it := range items {
				p.bulk.add(it.account, it.path)
			}
			p.mu.Unlock()
			signal(p.wakeBulk)
			return
		}
		half := len(items) / 2
		p.check(ctx, items[:half], r)
		items = items[half:]
	}
}

// scan writes the list and runs the job on it.
func (p *pipeline) scan(ctx context.Context, prefix string, items []item, j job) ([]byte, error) {
	list := filepath.Join(p.dir, prefix+strings.ToLower(ulid.New(p.now()))+".list")
	var b strings.Builder
	for _, it := range items {
		b.WriteString(it.path)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(list, []byte(b.String()), 0o600); err != nil {
		return nil, err
	}
	defer os.Remove(list)
	j.args = append(j.args, list)
	j.readOnly = p.readOnly
	return p.launch.run(ctx, j)
}

// hits queues a report for the accounts that have hits: all their files of the round are scanned again, now on record.
func (p *pipeline) hits(items []item, paths []string) {
	hit, accounts := map[string]bool{}, map[string]bool{}
	for _, f := range paths {
		hit[f] = true
	}
	for _, it := range items {
		if hit[it.path] {
			accounts[it.account] = true
		}
	}
	p.mu.Lock()
	for _, it := range items {
		if len(accounts) == 0 || accounts[it.account] {
			p.found.add(it.account, it.path)
		}
	}
	p.stats.Hits += int64(max(1, len(paths)))
	reason := p.trim()
	p.mu.Unlock()
	if reason != "" {
		p.lost(reason)
	}
	signal(p.wakeSend)
}

// allowance limits the reports of an account.
type allowance struct {
	left  int
	since time.Time // when left was last raised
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

// takeFound returns the files to report now, or how long to wait for the next ones (0 = until something is found).
func (p *pipeline) takeFound() ([]item, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	for account, a := range p.reports {
		if a.refill(now); a.left == reportBurst {
			delete(p.reports, account)
		}
	}
	if wait := p.retryAt.Sub(now); wait > 0 {
		return nil, wait
	}
	var ready queue
	var wait time.Duration
	for account, set := range p.found.accounts {
		a := p.reports[account]
		if a == nil {
			a = &allowance{left: reportBurst, since: now}
			p.reports[account] = a
		}
		if a.left == 0 {
			if d := a.since.Add(reportEvery).Sub(now); wait == 0 || d < wait {
				wait = d
			}
			continue
		}
		if ready.files > 0 && ready.files+len(set) > reportChunk {
			continue
		}
		a.left--
		for f := range set {
			ready.add(account, f)
		}
	}
	for account := range ready.accounts {
		p.found.drop(account)
	}
	return ready.take(ready.files, ready.files), wait
}

// send files the scans with findings, one at a time.
func (p *pipeline) send(ctx context.Context) {
	for ctx.Err() == nil {
		items, wait := p.takeFound()
		if len(items) == 0 {
			var timer <-chan time.Time
			if wait > 0 {
				timer = time.After(wait)
			}
			select {
			case <-ctx.Done():
				return
			case <-p.wakeSend:
			case <-timer:
			}
			continue
		}
		p.report(ctx, items)
	}
}

func (p *pipeline) report(ctx context.Context, items []item) {
	filter, dirs := p.filter(), dirCheck{}
	kept := items[:0:0]
	for _, it := range items {
		if filter.keep(it.path, dirs) {
			kept = append(kept, it)
		}
	}
	if len(kept) == 0 {
		return // deleted or replaced meanwhile
	}
	_, err := p.scan(ctx, "found-", kept, job{
		kind: "report", args: []string{"-co", overrides(quickWorkers), "-f"}, timeout: reportTimeout,
		memory: checkMemory, weight: 100, nice: 5, private: []string{"tmp"}, work: filepath.Join(p.dir, "report"),
	})
	if ctx.Err() != nil {
		return
	}
	if err == nil {
		p.mu.Lock()
		p.tries, p.broken = 0, false
		p.mu.Unlock()
		p.log.Info("malware found in changed files", "files_scanned", len(kept))
		p.reported()
		return
	}
	p.log.Warn("could not file the scan of changed files with findings", "err", err)
	p.mu.Lock()
	p.stats.LastFailed = p.now()
	p.tries++
	giveUp := p.tries >= reportTries
	if giveUp {
		p.tries, p.broken = 0, true
	} else {
		for _, it := range kept {
			p.found.add(it.account, it.path)
		}
		p.retryAt = p.now().Add(reportRetry)
	}
	p.mu.Unlock()
	if giveUp {
		p.lost("a scan with findings failed")
	}
}

// isFailing reports whether the engine failed lately and has not worked since.
func (p *pipeline) isFailing() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.broken && p.now().Sub(p.stats.LastFailed) < failingFor
}

func (p *pipeline) snapshot() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.stats
	s.Waiting = p.open.files + p.quick.files + p.bulk.files + p.found.files
	return s
}
