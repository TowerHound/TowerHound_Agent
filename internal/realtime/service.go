// Package realtime finds changed files in the directories of sites within seconds and has the scanner engine check them.
//
// The kernel reports written and moved files (watcher.go), the pipeline collects them for a few seconds and checks them in
// small rounds that leave no record (pipeline.go). Only files with hits are scanned once more on record; that scan reaches
// the panel like every other one. What the kernel or the agent missed is made up for by a scan of the last day (catchup.go).
package realtime

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
)

// States of the protection.
const (
	StateOff         = "off"
	StateOn          = "on"
	StateLimited     = "limited"
	StateUnsupported = "unsupported"
	StateError       = "error"
)

// Reasons for a state other than on.
const (
	ReasonUserMode    = "user_mode"       // the agent runs without root
	ReasonKernel      = "kernel"          // the kernel cannot watch file systems
	ReasonSystemd     = "systemd_missing" // no systemd to limit the engine with
	ReasonPermission  = "not_permitted"   // the kernel refused (container, security module)
	ReasonFileSystem  = "file_system"     // the sites are on file systems that cannot be watched
	ReasonNoSites     = "no_sites"        // no directory with sites
	ReasonNoScanner   = "scanner_missing"
	ReasonScanFailing = "scan_failing"
	ReasonFailed      = "failed" // anything else, see the agent's log
)

// failingFor is how long the state stays "error" after a round failed and none succeeded.
const failingFor = 30 * time.Minute

// monitorEvery is how often the agent looks for the engine's own monitor.
const monitorEvery = time.Hour

// Options configure the service.
type Options struct {
	Dir    string // private directory for lists and state
	Engine scanner.Engine
	Log    *slog.Logger
	// Reported is called after a scan was filed that the panel should see soon.
	Reported func()
	// Changed is called once the protection watches.
	Changed func()

	// Tests replace these.
	kernel   kernel
	launch   launcher
	window   time.Duration
	layout   func(extra []string) layout
	mounts   func() ([]mount, error)
	monitor  func(engineDir string) bool
	allowAny bool // no size and owner limits
}

// Status is what the service reports.
type Status struct {
	State     string
	Reason    string
	Stats     Stats
	CatchUp   CatchUp
	Unwatched []Unwatched
	// DailySkipped: the engine's own monitor runs, so its daily scan does not.
	DailySkipped bool
}

// Service is one run of the protection.
type Service struct {
	opts  Options
	log   *slog.Logger
	pipe  *pipeline
	catch *catchUp
	watch *watcher

	mu        sync.Mutex
	state     string
	reason    string
	lay       layout
	extra     []string
	unwatched []Unwatched
	skipped   bool
	checkedAt time.Time // when the engine's monitor was looked for

	walkMu   sync.Mutex
	walks    []string
	walkSet  map[string]bool
	wakeWalk chan struct{}
}

// New prepares the service without starting anything.
func New(o Options) (*Service, error) {
	if o.kernel == nil {
		o.kernel = linuxKernel{}
	}
	if o.layout == nil {
		o.layout = readLayout
	}
	if o.mounts == nil {
		o.mounts = readMounts
	}
	if o.monitor == nil {
		o.monitor = engineMonitorRuns
	}
	if o.Reported == nil {
		o.Reported = func() {}
	}
	if o.Changed == nil {
		o.Changed = func() {}
	}
	if o.launch == nil {
		l, err := newSystemdLauncher(o.Engine)
		if err != nil {
			return nil, err
		}
		o.launch = l
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, err
	}
	s := &Service{opts: o, log: o.Log, state: StateOff, walkSet: map[string]bool{}, wakeWalk: make(chan struct{}, 1)}
	s.pipe = newPipeline(o.Dir, o.launch, o.Log)
	if o.window > 0 {
		s.pipe.window = o.window
	}
	s.pipe.filter = func() fileFilter {
		f := readFileFilter(o.Engine.Dir)
		f.any = o.allowAny
		return f
	}
	s.pipe.reported = o.Reported
	s.pipe.lost = s.lost
	s.catch = newCatchUp(filepath.Join(o.Dir, "catch-up.json"), o.launch, o.Log)
	s.catch.roots = func() []string { return s.layout().scanRoots() }
	s.catch.finished = o.Reported
	return s, nil
}

// Support tells what this server can do without starting anything: StateOn's full mode ("full"), "limited" or
// StateUnsupported with the reason.
func Support() (support, reason string) {
	if _, err := newSystemdLauncher(scanner.Engine{}); err != nil {
		return Classify(err)
	}
	w, err := openWatcher(linuxKernel{}, nil, nil)
	if err != nil {
		return Classify(err)
	}
	defer w.group.Close()
	if err := w.k.Mark(w.group, w.full, "/"); errors.Is(err, errUnsupportedMode) {
		return Classify(errNoMode)
	} else if errors.Is(err, syscall.EPERM) {
		return Classify(err)
	}
	return w.mode(), ""
}

// Classify turns an error of New or Run into a state and a reason.
func Classify(err error) (state, reason string) {
	switch {
	case errors.Is(err, errNoSystemd):
		return StateUnsupported, ReasonSystemd
	case errors.Is(err, errNoMode):
		return StateUnsupported, ReasonKernel
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		return StateUnsupported, ReasonPermission
	case errors.Is(err, errNoLocalFS), errors.Is(err, syscall.ENODEV), errors.Is(err, syscall.EOPNOTSUPP), errors.Is(err, syscall.EXDEV):
		return StateUnsupported, ReasonFileSystem
	}
	return StateError, ReasonFailed
}

// file, tree, held and lost implement sink.
func (s *Service) file(account, p string) { s.pipe.add(account, p) }
func (s *Service) held()                  { s.pipe.touch() }
func (s *Service) lost(reason string)     { s.catch.request(reason, 1) }

func (s *Service) tree(p string) {
	s.walkMu.Lock()
	known, full := s.walkSet[p], len(s.walks) >= maxWalks
	if !known && !full {
		s.walkSet[p] = true
		s.walks = append(s.walks, p)
	}
	s.walkMu.Unlock()
	if !known && full {
		s.lost("too many moved directories")
		return
	}
	signal(s.wakeWalk)
}

func (s *Service) walkLoop(ctx context.Context) {
	for ctx.Err() == nil {
		s.walkMu.Lock()
		next := ""
		if len(s.walks) > 0 {
			next, s.walks = s.walks[0], s.walks[1:]
			delete(s.walkSet, next) // moved again from now on: read again
		}
		s.walkMu.Unlock()
		if next == "" {
			select {
			case <-ctx.Done():
			case <-s.wakeWalk:
			}
			continue
		}
		s.walk(ctx, next)
	}
}

func (s *Service) layout() layout {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lay
}

// Run watches until the context ends, or returns why it cannot.
func (s *Service) Run(ctx context.Context, extraRoots []string) error {
	s.clean()
	w, err := openWatcher(s.opts.kernel, s, s.log)
	if err != nil {
		return err
	}
	defer w.group.Close()
	s.mu.Lock()
	s.watch, s.extra = w, extraRoots
	s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return err
	}
	if !w.full {
		s.pipe.release = w.release
	}
	s.log.Info("real-time protection started", "mode", w.mode(), "roots", s.layout().scanRoots())
	s.catch.request("the agent was not watching before", 1)
	s.opts.Changed()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.pipe.readOnly = nil
	for _, r := range s.layout().scanRoots() {
		s.pipe.readOnly = append(s.pipe.readOnly, strings.TrimSuffix(r, "/"))
	}
	var wg sync.WaitGroup
	wg.Go(func() { s.pipe.run(ctx) })
	wg.Go(func() { s.catch.run(ctx) })
	wg.Go(func() { s.walkLoop(ctx) })
	err = w.run(ctx)
	cancel()
	wg.Wait()
	s.log.Info("real-time protection stopped")
	return err
}

// clean removes what an earlier run left behind.
func (s *Service) clean() {
	entries, _ := os.ReadDir(s.opts.Dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".list") || e.IsDir() {
			_ = os.RemoveAll(filepath.Join(s.opts.Dir, e.Name()))
		}
	}
}

// Refresh looks for new directories and file systems; the agent calls it with every heartbeat.
func (s *Service) Refresh(extraRoots []string) {
	s.mu.Lock()
	s.extra = extraRoots
	started := s.watch != nil && s.state != StateOff
	s.mu.Unlock()
	if !started {
		return
	}
	if err := s.refresh(); err != nil {
		s.log.Warn("the directories with sites cannot be watched at the moment", "err", err)
	}
	// Without the daily scan of the engine nothing would cover the files these rounds missed.
	if s.dailySkipped() {
		if c := s.catch.state(); !c.Needed && s.catch.now().Sub(time.Unix(c.Started, 0)) >= dailyEvery {
			s.catch.request("the daily scan of the engine is off while its own monitor runs", 2)
		}
	}
}

func (s *Service) refresh() error {
	s.mu.Lock()
	w, extra := s.watch, s.extra
	s.mu.Unlock()
	l := s.opts.layout(extra)
	mounts, err := s.opts.mounts()
	if err != nil {
		return err
	}
	not, err := w.refresh(l, mounts)
	state, reason := StateOn, ""
	switch {
	case err != nil:
		state, reason = Classify(err)
	case len(l.bases) == 0:
		state, reason = StateUnsupported, ReasonNoSites
	case !w.full:
		state = StateLimited
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range not {
		if !slices.Contains(s.unwatched, u) {
			s.log.Warn("a directory with sites cannot be watched", "path", u.Path, "reason", u.Reason)
		}
	}
	s.lay, s.unwatched, s.state, s.reason = l, not, state, reason
	return err
}

func (s *Service) dailySkipped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now := time.Now(); now.Sub(s.checkedAt) >= monitorEvery {
		s.checkedAt = now
		s.skipped = s.opts.monitor(s.opts.Engine.Dir)
	}
	return s.skipped
}

// Status returns the current state.
func (s *Service) Status() Status {
	s.mu.Lock()
	st := Status{State: s.state, Reason: s.reason, Unwatched: slices.Clone(s.unwatched), DailySkipped: s.skipped}
	s.mu.Unlock()
	st.Stats, st.CatchUp = s.pipe.snapshot(), s.catch.state()
	if (st.State == StateOn || st.State == StateLimited) && s.pipe.isFailing() {
		st.State, st.Reason = StateError, ReasonScanFailing
	}
	return st
}

func itoa(n int) string { return strconv.Itoa(n) }
