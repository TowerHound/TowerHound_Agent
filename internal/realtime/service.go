// Package realtime finds changed files in the directories of sites within seconds and has the scanner engine check them.
//
// The kernel reports written and moved files (watcher.go, without root inotify.go), the pipeline collects them for a few seconds and checks them in
// small rounds that leave no record (pipeline.go). Only files with hits are scanned once more on record; that scan reaches
// the panel like every other one. What the kernel or the agent missed is made up for by a scan of the last day (catchup.go).
package realtime

import (
	"context"
	"errors"
	"fmt"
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
	ReasonKernel      = "kernel"          // the kernel cannot watch file systems
	ReasonSystemd     = "systemd_missing" // no systemd to limit the engine with
	ReasonPermission  = "not_permitted"   // the kernel refused (container, security module)
	ReasonFileSystem  = "file_system"     // the sites are on file systems that cannot be watched
	ReasonNoSites     = "no_sites"        // no directory with sites
	ReasonWatchLimit  = "watch_limit"     // without root: the kernel does not let the user watch all directories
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
	// Home is set without root: the home directory of the user, the only one with sites besides the extra roots. Every
	// directory in it is watched on its own, and the engine runs as a child of the agent.
	Home string
	// Own are directories of the agent that are not watched, wherever sites are looked for. The copies it makes for the
	// engine would otherwise be changed files again.
	Own []string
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
	recorded func(ctx context.Context, list string) (map[string]bool, error)
	allowAny bool // no size limits
	watches  int  // limit of watched directories without root
}

// Status is what the service reports.
type Status struct {
	State     string
	Reason    string
	Stats     Stats
	CatchUp   CatchUp
	Unwatched []Unwatched
	// Folders is set without root.
	Folders *Folders
	// DailySkipped: the engine's own monitor runs, so its daily scan does not.
	DailySkipped bool
	// Unrecorded are files with malware that no scan shows: the engine cannot record their name, or they changed before
	// they were recorded.
	Unrecorded []string
}

// Folders counts the directories watched one by one.
type Folders struct {
	Watched int
	Limit   int // the agent watches no more than this
	LeftOut int // not watched because of the limit of the kernel or this one, not counting those below them
}

// source finds changed files and passes them to the service: watcher, or treeWatcher without root.
type source interface {
	// refresh watches the directories with sites there are now. It returns those that cannot be watched, and an error when
	// nothing can.
	refresh(l layout, mounts []mount) ([]Unwatched, error)
	// run reads events until the context ends, or returns why it cannot.
	run(ctx context.Context) error
	mode() string
	close()
}

// Service is one run of the protection.
type Service struct {
	opts  Options
	log   *slog.Logger
	pipe  *pipeline
	catch *catchUp
	src   source
	watch *watcher // src with root

	mu        sync.Mutex
	state     string
	reason    string
	lay       layout
	extra     []string
	unwatched []Unwatched
	skipped   bool
	checkedAt time.Time // when the engine's monitor was looked for

	walks *walks
	ctx   context.Context // of Run
	wg    sync.WaitGroup
}

// New prepares the service without starting anything.
func New(o Options) (*Service, error) {
	if o.kernel == nil {
		o.kernel = linuxKernel{}
	}
	if o.layout == nil {
		o.layout = func(extra []string) layout { return readLayout(o.Own, extra) }
		if o.Home != "" {
			o.layout = func(extra []string) layout { return userLayout(o.Home, o.Own, extra) }
		}
	}
	if o.mounts == nil {
		o.mounts = readMounts
	}
	if o.monitor == nil && o.Home != "" {
		o.monitor = func(string) bool { return false } // the daily scan of a user's engine does not look for it
	}
	if o.monitor == nil {
		o.monitor = engineMonitorRuns
	}
	if o.recorded == nil {
		o.recorded = func(ctx context.Context, list string) (map[string]bool, error) {
			return recordedFiles(ctx, o.Engine, list)
		}
	}
	if o.Reported == nil {
		o.Reported = func() {}
	}
	if o.Changed == nil {
		o.Changed = func() {}
	}
	if o.launch == nil && o.Home != "" {
		o.launch = newProcessLauncher(o.Engine, o.Home)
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
	s := &Service{opts: o, log: o.Log, state: StateOff}
	s.walks = newWalks(s)
	s.pipe = newPipeline(o.Dir, o.launch, o.Log)
	if o.window > 0 {
		s.pipe.window = o.window
	}
	if o.Home != "" {
		s.pipe.smallRounds()
	}
	s.pipe.filter = func() fileFilter {
		f := readFileFilter(o.Engine.Dir)
		f.any = o.allowAny
		return f
	}
	s.pipe.users = func() users { return s.layout().users }
	s.pipe.reported = o.Reported
	s.pipe.recorded = o.recorded
	s.pipe.lost = func(reason, account string) { s.catch.request(reason, customer(account), 1) }
	s.catch = newCatchUp(filepath.Join(o.Dir, "catch-up.json"), o.Log)
	s.catch.sweep = s.sweep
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

// UserSupport is Support without root.
func UserSupport(home string) (support, reason string) {
	w, err := openTreeWatcher(nil)
	if err == nil {
		w.close()
		err = readable(home)
	}
	if err != nil {
		if state, reason := Classify(err); state == StateUnsupported {
			return state, reason
		}
	}
	return ModeFull, "" // anything else may pass; the service tells
}

// readable checks that files can be opened in the way the rounds do it. Otherwise all of them would count as gone.
func readable(dir string) error {
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	f, _, err := openReal(dir, syscall.S_IFDIR)
	if err != nil {
		return fmt.Errorf("opening %s: %w", dir, err)
	}
	return f.Close()
}

// Classify turns an error of New or Run into a state and a reason.
func Classify(err error) (state, reason string) {
	switch {
	case errors.Is(err, errWatchLimit):
		return StateError, ReasonWatchLimit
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
func (s *Service) file(pl place, p string) { s.pipe.add(s.layout().accountOf(pl, p), p) }
func (s *Service) held()                   { s.pipe.touch() }
func (s *Service) lost(reason string)      { s.catch.request(reason, "", 1) }

func (s *Service) tree(p string) {
	if !s.walks.add(s.ctx, &s.wg, p) {
		l := s.layout()
		s.pipe.lost("too many moved directories", l.accountOfDir(l.dir(p), p))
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
	w, err := s.open()
	if err != nil {
		return err
	}
	defer w.close()
	s.mu.Lock()
	s.src, s.extra = w, extraRoots
	s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return err
	}
	if w.mode() == ModeLimited {
		s.pipe.release = s.watch.release
	}
	s.log.Info("real-time protection started", "mode", w.mode(), "roots", s.layout().scanRoots())
	s.catch.request("the agent was not watching before", "", 1)
	s.opts.Changed()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.ctx = ctx
	s.pipe.readOnly = nil
	for _, r := range s.layout().scanRoots() {
		s.pipe.readOnly = append(s.pipe.readOnly, strings.TrimSuffix(r, "/"))
	}
	s.wg.Go(func() { s.pipe.run(ctx) })
	s.wg.Go(func() { s.catch.run(ctx) })
	err = w.run(ctx)
	cancel()
	s.wg.Wait()
	s.log.Info("real-time protection stopped")
	return err
}

func (s *Service) open() (source, error) {
	if s.opts.Home == "" {
		w, err := openWatcher(s.opts.kernel, s, s.log)
		if err != nil {
			return nil, err
		}
		s.watch = w
		return w, nil
	}
	if err := readable(s.opts.Home); err != nil {
		return nil, err
	}
	w, err := openTreeWatcher(s)
	if err != nil {
		return nil, err
	}
	if s.opts.watches > 0 {
		w.limit = s.opts.watches
	}
	return w, nil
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
	started := s.src != nil && s.state != StateOff
	s.mu.Unlock()
	if !started {
		return
	}
	if err := s.refresh(); err != nil {
		s.log.Warn("the directories with sites cannot be watched at the moment", "err", err)
	}
	s.pipe.retryDenied()
	// Without the daily scan of the engine nothing would cover the files these rounds missed.
	if s.dailySkipped() {
		if c := s.catch.state(); !c.Needed && s.catch.now().Sub(time.Unix(c.Started, 0)) >= dailyEvery {
			s.catch.request("the daily scan of the engine is off while its own monitor runs", "", 2)
		}
	}
}

func (s *Service) refresh() error {
	s.mu.Lock()
	w, extra := s.src, s.extra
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
	case w.mode() == ModeLimited:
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
	src := s.src
	s.mu.Unlock()
	if w, ok := src.(*treeWatcher); ok {
		f := w.folders()
		st.Folders = &f
		if st.State == StateOn && f.LeftOut > 0 {
			st.State, st.Reason = StateError, ReasonWatchLimit
		}
	}
	st.Stats, st.CatchUp = s.pipe.snapshot(), s.catch.state()
	st.Unrecorded = s.pipe.unrecorded()
	if (st.State == StateOn || st.State == StateLimited || st.Reason == ReasonWatchLimit) && (s.pipe.isFailing() || st.CatchUp.Failed) {
		st.State, st.Reason = StateError, ReasonScanFailing
	}
	return st
}

func itoa(n int) string { return strconv.Itoa(n) }
