package realtime

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

const (
	// catchUpEvery is the least time between two catch-up scans; requests in between are combined.
	catchUpEvery = time.Hour
	maxCatchUp   = 1000 // accounts to remember; with more, all are scanned
	dailyEvery   = 24 * time.Hour
)

// CatchUp is the state of the scans that make up for missed changes: everything changed in the last day or two.
type CatchUp struct {
	Needed   bool   `json:"needed"` // requested and not finished
	Reason   string `json:"reason,omitempty"`
	Days     int    `json:"days,omitempty"`
	Started  int64  `json:"started_at,omitempty"`
	Finished int64  `json:"finished_at,omitempty"`
	Failed   bool   `json:"failed,omitempty"` // the last one could not be completed
}

// catchUp runs the scans. Its state is kept on disk, so a scan that was due when the agent stopped is not forgotten.
type catchUp struct {
	file string
	log  *slog.Logger
	// sweep queues what changed in the last days in these accounts, or in all of them, and returns those it did not get
	// through.
	sweep    func(ctx context.Context, days int, all bool, accounts []string) []string
	finished func()
	now      func() time.Time
	every    time.Duration

	mu sync.Mutex
	st CatchUp
	// Accounts the next scan is for. This is not kept on disk: a starting agent asks for all of them anyway.
	all      bool
	accounts []string
	wake     chan struct{}
}

func newCatchUp(file string, log *slog.Logger) *catchUp {
	c := &catchUp{file: file, log: log, now: time.Now, every: catchUpEvery, wake: make(chan struct{}, 1),
		sweep: func(context.Context, int, bool, []string) []string { return nil }, finished: func() {}}
	if b, err := os.ReadFile(file); err == nil {
		_ = json.Unmarshal(b, &c.st)
		c.all = c.st.Needed
	}
	return c
}

// request asks for a scan of the files changed in the last days, in one account or with "" in all of them.
func (c *catchUp) request(reason, account string, days int) {
	c.mu.Lock()
	news := !c.st.Needed || c.st.Reason != reason // otherwise this would be logged with every overflow
	switch {
	case account == "" || len(c.accounts) >= maxCatchUp:
		c.all, c.accounts = true, nil
	case !c.all && !slices.Contains(c.accounts, account):
		c.accounts = append(c.accounts, account)
	}
	c.st.Needed, c.st.Reason, c.st.Days = true, reason, max(days, c.st.Days)
	if news {
		c.save()
	}
	c.mu.Unlock()
	if news {
		c.log.Info("a catch-up scan is needed", "reason", reason, "account", account)
	}
	signal(c.wake)
}

// save writes the state; the caller holds mu.
func (c *catchUp) save() {
	b, _ := json.Marshal(c.st)
	if err := fsutil.WriteFileAtomic(c.file, b, 0o600); err != nil {
		c.log.Warn("could not save the state of the catch-up scans", "err", err)
	}
}

func (c *catchUp) state() CatchUp {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st
}

func (c *catchUp) run(ctx context.Context) {
	for ctx.Err() == nil {
		c.mu.Lock()
		st := c.st
		c.mu.Unlock()
		if !st.Needed {
			select {
			case <-ctx.Done():
			case <-c.wake:
			}
			continue
		}
		wait := time.Unix(st.Started, 0).Add(c.every).Sub(c.now())
		if wait > c.every {
			wait = 0 // the clock was set back
		}
		if wait > 0 {
			pause(ctx, wait)
			continue
		}
		c.mu.Lock()
		c.st.Started = c.now().Unix()
		c.save()
		all, accounts := c.all, c.accounts
		c.all, c.accounts = false, nil
		c.mu.Unlock()
		days := max(st.Days, 1)
		c.log.Info("catch-up scan started", "days", days, "all_accounts", all)
		failed := c.sweep(ctx, days, all, accounts)
		if ctx.Err() != nil {
			return // still needed: it starts over with the agent
		}
		c.mu.Lock()
		if c.st.Failed = len(failed) > 0; !c.st.Failed {
			c.st.Finished = c.now().Unix()
		}
		if !c.all {
			c.accounts = append(c.accounts, failed...)
		}
		if !c.all && len(c.accounts) == 0 { // nothing was missed meanwhile
			c.st.Needed, c.st.Reason, c.st.Days = false, "", 0
		}
		c.save()
		c.mu.Unlock()
		c.finished()
	}
}

// sweep queues the files changed in the last days, account by account. The rounds check them like files that were just
// written. An account that cannot be read as a whole does not hold up the others; it is returned and tried again.
func (s *Service) sweep(ctx context.Context, days int, all bool, accounts []string) []string {
	if all {
		accounts = s.layout().accountsIn("")
	}
	since := s.catch.now().Add(-time.Duration(days) * 24 * time.Hour)
	slots := make(chan struct{}, sweepers)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failed []string
	check := func(account string, err error) {
		if err != nil && ctx.Err() == nil {
			s.log.Warn("the catch-up scan of an account is incomplete", "account", account, "err", err)
			mu.Lock()
			failed = append(failed, account)
			mu.Unlock()
		}
	}
	for _, account := range accounts {
		if !take(ctx, slots) {
			break
		}
		wg.Go(func() {
			defer func() { <-slots }()
			dir, _ := splitAccount(account)
			parts, err := s.walks.parts(ctx, dir, account, since)
			check(dir, err)
			if len(parts) == 1 {
				check(parts[0].account, s.walks.walk(ctx, parts[0], since))
				return
			}
			for _, pt := range parts { // one for each customer in a shared directory
				wg.Go(func() {
					if take(ctx, slots) {
						defer func() { <-slots }()
						check(pt.account, s.walks.walk(ctx, pt, since))
					}
				})
			}
		})
	}
	wg.Wait()
	return failed
}

// scanRoots returns the outermost directories with sites, with a trailing slash.
func (l layout) scanRoots() []string {
	var out []string
	for _, b := range l.bases {
		if !slices.ContainsFunc(l.bases, func(o base) bool { return o.path != b.path && strings.HasPrefix(b.path, o.path+"/") }) {
			out = append(out, b.path+"/")
		}
	}
	slices.Sort(out)
	return out
}

// engineMonitorRuns reports whether the engine's own file monitor is running. The daily scan of the engine is skipped
// while it does.
func engineMonitorRuns(engineDir string) bool {
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	needle := filepath.Base(filepath.Clean(engineDir))
	for _, d := range dirs {
		if _, err := strconv.Atoi(d.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + d.Name() + "/cmdline")
		if err != nil {
			continue
		}
		if cmd := string(b); strings.Contains(cmd, "inotifywait") && strings.Contains(cmd, needle) {
			return true
		}
	}
	return false
}
