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
	catchUpEvery   = time.Hour
	catchUpTimeout = 12 * time.Hour
	dailyEvery     = 24 * time.Hour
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
	file     string
	launch   launcher
	log      *slog.Logger
	roots    func() []string
	finished func()
	now      func() time.Time
	every    time.Duration

	mu   sync.Mutex
	st   CatchUp
	seq  int // requests so far
	wake chan struct{}
}

func newCatchUp(file string, l launcher, log *slog.Logger) *catchUp {
	c := &catchUp{file: file, launch: l, log: log, now: time.Now, every: catchUpEvery, wake: make(chan struct{}, 1),
		roots: func() []string { return nil }, finished: func() {}}
	if b, err := os.ReadFile(file); err == nil {
		_ = json.Unmarshal(b, &c.st)
	}
	return c
}

// request asks for a scan of the files changed in the last days.
func (c *catchUp) request(reason string, days int) {
	c.mu.Lock()
	news := !c.st.Needed || c.st.Reason != reason // otherwise this would be logged with every overflow
	c.seq++
	c.st.Needed, c.st.Reason, c.st.Days = true, reason, max(days, c.st.Days)
	if news {
		c.save()
	}
	c.mu.Unlock()
	if news {
		c.log.Info("a catch-up scan is needed", "reason", reason)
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
		st, seq := c.st, c.seq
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
		c.mu.Unlock()
		ok := c.scan(ctx, max(st.Days, 1))
		if ctx.Err() != nil {
			return // still needed: it starts over with the agent
		}
		c.mu.Lock()
		c.st.Failed = !ok
		if ok {
			c.st.Finished = c.now().Unix()
		}
		if ok && c.seq == seq { // nothing was missed meanwhile
			c.st.Needed, c.st.Reason, c.st.Days = false, "", 0
		}
		c.save()
		c.mu.Unlock()
		c.finished()
	}
}

// scan runs one scan per directory with sites, like the daily scan of the engine and with its settings.
func (c *catchUp) scan(ctx context.Context, days int) bool {
	ok := true
	for _, root := range c.roots() {
		if ctx.Err() != nil {
			return false
		}
		c.log.Info("catch-up scan started", "path", root, "days", days)
		if _, err := c.launch.run(ctx, job{kind: "catch-up", args: []string{"-r", root, strconv.Itoa(days)}, timeout: catchUpTimeout, weight: 50, nice: 10, leave: true}); err != nil {
			c.log.Warn("catch-up scan failed", "path", root, "err", err)
			ok = false
		}
	}
	return ok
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
