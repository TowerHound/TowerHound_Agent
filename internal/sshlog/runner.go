package sshlog

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// Reading intervals and limits (protocol §20.3).
const (
	PollEvery     = time.Minute
	fail2banEvery = 10 * time.Minute
	fileBudget    = 32 << 20  // bytes read per poll
	maxBehind     = 256 << 20 // a file further behind is skipped to its end
)

// Where the records come from.
const (
	SourceJournal = "journal"
	SourceFile    = "file"
)

// States of the section.
const (
	StateOK         = "ok"
	StateUnreadable = "unreadable" // the agent may not read the records (it runs without root)
	StateMissing    = "missing"    // neither a journal nor an authentication log
	StatePolicy     = "policy"     // switched off in policy.toml
)

// Section is the ssh section of a metrics sample (protocol §20.2): the failed logins since the previous one.
type Section struct {
	PeriodSeconds int64     `json:"period_seconds"`
	State         string    `json:"state"`
	Source        string    `json:"source,omitempty"`
	Attempts      int64     `json:"attempts"`
	Sources       int       `json:"sources"` // different addresses
	TopSources    []Source  `json:"top_sources"`
	Truncated     bool      `json:"truncated"` // not every address or line is in this section
	Fail2ban      *Fail2ban `json:"fail2ban"`  // null = not looked at
}

// SwitchedOff is the section sent while policy.toml has [ssh] enabled = false: it says so and nothing else.
func SwitchedOff(period int64) *Section {
	return &Section{PeriodSeconds: period, State: StatePolicy, TopSources: []Source{}}
}

// journalPosition is a cursor or, before the first entry, a time.
type journalPosition struct {
	Cursor string `json:"cursor,omitempty"`
	Since  int64  `json:"since,omitempty"`
}

// saved is the positions file.
type saved struct {
	Source  string              `json:"source"`
	At      int64               `json:"at"` // when the source was last read
	Journal journalPosition     `json:"journal"`
	File    *accesslog.Position `json:"file,omitempty"`
}

// Runner reads the login records and counts failed logins. Poll and Flush may run on different goroutines. The first
// time it runs it starts at the present: the past is not sent.
type Runner struct {
	Host      Host
	StatePath string
	Log       *slog.Logger
	Now       func() time.Time // nil = time.Now

	mu        sync.Mutex
	started   bool
	pos       saved
	state     string
	count     *counter
	file      *accesslog.Follower
	truncated bool
	f2b       *Fail2ban
	f2bAt     time.Time
}

// NewRunner returns a runner that continues at the stored position.
func NewRunner(h Host, statePath string, log *slog.Logger) *Runner {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Runner{Host: h, StatePath: statePath, Log: log, count: newCounter()}
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) load(now time.Time) {
	r.started = true
	b, err := os.ReadFile(r.StatePath)
	if err == nil {
		err = json.Unmarshal(b, &r.pos)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		r.Log.Warn("the SSH login positions are unreadable; reading starts now", "err", err)
	}
	if err != nil || r.pos.At < now.Add(-maxAge).Unix() || r.pos.At > now.Unix() {
		r.pos = saved{At: now.Unix()}
	}
}

// Poll reads what was logged since the last call.
func (r *Runner) Poll(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if !r.started {
		r.load(now)
	}
	if r.f2b == nil || now.Sub(r.f2bAt) >= fail2banEvery {
		f := r.Host.fail2ban(ctx)
		r.f2b, r.f2bAt = &f, now
	}
	source, file, state := r.Host.find()
	if source == SourceJournal {
		if err := r.pollJournal(ctx, now); err != nil {
			if ctx.Err() != nil {
				return
			}
			r.Log.Warn("cannot read the journal for SSH logins", "err", err)
			// Without a usable journalctl the authentication log is the next best source.
			source, file, state = r.Host.findFile(false)
			if source == "" {
				state = StateUnreadable
			}
		}
	}
	if source == SourceFile {
		if err := r.pollFile(file, now); err != nil {
			r.Log.Warn("cannot read the authentication log", "path", file, "err", err)
			source, state = "", StateUnreadable
		}
	}
	if source != "" {
		r.pos.Source, r.pos.At = source, now.Unix()
	}
	if state != r.state {
		r.Log.Info("failed SSH logins", "state", state, "source", source)
		r.state = state
	}
}

func (r *Runner) add(line string, now time.Time) {
	if e, ok := parseLine(line, now); ok {
		r.count.add(e, now)
	}
}

func (r *Runner) pollJournal(ctx context.Context, now time.Time) error {
	if r.pos.Source != SourceJournal || (r.pos.Journal == journalPosition{}) {
		r.pos.Journal = journalPosition{Since: r.pos.At} // from where the other source stopped, or from now
	}
	read := func() (bool, error) {
		next, truncated, err := r.Host.readJournal(ctx, r.pos.Journal, func(line string) { r.add(line, now) })
		r.pos.Journal = next
		return truncated, err
	}
	truncated, err := read()
	if err != nil && r.pos.Journal.Cursor != "" && ctx.Err() == nil {
		r.pos.Journal = journalPosition{Since: r.pos.At} // the entry is gone: go on by time
		truncated, err = read()
	}
	if err != nil {
		return err
	}
	r.truncated = r.truncated || truncated
	r.closeFile()
	r.pos.File = nil
	return nil
}

func (r *Runner) pollFile(path string, now time.Time) error {
	if r.file == nil || r.file.Path != path {
		r.closeFile()
		var pos *accesslog.Position
		if r.pos.Source == SourceFile {
			pos = r.pos.File
		}
		r.file = accesslog.NewFollower(path, pos)
	}
	st, err := r.file.Read(fileBudget, maxBehind, func(line []byte) { r.add(string(line), now) })
	if st.Skipped > 0 {
		r.truncated = true
	}
	if err != nil {
		return err
	}
	pos := r.file.Pos
	r.pos.File, r.pos.Journal = &pos, journalPosition{}
	return nil
}

func (r *Runner) closeFile() {
	if r.file != nil {
		r.file.Close()
		r.file = nil
	}
}

// Flush returns the section since the previous Flush: nil before the first Poll, and while a long read is going on (the
// caller samples other metrics at the same moment; the counts go out with the next section). The position is stored
// here, not while reading: what was read but not handed over yet is read again after a restart.
func (r *Runner) Flush(period int64) *Section {
	if !r.mu.TryLock() {
		return nil
	}
	defer r.mu.Unlock()
	if r.state == "" {
		return nil
	}
	s := &Section{PeriodSeconds: period, State: r.state, Fail2ban: r.f2b}
	if r.state == StateOK {
		s.Source = r.pos.Source
	}
	s.Attempts, s.Sources, s.TopSources, s.Truncated = r.count.flush(r.now())
	s.Truncated = s.Truncated || r.truncated
	r.truncated = false
	b, err := json.Marshal(r.pos)
	if err == nil {
		err = fsutil.WriteFileAtomic(r.StatePath, b, 0o600)
	}
	if err != nil {
		r.Log.Warn("cannot store the SSH login positions", "err", err)
	}
	return s
}

// Close releases the open file.
func (r *Runner) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closeFile()
}
