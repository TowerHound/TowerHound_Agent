package accesslog

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path"
	"sort"
	"sync"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// Runner defaults (protocol §16.5).
const (
	PollEvery       = 10 * time.Second
	DiscoverEvery   = 10 * time.Minute
	PollBudget      = 8 << 20   // bytes read per poll over all logs: ≈ 0.8 MB/s, about 4000 lines/s (the CPU cap)
	MaxBehind       = 256 << 20 // a log further behind than this is skipped to its end
	detectLines     = 20        // lines collected before a format is chosen
	maxPendingLines = 200
)

// Runner follows every access log of the host and sums them into an Aggregator. Poll and Flush may run on
// different goroutines.
type Runner struct {
	Disc      *Discoverer
	StatePath string // positions file
	Log       *slog.Logger

	mu        sync.Mutex
	agg       *Aggregator
	ownAgent  string // see IgnoreAgent
	ownMade   func(domain string, e *Entry, visitor netip.Addr) bool
	exclude   []string
	logs      map[string]*logState
	discAt    time.Time
	afterRead func()
	posDirty  bool
}

type logState struct {
	src       LogSource
	fol       *Follower
	parser    *Parser
	state     string
	pending   [][]byte // lines read before the format is known
	tries     int      // detection attempts that found no format
	malformed int64
	oversized int64
	skipped   int64
}

// NewRunner returns a runner. Stored positions are loaded so a restart continues where it stopped.
func NewRunner(d *Discoverer, statePath string, log *slog.Logger) *Runner {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Runner{Disc: d, StatePath: statePath, Log: log, agg: NewAggregator(nil), logs: map[string]*logState{}}
}

// Configure sets the local restriction: excluded site patterns (path.Match) and trusted proxies.
func (r *Runner) Configure(exclude, trustedProxies []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.exclude = exclude
	r.agg.Proxies = NewProxies(nil, trustedProxies)
}

// OnRequest sets the function called for every request with a known visitor address (nil = none).
func (r *Runner) OnRequest(fn func(*Request)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.agg.OnRequest = fn
}

// AfterRead sets the function called at the end of every Poll, before the positions are written: on a slow disk that
// takes seconds. It must not call the Runner.
func (r *Runner) AfterRead(fn func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.afterRead = fn
}

// IgnoreAgent leaves out the agent's own checks of the sites: the requests with exactly this User-Agent ("" = none) that
// made confirms. The name alone proves nothing, everybody who can read a site's log can use it. visitor is invalid when
// it is not known.
func (r *Runner) IgnoreAgent(userAgent string, made func(domain string, e *Entry, visitor netip.Addr) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ownAgent, r.ownMade = userAgent, made
}

func (r *Runner) excluded(domain string) bool {
	for _, p := range r.exclude {
		if ok, _ := path.Match(p, domain); ok {
			return true
		}
	}
	return false
}

// savedLog is a log's entry in the positions file: where it stopped and the format detected for it, so a restart
// needs no new detection.
type savedLog struct {
	Position
	Format string `json:"format,omitempty"`
}

func formatByName(name string) *Format {
	for _, f := range append(KnownFormats(), NginxDefault()) {
		if f.Name == name {
			return f
		}
	}
	return nil
}

func (r *Runner) loadPositions() map[string]savedLog {
	out := map[string]savedLog{}
	if r.StatePath == "" {
		return out
	}
	b, err := os.ReadFile(r.StatePath)
	if err != nil {
		return out
	}
	if err := json.Unmarshal(b, &out); err != nil {
		r.Log.Warn("access log positions are unreadable; logs are read from their end", "err", err)
		return map[string]savedLog{}
	}
	return out
}

// SavePositions stores where each log stopped.
func (r *Runner) SavePositions() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.savePositions()
}

func (r *Runner) savePositions() {
	if r.StatePath == "" || !r.posDirty {
		return
	}
	pos := make(map[string]savedLog, len(r.logs))
	for p, l := range r.logs {
		if l.fol.started {
			sl := savedLog{Position: l.fol.Pos}
			if l.parser != nil && l.src.Format == nil {
				sl.Format = l.parser.Format().Name
			}
			pos[p] = sl
		}
	}
	b, _ := json.Marshal(pos)
	if err := fsutil.WriteFileAtomic(r.StatePath, b, 0o600); err != nil {
		r.Log.Warn("cannot store access log positions", "err", err)
		return
	}
	r.posDirty = false
}

func (r *Runner) discover(ctx context.Context) {
	found := r.Disc.Discover(ctx)
	var stored map[string]savedLog
	if len(r.logs) == 0 {
		stored = r.loadPositions()
	}
	keep := map[string]bool{}
	for _, s := range found {
		keep[s.Path] = true
		if l, ok := r.logs[s.Path]; ok {
			l.src.Domain, l.src.Direct = s.Domain, s.Direct
			continue
		}
		var pos *Position
		saved, ok := stored[s.Path]
		if ok {
			pos = &saved.Position
		}
		l := &logState{src: s, fol: NewFollower(s.Path, pos), state: "waiting"}
		f := s.Format
		if f == nil && saved.Format != "" {
			f = formatByName(saved.Format)
		}
		if f != nil {
			l.parser = NewParser(f)
			l.state = "ok"
		}
		r.logs[s.Path] = l
	}
	for p, l := range r.logs {
		if !keep[p] {
			l.fol.Close()
			delete(r.logs, p)
		}
	}
	r.discAt = time.Now()
	r.posDirty = true
}

// Poll reads what the logs gained since the last call.
func (r *Runner) Poll(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.discAt.IsZero() || time.Since(r.discAt) >= DiscoverEvery {
		r.discover(ctx)
	}
	paths := make([]string, 0, len(r.logs))
	for p := range r.logs {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	budget := int64(PollBudget)
	per := max(budget/int64(max(len(paths), 1)), 1<<20)
	var e Entry
	for _, p := range paths {
		if ctx.Err() != nil || budget <= 0 {
			break
		}
		l := r.logs[p]
		if l.src.Domain != "" && r.excluded(l.src.Domain) {
			continue
		}
		st, err := l.fol.Read(min(per, budget), MaxBehind, func(line []byte) { r.line(l, line, &e) })
		budget -= st.Bytes
		if st.Bytes > 0 || st.Rotated || st.Truncated || st.Skipped > 0 {
			r.posDirty = true
		}
		if st.Skipped > 0 {
			r.Log.Warn("an access log grew faster than it can be read; the backlog was skipped", "path", p, "bytes", st.Skipped)
		}
		l.oversized += st.Oversized
		l.skipped += st.Skipped
		switch {
		case err == nil:
			if l.state == "unreadable" {
				l.state = "waiting"
				if l.parser != nil {
					l.state = "ok"
				}
			}
		case errors.Is(err, os.ErrPermission):
			l.state = "unreadable"
		default:
			r.Log.Debug("cannot read an access log", "path", p, "err", err)
		}
		if l.src.Domain != "" {
			r.agg.Skip(l.src.Domain, l.malformed, l.oversized, l.skipped)
			l.malformed, l.oversized, l.skipped = 0, 0, 0
		}
	}
	if r.afterRead != nil {
		r.afterRead()
	}
	r.savePositions()
}

func (r *Runner) line(l *logState, line []byte, e *Entry) {
	if l.parser == nil {
		if l.state == "unsupported_format" {
			return
		}
		l.pending = append(l.pending, append([]byte(nil), line...))
		if len(l.pending) < detectLines || len(l.pending)%detectLines != 0 {
			return
		}
		cands := append(KnownFormats(), NginxDefault())
		f := Detect(l.pending, cands)
		if f == nil {
			l.tries++
			if l.tries >= 3 || len(l.pending) >= maxPendingLines { // 60 lines in no known format
				l.state = "unsupported_format"
				l.pending = nil
				r.Log.Info("access log format is not supported; the log is not read", "path", l.src.Path)
				return
			}
			return
		}
		l.parser = NewParser(f)
		l.state = "ok"
		pending := l.pending
		l.pending = nil
		for _, p := range pending {
			r.parsed(l, p, e)
		}
		return
	}
	r.parsed(l, line, e)
}

func (r *Runner) parsed(l *logState, line []byte, e *Entry) {
	if len(line) == 0 {
		return
	}
	if err := l.parser.Parse(line, e); err != nil {
		l.malformed++
		return
	}
	domain := l.src.Domain
	if domain == "" {
		domain = NormalizeDomain(e.Host)
		if r.excluded(domain) {
			return
		}
	}
	if r.ownAgent != "" && e.UserAgent == r.ownAgent && r.ownMade(domain, e, r.agg.Proxies.Resolve(e).Addr) {
		return
	}
	e.direct, e.uaLogged, e.siteLog = l.src.Direct, l.parser.Format().Has(fUserAgent), l.src.Domain != ""
	r.agg.Add(domain, e)
}

// Flush returns the summary since the previous Flush (nil when nothing was read).
func (r *Runner) Flush(periodSeconds int64) *Traffic {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.agg.Flush(periodSeconds)
}

// Inventory lists the logs and their state.
func (r *Runner) Inventory() []LogInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]LogInfo, 0, len(r.logs))
	for _, l := range r.logs {
		info := LogInfo{Domain: l.src.Domain, Path: l.src.Path, Server: l.src.Server, Panel: l.src.Panel, State: l.state}
		if l.parser != nil {
			info.Format = l.parser.Format().Name
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// Close releases the open files and stores the positions.
func (r *Runner) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.posDirty = true
	r.savePositions()
	for _, l := range r.logs {
		l.fol.Close()
	}
}
