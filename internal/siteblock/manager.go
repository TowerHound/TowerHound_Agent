package siteblock

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// States of a site (heartbeat site_blocks.sites[].state).
const (
	StateActive    = "active"    // the block is in place and was seen to work
	StateUnchecked = "unchecked" // the block is in place, but the site did not let it be checked
	// In every other state no block is in the file.
	StateNoAnswer  = "no_answer"  // the site does not answer on this server, so nothing was written
	StateNoEffect  = "no_effect"  // the web server ignores the block; it was taken out again
	StateDisturbed = "disturbed"  // the site answered differently with the block; it was taken out again
	StateOutside   = "outside"    // the document root is not inside the home directory
	StateFile      = "file"       // .htaccess is a link, belongs to somebody else or cannot be written
	StateDamaged   = "hand_edits" // somebody changed the block; nothing is touched until it is whole or gone
)

const (
	sitesEvery = 30 * time.Minute // how often cPanel is asked for new sites
	retryAfter = time.Hour        // after a site refused the block
	// retryDisturbed is longer: the site had answered differently for a moment.
	retryDisturbed = 24 * time.Hour
	trialPrefix    = "towerhound-check-"
)

// Result is what became of one site.
type Result struct {
	Domain string
	State  string
}

// InPlace reports whether the block is in the file.
func (r Result) InPlace() bool { return r.State == StateActive || r.State == StateUnchecked }

// Manager keeps the block in the sites of the account. It is not safe for concurrent use.
type Manager struct {
	Home      string
	StateFile string
	UserAgent string
	Log       *slog.Logger
	Sites     func(context.Context) ([]Site, error) // nil = CPanelSites
	// Endpoints says where a site answers; nil = the addresses of this machine (tests use another port).
	Endpoints func(Site) []Endpoint
	// Settle is the time a web server gets to notice a change before a bad answer counts (2 s if zero).
	Settle time.Duration

	sites   []Site
	sitesAt time.Time
}

// outcome is the last result of a file. Want is the hash of the content it belongs to: it is not tried again before Retry
// unless the addresses or the rules of the site changed.
type outcome struct {
	State string    `json:"state"`
	Want  string    `json:"want"`
	Retry time.Time `json:"retry"`
}

// stored survives restarts. A file is listed before the first write to it, so that it can always be cleaned.
type stored struct {
	Token string             `json:"token"`
	Files map[string]outcome `json:"files"`
}

func (m *Manager) load() (stored, error) {
	s := stored{Files: map[string]outcome{}}
	b, err := os.ReadFile(m.StateFile)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if s.Files == nil {
		s.Files = map[string]outcome{}
	}
	return s, err
}

func (m *Manager) save(s stored) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(m.StateFile); err == nil && bytes.Equal(old, b) {
		return nil
	}
	return fsutil.WriteFileAtomic(m.StateFile, b, 0o600)
}

func (m *Manager) log() *slog.Logger {
	if m.Log == nil {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return m.Log
}

// Clean takes the block out of every file it was written to. Without a state file nothing was ever written. A file that
// cannot be cleaned stays listed for the next call.
func (m *Manager) Clean() error {
	s, err := m.load()
	if err != nil {
		return err
	}
	if s.Token == "" && len(s.Files) == 0 {
		return nil
	}
	var errs []error
	for path := range s.Files {
		if err := m.cleanFile(path); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(s.Files, path)
	}
	if len(errs) > 0 {
		return errors.Join(append(errs, m.save(s))...)
	}
	return os.Remove(m.StateFile)
}

func (m *Manager) cleanFile(path string) error {
	removed, err := clean(path)
	if err != nil {
		return fmt.Errorf("cannot remove the blocked addresses from %s: %w", path, err)
	}
	if removed {
		m.log().Info("blocked addresses removed from a site", "file", path)
	}
	return nil
}

// Sync brings the sites in line with the addresses and says what became of each site. Without addresses nothing is left
// in the files. It ends early once outdated returns true: there is a newer setting then.
func (m *Manager) Sync(ctx context.Context, addresses []string, outdated func() bool) ([]Result, error) {
	if len(addresses) == 0 {
		return nil, m.Clean()
	}
	s, err := m.load()
	if err != nil {
		return nil, err
	}
	if s.Token == "" {
		s.Token = randomHex(16)
	}
	var errs []error
	if m.sites == nil || time.Since(m.sitesAt) >= sitesEvery {
		find := m.Sites
		if find == nil {
			find = CPanelSites
		}
		if sites, err := find(ctx); err == nil {
			m.sites, m.sitesAt = sites, time.Now()
		} else if errs = append(errs, err); m.sites == nil {
			return nil, err
		}
	}
	var results []Result
	known := map[string]bool{}
	for _, site := range m.sites {
		if ctx.Err() != nil || outdated != nil && outdated() {
			return results, m.save(s)
		}
		path, ok := m.file(site)
		if !ok {
			results = append(results, Result{site.Domain, StateOutside})
			continue
		}
		if known[path] {
			continue
		}
		known[path] = true
		results = append(results, Result{site.Domain, m.syncSite(ctx, &s, site, path, addresses)})
	}
	// Folders that are no site any more.
	for path := range s.Files {
		if known[path] {
			continue
		}
		if err := m.cleanFile(path); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(s.Files, path)
	}
	return results, errors.Join(append(errs, m.save(s))...)
}

// file is the .htaccess of a site, with every link in the path resolved; false when it is not inside the home directory.
func (m *Manager) file(site Site) (string, bool) {
	home, err := filepath.EvalSymlinks(m.Home)
	if err != nil {
		return "", false
	}
	root, err := filepath.EvalSymlinks(site.Root)
	if err != nil || !strings.HasPrefix(root, home+"/") {
		return "", false
	}
	return filepath.Join(root, ".htaccess"), true
}

func (m *Manager) syncSite(ctx context.Context, s *stored, site Site, path string, addresses []string) string {
	log := m.log().With("site", site.Domain, "file", path)
	c, err := read(path)
	if err != nil {
		log.Warn("cannot block addresses for this site", "err", err)
		return StateFile
	}
	rest, had, created, err := strip(c.content)
	if err != nil {
		log.Warn("cannot block addresses for this site", "err", err)
		return StateDamaged
	}
	want := slices.Concat(render(addresses, s.Token, c.info == nil || created), rest)
	sum := sha256.Sum256(want)
	id := hex.EncodeToString(sum[:])
	last := s.Files[path]
	inPlace := bytes.Equal(want, c.content)
	if last.Want == id && (inPlace && last.State == StateActive || time.Now().Before(last.Retry) && inPlace == (Result{State: last.State}).InPlace()) {
		return last.State
	}
	settled := func(state string, retry time.Duration) string {
		o := outcome{State: state, Want: id}
		if state != StateActive {
			o.Retry = time.Now().Add(retry)
		}
		s.Files[path] = o
		if last.State != state {
			log.Info("blocked addresses", "state", state, "addresses", len(addresses))
		}
		return state
	}

	before := m.askAll(ctx, site, "", "")
	if !had {
		if len(before) == 0 {
			return settled(StateNoAnswer, retryAfter)
		}
		if state := m.trial(ctx, site, filepath.Dir(path), addresses, s.Token); !(Result{State: state}).InPlace() {
			return settled(state, retryAfter)
		}
	}
	if !inPlace {
		s.Files[path] = outcome{Want: id}
		if err := m.save(*s); err != nil { // nothing is written that could not be found again
			log.Warn("cannot block addresses for this site", "err", err)
			return StateFile
		}
		if err := c.replace(want); err != nil {
			log.Warn("cannot block addresses for this site", "err", err)
			return StateFile
		}
	}
	state := m.check(ctx, site, "", before, s.Token)
	if ctx.Err() != nil {
		// Stopping: the block stays, and the next start checks it.
		s.Files[path] = outcome{}
		return StateUnchecked
	}
	if (Result{State: state}).InPlace() {
		return settled(state, retryAfter)
	}
	if _, err := clean(path); err != nil {
		log.Error("cannot take the block out of a site again", "err", err)
		return StateFile
	}
	return settled(state, retryDisturbed)
}

// trial tries the block in a folder of its own, so that a web server that does not understand it never closes the site.
func (m *Manager) trial(ctx context.Context, site Site, root string, addresses []string, token string) string {
	old, _ := filepath.Glob(filepath.Join(root, trialPrefix+"*")) // left behind by a killed agent
	for _, dir := range old {
		_ = os.RemoveAll(dir)
	}
	dir, err := os.MkdirTemp(root, trialPrefix)
	if err != nil {
		return StateFile
	}
	defer os.RemoveAll(dir)
	write := func(name string, content []byte) error {
		file := filepath.Join(dir, name)
		return errors.Join(os.WriteFile(file, content, 0o644), os.Chmod(file, 0o644)) // #nosec G306 -- the web server reads it
	}
	if errors.Join(os.Chmod(dir, 0o755), write("check.txt", []byte("TowerHound checks whether it can block addresses here.\n"))) != nil {
		return StateFile
	}
	page := filepath.Base(dir) + "/check.txt"
	before := m.askAll(ctx, site, page, "")
	if write(".htaccess", render(addresses, token, true)) != nil {
		return StateFile
	}
	return m.check(ctx, site, page, before, token)
}

// askAll returns the status of a page of the site wherever it answers.
func (m *Manager) askAll(ctx context.Context, site Site, page, token string) map[Endpoint]int {
	find := m.Endpoints
	if find == nil {
		find = endpoints
	}
	out := map[Endpoint]int{}
	for _, e := range find(site) {
		if status, err := ask(ctx, m.UserAgent, site.Domain, e, page, token); err == nil {
			out[e] = status
		}
	}
	return out
}

// check finds out whether a page still answers everybody else as before, and whether a blocked address is refused.
func (m *Manager) check(ctx context.Context, site Site, page string, before map[Endpoint]int, token string) string {
	settle := m.Settle
	if settle == 0 {
		settle = 2 * time.Second
	}
	state := StateNoEffect
	for try := 0; try < 3; try++ {
		if try > 0 {
			select {
			case <-ctx.Done():
				return state
			case <-time.After(settle):
			}
		}
		if state = judge(before, m.askAll(ctx, site, page, ""), m.askAll(ctx, site, page, token)); (Result{State: state}).InPlace() {
			return state
		}
	}
	return state
}

// judge compares the answers before the change with those after it, without and with the token.
func judge(before, open, blocked map[Endpoint]int) string {
	state := StateUnchecked
	for e, was := range before {
		now, ok := open[e]
		if !ok || now != was && (now == 403 || now >= 500) {
			return StateDisturbed
		}
	}
	for e := range before {
		switch {
		case open[e] == 403: // closed to this server anyway: nothing can be told from it
		case blocked[e] == 403:
			return StateActive
		default:
			state = StateNoEffect
		}
	}
	return state
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails
	return hex.EncodeToString(b)
}
