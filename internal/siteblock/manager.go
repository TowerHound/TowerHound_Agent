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
	StatePartial   = "partial"   // the block is in place, but only HTTP or only HTTPS refuses a blocked address
	StatePrevious  = "previous"  // the site answered differently with the new block, so it keeps the one before
	// In every other state no block of this setting is in the file.
	StateBusy      = "busy"       // the site answers with errors, so the block could not be tried; nothing was written
	StateNoAnswer  = "no_answer"  // the site does not answer on this server, so nothing was written
	StateNoEffect  = "no_effect"  // the web server ignores the block; it was taken out again
	StateDisturbed = "disturbed"  // the site answered differently with the block; it was taken out again
	StateOutside   = "outside"    // the document root is not inside the home directory
	StateFile      = "file"       // .htaccess is a link, belongs to somebody else or cannot be written
	StateDamaged   = "hand_edits" // somebody changed the block; nothing is touched until it is whole or gone
	StateSkipped   = "skipped"    // the account has more than maxSites sites
)

const (
	sitesEvery = 30 * time.Minute // how often cPanel is asked for new sites
	retryAfter = time.Hour        // after a site refused the block
	retryBusy  = 10 * time.Minute // after a check that errors of the site got in the way of, and after the first bad one
	// retryDisturbed is longer: the site answered differently for a moment, twice in a row with the same block.
	retryDisturbed = 24 * time.Hour
	trialPrefix    = "towerhound-check-"
)

// Result is what became of one site.
type Result struct {
	Domain string
	State  string
}

// InPlace reports whether the block is in the file.
func (r Result) InPlace() bool { return inPlace(r.State) }

func inPlace(state string) bool {
	return state == StateActive || state == StateUnchecked || state == StatePartial
}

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
	Site  string    `json:"site"`
	State string    `json:"state"`
	Want  string    `json:"want"`
	Retry time.Time `json:"retry"`
	// Doubt: the block is in place, but it was never seen what the site answers without it. A refusal may come from it.
	Doubt bool `json:"doubt,omitempty"`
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
	_, err := m.cleanAll()
	return err
}

// cleanAll is Clean; it also names the sites that still have a block.
func (m *Manager) cleanAll() ([]Result, error) {
	s, err := m.load()
	if err != nil {
		return nil, err
	}
	if s.Token == "" && len(s.Files) == 0 {
		return nil, nil
	}
	left, errs := m.cleanFiles(&s, nil)
	if len(errs) > 0 {
		return left, errors.Join(append(errs, m.save(s))...)
	}
	return nil, os.Remove(m.StateFile)
}

// cleanFiles takes the block out of the files that are not in keep and forgets them. It returns the ones where it cannot.
func (m *Manager) cleanFiles(s *stored, keep map[string]bool) (left []Result, errs []error) {
	for path, o := range s.Files {
		if keep[path] {
			continue
		}
		err := m.cleanFile(path)
		if err == nil {
			delete(s.Files, path)
			continue
		}
		errs = append(errs, err)
		state := StateFile
		if errors.Is(err, errDamaged) {
			state = StateDamaged
		}
		left = append(left, Result{o.Site, state})
	}
	return left, errs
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
// in the files, and only the sites where that did not work are returned. It ends early once outdated returns true: there
// is a newer setting then.
func (m *Manager) Sync(ctx context.Context, addresses []string, outdated func() bool) ([]Result, error) {
	if len(addresses) == 0 {
		return m.cleanAll()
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
		if len(known) == maxSites {
			results = append(results, Result{site.Domain, StateSkipped})
			continue
		}
		known[path] = true
		results = append(results, Result{site.Domain, m.syncSite(ctx, &s, site, path, addresses)})
	}
	// Folders that are no site any more.
	left, failed := m.cleanFiles(&s, known)
	return append(results, left...), errors.Join(append(append(errs, failed...), m.save(s))...)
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
	if last.State == StatePrevious && !had {
		last = outcome{} // the site threw away what it kept
	}
	same := bytes.Equal(want, c.content)
	if last.Want == id && (same && last.State == StateActive || time.Now().Before(last.Retry) && same == inPlace(last.State)) {
		return last.State
	}
	doubt := false
	settled := func(state string, retry time.Duration) string {
		o := outcome{Site: site.Domain, State: state, Want: id, Doubt: doubt}
		if state != StateActive {
			o.Retry = time.Now().Add(retry)
		}
		s.Files[path] = o
		if last.State != state {
			log.Info("blocked addresses", "state", state, "addresses", len(addresses))
		}
		return state
	}

	// Somebody who only sends load while the block is there can make it look harmful. So one bad result does not count for
	// long, and the next check looks twice.
	again := last.Want == id && (last.State == StateDisturbed || last.State == StatePrevious)
	retryBad := retryBusy
	if again {
		retryBad = retryDisturbed
	}

	t := m.tester(ctx, site, "", s.Token)
	unproven := had && (last.State == "" || last.Doubt) // "": the agent stopped before it had checked the block
	if unproven {
		for e, status := range t.before {
			if status == 403 {
				t.before[e] = 500
			}
		}
	}
	if !had {
		if len(t.before) == 0 {
			return settled(StateNoAnswer, retryAfter)
		}
		switch state := m.trial(ctx, site, filepath.Dir(path), addresses, s.Token); {
		case state == StateBusy:
			return settled(state, retryBusy)
		case state == StateDisturbed:
			return settled(state, min(retryBad, retryAfter)) // the site itself never had the block
		case !inPlace(state):
			return settled(state, retryAfter)
		}
	}
	if !same {
		s.Files[path] = outcome{Site: site.Domain, Want: id}
		if err := m.save(*s); err != nil { // nothing is written that could not be found again
			log.Warn("cannot block addresses for this site", "err", err)
			return StateFile
		}
	}
	// Without the new block the site has the one before, when that one did no harm, or none.
	keep := had && !same && !unproven && (inPlace(last.State) || last.State == StatePrevious)
	content := c.content
	put := func(on bool) error {
		f, err := read(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(f.content, content) {
			return errChanged
		}
		next := rest
		if on {
			next = want
		} else if keep {
			next = c.content
		}
		switch {
		case bytes.Equal(next, content):
			return nil
		case !on && !keep:
			_, err = clean(path)
		default:
			err = f.replace(next)
		}
		if err == nil {
			content = next
		}
		return err
	}
	rounds := 1
	if had || again {
		rounds = 2 // a block that is there already only goes when it is certain
	}
	state, err := t.try(put, rounds)
	switch {
	case err != nil:
		log.Warn("cannot block addresses for this site", "err", err)
		return StateFile
	case ctx.Err() != nil:
		// Stopping: the block stays, and the next start checks it.
		s.Files[path] = outcome{Site: site.Domain}
		return StateUnchecked
	case state == StateBusy:
		doubt = true
		return settled(StateUnchecked, retryBusy)
	case inPlace(state):
		return settled(state, retryAfter)
	case state == StateDisturbed && keep:
		return settled(StatePrevious, retryBad)
	case state == StateDisturbed:
		return settled(state, retryBad)
	}
	if _, err := clean(path); err != nil {
		log.Error("cannot take the block out of a site again", "err", err)
		return StateFile
	}
	return settled(state, retryAfter)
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
	t := m.tester(ctx, site, filepath.Base(dir)+"/check.txt", token)
	state, err := t.try(func(on bool) error {
		if on {
			return write(".htaccess", render(addresses, token, true))
		}
		return os.Remove(filepath.Join(dir, ".htaccess"))
	}, 1)
	if err != nil {
		return StateFile
	}
	return state
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails
	return hex.EncodeToString(b)
}
