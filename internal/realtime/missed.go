package realtime

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
)

const (
	// missedFor is how long files with hits are remembered that no scan on record has, and that are not there any more
	// or not malicious.
	missedFor = 24 * time.Hour
	// missedOften is the number of scans within that time that missed files of an account. A file that was cleaned up or
	// deleted between a check and the scan on record is nothing to report; an account where it goes on is.
	missedOften = 3
	// missedTries is how often a missed file is checked again by itself.
	missedTries = 3
	maxMissed   = 1000 // files to remember
	maxNameless = 20   // files to report
)

// missed is a file with a hit that no scan on record has.
type missed struct {
	account string
	seen    time.Time // last hit
	times   int       // scans on record that did not have it
	clean   bool      // no hit in the last check
}

// missedFile remembers a file with a hit. The caller holds mu.
func (p *pipeline) missedFile(it item) *missed {
	m := p.missed[it.path]
	if m == nil {
		if len(p.missed) >= maxMissed {
			oldest := ""
			for f, o := range p.missed {
				if oldest == "" || o.seen.Before(p.missed[oldest].seen) {
					oldest = f
				}
			}
			delete(p.missed, oldest)
		}
		m = &missed{account: it.account}
		p.missed[it.path] = m
	}
	m.seen, m.clean = p.now(), false
	return m
}

// compare looks for the files of a scan on record that are not in it, and returns those to check once more. The caller
// holds mu.
func (p *pipeline) compare(items []item, recorded map[string]bool) []item {
	var again []item
	lost := false
	for _, it := range items {
		if recorded[it.path] {
			delete(p.missed, it.path)
			continue
		}
		lost = true
		m := p.missedFile(it)
		if m.times++; m.times <= missedTries {
			again = append(again, it)
		}
	}
	if lost {
		account := items[0].account
		p.misses[account] = append(p.recentMisses(account), p.now())
	}
	return again
}

// recentMisses returns the latest scans on record that missed files of the account. The caller holds mu.
func (p *pipeline) recentMisses(account string) []time.Time {
	list := slices.DeleteFunc(p.misses[account], func(t time.Time) bool { return p.now().Sub(t) >= missedFor })
	return list[max(0, len(list)-missedOften):]
}

// unrecorded returns the files with hits that no scan on record has: those that are still there, and all of an account
// where files keep changing before they can be recorded.
func (p *pipeline) unrecorded() []string {
	p.mu.Lock()
	var files []string
	for f := range p.missed {
		files = append(files, f)
	}
	p.mu.Unlock()
	if len(files) == 0 {
		return nil
	}
	filter, dirs, there := p.filter(), dirCheck{}, map[string]bool{}
	for _, f := range files {
		there[f] = filter.keep(f, dirs)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for account := range p.misses {
		if p.misses[account] = p.recentMisses(account); len(p.misses[account]) == 0 {
			delete(p.misses, account)
		}
	}
	var out []string
	for _, f := range files {
		m := p.missed[f]
		if m == nil {
			continue
		}
		active := there[f] && !m.clean
		if !active && p.now().Sub(m.seen) >= missedFor {
			delete(p.missed, f)
			continue
		}
		if active || len(p.misses[m.account]) >= missedOften {
			out = append(out, f)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		if c := p.missed[b].seen.Compare(p.missed[a].seen); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	out = out[:min(len(out), maxNameless)]
	slices.Sort(out) // the same files are the same report
	return out
}

// recordedFiles returns the files with hits in the scan of a list, read from the engine's own report.
func recordedFiles(ctx context.Context, r scanner.Runner, list string) (map[string]bool, error) {
	l, err := scanner.ReadList(ctx, r)
	if err != nil {
		return nil, err
	}
	files := map[string]bool{}
	for _, s := range l.Reports {
		if s.Path != list {
			continue
		}
		hits, err := scanner.ReadHits(ctx, r, s.ScanID)
		if err != nil {
			return nil, err
		}
		for _, h := range hits {
			files[h.File] = true
		}
	}
	return files, nil
}
