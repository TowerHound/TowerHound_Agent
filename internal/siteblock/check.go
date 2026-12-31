package siteblock

import (
	"context"
	"net/netip"
	"time"
)

// tester finds out what a block does to one page of a site.
//
// A site under load answers with errors now and then, and that says nothing about the block. What a block does, it does to
// every request: so it is to blame only when a page never answers as before while the block is there, and always does once
// it is gone.
type tester struct {
	m           *Manager
	ctx         context.Context
	site        Site
	page, token string
	// ends is where the site may answer. It is looked up once: answers of different addresses cannot be compared.
	ends []Endpoint
	// before is the answer of every endpoint that gave one before anything was changed. A failing one tells nothing; sound
	// replaces it once the page answers without the block.
	before map[Endpoint]int
}

func (m *Manager) tester(ctx context.Context, site Site, page, token string) *tester {
	find := m.Endpoints
	if find == nil {
		find = endpoints
	}
	t := &tester{m: m, ctx: ctx, site: site, page: page, token: token, ends: find(site), before: map[Endpoint]int{}}
	for try := 0; try < 3 && (try == 0 || t.wait()); try++ {
		again := false
		for _, e := range t.ends {
			if was, known := t.before[e]; known && !failing(was) {
				continue
			}
			if now := t.ask(e, ""); now != 0 {
				t.before[e] = now
				again = again || failing(now)
			}
		}
		if !again {
			break
		}
	}
	return t
}

// ask returns the status of the page, 0 without an answer.
func (t *tester) ask(e Endpoint, token string) int {
	status, err := ask(t.ctx, t.m.UserAgent, t.site.Domain, e, t.page, token)
	if err != nil {
		return 0
	}
	return status
}

// wait gives the web server time to notice a change; false when the agent stops.
func (t *tester) wait() bool {
	settle := t.m.Settle
	if settle == 0 {
		settle = 2 * time.Second
	}
	select {
	case <-t.ctx.Done():
		return false
	case <-time.After(settle):
		return true
	}
}

// failing reports whether an answer says nothing about the rules of a site: none, too many requests or a server error.
func failing(status int) bool { return status == 0 || status == 429 || status >= 500 }

// worse reports whether a page answers worse than it did before.
func worse(was, now int) bool { return failing(now) || now == 403 && was != 403 }

// try puts the block in place and returns what it does. put(true) writes it, put(false) gives back what was there before.
// Afterwards the block is in place, except for StateDisturbed. StateBusy: errors of the site were in the way.
func (t *tester) try(put func(on bool) error, rounds int) (string, error) {
	for round := 1; ; round++ {
		if err := put(true); err != nil {
			return "", err
		}
		state := t.check()
		if state != StateDisturbed || t.ctx.Err() != nil {
			return state, nil
		}
		if err := put(false); err != nil {
			return "", err
		}
		if !t.sound() {
			return StateBusy, put(true)
		}
		if round == rounds {
			return StateDisturbed, nil
		}
	}
}

// sound reports whether the site always answers as before now that the block is gone. What it answers now is certain not to
// come from the block, so this is also where a site turns out to be closed to this server anyway.
func (t *tester) sound() bool {
	for try := range 6 {
		if !t.wait() {
			return false
		}
		for e, was := range t.before {
			now := t.ask(e, "")
			switch {
			case try == 0: // the web server may not have noticed yet
			case !failing(now) && (failing(was) || was == 403):
				t.before[e] = now
			case worse(was, now):
				return false
			}
		}
	}
	return true
}

// signs is what was seen at one endpoint while the block was in place.
type signs struct {
	answered bool // the page answered as before at least once
	closed   bool // it is closed to this server anyway: nothing can be told from it
	moved    bool // it sends everybody to HTTPS before the block counts
	refused  bool // a request that counts as blocked was refused
	passed   bool // it got through, also the last time
}

// check asks up to three times: a web server may take a moment to notice the block.
func (t *tester) check() string {
	seen := map[Endpoint]*signs{}
	for try := 0; try < 3 && (try == 0 || t.wait()); try++ {
		clear := true
		for _, e := range t.ends {
			s := seen[e]
			if s == nil {
				s = &signs{}
				seen[e] = s
			}
			was, known := t.before[e]
			now := t.ask(e, "")
			if worse(was, now) {
				s.answered = s.answered || !known && now == 403 // closed, and nobody can say since when
				clear = clear && !known && now != 403
				continue
			}
			s.answered = true
			if s.closed = now == 403; s.closed || s.refused {
				continue
			}
			got := t.ask(e, t.token)
			s.refused = got == 403
			s.moved = got == movedToTLS && now == movedToTLS
			s.passed = !s.refused && !s.moved && !failing(got)
			clear = clear && (s.refused || s.moved)
		}
		if clear {
			break
		}
	}
	return judge(t.before, seen)
}

func judge(before map[Endpoint]int, seen map[Endpoint]*signs) string {
	own := map[netip.Addr]bool{}
	for e, s := range seen {
		if _, known := before[e]; known && !s.answered {
			return StateDisturbed
		}
		if s.refused {
			own[e.Addr.Addr()] = true
		}
	}
	var refused, passed, unsure bool
	silent := true
	for e, s := range seen {
		silent = silent && !s.answered
		switch {
		case !s.answered || s.closed && !s.refused || s.moved:
		case len(own) > 0 && !own[e.Addr.Addr()]: // another site answers at this address
		case s.refused:
			refused = true
		case s.passed:
			passed = true
		default:
			unsure = true
		}
	}
	switch {
	case unsure || silent:
		return StateBusy
	case refused && passed:
		return StatePartial
	case passed:
		return StateNoEffect
	case refused:
		return StateActive
	}
	return StateUnchecked
}
