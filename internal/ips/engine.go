package ips

import (
	"encoding/json"
	"errors"
	"hash/maphash"
	"maps"
	"net/netip"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

// Memory bounds.
const (
	maxSuspects   = 20000  // addresses with evidence inside the window
	maxBlocks     = 5000   // addresses that would be blocked now
	maxOffences   = 20000  // addresses whose earlier decisions are remembered
	maxDone       = 1000   // ended decisions waiting for delivery
	maxEvidence   = 100000 // pieces of evidence of all suspects together
	maxReported   = 10     // evidence entries of a decision that are sent
	maxSites      = 5
	maxLoginSites = 50              // sites one address is known to have logged in to; all others share one entry
	offenceDays   = 30              // after this long without a new decision an address starts at the first duration again
	futureLimit   = 5 * time.Minute // log times further ahead are not used
	counterSlots  = 10

	// Per rule only this many different paths count, and only so many are kept (the latest): a rule that misreads a
	// site's own URLs cannot reach the threshold by itself, except for the high group, whose rules hardly ever match by
	// accident. The low group shares one limit between all of its rules.
	pathsHigh   = 3
	pathsMedium = 2
	pathsLow    = 4
	pathsLogin  = 4

	// sourceBits is what stands for one visitor in IPv6: whoever has one address of a /64 has all of it.
	sourceBits = 64
	// networkBits is what the circuit breaker counts as one: a /48 is what a single customer gets, and it has 65,536 /64.
	networkBits = 48
)

// network returns what an address counts as for the circuit breaker: itself, for IPv6 the first address of its /48.
func network(a netip.Addr) netip.Addr {
	if p, err := a.Prefix(networkBits); err == nil && a.Is6() {
		return p.Addr()
	}
	return a
}

// source returns what an address is judged as: itself, for IPv6 the first address of its /64.
func source(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if p, err := a.Prefix(sourceBits); err == nil && a.Is6() {
		return p.Addr()
	}
	return a
}

// sourceText is a source as reported: "203.0.113.7", "2001:db8:1:2::/64".
func sourceText(a netip.Addr) string {
	if a.Is4() {
		return a.String()
	}
	return netip.PrefixFrom(a, sourceBits).String()
}

// Evidence is one rule that fired on one path of one site.
type Evidence struct {
	Category string `json:"category"`
	Rule     string `json:"rule"`
	Site     string `json:"site"`
	Path     string `json:"path"` // masked (§16.2)
	Requests int64  `json:"requests"`
}

// Why an address that reached the threshold is only listed (Decision.HeldBy). The first two hold in both modes: the
// evidence has to show that the address connected itself and that no page on another site made it (§18.6).
const (
	HeldProxy    = "proxy"    // the address comes from a header of a proxy
	HeldPage     = "page"     // a page on another site can make a visitor's browser send these requests
	HeldBreaker  = "breaker"  // the circuit breaker is open
	HeldFirewall = "firewall" // the server's firewall cannot be used now
	HeldLogins   = "logins"   // only password guessing, and a limit for such blocks is reached
)

// Why a decision ended before its time (Decision.EndedBy), besides the reasons given to Hold.
const (
	EndedSettings = "settings" // the mode was changed or blocking was started again
	EndedRestart  = "restart"  // the agent or the server was restarted
	EndedExempt   = "exempt"   // the address is exempt now
	EndedProven   = "proven"   // replaced by a decision that nothing holds back
)

// Decision is an address that reached the threshold. Later deliveries of the same ID carry newer counts.
type Decision struct {
	ID              string     `json:"id"`
	Address         string     `json:"address"` // IPv6: the /64
	DecidedAt       int64      `json:"decided_at"`
	Until           int64      `json:"until"`
	Offence         int        `json:"offence"` // 1 = first
	Score           int        `json:"score"`
	AttackRequests  int64      `json:"attack_requests"`  // in the window before the decision
	LoginAttempts   int64      `json:"login_attempts"`   // in the window before the decision
	OtherRequests   int64      `json:"other_requests"`   // requests without attack signs since the first evidence, in the window
	StoppedRequests int64      `json:"stopped_requests"` // requests after the decision that a block would have stopped
	LastSeenAt      int64      `json:"last_seen_at"`
	Sites           []string   `json:"sites"`
	Evidence        []Evidence `json:"evidence"`
	Blocked         bool       `json:"blocked,omitempty"`  // handed to the firewall, not only observed
	HeldBy          string     `json:"held_by,omitempty"`  // why it is not (in observe mode: would not be) blocked
	EndedBy         string     `json:"ended_by,omitempty"` // why it ended before its time
}

// Status is a short summary for the heartbeat.
type Status struct {
	Mode    string
	Version string
	Tracked int   // addresses with evidence in the window
	Active  int   // addresses that are blocked now; in observe mode, that would be
	Dropped int64 // decisions lost because a list was full
	// BreakerAt is when the circuit breaker opened (0 = closed).
	BreakerAt int64
}

type evidenceKey struct{ category, rule, site, path string }

type evidence struct {
	count int64
	last  int64
}

// counter is a sliding count over the window, in counterSlots slots.
type counter struct {
	slot [counterSlots]int64
	n    [counterSlots]int64
}

func (c *counter) add(at, width int64) {
	s := at / width
	i := int(s % counterSlots)
	if c.slot[i] != s {
		if c.slot[i] > s {
			return // a line older than the window
		}
		c.slot[i], c.n[i] = s, 0
	}
	c.n[i]++
}

func (c *counter) sum(now, width int64) int64 {
	var out int64
	for i := range c.slot {
		if c.slot[i] > now/width-counterSlots {
			out += c.n[i]
		}
	}
	return out
}

// track is the evidence of one kind against an address.
type track struct {
	evidence map[evidenceKey]evidence
	targets  map[uint64]int64 // the latest MinRequests different attack requests → last seen
	attacks  counter
	logins   counter
}

type suspect struct {
	last   int64
	all    track
	proven track // only what the address did itself and wanted to do: this alone can block it
	others counter
	sites  map[string]*counter // the logins in proven, by site
	// What is missing in proven, by reason.
	proxied, caused int64
}

func (s *suspect) heldBy() string {
	if s.proxied > s.caused {
		return HeldProxy
	}
	return HeldPage
}

type record struct {
	Decision
	login  bool  // decided for password guessing alone
	seq    int64 // changes with every update
	sent   int64 // seq of the last accepted delivery
	sentAt int64
}

// loginBlock is an address blocked for password guessing alone.
type loginBlock struct {
	At    int64    `json:"at"`
	Sites []string `json:"sites"` // whose logins it took
}

type offence struct {
	Count int   `json:"count"`
	Until int64 `json:"until"`
}

// Engine scores requests. Safe for concurrent use.
type Engine struct {
	Now func() time.Time // nil = time.Now

	mu       sync.Mutex
	pol      *Policy
	exempt   *prefixSet
	own      map[netip.Addr]bool // sources, like the keys below
	suspects map[netip.Addr]*suspect
	evidence int // of all suspects
	blocks   map[netip.Addr]*record
	// How many of blocks are blocked: by network, and apart from them for password guessing alone.
	blocked       map[netip.Addr]int
	blockedLogins int
	done          []*record
	offences      map[netip.Addr]offence
	sweptAt       int64
	dropped       int64
	// Block mode only.
	recent    map[netip.Addr]int64 // networks with a new block inside the window of the circuit breaker → when
	breakerAt int64
	logins    []loginBlock // inside the same window
	hold      string       // see Hold
	version   int64        // changes with the list of blocked addresses
	seed      maphash.Seed
	changed   bool // not saved yet
	urgent    bool // a new decision is not saved yet
}

// New returns an engine without a policy: it scores nothing.
func New() *Engine {
	e := &Engine{seed: maphash.MakeSeed(), own: map[netip.Addr]bool{}}
	e.reset()
	return e
}

func (e *Engine) reset() {
	e.suspects, e.evidence = map[netip.Addr]*suspect{}, 0
	e.blocks = map[netip.Addr]*record{}
	e.blocked, e.blockedLogins = map[netip.Addr]int{}, 0
	e.offences = map[netip.Addr]offence{}
	e.done = nil
	e.dropped = 0
	e.recent, e.breakerAt, e.logins = nil, 0, nil
	e.version++
	e.changed, e.urgent = false, false
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// SetPolicy switches to p; nil or mode off forgets everything. Addresses the new policy exempts are dropped. Another
// mode, or blocking started again, begins with empty lists: nobody is blocked for what was only observed.
func (e *Engine) SetPolicy(p *Policy) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p == nil || p.Mode == ModeOff {
		e.pol, e.exempt = nil, nil
		e.reset()
		return nil
	}
	set, err := p.Exempt.compile()
	if err != nil {
		return err
	}
	again := e.pol != nil && (e.pol.Mode != p.Mode || e.pol.since() != p.since())
	e.pol, e.exempt = p, set
	if again {
		e.restart()
	}
	e.dropExempt()
	return nil
}

func (p *Policy) since() int64 {
	if p.Blocking == nil {
		return 0
	}
	return p.Blocking.Since
}

func (e *Engine) restart() {
	for a, r := range e.blocks {
		e.end(a, r, EndedSettings)
	}
	e.suspects, e.evidence = map[netip.Addr]*suspect{}, 0
	e.offences = map[netip.Addr]offence{}
	e.recent, e.breakerAt, e.logins = nil, 0, nil
	e.changed, e.urgent = true, true
}

// end finishes a decision before its time.
func (e *Engine) end(a netip.Addr, r *record, why string) {
	r.Until = max(r.DecidedAt, min(r.Until, e.now().Unix()))
	r.EndedBy = why
	r.seq++
	e.finish(a, r)
}

// Hold lets every blocked address in again and blocks no other one until Hold(""): the firewall cannot be used, or the
// API is out of reach. why is reported with the decisions that end. Only the block mode has any.
func (e *Engine) Hold(why string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.hold == why {
		return
	}
	e.hold = why
	for a, r := range e.blocks {
		switch {
		case why != "" && r.Blocked:
			e.end(a, r, why)
			e.urgent = true
		case why == "" && r.HeldBy == HeldFirewall:
			e.end(a, r, EndedSettings) // judged again with the next request
		}
	}
}

// Blocked returns the addresses to block now, each with its end, and a number that changes when the list does.
func (e *Engine) Blocked() (map[netip.Prefix]time.Time, int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[netip.Prefix]time.Time{}
	for a, r := range e.blocks {
		if r.Blocked {
			bits := sourceBits
			if a.Is4() {
				bits = 32
			}
			out[netip.PrefixFrom(a, bits)] = time.Unix(r.Until, 0)
		}
	}
	return out, e.version
}

// SetOwnAddresses sets the addresses of the server's interfaces.
func (e *Engine) SetOwnAddresses(addrs []netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	own := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		own[source(a)] = true
	}
	e.own = own
	if e.pol != nil {
		e.dropExempt()
	}
}

func (e *Engine) dropExempt() {
	for a := range e.suspects {
		if e.exemptReason(a) != "" {
			e.forget(a)
		}
	}
	for a, r := range e.blocks {
		if e.exemptReason(a) != "" {
			e.end(a, r, EndedExempt)
			e.urgent = true
		}
	}
	for a := range e.offences {
		if e.exemptReason(a) != "" {
			delete(e.offences, a)
			e.changed = true
		}
	}
}

// forget drops the evidence against an address.
func (e *Engine) forget(a netip.Addr) {
	if s := e.suspects[a]; s != nil {
		e.evidence -= len(s.all.evidence) + len(s.proven.evidence) + len(s.sites)
		delete(e.suspects, a)
	}
}

func (e *Engine) exemptReason(a netip.Addr) string {
	if r := e.exempt.find(a); r != "" {
		return r
	}
	if e.own[source(a)] {
		return ExemptServer
	}
	return builtinExempt(a)
}

// ExemptReason returns why an address is never scored ("" when it can be).
func (e *Engine) ExemptReason(a netip.Addr) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pol == nil {
		return ""
	}
	return e.exemptReason(a.Unmap())
}

// Observe takes one request from the access logs.
func (e *Engine) Observe(r *accesslog.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pol == nil {
		return
	}
	nowT := e.now()
	now, at := nowT.Unix(), r.At.Unix()
	if at <= now-e.pol.Scoring.Window || r.At.After(nowT.Add(futureLimit)) {
		return // a backlog read after a pause, or a clock that is off
	}
	addr := source(r.Addr)
	b := e.blocks[addr]
	if b != nil && (at >= b.Until || now >= b.Until) {
		e.finish(addr, b)
		b = nil
	}
	if b != nil {
		if at > b.DecidedAt {
			b.StoppedRequests++
			b.LastSeenAt = max(b.LastSeenAt, at)
			b.seq++
			e.changed = true
		}
		if b.HeldBy != HeldProxy && b.HeldBy != HeldPage && b.HeldBy != HeldLogins {
			return
		}
	}
	attack := len(r.Matches) > 0 || r.Login
	proven := attack && r.Direct && (r.Deliberate || r.OwnLogin)
	sus := e.suspects[addr]
	if !attack || b != nil && !proven { // listed already: only proof can change that
		if sus != nil && !attack {
			sus.others.add(at, e.slotWidth())
		}
		return
	}
	if sus == nil && e.exemptReason(r.Addr) != "" {
		return
	}
	if (sus == nil && len(e.suspects) >= maxSuspects) || e.evidence+2*len(r.Matches)+3 >= maxEvidence {
		e.evictSuspects(now)
		sus = e.suspects[addr]
	}
	if sus == nil {
		sus = &suspect{}
		e.suspects[addr] = sus
	}
	sus.last = max(sus.last, at)
	if b == nil {
		e.add(&sus.all, r, at, now)
	}
	switch {
	case proven:
		own := r
		if !r.Deliberate && len(r.Matches) > 0 {
			// Only the login is proven: a page of the site wrote the attack into it.
			c := *r
			c.Matches, own = nil, &c
			sus.caused++
		}
		e.add(&sus.proven, own, at, now)
		if r.Login {
			e.addSite(sus, r.Site, at)
		}
	case !r.Direct:
		sus.proxied++
	default:
		sus.caused++
	}
	if v := e.score(&sus.proven, now); v.ok {
		held := e.heldNow(addr, sus, v.login, now)
		if b != nil {
			if held != "" {
				return // listed already
			}
			e.end(addr, b, EndedProven)
		}
		e.decide(addr, sus, &sus.proven, v, now, held)
	} else if b == nil {
		if v := e.score(&sus.all, now); v.ok {
			e.decide(addr, sus, &sus.all, v, now, sus.heldBy())
		}
	}
}

// addSite counts a login by site. The sites of an address are bounded, but none of its logins is lost.
func (e *Engine) addSite(s *suspect, site string, at int64) {
	if s.sites[site] == nil {
		if len(s.sites) >= maxLoginSites {
			site = ""
		}
		if s.sites == nil {
			s.sites = map[string]*counter{}
		}
		if s.sites[site] == nil {
			s.sites[site] = &counter{}
			e.evidence++
		}
	}
	s.sites[site].add(at, e.slotWidth())
}

// heldNow returns why not even a proven attacker is blocked now ("" = it is). login: for password guessing alone.
func (e *Engine) heldNow(a netip.Addr, s *suspect, login bool, now int64) string {
	switch {
	case e.pol.Mode != ModeBlock:
		return ""
	case e.hold != "":
		return HeldFirewall
	case e.breakerAt != 0 || !login && e.crowded(a):
		return HeldBreaker
	case login && len(e.loginSites(s, now)) == 0:
		return HeldLogins
	}
	return ""
}

// loginSites returns the sites a block for password guessing would count for; none if the address must not be blocked.
// The owner of a site, or whoever can put a script on it, can make its visitors log in to it over and over. So the
// logins on a site that had its share of blocks do not count any more, and all sites together have a limit.
func (e *Engine) loginSites(s *suspect, now int64) []string {
	b := e.pol.Blocking
	e.logins = slices.DeleteFunc(e.logins, func(l loginBlock) bool { return l.At <= now-b.NewWindow })
	if len(e.logins) >= b.LoginMaxNew || e.blockedLogins >= b.LoginMaxTotal {
		return nil
	}
	blocks := map[string]int{}
	for _, l := range e.logins {
		for _, site := range l.Sites {
			blocks[site]++
		}
	}
	var sites []string
	attempts := int64(0)
	for site, c := range s.sites {
		if n := c.sum(now, e.slotWidth()); n > 0 && blocks[site] < b.LoginMaxNewPerSite {
			attempts += n
			sites = append(sites, site)
		}
	}
	if attempts < e.pol.Scoring.LoginAttempts {
		return nil
	}
	return sites
}

// crowded reports whether as many addresses of an IPv6 /48 are blocked as the circuit breaker allows together. It stops
// for this network only: whoever owns one could otherwise fill the list, or open the circuit breaker for everybody.
func (e *Engine) crowded(a netip.Addr) bool {
	return a.Is6() && e.blocked[network(a)] >= e.pol.Blocking.MaxNew
}

// put adds a decision to the active list; finish takes it out.
func (e *Engine) put(a netip.Addr, r *record) {
	e.blocks[a] = r
	e.count(a, r, 1)
}

func (e *Engine) count(a netip.Addr, r *record, by int) {
	switch n := network(a); {
	case !r.Blocked:
	case r.login:
		e.blockedLogins += by
	default:
		if e.blocked[n] += by; e.blocked[n] == 0 {
			delete(e.blocked, n)
		}
	}
}

// add puts a request into a track.
func (e *Engine) add(t *track, r *accesslog.Request, at, now int64) {
	if t.evidence == nil {
		t.evidence, t.targets = map[evidenceKey]evidence{}, map[uint64]int64{}
	}
	if len(r.Matches) > 0 {
		t.attacks.add(at, e.slotWidth())
		h := maphash.String(e.seed, r.Site+"\x00"+r.Target)
		t.targets[h] = max(t.targets[h], at)
		if len(t.targets) > e.pol.Scoring.MinRequests {
			dropOldest(t.targets)
		}
	}
	for _, m := range r.Matches {
		e.addEvidence(t, evidenceKey{m.Category, m.Rule, r.Site, r.Path}, at, now)
	}
	if r.Login {
		t.logins.add(at, e.slotWidth())
		e.addEvidence(t, evidenceKey{accesslog.AttackBruteForce, "brute-force-login", r.Site, r.Path}, at, now)
	}
}

func (e *Engine) slotWidth() int64 { return max(e.pol.Scoring.Window/counterSlots, 1) }

func dropOldest(m map[uint64]int64) {
	var oldest uint64
	first := true
	for k, at := range m {
		if first || at < m[oldest] {
			oldest, first = k, false
		}
	}
	delete(m, oldest)
}

// weigh returns the points of a category and how many paths of one rule count.
func (e *Engine) weigh(category string) (points, paths int) {
	switch category {
	case accesslog.AttackWebshell, accesslog.AttackRCE, accesslog.AttackScanner:
		return e.pol.Scoring.PointsHigh, pathsHigh
	case accesslog.AttackSQLi, accesslog.AttackXSS, accesslog.AttackTraversal, accesslog.AttackInclusion:
		return e.pol.Scoring.PointsMedium, pathsMedium
	case accesslog.AttackProbe:
		return e.pol.Scoring.PointsLow, pathsLow
	case accesslog.AttackBruteForce:
		return 0, pathsLogin // judged by its count
	}
	return 0, 0
}

// addEvidence keeps the latest paths of every rule, so an address cannot fill its list with what weighs little to hide
// what weighs more.
func (e *Engine) addEvidence(s *track, k evidenceKey, at, now int64) {
	ev, known := s.evidence[k]
	if !known {
		_, limit := e.weigh(k.category)
		if limit == 0 {
			return
		}
		same := 0
		var oldest evidenceKey
		for x, xe := range s.evidence {
			if x.rule != k.rule && (x.category != k.category || k.category != accesslog.AttackProbe) {
				continue
			}
			if same++; same == 1 || xe.last < s.evidence[oldest].last {
				oldest = x
			}
		}
		if same >= limit {
			delete(s.evidence, oldest)
			e.evidence--
		}
		e.evidence++
	} else if ev.last <= now-e.pol.Scoring.Window {
		ev.count = 0
	}
	ev.count++
	ev.last = max(ev.last, at)
	s.evidence[k] = ev
}

type verdict struct {
	score int
	ok    bool // enough to block the address
	login bool // but only because of password guessing
}

// score adds up the evidence inside the window and reports whether the address would be blocked. Repeating the same
// request adds nothing: every rule counts once per site and path, for a limited number of paths, and at least
// MinRequests different requests are needed. Looking for configuration and backup files alone never reaches the
// threshold. Password guessing is judged by its count.
func (e *Engine) score(s *track, now int64) verdict {
	sc := e.pol.Scoring
	oldest := now - sc.Window
	total, low := 0, 0
	for k, ev := range s.evidence {
		if ev.last <= oldest {
			continue
		}
		points, _ := e.weigh(k.category)
		if k.category == accesslog.AttackProbe {
			low += points
		} else {
			total += points
		}
	}
	total += min(low, sc.Threshold-1)
	different := 0
	for _, at := range s.targets {
		if at > oldest {
			different++
		}
	}
	guessing := s.logins.sum(now, e.slotWidth()) >= sc.LoginAttempts
	ok := total >= sc.Threshold && different >= sc.MinRequests
	if guessing {
		total += sc.Threshold
	}
	return verdict{total, ok || guessing, guessing && !ok}
}

// decide puts an address on the list because of the evidence in t.
func (e *Engine) decide(a netip.Addr, sus *suspect, t *track, v verdict, now int64, heldBy string) {
	var sites []string
	if v.login && heldBy == "" && e.pol.Mode == ModeBlock {
		sites = e.loginSites(sus, now)
	}
	e.forget(a)
	if (t == &sus.all || heldBy == HeldLogins) && sus.proven.evidence != nil {
		// Listed only; what is proven goes on adding up.
		e.suspects[a] = &suspect{last: sus.last, proven: sus.proven, sites: sus.sites, others: sus.others}
		e.evidence += len(sus.proven.evidence) + len(sus.sites)
	}
	if len(e.blocks) >= maxBlocks {
		if e.sweptAt != now { // a full list is not searched again for every request
			e.sweep(now)
		}
		if len(e.blocks) >= maxBlocks && heldBy == "" {
			e.dropHeld()
		}
		if len(e.blocks) >= maxBlocks {
			e.dropped++
			if heldBy == "" && e.pol.Mode == ModeBlock && !v.login {
				e.breakerAt = now // full of blocked addresses: somebody has to look
				e.changed, e.urgent = true, true
			}
			return
		}
	}
	o := e.offences[a]
	if o.Until < now-offenceDays*86400 {
		o.Count = 0
	}
	o.Count++
	length := e.pol.Durations[min(o.Count, len(e.pol.Durations))-1]
	o.Until = now + length
	if _, known := e.offences[a]; !known && len(e.offences) >= maxOffences {
		e.evictOffences()
	}
	if heldBy == "" { // what blocks nobody makes no later block longer
		e.offences[a] = o
	}

	w := e.slotWidth()
	d := Decision{ID: ulid.New(time.Unix(now, 0)), Address: sourceText(a), DecidedAt: now, Until: o.Until, Offence: o.Count,
		Score: v.score, AttackRequests: t.attacks.sum(now, w), LoginAttempts: t.logins.sum(now, w),
		OtherRequests: sus.others.sum(now, w), LastSeenAt: sus.last, Sites: []string{}, Evidence: []Evidence{},
		HeldBy: heldBy, Blocked: heldBy == "" && e.pol.Mode == ModeBlock}
	guessing := d.LoginAttempts >= e.pol.Scoring.LoginAttempts
	for k, ev := range t.evidence {
		if ev.last <= now-e.pol.Scoring.Window || (k.category == accesslog.AttackBruteForce && !guessing) {
			continue
		}
		d.Evidence = append(d.Evidence, Evidence{Category: k.category, Rule: k.rule, Site: k.site, Path: k.path, Requests: ev.count})
	}
	sort.Slice(d.Evidence, func(i, j int) bool {
		x, y := d.Evidence[i], d.Evidence[j]
		if rx, ry := rank(x.Category), rank(y.Category); rx != ry {
			return rx < ry
		}
		if x.Requests != y.Requests {
			return x.Requests > y.Requests
		}
		return x.Rule+x.Site+x.Path < y.Rule+y.Site+y.Path
	})
	for _, ev := range d.Evidence {
		if len(d.Sites) < maxSites && !slices.Contains(d.Sites, ev.Site) {
			d.Sites = append(d.Sites, ev.Site)
		}
	}
	if len(d.Evidence) > maxReported {
		d.Evidence = d.Evidence[:maxReported]
	}
	e.put(a, &record{Decision: d, login: v.login, seq: 1})
	e.changed, e.urgent = true, true
	if d.Blocked {
		e.version++
		if v.login {
			e.logins = append(e.logins, loginBlock{At: now, Sites: sites})
		} else {
			e.trip(a, now)
		}
	}
}

// trip opens the circuit breaker when the address just blocked was the last one the policy allows. Blocks for password
// guessing do not count, see loginSites.
func (e *Engine) trip(a netip.Addr, now int64) {
	b := e.pol.Blocking
	maps.DeleteFunc(e.recent, func(_ netip.Addr, at int64) bool { return at <= now-b.NewWindow })
	if e.recent == nil {
		e.recent = map[netip.Addr]int64{}
	}
	e.recent[network(a)] = now
	if len(e.recent) >= b.MaxNew || len(e.blocked) >= b.MaxTotal {
		e.breakerAt = now
	}
}

// dropHeld makes room for an address that is to be blocked: the listed ones nobody blocks must not keep it out.
func (e *Engine) dropHeld() {
	n := 0
	for a, r := range e.blocks {
		if r.HeldBy != "" {
			e.finish(a, r)
			if n++; n >= maxBlocks/4 {
				return
			}
		}
	}
}

// rank orders evidence for the report: what weighs most first.
func rank(category string) int {
	switch category {
	case accesslog.AttackWebshell, accesslog.AttackRCE, accesslog.AttackScanner, accesslog.AttackBruteForce:
		return 0
	case accesslog.AttackProbe:
		return 2
	}
	return 1
}

// finish moves a decision whose time is over out of the active list; it is kept until it was delivered.
func (e *Engine) finish(a netip.Addr, r *record) {
	delete(e.blocks, a)
	e.count(a, r, -1)
	e.changed = true
	if r.Blocked {
		e.version++
	}
	if r.sent == r.seq {
		return
	}
	if len(e.done) >= maxDone {
		e.done = e.done[1:]
		e.dropped++
	}
	e.done = append(e.done, r)
}

func (e *Engine) sweep(now int64) {
	e.sweptAt = now
	for a, r := range e.blocks {
		if r.Until <= now {
			e.finish(a, r)
		}
	}
	for a, s := range e.suspects {
		if s.last <= now-e.pol.Scoring.Window {
			e.forget(a)
		}
	}
	for a, o := range e.offences {
		if o.Until < now-offenceDays*86400 {
			delete(e.offences, a)
			e.changed = true
		}
	}
}

// evictSuspects makes room: first what left the window, then the addresses seen longest ago. It leaves both lists a
// quarter empty, so that a flood of addresses does not end here with every request.
func (e *Engine) evictSuspects(now int64) {
	e.sweep(now)
	full := func() bool { return len(e.suspects) > maxSuspects*3/4 || e.evidence > maxEvidence*3/4 }
	if !full() {
		return
	}
	type item struct {
		a    netip.Addr
		last int64
	}
	items := make([]item, 0, len(e.suspects))
	for a, s := range e.suspects {
		items = append(items, item{a, s.last})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].last < items[j].last })
	for _, it := range items {
		if !full() {
			break
		}
		e.forget(it.a)
	}
}

func (e *Engine) evictOffences() {
	type item struct {
		a     netip.Addr
		until int64
	}
	items := make([]item, 0, len(e.offences))
	for a, o := range e.offences {
		items = append(items, item{a, o.Until})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].until < items[j].until })
	for _, it := range items[:len(items)/4] {
		delete(e.offences, it.a)
	}
}

// Tick drops what is over. Call it regularly.
func (e *Engine) Tick() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pol != nil {
		e.sweep(e.now().Unix())
	}
}

// Status returns the summary for the heartbeat.
func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := Status{Mode: ModeOff, Tracked: len(e.suspects), Dropped: e.dropped, BreakerAt: e.breakerAt}
	if e.pol != nil {
		st.Mode, st.Version = e.pol.Mode, e.pol.Version
	}
	now := e.now().Unix()
	for _, r := range e.blocks {
		if r.Until > now && r.HeldBy == "" {
			st.Active++
		}
	}
	return st
}

// Delivery is a set of decisions being sent.
type Delivery struct {
	Decisions []Decision
	seqs      map[string]int64
}

// Pending returns up to n decisions that are new or changed since they were last delivered: new ones first, then the
// ones delivered longest ago.
func (e *Engine) Pending(n int) Delivery {
	e.mu.Lock()
	defer e.mu.Unlock()
	var recs []*record
	recs = append(recs, e.done...)
	for _, r := range e.blocks {
		if r.sent != r.seq {
			recs = append(recs, r)
		}
	}
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].sentAt != recs[j].sentAt {
			return recs[i].sentAt < recs[j].sentAt
		}
		return recs[i].ID < recs[j].ID
	})
	if len(recs) > n {
		recs = recs[:n]
	}
	d := Delivery{Decisions: []Decision{}, seqs: map[string]int64{}}
	for _, r := range recs {
		c := r.Decision
		c.Sites, c.Evidence = slices.Clone(r.Sites), slices.Clone(r.Evidence)
		d.Decisions = append(d.Decisions, c)
		d.seqs[r.ID] = r.seq
	}
	return d
}

// Ack marks a delivery as accepted by the API.
func (e *Engine) Ack(d Delivery) {
	if len(d.seqs) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now().Unix()
	for _, r := range e.blocks {
		if s, ok := d.seqs[r.ID]; ok {
			r.sent, r.sentAt = s, now
		}
	}
	e.done = slices.DeleteFunc(e.done, func(r *record) bool {
		s, ok := d.seqs[r.ID]
		return ok && s == r.seq
	})
	e.changed = true
}

// stateFile is what survives a restart. Evidence that did not lead to a decision is not stored.
type stateFile struct {
	Mode      string                 `json:"mode"` // "" = written by a version that only observed
	Since     int64                  `json:"since,omitempty"`
	BreakerAt int64                  `json:"breaker_at,omitempty"`
	Recent    map[netip.Addr]int64   `json:"recent,omitempty"`
	Logins    []loginBlock           `json:"logins,omitempty"`
	Blocks    []savedRecord          `json:"blocks"`
	Done      []savedRecord          `json:"done"`
	Offences  map[netip.Addr]offence `json:"offences"`
}

type savedRecord struct {
	Decision
	Sent bool `json:"sent,omitempty"` // delivered as it is
}

// Save writes the state if it changed: always when force is set, otherwise only when a new decision is waiting.
func (e *Engine) Save(path string, force bool) error {
	e.mu.Lock()
	if e.pol == nil || !e.changed || (!force && !e.urgent) {
		e.mu.Unlock()
		return nil
	}
	f := stateFile{Mode: e.pol.Mode, Since: e.pol.since(), BreakerAt: e.breakerAt, Recent: maps.Clone(e.recent), Logins: slices.Clone(e.logins), Blocks: []savedRecord{}, Done: []savedRecord{}, Offences: maps.Clone(e.offences)}
	for _, r := range e.blocks {
		f.Blocks = append(f.Blocks, savedRecord{r.Decision, r.sent == r.seq})
	}
	for _, r := range e.done {
		f.Done = append(f.Done, savedRecord{r.Decision, false})
	}
	b, err := json.Marshal(f)
	e.changed, e.urgent = false, false
	e.mu.Unlock()
	if err == nil {
		err = fsutil.WriteFileAtomic(path, b, 0o600)
	}
	if err != nil {
		e.mu.Lock()
		e.changed = true
		e.mu.Unlock()
	}
	return err
}

// Load restores the state written by Save; call it after SetPolicy. A missing file is not an error. Nobody is blocked
// after a restart: those decisions end here, and only a new attack blocks the address again. The circuit breaker stays
// open, otherwise restarting would close it.
func (e *Engine) Load(path string) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var f stateFile
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pol == nil {
		return nil
	}
	if f.Mode == "" {
		f.Mode = ModeObserve
	}
	same := f.Mode == e.pol.Mode && f.Since == e.pol.since()
	for _, s := range f.Blocks {
		p, err := parseNetwork(s.Address)
		if err != nil || len(e.blocks) >= maxBlocks {
			continue
		}
		r := &record{Decision: s.Decision, seq: 1}
		if s.Sent {
			r.sent = 1
		}
		a := source(p.Addr())
		e.put(a, r)
		if !same {
			e.end(a, r, EndedSettings)
		} else if r.Blocked {
			e.end(a, r, EndedRestart)
		}
	}
	for _, s := range f.Done {
		if len(e.done) < maxDone {
			e.done = append(e.done, &record{Decision: s.Decision, seq: 1})
		}
	}
	if same {
		e.breakerAt, e.recent, e.logins = f.BreakerAt, f.Recent, f.Logins
	}
	for a, o := range f.Offences {
		if same && len(e.offences) < maxOffences {
			e.offences[a] = o
		}
	}
	e.dropExempt()
	e.sweep(e.now().Unix())
	return nil
}
