package accesslog

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Report sizes (protocol §16.2): what one site sends per period at most.
const (
	TopSourcesN    = 10
	TopPathsN      = 20
	TopNotFoundN   = 10
	TopErrorsN     = 10
	TopUserAgentsN = 10
	TopReferersN   = 10
	TopAttackersN  = 50
	MaxSites       = 500
	MaxMinutes     = 120 // per site per period; older minutes of a late line burst are counted as late
	// BruteForceAttempts is the number of login attempts from one address in one period that counts as brute force.
	BruteForceAttempts = 20

	trackSources   = 512
	trackPaths     = 1024
	trackRefs      = 256
	trackAttackers = 512
)

// Traffic is the traffic section of a metrics sample: what the access logs recorded since the previous one.
type Traffic struct {
	PeriodSeconds int64  `json:"period_seconds"`
	Sites         []Site `json:"sites"`
	Truncated     bool   `json:"truncated"` // more than MaxSites sites had traffic; the busiest are sent
}

// Site is one site's summary for the period.
type Site struct {
	Domain             string           `json:"domain"`
	Proxy              string           `json:"proxy"`   // none | cloudflare | proxy
	RealIP             string           `json:"real_ip"` // direct | logged | missing
	Requests           int64            `json:"requests"`
	Bytes              int64            `json:"bytes"`
	WithQuery          int64            `json:"with_query"`
	BadRequests        int64            `json:"bad_requests"`
	UnresolvedRequests int64            `json:"unresolved_requests"`
	UniqueSources      int64            `json:"unique_sources"`
	Methods            map[string]int64 `json:"methods"`
	Minutes            []Minute         `json:"minutes"`
	TopSources         []Source         `json:"top_sources"`
	TopPaths           []PathCount      `json:"top_paths"`
	NotFoundPaths      []PathCount      `json:"not_found_paths"`
	ErrorPaths         []PathCount      `json:"error_paths"`
	UserAgents         []UACount        `json:"user_agents"`
	Referers           []HostCount      `json:"referers"`
	Attacks            []AttackCount    `json:"attacks"`
	Attackers          []Attacker       `json:"attackers"`
	LinesMalformed     int64            `json:"lines_malformed"`
	LinesOversized     int64            `json:"lines_oversized"`
	LinesLate          int64            `json:"lines_late"`
	BytesSkipped       int64            `json:"bytes_skipped"` // the log grew faster than the read limit
}

// Minute is the per-minute series. Status maps a status code to its request count.
type Minute struct {
	At       int64            `json:"at"`
	Requests int64            `json:"requests"`
	Bytes    int64            `json:"bytes"`
	Status   map[string]int64 `json:"status"`
}

// Source is one of the busiest visitor addresses (full address, §16.2).
type Source struct {
	Address      string `json:"address"`
	Requests     int64  `json:"requests"`
	ClientErrors int64  `json:"client_errors"`
	ServerErrors int64  `json:"server_errors"`
	Bytes        int64  `json:"bytes"`
	Attacks      int64  `json:"attacks"`
}

// PathCount is a masked path and its request count.
type PathCount struct {
	Path     string `json:"path"`
	Requests int64  `json:"requests"`
}

// UACount is a User-Agent class and family.
type UACount struct {
	Class    string `json:"class"`
	Family   string `json:"family"`
	Requests int64  `json:"requests"`
}

// HostCount is an external referer host.
type HostCount struct {
	Host     string `json:"host"`
	Requests int64  `json:"requests"`
}

// AttackCount counts the requests that fired a rule.
type AttackCount struct {
	Category string `json:"category"`
	Rule     string `json:"rule"`
	Requests int64  `json:"requests"`
}

// Attacker is an address that sent attack requests or brute-forced a login in the period.
type Attacker struct {
	Address       string   `json:"address"`
	Requests      int64    `json:"requests"`
	LoginAttempts int64    `json:"login_attempts"`
	Categories    []string `json:"categories"`
}

type sourceData struct{ c4, c5, bytes, attacks int64 }

type attackerData struct {
	attacks int64
	logins  int64
	cats    map[string]bool
}

type siteAgg struct {
	requests, bytes, withQuery, badReq, unresolved, viaCF, viaProxy int64
	malformed, oversized, late, skippedBytes                        int64
	methods                                                         map[string]int64
	minutes                                                         map[int64]*Minute
	sources                                                         *TopK[sourceData]
	uniq                                                            HLL
	paths, notFound, errors                                         *TopK[struct{}]
	uas                                                             map[[2]string]int64
	refs                                                            *TopK[struct{}]
	attacks                                                         map[[2]string]int64
	attackers                                                       *TopK[attackerData]
}

func newSiteAgg() *siteAgg {
	return &siteAgg{
		methods:   map[string]int64{},
		minutes:   map[int64]*Minute{},
		sources:   NewTopK[sourceData](trackSources),
		paths:     NewTopK[struct{}](trackPaths),
		notFound:  NewTopK[struct{}](trackPaths / 2),
		errors:    NewTopK[struct{}](trackPaths / 2),
		uas:       map[[2]string]int64{},
		refs:      NewTopK[struct{}](trackRefs),
		attacks:   map[[2]string]int64{},
		attackers: NewTopK[attackerData](trackAttackers),
	}
}

// Aggregator sums the parsed lines of every log per site. Not safe for concurrent use.
type Aggregator struct {
	Proxies *Proxies
	Now     func() time.Time // nil = time.Now
	// OnRequest, when set, is called for every request whose visitor address is known. The value and its Matches
	// are reused for the next request.
	OnRequest func(*Request)
	req       Request
	sites     map[string]*siteAgg
	matches   []Match
	// User-Agents and request targets repeat a lot: their classification is cached, and a cache is cleared when it
	// is full.
	uaCache     map[string]uaInfo
	targetCache map[string][]Match
}

// Request is one request as the address scoring sees it (§18).
type Request struct {
	Addr    netip.Addr
	At      time.Time
	Site    string
	Path    string // masked, without the query string
	Target  string // as logged; never leaves the server
	Matches []Match
	Login   bool // a POST to a known login endpoint
	// What blocking needs to know about a request with a match or a login (§18.6).
	Direct     bool // Addr is the address that connected, not one from a header
	Deliberate bool // no page can have made a visitor's browser send it
	OwnLogin   bool // a login sent from a page of the site itself; proves nothing else, that page chose the rest of the request
}

type uaInfo struct {
	class, family string
	attacks       []Match
}

const cacheSize = 4096

func (a *Aggregator) ua(ua string) uaInfo {
	if c, ok := a.uaCache[ua]; ok {
		return c
	}
	var c uaInfo
	c.class, c.family = ClassifyUA(ua)
	if c.class == UAScanner {
		c.attacks = append(c.attacks, Match{Category: AttackScanner, Rule: "scanner-" + strings.ToLower(c.family)})
	}
	c.attacks = mergeUA(c.attacks, detectUA(ua))
	if a.uaCache == nil || len(a.uaCache) >= cacheSize {
		a.uaCache = make(map[string]uaInfo, cacheSize)
	}
	a.uaCache[ua] = c
	return c
}

func (a *Aggregator) targetAttacks(target string) []Match {
	if m, ok := a.targetCache[target]; ok {
		return m
	}
	m := detectTarget(target)
	if a.targetCache == nil || len(a.targetCache) >= cacheSize {
		a.targetCache = make(map[string][]Match, cacheSize)
	}
	a.targetCache[target] = m
	return m
}

// NewAggregator returns an empty aggregator.
func NewAggregator(p *Proxies) *Aggregator {
	if p == nil {
		p = NewProxies(nil, nil)
	}
	return &Aggregator{Proxies: p, sites: map[string]*siteAgg{}}
}

func (a *Aggregator) site(domain string) *siteAgg {
	s, ok := a.sites[domain]
	if !ok {
		s = newSiteAgg()
		a.sites[domain] = s
	}
	return s
}

// NormalizeDomain lower-cases a host and drops the port and a trailing dot.
func NormalizeDomain(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			h = h[1:i]
		}
	} else if i := strings.LastIndexByte(h, ':'); i > 0 && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}

var knownMethods = map[string]bool{"GET": true, "POST": true, "HEAD": true, "PUT": true, "DELETE": true,
	"PATCH": true, "OPTIONS": true, "CONNECT": true, "TRACE": true, "PROPFIND": true}

// Add counts one parsed request. domain is the site the log belongs to; "" = take it from the logged host.
func (a *Aggregator) Add(domain string, e *Entry) {
	if domain == "" {
		domain = NormalizeDomain(e.Host)
	}
	if domain == "" || domain == "-" {
		domain = "_"
	}
	s := a.site(domain)
	s.requests++
	s.bytes += e.Bytes

	at := e.Time
	if at.IsZero() {
		at = a.now()
	}
	min := at.Unix() / 60 * 60
	m, ok := s.minutes[min]
	if !ok {
		if len(s.minutes) >= MaxMinutes {
			s.late++
		} else {
			m = &Minute{At: min, Status: map[string]int64{}}
			s.minutes[min] = m
		}
	}
	if m != nil {
		m.Requests++
		m.Bytes += e.Bytes
		m.Status[strconv.Itoa(e.Status)]++
	}

	if e.BadReq {
		s.badReq++
		s.methods["OTHER"]++
	} else if knownMethods[e.Method] {
		s.methods[e.Method]++
	} else {
		s.methods["OTHER"]++
	}

	c := a.Proxies.Resolve(e)
	switch {
	case c.Cloudflare:
		s.viaCF++
	case c.Proxied:
		s.viaProxy++
	}
	addr := ""
	if c.Addr.IsValid() {
		addr = c.Addr.String()
		s.uniq.Add(addr)
	} else {
		s.unresolved++
	}

	ua := a.ua(e.UserAgent)
	s.uas[[2]string{ua.class, ua.family}]++

	var path string
	if !e.BadReq {
		var hasQuery bool
		path, hasQuery = SplitTarget(e.Target)
		if hasQuery {
			s.withQuery++
		}
		path = MaskPath(path)
		s.paths.Add(path, 1)
		switch {
		case e.Status == 404:
			s.notFound.Add(path, 1)
		case e.Status >= 500:
			s.errors.Add(path, 1)
		}
		if h := RefererHost(e.Referer, domain); h != "" {
			s.refs.Add(h, 1)
		}
	}

	a.matches = append(a.matches[:0], a.targetAttacks(e.Target)...)
	a.matches = mergeUA(a.matches, ua.attacks)
	for _, mt := range a.matches {
		s.attacks[[2]string{mt.Category, mt.Rule}]++
	}
	login := !e.BadReq && IsLoginAttempt(e.Method, path)
	if a.OnRequest != nil && c.Addr.IsValid() {
		a.req = Request{Addr: c.Addr, At: at, Site: domain, Path: path, Target: e.Target, Matches: a.matches, Login: login}
		if login || len(a.matches) > 0 {
			a.req.Direct = e.direct && !c.Proxied
			a.req.Deliberate = !e.BadReq && writtenByHand(e.Target)
			a.req.OwnLogin = login && ownLogin(e, domain)
		}
		a.OnRequest(&a.req)
	}

	if addr != "" {
		d := s.sources.Add(addr, 1)
		d.bytes += e.Bytes
		switch {
		case e.Status >= 500:
			d.c5++
		case e.Status >= 400:
			d.c4++
		}
		if len(a.matches) > 0 {
			d.attacks++
		}
		if len(a.matches) > 0 || login {
			ad := s.attackers.Add(addr, 1)
			if ad.cats == nil {
				ad.cats = map[string]bool{}
			}
			if len(a.matches) > 0 {
				ad.attacks++
			}
			if login {
				ad.logins++
			}
			for _, mt := range a.matches {
				ad.cats[mt.Category] = true
			}
		}
	}
}

// Skip counts what could not be read from a site's log: malformed and oversized lines, and bytes jumped over
// because the log grew faster than the read limit.
func (a *Aggregator) Skip(domain string, malformed, oversized, skippedBytes int64) {
	if malformed == 0 && oversized == 0 && skippedBytes == 0 {
		return
	}
	s := a.site(domain)
	s.malformed += malformed
	s.oversized += oversized
	s.skippedBytes += skippedBytes
}

func (a *Aggregator) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Empty reports whether nothing was counted since the last Flush.
func (a *Aggregator) Empty() bool { return len(a.sites) == 0 }

// Flush returns the period's summary and starts a new period. It returns nil when nothing was counted.
func (a *Aggregator) Flush(periodSeconds int64) *Traffic {
	if len(a.sites) == 0 {
		return nil
	}
	t := &Traffic{PeriodSeconds: periodSeconds, Sites: make([]Site, 0, len(a.sites))}
	for domain, s := range a.sites {
		t.Sites = append(t.Sites, s.report(domain))
	}
	sort.Slice(t.Sites, func(i, j int) bool {
		if t.Sites[i].Requests != t.Sites[j].Requests {
			return t.Sites[i].Requests > t.Sites[j].Requests
		}
		return t.Sites[i].Domain < t.Sites[j].Domain
	})
	if len(t.Sites) > MaxSites {
		t.Sites, t.Truncated = t.Sites[:MaxSites], true
	}
	a.sites = map[string]*siteAgg{}
	return t
}

func (s *siteAgg) report(domain string) Site {
	out := Site{
		Domain: domain, Requests: s.requests, Bytes: s.bytes, WithQuery: s.withQuery, BadRequests: s.badReq,
		UnresolvedRequests: s.unresolved, Methods: s.methods, LinesMalformed: s.malformed,
		LinesOversized: s.oversized, LinesLate: s.late, BytesSkipped: s.skippedBytes,
		Minutes: []Minute{}, TopSources: []Source{}, TopPaths: []PathCount{}, NotFoundPaths: []PathCount{},
		ErrorPaths: []PathCount{}, UserAgents: []UACount{}, Referers: []HostCount{}, Attacks: []AttackCount{},
		Attackers: []Attacker{},
	}
	if s.requests > s.unresolved {
		out.UniqueSources = min(s.uniq.Estimate(), s.requests-s.unresolved)
		if out.UniqueSources < 1 {
			out.UniqueSources = 1
		}
	}
	proxied := s.viaCF + s.viaProxy
	switch {
	case s.requests > 0 && s.viaCF*2 >= s.requests:
		out.Proxy = "cloudflare"
	case s.requests > 0 && proxied*2 >= s.requests:
		out.Proxy = "proxy"
	default:
		out.Proxy = "none"
	}
	switch {
	case out.Proxy == "none":
		out.RealIP = "direct"
	case s.unresolved*2 > proxied:
		out.RealIP = "missing"
	default:
		out.RealIP = "logged"
	}
	for _, m := range s.minutes {
		out.Minutes = append(out.Minutes, *m)
	}
	sort.Slice(out.Minutes, func(i, j int) bool { return out.Minutes[i].At < out.Minutes[j].At })
	for _, it := range s.sources.Top(TopSourcesN) {
		out.TopSources = append(out.TopSources, Source{Address: it.Key, Requests: it.Count, ClientErrors: it.Data.c4,
			ServerErrors: it.Data.c5, Bytes: it.Data.bytes, Attacks: it.Data.attacks})
	}
	out.TopPaths = pathCounts(s.paths.Top(TopPathsN))
	out.NotFoundPaths = pathCounts(s.notFound.Top(TopNotFoundN))
	out.ErrorPaths = pathCounts(s.errors.Top(TopErrorsN))
	for k, n := range s.uas {
		out.UserAgents = append(out.UserAgents, UACount{Class: k[0], Family: k[1], Requests: n})
	}
	sort.Slice(out.UserAgents, func(i, j int) bool {
		a, b := out.UserAgents[i], out.UserAgents[j]
		if a.Requests != b.Requests {
			return a.Requests > b.Requests
		}
		return a.Class+a.Family < b.Class+b.Family
	})
	if len(out.UserAgents) > TopUserAgentsN {
		out.UserAgents = out.UserAgents[:TopUserAgentsN]
	}
	for _, it := range s.refs.Top(TopReferersN) {
		out.Referers = append(out.Referers, HostCount{Host: it.Key, Requests: it.Count})
	}

	// brute force: an address with many login attempts in the period
	var brute int64
	for _, it := range s.attackers.Top(trackAttackers) {
		if it.Data.logins >= BruteForceAttempts {
			brute += it.Data.logins
		}
	}
	if brute > 0 {
		s.attacks[[2]string{AttackBruteForce, "brute-force-login"}] += brute
	}
	for k, n := range s.attacks {
		out.Attacks = append(out.Attacks, AttackCount{Category: k[0], Rule: k[1], Requests: n})
	}
	sort.Slice(out.Attacks, func(i, j int) bool {
		a, b := out.Attacks[i], out.Attacks[j]
		if a.Requests != b.Requests {
			return a.Requests > b.Requests
		}
		return a.Rule < b.Rule
	})
	var attackers []Attacker
	for _, it := range s.attackers.Top(trackAttackers) {
		d := it.Data
		if d.attacks == 0 && d.logins < BruteForceAttempts {
			continue // a few logins are normal use
		}
		cats := make([]string, 0, len(d.cats)+1)
		for c := range d.cats {
			cats = append(cats, c)
		}
		if d.logins >= BruteForceAttempts {
			cats = append(cats, AttackBruteForce)
		}
		sort.Strings(cats)
		attackers = append(attackers, Attacker{Address: it.Key, Requests: d.attacks, LoginAttempts: d.logins, Categories: cats})
	}
	sort.SliceStable(attackers, func(i, j int) bool {
		return attackers[i].Requests+attackers[i].LoginAttempts > attackers[j].Requests+attackers[j].LoginAttempts
	})
	if len(attackers) > TopAttackersN {
		attackers = attackers[:TopAttackersN]
	}
	if attackers != nil {
		out.Attackers = attackers
	}
	return out
}

func pathCounts(items []Item[struct{}]) []PathCount {
	out := make([]PathCount, 0, len(items))
	for _, it := range items {
		out = append(out, PathCount{Path: it.Key, Requests: it.Count})
	}
	return out
}
