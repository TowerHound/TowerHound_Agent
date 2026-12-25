package ips

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
)

var start = time.Unix(1798100000, 0)

type bench struct {
	t   *testing.T
	e   *Engine
	now time.Time
	// The requests that follow come through a proxy, or can be caused by a page on another site.
	proxied, caused bool
}

func testPolicy(change func(*Policy)) *Policy {
	p := &Policy{Version: strings.Repeat("a", 64), Mode: ModeObserve,
		Scoring:   Scoring{Window: 600, Threshold: 100, MinRequests: 3, LoginAttempts: 20, PointsHigh: 40, PointsMedium: 25, PointsLow: 10},
		Durations: []int64{3600, 86400, 604800}}
	if change != nil {
		change(p)
	}
	return p
}

func newBench(t *testing.T, change func(*Policy)) *bench {
	t.Helper()
	b := &bench{t: t, e: New(), now: start}
	b.e.Now = func() time.Time { return b.now }
	if err := b.e.SetPolicy(testPolicy(change)); err != nil {
		t.Fatal(err)
	}
	return b
}

// get sends a GET through the real rules.
func (b *bench) get(addr, target, ua string) {
	class, family := accesslog.ClassifyUA(ua)
	path, _ := accesslog.SplitTarget(target)
	b.e.Observe(&accesslog.Request{Addr: netip.MustParseAddr(addr), At: b.now, Site: "shop.example", Path: accesslog.MaskPath(path),
		Direct: !b.proxied, Deliberate: !b.caused, Target: target, Matches: accesslog.DetectAttacks(target, ua, class, family, nil)})
}

func (b *bench) login(addr string) { b.loginAt(addr, "shop.example") }

func (b *bench) loginAt(addr, site string) {
	b.e.Observe(&accesslog.Request{Addr: netip.MustParseAddr(addr), At: b.now, Site: site, Path: "/wp-login.php", Target: "/wp-login.php", Login: true,
		Direct: !b.proxied, OwnLogin: !b.caused})
}

func (b *bench) decisions() []Decision { return b.e.Pending(100).Decisions }

// counted checks the numbers the engine keeps against the list itself.
func (b *bench) counted() {
	b.t.Helper()
	logins, blocked := 0, map[netip.Addr]int{}
	for a, r := range b.e.blocks {
		if r.Blocked && r.login {
			logins++
		} else if r.Blocked {
			blocked[network(a)]++
		}
	}
	if logins != b.e.blockedLogins || !maps.Equal(blocked, b.e.blocked) {
		b.t.Fatalf("%d logins and %v blocked, counted %d and %v", logins, blocked, b.e.blockedLogins, b.e.blocked)
	}
}

func (b *bench) want(n int, what string) []Decision {
	b.t.Helper()
	d := b.decisions()
	if len(d) != n {
		b.t.Fatalf("%s: %d decisions, want %d: %+v", what, len(d), n, d)
	}
	return d
}

const browser = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"

// attack sends requests that reach the threshold.
func (b *bench) attack(addr string) {
	for _, p := range []string{"/wso.php", "/alfa.php", "/c99.php"} {
		b.get(addr, p, browser)
	}
}

func TestOneRequestIsNeverEnough(t *testing.T) {
	b := newBench(t, nil)
	// One request that fires web shell, command injection, traversal, SQL injection and scanner rules at once.
	worst := "/wso.php?a=../../etc/passwd&b=;wget+http://x&c='+union+select+1&d=<script>"
	b.get("203.0.113.1", worst, "sqlmap/1.8")
	b.want(0, "one request")
	for range 500 {
		b.get("203.0.113.1", worst, "sqlmap/1.8")
	}
	b.want(0, "the same request repeated")
}

func TestProbingAloneIsNotEnough(t *testing.T) {
	b := newBench(t, nil)
	for _, p := range []string{"/.env", "/.git/config", "/wp-config.php.bak", "/backup.sql", "/db.zip", "/phpmyadmin/", "/server-status",
		"/actuator/env", "/_profiler/x", "/.aws/credentials", "/config.json.old", "/site.tar.gz"} {
		for i := range 5 {
			b.get("203.0.113.1", fmt.Sprintf("%s?%d", p, i), browser)
		}
	}
	b.want(0, "configuration and backup probes")
	// The policy cannot change that either.
	b2 := newBench(t, func(p *Policy) { p.Scoring.PointsLow = 100; p.Scoring.Threshold = 50 })
	for i := range 50 {
		b2.get("203.0.113.1", fmt.Sprintf("/%d/.env", i), browser)
	}
	b2.want(0, "probes with raised points")
}

func TestOneMisfiringRuleIsNotEnough(t *testing.T) {
	b := newBench(t, nil)
	for i := range 200 {
		b.get("203.0.113.1", fmt.Sprintf("/page-%c%c?img=<img src=x>&n=%d", 'a'+i%26, 'a'+i/26, i), browser)
	}
	b.want(0, "a single medium rule on many paths")
}

func TestEvidenceAddsUpInsideTheWindow(t *testing.T) {
	b := newBench(t, nil)
	b.get("203.0.113.1", "/", browser)
	b.get("203.0.113.1", "/wso.php", browser)
	b.get("203.0.113.1", "/about", browser)
	b.now = b.now.Add(4 * time.Minute)
	b.get("203.0.113.1", "/alfa.php", browser)
	b.want(0, "two pieces")
	b.now = b.now.Add(4 * time.Minute)
	b.get("203.0.113.1", "/x?id=1'+or+1=1+union+select+1", browser)
	d := b.want(1, "three pieces in 8 minutes")[0]
	if d.Address != "203.0.113.1" || d.Score != 105 || d.AttackRequests != 3 || d.OtherRequests != 1 || d.Offence != 1 ||
		d.Until-d.DecidedAt != 3600 || len(d.Evidence) != 3 || d.Sites[0] != "shop.example" || d.Evidence[0].Category != accesslog.AttackWebshell {
		t.Fatalf("decision %+v", d)
	}
	for _, ev := range d.Evidence {
		if strings.ContainsAny(ev.Path, "?'") {
			t.Fatalf("query string in the report: %+v", ev)
		}
	}

	// The same pieces spread over more than the window never meet.
	b = newBench(t, nil)
	for _, p := range []string{"/wso.php", "/alfa.php", "/c99.php", "/r57.php"} {
		b.get("203.0.113.1", p, browser)
		b.now = b.now.Add(6 * time.Minute)
	}
	b.want(0, "evidence older than the window")
}

func TestPasswordGuessing(t *testing.T) {
	b := newBench(t, nil)
	for range 19 {
		b.login("203.0.113.1")
	}
	b.want(0, "19 attempts")
	b.now = b.now.Add(11 * time.Minute)
	b.login("203.0.113.1")
	b.want(0, "the 20th after the window")
	for range 19 {
		b.now = b.now.Add(10 * time.Second)
		b.login("203.0.113.1")
	}
	d := b.want(1, "20 attempts in the window")[0]
	if d.LoginAttempts != 20 || d.Evidence[0].Category != accesslog.AttackBruteForce {
		t.Fatalf("decision %+v", d)
	}
}

func TestDurationsAndStoppedRequests(t *testing.T) {
	b := newBench(t, nil)
	for i, want := range []int64{3600, 86400, 604800, 604800} {
		b.attack("203.0.113.1")
		del := b.e.Pending(100)
		if len(del.Decisions) != 1 {
			t.Fatalf("round %d: %+v", i, del.Decisions)
		}
		d := del.Decisions[0]
		if d.Until-d.DecidedAt != want || d.Offence != i+1 {
			t.Fatalf("round %d: %+v", i, d)
		}
		b.now = b.now.Add(time.Minute)
		b.get("203.0.113.1", "/", browser)
		b.attack("203.0.113.1")
		b.e.Ack(del)
		again := b.want(1, "counts changed after the delivery")[0]
		if again.ID != d.ID || again.StoppedRequests != 4 {
			t.Fatalf("round %d: %+v", i, again)
		}
		b.e.Ack(b.e.Pending(100))
		b.want(0, "delivered")
		b.now = time.Unix(d.Until, 0).Add(time.Second)
		b.e.Tick()
		b.want(0, "ended and delivered")
	}
	b.now = b.now.Add(31 * 24 * time.Hour)
	b.attack("203.0.113.1")
	if d := b.want(1, "after a quiet month")[0]; d.Offence != 1 || d.Until-d.DecidedAt != 3600 {
		t.Fatalf("offences not forgotten: %+v", d)
	}
}

func TestExemptions(t *testing.T) {
	b := newBench(t, func(p *Policy) {
		p.Exempt = Exempt{Panel: []string{"203.0.113.10", "2001:db8:1:2::/64"}, Server: []string{"203.0.113.20"},
			Bots: []string{"198.51.100.0/27", "2001:db8:b07::/64"}, Allow: []string{"203.0.113.64/26", "203.0.113.30"}}
	})
	b.e.SetOwnAddresses([]netip.Addr{netip.MustParseAddr("203.0.113.40"), netip.MustParseAddr("::ffff:203.0.113.41")})
	for addr, reason := range map[string]string{
		"203.0.113.10": ExemptPanel, "2001:db8:1:2:aaaa::1": ExemptPanel, "203.0.113.20": ExemptServer,
		"203.0.113.40": ExemptServer, "203.0.113.41": ExemptServer,
		"198.51.100.31": ExemptBot, "2001:db8:b07::9": ExemptBot, "203.0.113.30": ExemptAllow, "203.0.113.65": ExemptAllow,
		"10.1.2.3": ExemptPrivate, "172.16.0.9": ExemptPrivate, "192.168.1.1": ExemptPrivate, "127.0.0.1": ExemptPrivate, "::1": ExemptPrivate,
		"100.64.3.4": ExemptPrivate, "169.254.1.1": ExemptPrivate, "fd00::1": ExemptPrivate, "fe80::1": ExemptPrivate,
		"104.16.0.1": ExemptCloudflare, "2606:4700::1": ExemptCloudflare,
	} {
		b.attack(addr)
		for range 30 {
			b.login(addr)
		}
		if got := b.e.ExemptReason(netip.MustParseAddr(addr)); got != reason {
			t.Errorf("%s: exempt %q, want %q", addr, got, reason)
		}
	}
	b.want(0, "exempt addresses")
	// Neighbours of the exempt networks, and a crawler by User-Agent only, are scored.
	for _, addr := range []string{"203.0.113.11", "2001:db8:1:3::1", "198.51.100.32", "203.0.113.128", "100.128.0.1"} {
		for _, p := range []string{"/wso.php", "/alfa.php", "/c99.php"} {
			b.get(addr, p, "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
		}
	}
	b.want(5, "addresses that are not exempt")
}

func TestNewExemptionEndsADecision(t *testing.T) {
	b := newBench(t, nil)
	b.attack("203.0.113.1")
	b.e.Ack(b.e.Pending(100))
	b.now = b.now.Add(time.Minute)
	if err := b.e.SetPolicy(testPolicy(func(p *Policy) { p.Exempt.Allow = []string{"203.0.113.1"} })); err != nil {
		t.Fatal(err)
	}
	d := b.want(1, "ended decision")[0]
	if d.Until != b.now.Unix() || b.e.Status().Active != 0 {
		t.Fatalf("decision %+v, status %+v", d, b.e.Status())
	}
	b.attack("203.0.113.1")
	b.want(1, "no new decision")
}

func TestOffAndOldLines(t *testing.T) {
	b := newBench(t, nil)
	b.e.SetPolicy(nil)
	b.attack("203.0.113.1")
	b.want(0, "without a policy")
	b.e.SetPolicy(testPolicy(func(p *Policy) { p.Mode = ModeOff }))
	b.attack("203.0.113.1")
	b.want(0, "mode off")

	b = newBench(t, nil)
	now := b.now
	b.e.Now = func() time.Time { return now.Add(time.Hour) } // the lines are an hour old
	b.attack("203.0.113.1")
	b.e.Now = func() time.Time { return now.Add(-time.Hour) } // and an hour ahead
	b.attack("203.0.113.1")
	b.want(0, "lines outside the window")
}

func TestStateSurvivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ips-state.json")
	b := newBench(t, nil)
	b.attack("203.0.113.1")
	b.attack("203.0.113.2")
	first := b.e.Pending(1)
	b.e.Ack(first)
	if err := b.e.Save(path, false); err != nil {
		t.Fatal(err)
	}
	r := newBench(t, nil)
	r.now = b.now.Add(time.Minute)
	if err := r.e.Load(path); err != nil {
		t.Fatal(err)
	}
	if d := r.want(1, "only the undelivered one")[0]; d.ID == first.Decisions[0].ID {
		t.Fatalf("delivered decision sent again: %+v", d)
	}
	r.attack(first.Decisions[0].Address)
	if st := r.e.Status(); st.Active != 2 || st.Tracked != 0 {
		t.Fatalf("status %+v", st)
	}
	r.now = r.now.Add(2 * time.Hour)
	r.attack("203.0.113.1")
	found := false
	for _, d := range r.decisions() {
		found = found || d.Address == "203.0.113.1" && d.Offence == 2
	}
	if !found {
		t.Fatalf("the first offence was forgotten: %+v", r.decisions())
	}
}

func TestMemoryIsBounded(t *testing.T) {
	b := newBench(t, nil)
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}).Next() }
	m := []accesslog.Match{{Category: accesslog.AttackSQLi, Rule: "sqli-union"}}
	for i := range maxSuspects + 5000 {
		a := addr(i)
		b.e.Observe(&accesslog.Request{Addr: a, At: b.now, Site: "s", Path: "/", Target: "/", Matches: m})
	}
	if n := b.e.Status().Tracked; n > maxSuspects {
		t.Fatalf("%d tracked", n)
	}
	one := netip.MustParseAddr("203.0.113.9")
	for i := range 10000 {
		b.e.Observe(&accesslog.Request{Addr: one, At: b.now, Site: "s", Path: fmt.Sprint("/", i), Target: fmt.Sprint("/", i), Matches: m})
	}
	if s := b.e.suspects[one]; len(s.all.evidence) != pathsMedium || len(s.all.targets) != 3 {
		t.Fatalf("%d evidence, %d targets", len(s.all.evidence), len(s.all.targets))
	}
}

// evidenceHeld counts what the engine's own total must say.
func (b *bench) evidenceHeld() int {
	n := 0
	for _, s := range b.e.suspects {
		n += len(s.all.evidence) + len(s.proven.evidence)
	}
	if n != b.e.evidence {
		b.t.Fatalf("%d pieces of evidence held, the total says %d", n, b.e.evidence)
	}
	return n
}

func TestEvidenceIsBoundedOverAllAddresses(t *testing.T) {
	b := newBench(t, nil)
	var m []accesslog.Match
	for i := range 30 {
		m = append(m, accesslog.Match{Category: accesslog.AttackSQLi, Rule: fmt.Sprint("rule-", i)})
	}
	for i := range 10000 {
		a := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		b.e.Observe(&accesslog.Request{Addr: a, At: b.now, Site: "s", Path: "/", Target: "/", Matches: m})
		if b.e.evidence > maxEvidence {
			t.Fatalf("%d pieces of evidence", b.e.evidence)
		}
	}
	if n := b.evidenceHeld(); n < maxEvidence/2 {
		t.Fatalf("only %d pieces of evidence left", n)
	}
	b.attack("203.0.113.1")
	b.want(1, "an attack during the flood")
	b.now = b.now.Add(time.Hour)
	b.e.Tick()
	if n := b.evidenceHeld(); n != 0 {
		t.Fatalf("%d pieces of evidence after the window", n)
	}
}

func TestCheapRequestsDoNotHideAnAttack(t *testing.T) {
	b := newBench(t, nil)
	for i := range 500 {
		b.get("203.0.113.1", fmt.Sprintf("/%d/.env", i), browser)
		b.get("203.0.113.1", fmt.Sprintf("/p%d?q='+union+select+1", i), browser)
	}
	b.want(0, "cheap requests")
	b.attack("203.0.113.1")
	if d := b.want(1, "the attack behind them")[0]; d.Evidence[0].Category != accesslog.AttackWebshell {
		t.Fatalf("%+v", d.Evidence)
	}
}

func TestManyDifferentRequestsCanBeRequired(t *testing.T) {
	b := newBench(t, func(p *Policy) { p.Scoring.MinRequests = 100 })
	for i := range 99 {
		b.get("203.0.113.1", fmt.Sprintf("/%d/wso.php", i), browser)
	}
	b.want(0, "99 of 100")
	b.get("203.0.113.1", "/wso.php", browser)
	b.want(1, "100 different requests")
}

func TestIPv6IsJudgedPerNetwork(t *testing.T) {
	b := newBench(t, func(p *Policy) { p.Exempt.Allow = []string{"2001:db8:5:5::9", "203.0.113.0/24"} })
	b.e.SetOwnAddresses([]netip.Addr{netip.MustParseAddr("2001:db8:6:6::1")})
	for i := range 5000 {
		b.get(fmt.Sprintf("2001:db8:1:2:%x::%x", i+1, i), fmt.Sprintf("/%d/wso.php", i), browser)
	}
	d := b.want(1, "a new address of the same /64 for every request")[0]
	if d.Address != "2001:db8:1:2::/64" || d.StoppedRequests != 0 || b.e.Status().Tracked != 0 {
		t.Fatalf("%+v", d)
	}
	b.now = b.now.Add(time.Minute)
	b.get("2001:db8:1:2:ffff::1", "/", browser)
	if d := b.want(1, "stopped")[0]; d.StoppedRequests != 1 {
		t.Fatalf("%+v", d)
	}
	b.attack("2001:db8:1:3::1")
	b.want(2, "the neighbouring /64")
	// An exempt address exempts its /64. A NAT64 /64 stands for every IPv4 visitor.
	for _, addr := range []string{"2001:db8:5:5::9", "2001:db8:5:5:1::1", "2001:db8:6:6:2::1", "64:ff9b::c633:6407"} {
		b.attack(addr)
	}
	b.want(2, "exempt networks")

	path := filepath.Join(t.TempDir(), "ips-state.json")
	if err := b.e.Save(path, true); err != nil {
		t.Fatal(err)
	}
	r := newBench(t, nil)
	r.now = b.now.Add(time.Minute)
	if err := r.e.Load(path); err != nil {
		t.Fatal(err)
	}
	r.attack("2001:db8:1:2:abcd::1")
	if st := r.e.Status(); st.Active != 2 || st.Tracked != 0 {
		t.Fatalf("after a restart: %+v", st)
	}
}

func TestAFullListIsSweptOncePerSecond(t *testing.T) {
	b := newBench(t, nil)
	for i := range maxBlocks {
		b.attack(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}).String())
	}
	b.now = b.now.Add(2 * time.Second)
	b.attack("203.0.113.1")
	if st := b.e.Status(); st.Active != maxBlocks || st.Dropped != 1 {
		t.Fatalf("%+v", st)
	}
	b.e.blocks[netip.MustParseAddr("198.18.0.0")].Until = b.now.Unix() // over, but this second was swept already
	b.attack("203.0.113.1")
	if st := b.e.Status(); st.Dropped != 2 {
		t.Fatalf("swept twice in a second: %+v", st)
	}
	b.now = b.now.Add(time.Second)
	b.attack("203.0.113.1")
	if st := b.e.Status(); st.Dropped != 2 || st.Active != maxBlocks {
		t.Fatalf("no room after a second: %+v", st)
	}
}

func TestParsePolicy(t *testing.T) {
	raw := func(change func(map[string]any)) []byte {
		b, _ := json.Marshal(testPolicy(func(p *Policy) {
			p.Exempt = Exempt{Panel: []string{}, Server: []string{}, Bots: []string{}, Allow: []string{}}
		}))
		var m map[string]any
		json.Unmarshal(b, &m)
		if change != nil {
			change(m)
		}
		b, _ = json.Marshal(m)
		return b
	}
	if _, err := ParsePolicy(raw(nil)); err != nil {
		t.Fatal(err)
	}
	scoring := func(k string, v any) func(map[string]any) {
		return func(m map[string]any) { m["scoring"].(map[string]any)[k] = v }
	}
	exempt := func(v any) func(map[string]any) {
		return func(m map[string]any) { m["exempt"].(map[string]any)["allow"] = v }
	}
	for name, change := range map[string]func(map[string]any){
		"blocking mode":  func(m map[string]any) { m["mode"] = "block" },
		"unknown field":  func(m map[string]any) { m["action"] = "drop" },
		"no version":     func(m map[string]any) { m["version"] = "1" },
		"one request":    scoring("min_requests", 1),
		"low threshold":  scoring("threshold", 10),
		"one login":      scoring("login_attempts", 1),
		"long window":    scoring("window", 86400),
		"no durations":   func(m map[string]any) { m["durations"] = []int{} },
		"long duration":  func(m map[string]any) { m["durations"] = []int{31 * 86400} },
		"host name":      exempt([]string{"example.com"}),
		"mapped network": exempt([]string{"::ffff:10.0.0.0/104"}),
	} {
		if _, err := ParsePolicy(raw(change)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func BenchmarkObserveOrdinary(b *testing.B) {
	e := New()
	e.SetPolicy(testPolicy(nil))
	r := &accesslog.Request{Addr: netip.MustParseAddr("203.0.113.1"), At: time.Now(), Site: "s", Path: "/", Target: "/"}
	for b.Loop() {
		e.Observe(r)
	}
}
