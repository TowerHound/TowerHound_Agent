package ips

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func blockPolicy(change func(*Policy)) func(*Policy) {
	return func(p *Policy) {
		p.Mode = ModeBlock
		p.Blocking = &Blocking{Since: start.Unix(), MaxNew: 50, NewWindow: 600, MaxTotal: 1000,
			LoginMaxNewPerSite: 10, LoginMaxNew: 50, LoginMaxTotal: 500, APITimeout: 300}
		if change != nil {
			change(p)
		}
	}
}

func (b *bench) blocked(n int, what string) map[netip.Prefix]time.Time {
	b.t.Helper()
	b.counted()
	list, _ := b.e.Blocked()
	if len(list) != n {
		b.t.Fatalf("%s: %d addresses blocked, want %d: %v", what, len(list), n, list)
	}
	return list
}

func (b *bench) policy(change func(*Policy)) {
	b.t.Helper()
	if err := b.e.SetPolicy(testPolicy(change)); err != nil {
		b.t.Fatal(err)
	}
}

func addrN(i int) string { return netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}).String() }

func TestBlockingNeedsTheBlockMode(t *testing.T) {
	b := newBench(t, nil)
	b.attack("203.0.113.1")
	if d := b.want(1, "observed")[0]; d.Blocked || d.HeldBy != "" {
		t.Fatalf("%+v", d)
	}
	b.blocked(0, "observe mode")

	b.now = b.now.Add(time.Minute)
	b.policy(blockPolicy(nil))
	b.blocked(0, "nobody is blocked for what was only observed")
	if d := b.want(1, "ended")[0]; d.EndedBy != EndedSettings || d.Until != b.now.Unix() {
		t.Fatalf("%+v", d)
	}
	b.attack("203.0.113.1")
	b.attack("2001:db8:1:2:3::4")
	list := b.blocked(2, "block mode")
	for _, p := range []string{"203.0.113.1/32", "2001:db8:1:2::/64"} {
		if got := list[netip.MustParsePrefix(p)]; !got.Equal(b.now.Add(time.Hour)) {
			t.Fatalf("%s blocked until %v: %v", p, got, list)
		}
	}

	b.now = b.now.Add(time.Hour)
	b.e.Tick()
	b.blocked(0, "after its time")
	b.attack("203.0.113.1")
	if got := b.blocked(1, "again")[netip.MustParsePrefix("203.0.113.1/32")]; !got.Equal(b.now.Add(24 * time.Hour)) {
		t.Fatalf("second block until %v", got)
	}
	b.policy(nil)
	b.blocked(0, "back in observe mode")
	b.policy(blockPolicy(nil))
	b.attack("203.0.113.1")
	b.e.SetPolicy(nil)
	b.blocked(0, "switched off")
}

// TestOnlyProofBlocks: the address in a proxy's header can be forged, and a page can make its visitors send requests.
func TestOnlyProofBlocks(t *testing.T) {
	for _, mode := range []func(*Policy){nil, blockPolicy(nil)} {
		b := newBench(t, mode)
		b.proxied = true
		b.attack("203.0.113.1")
		for range 30 {
			b.login("203.0.113.2")
		}
		b.proxied, b.caused = false, true
		b.attack("203.0.113.3")
		for range 30 {
			b.login("203.0.113.4")
		}
		b.blocked(0, "no proof")
		if st := b.e.Status(); st.Active != 0 {
			t.Fatalf("held decisions count as blocked: %+v", st)
		}
		for _, d := range b.want(4, "listed all the same") {
			want := HeldPage
			if d.Address < "203.0.113.3" {
				want = HeldProxy
			}
			if d.HeldBy != want || d.Blocked || d.Offence != 1 {
				t.Fatalf("%+v, want held by %s", d, want)
			}
		}
	}
}

func TestProofReplacesAHeldDecision(t *testing.T) {
	b := newBench(t, blockPolicy(nil))
	b.get("203.0.113.1", "/wso.php", browser) // proof, but not enough
	b.caused = true
	b.attack("203.0.113.1")
	b.blocked(0, "one proven request")
	b.caused = false
	b.now = b.now.Add(time.Minute)
	b.get("203.0.113.1", "/alfa.php", browser)
	b.blocked(0, "two proven requests")
	b.get("203.0.113.1", "/c99.php", browser)
	b.blocked(1, "three proven requests")
	var held, blocked Decision
	for _, d := range b.want(2, "both decisions") {
		if d.Blocked {
			blocked = d
		} else {
			held = d
		}
	}
	if held.EndedBy != EndedProven || held.Until != b.now.Unix() || blocked.Offence != 1 || blocked.Until-blocked.DecidedAt != 3600 {
		t.Fatalf("held %+v\nblocked %+v", held, blocked)
	}
}

func TestCircuitBreaker(t *testing.T) {
	b := newBench(t, blockPolicy(nil))
	for i := range 60 {
		b.attack(addrN(i))
	}
	b.blocked(50, "50 in ten minutes")
	if st := b.e.Status(); st.BreakerAt != b.now.Unix() || st.Active != 50 {
		t.Fatalf("%+v", st)
	}
	held := 0
	for _, d := range b.decisions() {
		if d.HeldBy == HeldBreaker {
			held++
		}
	}
	if held != 10 {
		t.Fatalf("%d held by the breaker", held)
	}
	b.now = b.now.Add(30 * time.Minute)
	b.attack("203.0.113.1")
	b.blocked(50, "it does not close by itself")

	path := filepath.Join(t.TempDir(), "ips-state.json")
	if err := b.e.Save(path, true); err != nil {
		t.Fatal(err)
	}
	r := newBench(t, blockPolicy(nil))
	r.now = b.now.Add(time.Minute)
	if err := r.e.Load(path); err != nil {
		t.Fatal(err)
	}
	r.attack("203.0.113.2")
	r.blocked(0, "a restart does not close it either")
	r.policy(blockPolicy(func(p *Policy) { p.Blocking.Since++ }))
	r.attack("203.0.113.2")
	r.blocked(1, "started again in the panel")
	if st := r.e.Status(); st.BreakerAt != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestCircuitBreakerCountsAWindowAndATotal(t *testing.T) {
	b := newBench(t, blockPolicy(func(p *Policy) { p.Blocking.MaxTotal = 120; p.Durations = []int64{86400} }))
	for i := range 130 {
		b.attack(addrN(i))
		b.now = b.now.Add(13 * time.Second) // 47 in ten minutes
	}
	b.blocked(120, "never too many at a time, too many together")
}

// TestOneIPv6NetworkDoesNotOpenTheBreaker: whoever has a /48 has 65,536 /64 to attack from.
func TestOneIPv6NetworkDoesNotOpenTheBreaker(t *testing.T) {
	b := newBench(t, blockPolicy(nil))
	for i := range 200 {
		b.attack(fmt.Sprintf("2001:db8:1:%x::1", i))
	}
	b.blocked(50, "one /48")
	if st := b.e.Status(); st.BreakerAt != 0 {
		t.Fatalf("%+v", st)
	}
	b.attack("203.0.113.1")
	b.attack("2001:db8:2::1")
	b.blocked(52, "other attackers")
	for i := range 48 {
		b.attack(fmt.Sprintf("2001:db8:%x::1", 0x100+i))
	}
	if st := b.e.Status(); st.BreakerAt == 0 {
		t.Fatal("51 networks did not open it")
	}
}

// guess sends n logins, spread evenly over the sites.
func (b *bench) guess(addr string, n int, sites ...string) {
	for i := range n {
		b.loginAt(addr, sites[i%len(sites)])
	}
}

func subdomains(n int) (out []string) {
	for i := range n {
		out = append(out, fmt.Sprintf("s%d.evil.example", i))
	}
	return out
}

// protected checks that the circuit breaker is closed and somebody who attacks another site is blocked.
func (b *bench) protected() {
	b.t.Helper()
	if st := b.e.Status(); st.BreakerAt != 0 {
		b.t.Fatalf("the circuit breaker opened: %+v", st)
	}
	before, _ := b.e.Blocked()
	b.attack("203.0.113.200")
	b.blocked(len(before)+1, "an attacker on another site")
}

func (b *bench) heldFor(reason string) (n int) {
	for _, d := range b.e.Pending(10000).Decisions {
		if d.HeldBy == reason && !d.Blocked && d.EndedBy == "" {
			n++
		}
	}
	return n
}

// TestASiteCannotStopTheProtection: its owner can make every visitor log in to it, from its own page.
func TestASiteCannotStopTheProtection(t *testing.T) {
	for _, c := range []struct{ sites, visitors, blocked int }{{1, 50, 10}, {5, 50, 50}, {5, 200, 50}, {50, 500, 50}} {
		t.Run(fmt.Sprintf("%d sites, %d visitors", c.sites, c.visitors), func(t *testing.T) {
			b := newBench(t, blockPolicy(nil))
			sites := subdomains(c.sites)
			for i := range c.visitors {
				b.guess(addrN(i), 20, sites[i%c.sites])
			}
			b.blocked(c.blocked, "visitors")
			if n := b.heldFor(HeldLogins); n != c.visitors-c.blocked {
				t.Fatalf("%d visitors listed only", n)
			}
			b.protected()
		})
	}
}

func TestLoginsSpreadOverSites(t *testing.T) {
	b := newBench(t, blockPolicy(nil))
	for i := range 50 {
		b.guess(addrN(i), 20, subdomains(4)...)
	}
	b.blocked(10, "every visitor counts for each of the sites")
	b.guess("203.0.113.1", 19, "s0.evil.example")
	b.guess("203.0.113.1", 1, "shop.example")
	b.blocked(10, "19 of 20 on a site that had its share")
	b.guess("203.0.113.1", 18, "shop.example")
	b.blocked(10, "19 on another site")
	b.guess("203.0.113.1", 1, "shop.example")
	b.blocked(11, "20 on another site")
	b.protected()

	// 20 sites, 20 more, then the 10 last ones that are told apart and all others together.
	b = newBench(t, blockPolicy(func(p *Policy) { p.Blocking.LoginMaxNewPerSite = 1 }))
	for i := range 15 {
		b.guess(addrN(i), 100, subdomains(100)...)
	}
	b.blocked(3, "more sites than are told apart")
}

func TestLoginBlocksHaveATotal(t *testing.T) {
	b := newBench(t, blockPolicy(func(p *Policy) { p.Blocking.LoginMaxTotal = 25; p.Durations = []int64{86400} }))
	for i := range 40 {
		b.guess(addrN(i), 20, "shop.example")
		b.now = b.now.Add(2 * time.Minute)
	}
	b.blocked(25, "never too many at a time, too many together")
	b.protected()

	b = newBench(t, blockPolicy(func(p *Policy) { p.Blocking.LoginMaxNew = 0 }))
	b.guess("203.0.113.1", 100, "shop.example")
	b.blocked(0, "switched off by the policy")
	b.protected()
}

func TestOtherEvidenceIsNotLimitedByLogins(t *testing.T) {
	b := newBench(t, blockPolicy(nil))
	for i := range 11 {
		b.guess(addrN(i), 20, "shop.example")
	}
	b.blocked(10, "the share of the site")
	b.attack(addrN(10)) // listed for its logins
	b.guess("203.0.113.1", 19, "shop.example")
	b.attack("203.0.113.1")
	b.blocked(12, "attacks besides the logins")
	for _, d := range b.decisions() {
		if d.HeldBy == HeldLogins && d.EndedBy != EndedProven {
			t.Fatalf("%+v", d)
		}
	}
}

func TestGuessingGoesOnUntilThereIsRoom(t *testing.T) {
	b := newBench(t, blockPolicy(nil))
	for i := range 11 {
		b.guess(addrN(i), 20, "shop.example")
	}
	for range 11 {
		b.now = b.now.Add(time.Minute)
		b.guess(addrN(10), 3, "shop.example")
	}
	b.blocked(11, "ten minutes later")
	if n := len(b.decisions()); n != 12 {
		t.Fatalf("%d decisions", n)
	}
}

func TestARestartKeepsTheShareOfASite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ips-state.json")
	b := newBench(t, blockPolicy(nil))
	for i := range 10 {
		b.guess(addrN(i), 20, "shop.example")
	}
	if err := b.e.Save(path, false); err != nil {
		t.Fatal(err)
	}
	r := newBench(t, blockPolicy(nil))
	r.now = b.now.Add(time.Minute)
	if err := r.e.Load(path); err != nil {
		t.Fatal(err)
	}
	r.guess("203.0.113.1", 20, "shop.example")
	r.blocked(0, "after a restart")
	r.guess("203.0.113.2", 20, "other.example")
	r.blocked(1, "another site")
	r.protected()
}

// TestAFullListOpensTheBreaker: 100 networks of 50 addresses stay below its other limits.
func TestAFullListOpensTheBreaker(t *testing.T) {
	b := newBench(t, blockPolicy(func(p *Policy) { p.Durations = []int64{86400} }))
	for i := range maxBlocks {
		b.attack(fmt.Sprintf("2001:db8:%x:%x::1", i/50, i%50))
		if i%50 == 49 {
			b.now = b.now.Add(20 * time.Second)
		}
	}
	b.blocked(maxBlocks, "full")
	if st := b.e.Status(); st.BreakerAt != 0 {
		t.Fatalf("%+v", st)
	}
	b.guess("203.0.113.1", 20, "shop.example")
	if st := b.e.Status(); st.BreakerAt != 0 {
		t.Fatalf("opened by logins: %+v", st)
	}
	b.attack("203.0.113.2")
	if st := b.e.Status(); st.BreakerAt != b.now.Unix() {
		t.Fatalf("nobody is told: %+v", st)
	}
}

func TestHoldLetsEverybodyIn(t *testing.T) {
	b := newBench(t, blockPolicy(nil))
	b.attack("203.0.113.1")
	_, before := b.e.Blocked()
	b.now = b.now.Add(time.Minute)
	b.e.Hold("api_unreachable")
	b.blocked(0, "held")
	if _, after := b.e.Blocked(); after == before {
		t.Fatal("the list changed without a new version")
	}
	if d := b.want(1, "ended")[0]; d.EndedBy != "api_unreachable" || d.Until != b.now.Unix() {
		t.Fatalf("%+v", d)
	}
	b.attack("203.0.113.1")
	b.attack("203.0.113.2")
	b.blocked(0, "attacks while held")
	for _, d := range b.want(3, "listed")[1:] {
		if d.HeldBy != HeldFirewall {
			t.Fatalf("%+v", d)
		}
	}
	b.e.Hold("")
	b.blocked(0, "nothing comes back by itself")
	b.attack("203.0.113.2")
	b.blocked(1, "a new attack")
}

func TestNobodyIsBlockedAfterARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ips-state.json")
	b := newBench(t, blockPolicy(nil))
	b.attack("203.0.113.1")
	b.e.Ack(b.e.Pending(10))
	if err := b.e.Save(path, true); err != nil {
		t.Fatal(err)
	}
	r := newBench(t, blockPolicy(nil))
	r.now = b.now.Add(time.Minute)
	if err := r.e.Load(path); err != nil {
		t.Fatal(err)
	}
	r.blocked(0, "after a restart")
	if d := r.want(1, "ended")[0]; d.EndedBy != EndedRestart || d.Until != r.now.Unix() {
		t.Fatalf("%+v", d)
	}
	r.attack("203.0.113.1")
	if got := r.blocked(1, "the attack goes on")[netip.MustParsePrefix("203.0.113.1/32")]; !got.Equal(r.now.Add(24 * time.Hour)) {
		t.Fatalf("the first offence was forgotten: %v", got)
	}
}

func TestExemptingAnAddressUnblocksIt(t *testing.T) {
	b := newBench(t, blockPolicy(nil))
	b.attack("203.0.113.1")
	b.attack("203.0.113.2")
	b.policy(blockPolicy(func(p *Policy) { p.Exempt.Allow = []string{"203.0.113.1"} }))
	if _, ok := b.blocked(1, "one exempted")[netip.MustParsePrefix("203.0.113.2/32")]; !ok {
		t.Fatal("the other address was let in")
	}
}

func TestHeldDecisionsDoNotKeepAnAttackerOut(t *testing.T) {
	b := newBench(t, blockPolicy(nil))
	b.caused = true
	for i := range maxBlocks {
		b.attack(addrN(i))
	}
	b.caused = false
	b.attack("203.0.113.1")
	b.blocked(1, "a full list of held decisions")
}

func TestParseBlockPolicy(t *testing.T) {
	parse := func(change func(*Policy)) error {
		p := testPolicy(blockPolicy(change))
		p.Exempt = Exempt{Panel: []string{}, Server: []string{}, Bots: []string{}, Allow: []string{}}
		raw, _ := json.Marshal(p)
		_, err := ParsePolicy(raw)
		return err
	}
	if err := parse(nil); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Policy){
		"no limits":              func(p *Policy) { p.Blocking = nil },
		"limits while observing": func(p *Policy) { p.Mode = ModeObserve },
		"no start":               func(p *Policy) { p.Blocking.Since = 0 },
		"no breaker":             func(p *Policy) { p.Blocking.MaxNew = 100000 },
		"no total":               func(p *Policy) { p.Blocking.MaxTotal = 1000000 },
		"logins of a site":       func(p *Policy) { p.Blocking.LoginMaxNewPerSite = -1 },
		"logins":                 func(p *Policy) { p.Blocking.LoginMaxNew = 501 },
		"logins at once":         func(p *Policy) { p.Blocking.LoginMaxTotal = 5000 },
		"no timeout":             func(p *Policy) { p.Blocking.APITimeout = 0 },
		"longer than a week":     func(p *Policy) { p.Durations = []int64{3600, 8 * 86400} },
	} {
		if parse(change) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
