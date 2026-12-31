package siteblock

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// works is what a web server that honours the block answers.
func works(token bool) int {
	if token {
		return 403
	}
	return 404
}

// expire makes every file due for another check.
func (b *bench) expire() {
	b.t.Helper()
	s, err := b.m.load()
	if err != nil {
		b.t.Fatal(err)
	}
	for path, o := range s.Files {
		o.Retry = time.Time{}
		s.Files[path] = o
	}
	if err := b.m.save(s); err != nil {
		b.t.Fatal(err)
	}
}

// Changing the list while the site answers many requests with an error must not let anybody in again.
func TestABlockSurvivesASiteUnderLoad(t *testing.T) {
	for _, status := range []int{429, 503, 508} {
		for _, share := range []float64{0.1, 0.35, 0.5, 0.9, 1} {
			t.Run(fmt.Sprintf("%d for %.0f%%", status, share*100), func(t *testing.T) {
				t.Parallel()
				b := newBench(t)
				b.sync("active active", "203.0.113.1")
				rnd := rand.New(rand.NewPCG(uint64(status), uint64(share*100))) // #nosec G404 -- a test that can be repeated
				b.answer = func(_ string, _, token bool) int {
					if rnd.Float64() < share {
						return status
					}
					return works(token)
				}
				for i := range 60 {
					last := fmt.Sprintf("198.51.100.%d", i+1)
					if _, err := b.m.Sync(context.Background(), []string{"203.0.113.1", last}, nil); err != nil {
						t.Fatal(err)
					}
					if i%3 == 0 { // the same list is checked again later
						b.expire()
						if _, err := b.m.Sync(context.Background(), []string{"203.0.113.1", last}, nil); err != nil {
							t.Fatal(err)
						}
					}
					for _, site := range []string{"a.example", "b.example"} {
						if got := text(t, b.file(site)); !strings.Contains(got, "'203.0.113.1'") || !strings.Contains(got, "'"+last+"'") {
							t.Fatalf("change %d: %q", i, got)
						}
					}
				}
				// Once the load is over the check is repeated and comes out right.
				b.answer = nil
				b.expire()
				b.sync("active active", "203.0.113.1", "198.51.100.60")
			})
		}
	}
}

func TestErrorsPostponeTheNextCheckOnlyBriefly(t *testing.T) {
	b := newBench(t)
	b.sync("active active", "203.0.113.1")
	b.answer = func(string, bool, bool) int { return 508 }
	b.sync("unchecked unchecked", "203.0.113.1", "203.0.113.2")
	s, _ := b.m.load()
	for path, o := range s.Files {
		if wait := time.Until(o.Retry); wait <= 0 || wait > retryBusy {
			t.Errorf("%s: %v", path, wait)
		}
	}
}

// A site that only has errors to offer is not given a block nobody could try.
func TestASiteWithErrorsIsTriedLater(t *testing.T) {
	b := newBench(t)
	write(t, b.file("a.example"), siteRules, 0o644)
	b.answer = func(string, bool, bool) int { return 503 }
	b.sync("busy busy", "203.0.113.7")
	b.original(siteRules)
	b.answer = nil
	b.sync("busy busy", "203.0.113.7") // not right away
	b.expire()
	b.sync("active active", "203.0.113.7")
}

// A new list that really harms the site: the one before stays.
func TestTheListBeforeStaysWhenTheNewOneHarmsTheSite(t *testing.T) {
	b := newBench(t)
	write(t, b.file("a.example"), siteRules, 0o644)
	b.sync("active active", "203.0.113.1")
	before := text(t, b.file("a.example"))
	b.answer = func(folder string, _, token bool) int {
		if c, _ := os.ReadFile(b.file(filepath.Base(folder))); strings.Contains(string(c), "198.51.100.1") {
			return 500
		}
		return works(token)
	}
	b.sync("previous previous", "198.51.100.1", "203.0.113.1")
	if got := text(t, b.file("a.example")); got != before {
		t.Fatalf("%q", got)
	}
	asked := b.asked
	b.sync("previous previous", "198.51.100.1", "203.0.113.1")
	if b.asked != asked {
		t.Fatal("tried again right away")
	}
	b.sync("active active", "203.0.113.1", "203.0.113.2") // another list is tried at once
	b.sync("previous previous", "198.51.100.1", "203.0.113.1")

	// The site writes its file anew: what was kept is gone, and the panel must not be told otherwise.
	write(t, b.file("a.example"), siteRules, 0o644)
	b.sync("disturbed previous", "198.51.100.1", "203.0.113.1")
	b.sync("")
	b.original(siteRules)
}

// A block that turns out to harm the site goes, also when the first check could not tell.
func TestAHarmfulBlockGoesOnceItCanBeTold(t *testing.T) {
	b := newBench(t)
	load := true
	b.answer = func(folder string, block, token bool) int {
		inSite := !strings.HasPrefix(filepath.Base(folder), trialPrefix)
		if inSite && (load || block) {
			return 503
		}
		return works(token)
	}
	b.sync("unchecked unchecked", "203.0.113.7")
	load = false
	b.expire()
	b.sync("disturbed disturbed", "203.0.113.7")
	b.original2()
}

// A web server that notices a moment later that the block is gone: the error it still gives is the block's.
func TestAWebServerThatNoticesTheRemovalLate(t *testing.T) {
	b := newBench(t)
	late := map[string]bool{}
	b.answer = func(folder string, block, token bool) int {
		if strings.HasPrefix(filepath.Base(folder), trialPrefix) {
			return works(token)
		}
		if block || late[folder] {
			late[folder] = block
			return 500
		}
		return works(token)
	}
	b.sync("disturbed disturbed", "203.0.113.7")
	b.original2()
}

// original2 checks that neither site has a file.
func (b *bench) original2() {
	b.t.Helper()
	for _, site := range []string{"a.example", "b.example"} {
		if _, err := os.Stat(b.file(site)); !os.IsNotExist(err) {
			b.t.Fatalf("%s: %v", site, err)
		}
	}
}

// Stopped before the check: the next start must notice that the block closes the site to everybody.
func TestABlockThatWasNeverCheckedIsCheckedAfterARestart(t *testing.T) {
	b := newBench(t)
	b.sync("active active", "203.0.113.7")
	s, _ := b.m.load()
	for path := range s.Files {
		s.Files[path] = outcome{Site: "a.example"}
	}
	if err := b.m.save(s); err != nil {
		t.Fatal(err)
	}
	b.answer = func(_ string, block, _ bool) int { return map[bool]int{true: 403, false: 200}[block] }
	b.sync("disturbed disturbed", "203.0.113.7")
	b.original2()
}

// inSite reports whether a folder is a site and not the folder of a trial.
func inSite(folder string) bool { return !strings.HasPrefix(filepath.Base(folder), trialPrefix) }

// The block closes the site to everybody, and errors hide that from the first check. The refusal it causes must not be taken
// for the site's own later.
func TestABlockThatClosesTheSiteIsFoundOnceTheErrorsStop(t *testing.T) {
	for name, down := range map[string]bool{"errors": false, "no answer": true} {
		b := newBench(t)
		load := false
		b.answer = func(folder string, block, token bool) int {
			switch {
			case inSite(folder) && block:
				return 403
			case inSite(folder) && load:
				return 503
			}
			return works(token)
		}
		if down {
			// An older block worked; the web server is down while the new one is written.
			closing := b.answer
			b.answer = nil
			b.sync("active active", "203.0.113.1")
			b.answer = closing
			answers := b.m.Endpoints
			b.m.Endpoints = func(Site) []Endpoint { return []Endpoint{{Addr: netip.MustParseAddrPort("127.0.0.1:1")}} }
			b.sync("unchecked unchecked", "203.0.113.7")
			b.m.Endpoints = answers
		} else {
			// Load begins once the block is there.
			quiet := b.answer
			b.answer = func(folder string, block, token bool) int {
				load = load || inSite(folder) && block
				return quiet(folder, block, token)
			}
			b.sync("unchecked unchecked", "203.0.113.7")
			b.answer = quiet
		}
		// Another list in the meantime does not make the block trusted.
		if load {
			b.sync("unchecked unchecked", "203.0.113.7", "203.0.113.8")
		}
		load = false
		b.expire()
		if results, err := b.m.Sync(context.Background(), []string{"203.0.113.7", "203.0.113.8"}, nil); err != nil || results[0].InPlace() || results[1].InPlace() {
			t.Fatalf("%s: %v %v", name, results, err)
		}
		b.original2()
	}
}

// A site that is closed to this server anyway keeps its block, and the block is not lifted again at every check.
func TestAClosedSiteIsRecognizedAfterErrors(t *testing.T) {
	b := newBench(t)
	b.sync("active active", "203.0.113.1")
	b.answer = func(string, bool, bool) int { return 503 }
	b.sync("unchecked unchecked", "203.0.113.7")
	lifted := 0
	b.answer = func(_ string, block, _ bool) int {
		if !block {
			lifted++
		}
		return 403
	}
	b.expire()
	b.sync("unchecked unchecked", "203.0.113.7")
	if lifted == 0 {
		t.Fatal("not looked at without the block")
	}
	lifted = 0
	for range 3 {
		b.expire()
		b.sync("unchecked unchecked", "203.0.113.7")
	}
	if lifted > 0 {
		t.Fatalf("lifted again (%d requests)", lifted)
	}
}

// One bad result is not enough to wait a day: it can be caused by somebody who watches when the block is there.
func TestOnlyARepeatedBadResultCountsForADay(t *testing.T) {
	b := newBench(t)
	b.answer = func(folder string, block, token bool) int {
		if inSite(folder) && block {
			return 500
		}
		return works(token)
	}
	wait := func(most, least time.Duration) {
		t.Helper()
		s, _ := b.m.load()
		for path, o := range s.Files {
			if left := time.Until(o.Retry); left > most || left < least {
				t.Errorf("%s: %v", path, left)
			}
		}
	}
	b.sync("disturbed disturbed", "203.0.113.7")
	wait(retryBusy, 0)
	b.expire()
	b.sync("disturbed disturbed", "203.0.113.7")
	wait(retryDisturbed, retryAfter)
	b.sync("disturbed disturbed", "203.0.113.8") // another list starts over
	wait(retryBusy, 0)
	b.answer = nil
	b.expire()
	b.sync("active active", "203.0.113.8")
}

func TestAStopLeavesTheBlockInPlace(t *testing.T) {
	b := newBench(t)
	b.sync("active active", "203.0.113.1")
	for stopAt := 1; stopAt <= 24; stopAt++ {
		ctx, cancel := context.WithCancel(context.Background())
		n := 0
		b.answer = func(_ string, block, token bool) int { // harms the site, so that the block is taken out and put back
			if n++; n == stopAt {
				cancel()
			}
			if block {
				return 500
			}
			return works(token)
		}
		_, _ = b.m.Sync(ctx, []string{"203.0.113.1", fmt.Sprintf("198.51.100.%d", stopAt)}, nil)
		stopped := ctx.Err() != nil
		cancel()
		if got := text(t, b.file("a.example")); stopped && !strings.Contains(got, "203.0.113.1") {
			t.Fatalf("stopped at request %d: %q", stopAt, got)
		}
		b.answer = nil
		b.expire()
		b.sync("active active", "203.0.113.1")
	}
}

// Every way into the site has to refuse a blocked address before the panel says so.
func TestEveryEndpointHasToRefuse(t *testing.T) {
	https := Endpoint{netip.MustParseAddrPort("192.0.2.1:443"), true}
	http_ := Endpoint{netip.MustParseAddrPort("192.0.2.1:80"), false}
	other := Endpoint{netip.MustParseAddrPort("192.0.2.2:443"), true}
	ok := map[Endpoint]int{https: 404, http_: 404, other: 404}
	refused, passed := &signs{answered: true, refused: true}, &signs{answered: true, passed: true}
	moved, closed, unsure := &signs{answered: true, moved: true}, &signs{answered: true, closed: true}, &signs{answered: true}
	for name, c := range map[string]struct {
		seen map[Endpoint]*signs
		want string
	}{
		"both":                    {map[Endpoint]*signs{https: refused, http_: refused}, StateActive},
		"only HTTPS":              {map[Endpoint]*signs{https: refused, http_: passed}, StatePartial},
		"only HTTP":               {map[Endpoint]*signs{https: passed, http_: refused}, StatePartial},
		"none":                    {map[Endpoint]*signs{https: passed, http_: passed}, StateNoEffect},
		"HTTP moves to HTTPS":     {map[Endpoint]*signs{https: refused, http_: moved}, StateActive},
		"moves, HTTPS ignores it": {map[Endpoint]*signs{https: passed, http_: moved}, StateNoEffect},
		"moves to nowhere":        {map[Endpoint]*signs{http_: moved}, StateUnchecked},
		"HTTP closed anyway":      {map[Endpoint]*signs{https: refused, http_: closed}, StateActive},
		"HTTP had errors":         {map[Endpoint]*signs{https: refused, http_: unsure}, StateBusy},
		"errors and passed":       {map[Endpoint]*signs{https: unsure, http_: passed}, StateBusy},
		"another site next door":  {map[Endpoint]*signs{https: refused, http_: refused, other: passed}, StateActive},
		"never as before":         {map[Endpoint]*signs{https: refused, http_: {}}, StateDisturbed},
	} {
		before := maps.Clone(ok)
		for e := range before {
			if c.seen[e] == nil {
				delete(before, e)
			}
		}
		if got := judge(before, c.seen); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestPickAddrsIsTheSameEveryTime(t *testing.T) {
	own := map[netip.Addr]bool{netip.MustParseAddr("127.0.0.1"): true, netip.MustParseAddr("2001:db8::1"): true}
	for i := range 10 {
		own[netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)})] = true
	}
	want := []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.12")}
	for range 50 {
		if got := pickAddrs(own, netip.MustParseAddr("198.51.100.1")); !slices.Equal(got, want) {
			t.Fatal(got)
		}
	}
	if site := netip.MustParseAddr("192.0.2.17"); !slices.Equal(pickAddrs(own, site), []netip.Addr{site}) {
		t.Fatal("not the address of the site")
	}
}

// The endpoints of a site are looked up once per page, not once per question.
func TestOneCheckAsksTheSameEndpoints(t *testing.T) {
	b := newBench(t)
	answers, looked := b.m.Endpoints, 0
	b.m.Endpoints = func(s Site) []Endpoint {
		if looked++; looked%2 == 1 { // the folder of the trial and the site: one look each
			return answers(s)
		}
		return append(answers(s), Endpoint{Addr: netip.MustParseAddrPort("127.0.0.1:1")})
	}
	b.sync("active active", "203.0.113.7")
	if looked != 4 {
		t.Fatalf("looked %d times", looked)
	}
}

func TestAskWildcardAndRedirects(t *testing.T) {
	var host, to string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if host = r.Host; to != "" {
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusMovedPermanently)
		}
	}))
	defer srv.Close()
	e := Endpoint{Addr: netip.MustParseAddrPort(srv.Listener.Addr().String())}
	if got, err := ask(context.Background(), "test", "*.shop.example", e, "", ""); err != nil || got != 200 || host != "towerhound-check.shop.example" {
		t.Fatal(got, err, host)
	}
	for location, want := range map[string]int{
		"https://shop.example/x": movedToTLS, "https://www.shop.example/x": movedToTLS, "http://shop.example/x": 301, "https://other.example/": 301, "/x": 301,
	} {
		to = location
		if got, err := ask(context.Background(), "test", "shop.example", e, "", ""); err != nil || got != want {
			t.Errorf("%s: %d %v, want %d", location, got, err, want)
		}
	}
}

func TestSitesBeyondTheLimitAreNamed(t *testing.T) {
	b := newBench(t)
	var sites []Site
	for i := range maxSites + 2 {
		d := fmt.Sprintf("s%d.example", i)
		if err := os.Mkdir(filepath.Join(b.home, d), 0o755); err != nil {
			t.Fatal(err)
		}
		sites = append(sites, Site{Domain: d, Root: filepath.Join(b.home, d)})
	}
	b.m.Sites = func(context.Context) ([]Site, error) { return sites, nil }
	b.m.Endpoints = func(Site) []Endpoint { return nil }
	results, err := b.m.Sync(context.Background(), []string{"203.0.113.7"}, nil)
	if err != nil || len(results) != maxSites+2 || results[maxSites-1].State != StateNoAnswer ||
		!slices.Equal(results[maxSites:], []Result{{"s300.example", StateSkipped}, {"s301.example", StateSkipped}}) {
		t.Fatal(len(results), results[len(results)-3:], err)
	}
}

// Switched off, but somebody changed the lines: the site still has them, and the result says so.
func TestABlockThatCannotBeRemovedIsNamed(t *testing.T) {
	b := newBench(t)
	b.sync("active active", "203.0.113.7")
	good := text(t, b.file("a.example"))
	write(t, b.file("a.example"), strings.Replace(good, hint, "# mine", 1), 0o644)
	for range 2 {
		if left, err := b.m.Sync(context.Background(), nil, nil); err == nil || !slices.Equal(left, []Result{{"a.example", StateDamaged}}) {
			t.Fatal(left, err)
		}
	}
	write(t, b.file("a.example"), good, 0o644)
	b.sync("")
	b.original2()
}
