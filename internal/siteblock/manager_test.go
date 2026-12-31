package siteblock

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bench is an account with two sites and a web server that reads their .htaccess files.
type bench struct {
	t     *testing.T
	m     *Manager
	home  string
	asked int
	// answer is the status for a request; block says whether a block of the agent applies to the folder, token whether the
	// request carries the token in it. nil = a server that does what it should.
	answer func(folder string, block, token bool) int
}

func newBench(t *testing.T) *bench {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{t: t, home: home}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.asked++
		root := filepath.Join(home, r.Host)
		folder := filepath.Dir(filepath.Join(root, r.URL.Path))
		block, token := false, false
		for dir := folder; strings.HasPrefix(dir, root); dir = filepath.Dir(dir) {
			if c, _ := os.ReadFile(filepath.Join(dir, ".htaccess")); strings.Contains(string(c), beginMark) {
				block = true
				v := r.Header.Get(checkHeader)
				token = token || v != "" && strings.Contains(string(c), "'"+v+"'")
			}
		}
		if b.answer != nil {
			w.WriteHeader(b.answer(folder, block, token))
			return
		}
		switch _, err := os.Stat(filepath.Join(root, r.URL.Path)); {
		case token:
			w.WriteHeader(http.StatusForbidden)
		case err != nil:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	var sites []Site
	for _, d := range []string{"a.example", "b.example"} {
		if err := os.Mkdir(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
		sites = append(sites, Site{Domain: d, Root: filepath.Join(home, d)})
	}
	b.m = &Manager{Home: home, StateFile: filepath.Join(t.TempDir(), "site-blocks.json"), UserAgent: "towerhound-agent/test", Settle: time.Millisecond,
		Sites: func(context.Context) ([]Site, error) { return sites, nil },
		Endpoints: func(Site) []Endpoint {
			return []Endpoint{{Addr: netip.MustParseAddrPort(srv.Listener.Addr().String())}}
		}}
	return b
}

func (b *bench) file(site string) string { return filepath.Join(b.home, site, ".htaccess") }

func (b *bench) sync(want string, addresses ...string) {
	b.t.Helper()
	results, err := b.m.Sync(context.Background(), addresses, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	var got []string
	for _, r := range results {
		got = append(got, r.State)
	}
	if strings.Join(got, " ") != want {
		b.t.Fatalf("states %q, want %q", got, want)
	}
	for _, site := range []string{"a.example", "b.example"} {
		if left, _ := filepath.Glob(filepath.Join(b.home, site, "*towerhound*")); left != nil {
			b.t.Fatalf("left behind: %v", left)
		}
		if left, _ := filepath.Glob(filepath.Join(b.home, site, ".htaccess.*")); left != nil {
			b.t.Fatalf("left behind: %v", left)
		}
	}
}

// original checks that the sites are as they were: rules in a, no file in b.
func (b *bench) original(rules string) {
	b.t.Helper()
	if got := text(b.t, b.file("a.example")); got != rules {
		b.t.Fatalf("a: %q", got)
	}
	if _, err := os.Stat(b.file("b.example")); !os.IsNotExist(err) {
		b.t.Fatalf("b: %v", err)
	}
}

const siteRules = "# BEGIN WordPress\r\nRewriteEngine On\r\n# END WordPress"

func TestSyncAddsChangesAndRemoves(t *testing.T) {
	b := newBench(t)
	write(t, b.file("a.example"), siteRules, 0o640)

	b.sync("") // no address: nothing is asked, written or remembered
	b.original(siteRules)
	if _, err := os.Stat(b.m.StateFile); b.asked != 0 || !os.IsNotExist(err) {
		t.Fatalf("asked %d, state file %v", b.asked, err)
	}

	b.sync("active active", "203.0.113.7")
	a := text(t, b.file("a.example"))
	if !strings.HasSuffix(a, endMark+"\n"+siteRules) || !strings.Contains(a, "-R '203.0.113.7'") {
		t.Fatalf("%q", a)
	}
	if info, _ := os.Stat(b.file("a.example")); info.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", info.Mode())
	}

	asked := b.asked
	b.sync("active active", "203.0.113.7") // nothing changed: the sites are left alone
	if b.asked != asked {
		t.Fatalf("asked again (%d)", b.asked-asked)
	}

	b.sync("active active", "198.51.100.0/24")
	a = text(t, b.file("a.example"))
	if strings.Contains(a, "203.0.113.7") || !strings.Contains(a, "198.51.100.0/24") || strings.Count(a, beginMark) != 1 {
		t.Fatalf("%q", a)
	}

	// The site writes its file anew: the block comes back, the new rules stay.
	write(t, b.file("a.example"), "Options -Indexes\n", 0o640)
	b.sync("active active", "198.51.100.0/24")
	if a = text(t, b.file("a.example")); !strings.Contains(a, "198.51.100.0/24") || !strings.HasSuffix(a, "Options -Indexes\n") {
		t.Fatalf("%q", a)
	}

	b.sync("")
	b.original("Options -Indexes\n")
	if _, err := os.Stat(b.m.StateFile); !os.IsNotExist(err) {
		t.Fatalf("state file: %v", err)
	}
}

func TestAWebServerThatDoesNotUnderstandTheBlockNeverSeesItInTheSite(t *testing.T) {
	for state, answer := range map[string]func(string, bool, bool) int{
		StateNoEffect:  func(string, bool, bool) int { return 200 },
		StateDisturbed: func(_ string, block, _ bool) int { return map[bool]int{true: 403, false: 200}[block] },
	} {
		b := newBench(t)
		write(t, b.file("a.example"), siteRules, 0o644)
		harmed := false
		b.answer = func(folder string, block, token bool) int {
			harmed = harmed || block && !strings.HasPrefix(filepath.Base(folder), trialPrefix)
			return answer(folder, block, token)
		}
		b.sync(state+" "+state, "203.0.113.7")
		b.original(siteRules)
		if harmed {
			t.Errorf("%s: the block was in the site", state)
		}
		asked := b.asked
		b.sync(state+" "+state, "203.0.113.7") // not tried again right away
		if b.asked != asked {
			t.Errorf("%s: asked again", state)
		}
	}
}

func TestASiteThatChangesItsAnswerGetsItsFileBack(t *testing.T) {
	b := newBench(t)
	write(t, b.file("a.example"), siteRules, 0o644)
	b.answer = func(folder string, block, token bool) int {
		switch {
		case token:
			return 403
		case block && folder == filepath.Join(b.home, "a.example"):
			return 500
		}
		return 200
	}
	b.sync("disturbed active", "203.0.113.7")
	if got := text(t, b.file("a.example")); got != siteRules {
		t.Fatalf("%q", got)
	}
}

func TestAClosedSiteIsBlockedWithoutProof(t *testing.T) {
	b := newBench(t)
	b.answer = func(string, bool, bool) int { return 403 }
	b.sync("unchecked unchecked", "203.0.113.7")
	if !strings.Contains(text(t, b.file("a.example")), "203.0.113.7") {
		t.Fatal("no block")
	}
}

func TestASiteThatDoesNotAnswerHereIsLeftAlone(t *testing.T) {
	b := newBench(t)
	write(t, b.file("a.example"), siteRules, 0o644)
	answers := b.m.Endpoints
	b.m.Endpoints = func(Site) []Endpoint { return nil }
	b.sync("no_answer no_answer", "203.0.113.7")
	b.original(siteRules)

	// Once the block is there, an address can be added and removed while the web server is down.
	b.m.Endpoints = answers
	b.sync("active active", "198.51.100.1")
	b.m.Endpoints = func(Site) []Endpoint { return nil }
	b.sync("unchecked unchecked", "198.51.100.2")
	if got := text(t, b.file("a.example")); strings.Contains(got, "198.51.100.1") || !strings.Contains(got, "198.51.100.2") {
		t.Fatalf("%q", got)
	}
	b.sync("")
	b.original(siteRules)
}

func TestFilesThatAreNotTouched(t *testing.T) {
	b := newBench(t)
	shared := filepath.Join(b.home, "shared.conf")
	write(t, shared, siteRules, 0o644)
	if err := os.Symlink(shared, b.file("a.example")); err != nil {
		t.Fatal(err)
	}
	damaged := beginMark + "\nRewriteEngine On\n"
	write(t, b.file("b.example"), damaged, 0o644)
	b.sync("file hand_edits", "203.0.113.7")
	if text(t, shared) != siteRules || text(t, b.file("b.example")) != damaged {
		t.Fatal("changed")
	}
	if info, _ := os.Lstat(b.file("a.example")); info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link is gone")
	}
}

func TestADocumentRootOutsideTheHomeIsLeftAlone(t *testing.T) {
	b := newBench(t)
	outside := t.TempDir()
	if err := os.Remove(filepath.Join(b.home, "a.example")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(b.home, "a.example")); err != nil {
		t.Fatal(err)
	}
	b.sync("outside active", "203.0.113.7")
	if files, _ := os.ReadDir(outside); len(files) != 0 {
		t.Fatalf("%v", files)
	}
}

func TestAFolderThatIsNoSiteAnyMoreIsCleaned(t *testing.T) {
	b := newBench(t)
	write(t, b.file("a.example"), siteRules, 0o644)
	b.sync("active active", "203.0.113.7")
	b.m.sites = b.m.sites[1:]
	b.sync("active", "203.0.113.7")
	if got := text(t, b.file("a.example")); got != siteRules {
		t.Fatalf("%q", got)
	}
}

// Clean works from the state file alone: after a restart, without cPanel and without the web server.
func TestCleanAfterARestart(t *testing.T) {
	b := newBench(t)
	write(t, b.file("a.example"), siteRules, 0o644)
	b.sync("active active", "203.0.113.7")
	fresh := &Manager{StateFile: b.m.StateFile}

	// A damaged block is reported and stays on the list.
	good := text(t, b.file("a.example"))
	write(t, b.file("a.example"), strings.Replace(good, endMark, "", 1), 0o644)
	if err := fresh.Clean(); err == nil || !strings.Contains(err.Error(), b.file("a.example")) {
		t.Fatal(err)
	}
	if _, err := os.Stat(b.file("b.example")); !os.IsNotExist(err) {
		t.Fatal("b was not cleaned")
	}
	write(t, b.file("a.example"), good, 0o644)
	if err := fresh.Clean(); err != nil {
		t.Fatal(err)
	}
	b.original(siteRules)
	if err := fresh.Clean(); err != nil {
		t.Fatal(err)
	}
}

func TestANewerSettingEndsTheRound(t *testing.T) {
	b := newBench(t)
	n := 0
	results, err := b.m.Sync(context.Background(), []string{"203.0.113.7"}, func() bool { n++; return n > 1 })
	if err != nil || len(results) != 1 {
		t.Fatalf("%v %v", results, err)
	}
	b.sync("")
	if _, err := os.Stat(b.file("a.example")); !os.IsNotExist(err) {
		t.Fatal("not cleaned")
	}
}
