package apps

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const secret = "S3CR3T-value"

func audits(t *testing.T, s Scanner) map[string]*Audit {
	t.Helper()
	r := s.Scan(context.Background())
	out := map[string]*Audit{}
	for _, a := range r.Apps {
		if a.Type == TypeNPM {
			if a.Audit != nil {
				t.Errorf("%s: an npm project was checked", a.Path)
			}
			continue
		}
		out[strings.TrimPrefix(strings.TrimPrefix(a.Path, s.Roots[0]), "/")] = a.Audit
	}
	if b, _ := json.Marshal(r); strings.Contains(string(b), secret) {
		t.Fatalf("a value from a settings file is in the result: %s", b)
	}
	return out
}

func TestDebugMode(t *testing.T) {
	const ci3Index = "<?php\n/* define('ENVIRONMENT', 'x'); */\n\tdefine('ENVIRONMENT', isset($_SERVER['CI_ENV']) ? $_SERVER['CI_ENV'] : 'development');\nswitch (ENVIRONMENT) {}\n"
	cache := func(debug string) string {
		return "<?php return array (\n  'mail' => \n  array (\n    'debug' => true,\n    'password' => '" + secret + "',\n  ),\n  'app' => \n  array (\n    'name' => 'x',\n    'key' => '" + secret +
			"',\n" + debug + "    'providers' => \n    array (\n      0 => 'debug',\n    ),\n  ),\n  'z' => \n  array (\n    'debug' => true,\n  ),\n);\n"
	}
	for name, tc := range map[string]struct {
		typ   string
		files map[string]string
		want  string
	}{
		"laravel on":                    {TypeLaravel, map[string]string{".env": "APP_KEY=" + secret + "\r\nAPP_DEBUG=true\r\nDB_PASSWORD=" + secret}, "true"},
		"laravel quoted":                {TypeLaravel, map[string]string{".env": "export APP_DEBUG = \"True\" # " + secret}, "true"},
		"laravel on by 1":               {TypeLaravel, map[string]string{".env": "APP_DEBUG=1"}, "true"},
		"laravel off":                   {TypeLaravel, map[string]string{".env": "APP_DEBUG=false # true"}, "false"},
		"laravel off in brackets":       {TypeLaravel, map[string]string{".env": "APP_DEBUG=(false)"}, "false"},
		"laravel, the last one counts":  {TypeLaravel, map[string]string{".env": "APP_DEBUG=true\nAPP_DEBUG=false\n"}, "false"},
		"laravel comment":               {TypeLaravel, map[string]string{".env": "#APP_DEBUG=true\nXAPP_DEBUG=true\nAPP_DEBUG_X=true"}, "false"},
		"laravel without .env":          {TypeLaravel, nil, "null"},
		"laravel cache wins, off":       {TypeLaravel, map[string]string{".env": "APP_DEBUG=true", "bootstrap/cache/config.php": cache("    'debug' => false,\n")}, "false"},
		"laravel cache wins, on":        {TypeLaravel, map[string]string{".env": "APP_DEBUG=false", "bootstrap/cache/config.php": cache("    'debug' => true,\n")}, "true"},
		"laravel cache without it":      {TypeLaravel, map[string]string{".env": "APP_DEBUG=true", "bootstrap/cache/config.php": cache("")}, "null"},
		"ci4 development":               {TypeCodeIgniter4, map[string]string{".env": "CI_ENVIRONMENT = development\ndatabase.default.password = " + secret}, "true"},
		"ci4 production":                {TypeCodeIgniter4, map[string]string{".env": "CI_ENVIRONMENT = 'production'"}, "false"},
		"ci4, the first one counts":     {TypeCodeIgniter4, map[string]string{".env": "CI_ENVIRONMENT=development\nCI_ENVIRONMENT=production"}, "true"},
		"ci4 as delivered":              {TypeCodeIgniter4, map[string]string{".env": "# CI_ENVIRONMENT = production"}, "false"},
		"ci3 as delivered":              {TypeCodeIgniter3, map[string]string{"index.php": ci3Index}, "true"},
		"ci3 in public/":                {TypeCodeIgniter3, map[string]string{"public/index.php": strings.Replace(ci3Index, "development", "production", 1)}, "false"},
		"ci3 set in .htaccess":          {TypeCodeIgniter3, map[string]string{"index.php": ci3Index, ".htaccess": "RewriteEngine on\n  SetEnv CI_ENV production\n"}, "false"},
		"ci3 fixed, .htaccess no use":   {TypeCodeIgniter3, map[string]string{"index.php": "<?php\ndefine('ENVIRONMENT', 'development');", ".htaccess": "SetEnv CI_ENV production"}, "true"},
		"ci3 with ??":                   {TypeCodeIgniter3, map[string]string{"index.php": "<?php\ndefine(\"ENVIRONMENT\", $_SERVER['CI_ENV'] ?? 'production');"}, "false"},
		"ci3 decided by host name":      {TypeCodeIgniter3, map[string]string{"index.php": "<?php\nif ($a)\n define('ENVIRONMENT', 'development');\nelse\n define('ENVIRONMENT', 'production');"}, "null"},
		"composer project: no such one": {TypeComposer, map[string]string{".env": "APP_DEBUG=true"}, "null"},
		"env is a link":                 {TypeLaravel, map[string]string{".env": "-> /etc/passwd"}, "null"},
	} {
		fd, err := syscall.Open(tree(t, tc.files), openFlags|syscall.O_DIRECTORY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(debugMode(fd, tc.typ)); string(b) != tc.want {
			t.Errorf("%s: %s, want %s", name, b, tc.want)
		}
		syscall.Close(fd)
	}
}

// listenOf returns the address of a test server the way the web server configuration names it.
func listenOf(srv *httptest.Server) []Listen {
	return []Listen{{Addr: netip.MustParseAddrPort(srv.Listener.Addr().String()), TLS: srv.TLS != nil}}
}

func TestWebAccess(t *testing.T) {
	env := "APP_KEY=" + secret + "\nAPP_DEBUG=false\n"
	root := tree(t, map[string]string{
		"open/composer.lock": lock("laravel/framework@v11.0.0"), "open/.env": env, "open/public/index.php": "<?php",
		"open/storage/logs/laravel.log": strings.Repeat("log "+secret+"\n", 1000), "open/storage/logs/a.log": "x",
		"sub/api v2/composer.lock": lock("codeigniter4/framework@v4.4.3"), "sub/api v2/.env": env,
		"sub/api v2/writable/logs/log-2026-12-01.log": "old", "sub/api v2/writable/logs/log-2026-12-24.log": "new", "sub/api v2/writable/logs/log.php": "<?php",
		"good/composer.lock": lock("laravel/framework@v11.0.0"), "good/.env": env, "good/public/index.php": "<?php", "good/storage/logs/laravel.log": "x",
		"ci3/system/core/CodeIgniter.php": "<?php const CI_VERSION = '3.1.13';", "ci3/application/index.html": "Directory access is forbidden.", "ci3/application/config/database.php": "<?php",
		"plain/composer.lock": lock("a/b@1.0.0"), "plain/.env": env,
		"unknown/composer.lock": lock("a/b@1.0.0"), "unknown/.env": env,
		"empty/composer.lock": lock("a/b@1.0.0"),
	})
	var asked []string
	files := func(dir string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked = append(asked, r.URL.Path)
			if r.UserAgent() != "test/1" {
				t.Errorf("User-Agent %q", r.UserAgent())
			}
			b, err := os.ReadFile(filepath.Join(dir, r.URL.Path)) // http.ServeFile redirects index.html
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Write(b)
		})
	}
	start := func(h http.Handler) *httptest.Server { s := httptest.NewServer(h); t.Cleanup(s.Close); return s }
	open, tls := start(files(root+"/open")), httptest.NewTLSServer(files(root+"/sub"))
	defer tls.Close()
	noPrivate := start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/.") {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		files(root+"/ci3").ServeHTTP(w, r)
	}))
	catchAll := start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<!doctype html>", strings.Repeat("x", 9000))
	}))
	redirect := start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, open.URL+"/.env", http.StatusFound) }))
	broken := start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	away := []Listen{{Addr: netip.MustParseAddrPort("203.0.113.9:80")}} // not an address of this machine

	run := func(sites ...Site) map[string]string {
		asked = nil
		out := map[string]string{}
		for p, a := range audits(t, Scanner{Roots: []string{root}, Settings: true, Sites: sites, UserAgent: "test/1"}) {
			b, _ := json.Marshal(a.Web)
			out[p] = string(b) + strings.Join(a.Unchecked, "")
			if a.Files != nil || a.Core != nil {
				t.Errorf("%s: files were checked", p)
			}
		}
		return out
	}
	expect := func(got map[string]string, want map[string]string) {
		t.Helper()
		for p, w := range want {
			if got[p] != w {
				t.Errorf("%s: %s, want %s", p, got[p], w)
			}
		}
	}
	link := filepath.Join(t.TempDir(), "docroot")
	os.Symlink(root+"/open", link)
	got := run(Site{"open.test", link, listenOf(open)}, Site{"sub.test", root + "/sub", listenOf(tls)}, Site{"good.test", root + "/good/public", listenOf(open)},
		Site{"ci3.test", root + "/ci3", listenOf(noPrivate)}, Site{"plain.test", root + "/plain", listenOf(catchAll)})
	expect(got, map[string]string{
		"open": `{".env":true,"storage":true}`, "sub/api v2": `{".env":true,"writable":true}`, "good": `{".env":false,"storage":false}`,
		"ci3": `{"application":true}`, "plain": `{".env":false}`, "unknown": `{}`, "empty": `{}`,
	})
	for _, p := range asked {
		if strings.HasSuffix(p, ".php") {
			t.Errorf("a PHP file was run: %s", p)
		}
	}
	plain := func(l ...Listen) map[string]string {
		return run(Site{"plain.test", root + "/plain", l}, Site{"other.test", root + "/nothing", listenOf(open)})
	}
	expect(plain(listenOf(redirect)...), map[string]string{"plain": `{".env":false}`})
	if len(asked) != 0 {
		t.Errorf("a redirect was followed: %v", asked)
	}
	expect(plain(listenOf(broken)...), map[string]string{"plain": `{}web`})
	expect(plain(away...), map[string]string{"plain": `{}web`})
	expect(plain(), map[string]string{"plain": `{}web`})
	expect(run(), map[string]string{"plain": `{}web`, "empty": `{}`})
}

// watch is a project whose files are scanned again and again.
type watch struct {
	t      *testing.T
	root   string
	state  string
	limits Limits
}

func newWatch(t *testing.T, files map[string]string) *watch {
	return &watch{t: t, root: tree(t, files), state: t.TempDir(), limits: Limits{Settle: time.Nanosecond}}
}

func (w *watch) write(files map[string]string) {
	w.t.Helper()
	for name := range files {
		os.Remove(filepath.Join(w.root, name))
	}
	addTree(w.t, w.root, files)
}

// scan returns "packages | code" of a project: the changed files, "+" marks new ones.
func (w *watch) scan(project string) string {
	w.t.Helper()
	a := audits(w.t, Scanner{Roots: []string{w.root}, StateDir: w.state, Limits: w.limits})[project]
	if a == nil {
		return "no audit"
	}
	if a.Files == nil {
		return "not watched " + strings.Join(a.Unchecked, " ")
	}
	set := func(c Changes) string {
		var out []string
		for _, f := range c.List {
			if f.Added {
				f.Path = "+" + f.Path
			}
			out = append(out, f.Path)
		}
		if (c.Digest == "") != (c.Total == 0) || c.Total < len(c.List) {
			w.t.Errorf("%+v", c)
		}
		return strings.Join(out, " ")
	}
	mark := " | "
	if !a.Files.Deploys {
		mark = " |? "
	}
	return set(a.Files.Packages) + mark + set(a.Files.Code)
}

func (w *watch) expect(what, project, want string) {
	w.t.Helper()
	if got := w.scan(project); got != want {
		w.t.Errorf("%s: %q, want %q", what, got, want)
	}
}

func TestChangedFiles(t *testing.T) {
	commit := func(c string) string { return strings.Repeat(c, 40) + "\n" }
	w := newWatch(t, map[string]string{
		"app/composer.lock": lock("laravel/framework@v11.0.0"), "app/.git/HEAD": "ref: refs/heads/main\n", "app/.git/refs/heads/main": commit("a"),
		"app/app/User.php": "<?php 1", "app/app/Post.php": "<?php 1", "app/public/index.php": "<?php 1", "app/vendor/a/b/x.php": "<?php 1", "app/vendor/a/b/cache/y.php": "<?php 1",
		"app/vendor/composer/autoload_real.php": "<?php 1", "app/vendor/autoload.php": "<?php 1", "app/README.md": "1",
	})
	w.expect("reference", "app", " | ")
	w.expect("nothing changed", "app", " | ")

	// What the application writes itself, other files, and the same content written again.
	w.write(map[string]string{"app/storage/framework/views/a.php": "<?php 2", "app/bootstrap/cache/services.php": "<?php 2", "app/vendor/composer/autoload_classmap.php": "<?php 2", "app/.hidden/a.php": "<?php 2",
		"app/README.md": "2", "app/public/style.css": "2", "app/node_modules/x/a.php": "2", "app/app/User.php": "<?php 1", "app/public/link.php": "-> /etc/passwd"})
	w.expect("no PHP code changed", "app", " | ")

	w.write(map[string]string{"app/vendor/a/b/x.php": "<?php evil", "app/vendor/a/b/cache/z.PHP": "<?php evil", "app/public/shell.phtml": "<?php evil", "app/app/Post.php": "<?php 2", "app/vendor/autoload.php": "<?php 2"})
	first := w.scan("app")
	for _, part := range []string{" | ", "vendor/a/b/x.php", "+vendor/a/b/cache/z.PHP", "+public/shell.phtml", "app/Post.php", "vendor/autoload.php"} {
		if !strings.Contains(first, part) {
			t.Errorf("%q is missing in %q", part, first)
		}
	}
	w.expect("it stays until it is undone", "app", first)

	// A deployment replaces a file and leaves the others: those were reported and are still there.
	w.write(map[string]string{"app/.git/refs/heads/main": commit("b"), "app/app/Post.php": "<?php 3", "app/app/New.php": "<?php 3", "app/vendor/autoload.php": "<?php 1", "app/vendor/a/b/x.php": "<?php 1"})
	w.expect("deployment", "app", "+vendor/a/b/cache/z.PHP | +public/shell.phtml")
	os.Remove(filepath.Join(w.root, "app/vendor/a/b/cache/z.PHP"))
	os.Remove(filepath.Join(w.root, "app/public/shell.phtml"))
	w.expect("cleaned", "app", " | ")
	w.write(map[string]string{"app/app/New.php": "<?php 4"})
	w.expect("after the deployment", "app", " | app/New.php")

	// Deployments that only one mark shows. In this order: a detached HEAD does not read the refs.
	for _, d := range []struct {
		name  string
		files map[string]string
	}{
		{"packed ref", map[string]string{"app/.git/packed-refs": "# pack-refs\n" + strings.Repeat("c", 40) + " refs/heads/main\n", "app/.git/refs/heads/main": "-> gone"}},
		{"detached", map[string]string{"app/.git/HEAD": commit("d")}},
		{"lock file", map[string]string{"app/composer.lock": lock("laravel/framework@v11.0.1")}},
		{"installed", map[string]string{"app/vendor/composer/installed.json": lock("laravel/framework@v11.0.2")}},
		{"npm lock", map[string]string{"app/package-lock.json": npmLock("vite@5.0.0")}},
		{"REVISION", map[string]string{"app/REVISION": "42"}},
	} {
		w.expect(d.name+", before", "app", w.scan("app"))
		d.files["app/app/"+strings.ReplaceAll(d.name, " ", "")+".php"] = "<?php 1"
		w.write(d.files)
		if got := w.scan("app"); got != " | app/New.php" { // reported before and not touched by any of them
			t.Errorf("%s: %q", d.name, got)
		}
	}
}

func TestDeploymentInProgress(t *testing.T) {
	w := newWatch(t, map[string]string{"app/composer.lock": lock("a/b@1.0.0"), "app/.git/HEAD": strings.Repeat("a", 40), "app/x.php": "1", "app/vendor/a/b.php": "1"})
	w.limits.Settle = time.Hour
	w.expect("reference", "app", " | ")
	w.write(map[string]string{"app/x.php": "2", "app/vendor/a/b.php": "2"})
	w.expect("young files wait", "app", " | ")
	w.write(map[string]string{"app/.git/HEAD": strings.Repeat("b", 40)})
	w.expect("the deployment has finished", "app", " | ")
	w.expect("and is the new reference", "app", " | ")

	w.write(map[string]string{"app/x.php": "3"})
	w.expect("young", "app", " | ")
	w.write(map[string]string{"app/x.php": "4"}) // touched again: that does not keep it hidden
	w.expect("still different", "app", " | x.php")
}

func TestWithoutDeploymentMark(t *testing.T) {
	w := newWatch(t, map[string]string{"site/composer.lock": lock("a/b@1.0.0"), "site/x.php": "1", "site/vendor/a/b.php": "1"})
	w.expect("reference", "site", " |? ")
	w.write(map[string]string{"site/x.php": "2", "site/vendor/a/b.php": "2"})
	w.expect("changed", "site", "vendor/a/b.php |? x.php")
	w.write(map[string]string{"site/composer.lock": lock("a/b@1.0.1")})
	w.expect("own code cannot be judged, packages can", "site", "vendor/a/b.php |? ")
}

func TestNestedAndReleases(t *testing.T) {
	w := newWatch(t, map[string]string{
		"repo/.git/HEAD": strings.Repeat("a", 40), "repo/system/core/CodeIgniter.php": "<?php const CI_VERSION = '3.0.99';", "repo/application/composer.lock": lock("a/b@1.0.0"), "repo/application/x.php": "1", "repo/index.php": "1",
		"dep/current": "-> releases/1", "dep/releases/1/composer.lock": lock("a/b@1.0.0"), "dep/releases/1/x.php": "1", "dep/releases/2/composer.lock": lock("a/b@1.0.0"), "dep/releases/2/x.php": "2", "dep/releases/2/new.php": "2",
	})
	for _, p := range []string{"repo", "repo/application", "dep/current"} {
		w.expect("reference", p, " | ")
	}
	w.write(map[string]string{"repo/application/x.php": "2", "repo/system/core/Loader.php": "2", "dep/current": "-> releases/2"})
	w.expect("inner project", "repo/application", " | x.php")
	w.write(map[string]string{"repo/application/x.php": "3"})
	w.expect("outer project", "repo", "+system/core/Loader.php | ")
	w.expect("next release", "dep/current", " | ")
}

func TestWatchLimits(t *testing.T) {
	files := map[string]string{"big/composer.lock": lock("a/b@1.0.0"), "small/composer.lock": lock("a/b@1.0.0"), "small/a.php": "1"}
	for i := range 20 {
		files[fmt.Sprintf("big/%d.php", i)] = "1"
	}
	w := newWatch(t, files)
	w.limits.AppFiles = 10
	w.expect("too large", "big", "not watched ")
	w.expect("others go on", "small", " |? ")
	w.limits.AppFiles, w.limits.Files = 0, 4
	w.expect("no share left", "big", "not watched files")

	// A project that disappears gives its baseline back, and an unreadable one is replaced.
	w.limits.Files = 0
	w.expect("reference", "big", " |? ")
	entries, _ := os.ReadDir(w.state)
	if len(entries) != 2 {
		t.Fatalf("%d baselines", len(entries))
	}
	for _, e := range entries {
		p := filepath.Join(w.state, e.Name())
		if i, _ := e.Info(); i.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", i.Mode())
		}
		os.Truncate(p, 100)
		old := time.Now().Add(-baselineAge - time.Hour)
		os.Chtimes(p, old, old)
	}
	os.RemoveAll(filepath.Join(w.root, "big"))
	w.expect("new reference", "small", " |? ")
	if entries, _ = os.ReadDir(w.state); len(entries) != 1 {
		t.Fatalf("%d baselines left", len(entries))
	}
}

func TestCodeIgniter3Core(t *testing.T) {
	releases := ci3Releases()
	if len(releases) != 21 || len(releases["3.0.0"]) != 172 || len(releases["3.1.13"]) != 176 {
		t.Fatalf("%d releases, %d and %d files", len(releases), len(releases["3.0.0"]), len(releases["3.1.13"]))
	}
	const core = "<?php\n\tconst CI_VERSION = '3.9.9';\n"
	releases["3.9.9"] = map[string]string{"core/CodeIgniter.php": digestOf([]byte(core)).String(), "core/Loader.php": digestOf([]byte("a\nb\n")).String(), "core/Gone.php": "x"}
	defer delete(releases, "3.9.9")
	w := newWatch(t, map[string]string{"ci/system/core/CodeIgniter.php": core, "ci/system/core/Loader.php": "a\r\nb\r\n", "ci/system/language/turkish/form_lang.php": "<?php 1",
		"ci/system/index.html": "x", "old/system/core/CodeIgniter.php": "<?php const CI_VERSION = '3.2.0-dev';"})
	get := func(project string) *Audit {
		return audits(t, Scanner{Roots: []string{w.root}, StateDir: w.state, Limits: w.limits})[project]
	}
	show := func(project string) string { b, _ := json.Marshal(get(project).Core); return string(b) }
	if got := show("ci"); got != `{"version":"3.9.9","known":true,"changes":{"total":0,"list":[]}}` {
		t.Errorf("official files: %s", got)
	}
	if got := show("old"); got != `{"version":"3.2.0-dev","known":false,"changes":{"total":0,"list":[]}}` {
		t.Errorf("unknown release: %s", got)
	}
	w.write(map[string]string{"ci/system/core/Loader.php": "evil", "ci/system/libraries/x.php": "evil", "ci/system/language/turkish/form_lang.php": "<?php 2"})
	a := get("ci")
	if c := a.Core.Changes; c.Total != 2 || c.Digest == "" || !strings.Contains(fmt.Sprint(c.List), "{system/core/Loader.php false}") || !strings.Contains(fmt.Sprint(c.List), "{system/libraries/x.php true}") {
		t.Errorf("%+v", c)
	}
	if p := a.Files.Packages; p.Total != 1 || p.List[0].Path != "system/language/turkish/form_lang.php" {
		t.Errorf("only what the official release does not tell is left to the watch: %+v", p)
	}

	// An update that is still running is held back once.
	w.limits.Settle = time.Hour
	w.write(map[string]string{"ci/system/core/Loader.php": "a\nb\n", "ci/system/libraries/x.php": "2"})
	if a = get("ci"); a.Core != nil || fmt.Sprint(a.Unchecked) != "[core]" {
		t.Errorf("%+v", a)
	}
	if a = get("ci"); a.Core == nil || a.Core.Changes.Total != 1 {
		t.Errorf("%+v", a)
	}
}

func TestChangesAreBounded(t *testing.T) {
	var list []changed
	for i := range 100 {
		list = append(list, changed{path: fmt.Sprintf("%s\n\x1b[31m\xff%03d.php", strings.Repeat("é", 400), i), at: time.Unix(int64(i), 0)})
	}
	c := newChanges(list)
	if c.Total != 100 || len(c.List) != maxListed {
		t.Fatalf("%d of %d", len(c.List), c.Total)
	}
	if p := c.List[0].Path; len(p) > maxShownPath || strings.ContainsAny(p, "\n\x1b\xff") {
		t.Errorf("%q", p)
	}
	if p := shownPath("a\n\x1b\xffb"); p != "a???b" {
		t.Errorf("%q", p)
	}
	list = list[:99]
	if newChanges(list).Digest == c.Digest {
		t.Error("the digest does not depend on every file")
	}
}

// TestAuditShares: an account full of projects does not use up the checks of the others.
func TestAuditShares(t *testing.T) {
	files := map[string]string{"zed/composer.lock": lock("a/b@1.0.0"), "zed/a.php": "1"}
	for i := range 40 {
		files[fmt.Sprintf("amy/%d/composer.lock", i)] = lock("a/b@1.0.0")
		files[fmt.Sprintf("amy/%d/a.php", i)] = "1"
	}
	root := tree(t, files)
	r := Scanner{Roots: []string{root + "/amy", root + "/zed"}, StateDir: t.TempDir(), Limits: Limits{Files: 20}}.Scan(context.Background())
	watched := map[string]int{}
	for _, a := range r.Apps {
		if a.Audit != nil && a.Audit.Files != nil {
			watched[strings.Split(strings.TrimPrefix(a.Path, root+"/"), "/")[0]]++
		}
	}
	if watched["zed"] != 1 || watched["amy"] != 10 {
		t.Errorf("%v", watched)
	}
}
