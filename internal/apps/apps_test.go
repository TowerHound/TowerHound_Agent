package apps

import (
	"context"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// tree writes files (path → content) below a new directory. A content of "-> x" makes a symbolic link to x.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	addTree(t, root, files)
	return root
}

func addTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		if target, ok := strings.CutPrefix(content, "-> "); ok {
			err = os.Symlink(target, p)
		} else {
			err = os.WriteFile(p, []byte(content), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func lock(pkgs ...string) string {
	var items []string
	for _, p := range pkgs {
		n, v := splitSpec(p)
		items = append(items, fmt.Sprintf(`{"name":%q,"version":%q,"source":{"url":"https://git.example/secret"},"authors":[{"email":"a@b.c"}]}`, n, v))
	}
	return `{"_readme":["x"],"packages":[` + strings.Join(items, ",") + `],"packages-dev":[],"platform":{"php":"^8.2"}}`
}

func npmLock(pkgs ...string) string {
	items := []string{`"":{"name":"site","version":"1.0.0"}`}
	for _, p := range pkgs {
		n, v := splitSpec(p)
		items = append(items, fmt.Sprintf(`"node_modules/%s":{"version":%q,"resolved":"https://registry.example/x.tgz"}`, n, v))
	}
	return `{"name":"site","lockfileVersion":3,"packages":{` + strings.Join(items, ",") + `}}`
}

// show renders a result as "path type name@version ..." lines, with root cut off.
func show(root string, r Result) []string {
	var out []string
	for _, a := range r.Apps {
		l := strings.TrimPrefix(strings.TrimPrefix(a.Path, root), "/") + " " + a.Type
		for _, p := range a.Packages {
			l += " " + p.Name + "@" + p.Version
		}
		out = append(out, l)
	}
	return out
}

func check(t *testing.T, root string, r Result, incomplete bool, want ...string) {
	t.Helper()
	if got := show(root, r); !reflect.DeepEqual(got, want) {
		t.Errorf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	if r.Incomplete != incomplete {
		t.Errorf("incomplete = %v, want %v", r.Incomplete, incomplete)
	}
}

func scan(root string) Result { return Scanner{Roots: []string{root}}.Scan(context.Background()) }

func TestProjectTypes(t *testing.T) {
	root := tree(t, map[string]string{
		// installed.json wins over composer.lock; one directory can hold a PHP and a Node.js project.
		"shop/composer.lock":                                       lock("laravel/framework@v11.0.0"),
		"shop/vendor/composer/installed.json":                      lock("laravel/framework@v10.1.0", "guzzlehttp/guzzle@7.8.1"),
		"shop/package-lock.json":                                   npmLock("vite@5.0.0", "@vue/compiler-core@3.4.0", "vite/node_modules/esbuild@0.19.3"),
		"shop/vendor/acme/lib/composer.lock":                       lock("must/not@1.0.0"),
		"shop/node_modules/vite/package-lock.json":                 npmLock("must-not@1.0.0"),
		"shop/storage/old/composer.lock":                           lock("must/not@1.0.0"),
		"ci4/composer.lock":                                        lock("codeigniter4/framework@v4.4.3"),
		"ci4zip/system/CodeIgniter.php":                            "<?php\nclass CodeIgniter {\n    public const CI_VERSION = '4.1.0';\n",
		"ci3/system/core/CodeIgniter.php":                          "<?php\n\tconst CI_VERSION = '3.1.13';\n",
		"ci3/application/composer.lock":                            lock("dompdf/dompdf@v2.0.0"),
		"ci30/system/core/CodeIgniter.php":                         "<?php\n\tdefine('CI_VERSION', '3.0.0');\n",
		"ci30/composer.lock":                                       lock("monolog/monolog@2.0.0"),
		"ci2/system/core/CodeIgniter.php":                          "<?php\n\tdefine('CI_VERSION', '2.2.0');\n",
		"api/vendor/composer/installed.json":                       `[{"name":"Slim/Slim","version":"4.0.0"},{"name":"acme/app","version":"dev-feature/secret"}]`,
		"front/yarn.lock":                                          "# yarn lockfile v1\n\n\nlodash@^4.0.0:\n  version \"4.17.21\"\n",
		"front/package-lock.json":                                  npmLock("lodash@3.0.0"),
		"front/pnpm-lock.yaml":                                     "lockfileVersion: '9.0'\n\npackages:\n\n  lodash@4.17.20:\n    resolution: {integrity: x}\n",
		"blog/wp-content/plugins/x/vendor/composer/installed.json": lock("must/not@1.0.0"),
		".cache/composer.lock":                                     lock("must/not@1.0.0"),
		"plain/index.php":                                          "<?php",
	})
	check(t, root, scan(root), false,
		"api composer slim/slim@4.0.0",
		"ci3 codeigniter3 codeigniter/framework@3.1.13",
		"ci3/application composer dompdf/dompdf@v2.0.0",
		"ci30 codeigniter3 codeigniter/framework@3.0.0 monolog/monolog@2.0.0",
		"ci4 codeigniter4 codeigniter4/framework@v4.4.3",
		"ci4zip codeigniter4 codeigniter4/framework@4.1.0",
		"front npm lodash@4.17.20",
		"shop laravel guzzlehttp/guzzle@7.8.1 laravel/framework@v10.1.0",
		"shop npm @vue/compiler-core@3.4.0 esbuild@0.19.3 vite@5.0.0",
	)
}

func TestLockFormats(t *testing.T) {
	for name, tc := range map[string]struct {
		parse func(context.Context, []byte, *packageSet) error
		in    string
		want  string // "" = error
	}{
		"npm 6, nested and aliased": {parseNPM, `{"lockfileVersion":1,"dependencies":{
			"a":{"version":"1.0.0","requires":{"b":"^1"},"dependencies":{"b":{"version":"2.0.0"}}},
			"b":{"version":"1.0.0","dev":true},"alias":{"version":"npm:@real/pkg@3.0.0"},
			"git":{"version":"git+https://git.example/secret.git#abc"}}}`,
			"@real/pkg@3.0.0 a@1.0.0 b@1.0.0 b@2.0.0"},
		"npm 7 with both sections, workspaces and an alias": {parseNPM, `{"packages":{"":{"version":"1.0.0"},
			"packages/own":{"version":"1.0.0"},"node_modules/own":{"resolved":"packages/own","link":true},
			"node_modules/alias":{"name":"real","version":"3.0.0"}},"dependencies":{"alias":{"version":"npm:real@3.0.0"},"old":{"version":"9.9.9"}}}`,
			"real@3.0.0"},
		"npm without dependencies": {parseNPM, `{"name":"x","lockfileVersion":3,"packages":{}}`, "-"},
		"npm cut off":              {parseNPM, `{"packages":{"node_modules/a":{"version":"1.0.0"}`, ""},
		"npm other JSON":           {parseNPM, `{"hello":1}`, ""},
		"npm wrong type":           {parseNPM, `{"packages":[1]}`, ""},
		"npm too deep":             {parseNPM, strings.Repeat(`{"dependencies":{"a":`, 200) + "{}" + strings.Repeat("}}", 200), ""},
		"yarn classic": {parseYarn, `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.12.3"
  resolved "https://registry.example/core.tgz"
  dependencies:
    version "9.9.9"
    lodash "^4.17.19"

"alias@npm:real@^1.0.0":
  version "1.2.0"

"local@file:../local":
  version "1.0.0"

lodash@^4.17.19:
  version "4.17.20"
`, "@babel/core@7.12.3 lodash@4.17.20 real@1.2.0"},
		"yarn 4": {parseYarn, `__metadata:
  version: 8
  cacheKey: 10c0

"@babel/core@npm:^7.0.0, @babel/core@npm:^7.1.0":
  version: 7.12.3
  resolution: "@babel/core@npm:7.12.3"
  dependencies:
    lodash: "npm:^4.17.19"
  languageName: node
  linkType: hard

"site@workspace:.":
  version: 0.0.0-use.local
  resolution: "site@workspace:."

"typescript@patch:typescript@npm%3A^5.0.0#optional!builtin<compat/typescript>":
  version: 5.0.4
  resolution: "typescript@patch:typescript@npm%3A5.0.4#optional!builtin<compat/typescript>::version=5.0.4"
`, "@babel/core@7.12.3 typescript@5.0.4"},
		"yarn other text": {parseYarn, "hello\nworld:\n", ""},
		"pnpm 5": {parsePnpm, `lockfileVersion: 5.4

importers:
  .:
    specifiers: {}

packages:

  /@babel/core/7.12.3:
    resolution: {integrity: x}
  /react-dom/17.0.2_react@17.0.2:
    dev: false
  file:../local:
    version: 1.0.0

overrides:
  /not/1.0.0:
`, "@babel/core@7.12.3 react-dom@17.0.2"},
		"pnpm 6":            {parsePnpm, "lockfileVersion: '6.0'\npackages:\n\n  /@a/b@1.0.0(react@18.2.0):\n    dev: true\n  ? /c@2.0.0(x@1.0.0)\n  : dev: true\n", "@a/b@1.0.0 c@2.0.0"},
		"pnpm 9":            {parsePnpm, "lockfileVersion: '9.0'\npackages:\n\n  '@a/b@1.0.0':\n    x: 1\n  c@https://git.example/secret.tgz:\n    y: 1\n  d@2.0.0:\n    z: 1\nsnapshots:\n  e@3.0.0: {}\n", "@a/b@1.0.0 d@2.0.0"},
		"pnpm other YAML":   {parsePnpm, "packages:\n  /a/1.0.0:\n", ""},
		"composer cut off":  {parseComposer, `{"packages":[{"name":"a/b","version":"1.0.0"}`, ""},
		"composer other":    {parseComposer, `{"require":{}}`, ""},
		"composer null":     {parseComposer, `{"packages":null}`, ""},
		"composer binary":   {parseComposer, "\x00\xff\x00", ""},
		"composer empty":    {parseComposer, "", ""},
		"composer branches": {parseComposer, `{"packages":[{"name":"a/b","version":"dev-main"},{"name":"a/c","version":"1.x-dev"}],"packages-dev":[{"name":"a/d","version":"v2.0"}]}`, "a/c@1.x-dev a/d@v2.0"},
	} {
		w := &walker{lim: DefaultLimits}
		valid := validNPMName
		if strings.HasPrefix(name, "composer") {
			valid = validComposerName
		}
		set := w.newSet(valid)
		err := tc.parse(context.Background(), []byte(tc.in), set)
		var got []string
		for _, p := range set.sorted() {
			got = append(got, p.Name+"@"+p.Version)
		}
		switch {
		case tc.want == "" && err == nil:
			t.Errorf("%s: no error, got %v", name, got)
		case tc.want != "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && strings.Join(got, " ") != strings.TrimPrefix(tc.want, "-"):
			t.Errorf("%s: got %v, want %s", name, got, tc.want)
		}
	}
}

// TestDevelopmentPackages: "*" marks the packages reported as used for development only.
func TestDevelopmentPackages(t *testing.T) {
	const pnpm9 = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      app:
        specifier: ^1.0.0
        version: 1.0.0(peer@2.0.0)
      cjs:
        specifier: npm:real@^1.0.0
        version: real@1.0.0
      own:
        specifier: workspace:*
        version: link:packages/own
    devDependencies:
      tool:
        specifier: ^1.0.0
        version: 1.0.0
  packages/own:
    optionalDependencies:
      '@o/native':
        specifier: ^1.0.0
        version: 1.0.0

packages:

  '@o/native@1.0.0':
    resolution: {integrity: x}
  app@1.0.0:
    resolution: {integrity: x}
  both@1.0.0:
    resolution: {integrity: x}
  lost@1.0.0:
    resolution: {integrity: x}
  peer@2.0.0:
    resolution: {integrity: x}
  real@1.0.0:
    resolution: {integrity: x}
  tool@1.0.0:
    resolution: {integrity: x}
  toolib@1.0.0:
    resolution: {integrity: x}

snapshots:

  '@o/native@1.0.0': {}

  ? app@1.0.0(peer@2.0.0)
  : dependencies:
      both: 1.0.0
      peer: 2.0.0

  both@1.0.0: {}

  lost@1.0.0: {}

  peer@2.0.0: {}

  real@1.0.0: {}

  tool@1.0.0:
    dependencies:
      both: 1.0.0
    optionalDependencies:
      toolib: 1.0.0
    transitivePeerDependencies:
      - supports-color

  toolib@1.0.0:
    dependencies:
      tool: 1.0.0
`
	const pnpm9Want = "@o/native app both lost peer real tool* toolib*"
	for name, tc := range map[string]struct {
		parse func(context.Context, []byte, *packageSet) error
		in    string
		want  string
	}{
		"composer.lock": {parseComposer, `{"packages":[{"name":"a/a","version":"1.0"},{"name":"a/b","version":"1.0"}],
			"packages-dev":[{"name":"a/b","version":"1.0"},{"name":"a/c","version":"1.0"}]}`, "a/a a/b a/c*"},
		"installed.json": {parseComposer, `{"packages":[{"name":"a/a","version":"1.0"},{"name":"A/C","version":"1.0"}],"dev":true,
			"dev-package-names":["A/C","not/installed"]}`, "a/a a/c*"},
		"installed.json of Composer 1": {parseComposer, `[{"name":"a/a","version":"1.0"}]`, "a/a"},
		"npm 3": {parseNPM, `{"packages":{"node_modules/a":{"version":"1.0.0"},"node_modules/b":{"version":"1.0.0","dev":true},
			"node_modules/c":{"version":"1.0.0","devOptional":true},"node_modules/d":{"version":"1.0.0","dev":true},
			"node_modules/a/node_modules/d":{"version":"1.0.0"}}}`, "a b* c d"},
		"npm 1": {parseNPM, `{"dependencies":{"a":{"dev":true,"version":"1.0.0","dependencies":{"c":{"version":"1.0.0","dev":true}}},
			"b":{"version":"1.0.0"},"x":{"version":"npm:d@1.0.0","dev":true}}}`, "a* b c* d*"},
		"yarn does not tell": {parseYarn, "# yarn lockfile v1\na@^1:\n  version \"1.0.0\"\n", "a"},
		"pnpm 6": {parsePnpm, "lockfileVersion: '6.0'\npackages:\n  /a@1.0.0:\n    dev: true\n  /b@1.0.0:\n    dev: false\n  ? /c@1.0.0\n  : dev: true\n  /d@1.0.0:\n    x: 1\n" +
			"  /e@1.0.0(a@1.0.0):\n    dev: true\n  /e@1.0.0(b@1.0.0):\n    dev: false\n", "a* b c* d e"},
		"pnpm 9": {parsePnpm, pnpm9, pnpm9Want},
		// A production dependency that leads nowhere: what else is missing is unknown, so nothing is marked.
		"pnpm 9 incomplete":                   {parsePnpm, strings.Replace(pnpm9, "  peer@2.0.0: {}\n", "", 1), strings.ReplaceAll(pnpm9Want, "*", "")},
		"pnpm 9 larger than the cap":          {parsePnpm, pnpm9 + strings.Repeat("  z@1.0.0: {}\n", maxPnpmGraph), strings.ReplaceAll(pnpm9Want, "*", "")},
		"pnpm 9 dependency before a snapshot": {parsePnpm, "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\nsnapshots:\n      a: 1.0.0\n", ""},
	} {
		w := &walker{lim: DefaultLimits}
		valid := validNPMName
		if strings.Contains(name, "composer") || strings.Contains(name, "installed") {
			valid = validComposerName
		}
		set := w.newSet(valid)
		if err := tc.parse(context.Background(), []byte(tc.in), set); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		var got []string
		for _, p := range set.sorted() {
			if p.Dev {
				p.Name += "*"
			}
			got = append(got, p.Name)
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: got %v, want %s", name, got, tc.want)
		}
	}
}

func TestSymbolicLinksAreNotFollowed(t *testing.T) {
	outside := tree(t, map[string]string{
		"app/composer.lock":              lock("other/customer@1.0.0"),
		"vendor/composer/installed.json": lock("other/customer@1.0.0"),
		"system/core/CodeIgniter.php":    "<?php const CI_VERSION = '3.1.0';",
		"releases/1/composer.lock":       lock("other/customer@1.0.0"),
		"node/package-lock.json":         npmLock("other@1.0.0"),
	})
	root := tree(t, map[string]string{
		"dir":                    "-> " + outside + "/app",
		"file/composer.lock":     "-> " + outside + "/app/composer.lock",
		"file/package-lock.json": "-> " + outside + "/node/package-lock.json",
		"vendor/vendor":          "-> " + outside + "/vendor",
		"core/system":            "-> " + outside + "/system",
		"core2/system/core":      "-> " + outside + "/system/core",
		"inner/vendor/composer":  "-> " + outside + "/vendor/composer",
		"deploy/current":         "-> " + outside + "/releases/1",
		"deploy/releases/2/x":    "",
		"climb/current":          "-> releases/../../../" + filepath.Base(outside),
		"climb/releases/3/x":     "",
		"link/releases/evil":     "-> " + outside + "/app",
		"link/current":           "-> releases/evil",
		"loop/again":             "-> ..",
		"own/composer.lock":      lock("own/pkg@1.0.0"),
	})
	check(t, root, scan(root), false, "own composer own/pkg@1.0.0")

	// Opening a path through a link fails at every position, so swapping a directory for a link during the walk
	// does not help either.
	base, err := syscall.Open(root, openFlags|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(base)
	for _, rel := range []string{"dir", "vendor/vendor/composer", "../" + filepath.Base(outside), "own/.."} {
		if fd, err := openBeneath(base, rel); err == nil {
			syscall.Close(fd)
			t.Errorf("opened %s", rel)
		}
	}
}

func TestReleaseDirectories(t *testing.T) {
	root := tree(t, map[string]string{
		"a/current":                  "-> releases/2",
		"a/releases/1/composer.lock": lock("laravel/framework@v9.0.0"),
		"a/releases/2/composer.lock": lock("laravel/framework@v10.0.0"),
		"a/shared/package-lock.json": npmLock("x@1.0.0"),
		"b/releases/1/composer.lock": lock("a/b@1.0.0"), // no "current": an ordinary directory
	})
	addTree(t, root, map[string]string{"c/releases/7/composer.lock": lock("a/b@7.0.0"), "c/releases/6/composer.lock": lock("a/b@6.0.0"),
		"c/current": "-> " + root + "/c/releases/7"})
	want := []string{"a/current laravel laravel/framework@v10.0.0", "a/shared npm x@1.0.0", "b/releases/1 composer a/b@1.0.0", "c/current composer a/b@7.0.0"}
	check(t, root, scan(root), false, want...)
	r := Scanner{Roots: []string{root}, ExcludePaths: []string{root + "/a/current", root + "/c/releases/7"}}.Scan(context.Background())
	check(t, root, r, false, want[1], want[2])
}

func TestBrokenAndHostileFiles(t *testing.T) {
	root := tree(t, map[string]string{
		"a/composer.lock":                  `{"packages":[`,
		"b/vendor/composer/installed.json": "not json",
		"b/composer.lock":                  lock("b/b@1.0.0"), // the fallback
		"c/composer.lock":                  strings.Repeat(" ", 5000) + lock("c/c@1.0.0"),
		"d/composer.lock/x":                "a directory",
		"e/yarn.lock":                      "",
		"e/package-lock.json":              npmLock("e@1.0.0"),
		"z/composer.lock":                  lock("z/z@1.0.0", "Bad Name@1.0.0", "x/<script>@1.0.0", "z/y@$(id)"),
	})
	for _, name := range []string{"f/package-lock.json", "f/vendor/composer/installed.json", "f/system/core/CodeIgniter.php"} {
		os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755)
		if err := syscall.Mkfifo(filepath.Join(root, name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.MkdirAll(filepath.Join(root, "new\nline"), 0o755)
	addTree(t, root, map[string]string{"new\nline/composer.lock": lock("a/b@1.0.0")})
	done := make(chan Result, 1)
	go func() {
		done <- Scanner{Roots: []string{root}, Limits: Limits{FileBytes: 4096}}.Scan(context.Background())
	}()
	select {
	case r := <-done:
		check(t, root, r, true, "b composer b/b@1.0.0", "e npm e@1.0.0", "z composer z/z@1.0.0")
	case <-time.After(20 * time.Second):
		t.Fatal("the scan hangs on a FIFO")
	}
}

func TestLimits(t *testing.T) {
	files := map[string]string{"1/2/3/composer.lock": lock("deep/ok@1.0.0"), "1/2/3/4/composer.lock": lock("too/deep@1.0.0")}
	root := tree(t, files)
	r := Scanner{Roots: []string{root}, Limits: Limits{Depth: 3}}.Scan(context.Background())
	check(t, root, r, false, "1/2/3 composer deep/ok@1.0.0")

	// One root that is far too large does not cost the other its share.
	big, small := t.TempDir(), tree(t, map[string]string{"composer.lock": lock("small/site@1.0.0")})
	for i := range 300 {
		os.Mkdir(filepath.Join(big, strconv.Itoa(i)), 0o755)
	}
	r = Scanner{Roots: []string{big, small}, Limits: Limits{DirsPerRoot: 100}}.Scan(context.Background())
	check(t, small, r, true, " composer small/site@1.0.0")
	if r.Dirs > 101 {
		t.Errorf("%d directories read", r.Dirs)
	}

	root = tree(t, map[string]string{"a/composer.lock": lock("a/a@1.0.0", "a/b@1.0.0", "a/c@1.0.0"), "b/composer.lock": lock("b/b@1.0.0")})
	r = Scanner{Roots: []string{root}, Limits: Limits{AppPackages: 2}}.Scan(context.Background())
	check(t, root, r, true, "a composer a/a@1.0.0 a/b@1.0.0", "b composer b/b@1.0.0")
	r = Scanner{Roots: []string{root}, Limits: Limits{Apps: 2}}.Scan(context.Background())
	check(t, root, r, true, "a composer a/a@1.0.0 a/b@1.0.0 a/c@1.0.0")
	r = Scanner{Roots: []string{root}, Limits: Limits{Packages: 4}}.Scan(context.Background())
	check(t, root, r, true, "b composer b/b@1.0.0")

	// Thousands of made-up projects in one account leave room for the other accounts.
	parent := t.TempDir()
	files = map[string]string{"zed/composer.lock": lock("zed/site@1.0.0")}
	for i := range 30 {
		files[fmt.Sprintf("amy/%d/composer.lock", i)] = lock("a/a@1.0.0", "a/b@1.0.0")
		files[fmt.Sprintf("bob/%d/composer.lock", i)] = lock("a/a@1.0.0", "a/b@1.0.0")
	}
	addTree(t, parent, files)
	accounts := []string{parent + "/amy", parent + "/bob", parent + "/zed"}
	for _, lim := range []Limits{{Apps: 20}, {Packages: 40}, {Dirs: 24}} {
		r = Scanner{Roots: accounts, Limits: lim}.Scan(context.Background())
		if got := show(parent, r); !r.Incomplete || got[len(got)-1] != "zed composer zed/site@1.0.0" {
			t.Errorf("%+v: %v", lim, got)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r = (Scanner{Roots: []string{root}}).Scan(ctx); len(r.Apps) != 0 || !r.Incomplete {
		t.Errorf("cancelled scan: %+v", r)
	}
	r = Scanner{Roots: []string{root}, Limits: Limits{RootTime: time.Nanosecond}}.Scan(context.Background())
	if len(r.Apps) != 0 || !r.Incomplete {
		t.Errorf("root time limit: %+v", r)
	}
}

// TestLongLines: what a scan keeps in memory depends on the names it returns, not on the files, and an entry costs no
// more time when a name in the file is long.
func TestLongLines(t *testing.T) {
	const size = 8 << 20
	pad := strings.Repeat("x", size)
	scanFiles := func(t *testing.T, name string, content ...string) (Result, uint64) {
		files := map[string]string{"ok/composer.lock": lock("a/b@1.0.0")}
		for i, c := range content {
			files[fmt.Sprintf("p%d/%s", i, name)] = c
		}
		root := tree(t, files)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		r := scan(root)
		runtime.GC()
		runtime.ReadMemStats(&after)
		kept := uint64(0)
		if after.HeapAlloc > before.HeapAlloc {
			kept = after.HeapAlloc - before.HeapAlloc
		}
		if len(r.Apps) == 0 || r.Apps[0].Packages[0].Name != "a/b" {
			t.Errorf("%s: the other project is missing: %v", name, show(root, r))
		}
		return r, kept
	}
	for name, content := range map[string]string{
		"yarn.lock":         "# yarn lockfile v1\na@^1, " + pad + ":\n  version \"1.0.0\"\n",
		"pnpm-lock.yaml":    "lockfileVersion: '6.0'\npackages:\n  /a@1.0.0(" + pad + "):\n    x: 1\n",
		"package-lock.json": `{"packages":{"` + pad + `/node_modules/a":{"version":"1.0.0"}}}`,
	} {
		if r, _ := scanFiles(t, name, content); len(r.Apps) != 1 || r.Unreadable != 1 || !r.Incomplete {
			t.Errorf("%s: accepted: %d projects, %d unreadable", name, len(r.Apps), r.Unreadable)
		}
	}

	// Lines of the permitted length, one package each: only the names stay in memory.
	pad = pad[:maxLine-100]
	var yarn, pnpm, npm strings.Builder
	yarn.WriteString("# yarn lockfile v1\n")
	pnpm.WriteString("lockfileVersion: '6.0'\npackages:\n")
	npm.WriteString(`{"packages":{"":{}`)
	for i := range 100 {
		fmt.Fprintf(&yarn, "a%d@^1, %s:\n  version \"1.0.0\"\n", i, pad)
		fmt.Fprintf(&pnpm, "  /a%d@1.0.0(%s):\n    x: 1\n", i, pad)
		fmt.Fprintf(&npm, `,"%s/node_modules/a%d":{"version":"1.0.0"}`, pad, i)
	}
	npm.WriteString("}}")
	for name, content := range map[string]string{"yarn.lock": yarn.String(), "pnpm-lock.yaml": pnpm.String(), "package-lock.json": npm.String()} {
		r, kept := scanFiles(t, name, content)
		if len(r.Apps) != 2 || len(r.Apps[1].Packages) != 100 {
			t.Fatalf("%s: %d projects", name, len(r.Apps))
		}
		if kept > 1<<20 {
			t.Errorf("%s: %d KiB kept for 100 packages", name, kept>>10)
		}
		runtime.KeepAlive(r)
	}

	// One long name with many versions.
	graph := "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      " + pad + ":\n" + strings.Repeat("        version: 1.0.0\n", 190_000)
	started := time.Now()
	set := (&walker{lim: DefaultLimits}).newSet(validNPMName)
	if err := parsePnpm(context.Background(), []byte(graph), set); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(started); d > 5*time.Second {
		t.Errorf("one long name took %s", d)
	}
}

// TestParsersStop: a parser ends with its context, not with the file.
func TestParsersStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	many := func(format string) string {
		var b strings.Builder
		for i := range 3000 {
			fmt.Fprintf(&b, format, i)
		}
		return b.String()
	}
	for name, tc := range map[string]struct {
		parse func(context.Context, []byte, *packageSet) error
		in    string
	}{
		"composer": {parseComposer, lock("a/b@1.0.0")},
		"npm":      {parseNPM, npmLock("a@1.0.0")},
		"yarn":     {parseYarn, "# yarn lockfile v1\n" + many("a%d@^1:\n  version \"1.0.0\"\n")},
		"pnpm":     {parsePnpm, "lockfileVersion: '9.0'\npackages:\n" + many("  a%d@1.0.0:\n    x: 1\n")},
	} {
		if err := tc.parse(ctx, []byte(tc.in), (&walker{lim: DefaultLimits}).newSet(validNPMName)); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v", name, err)
		}
	}
	deps := map[string][]pnpmDep{}
	for i := range 3000 {
		deps[fmt.Sprintf("a@%d", i)] = []pnpmDep{{"a", strconv.Itoa(i + 1)}}
	}
	g := pnpmGraph{dev: []pnpmDep{{"a", "0"}}, deps: deps}
	if n := len(g.devOnly(ctx)); n > 1100 {
		t.Errorf("the graph was followed to the end: %d", n)
	}
	// What was read of a project whose packages could not be read any more is not reported.
	root := tree(t, map[string]string{"composer.lock": lock("a/b@1.0.0"), "system/core/CodeIgniter.php": "<?php const CI_VERSION = '3.1.13';"})
	fd, err := syscall.Open(root, openFlags|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	w := &walker{lim: DefaultLimits}
	if set, _ := w.php(ctx, fd, map[string]bool{"composer.lock": true}, []string{"system"}); set != nil || !w.res.Incomplete || w.res.Unreadable != 0 {
		t.Errorf("%+v %+v", set, w.res)
	}
}

// TestTurn: which accounts get nothing when a total runs out changes from scan to scan.
func TestTurn(t *testing.T) {
	files, listed := map[string]string{}, map[string]bool{}
	var accounts []string
	parent := t.TempDir()
	for _, name := range []string{"amy", "bob", "cat", "dan", "eve"} {
		accounts = append(accounts, parent+"/"+name)
		for i := range 8 {
			files[fmt.Sprintf("%s/%d/composer.lock", name, i)] = lock("a/a@1.0.0")
		}
	}
	addTree(t, parent, files)
	for turn := range 5 {
		r := Scanner{Roots: accounts, Limits: Limits{Apps: 4}, Turn: turn}.Scan(context.Background())
		for _, a := range r.Apps {
			listed[filepath.Dir(a.Path)] = true
		}
	}
	if len(listed) != len(accounts) {
		t.Errorf("only %v were ever listed", listed)
	}
}

func TestExclusionsAndRoots(t *testing.T) {
	root := tree(t, map[string]string{
		"sites/a.example/app/composer.lock":     lock("laravel/framework@v10.0.0", "acme/billing@1.0.0"),
		"sites/a.example/app/package-lock.json": npmLock("@acme/ui@1.0.0", "vite@5.0.0"),
		"sites/b.example/composer.lock":         lock("b/b@1.0.0"),
		"sites/b.example/sub/composer.lock":     lock("b/sub@1.0.0"),
		"nfs/composer.lock":                     lock("n/n@1.0.0"),
		"real/composer.lock":                    lock("r/r@1.0.0"),
	})
	os.Symlink(root+"/real", root+"/admin-link")
	s := Scanner{
		// Overlapping, repeated, linked, missing and invalid roots.
		Roots:           []string{root + "/sites/", root + "/sites/a.example/", root, root + "/admin-link", root + "/missing", "/", "relative"},
		ExcludePackages: []string{"acme/*", "@acme/*"},
		SkipDirs:        map[string]bool{root + "/nfs": true},
	}
	want := []string{
		"admin-link composer r/r@1.0.0",
		"sites/a.example/app laravel laravel/framework@v10.0.0",
		"sites/a.example/app npm vite@5.0.0",
		"sites/b.example composer b/b@1.0.0",
		"sites/b.example/sub composer b/sub@1.0.0",
	}
	check(t, root, s.Scan(context.Background()), false, want...)

	s.ExcludePackages = []string{"laravel/framework"} // the type is still known
	s.ExcludePaths = []string{root + "/sites/b.*", root + "/real"}
	check(t, root, s.Scan(context.Background()), false,
		"sites/a.example/app laravel acme/billing@1.0.0", "sites/a.example/app npm @acme/ui@1.0.0 vite@5.0.0")
	s.ExcludePaths = []string{filepath.Dir(root)}
	if r := s.Scan(context.Background()); r.Dirs != 0 {
		t.Errorf("read %d directories below an excluded one", r.Dirs)
	}
}

// TestStartsNoProcess proves that a scan runs no external command. The package can only start a process through the
// packages and functions rejected here, checked over its own files and every package of this module it imports. As a
// second check, a scan runs over projects that try to be executed with fake tools first in PATH.
func TestStartsNoProcess(t *testing.T) {
	const module = "github.com/TowerHound/TowerHound_Agent/"
	banned := map[string]bool{"os/exec": true, "plugin": true, "C": true, "unsafe": true}
	bannedCalls := []string{"os.StartProcess", "syscall.Exec", "syscall.ForkExec", "syscall.StartProcess", "syscall.Syscall", "syscall.RawSyscall",
		"syscall.AllThreadsSyscall", "syscall.Clone", "go:linkname"}
	todo, checked := []string{"internal/apps"}, map[string]bool{}
	for len(todo) > 0 {
		pkg := todo[0]
		todo = todo[1:]
		if checked[pkg] {
			continue
		}
		checked[pkg] = true
		files, _ := filepath.Glob(filepath.Join("../..", pkg, "*"))
		n := 0
		for _, f := range files {
			if strings.HasSuffix(f, ".s") || strings.HasSuffix(f, ".c") {
				t.Errorf("%s: not Go", f)
			}
			if !strings.HasSuffix(f, ".go") || strings.HasSuffix(f, "_test.go") {
				continue
			}
			n++
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), f, src, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, im := range parsed.Imports {
				p, _ := strconv.Unquote(im.Path.Value)
				if banned[p] || im.Name != nil {
					t.Errorf("%s imports %s", f, im.Path.Value)
				}
				if strings.Contains(strings.SplitN(p, "/", 2)[0], ".") {
					own, ok := strings.CutPrefix(p, module)
					if !ok {
						t.Errorf("%s imports %s, which this test cannot check", f, p)
						continue
					}
					todo = append(todo, own)
				}
			}
			for _, call := range bannedCalls {
				if strings.Contains(string(src), call) {
					t.Errorf("%s uses %s", f, call)
				}
			}
		}
		if n == 0 {
			t.Fatalf("no source found for %s", pkg)
		}
	}

	bin, mark := t.TempDir(), filepath.Join(t.TempDir(), "executed")
	script := "#!/bin/sh\necho \"$0 $*\" >> " + mark + "\n"
	for _, tool := range []string{"composer", "npm", "npx", "yarn", "pnpm", "node", "php", "git", "sh", "find"} {
		if err := os.WriteFile(filepath.Join(bin, tool), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	root := tree(t, map[string]string{
		"app/composer.lock":              lock("laravel/framework@v10.0.0"),
		"app/composer.json":              `{"scripts":{"post-install-cmd":"touch ` + mark + `"}}`,
		"app/vendor/autoload.php":        "<?php touch('" + mark + "');",
		"app/package.json":               `{"scripts":{"preinstall":"touch ` + mark + `"}}`,
		"app/package-lock.json":          npmLock("vite@5.0.0"),
		"app/.npmrc":                     "script-shell=" + bin + "/sh",
		"app/.git/config":                "[core]\n\tfsmonitor = " + bin + "/sh\n",
		"ci/system/core/CodeIgniter.php": "<?php const CI_VERSION = '3.1.13'; touch('" + mark + "');",
	})
	check(t, root, scan(root), false, "app laravel laravel/framework@v10.0.0", "app npm vite@5.0.0", "ci codeigniter3 codeigniter/framework@3.1.13")
	if b, err := os.ReadFile(mark); err == nil {
		t.Fatalf("a process was started: %s", b)
	}
}

// TestChangesNothing: the scan leaves the customer's files as they were.
func TestChangesNothing(t *testing.T) {
	root := tree(t, map[string]string{"a/composer.lock": lock("a/a@1.0.0"), "a/x/y": "z"})
	list := func() (out []string) {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			i, _ := d.Info()
			out = append(out, fmt.Sprint(p, i.Mode(), i.Size(), i.ModTime()))
			return nil
		})
		return out
	}
	before := list()
	scan(root)
	if after := list(); !reflect.DeepEqual(before, after) {
		t.Fatalf("%v\n%v", before, after)
	}
}

func FuzzParsers(f *testing.F) {
	for _, s := range []string{lock("a/b@1.0.0"), npmLock("a@1.0.0"), "# yarn lockfile v1\n\"a@npm:b@1\":\n  version \"1.0.0\"\n",
		"lockfileVersion: 5.4\npackages:\n  /@a/b/1.0.0_x:\n", "lockfileVersion: '9.0'\npackages:\n  '@':\n",
		"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        version: 1.0.0\n    devDependencies:\n      b:\n        version: 1.0.0\n" +
			"packages:\n  a@1.0.0:\n    x: 1\n  b@1.0.0:\n    x: 1\nsnapshots:\n  a@1.0.0: {}\n  b@1.0.0:\n    dependencies:\n      a: 1.0.0\n", `{"packages":[{"name":"a/b","version":"1"}],"dev-package-names":["a/b"]}`, `{"dependencies":{"a":{"version":"npm:@"}}}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		w := &walker{lim: DefaultLimits}
		for _, parse := range []func(context.Context, []byte, *packageSet) error{parseComposer, parseNPM, parseYarn, parsePnpm} {
			set := w.newSet(validNPMName)
			_ = parse(context.Background(), b, set)
			set.sorted()
		}
	})
}
