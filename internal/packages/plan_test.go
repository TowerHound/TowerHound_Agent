package packages

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/apps"
)

// fakeSandbox runs the worker in this process, with a system that passes every check.
type fakeSandbox struct {
	t          *testing.T
	why        string
	prepareErr error
	change     func(*system)
	before     func(*job)
	endless    bool
	around     func(w *worker, run func() int) int // stands in for the worker, if set
	out        []byte                              // what the worker says instead of running
	calls      []string
}

func (f *fakeSandbox) support() string { return f.why }
func (f *fakeSandbox) prepare(context.Context, network) error {
	f.calls = append(f.calls, "prepare")
	return f.prepareErr
}
func (f *fakeSandbox) clean(context.Context) { f.calls = append(f.calls, "clean") }
func (f *fakeSandbox) run(ctx context.Context, _ unit, in io.Reader, out, log io.Writer) error {
	f.calls = append(f.calls, "run")
	if f.out != nil {
		_, err := out.Write(f.out)
		return err
	}
	rd := bufio.NewReader(in)
	body, err := readLine(rd, 3*maxAnswer)
	if err != nil {
		f.t.Fatal(err)
	}
	var j job
	if err := json.Unmarshal(body, &j); err != nil {
		f.t.Fatal(err)
	}
	if f.before != nil {
		f.before(&j)
	}
	_ = json.NewEncoder(out).Encode(answer{Checked: true})
	if f.endless && j.Step == stepBackup {
		fmt.Fprint(out, "{}\n")
		for {
			if _, err := out.Write(make([]byte, 1<<16)); err != nil {
				return err
			}
		}
	}
	w := worker{job: j, tmp: f.t.TempDir(), log: log}
	do := func() int { return w.do(ctx, rd, out) }
	if f.around != nil {
		do = func(next func() int) func() int { return func() int { return f.around(&w, next) } }(do)
	}
	if code := do(); code != 0 {
		return fmt.Errorf("exit code %d", code)
	}
	return nil
}

// phpScript stands for PHP with Composer: what it does is decided by a shell script of the test, which gets the
// arguments of Composer. The version question is answered with $VERSION.
func phpScript(t *testing.T, version, body string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "php")
	script := "#!/bin/sh\nshift 4\nif [ \"$1\" = -r ]; then echo " + version + "; exit 0; fi\nshift\nfor a in \"$@\"; do case $a in --working-dir=*) cd \"${a#*=}\";; esac; done\n" + body
	if err := os.WriteFile(f, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return f
}

const (
	lockA = `{"content-hash":"x","packages":[{"name":"acme/lib","version":"1.0.0","type":"library","notification-url":"https://packagist.org/downloads/"},{"name":"codeigniter4/framework","version":"v4.5.2","type":"project","notification-url":"https://packagist.org/downloads/"},{"name":"private/tool","version":"2.0.0","type":"library"}],"packages-dev":[{"name":"acme/test","version":"1.0.0","type":"library"}]}`
	lockB = `{"content-hash":"x","packages":[{"name":"acme/lib","version":"1.0.1","type":"library"},{"name":"acme/new","version":"3.0.0","type":"library"},{"name":"codeigniter4/framework","version":"v4.5.2","type":"project"},{"name":"private/tool","version":"2.0.0","type":"library"}],"packages-dev":[{"name":"acme/test","version":"1.0.0","type":"library"}]}`
)

type bench struct {
	*Planner
	project string
	box     *fakeSandbox
}

// newBench is a server with one project; php is the script that stands for PHP.
func newBench(t *testing.T, php string) *bench {
	t.Helper()
	root, home := t.TempDir(), t.TempDir()
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		t.Skip("needs a user other than root")
	}
	write(t, root, "etc/passwd", fmt.Sprintf("bob:x:%d:%d::%s:/bin/sh\n", uid, gid, home))
	write(t, root, "etc/login.defs", "UID_MIN 1\n")
	// PHP is found under the fake root but started by its path in the job.
	fakePHP(t, root, "usr/bin/php8.3", "8.3.1")
	project := filepath.Join(home, "my shop 100%")
	write(t, project, "composer.json", `{"require":{"acme/lib":"^1.0"},"config":{"vendor-dir":"vendor","policy":false},"scripts":{"post-update-cmd":"evil"}}`)
	write(t, project, "composer.lock", lockA)
	phar := []byte("phar")
	now := time.Now().UTC()
	rec := &Records{Release: composerRelease(t, "2.11.4", "https://get.example/composer.phar", phar),
		Block: block(t, (int64(now.Year())*10000+int64(now.Month())*100+int64(now.Day()))*100, now, "2.11.4")}
	c := composerOf(t, &rec)
	write(t, c.Dir, "composer-2.11.4.phar", string(phar))
	box := &fakeSandbox{t: t, before: func(j *job) { j.PHP = php }}
	return &bench{project: project, box: box, Planner: &Planner{Dir: filepath.Join(t.TempDir(), "packages"), Composer: c, Root: root, sandbox: box,
		Scanner:  func(context.Context) apps.Scanner { return apps.Scanner{Roots: []string{home}} },
		Sites:    func(context.Context) []apps.Site { return nil },
		OwnAddrs: func() []netip.Addr { return nil }, Log: slog.New(slog.DiscardHandler)}}
}

const planID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"

func (b *bench) plan(t *testing.T, op string, names ...string) (*Result, *Error) {
	t.Helper()
	return b.Plan(t.Context(), planID, Args{Path: b.project, Operation: op, Packages: names, PHP: "8.3"}, nil)
}

func newLock(lock string) string { return "cat > composer.lock <<'E'\n" + lock + "\nE\n" }

func TestPlan(t *testing.T) {
	args := filepath.Join(t.TempDir(), "args")
	b := newBench(t, phpScript(t, "80301", "printf '%s\\n' \"$@\" > "+args+"\ncp composer.json "+args+".json\ncp $COMPOSER_HOME/config.json "+args+".config\nenv > "+args+".env\n"+newLock(lockB)))
	before := snapshot(t, b.project)
	res, err := b.plan(t, OpFix, "acme/lib")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(res.Changes) != "[{acme/lib 1.0.0 1.0.1 false} {acme/new  3.0.0 false}]" || res.PlanID != planID || res.PHP != "8.3" || res.Composer != "2.11.4" {
		t.Errorf("%+v", res)
	}
	if snapshot(t, b.project) != before {
		t.Error("the project changed")
	}
	if !slices.Equal(b.box.calls, []string{"prepare", "run", "clean"}) {
		t.Errorf("sandbox: %v", b.box.calls)
	}
	got, _ := os.ReadFile(args)
	if want := "update\n--no-plugins\n--no-scripts\n--no-interaction\n--no-ansi\n--no-progress\n"; !strings.HasPrefix(string(got), want) ||
		!strings.HasSuffix(string(got), "--no-install\n--with-dependencies\n--minimal-changes\n--\nacme/lib\n") {
		t.Errorf("arguments:\n%s", got)
	}
	copied, _ := os.ReadFile(args + ".json")
	if s := string(copied); strings.Contains(s, "evil") || strings.Contains(s, "policy") || strings.Contains(s, "vendor-dir") {
		t.Errorf("composer.json of Composer: %s", s)
	}
	config, _ := os.ReadFile(args + ".config")
	if s := string(config); !strings.Contains(s, `"advisories":{"block":true}`) || !strings.Contains(s, `"ignore-unreachable":false`) || strings.Contains(s, "cooldown") {
		t.Errorf("configuration of Composer: %s", s)
	}
	env, _ := os.ReadFile(args + ".env")
	if s := string(env); strings.Contains(s, "ALLOW_SUPERUSER") || !strings.Contains(s, "COMPOSER_POLICY_ADVISORIES_BLOCK=1") || strings.Contains(s, "GOPATH") || strings.Contains(s, "USER=") {
		t.Errorf("environment: %s", s)
	}

	// The plan stays with root, and the digest the person approves covers both files.
	dir := filepath.Join(b.Dir, planID)
	body, _ := os.ReadFile(filepath.Join(dir, "plan.json"))
	lock, _ := os.ReadFile(filepath.Join(dir, "composer.lock"))
	var p plan
	if err := json.Unmarshal(body, &p); err != nil || digest(body) != res.Digest || p.NewLock != digest(lock) || p.Path != b.project || p.OldLock != digest([]byte(lockA)) {
		t.Errorf("plan %s %+v", body, err)
	}
	for _, f := range []string{"", "plan.json", "composer.json", "composer.lock", "output.log"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: %v %v", f, st, err)
		}
	}
}

func snapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		fmt.Fprintln(&b, p, info.Mode(), info.Size(), info.ModTime().UnixNano())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestPlanOneByOne: a package without a fix does not keep the others from theirs.
func TestPlanOneByOne(t *testing.T) {
	script := `for last; do :; done
case "$*" in *" -- acme/lib private/tool"|*" -- private/tool") echo "private/tool 2.0.0 is affected by security advisories, evil/injected too"; exit 2;; esac
` + newLock(lockB)
	b := newBench(t, phpScript(t, "80301", script))
	res, err := b.plan(t, OpFix, "acme/lib", "private/tool")
	if err != nil || !slices.Equal(res.Unresolved, []string{"private/tool"}) || len(res.Changes) != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	// Alone it is an error, which names packages of the project only.
	_, err = b.plan(t, OpFix, "private/tool")
	if code(err) != CodeUnresolvable || !slices.Equal(err.Packages, []string{"private/tool"}) {
		t.Errorf("%+v", err)
	}
}

func TestPlanAllDependencies(t *testing.T) {
	b := newBench(t, phpScript(t, "80301", `case "$*" in *--with-dependencies*) exit 2;; esac`+"\n"+newLock(lockB)))
	if res, err := b.plan(t, OpUpdate, "acme/lib"); err != nil || !res.AllDependencies {
		t.Errorf("%+v %v", res, err)
	}
}

func TestPlanAllHasCooldownAndPatchLimit(t *testing.T) {
	args := filepath.Join(t.TempDir(), "args")
	b := newBench(t, phpScript(t, "80301", "echo \"$*\" > "+args+"\ncat $COMPOSER_HOME/config.json >> "+args+"\n"))
	if _, err := b.plan(t, OpAll); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(args)
	for _, want := range []string{"--with codeigniter4/framework:~4.5.2 --", `"cooldown":{"ignore":{"acme/test":"not from packagist.org","private/tool":"not from packagist.org"},"period":"3 days"}`} {
		if !strings.Contains(string(got), want) {
			t.Errorf("no %s in %s", want, got)
		}
	}
	if strings.Contains(string(got), "--minimal-changes") {
		t.Error("everything is to be updated")
	}
}

func TestPlanInstall(t *testing.T) {
	b := newBench(t, phpScript(t, "80301", ""))
	write(t, b.project, "vendor/composer/installed.json", `{"packages":[{"name":"acme/lib","version":"0.9.0"},{"name":"acme/gone","version":"1.0.0"}],"dev":false,"dev-package-names":[]}`)
	res, err := b.plan(t, OpInstall)
	if err != nil || res.Dev || fmt.Sprint(res.Changes) != "[{acme/gone 1.0.0  false} {acme/lib 0.9.0 1.0.0 false} {codeigniter4/framework  v4.5.2 false} {private/tool  2.0.0 false}]" {
		t.Errorf("%+v %v", res, err)
	}
}

func TestPlanRefused(t *testing.T) {
	good := newLock(lockB)
	for _, c := range []struct {
		name, php, body, want string
		change                func(*bench)
	}{
		{"server not supported", "80301", good, CodeSandbox, func(b *bench) { b.box.why = ReasonCgroupV1 }},
		{"firewall rule not loaded", "80301", good, CodeSandbox, func(b *bench) { b.box.prepareErr = errors.New("nft") }},
		{"worker not started", "80301", good, CodeSandbox, func(b *bench) { b.box.out = []byte{} }},
		{"worker found a gap", "80301", good, CodeSandbox, func(b *bench) { b.box.out = []byte(`{"check":"network"}` + "\n") }},
		{"worker killed", "80301", good, CodeFailed, func(b *bench) { b.box.out = []byte(`{"checked":true}` + "\n") }},
		{"worker lies about the code", "80301", good, CodeFailed, func(b *bench) { b.box.out = []byte(`{"checked":true}` + "\n" + `{"code":"<b>"}` + "\n") }},
		{"worker sends no lock file", "80301", good, CodeFailed, func(b *bench) { b.box.out = []byte(`{"checked":true}` + "\n{}\n") }},
		{"old PHP", "70133", good, CodePHPTooOld, nil},
		{"no network", "80301", "exit 100", CodeNetwork, nil},
		{"Composer fails", "80301", "exit 1", CodeFailed, nil},
		{"strange lock file", "80301", "echo '{\"packages\":[{\"name\":\"a/b\",\"version\":\"1 <script>\"}]}' > composer.lock", CodeFailed, nil},
		{"Composer blocked", "80301", good, CodeComposer, func(b *bench) {
			b.Composer.Fetch = func(context.Context) (*Records, error) { return nil, errors.New("offline") }
		}},
		{"excluded", "80301", good, CodeNotProject, func(b *bench) {
			b.Scanner = func(context.Context) apps.Scanner {
				return apps.Scanner{Roots: []string{filepath.Dir(b.project)}, ExcludePaths: []string{b.project}}
			}
		}},
		{"outside the scan roots", "80301", good, CodeNotProject, func(b *bench) {
			b.Scanner = func(context.Context) apps.Scanner { return apps.Scanner{Roots: []string{b.Root}} }
		}},
		{"link to /etc", "80301", good, CodeNotProject, func(b *bench) {
			_ = os.Rename(b.project, b.project+".old")
			_ = os.Symlink("/etc", b.project)
		}},
		{"quote in the path", "80301", good, CodeUnsupported, func(b *bench) {
			_ = os.Rename(b.project, b.project+`"x`)
			b.project += `"x`
		}},
		{"lock changes meanwhile", "80301", good, CodeChanged, func(b *bench) {
			was := b.box.before
			b.box.before = func(j *job) {
				was(j)
				_ = os.WriteFile(filepath.Join(b.project, "composer.lock"), []byte(lockB), 0o644)
			}
		}},
		{"package not in the lock file", "80301", good, CodeUnresolvable, func(b *bench) {
			_ = os.WriteFile(filepath.Join(b.project, "composer.lock"), []byte(`{"packages":[]}`), 0o644)
		}},
		{"huge lock file", "80301", good, CodeTooLarge, func(b *bench) { _ = os.Truncate(filepath.Join(b.project, "composer.lock"), maxFile+1) }},
		{"huge composer.json", "80301", good, CodeTooLarge, func(b *bench) { _ = os.Truncate(filepath.Join(b.project, "composer.json"), maxManifest+1) }},
	} {
		b := newBench(t, phpScript(t, c.php, c.body))
		if c.change != nil {
			c.change(b)
		}
		res, err := b.plan(t, OpFix, "acme/lib")
		if res != nil || code(err) != c.want {
			t.Errorf("%s: %+v %v, want %s", c.name, res, err, c.want)
		}
		if _, err := os.Stat(filepath.Join(b.Dir, planID, "plan.json")); err == nil {
			t.Errorf("%s: a plan was stored", c.name)
		}
		if slices.Contains(b.box.calls, "prepare") && !slices.Contains(b.box.calls, "clean") {
			t.Errorf("%s: the slice and the firewall rule stay", c.name)
		}
	}
}

func TestPrune(t *testing.T) {
	p := &Planner{Dir: t.TempDir()}
	now := time.Now()
	for i := range maxPlans + 5 {
		name := fmt.Sprintf("01ARZ3NDEKTSV4RRFFQ69G%04d", i)
		_ = os.Mkdir(filepath.Join(p.Dir, name), 0o700)
		_ = os.Chtimes(filepath.Join(p.Dir, name), now, now.Add(-time.Duration(i)*time.Hour))
	}
	old := filepath.Join(p.Dir, "01ARZ3NDEKTSV4RRFFQ69GZZZZ")
	_ = os.Mkdir(old, 0o700)
	_ = os.Chtimes(old, now, now.Add(-keepPlans-time.Hour))
	write(t, p.Dir, "composer.json", "{}")
	p.prune(now)
	entries, _ := os.ReadDir(p.Dir)
	if _, err := os.Stat(filepath.Join(p.Dir, "composer.json")); err != nil || len(entries) != maxPlans {
		t.Errorf("%d entries, %v", len(entries), err)
	}
}

func TestPruneBySize(t *testing.T) {
	p := &Planner{Dir: t.TempDir()}
	now := time.Now()
	for i := range 4 {
		dir := filepath.Join(p.Dir, fmt.Sprintf("01ARZ3NDEKTSV4RRFFQ69G%04d", i))
		write(t, dir, "composer.lock", "")
		_ = os.Truncate(filepath.Join(dir, "composer.lock"), maxStored/2)
		_ = os.Chtimes(dir, now, now.Add(-time.Duration(i)*time.Hour))
	}
	p.prune(now)
	if entries, _ := os.ReadDir(p.Dir); len(entries) != 2 || entries[1].Name() != "01ARZ3NDEKTSV4RRFFQ69G0001" {
		t.Errorf("%v", entries)
	}
}

func TestPrepareManifest(t *testing.T) {
	lock := func(extra string) *Lock {
		l, err := ParseLock(t.Context(), []byte(`{"packages":[{"name":"a/b","version":"1.0.0"}`+extra+`],"packages-dev":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	plugin := func(name string) string { return `,{"name":"` + name + `","version":"1.0.0","type":"composer-plugin"}` }
	for _, c := range []struct{ name, body, extra, want string }{
		{"plain", `{}`, "", ""},
		{"config as an empty list", `{"config":[]}`, "", ""},
		{"not JSON", `{`, "", CodeUnsupported},
		{"own vendor directory", `{"config":{"vendor-dir":"../lib"}}`, "", CodeUnsupported},
		{"path repository", `{"repositories":[{"type":"path","url":"../pkg"}]}`, "", CodeUnsupported},
		{"artifact repository by name", `{"repositories":{"x":{"type":"artifact","url":"zips"}}}`, "", CodeUnsupported},
		{"local git repository", `{"repositories":[{"type":"vcs","url":"/srv/git/x.git"}]}`, "", CodeUnsupported},
		{"file URL", `{"repositories":[{"type":"composer","url":"file:///srv/satis"}]}`, "", CodeUnsupported},
		{"remote repositories", `{"repositories":[{"type":"vcs","url":"https://github.com/a/b"},{"type":"composer","url":"https://nova.laravel.com"},{"packagist.org":false},{"type":"vcs","url":"git@github.com:a/b.git"}]}`, "", ""},
		{"harmless plugin", `{"config":{"allow-plugins":{"php-http/discovery":true}}}`, plugin("php-http/discovery"), ""},
		{"plugin it needs", `{"config":{"allow-plugins":{"cweagans/*":true}}}`, plugin("cweagans/composer-patches"), CodePluginRequired},
		{"every plugin", `{"config":{"allow-plugins":true}}`, plugin("symfony/runtime"), CodePluginRequired},
		{"plugins from before there was a list", `{}`, plugin("composer/installers"), CodePluginRequired},
		{"plugin it switched off", `{"config":{"allow-plugins":{"composer/installers":false}}}`, plugin("composer/installers"), ""},
		{"allowed but not installed", `{"config":{"allow-plugins":{"composer/installers":true}}}`, "", ""},
	} {
		out, err := prepareManifest(t.Context(), []byte(c.body), lock(c.extra))
		if code(err) != c.want || err == nil && !json.Valid(out) {
			t.Errorf("%s: %v %s", c.name, err, out)
		}
	}
	out, _ := prepareManifest(t.Context(), []byte(`{"config":{"audit":{"ignore":["x"]},"policy":false,"cache-dir":"/etc","platform":{"php":"8.1.0"},"secure-http":false}}`), lock(""))
	if s := string(out); strings.Contains(s, "audit") || strings.Contains(s, "/etc") || strings.Contains(s, "secure-http") || !strings.Contains(s, `"platform":{"php":"8.1.0"}`) {
		t.Errorf("config: %s", s)
	}
}

func TestParseLockRefuses(t *testing.T) {
	for _, bad := range []string{"", "{}", "[1]", `{"packages":{}}`, `{"packages":[{"name":"--x","version":"1"}]}`, `{"packages":[{"name":"a/b","version":"1\n2"}]}`,
		`{"packages":[]} {}`, `{"packages":[],"dev":[1]}`, `{"packages":[],"dev":"no"}`, `{"packages":[],"dev-package-names":{}}`, `{"packages":[{"name":"a/b","version":""}]}`} {
		if _, err := ParseLock(t.Context(), []byte(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if l, err := ParseLock(t.Context(), []byte(`[{"name":"A/B","version":"dev-main"}]`)); err != nil || l.Packages["a/b"].Version != "dev-main" {
		t.Errorf("Composer 1: %v %v", l, err)
	}
}

// TestHostileFiles: files a customer prepares to keep the agent busy or to use its memory up are refused at once.
func TestHostileFiles(t *testing.T) {
	list := func(n int, item func(int) string) string {
		var b strings.Builder
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(item(i))
		}
		return b.String()
	}
	plugins := list(maxLocked, func(i int) string {
		return fmt.Sprintf(`{"name":"a/p%d","version":"1.0.0","type":"composer-plugin"}`, i)
	})
	lock, err := ParseLock(t.Context(), []byte(`{"packages":[`+plugins+`]}`))
	if err != nil {
		t.Fatal(err)
	}
	patterns := func(n int) string {
		return `{"config":{"allow-plugins":{` + list(n, func(i int) string { return fmt.Sprintf(`"%s*%d":true`, strings.Repeat("*a", 40), i) }) + `}}}`
	}
	if _, err := prepareManifest(t.Context(), []byte(patterns(maxEntries+1)), lock); code(err) != CodeTooLarge {
		t.Errorf("plugins: %v", err)
	}
	if _, err := prepareManifest(t.Context(), []byte(`{"config":{"allow-plugins":false},"repositories":[`+list(maxEntries+1, func(int) string { return "0" })+`]}`), lock); code(err) != CodeTooLarge {
		t.Errorf("repositories: %v", err)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := prepareManifest(stopped, []byte(patterns(maxEntries)), lock); code(err) != CodeTimeout {
		t.Errorf("stopped: %v", err)
	}
	if _, err := ParseLock(stopped, []byte(lockA)); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped: %v", err)
	}

	empty := strings.Repeat(`"",`, maxFile/3-20)
	for name, body := range map[string]string{
		"dev":           `{"packages":[],"dev":[` + strings.Repeat("[],", maxFile/3-20) + `0]}`,
		"package names": `{"packages":[],"dev-package-names":[` + empty + `""]}`,
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, err := ParseLock(t.Context(), []byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
		runtime.ReadMemStats(&after)
		if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 150 {
			t.Errorf("%s: %d MB for a file of 16 MB", name, used)
		}
	}
	if _, err := readAnswer([]byte("{\"checked\":true}\n{\"unresolved\":[" + empty + "\"\"]}\n")); code(err) != CodeFailed {
		t.Errorf("answer: %v", err)
	}
}

func TestPlanStops(t *testing.T) {
	b := newBench(t, phpScript(t, "80301", newLock(lockB)))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := b.Plan(ctx, planID, Args{Path: b.project, Operation: OpAll, PHP: "8.3"}, nil); code(err) != CodeTimeout {
		t.Error(err)
	}
}

func TestKeepHash(t *testing.T) {
	was, now := strings.Repeat("a", 32), strings.Repeat("b", 32)
	if got := string(keepHash([]byte(`{"content-hash": "`+now+`"}`), was, now)); got != `{"content-hash": "`+was+`"}` {
		t.Error(got)
	}
	if got := string(keepHash([]byte(`{"content-hash": "`+now+`"}`), `"x`, now)); !strings.Contains(got, now) {
		t.Error(got)
	}
}
