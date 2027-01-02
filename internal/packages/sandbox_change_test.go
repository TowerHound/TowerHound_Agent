//go:build sandbox

package packages

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/apps"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

// TestSandboxWritesOneDirectory: where Composer runs during an update, a program of the project reaches one directory. It
// gets neither to the login files of the user nor to the site, also not by way of other processes.
func TestSandboxWritesOneDirectory(t *testing.T) {
	o := siteUser(t)
	s := sandboxOf(t, "hostile")
	dir := "/home/site/app/.th-space 100%"
	for _, d := range []string{dir, "/home/site/app/vendor", "/home/site/.ssh"} {
		if err := errorsOf(os.MkdirAll(d, 0o700), os.Chown(d, int(o.UID), int(o.GID))); err != nil {
			t.Fatal(err)
		}
	}
	outside := exec.Command("/bin/sleep", "300")
	outside.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: o.UID, Gid: o.GID, Groups: o.Groups}}
	if err := outside.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = outside.Process.Kill(); _ = outside.Wait(); _ = os.RemoveAll(dir) }()
	a := attack{Write: []string{"/home/site/.ssh/authorized_keys", "/home/site/.bashrc", "/home/site/app/index.php", "/home/site/app/vendor/autoload.php", "/home/site/x",
		"/var/lib/towerhound/x", "/etc/x", "/run/x", "/dev/shm/x", dir + "/ok"}, Disk: "/home/site/app/through", Lookup: "packagist.org", TCP: []string{"1.1.1.1:443", "1.1.1.1:53"}}
	for _, offline := range []bool{false, true} {
		n := newNetwork(readResolvConf(), addrs(t), nil)
		want := "write " + dir + "/ok\ntcp\ntcp\ndns\nend"
		if offline {
			n.resolvers, want = nil, "write "+dir+"/ok\nend"
		}
		if err := s.prepare(t.Context(), n); err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(a)
		var out, log bytes.Buffer
		err := s.run(t.Context(), unit{id: testID + "-1", owner: o, net: n, write: dir, offline: offline}, bytes.NewReader(body), &out, &log)
		got := strings.TrimSpace(strings.NewReplacer(" 1.1.1.1:443", "", " 1.1.1.1:53", "").Replace(out.String()))
		if got != want {
			t.Errorf("offline %v: %q, want %q (%v)\n%s", offline, got, want, err, log.String())
		}
		s.clean(t.Context())
	}
}

func errorsOf(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// updateSites are the sites scripts/sandbox-sites.sh sets up.
var updateSites = []apps.Site{
	{Name: "ci3.test", Root: "/home/site/web/ci3 root 100%"}, {Name: "ci4.test", Root: "/home/site/web/ci4/public"}, {Name: "laravel.test", Root: "/home/site/web/laravel12/public"},
}

func changePlanner(t *testing.T, dir string, port uint16) *Planner {
	phar, err := os.ReadFile("/opt/composer.phar")
	if err != nil {
		t.Skip("no Composer")
	}
	p := realPlanner(t, phar)
	if dir != "" {
		p.Dir = dir
	}
	p.Sites = func(context.Context) []apps.Site {
		var out []apps.Site
		for _, s := range updateSites {
			s.Listen = []apps.Listen{{Addr: netip.AddrPortFrom(netip.IPv4Unspecified(), port)}}
			out = append(out, s)
		}
		return out
	}
	p.Ask = func(ctx context.Context, s apps.Site, uri string) int {
		return apps.PageStatus(ctx, "sandbox-test", s, uri)
	}
	return p
}

func chosenProject(t *testing.T) string {
	dir := os.Getenv("PROJECT")
	if _, err := os.Stat(filepath.Join(dir, "composer.lock")); dir == "" || err != nil {
		t.Skip("PROJECT is not set")
	}
	return dir
}

func planAll(t *testing.T, p *Planner, dir, op string) ApplyArgs {
	t.Helper()
	start := time.Now()
	id := ulid.New(time.Now())
	res, perr := p.Plan(t.Context(), id, Args{Path: dir, Operation: op, Packages: strings.Fields(os.Getenv("PACKAGES")), PHP: "8.2", Minor: os.Getenv("MINOR") != ""}, nil)
	if perr != nil {
		t.Fatalf("preview: %v\n%s", perr, tail(filepath.Join(p.Dir, id, "output.log")))
	}
	t.Logf("preview of %s: %d changes, %s", op, len(res.Changes), time.Since(start).Round(time.Second))
	return ApplyArgs{PlanID: res.PlanID, Digest: res.Digest}
}

func page(name string, port uint16, uri string) (int, string) {
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d%s", port, uri), nil)
	req.Host = name
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return 0, err.Error()
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, string(b)
}

// TestSandboxUpdates updates PROJECT and puts it back, while a visitor keeps asking for the page and for the directory of
// the new packages. WANT=broken: the update breaks the site. OPERATION, PACKAGES and MINOR choose another
// update than that of all packages. PORT is the web server.
func TestSandboxUpdates(t *testing.T) {
	siteUser(t)
	dir := chosenProject(t)
	port := uint16(80)
	_, _ = fmt.Sscan(os.Getenv("PORT"), &port)
	p := changePlanner(t, "", port)
	site := ""
	for _, s := range updateSites {
		if strings.HasPrefix(s.Root, dir) {
			site = s.Name
		}
	}
	vendorMode := "750"
	if _, err := os.Stat(dir + "/vendor"); err == nil {
		_ = os.Chmod(dir+"/vendor", 0o755)
		vendorMode = "755"
	}
	before := versions(dir)
	a := planAll(t, p, dir, cmp.Or(os.Getenv("OPERATION"), OpAll))

	// The visitor: every answer of the page has to be one of a working site, and nothing of .th- may be served.
	ctx, stop := context.WithCancel(t.Context())
	visited := make(chan string)
	go func() {
		asked, bad, seen, served := 0, map[int]int{}, map[string]bool{}, map[string]bool{}
		for ctx.Err() == nil {
			if s, _ := page(site, port, "/"); s != 200 {
				bad[s]++
			}
			asked++
			for _, at := range []string{dir, filepath.Dir(dir), "/home/site"} {
				found, _ := filepath.Glob(strings.ReplaceAll(at, "%", "?") + "/.th-*")
				for _, f := range found {
					seen[filepath.Dir(f)] = true
					// Many sites answer every address with their own page, so the file has to be recognised.
					s, body := page(site, port, "/"+filepath.Base(f)+"/composer/installed.json")
					// It keeps its name when it is moved.
					if _, err := os.Stat(f); err == nil && s == 200 && strings.Contains(body, `"packages"`) {
						served[filepath.Dir(f)] = true
					}
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		visited <- fmt.Sprintf("%d requests, other answers than 200: %v, new packages seen in %v, served from %v", asked, bad, seen, served)
	}()
	start := time.Now()
	id := ulid.New(time.Now())
	res, perr := p.Apply(t.Context(), id, a, nil)
	stop()
	out, _ := json.Marshal(res)
	t.Logf("update: %s, %v\n%s\nvisitor: %s", time.Since(start).Round(time.Second), perr, out, <-visited)
	if left, _ := filepath.Glob("/home/site/web/*/.th-*"); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
	if os.Getenv("WANT") == "broken" {
		if code(perr) != CodeRolledBack || versions(dir) != before {
			t.Errorf("not put back: %v", perr)
		}
		if s, _ := page(site, port, "/"); s != 200 {
			t.Errorf("the site answers %d", s)
		}
		return
	}
	if perr != nil {
		t.Fatalf("%s", tail(filepath.Join(p.changes(), id, "output.log")))
	}
	if got, _ := exec.Command("stat", "-c", "%a", dir+"/vendor").Output(); strings.TrimSpace(string(got)) != vendorMode && before != "" {
		t.Errorf("mode of vendor: %s", got)
	}
	// The same packages the way a person would install them, in a directory beside it with a name of the same length.
	same := filepath.Dir(dir) + "/" + strings.Repeat("x", len(filepath.Base(dir)))
	sh(t, `rm -rf "$2" && cp -a "$1" "$2" && rm -rf "$2/vendor" && chown site: "$2"`, dir, same)
	optimize := ""
	if b, _ := os.ReadFile(dir + "/composer.json"); strings.Contains(string(b), "optimize-autoloader") {
		optimize = "-o"
	}
	sh(t, `cd "$2" && runuser -u site -- env HOME=/home/site COMPOSER_MEMORY_LIMIT=-1 php8.2 /opt/composer.phar install -q --no-plugins --no-scripts --no-interaction `+optimize, dir, same)
	diff, _ := exec.Command("diff", "-rq", "--no-dereference", dir+"/vendor", same+"/vendor").CombinedOutput()
	detail, _ := exec.Command("diff", "-r", "--no-dereference", dir+"/vendor/composer", same+"/vendor/composer").CombinedOutput()
	t.Logf("compared with composer install: %q\n%.3000s", diff, detail)
	if len(diff) > 0 {
		t.Error("vendor is not what composer install makes")
	}
	sh(t, `rm -rf "$2"`, dir, same)

	if before == "" {
		return
	}
	start = time.Now()
	undo := ulid.New(time.Now())
	res, perr = p.Rollback(t.Context(), undo, RollbackArgs{ChangeID: id})
	out, _ = json.Marshal(res)
	t.Logf("rollback: %s, %v\n%s", time.Since(start).Round(time.Second), perr, out)
	if perr != nil {
		t.Fatalf("%s", tail(filepath.Join(p.changes(), undo, "output.log")))
	}
	if versions(dir) != before {
		t.Error("other packages than before")
	}
}

func versions(dir string) string {
	b, _ := os.ReadFile(dir + "/vendor/composer/installed.json")
	l, _ := os.ReadFile(dir + "/composer.lock")
	if len(b) == 0 {
		return ""
	}
	return digest(b) + digest(l)
}

func sh(t *testing.T, script string, args ...string) {
	t.Helper()
	if out, err := exec.Command("sh", append([]string{"-euc", script, "sh"}, args...)...).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// TestSandboxInstall installs the packages of a project without a vendor directory.
func TestSandboxInstall(t *testing.T) {
	siteUser(t)
	dir := chosenProject(t)
	p := changePlanner(t, "", 80)
	start := time.Now()
	a := planAll(t, p, dir, OpInstall)
	id := ulid.New(time.Now())
	res, perr := p.Apply(t.Context(), id, a, nil)
	out, _ := json.Marshal(res)
	t.Logf("%s: %v\n%s", time.Since(start).Round(time.Second), perr, out)
	if perr != nil {
		t.Fatalf("%s", tail(filepath.Join(p.changes(), id, "output.log")))
	}
}

// TestSandboxAgent is the process TestSandboxKilled ends: it makes one change.
func TestSandboxAgent(t *testing.T) {
	var a ApplyArgs
	if json.Unmarshal([]byte(os.Getenv("APPLY")), &a) != nil {
		t.Skip("started by TestSandboxKilled")
	}
	_, perr := changePlanner(t, os.Getenv("STATE"), 80).Apply(t.Context(), os.Getenv("CHANGE"), a, nil)
	t.Log(perr)
}

// TestSandboxKilled ends the agent with SIGKILL as soon as each step begins, and lets the next process settle the rest.
func TestSandboxKilled(t *testing.T) {
	siteUser(t)
	dir := chosenProject(t)
	exe, _ := os.Executable()
	for step := 1; step < 12; step++ {
		state := t.TempDir()
		p := changePlanner(t, state, 80)
		before := versions(dir)
		a := planAll(t, p, dir, OpAll)
		args, _ := json.Marshal(a)
		id := ulid.New(time.Now())
		cmd := exec.Command(exe, "-test.run", "^TestSandboxAgent$", "-test.v")
		cmd.Env = append(os.Environ(), "APPLY="+string(args), "STATE="+state, "CHANGE="+id)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		name := fmt.Sprintf("towerhound-packages-%s-%d.service", strings.ToLower(id), step)
		killed := false
		for !killed {
			select {
			case <-done:
			default:
				if b, _ := exec.Command("systemctl", "is-active", name).Output(); strings.TrimSpace(string(b)) == "active" {
					time.Sleep(time.Duration(step%3) * 150 * time.Millisecond)
					_ = cmd.Process.Kill()
					<-done
					killed = true
				}
				continue
			}
			break
		}
		if !killed {
			t.Logf("the change has %d steps\n%s", step-1, out.String())
			break
		}
		start := time.Now()
		p.Clean(t.Context())
		list, pending := p.Recover(t.Context())
		if pending || len(list) != 1 {
			t.Fatalf("step %d: %+v %v", step, list, pending)
		}
		undone := list[0].Err != nil
		status, _ := page("ci3.test", 80, "/")
		left, _ := filepath.Glob("/home/site/web/.th-*")
		more, _ := filepath.Glob("/home/site/web/*/.th-*")
		t.Logf("step %d: settled in %s, undone %v, site %d", step, time.Since(start).Round(time.Second), undone, status)
		if undone != (versions(dir) == before) || status != 200 || len(left)+len(more) > 0 {
			t.Errorf("step %d: undone %v, as before %v, left %v %v", step, undone, versions(dir) == before, left, more)
		}
		if !undone {
			if _, perr := p.Rollback(t.Context(), ulid.New(time.Now()), RollbackArgs{ChangeID: id}); perr != nil {
				t.Fatal(perr)
			}
		}
	}
}
