package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/apps"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
	"github.com/TowerHound/TowerHound_Agent/internal/identity"
	"github.com/TowerHound/TowerHound_Agent/internal/mockapi"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
)

// TestProjectInventory runs the agent against the mock API: no plan → no inventory; a plan → one snapshot with nothing
// but paths, types, names and versions, repeated after an error; policy.toml narrows it and switches it off.
func TestProjectInventory(t *testing.T) {
	mock := mockapi.New(token)
	mock.Intervals = api.Intervals{Heartbeat: 30, CommandPoll: 300, IngestActive: 300, IngestIdle: 3600}
	srv := httptest.NewTLSServer(mock)
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())

	dir := t.TempDir()
	root := filepath.Join(dir, "sites") + "/"
	write := func(name, content string) {
		os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755)
		os.WriteFile(filepath.Join(root, name), []byte(content), 0o644)
	}
	write("shop/composer.lock", `{"packages":[{"name":"laravel/framework","version":"v10.0.0","source":{"url":"https://git.example/SECRET"}},{"name":"acme/billing","version":"1.0.0"}]}`)
	write("shop/.env", "APP_KEY=SECRET\nAPP_DEBUG=true\n")
	write("shop/app/User.php", "<?php // SECRET 1")
	write("blog/package-lock.json", `{"name":"SECRET","lockfileVersion":3,"packages":{"":{"name":"SECRET"},"node_modules/vite":{"version":"5.0.0"}}}`)

	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	os.MkdirAll(paths.ConfigDir, 0o700)
	setPolicy := func(extra string) {
		if err := os.WriteFile(paths.PolicyFile(), []byte(fmt.Sprintf("extra_scan_roots = [%q]\n%s", root, extra)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setPolicy("")
	var logged syncBuffer
	log := slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))
	engine := fakeEngine(t, filepath.Join(dir, "scanner"))
	// A home directory of its own keeps the scan away from the real server.
	home := filepath.Join(dir, "home")
	os.MkdirAll(home, 0o755)
	probe := hostinfo.Probe{Home: home}
	_, cfg, err := Enroll(context.Background(), paths, EnrollOptions{Token: token, APIURL: srv.URL + "/agent/v1", RootCAs: rootCAs}, probe, engine, log)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := identity.Load(paths.KeyFile())
	a := &Agent{Paths: paths, Config: cfg, Engine: engine, Probe: probe, CommandKeys: testKeys(), Log: log, AppsDelay: time.Millisecond,
		AccessLogs: &accesslog.Discoverer{Root: dir, NginxDump: func(context.Context) ([]byte, error) { return nil, nil }}}
	if a.Client, err = NewClient(cfg, key, rootCAs, log); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()

	heartbeats := func() int { _, _, hb, _ := mock.Snapshot(); return len(hb) }
	beat := func() {
		n := heartbeats()
		signal(a.wakeHeartbeat)
		waitFor(t, "heartbeat", func() bool { return heartbeats() > n })
	}
	waitFor(t, "first heartbeat", func() bool { return heartbeats() > 0 })
	time.Sleep(200 * time.Millisecond)
	if n := len(mock.AppsSnapshot()); n != 0 {
		t.Fatalf("%d inventory parts although the API did not ask", n)
	}

	failed := false
	mock.AppsStatus = func(api.AppsSnapshot) int {
		if !failed {
			failed = true
			return 500
		}
		return 0
	}
	mock.SetAppsPlan(&api.AppsPlan{Interval: 21600})
	beat()
	waitFor(t, "inventory", func() bool { return len(mock.AppsSnapshot()) == 1 })
	p := mock.AppsSnapshot()[0]
	audit := p.Apps[1].Audit
	if audit == nil || audit.Files == nil || p.Apps[0].Audit != nil {
		t.Fatalf("checks: %+v", p.Apps)
	}
	audit.Files.Since = 0
	if b, _ := json.Marshal(audit); string(b) != `{"debug":true,"web":{},"core":null,"files":{"since":0,"deploys":false,"packages":{"total":0,"list":[]},"code":{"total":0,"list":[]}},"unchecked":["web"]}` {
		t.Fatalf("checks: %s", b)
	}
	p.Apps[1].Audit = nil
	b, _ := json.Marshal(p.Apps)
	want := fmt.Sprintf(`[{"path":%q,"type":"npm","packages":[{"name":"vite","version":"5.0.0"}]},`+
		`{"path":%q,"type":"laravel","packages":[{"name":"acme/billing","version":"1.0.0"},{"name":"laravel/framework","version":"v10.0.0"}]}]`,
		root+"blog", root+"shop")
	if string(b) != want || !p.Last || p.Incomplete {
		t.Fatalf("got %s %+v\nwant %s", b, p, want)
	}
	if _, _, hb, _ := mock.Snapshot(); !hb[len(hb)-1].Apps.Enabled {
		t.Fatal("heartbeat reports the inventory as switched off")
	}

	// An exclusion applies at once, not at the next interval.
	if entries, _ := os.ReadDir(paths.AppsStateDir()); len(entries) != 1 {
		t.Fatalf("%d baselines", len(entries))
	}
	setPolicy("[apps]\nsettings = false\nfiles = false\nexclude_packages = [\"acme/*\"]\nexclude_paths = [\"" + root + "blog\"]\n")
	beat()
	signal(a.wakeApps)
	waitFor(t, "narrowed inventory", func() bool { return len(mock.AppsSnapshot()) == 2 })
	b, _ = json.Marshal(mock.AppsSnapshot()[1].Apps)
	if _, err := os.Stat(paths.AppsStateDir()); !os.IsNotExist(err) {
		t.Fatal("the checksums are kept although policy.toml switches the watch off")
	}
	if s := string(b); !strings.Contains(s, `"audit":{"debug":null,"web":{},"core":null,"files":null}`) || strings.Contains(s, "acme") || strings.Contains(s, "blog") || !strings.Contains(s, "laravel/framework") {
		t.Fatalf("excluded entries or results of checks that are off: %s", s)
	}

	setPolicy("[apps]\nenabled = false\n")
	beat()
	signal(a.wakeApps)
	time.Sleep(200 * time.Millisecond)
	if n := len(mock.AppsSnapshot()); n != 2 {
		t.Fatalf("inventory sent although policy.toml switches it off (%d parts)", n)
	}
	if _, _, hb, _ := mock.Snapshot(); hb[len(hb)-1].Apps.Enabled {
		t.Fatal("the local switch is not reported in the heartbeat")
	}
	if strings.Contains(logged.String(), "SECRET") {
		t.Fatal("a value from a project file was logged")
	}
}

// TestInventoryAroundRefusedProjects: a project the API cannot take is left out; every other one and the end of the
// snapshot still arrive.
func TestInventoryAroundRefusedProjects(t *testing.T) {
	mock := mockapi.New(token)
	srv := httptest.NewTLSServer(mock)
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())
	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	engine := fakeEngine(t, filepath.Join(dir, "scanner"))
	_, cfg, err := Enroll(context.Background(), paths, EnrollOptions{Token: token, APIURL: srv.URL + "/agent/v1", RootCAs: rootCAs}, hostinfo.Probe{Home: dir}, engine, log)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := identity.Load(paths.KeyFile())
	a := &Agent{Paths: paths, Config: cfg, Log: log}
	if a.Client, err = NewClient(cfg, key, rootCAs, log); err != nil {
		t.Fatal(err)
	}
	pol := &policy.Apps{Enabled: true}
	a.appsPol.Store(pol)
	a.appsPlan.Store(3600)

	// Random names of the full length: more than 2 MiB even when compressed.
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._"
	rnd := rand.New(rand.NewPCG(1, 2))
	huge := make([]apps.Package, 10_000)
	for i := range huge {
		name := make([]byte, 310)
		for j := range name {
			name[j] = letters[rnd.IntN(len(letters))]
		}
		huge[i] = apps.Package{Name: string(name), Version: "1.0.0"}
	}
	project := func(path string) apps.App {
		return apps.App{Path: path, Type: apps.TypeNPM, Packages: []apps.Package{{Name: "a", Version: "1.0.0"}}}
	}
	send := func(list ...apps.App) (paths string, end api.AppsSnapshot, err error) {
		mock.AppsParts = nil
		err = a.sendApps(context.Background(), apps.Result{Apps: list}, pol, api.NewBackoff())
		for i, p := range mock.AppsSnapshot() {
			for _, app := range p.Apps {
				paths += app.Path
			}
			if p.Last != (i == len(mock.AppsParts)-1) {
				t.Errorf("part %d: last = %v", i, p.Last)
			}
			end = p
		}
		return paths, end, err
	}

	big := apps.App{Path: "/big", Type: apps.TypeNPM, Packages: huge}
	for want, list := range map[string][]apps.App{
		"/a/c": {project("/a"), big, project("/c")},
		"/a":   {project("/a"), big}, // the last one
		"":     {big},
	} {
		if got, end, err := send(list...); err != nil || got != want || !end.Last || !end.Incomplete {
			t.Errorf("too large: got %q %v last=%v incomplete=%v, want %q", got, err, end.Last, end.Incomplete, want)
		}
	}
	if got, end, err := send(project("/a"), project("/b")); err != nil || got != "/a/b" || !end.Last || end.Incomplete {
		t.Errorf("nothing refused: %q %v %+v", got, err, end)
	}

	for _, status := range []int{413, 422} {
		mock.AppsStatus = func(p api.AppsSnapshot) int {
			for _, app := range p.Apps {
				if app.Path == "/bad" {
					return status
				}
			}
			return 0
		}
		if got, end, err := send(project("/a"), project("/b"), project("/bad"), project("/d"), project("/e")); err != nil || got != "/a/b/d/e" || !end.Last || !end.Incomplete {
			t.Errorf("%d: got %q %v %+v", status, got, err, end)
		}
	}

	// An API that takes nothing is not asked about every project.
	asked := 0
	mock.AppsStatus = func(api.AppsSnapshot) int { asked++; return 422 }
	var many []apps.App
	for i := range 200 {
		many = append(many, project(fmt.Sprintf("/%d", i)))
	}
	if _, _, err := send(many...); err == nil || asked != maxAppsRefused+1 {
		t.Errorf("err = %v after %d requests", err, asked)
	}
}

// syncBuffer is a bytes.Buffer for several goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestSplitApps(t *testing.T) {
	var list []apps.App
	for i := range 450 {
		list = append(list, apps.App{Path: fmt.Sprint(i), Packages: make([]apps.Package, 10)})
	}
	list = append(list, apps.App{Path: "big", Packages: make([]apps.Package, packagesPerPart)}, apps.App{Path: "small", Packages: make([]apps.Package, 1)})
	var got []int
	total := 0
	for _, p := range splitApps(list) {
		got = append(got, len(p))
		total += len(p)
	}
	if fmt.Sprint(got) != "[200 200 50 1 1]" || total != len(list) {
		t.Fatalf("%v", got)
	}
	long := make([]apps.Package, 5000)
	for i := range long {
		long[i] = apps.Package{Name: strings.Repeat("n", 300), Version: "1.0.0", Dev: true}
	}
	list = nil
	changes := apps.Changes{Total: 20, Digest: strings.Repeat("a", 32), List: slices.Repeat([]apps.File{{Path: strings.Repeat("<", 512), Added: true}}, 20)}
	for range 3 {
		list = append(list, apps.App{Path: strings.Repeat("<", 1000), Packages: long, Audit: &apps.Audit{Files: &apps.Files{Packages: changes, Code: changes}}})
	}
	for _, p := range splitApps(list) {
		if b, _ := json.Marshal(p); len(p) != 1 || len(b) > appSize(p[0]) {
			t.Fatalf("%d projects, %d bytes, computed %d", len(p), len(b), appSize(p[0]))
		}
	}
	if p := splitApps(nil); len(p) != 1 || p[0] == nil || len(p[0]) != 0 {
		t.Fatalf("an empty snapshot must be one empty part: %v", p)
	}
}

// TestWebCheckRequests: a log line is the agent's own only when it comes from this machine and belongs to a request that
// was made; customers can read the User-Agent in their logs.
func TestWebCheckRequests(t *testing.T) {
	c := newWebCheck([]apps.Site{{Name: "a.example", Root: "/srv/a"}, {Name: "www.a.example", Root: "/srv/a"}, {Name: "b.example", Root: "/srv/b"}})
	c.own = map[netip.Addr]bool{netip.MustParseAddr("192.0.2.1"): true}
	c.asked("www.a.example", "/.env")
	made := func(domain, target, peer, visitor string) bool {
		return c.made(domain, &accesslog.Entry{Method: "GET", Target: target, Peer: peer}, netip.MustParseAddr(visitor))
	}
	for _, l := range [][4]string{
		{"a.example", "/.env", "203.0.113.5", "203.0.113.5"},
		{"a.example", "/.env", "127.0.0.1", "203.0.113.5"}, // through a proxy on this machine
		{"a.example", "/.env", "203.0.113.5", "127.0.0.1"},
		{"a.example", "/.env?x", "127.0.0.1", "127.0.0.1"},
		{"b.example", "/.env", "127.0.0.1", "127.0.0.1"},
	} {
		if made(l[0], l[1], l[2], l[3]) {
			t.Errorf("%v was left out", l)
		}
	}
	if c.made("a.example", &accesslog.Entry{Method: "GET", Target: "/.env", Peer: "127.0.0.1"}, netip.Addr{}) {
		t.Error("an unknown visitor was left out")
	}
	// nginx and the Apache behind it write one line each, under the first name of the site. A third one is not ours.
	for i, want := range []bool{true, true, false} {
		if got := made("a.example", "/.env", "192.0.2.1", "127.0.0.1"); got != want {
			t.Errorf("line %d: %v", i, got)
		}
	}
	if !made("name-of-a-log-file", "/.env", "::1", "::1") {
		t.Error("a log whose site is not in the configuration")
	}
	c.asked("b.example", "/x")
	c.end()
	if !made("b.example", "/x", "::1", "::1") {
		t.Error("the log is read a little later")
	}
	c.until = time.Now().Add(-time.Second)
	if made("b.example", "/x", "::1", "::1") {
		t.Error("too late")
	}
}
