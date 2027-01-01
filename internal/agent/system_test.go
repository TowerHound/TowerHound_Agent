package agent

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
	"github.com/TowerHound/TowerHound_Agent/internal/identity"
	"github.com/TowerHound/TowerHound_Agent/internal/mockapi"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/system"
)

// fakeSystem answers like the collector on a server with two packages.
type fakeSystem struct {
	mu      sync.Mutex
	runs    int
	exclude []string
	err     error
	during  func() // runs while the snapshot is taken
}

func (f *fakeSystem) Support() string { return "" }

func (f *fakeSystem) Collect(_ context.Context, exclude []string) (*system.Snapshot, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs, f.exclude = f.runs+1, exclude
	if f.during != nil {
		f.during()
	}
	if f.err != nil {
		return nil, "", f.err
	}
	return &system.Snapshot{Manager: system.ManagerAPT, Checked: true, Repos: []system.Repo{{Name: "Ubuntu noble", RefreshedAt: 1}}, Packages: []system.Package{
		{Name: "curl", Version: "1", Arch: "amd64", Update: &system.Update{Version: "2", Repo: "Ubuntu noble"}}, {Name: "mariadb-server", Version: "1", Arch: "amd64"},
	}}, "", nil
}

func (f *fakeSystem) state() (int, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.runs, f.exclude
}

func TestSystemInventory(t *testing.T) {
	mock := mockapi.New(token)
	mock.Intervals = api.Intervals{Heartbeat: 30, CommandPoll: 300, IngestActive: 300, IngestIdle: 3600}
	srv := httptest.NewTLSServer(mock)
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())

	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	os.MkdirAll(paths.ConfigDir, 0o700)
	setPolicy := func(text string) {
		if err := os.WriteFile(paths.PolicyFile(), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setPolicy("[traffic]\nexclude_sites = [\"private.example\"]\n[system]\nexclude = [\"mariadb-*\"]\n")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	engine := fakeEngine(t, filepath.Join(dir, "scanner"))
	home := filepath.Join(dir, "home")
	os.MkdirAll(home, 0o755)
	probe := hostinfo.Probe{Home: home}
	_, cfg, err := Enroll(context.Background(), paths, EnrollOptions{Token: token, APIURL: srv.URL + "/agent/v1", RootCAs: rootCAs}, probe, engine, log)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := identity.Load(paths.KeyFile())
	fake := &fakeSystem{}
	a := &Agent{Paths: paths, Config: cfg, Engine: engine, Probe: probe, CommandKeys: testKeys(), Log: log, System: fake, SystemDelay: time.Millisecond}
	if a.Client, err = NewClient(cfg, key, rootCAs, log); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()

	beat := func() *api.SystemInfo {
		t.Helper()
		_, _, before, _ := mock.Snapshot()
		signal(a.wakeHeartbeat)
		waitFor(t, "heartbeat", func() bool { _, _, hb, _ := mock.Snapshot(); return len(hb) > len(before) })
		_, _, hb, _ := mock.Snapshot()
		return hb[len(hb)-1].System
	}
	waitFor(t, "first heartbeat", func() bool { _, _, hb, _ := mock.Snapshot(); return len(hb) > 0 })
	if info := beat(); info == nil || !info.Enabled || info.Reason != "" {
		t.Fatalf("heartbeat: %+v", info)
	}
	time.Sleep(200 * time.Millisecond)
	if n, _ := fake.state(); n != 0 {
		t.Fatal("packages were read although the API did not ask")
	}

	mock.SetSystemPlan(&api.SystemPlan{Interval: 21600})
	beat()
	waitFor(t, "inventory", func() bool { return len(mock.SystemSnapshots()) == 1 })
	s := mock.SystemSnapshots()[0]
	if len(s.Packages) != 2 || s.Packages[0].Hold != "" || s.Packages[0].Update == nil || s.Packages[1].Hold != system.HoldPolicy {
		b, _ := json.Marshal(s)
		t.Fatalf("snapshot: %s", b)
	}
	if _, exclude := fake.state(); !slices.Equal(exclude, []string{"private.example"}) {
		t.Errorf("sites kept from the inventory: %v", exclude)
	}

	// Switched off on the server while a snapshot is taken: it is not sent. The API learns it from the heartbeat.
	fake.mu.Lock()
	fake.during = func() {
		p := *a.systemPol.Load()
		p.Enabled = false
		a.setSystemPolicy(p)
	}
	fake.mu.Unlock()
	setPolicy("[system]\nexclude = [\"curl\"]\n")
	beat()
	waitFor(t, "second run", func() bool { n, _ := fake.state(); return n == 2 })
	setPolicy("[system]\nenabled = false\n")
	if info := beat(); info == nil || info.Enabled {
		t.Fatalf("heartbeat after switching it off: %+v", info)
	}
	time.Sleep(200 * time.Millisecond)
	if n, _ := fake.state(); n != 2 || len(mock.SystemSnapshots()) != 1 {
		t.Fatalf("%d runs, %d sent after it was switched off", n, len(mock.SystemSnapshots()))
	}

	// policy.toml breaks between two heartbeats: which sites it keeps back is not known, so nothing is read or sent. The
	// same if it breaks while the snapshot is taken.
	pol := policy.System{Enabled: true}
	setPolicy("[traffic\n")
	if err := a.sendSystem(ctx, &pol, api.NewBackoff()); !errors.Is(err, errPolicyChanged) {
		t.Fatalf("with a broken policy.toml: %v", err)
	}
	if n, _ := fake.state(); n != 2 {
		t.Fatal("packages were read with a broken policy.toml")
	}
	setPolicy("")
	fake.mu.Lock()
	fake.during = func() { setPolicy("[traffic]\nexclude_sites = [\"new.example\"]\n") }
	fake.runs-- // this one is not the loop's
	fake.mu.Unlock()
	if err := a.sendSystem(ctx, &pol, api.NewBackoff()); !errors.Is(err, errPolicyChanged) || len(mock.SystemSnapshots()) != 1 {
		t.Fatalf("with a policy.toml that changed meanwhile: %v", err)
	}

	// A failed run sends nothing and does not repeat before the interval.
	fake.mu.Lock()
	fake.during, fake.err = nil, errors.New("no answer")
	fake.mu.Unlock()
	setPolicy("")
	beat()
	waitFor(t, "third run", func() bool { n, _ := fake.state(); return n == 3 })
	beat()
	time.Sleep(200 * time.Millisecond)
	if n, _ := fake.state(); n != 3 || len(mock.SystemSnapshots()) != 1 {
		t.Fatalf("%d runs, %d sent after a failure", n, len(mock.SystemSnapshots()))
	}
}
