package agent

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
	"github.com/TowerHound/TowerHound_Agent/internal/identity"
	"github.com/TowerHound/TowerHound_Agent/internal/mockapi"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/realtime"
)

// The tests run without root, so the kernel refuses to watch file systems: what is tested here is the setting on its way
// from the panel to the disk and back. The protection itself is tested in internal/realtime.
func TestRealtimeSetting(t *testing.T) {
	mock := mockapi.New(token)
	mock.Intervals.Heartbeat = 15
	var mu sync.Mutex
	suspended := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		s := suspended
		mu.Unlock()
		if s && strings.HasSuffix(r.URL.Path, "/heartbeat") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"error":{"code":"organization_suspended","message":"suspended"}}`)
			return
		}
		mock.ServeHTTP(w, r)
	}))
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())
	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	engine := fakeEngine(t, filepath.Join(dir, "scanner"))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	os.MkdirAll(paths.ConfigDir, 0o700)
	pre := &config.Agent{ScannerDir: engine.Dir}
	pre.Defaults()
	pre.Save(paths.AgentFile())
	_, cfg, err := Enroll(context.Background(), paths, EnrollOptions{Token: token, APIURL: srv.URL + "/agent/v1", RootCAs: rootCAs}, hostinfo.Probe{}, engine, log)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := identity.Load(paths.KeyFile())
	a := &Agent{Paths: paths, Config: cfg, Engine: engine, CommandKeys: testKeys(), Log: log}
	if a.Client, err = NewClient(cfg, key, rootCAs, log); err != nil {
		t.Fatal(err)
	}
	beats := func() int { _, _, hb, _ := mock.Snapshot(); return len(hb) }
	run := func() func() {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		before := beats()
		go func() { _ = a.Run(ctx); close(done) }()
		waitFor(t, "first heartbeat", func() bool { return beats() > before })
		return func() { cancel(); <-done }
	}
	last := func() *api.RealtimeInfo {
		_, _, hb, _ := mock.Snapshot()
		if len(hb) == 0 {
			return nil
		}
		return hb[len(hb)-1].Realtime
	}
	stop := run()
	if r := last(); r.Enabled || r.State != realtime.StateOff {
		t.Fatalf("off by default: %+v", r)
	}

	mock.SetRealtime(&api.RealtimePlan{Enabled: true})
	waitFor(t, "state in the heartbeat", func() bool { signal(a.wakeHeartbeat); r := last(); return r.Enabled && r.State != realtime.StateOff })
	if r := last(); os.Getuid() != 0 && (r.Support != realtime.StateUnsupported || r.State != realtime.StateUnsupported || r.Reason == "") {
		t.Fatalf("%+v", r)
	}
	stop()
	if s := readRealtime(paths, cfg.AgentID); !s.Enabled {
		t.Fatal("the setting is not kept")
	}
	if s := readRealtime(paths, "another"); s.Enabled {
		t.Fatal("the setting survives a move to another account")
	}
	if got := realtimeStatus(paths, cfg.AgentID, policy.Policy{}); got != "switched off in policy.toml" {
		t.Fatal(got)
	}

	// policy.toml keeps it off.
	os.WriteFile(paths.PolicyFile(), []byte("[realtime]\nenabled = false\n"), 0o644)
	stop = run()
	waitFor(t, "policy", func() bool {
		signal(a.wakeHeartbeat)
		r := last()
		return r.Enabled && r.OffBy == realtimeOffPolicy && r.State == realtime.StateOff
	})
	os.Remove(paths.PolicyFile())

	// The plan ended: the API answers organization_suspended.
	mu.Lock()
	suspended = true
	mu.Unlock()
	waitFor(t, "off after the plan ended", func() bool {
		signal(a.wakeHeartbeat)
		return !readRealtime(paths, cfg.AgentID).Enabled
	})
	stop()
}

func TestRealtimeInfoJSON(t *testing.T) {
	b, _ := json.Marshal(api.RealtimeInfo{Support: "full", State: "on"})
	for _, key := range []string{`"support":"full"`, `"daily_scan_skipped":false`, `"queued":0`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("%s is missing in %s", key, b)
		}
	}
}
