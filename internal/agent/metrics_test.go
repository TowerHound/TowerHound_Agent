package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
	"github.com/TowerHound/TowerHound_Agent/internal/identity"
	"github.com/TowerHound/TowerHound_Agent/internal/metrics"
	"github.com/TowerHound/TowerHound_Agent/internal/mockapi"
)

func TestNextGrid(t *testing.T) {
	for in, want := range map[int64]int64{1796502900: 1796502915, 1796502901: 1796502915, 1796502914: 1796502915} {
		if got := nextGrid(time.Unix(in, 500)).Unix(); got != want {
			t.Errorf("%d → %d, want %d", in, got, want)
		}
	}
}

// TestMetricsAgainstMockAPI: the plan from the heartbeat response is stored and its sha256 goes into the next
// heartbeat; a batch waiting in the metrics spool is delivered by the sender independently of the other loops.
func TestMetricsAgainstMockAPI(t *testing.T) {
	mock := mockapi.New(token)
	plan := `{"sha256":"` + strings.Repeat("c", 64) + `","send_interval":300,"defaults":{"system":15,"filesystem":300,"interface":60,"service":60},"items":[]}`
	mock.MetricsPlan = json.RawMessage(plan)
	srv := httptest.NewTLSServer(mock)
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())

	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	engine := fakeEngine(t, filepath.Join(dir, "scanner"))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	os.MkdirAll(paths.ConfigDir, 0o700)
	pre := &config.Agent{ScannerDir: engine.Dir}
	pre.Defaults()
	pre.Save(paths.AgentFile())
	_, cfg, err := Enroll(ctx, paths, EnrollOptions{Token: token, APIURL: srv.URL + "/agent/v1", RootCAs: rootCAs}, hostinfo.Probe{}, engine, log)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := identity.Load(paths.KeyFile())

	// A batch left over from before a restart.
	sp, err := metrics.NewSpool(paths.MetricsSpoolDir(), log)
	if err != nil {
		t.Fatal(err)
	}
	up := int64(864000)
	now := time.Now()
	old := []metrics.Sample{{ObservedAt: now.Unix() / 60 * 60, UptimeSeconds: &up, CPU: &metrics.CPU{Cores: 2}, Memory: &metrics.Memory{TotalBytes: 1 << 30}}}
	if _, err := sp.Write(old, &metrics.Inventory{Filesystems: []string{"/"}, Interfaces: []string{}}, now); err != nil {
		t.Fatal(err)
	}

	a := &Agent{Paths: paths, Config: cfg, Engine: engine, Probe: hostinfo.Probe{}, CommandKeys: testKeys(), Log: log,
		Systemd: metrics.Systemd{Root: dir}} // no systemd under the fake root
	if a.Client, err = NewClient(cfg, key, rootCAs, log); err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- a.Run(runCtx) }()
	waitFor(t, "heartbeat + metrics batch", func() bool {
		_, _, hb, _ := mock.Snapshot()
		return len(hb) >= 1 && a.metricsInfoSHA() != "" && len(mock.MetricsSnapshot()) >= 1
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}

	_, _, hbs, _ := mock.Snapshot()
	if hbs[0].Metrics.PlanSHA256 != nil {
		t.Fatal("the first heartbeat has no plan yet")
	}
	stored, err := os.ReadFile(paths.MetricsPlanFile())
	if err != nil || !bytes.Equal(stored, []byte(plan)) {
		t.Fatalf("plan file %q %v", stored, err)
	}
	if got := a.schedule().Interval(metrics.KindSystem, ""); got != 15 {
		t.Fatalf("system interval %d after the plan", got)
	}
	if a.metricsInfoSHA() != strings.Repeat("c", 64) {
		t.Fatal("the next heartbeat must carry the plan sha256")
	}
	bodies := mock.MetricsSnapshot()
	var b metrics.Batch
	if err := json.Unmarshal(bodies[0], &b); err != nil || len(b.Samples) != 1 || b.Samples[0].ObservedAt != old[0].ObservedAt {
		t.Fatalf("delivered batch %s %v", bodies[0], err)
	}
	if n, _ := (&metrics.Spool{Dir: paths.MetricsSpoolDir()}).Stats(); n != 0 {
		t.Fatal("a delivered batch must leave the spool")
	}

	// A restart reads the stored plan.
	a2 := &Agent{Paths: paths, Log: log}
	a2.loadMetricsPlan()
	if a2.metricsInfoSHA() != strings.Repeat("c", 64) {
		t.Fatal("the stored plan must survive a restart")
	}
}

func (a *Agent) metricsInfoSHA() string {
	if p := a.metricsInfo().PlanSHA256; p != nil {
		return *p
	}
	return ""
}

// TestMetricsSwitchedOffInPolicy: with [metrics] enabled = false in policy.toml nothing leaves the server, not even a
// batch spooled before the switch; the heartbeat goes on.
func TestMetricsSwitchedOffInPolicy(t *testing.T) {
	mock := mockapi.New(token)
	srv := httptest.NewTLSServer(mock)
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())

	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	engine := fakeEngine(t, filepath.Join(dir, "scanner"))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	os.MkdirAll(paths.ConfigDir, 0o700)
	pre := &config.Agent{ScannerDir: engine.Dir}
	pre.Defaults()
	pre.Save(paths.AgentFile())
	_, cfg, err := Enroll(ctx, paths, EnrollOptions{Token: token, APIURL: srv.URL + "/agent/v1", RootCAs: rootCAs}, hostinfo.Probe{}, engine, log)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := identity.Load(paths.KeyFile())
	if err := os.WriteFile(paths.PolicyFile(), []byte("[metrics]\nenabled = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sp, err := metrics.NewSpool(paths.MetricsSpoolDir(), log)
	if err != nil {
		t.Fatal(err)
	}
	up := int64(1)
	old := []metrics.Sample{{ObservedAt: time.Now().Unix() / 60 * 60, UptimeSeconds: &up, CPU: &metrics.CPU{Cores: 1}, Memory: &metrics.Memory{TotalBytes: 1}}}
	if _, err := sp.Write(old, &metrics.Inventory{Filesystems: []string{}, Interfaces: []string{}}, time.Now()); err != nil {
		t.Fatal(err)
	}

	a := &Agent{Paths: paths, Config: cfg, Engine: engine, Probe: hostinfo.Probe{}, CommandKeys: testKeys(), Log: log,
		Systemd: metrics.Systemd{Root: dir}}
	if a.Client, err = NewClient(cfg, key, rootCAs, log); err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- a.Run(runCtx) }()
	waitFor(t, "heartbeat", func() bool {
		_, _, hb, _ := mock.Snapshot()
		return len(hb) >= 1
	})
	time.Sleep(500 * time.Millisecond) // the sender would have flushed by now
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	if n := len(mock.MetricsSnapshot()); n != 0 {
		t.Fatalf("%d metrics batches sent although policy.toml switched metrics off", n)
	}
	if n, _ := (&metrics.Spool{Dir: paths.MetricsSpoolDir()}).Stats(); n != 1 {
		t.Fatalf("spooled batch: %d", n)
	}
}
