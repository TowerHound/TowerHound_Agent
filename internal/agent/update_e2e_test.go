package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
	"github.com/TowerHound/TowerHound_Agent/internal/identity"
	"github.com/TowerHound/TowerHound_Agent/internal/mockapi"
	"github.com/TowerHound/TowerHound_Agent/internal/release"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
	"github.com/TowerHound/TowerHound_Agent/internal/update"
)

type testService struct {
	mu     sync.Mutex
	guards int
}

func (s *testService) Managed() bool { return true }
func (s *testService) ScheduleGuard(context.Context, string, time.Duration, []string) error {
	s.mu.Lock()
	s.guards++
	s.mu.Unlock()
	return nil
}
func (s *testService) Restart(context.Context) error { return nil }

// TestSelfUpdateAgainstMockAPI: the API offers a signed release in the heartbeat; the agent downloads and swaps
// the binary, exits for the restart, and the "new" agent confirms the update and reports it in its heartbeat.
func TestSelfUpdateAgainstMockAPI(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho \"towerhound-agent/0.2.0 (linux; test)\"\n")
	relKey := ed25519.NewKeyFromSeed([]byte(strings.Repeat("r", 32)))

	mock := mockapi.New(token)
	mux := http.NewServeMux()
	mux.Handle("/agent/v1/", mock)
	mux.HandleFunc("/agent/0.2.0/", func(w http.ResponseWriter, r *http.Request) { w.Write(newBin) })
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())

	sum := sha256.Sum256(newBin)
	mb, _ := release.Encode(release.Manifest{V: 1, Product: release.Product, Version: "0.2.0", Channel: "stable", ReleasedAt: time.Now().Unix(),
		ScannerVersion: "2.0.1", MinFromVersion: "0.1.0", Artifacts: map[string]release.Artifact{release.Platform(): {
			URL: srv.URL + "/agent/0.2.0/towerhound-agent-" + release.Platform(), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(newBin))}}})
	env, _ := release.Seal(relKey, "rel-e2e", mb)
	envJSON, _ := json.Marshal(env)
	mock.Update = func() json.RawMessage { return envJSON }

	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	engine := fakeEngine(t, filepath.Join(dir, "scanner"))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	os.MkdirAll(paths.ConfigDir, 0o700)
	pre := &config.Agent{ScannerDir: engine.Dir, AutoUpdate: true}
	pre.Defaults()
	pre.Save(paths.AgentFile())
	_, cfg, err := Enroll(ctx, paths, EnrollOptions{Token: token, APIURL: srv.URL + "/agent/v1", RootCAs: rootCAs}, hostinfo.Probe{}, engine, log)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := identity.Load(paths.KeyFile())

	bin := filepath.Join(dir, "bin", "towerhound-agent")
	os.MkdirAll(filepath.Dir(bin), 0o755)
	os.WriteFile(bin, []byte("#!/bin/sh\necho old\n"), 0o755)
	svc := &testService{}
	newAgent := func(current string) *Agent {
		a := &Agent{Paths: paths, Config: cfg, Engine: engine, Probe: hostinfo.Probe{}, CommandKeys: testKeys(), Log: log,
			Updater: &update.Updater{StateDir: paths.StateDir, BinPath: bin, Keys: trust.KeySet{"rel-e2e": relKey.Public().(ed25519.PublicKey)},
				Current: current, AutoUpdate: true, Service: svc, Log: log,
				HTTP:       &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: rootCAs}}},
				Executable: func() (string, error) { return bin, nil }}}
		if a.Client, err = NewClient(cfg, key, rootCAs, log); err != nil {
			t.Fatal(err)
		}
		return a
	}

	// 0.1.0 receives the offer and exits for the restart.
	errc := make(chan error, 1)
	go func() { errc <- newAgent("0.1.0").Run(ctx) }()
	select {
	case err := <-errc:
		if !errors.Is(err, ErrRestartForUpdate) {
			t.Fatalf("Run returned %v, want ErrRestartForUpdate", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("agent did not restart for the update")
	}
	if b, _ := os.ReadFile(bin); string(b) != string(newBin) || svc.guards != 1 {
		t.Fatalf("binary not swapped (%q) or guard not scheduled (%d)", b, svc.guards)
	}

	// "0.2.0" starts, heartbeats with last_attempt=installed and confirms.
	runCtx, cancel := context.WithCancel(ctx)
	go func() { errc <- newAgent("0.2.0").Run(runCtx) }()
	waitFor(t, "heartbeat reporting the installed update", func() bool {
		_, _, hbs, _ := mock.Snapshot()
		for _, hb := range hbs {
			if la := hb.Agent.Update.LastAttempt; la != nil && la.Version == "0.2.0" && la.Result == update.ResultInstalled {
				return true
			}
		}
		return false
	})
	waitFor(t, "update confirmed", func() bool { return update.ReadState(paths.StateDir).Pending == nil })
	cancel()
	if err := <-errc; err != nil {
		t.Fatalf("Run: %v", err)
	}
	if st := update.ReadState(paths.StateDir); st.LastAttempt == nil || st.LastAttempt.Result != update.ResultInstalled {
		t.Fatalf("state %+v", st)
	}
	if testing.Verbose() {
		events, _, _, _ := mock.Snapshot()
		for _, e := range events {
			fmt.Println(e.Method, e.Path, e.Status, e.Note)
		}
	}
}
