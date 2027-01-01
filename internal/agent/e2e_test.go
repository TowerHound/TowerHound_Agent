package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
	"github.com/TowerHound/TowerHound_Agent/internal/identity"
	"github.com/TowerHound/TowerHound_Agent/internal/mockapi"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

const token = "th_enr_7Hq2Lw9Xc4Vb8Nm1Pz6Rt3Ys5Ka0Dg2F"

// fakeEngine installs a shell script that prints fixtures in place of the scanner engine (so the real exec path is tested).
func fakeEngine(t *testing.T, dir string) scanner.Engine {
	t.Helper()
	fx, _ := filepath.Abs("../scanner/testdata")
	os.MkdirAll(filepath.Join(dir, "sigs"), 0o755)
	os.WriteFile(filepath.Join(dir, "sigs", "signatures.ver"), []byte("2026120390478\n"), 0o644)
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--kill" ]; then echo "scan $2 stopped"; exit 0; fi
[ "$1" = "--json-report" ] || { echo "unexpected argv: $*" >&2; exit 2; }
if [ "$2" = "list" ]; then exec cat %q/list.json; fi
f=%q/report-"$2".json
[ -f "$f" ] && exec cat "$f"
echo "no report: $2" >&2; exit 1
`, fx, fx)
	if err := os.WriteFile(filepath.Join(dir, "scanner"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return scanner.Engine{Dir: dir}
}

func testKeys() trust.KeySet {
	seed, _ := hex.DecodeString(mockapi.TestCommandSeed)
	return trust.KeySet{"cmd-test-1": ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

func TestEndToEndAgainstMockAPI(t *testing.T) {
	mock := mockapi.New(token)
	srv := httptest.NewTLSServer(mock)
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())

	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	engine := fakeEngine(t, filepath.Join(dir, "scanner"))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	probe := hostinfo.Probe{}
	ctx := context.Background()

	// --- enroll (one clock skew: the client must pick up the offset and retry) ---
	mock.SkewOnce = true
	os.MkdirAll(paths.ConfigDir, 0o700)
	pre := &config.Agent{ScannerDir: engine.Dir}
	pre.Defaults()
	pre.Save(paths.AgentFile())
	resp, cfg, err := Enroll(ctx, paths, EnrollOptions{Token: token, APIURL: srv.URL + "/agent/v1", RootCAs: rootCAs}, probe, engine, log)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.Load(paths.KeyFile())
	if err != nil {
		t.Fatal(err)
	}
	if resp.KeyFingerprint != key.Fingerprint() || cfg.AgentID != resp.AgentID {
		t.Fatalf("enroll response %+v", resp)
	}
	if _, err := os.Stat(paths.PolicyFile()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("enroll must not write policy.toml (command mode is set in the panel)")
	}
	if _, _, err := Enroll(ctx, paths, EnrollOptions{Token: token, RootCAs: rootCAs}, probe, engine, log); err == nil || !strings.Contains(err.Error(), "already enrolled") {
		t.Fatalf("second enroll: %v", err)
	}
	// A failed --reinstall (used token) must not break the working identity.
	if _, _, err := Enroll(ctx, paths, EnrollOptions{Token: token, Reinstall: true, RootCAs: rootCAs}, probe, engine, log); err == nil || !strings.Contains(err.Error(), "already been used") {
		t.Fatalf("--reinstall with used token: %v", err)
	}
	if k2, err := identity.Load(paths.KeyFile()); err != nil || k2.Fingerprint() != key.Fingerprint() {
		t.Fatal("failed --reinstall changed agent.key")
	}
	if _, err := os.Stat(paths.KeyFile() + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("agent.key.new was not cleaned up")
	}
	agentID := cfg.AgentID

	// --- commands: policy denial, execution, forged signature, other agent, redelivery ---
	payload := func(id, action string, args map[string]any) map[string]any {
		n := time.Now().Unix()
		return map[string]any{"v": 1, "id": id, "agent_id": agentID, "action": action, "args": args,
			"issued_at": n, "expires_at": n + 900, "requested_by": map[string]any{"id": "01JD0P2R4T6V8X0Z2B4D6F8H0J", "name": "Jane Doe"}}
	}
	sid := map[string]any{"scan_id": "261205-2034.1737497"}
	file := map[string]any{"finding_id": "01JF9A2C4E6G8J0K2M4P6R8T0W", "scan_id": "261205-2034.1737497", "file": "/var/www/example.com/a.php"}
	other := payload("01JF9A2C4E6G8J0K2M4P6R8T0D", "kill", sid)
	other["agent_id"] = "01JF8Q3T5V7X9Z1B3D5F7H9K2M"
	kill := mockapi.SignCommand(mockapi.TestCommandSeed, "cmd-test-1", payload("01JF9A2C4E6G8J0K2M4P6R8T0B", "kill", sid))
	mock.QueueCommand(mockapi.SignCommand(mockapi.TestCommandSeed, "cmd-test-1", payload("01JF9A2C4E6G8J0K2M4P6R8T0A", "quarantine", file)))
	mock.QueueCommand(kill)
	mock.QueueCommand(mockapi.SignCommand(strings.Repeat("11", 32), "cmd-test-1", payload("01JF9A2C4E6G8J0K2M4P6R8T0C", "scan_all", map[string]any{"path": "/home/x/"})))
	mock.QueueCommand(mockapi.SignCommand(mockapi.TestCommandSeed, "cmd-test-1", other))
	mock.QueueCommand(kill) // at-least-once delivery: same id a second time

	// The customer set a local restriction: quarantine must be rejected even if the panel allows it.
	os.WriteFile(paths.PolicyFile(), []byte(policy.ExampleFile), 0o644)

	// --- run ---
	a := &Agent{Paths: paths, Config: cfg, Engine: engine, Probe: probe, CommandKeys: testKeys(), Log: log}
	if a.Client, err = NewClient(cfg, key, rootCAs, log); err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- a.Run(runCtx) }()
	waitFor(t, "heartbeat + ingest + 6 command results", func() bool {
		_, ing, hb, res := mock.Snapshot()
		n := 0
		for _, r := range res {
			n += len(r)
		}
		return len(ing) >= 1 && len(hb) >= 1 && n >= 6
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}

	events, ingests, hbs, results := mock.Snapshot()
	if testing.Verbose() {
		for _, e := range events {
			t.Logf("%s %s → %d %s", e.Method, e.Path, e.Status, e.Note)
		}
	}
	// Ingest: list + 5 reports, documents identical in content to the fixtures.
	b := ingests[0].Batch
	if len(b.Documents) != 6 || b.Documents[0].Kind != "list" {
		t.Fatalf("first batch has %d documents", len(b.Documents))
	}
	var gotIDs []string
	for _, d := range b.Documents[1:] {
		gotIDs = append(gotIDs, d.ScanID)
		want, _ := os.ReadFile(filepath.Join("..", "scanner", "testdata", "report-"+d.ScanID+".json"))
		var g, w any
		json.Unmarshal(d.Output, &g)
		json.Unmarshal(want, &w)
		if !reflect.DeepEqual(g, w) {
			t.Fatalf("%s report differs from the scanner output", d.ScanID)
		}
	}
	sort.Strings(gotIDs)
	if strings.Join(gotIDs, ",") != "261205-2028.1687211,261205-2028.1690581,261205-2029.1694636,261205-2034.1737497,261205-2034.1742591" {
		t.Fatalf("reports %v", gotIDs)
	}
	hb := hbs[0]
	if hb.Policy.Mode != "monitor" || !hb.Scanner.Available || *hb.Scanner.Version != "2.0.1" || hb.ScanTargets.Items == nil || hb.Agent.Version == "" {
		t.Fatalf("heartbeat %+v", hb)
	}
	code := func(id string) []string {
		var out []string
		for _, raw := range results[id] {
			var r struct {
				Status string `json:"status"`
				Error  struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			json.Unmarshal(raw, &r)
			out = append(out, r.Status+"/"+r.Error.Code)
		}
		return out
	}
	want := map[string]string{
		"01JF9A2C4E6G8J0K2M4P6R8T0A": "rejected/policy_denied",
		"01JF9A2C4E6G8J0K2M4P6R8T0B": "running/,succeeded/,succeeded/",
		"01JF9A2C4E6G8J0K2M4P6R8T0C": "rejected/bad_signature",
		"01JF9A2C4E6G8J0K2M4P6R8T0D": "rejected/wrong_agent",
	}
	for id, w := range want {
		if got := strings.Join(code(id), ","); got != w {
			t.Errorf("%s: %s, want %s", id, got, w)
		}
	}
	if r := results["01JF9A2C4E6G8J0K2M4P6R8T0B"]; len(r) == 3 && string(r[1]) != string(r[2]) {
		t.Error("stored result was not resent verbatim on redelivery")
	}

	// Second run: an unchanged list and already delivered reports are not resent.
	runCtx, cancel = context.WithCancel(ctx)
	go func() { done <- a.Run(runCtx) }()
	waitFor(t, "second heartbeat", func() bool { _, _, hb, _ := mock.Snapshot(); return len(hb) >= 2 })
	time.Sleep(300 * time.Millisecond)
	cancel()
	<-done
	if _, ing, _, _ := mock.Snapshot(); len(ing) != 1 {
		t.Fatalf("%d batches after restart (want 1)", len(ing))
	}

	// --- removal from the panel: agent_revoked → ErrRevoked + revoked file; the next run stops immediately ---
	mock.Revoke(agentID)
	go func() { done <- a.Run(ctx) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrRevoked) {
			t.Fatalf("revoked: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("agent did not stop after agent_revoked")
	}
	if _, err := os.Stat(paths.RevokedFile()); err != nil {
		t.Fatal("revoked file was not written")
	}
	if err := a.Run(ctx); !errors.Is(err, ErrRevoked) {
		t.Fatalf("Run with revoked file: %v", err)
	}

	// --- uninstall: deregister (error is swallowed for a revoked identity), agent files removed, scanner engine stays ---
	if err := Uninstall(ctx, paths, UninstallOptions{RootCAs: rootCAs}, log); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{paths.KeyFile(), paths.AgentFile(), paths.StateDir} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s was not removed", p)
		}
	}
	if !engine.Available() {
		t.Fatal("uninstall must not touch the scanner engine")
	}
}

func TestUninstallSendsDeregister(t *testing.T) {
	mock := mockapi.New(token)
	srv := httptest.NewTLSServer(mock)
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())
	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	_, cfg, err := Enroll(context.Background(), paths, EnrollOptions{Token: token, APIURL: srv.URL + "/agent/v1", RootCAs: rootCAs}, hostinfo.Probe{}, scanner.Engine{Dir: filepath.Join(dir, "missing")}, log)
	if err != nil {
		t.Fatal(err)
	}
	if mock.Enrolls[0].Scanner.Available {
		t.Fatal("scanner.available must be false when the engine is missing")
	}
	if err := Uninstall(context.Background(), paths, UninstallOptions{RootCAs: rootCAs}, log); err != nil {
		t.Fatal(err)
	}
	ev, _, _, _ := mock.Snapshot()
	last := ev[len(ev)-1]
	if last.Path != "/agent/v1/deregister" || last.Status != 200 {
		t.Fatalf("last request %+v", last)
	}
	mock.Revoke(cfg.AgentID)
}
