package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/engine"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
	"github.com/TowerHound/TowerHound_Agent/internal/mockapi"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
)

// fakeSystemd points the drop-in at a temporary /etc/systemd/system and disables daemon-reload.
func fakeSystemd(t *testing.T, dir string) {
	t.Helper()
	oldDropIn, oldRunning := SystemdDropIn, systemdRunning
	t.Cleanup(func() { SystemdDropIn, systemdRunning = oldDropIn, oldRunning })
	os.MkdirAll(filepath.Join(dir, "systemd", "system"), 0o755)
	SystemdDropIn = filepath.Join(dir, "systemd", "system", "towerhound-agent.service.d", "10-scanner-engine.conf")
	systemdRunning = filepath.Join(dir, "no-systemd")
}

// testBundle builds a bundle whose setup "installs" the fake engine in engineDir and removes it again.
func testBundle(t *testing.T, engineDir string) engine.Options {
	t.Helper()
	setup := fmt.Sprintf(`#!/bin/sh
dir=%q
case "$1" in
ensure)
	if [ -f "$dir/.installed" ]; then a=unchanged; by=false; p='"2.0.1"'; else a=installed; by=true; p=null; touch "$dir/.installed"; fi
	echo "{\"action\":\"$a\",\"version\":\"2.0.1\",\"previous_version\":$p,\"installed_by_bundle\":$by,\"engine_dir\":\"$dir\",\"engine_bin\":\"$dir/scanner\",\"settings_changed\":{}}"
	;;
remove)
	[ "$2" = "--quarantine-backup" ] || exit 2
	echo "$3" > "$dir/../removed"
	rm -rf "$dir"
	echo '{"action":"removed","quarantine_backup":null}'
	;;
esac
`, engineDir)
	return scriptBundle(t, setup)
}

// scriptBundle builds a bundle with the given setup script.
func scriptBundle(t *testing.T, setup string) engine.Options {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "setup", Mode: 0o755, Size: int64(len(setup)), Typeflag: tar.TypeReg})
	tw.Write([]byte(setup))
	tw.Close()
	gz.Close()
	sum := sha256.Sum256(buf.Bytes())
	return engine.Options{Bundle: buf.Bytes(), ExpectedSHA256: hex.EncodeToString(sum[:])}
}

func TestEnsureScannerAndUninstallPurge(t *testing.T) {
	mock := mockapi.New(token)
	srv := httptest.NewTLSServer(mock)
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())
	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	engineDir := filepath.Join(dir, "engine")
	fakeEngine(t, engineDir)
	fakeSystemd(t, dir)
	o := testBundle(t, engineDir)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	res, err := EnsureScanner(ctx, paths, o, false, log)
	if err != nil || res.Action != "installed" {
		t.Fatalf("ensure: %+v %v", res, err)
	}
	cfg, _ := config.LoadAgent(paths.AgentFile())
	if cfg.ScannerDir != engineDir || cfg.ScannerBin != engineDir+"/scanner" {
		t.Fatalf("agent.toml scanner_dir=%q scanner_bin=%q", cfg.ScannerDir, cfg.ScannerBin)
	}
	if m := readScannerMeta(paths); !m.InstalledByTowerHound || m.Version != "2.0.1" || m.BundleSHA256 != o.ExpectedSHA256 {
		t.Fatalf("scanner.json %+v", m)
	}
	if b, _ := os.ReadFile(SystemdDropIn); !strings.Contains(string(b), "[Service]\nReadWritePaths=-"+engineDir+"\n") {
		t.Fatalf("systemd drop-in %q", b)
	}
	// A later ensure reports "unchanged" but must not forget that the agent installed the engine.
	if res, err = EnsureScanner(ctx, paths, o, false, log); err != nil || res.Action != "unchanged" || !readScannerMeta(paths).InstalledByTowerHound {
		t.Fatalf("second ensure: %+v %v", res, err)
	}

	_, _, err = Enroll(ctx, paths, EnrollOptions{Token: token, APIURL: srv.URL + "/agent/v1", RootCAs: rootCAs}, hostinfo.Probe{}, scanner.Engine{}, log)
	if err != nil {
		t.Fatal(err)
	}
	if e := mock.Enrolls[0].Scanner; !e.Available || !e.InstalledByTowerHound || e.Version == nil || *e.Version != "2.0.1" {
		t.Fatalf("enroll scanner block %+v", e)
	}

	// Without a bundle the engine cannot be removed: uninstall stops before deleting the agent files.
	if engine.Embedded() {
		t.Skip("binary embeds a real bundle")
	}
	err = Uninstall(ctx, paths, UninstallOptions{RootCAs: rootCAs}, log)
	if !errors.Is(err, engine.ErrNoBundle) || !strings.Contains(err.Error(), "--keep-scanner") {
		t.Fatalf("uninstall without bundle: %v", err)
	}
	if _, err := os.Stat(paths.ScannerMetaFile()); err != nil {
		t.Fatal("scanner.json must survive a failed engine removal")
	}

	backup := filepath.Join(dir, "backups")
	if err := Uninstall(ctx, paths, UninstallOptions{RootCAs: rootCAs, Engine: o, QuarantineBackupDir: backup}, log); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(engineDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("engine installed by the agent was not removed")
	}
	if _, err := os.Stat(filepath.Dir(SystemdDropIn)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("systemd drop-in was not removed")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "removed")); !strings.HasPrefix(string(b), backup+"/quarantine-") {
		t.Fatalf("quarantine backup path %q", b)
	}
	for _, p := range []string{paths.AgentFile(), paths.StateDir} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s was not removed", p)
		}
	}
	if len(mock.Deregisters) == 0 || !mock.Deregisters[len(mock.Deregisters)-1].PurgeScanner {
		t.Fatalf("deregister purge_scanner not set: %+v", mock.Deregisters)
	}
}

func TestUninstallKeepsPreexistingEngine(t *testing.T) {
	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	engineDir := filepath.Join(dir, "engine")
	fakeEngine(t, engineDir)
	fakeSystemd(t, dir)
	os.WriteFile(filepath.Join(engineDir, ".installed"), nil, 0o644) // already on the server
	o := testBundle(t, engineDir)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if res, err := EnsureScanner(context.Background(), paths, o, false, log); err != nil || res.InstalledByBundle {
		t.Fatalf("ensure: %+v %v", res, err)
	}
	if err := Uninstall(context.Background(), paths, UninstallOptions{Engine: o}, log); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(engineDir, "scanner")); err != nil {
		t.Fatal("a pre-existing engine must be left in place")
	}
}

// A first setup that installed the engine but failed afterwards leaves no record; the engine directory of a user install
// still says whose engine it is.
func TestUserInstallOwnershipWithoutRecord(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, found := range []bool{false, true} {
		dir := t.TempDir()
		paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
		if err := paths.EnsureDirs(); err != nil {
			t.Fatal(err)
		}
		o := engine.Options{Prefix: filepath.Join(dir, "scanner")}
		os.MkdirAll(o.Prefix, 0o700)
		os.WriteFile(filepath.Join(o.Prefix, ".towerhound-setup"), nil, 0o600)
		if found {
			os.WriteFile(filepath.Join(o.Prefix, ".towerhound-found"), nil, 0o600)
		}
		if got := scannerInstalledByAgent(paths, o, log); got == found {
			t.Fatalf("engine was there before: %v, installed by the agent: %v", found, got)
		}
		// Recorded, so that a repeated uninstall still knows after the directory is gone.
		if got := readScannerMeta(paths).InstalledByTowerHound; got == found {
			t.Fatalf("engine was there before: %v, recorded: %v", found, got)
		}
	}
}

func TestDropInRejectsUnsafeEngineDir(t *testing.T) {
	fakeSystemd(t, t.TempDir())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := writeDropIn("/opt/engine\nExecStartPre=/bin/evil", log); err == nil {
		t.Fatal("newline in the engine directory was accepted")
	}
	if err := writeDropIn("/opt/engine", log); err != nil {
		t.Fatal(err)
	}
}

// After a self-update the running agent brings the engine up to its own bundle, once, and not while the engine is in use.
func TestRefreshScanner(t *testing.T) {
	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	if err := paths.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	answer := filepath.Join(dir, "answer")
	calls := filepath.Join(dir, "calls")
	o := scriptBundle(t, fmt.Sprintf("#!/bin/sh\necho \"$*\" >>%q\necho progress >&2\ncat %q\n", calls, answer))
	says := func(s string) { os.WriteFile(answer, []byte(s+"\n"), 0o644) }
	called := func() []string {
		b, _ := os.ReadFile(calls)
		os.Remove(calls)
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	st, err := state.Open(paths.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	newAgent := func() *Agent {
		return &Agent{Paths: paths, EngineBundle: o, state: st, startedAt: time.Now(), Log: slog.New(slog.NewTextHandler(&logged, nil))}
	}
	// The recorded contact has whole seconds; an agent that starts in the next one has not had any yet.
	contact := func(a *Agent) *Agent {
		if err := st.Update(func(s *state.State) { s.LastHeartbeatAt = a.startedAt.Unix() }); err != nil {
			t.Fatal(err)
		}
		return a
	}
	ctx := context.Background()
	const result = `{"action":%q,"version":"2.0.1","previous_version":"2.0.1","installed_by_bundle":false,"engine_dir":"/e","engine_bin":"/e/bin","scan_fix":%q,"settings_changed":{}}`

	a := newAgent()
	writeScannerMeta(paths, ScannerMeta{InstalledByTowerHound: true, Version: "2.0.1", BundleSHA256: "old", EnsuredAt: 1, RealtimeSettings: true, OwnerSettings: true})
	says(fmt.Sprintf(result, "upgraded", engine.ScanFixApplied))
	a.refreshScanner(ctx)
	if c := called(); c[0] != "" {
		t.Fatalf("setup ran before the first heartbeat: %q", c)
	}
	contact(a)

	says(`{"action":"busy"}`)
	a.refreshScanner(ctx)
	if c := called(); len(c) != 1 || c[0] != "ensure --no-upgrade --refresh" {
		t.Fatalf("setup calls %q", c)
	}
	if m := readScannerMeta(paths); m.BundleSHA256 != "old" {
		t.Fatalf("a busy engine was recorded as up to date: %+v", m)
	}
	a.refreshScanner(ctx)
	if c := called(); c[0] != "" {
		t.Fatalf("tried again right away: %q", c)
	}

	says(fmt.Sprintf(result, "upgraded", engine.ScanFixApplied))
	a.refreshAt = time.Now()
	a.refreshScanner(ctx)
	if m := readScannerMeta(paths); m.BundleSHA256 != o.ExpectedSHA256 || !m.InstalledByTowerHound || !m.RealtimeSettings || m.EnsuredAt == 1 {
		t.Fatalf("scanner.json %+v", m)
	}
	if b, _ := os.ReadFile(paths.ScannerSetupLog()); string(b) != "progress\n" {
		t.Fatalf("setup log %q", b)
	}
	called()
	a.refreshScanner(ctx)
	contact(newAgent()).refreshScanner(ctx) // the next start with the same bundle
	if c := called(); c[0] != "" {
		t.Fatalf("setup ran again for the same bundle: %q", c)
	}

	// A failure is tried again later; an engine whose files were changed is left alone with a warning, once.
	writeScannerMeta(paths, ScannerMeta{Version: "2.0.1", BundleSHA256: "old", EnsuredAt: 1, OwnerSettings: true})
	a = contact(newAgent())
	says(`{"action":"nonsense"}`)
	a.refreshScanner(ctx)
	if a.refreshDone || !a.refreshAt.After(time.Now()) || readScannerMeta(paths).BundleSHA256 != "old" {
		t.Fatal("a failed run was not scheduled again")
	}
	called()
	says(fmt.Sprintf(result, "unchanged", engine.ScanFixUnknown))
	a.refreshAt = time.Time{}
	a.refreshScanner(ctx)
	if c := called(); c[0] != "ensure --no-upgrade --refresh" {
		t.Fatalf("setup calls %q", c)
	}
	if !strings.Contains(logged.String(), "changed on this server were not corrected") || readScannerMeta(paths).BundleSHA256 != o.ExpectedSHA256 {
		t.Fatalf("log %s", logged.String())
	}

	// Without a record the agent did not set the engine up; without an engine there is nothing to do.
	os.Remove(paths.ScannerMetaFile())
	contact(newAgent()).refreshScanner(ctx)
	if c := called(); c[0] != "" {
		t.Fatalf("setup ran without a record: %q", c)
	}
	writeScannerMeta(paths, ScannerMeta{BundleSHA256: "old", EnsuredAt: 1})
	says(`{"action":"absent"}`)
	a = contact(newAgent())
	a.refreshScanner(ctx)
	if !a.refreshDone || readScannerMeta(paths).BundleSHA256 != "old" {
		t.Fatal("missing engine")
	}
}

// An engine that an earlier agent set up gets the setting for files of root once, also if the bundle is the same, and not
// before the logs next to the sites are left out of its scans.
func TestRefreshScannerCoversFilesOfRoot(t *testing.T) {
	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	if err := paths.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	engineDir, calls := filepath.Join(dir, "engine"), filepath.Join(dir, "calls")
	fakeEngine(t, engineDir)
	list := filepath.Join(engineDir, "ignore_paths")
	// It records whether the list was there when it was called.
	o := scriptBundle(t, fmt.Sprintf(`#!/bin/sh
echo "$* $(grep -c TowerHound %q)" >>%q
echo '{"action":"unchanged","version":"2.0.1","previous_version":"2.0.1","installed_by_bundle":false,"engine_dir":"/e","engine_bin":"/e/bin","scan_fix":"present","settings_changed":{}}'
`, list, calls))
	st, err := state.Open(paths.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	run := func() (*Agent, string) {
		a := &Agent{Paths: paths, EngineBundle: o, Engine: scanner.Engine{Dir: engineDir}, state: st, startedAt: time.Now(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		if err := st.Update(func(s *state.State) { s.LastHeartbeatAt = a.startedAt.Unix() }); err != nil {
			t.Fatal(err)
		}
		os.Remove(calls)
		a.refreshScanner(context.Background())
		b, _ := os.ReadFile(calls)
		return a, strings.TrimSpace(string(b))
	}
	old := ScannerMeta{Version: "2.0.1", BundleSHA256: o.ExpectedSHA256, EnsuredAt: 1}

	// The list cannot be written: nothing changes, and it is tried again.
	writeScannerMeta(paths, old)
	os.MkdirAll(filepath.Join(list, "x"), 0o755)
	if a, call := run(); call != "" || a.refreshDone || !a.refreshAt.After(time.Now()) || readScannerMeta(paths).OwnerSettings {
		t.Fatalf("setup call %q without the list", call)
	}
	os.RemoveAll(list)

	a, call := run()
	if !strings.HasPrefix(call, "ensure --no-upgrade --refresh --set scan_ignore_root=0 ") || strings.HasSuffix(call, " 0") {
		t.Fatalf("setup call %q", call)
	}
	if !a.refreshDone || !readScannerMeta(paths).OwnerSettings {
		t.Fatal("not recorded")
	}
	if _, call := run(); call != "" {
		t.Fatalf("written again: %q", call)
	}
}
