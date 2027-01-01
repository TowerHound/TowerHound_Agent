package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/command"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/engine"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
)

// SystemdDropIn gives the agent's systemd unit (ProtectSystem=full) write access to the engine directory, which
// is only known after `scanner ensure`. It is written on systemd hosts (when /etc/systemd/system exists).
var SystemdDropIn = "/etc/systemd/system/towerhound-agent.service.d/10-scanner-engine.conf"

// systemdRunning is present while systemd is the init system (tests point it elsewhere).
var systemdRunning = "/run/systemd/system"

// DefaultQuarantineBackupDir receives a copy of a non-empty quarantine when uninstall removes the scanner engine.
const DefaultQuarantineBackupDir = "/var/backups/towerhound"

// QuarantineBackupDir is DefaultQuarantineBackupDir, or ~/.towerhound-backups in user mode (outside ~/.towerhound,
// which uninstall removes).
func QuarantineBackupDir() string {
	if config.UserMode() {
		return filepath.Join(config.HomeDir(), ".towerhound-backups")
	}
	return DefaultQuarantineBackupDir
}

// UserScannerDir is where user mode installs the scanner engine (~/.towerhound/scanner).
func UserScannerDir() string { return filepath.Join(config.UserBaseDir(), "scanner") }

// engineOptions fills in the defaults that depend on the install mode.
func engineOptions(paths config.Paths, o engine.Options) engine.Options {
	if o.WorkDir == "" {
		o.WorkDir = paths.StateDir
	}
	if o.Prefix == "" && config.UserMode() {
		o.Prefix = UserScannerDir()
	}
	return o
}

// ScannerMeta is /var/lib/towerhound/scanner.json: what the agent knows about the engine it manages.
type ScannerMeta struct {
	InstalledByTowerHound bool   `json:"installed_by_towerhound"` // the engine was absent and the agent installed it
	Version               string `json:"version,omitempty"`
	BundleSHA256          string `json:"bundle_sha256,omitempty"`
	EnsuredAt             int64  `json:"ensured_at,omitempty"`
	RealtimeSettings      bool   `json:"realtime_settings,omitempty"` // engine.RealtimeSettings were written
	OwnerSettings         bool   `json:"owner_settings,omitempty"`    // engine.OwnerSettings were written
}

func readScannerMeta(paths config.Paths) ScannerMeta {
	var m ScannerMeta
	if b, err := os.ReadFile(paths.ScannerMetaFile()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

// scannerInstalledByAgent reports whether the agent installed the scanner engine: scanner.json says so or, in user mode,
// the engine directory does. scanner.json misses it when the first setup installed the engine but failed afterwards. What
// the directory says is recorded, so that an uninstall that stops halfway can be repeated.
func scannerInstalledByAgent(paths config.Paths, o engine.Options, log *slog.Logger) bool {
	meta := readScannerMeta(paths)
	if meta.InstalledByTowerHound {
		return true
	}
	o = engineOptions(paths, o)
	if o.Prefix == "" || !engine.InstalledByBundle(o.Prefix) {
		return false
	}
	meta.InstalledByTowerHound = true
	if err := writeScannerMeta(paths, meta); err != nil {
		log.Warn("cannot update the scanner engine record", "file", paths.ScannerMetaFile(), "err", err)
	}
	return true
}

func writeScannerMeta(paths config.Paths, m ScannerMeta) error {
	b, _ := json.MarshalIndent(m, "", "  ")
	return fsutil.WriteFileAtomic(paths.ScannerMetaFile(), append(b, '\n'), 0o600)
}

// EnsureScanner installs, upgrades and configures the scanner engine from the bundle (engine.Ensure), records the
// result in scanner.json, points agent.toml scanner_dir/scanner_bin at the engine and checks that the agent can read
// the engine's report list.
func EnsureScanner(ctx context.Context, paths config.Paths, o engine.Options, noUpgrade bool, log *slog.Logger) (*engine.EnsureResult, error) {
	if err := paths.EnsureDirs(); err != nil {
		return nil, err
	}
	o = engineOptions(paths, o)
	res, err := engine.Ensure(ctx, o, noUpgrade, engine.DefaultSettings)
	if err != nil {
		return res, err
	}

	meta := readScannerMeta(paths)
	meta.InstalledByTowerHound = meta.InstalledByTowerHound || res.InstalledByBundle
	meta.Version = res.Version
	meta.BundleSHA256 = o.ExpectedSHA256
	if meta.BundleSHA256 == "" {
		meta.BundleSHA256 = engine.Pinned().SHA256
	}
	meta.EnsuredAt = time.Now().Unix()
	meta.OwnerSettings = true
	if err := writeScannerMeta(paths, meta); err != nil {
		return res, err
	}

	cfg, err := config.LoadAgent(paths.AgentFile())
	if err != nil {
		return res, err
	}
	if cfg.ScannerDir != res.EngineDir || cfg.ScannerBin != res.EngineBin {
		cfg.ScannerDir, cfg.ScannerBin = res.EngineDir, res.EngineBin
		if err := cfg.Save(paths.AgentFile()); err != nil {
			return res, err
		}
		log.Info("agent.toml updated with the scanner engine location")
	}

	if !config.UserMode() {
		if err := writeDropIn(res.EngineDir, log); err != nil {
			return res, err
		}
	}

	m := scanner.Engine{Dir: cfg.ScannerDir, BinPath: cfg.ScannerBin}
	if !m.Available() {
		return res, errors.New("scanner engine is installed but its entry point is not executable")
	}
	if _, err := ignoreEngineDir(m, o.Bundle); err != nil {
		log.Warn("could not exclude the scanner engine directory from scans", "file", m.IgnoreListFile(), "err", err)
	}
	if _, err := skipServerFiles(m, policy.Load(paths.PolicyFile())); err != nil {
		log.Warn("could not exclude logs and system files next to the sites from scans", "file", m.IgnoreListFile(), "err", err)
	}
	if _, err := setUpDailyJob(m); err != nil {
		log.Warn("could not set up the daily job of the scanner engine; it deletes old files from the quarantine", "err", err)
	}
	if _, err := scanner.ReadList(ctx, m); err != nil {
		return res, fmt.Errorf("scanner engine is installed but its report list is unreadable: %w", err)
	}
	return res, nil
}

const (
	refreshBusyRetry   = 10 * time.Minute // a scan was running
	refreshFailedRetry = time.Hour
	refreshWithin      = 10 * time.Minute
)

// refreshScanner brings the scanner engine up to the bundle in this binary. A self-update replaces only the agent, and
// `scanner ensure` runs with the installer, so without this a server that updates itself would keep the engine files of
// the bundle it was installed with. It runs once per bundle, after the first heartbeat (an update that fails is rolled
// back before that), and between commands, so that no scan from the panel starts meanwhile. It installs no missing engine.
// Of the settings it writes only engine.OwnerSettings, once, for an engine set up by an agent that did not know them.
func (a *Agent) refreshScanner(ctx context.Context) {
	if a.refreshDone || time.Now().Before(a.refreshAt) {
		return
	}
	o := a.EngineBundle
	if o.Bundle == nil && !engine.Embedded() {
		a.refreshDone = true
		return
	}
	var contact int64
	a.state.View(func(s state.State) { contact = s.LastHeartbeatAt })
	if contact < a.startedAt.Unix() {
		return
	}
	a.engineMu.Lock()
	defer a.engineMu.Unlock()
	want := o.ExpectedSHA256
	if want == "" {
		want = engine.Pinned().SHA256
	}
	meta := readScannerMeta(a.Paths)
	if meta.EnsuredAt == 0 || meta.BundleSHA256 == want && meta.OwnerSettings {
		a.refreshDone = true // not set up by the agent, or up to date
		return
	}
	out, err := os.OpenFile(a.Paths.ScannerSetupLog(), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err == nil {
		defer out.Close()
		o.Stderr = out
	}
	o = engineOptions(a.Paths, o)
	o.Refresh, o.Timeout = true, refreshWithin
	var settings []string
	if !meta.OwnerSettings {
		// Not before the files of the server are left out: the logs next to the sites quote attacks.
		if err := a.skipServerFiles(policy.Load(a.Paths.PolicyFile())); err != nil {
			a.refreshAt = time.Now().Add(refreshFailedRetry)
			a.Log.Warn("files of root are not scanned yet", "retry_in", refreshFailedRetry)
			return
		}
		settings = engine.OwnerSettings
	}
	res, err := engine.Ensure(ctx, o, true, settings)
	switch {
	case ctx.Err() != nil:
		return
	case errors.Is(err, engine.ErrUpgradeRequired):
		a.refreshDone = true
		a.Log.Warn("the scanner engine is too old for this agent; run `towerhound-agent scanner ensure`", "err", err)
		return
	case err != nil:
		a.refreshAt = time.Now().Add(refreshFailedRetry)
		a.Log.Warn("could not bring the scanner engine up to date", "err", err, "log", a.Paths.ScannerSetupLog(), "retry_in", refreshFailedRetry)
		return
	case res.Action == engine.ActionBusy:
		a.refreshAt = time.Now().Add(refreshBusyRetry)
		a.Log.Info("the scanner engine is in use; it is brought up to date later", "retry_in", refreshBusyRetry)
		return
	case res.Action == engine.ActionAbsent:
		a.refreshDone = true
		return
	}
	a.refreshDone = true
	meta.Version, meta.BundleSHA256, meta.EnsuredAt, meta.OwnerSettings = res.Version, want, time.Now().Unix(), true
	if err := writeScannerMeta(a.Paths, meta); err != nil {
		a.Log.Warn("cannot update the scanner engine record", "file", a.Paths.ScannerMetaFile(), "err", err)
	}
	a.Log.Info("scanner engine checked against this agent's bundle", "action", res.Action)
	if settings != nil {
		a.Log.Info("scans cover files of root in the sites from now on")
	}
	if w := ScanFixWarning(res); w != "" {
		a.Log.Warn(w)
	}
}

// ScanFixWarning says that scans of the engine can miss infected files because its program files were left as they are;
// empty if they are fine.
func ScanFixWarning(res *engine.EnsureResult) string {
	if res.ScanFix == engine.ScanFixUnknown {
		return "scans of this scanner engine can miss infected files; files that were locked or changed on this server were not corrected"
	}
	return ""
}

// ignoreEngineDir keeps the engine's own files out of its scans, and nothing else (scanner.Engine.IgnoreOwnDir). bundle is
// the embedded one if nil; a build without one leaves the lines the engine came with as they are.
func ignoreEngineDir(m scanner.Engine, bundle []byte) (bool, error) {
	shipped, err := engine.ShippedIgnores(bundle)
	if errors.Is(err, engine.ErrNoBundle) {
		err = nil
	}
	changed, ownErr := m.IgnoreOwnDir(shipped)
	return changed, errors.Join(ownErr, err)
}

// skipServerFiles keeps logs and copies of system programs next to the sites out of scans, see
// scanner.Engine.SkipServerFiles.
func skipServerFiles(m scanner.Engine, pol policy.Policy) (bool, error) {
	s := scanner.ServerFiles{Homes: hostinfo.NoHomes(), Extra: pol.ExtraScanRoots}
	if config.UserMode() {
		s.Home = config.HomeDir()
	}
	return m.SkipServerFiles(s)
}

// skipServerFiles brings the list up to date. It runs with every heartbeat: accounts come and go, and what an account
// puts in the place of a system directory must not stay hidden.
func (a *Agent) skipServerFiles(pol policy.Policy) error {
	a.skipMu.Lock()
	defer a.skipMu.Unlock()
	changed, err := skipServerFiles(a.Engine, pol)
	switch {
	case err != nil && !a.skipFailed:
		a.Log.Warn("could not exclude logs and system files next to the sites from scans", "file", a.Engine.IgnoreListFile(), "err", err)
	case changed:
		a.Log.Info("logs and system files next to the sites excluded from scans", "file", a.Engine.IgnoreListFile())
	}
	a.skipFailed = err != nil
	return err
}

// setUpDailyJob makes the engine's own daily job leave the quarantine alone and keeps its scan behind the sites. In user
// mode the job comes from the engine setup, which does both itself.
func setUpDailyJob(m scanner.Engine) (bool, error) {
	if config.UserMode() {
		return false, nil
	}
	return m.SetUpDailyJob()
}

const (
	scannerCareEvery = 6 * time.Hour
	scannerCareRetry = time.Hour
)

// scannerCareLoop keeps what the panel can still need on the server: files in the quarantine and reports with detections
// that wait for a decision. It does not depend on the API.
func (a *Agent) scannerCareLoop(ctx context.Context) {
	for {
		wait := scannerCareEvery
		if !a.careForScanner(ctx) {
			wait = scannerCareRetry
		}
		if !sleep(ctx, wait, nil) {
			return
		}
	}
}

// careForScanner reports whether everything is as it should be.
func (a *Agent) careForScanner(ctx context.Context) bool {
	a.engineMu.Lock()
	defer a.engineMu.Unlock()
	if !a.Engine.Available() {
		return true
	}
	ok := true
	if changed, err := setUpDailyJob(a.Engine); err != nil {
		ok = false
		a.Log.Warn("could not set up the daily job of the scanner engine; it deletes old files from the quarantine", "err", err)
	} else if changed {
		a.Log.Info("the daily job of the scanner engine keeps quarantined files and scans with low priority")
	}
	x := &command.Executor{Engine: a.Engine, Runner: a.Runner}
	if n, err := x.KeepReports(ctx, time.Now()); err != nil && ctx.Err() == nil {
		ok = false
		a.Log.Warn("could not keep all scan reports that are still needed", "err", err)
	} else if n > 0 {
		a.Log.Info("scan reports with undecided detections kept", "reports", n)
	}
	if err := x.RemoveLeftCopies(time.Now()); err != nil {
		ok = false
		a.Log.Warn("could not remove old copies from the quarantine", "err", err)
	}
	return ok
}

// removeScanner removes the engine if the agent installed it. A non-empty quarantine is copied under backupDir first.
func removeScanner(ctx context.Context, paths config.Paths, o engine.Options, backupDir string, log *slog.Logger) error {
	o = engineOptions(paths, o)
	if backupDir == "" {
		backupDir = QuarantineBackupDir()
	}
	dest := filepath.Join(backupDir, "quarantine-"+time.Now().UTC().Format("20060102-150405"))
	res, err := engine.Remove(ctx, o, dest)
	if errors.Is(err, engine.ErrNoBundle) {
		return fmt.Errorf("%w (or run uninstall with --keep-scanner)", err)
	}
	if err != nil {
		return err
	}
	if res.QuarantineBackup != nil {
		log.Warn("the scanner quarantine was not empty; a copy was kept", "path", *res.QuarantineBackup)
	}
	log.Info("scanner engine removed", "result", res.Action)
	return nil
}

func writeDropIn(engineDir string, log *slog.Logger) error {
	dir := filepath.Dir(SystemdDropIn)
	if _, err := os.Stat(filepath.Dir(dir)); err != nil {
		return nil // not a systemd host
	}
	if strings.ContainsAny(engineDir, " \t\r\n\"'\\%$") {
		return errors.New("the scanner engine directory cannot be written into a systemd unit (unsupported characters in its path)")
	}
	body := "# Written by `towerhound-agent scanner ensure`: the scanner engine writes inside its own directory\n" +
		"# (sessions, reports, quarantine) while the unit runs with ProtectSystem=full.\n" +
		"[Service]\nReadWritePaths=-" + engineDir + "\n"
	if b, err := os.ReadFile(SystemdDropIn); err == nil && string(b) == body {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(SystemdDropIn, []byte(body), 0o644); err != nil {
		return err
	}
	log.Info("systemd drop-in written", "path", SystemdDropIn)
	daemonReload(log)
	return nil
}

// removeDropIn deletes the drop-in (and its directory if empty).
func removeDropIn(log *slog.Logger) {
	if err := os.Remove(SystemdDropIn); err != nil {
		return
	}
	_ = os.Remove(filepath.Dir(SystemdDropIn))
	daemonReload(log)
}

// daemonReload reloads systemd if it is running (best effort). A variable so tests can stub it.
var daemonReload = func(log *slog.Logger) {
	if _, err := os.Stat(systemdRunning); err != nil {
		return
	}
	for _, bin := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if _, err := os.Stat(bin); err == nil {
			if out, err := exec.Command(bin, "daemon-reload").CombinedOutput(); err != nil {
				log.Warn("systemctl daemon-reload failed", "err", err, "output", strings.TrimSpace(string(out)))
			}
			return
		}
	}
}
