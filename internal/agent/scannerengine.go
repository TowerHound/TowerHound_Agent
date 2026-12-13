package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/engine"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
)

// DefaultQuarantineBackupDir receives a copy of a non-empty quarantine when uninstall removes the scanner engine.
const DefaultQuarantineBackupDir = "/var/backups/towerhound"

// ScannerMeta is /var/lib/towerhound/scanner.json: what the agent knows about the engine it manages.
type ScannerMeta struct {
	InstalledByTowerHound bool   `json:"installed_by_towerhound"` // the engine was absent and the agent installed it
	Version               string `json:"version,omitempty"`
	BundleSHA256          string `json:"bundle_sha256,omitempty"`
	EnsuredAt             int64  `json:"ensured_at,omitempty"`
}

func readScannerMeta(paths config.Paths) ScannerMeta {
	var m ScannerMeta
	if b, err := os.ReadFile(paths.ScannerMetaFile()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

// EnsureScanner installs, upgrades and configures the scanner engine from the bundle (engine.Ensure), records the
// result in scanner.json, points agent.toml scanner_dir/scanner_bin at the engine and checks that the agent can read
// the engine's report list.
func EnsureScanner(ctx context.Context, paths config.Paths, o engine.Options, noUpgrade bool, log *slog.Logger) (*engine.EnsureResult, error) {
	if err := paths.EnsureDirs(); err != nil {
		return nil, err
	}
	if o.WorkDir == "" {
		o.WorkDir = paths.StateDir
	}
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
	b, _ := json.MarshalIndent(meta, "", "  ")
	if err := fsutil.WriteFileAtomic(paths.ScannerMetaFile(), append(b, '\n'), 0o600); err != nil {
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
		log.Info("agent.toml updated", "scanner_dir", res.EngineDir, "scanner_bin", res.EngineBin)
	}

	m := scanner.Engine{Dir: cfg.ScannerDir, BinPath: cfg.ScannerBin}
	if !m.Available() {
		return res, fmt.Errorf("scanner engine entry point is not executable: %s", m.Bin())
	}
	if _, err := scanner.ReadList(ctx, m); err != nil {
		return res, fmt.Errorf("scanner engine is installed but its report list is unreadable: %w", err)
	}
	return res, nil
}

// removeScanner removes the engine if the agent installed it. A non-empty quarantine is copied under backupDir first.
func removeScanner(ctx context.Context, paths config.Paths, o engine.Options, backupDir string, log *slog.Logger) error {
	if o.WorkDir == "" {
		o.WorkDir = paths.StateDir
	}
	if backupDir == "" {
		backupDir = DefaultQuarantineBackupDir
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
