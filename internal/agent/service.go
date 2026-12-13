package agent

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	towerhoundagent "github.com/TowerHound/TowerHound_Agent"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/update"
)

// SystemdUnitFile is where `service install` writes the unit.
var SystemdUnitFile = "/etc/systemd/system/towerhound-agent.service"

// ErrNoSystemd means the host does not run systemd.
var ErrNoSystemd = errors.New("systemd is not running on this host; the agent needs it to run as a service")

// InstallService writes the embedded systemd unit and reloads systemd. It does not enable or start the service.
// Returns true if the unit changed.
func InstallService(log *slog.Logger) (bool, error) {
	if _, err := os.Stat(systemdRunning); err != nil {
		return false, ErrNoSystemd
	}
	if b, err := os.ReadFile(SystemdUnitFile); err == nil && bytes.Equal(b, towerhoundagent.SystemdUnit) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(SystemdUnitFile), 0o755); err != nil {
		return false, err
	}
	if err := fsutil.WriteFileAtomic(SystemdUnitFile, towerhoundagent.SystemdUnit, 0o644); err != nil {
		return false, err
	}
	log.Info("systemd unit written", "path", SystemdUnitFile)
	daemonReload(log)
	return true, nil
}

// RemoveProgram removes what the installer put on the machine: the unit, its drop-ins and the binaries at
// update.DefaultBinPath (current, .prev, .new). The running binary can delete itself on Linux.
func RemoveProgram(log *slog.Logger) {
	stopService(log)
	stopGuards(log)
	removed := false
	for _, p := range []string{SystemdUnitFile, SystemdDropIn} {
		if err := os.Remove(p); err == nil {
			removed = true
		}
	}
	_ = os.Remove(filepath.Dir(SystemdDropIn))
	if removed {
		daemonReload(log)
	}
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	if exe != update.DefaultBinPath {
		log.Info("binary left in place (not the installed copy)", "path", exe)
		return
	}
	for _, p := range []string{update.DefaultBinPath + ".new", update.DefaultBinPath + ".prev", update.DefaultBinPath} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Warn("cannot remove binary", "path", p, "err", err)
		}
	}
	log.Info("agent binary and systemd unit removed")
}

// stopGuards stops pending update guards (transient units) so none fires after uninstall.
func stopGuards(log *slog.Logger) {
	ctl := ""
	for _, bin := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if _, err := os.Stat(bin); err == nil {
			ctl = bin
			break
		}
	}
	if ctl == "" {
		return
	}
	out, err := exec.Command(ctl, "list-units", "--all", "--plain", "--no-legend", "towerhound-agent-update-guard-*").Output()
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			_ = exec.Command(ctl, "stop", f[0]).Run()
			log.Info("update guard stopped", "unit", f[0])
		}
	}
}
