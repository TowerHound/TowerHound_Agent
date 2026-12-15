package agent

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	towerhoundagent "github.com/TowerHound/TowerHound_Agent"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/supervise"
	"github.com/TowerHound/TowerHound_Agent/internal/update"
)

// UserSupervisor is the supervisor of a user-mode install with these paths.
func UserSupervisor(paths config.Paths, log *slog.Logger) supervise.Supervisor {
	return supervise.Supervisor{Bin: update.InstalledBinPath(), ConfigDir: paths.ConfigDir, StateDir: paths.StateDir, Log: log}
}

// ErrNoCrontab means user mode cannot run the agent as a service.
var ErrNoCrontab = errors.New("the crontab command is not available; without root the agent runs from the user's crontab")

// InstallUserService writes the user-mode crontab entry (supervise every minute). It does not start the agent.
// Returns true if the crontab changed.
func InstallUserService(ctx context.Context, paths config.Paths, log *slog.Logger) (bool, error) {
	c := supervise.Crontab{}
	if !c.Available() {
		return false, ErrNoCrontab
	}
	changed, err := UserSupervisor(paths, log).InstallCron(ctx, c)
	if changed && err == nil {
		log.Info("crontab entry written")
	}
	return changed, err
}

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
// update.InstalledBinPath (current, .prev, .new). The running binary can delete itself on Linux.
func RemoveProgram(ctx context.Context, paths config.Paths, log *slog.Logger) {
	stopService(ctx, paths, log)
	if config.UserMode() {
		removeBinaries(log)
		bin := update.InstalledBinPath()
		_ = os.Remove(filepath.Dir(bin))               // ~/.towerhound/bin, if empty
		_ = os.Remove(filepath.Dir(filepath.Dir(bin))) // ~/.towerhound, if empty
		return
	}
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
	if removeBinaries(log) {
		log.Info("agent binary and systemd unit removed")
	}
}

// removeBinaries deletes the installed binary and its .new/.prev copies if the running binary is the installed one.
func removeBinaries(log *slog.Logger) bool {
	bin := update.InstalledBinPath()
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	if want, err := filepath.EvalSymlinks(bin); err != nil || exe != want {
		log.Info("binary left in place (not the installed copy)", "path", exe)
		return false
	}
	for _, p := range []string{bin + ".new", bin + ".prev", bin} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Warn("cannot remove binary", "path", p, "err", err)
		}
	}
	return true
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
