package agent

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	towerhoundagent "github.com/TowerHound/TowerHound_Agent"
)

func TestInstallService(t *testing.T) {
	dir := t.TempDir()
	oldUnit, oldRunning, oldReload := SystemdUnitFile, systemdRunning, daemonReload
	t.Cleanup(func() { SystemdUnitFile, systemdRunning, daemonReload = oldUnit, oldRunning, oldReload })
	reloads := 0
	daemonReload = func(*slog.Logger) { reloads++ }
	SystemdUnitFile = filepath.Join(dir, "etc", "systemd", "system", "towerhound-agent.service")
	systemdRunning = filepath.Join(dir, "run-systemd-system")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	if _, err := InstallService(log); err != ErrNoSystemd {
		t.Fatalf("without systemd: %v", err)
	}
	os.MkdirAll(systemdRunning, 0o755)
	if changed, err := InstallService(log); err != nil || !changed || reloads != 1 {
		t.Fatalf("first install: changed=%v err=%v reloads=%d", changed, err, reloads)
	}
	b, _ := os.ReadFile(SystemdUnitFile)
	if !bytes.Equal(b, towerhoundagent.SystemdUnit) {
		t.Fatal("unit differs from the embedded copy")
	}
	for _, want := range []string{"ExecStart=/usr/local/bin/towerhound-agent run", "RestartPreventExitStatus=78", "Restart=always", "MemoryMax=1G",
		"ReadWritePaths=/var/lib/towerhound /etc/towerhound /usr/local/bin"} {
		if !strings.Contains(string(b), want+"\n") {
			t.Errorf("unit lacks %q", want)
		}
	}
	if changed, err := InstallService(log); err != nil || changed || reloads != 1 {
		t.Fatalf("second install must be a no-op: changed=%v err=%v reloads=%d", changed, err, reloads)
	}
}
