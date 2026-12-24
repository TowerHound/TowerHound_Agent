package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/metrics"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/sshlog"
)

func sshPlan(t *testing.T, interval string) *metrics.Schedule {
	t.Helper()
	p, err := metrics.ParsePlan([]byte(`{"sha256":"` + strings.Repeat("d", 64) + `","send_interval":60,"defaults":{"system":60,"ssh":` + interval + `},"items":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	return p.Schedule()
}

// TestSSHLogins: failed logins are read only while the plan asks for them and policy.toml allows it, and nothing that
// was read before a switch went off is sent after it.
func TestSSHLogins(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "root/var/log/auth.log")
	os.MkdirAll(filepath.Dir(logPath), 0o755)
	appendLog(t, logPath, "")
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	os.MkdirAll(paths.StateDir, 0o700)
	a := &Agent{Paths: paths, Config: &config.Agent{AgentID: "A1"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		SSHHost: sshlog.Host{Root: filepath.Join(dir, "root"), Command: func(context.Context, string, ...string) (io.ReadCloser, error) {
			return nil, errors.New("no such program")
		}}}
	attempt := func() {
		appendLog(t, logPath, time.Now().Format(time.RFC3339)+" web1 sshd[5]: Failed password for invalid user bob from 203.0.113.5 port 40000 ssh2")
	}
	ctx := t.Context()

	a.metricsPlan.Store(sshPlan(t, "null"))
	a.sshTick(ctx)
	if a.ssh != nil || a.sshSection(60) != nil {
		t.Fatal("read although the plan does not ask for it")
	}
	a.metricsPlan.Store(sshPlan(t, "60"))
	a.sshTick(ctx)
	attempt()
	a.sshTick(ctx)
	s := a.sshSection(60)
	if s == nil || s.State != sshlog.StateOK || s.Attempts != 1 || s.TopSources[0].Address != "203.0.113.5" {
		t.Fatalf("%+v", s)
	}
	if b, _ := json.Marshal(s); strings.Contains(string(b), "bob") {
		t.Fatalf("user name sent: %s", b)
	}

	attempt()
	a.sshTick(ctx)
	a.metricsPol.Store(&policy.Metrics{Enabled: true})
	if s := a.sshSection(60); s.State != sshlog.StatePolicy || s.Attempts != 0 || len(s.TopSources) != 0 {
		t.Fatalf("policy.toml [ssh] enabled = false: %+v", s)
	}
	a.sshTick(ctx)
	if _, err := os.Stat(paths.SSHStateFile()); a.ssh != nil || !os.IsNotExist(err) {
		t.Fatalf("still reading after it was switched off: %v", err)
	}
	attempt()
	a.metricsPol.Store(&policy.Metrics{Enabled: true, SSH: true})
	a.sshTick(ctx)
	if s := a.sshSection(60); s.Attempts != 0 {
		t.Fatalf("logins from while it was off are sent: %+v", s)
	}
	a.stopSSH(false)
}
