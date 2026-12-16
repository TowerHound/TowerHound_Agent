package agent

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/metrics"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
)

func trafficPlan(t *testing.T, on bool) *metrics.Schedule {
	t.Helper()
	def := ""
	if on {
		def = `,"traffic":60`
	}
	p, err := metrics.ParsePlan([]byte(`{"sha256":"` + strings.Repeat("d", 64) + `","send_interval":300,"defaults":{"system":60` + def + `},"items":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	return p.Schedule()
}

func appendLog(t *testing.T, p string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, l := range lines {
		fmt.Fprintln(f, l)
	}
}

// TestTrafficReader: the plan switches the reader on, the summary leaves without addresses when policy.toml says
// sources = false, and switching traffic off drops the stored positions.
func TestTrafficReader(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	logPath := filepath.Join(root, "var/www/vhosts/system/site.example/logs/proxy_access_ssl_log")
	os.MkdirAll(filepath.Dir(logPath), 0o755)
	appendLog(t, logPath, `198.51.100.1 - - [15/Dec/2026:09:00:00 +0000] "GET /old HTTP/1.1" 200 1 "-" "-"`)

	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	os.MkdirAll(paths.StateDir, 0o700)
	a := &Agent{Paths: paths, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AccessLogs: &accesslog.Discoverer{Root: root, NginxDump: func(context.Context) ([]byte, error) { return nil, nil }}}
	ctx := context.Background()

	a.metricsPlan.Store(trafficPlan(t, false))
	a.trafficTick(ctx)
	if a.traffic != nil {
		t.Fatal("logs read without traffic in the plan")
	}

	a.metricsPlan.Store(trafficPlan(t, true))
	a.trafficTick(ctx) // discovers and starts at the end
	var lines []string
	for i := range 25 {
		lines = append(lines, fmt.Sprintf(`203.0.113.%d - - [15/Dec/2026:10:00:%02d +0000] "GET /?id=1%%27%%20or%%20%%271%%27=%%271 HTTP/1.1" 403 10 "-" "sqlmap/1.8"`, i%3, i))
	}
	appendLog(t, logPath, lines...)
	a.trafficTick(ctx)

	tr := a.trafficSummary(60)
	if tr == nil || len(tr.Sites) != 1 || tr.Sites[0].Requests != 25 || len(tr.Sites[0].Attackers) != 3 {
		t.Fatalf("summary %+v", tr)
	}
	if logs := a.trafficLogs(); len(logs) != 1 || logs[0].State != "ok" {
		t.Fatalf("inventory %+v", logs)
	}

	pol := policy.Metrics{Enabled: true, Services: true, Ports: true, Traffic: true, TrafficSources: false}
	a.metricsPol.Store(&pol)
	appendLog(t, logPath, lines[0])
	a.trafficTick(ctx)
	tr = a.trafficSummary(60)
	if s := tr.Sites[0]; len(s.TopSources) != 0 || len(s.Attackers) != 0 || len(s.Attacks) == 0 {
		t.Fatalf("sources = false: %+v", s)
	}

	a.metricsPlan.Store(trafficPlan(t, false))
	a.trafficTick(ctx)
	if a.traffic != nil {
		t.Fatal("reader still running after traffic was switched off")
	}
	if _, err := os.Stat(paths.TrafficStateFile()); !os.IsNotExist(err) {
		t.Fatalf("positions kept after switching off: %v", err)
	}
}
