package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
	"github.com/TowerHound/TowerHound_Agent/internal/command"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/ips"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
)

func ipsArgs(mode string) string {
	blocking := ""
	if mode == ips.ModeBlock {
		blocking = `,"blocking":{"since":1798000000,"max_new":50,"new_window":600,"max_total":1000,"login_max_new_per_site":10,"login_max_new":50,"login_max_total":500,"api_timeout":300}`
	}
	return `{"version":"` + strings.Repeat("e", 64) + `","mode":"` + mode + `","scoring":{"window":600,"threshold":100,"min_requests":3,
"login_attempts":20,"points_high":40,"points_medium":25,"points_low":10},"durations":[3600,86400,604800],
"exempt":{"panel":["203.0.113.9"],"server":[],"bots":[],"allow":[]}` + blocking + `}`
}

// TestAttackScoring: the scoring runs only with a policy, traffic in the plan and no local restriction; its decisions
// reach the heartbeat, and switching it off forgets them.
func TestAttackScoring(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	logPath := filepath.Join(root, "var/www/vhosts/system/site.example/logs/proxy_access_ssl_log")
	os.MkdirAll(filepath.Dir(logPath), 0o755)
	appendLog(t, logPath, `198.51.100.1 - - [15/Dec/2026:09:00:00 +0000] "GET /old HTTP/1.1" 200 1 "-" "-"`)
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	os.MkdirAll(paths.StateDir, 0o700)
	newAgent := func() *Agent {
		a := &Agent{Paths: paths, Config: &config.Agent{AgentID: "A1"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			AccessLogs: &accesslog.Discoverer{Root: root, NginxDump: func(context.Context) ([]byte, error) { return []byte(pleskSite("")), nil },
				SystemOwned: func(string) bool { return true }}}
		a.ipsAllowed.Store(true)
		a.metricsPlan.Store(trafficPlan(t, true))
		a.loadIPSPolicy()
		return a
	}
	ctx := context.Background()
	attack := func(a *Agent) {
		var lines []string
		stamp := time.Now().UTC().Format("02/Jan/2006:15:04:05 +0000")
		for i := range 30 {
			for _, ip := range []string{"203.0.113.5", "203.0.113.9"} { // .9 is a panel user
				lines = append(lines, fmt.Sprintf(`%s - - [%s] "GET /../p%d?id=1%%27%%20or%%20%%271%%27=%%271 HTTP/1.1" 403 10 "-" "sqlmap/1.8"`, ip, stamp, i))
			}
		}
		appendLog(t, logPath, lines...)
		a.trafficTick(ctx)
	}

	a := newAgent()
	a.trafficTick(ctx)
	attack(a)
	if info, _ := a.ipsInfo(ctx); info.Mode != ips.ModeOff || len(info.Decisions) != 0 || info.PolicyVersion != nil {
		t.Fatalf("scoring without a policy: %+v", info)
	}
	a.ipsAllowed.Store(false)
	if info, _ := a.ipsInfo(ctx); info.DisabledBy != "policy" {
		t.Fatalf("policy.toml not reported before the first policy: %+v", info)
	}

	b, _ := json.Marshal(storedIPSPolicy{AgentID: "A1", Args: json.RawMessage(ipsArgs(ips.ModeObserve))})
	os.WriteFile(paths.IPSPolicyFile(), b, 0o600)
	a.stopTraffic(false)
	a = newAgent()
	a.trafficTick(ctx)
	attack(a)
	info, delivery := a.ipsInfo(ctx)
	if info.Mode != ips.ModeObserve || info.Active != 1 || len(info.Decisions) != 1 || info.Decisions[0].Address != "203.0.113.5" ||
		info.Decisions[0].Sites[0] != "site.example" {
		t.Fatalf("heartbeat block %+v", info)
	}
	raw, _ := json.Marshal(info)
	if strings.Contains(string(raw), "sqlmap/1.8") || strings.Contains(string(raw), "id=1") {
		t.Fatalf("raw request data in the heartbeat: %s", raw)
	}
	a.ips.Ack(delivery)
	if _, err := os.Stat(paths.IPSStateFile()); err != nil {
		t.Fatalf("state not saved: %v", err)
	}

	for name, off := range map[string]struct {
		set  func(a *Agent)
		want string
	}{
		"ips off in policy.toml": {func(a *Agent) { a.ipsAllowed.Store(false) }, "policy"},
		"traffic off in policy.toml": {func(a *Agent) {
			a.metricsPol.Store(&policy.Metrics{Enabled: true, TrafficSources: true})
		}, "traffic_policy"},
		"no addresses may be sent": {func(a *Agent) {
			a.metricsPol.Store(&policy.Metrics{Enabled: true, Traffic: true})
		}, "sources_policy"},
		"traffic not in the plan": {func(a *Agent) { a.metricsPlan.Store(trafficPlan(t, false)) }, "traffic_off"},
	} {
		a := newAgent()
		a.trafficTick(ctx)
		off.set(a)
		attack(a)
		if info, _ := a.ipsInfo(ctx); info.Mode != ips.ModeOff || info.DisabledBy != off.want || len(info.Decisions) != 0 || info.PolicyVersion == nil {
			t.Fatalf("%s: %+v", name, info)
		}
		if _, err := os.Stat(paths.IPSStateFile()); !os.IsNotExist(err) {
			t.Fatalf("%s: state kept: %v", name, err)
		}
		a.stopTraffic(false)
	}

	// A local switch stops the addresses at once, also before the traffic loop has seen it.
	late := newAgent()
	late.trafficTick(ctx)
	attack(late)
	if info, _ := late.ipsInfo(ctx); len(info.Decisions) != 1 {
		t.Fatalf("no decision to hold back: %+v", info)
	}
	late.ipsAllowed.Store(false)
	if info, d := late.ipsInfo(ctx); len(info.Decisions) != 0 || info.Decisions == nil || len(d.Decisions) != 0 {
		t.Fatalf("addresses sent after the local switch: %+v", info)
	}
	late.stopTraffic(false)

	// Another account's policy does not apply.
	other := newAgent()
	other.Config = &config.Agent{AgentID: "A2"}
	other.ipsPolicy.Store(nil)
	other.loadIPSPolicy()
	if other.ipsPolicy.Load() != nil {
		t.Fatal("the policy of another agent id was used")
	}
}

func TestAttackScoringCommand(t *testing.T) {
	check := func(toml, mode string) *command.Rejection {
		pol := policy.Load("/nonexistent")
		if toml != "" {
			var err error
			if pol, err = policy.Parse([]byte(toml)); err != nil {
				t.Fatal(err)
			}
		}
		_, rj := command.Checker{Policy: pol}.Check(&command.Payload{Action: policy.IPSPolicy, Args: json.RawMessage(ipsArgs(mode))})
		return rj
	}
	for _, c := range []struct{ toml, mode, code string }{
		{"", "observe", ""},
		{`mode = "monitor"`, "observe", ""},
		{`allow = ["scan_all"]`, "observe", ""},
		{"[ips]\nenabled = false", "observe", command.CodePolicyDenied},
		{"[ips]\nenabled = false", "off", ""},
		{"", "block", ""},
		{"", "purge", command.CodeInvalidArgs},
		{"[ips]\nenabled = false", "block", command.CodePolicyDenied},
		// Blocking changes the firewall: whoever forbids that on the server forbids this too.
		{`mode = "monitor"`, "block", command.CodePolicyDenied},
		{`allow = ["scan_all"]`, "block", command.CodePolicyDenied},
		{"[firewall]\nenabled = false", "block", command.CodePolicyDenied},
	} {
		rj := check(c.toml, c.mode)
		if (rj == nil) != (c.code == "") || rj != nil && rj.Code != c.code {
			t.Errorf("%q %s: %v, want %q", c.toml, c.mode, rj, c.code)
		}
	}
	if policy.Load(t.TempDir()).IPSEnabled { // unreadable file: fail safe
		t.Error("scoring stays on with an unreadable policy.toml")
	}
}
