package agent

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/command"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
	"github.com/TowerHound/TowerHound_Agent/internal/identity"
	"github.com/TowerHound/TowerHound_Agent/internal/mockapi"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/siteblock"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
)

const siteRules = "RewriteEngine On\nRewriteRule . /index.php [L]"

// siteAccount is a hosting account with one site and a web server that honours the block in its .htaccess.
type siteAccount struct {
	t     *testing.T
	probe hostinfo.Probe
	home  string
	file  string
	web   *httptest.Server
}

func newSiteAccount(t *testing.T) *siteAccount {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &siteAccount{t: t, home: filepath.Join(dir, "home"), probe: hostinfo.Probe{Root: filepath.Join(dir, "root")}}
	root := filepath.Join(s.home, "public_html")
	s.file = filepath.Join(root, ".htaccess")
	for path, content := range map[string]string{s.file: siteRules, filepath.Join(dir, "root/usr/local/cpanel/version"): "11.130.0.1\n"} {
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(content), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	s.web = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, f := range []string{s.file, filepath.Join(root, filepath.Dir(r.URL.Path), ".htaccess")} {
			b, _ := os.ReadFile(f)
			if token := r.Header.Get("X-TowerHound-Check"); token != "" && strings.Contains(string(b), "'"+token+"'") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
	}))
	t.Cleanup(s.web.Close)
	return s
}

func (s *siteAccount) manager(paths config.Paths) *siteblock.Manager {
	return &siteblock.Manager{Home: s.home, StateFile: paths.SiteBlocksFile(), UserAgent: "test", Settle: time.Millisecond,
		Sites: func(context.Context) ([]siteblock.Site, error) {
			return []siteblock.Site{{Domain: "a.example", Root: filepath.Dir(s.file)}}, nil
		},
		Endpoints: func(siteblock.Site) []siteblock.Endpoint {
			return []siteblock.Endpoint{{Addr: netip.MustParseAddrPort(s.web.Listener.Addr().String())}}
		}}
}

func (s *siteAccount) content() string {
	b, err := os.ReadFile(s.file)
	if err != nil {
		s.t.Fatal(err)
	}
	return string(b)
}

func siteBlocksArgs(version string, enabled bool, addresses ...string) map[string]any {
	return map[string]any{"version": strings.Repeat(version, 64), "enabled": enabled, "addresses": append([]string{}, addresses...)}
}

func TestSiteBlocksEndToEnd(t *testing.T) {
	mock := mockapi.New(token)
	srv := httptest.NewTLSServer(mock)
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())
	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	engine := fakeEngine(t, filepath.Join(dir, "scanner"))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	account := newSiteAccount(t)
	_, cfg, err := Enroll(context.Background(), paths, EnrollOptions{Token: token, APIURL: srv.URL + "/agent/v1", RootCAs: rootCAs}, account.probe, engine, log)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.Load(paths.KeyFile())
	if err != nil {
		t.Fatal(err)
	}
	var a *Agent
	start := func() (stop func() error) {
		a = &Agent{Paths: paths, Config: cfg, Engine: engine, Probe: account.probe, CommandKeys: testKeys(), Log: log, SiteBlocks: account.manager(paths)}
		if a.Client, err = NewClient(cfg, key, rootCAs, log); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx) }()
		return func() error { cancel(); return <-done }
	}
	n := 0
	send := func(args map[string]any) {
		n++
		now := time.Now().Unix()
		mock.QueueCommand(mockapi.SignCommand(mockapi.TestCommandSeed, "cmd-test-1", map[string]any{"v": 1, "id": fmt.Sprintf("01JF9A2C4E6G8J0K2M4P6R8T0%d", n),
			"agent_id": cfg.AgentID, "action": policy.SiteBlocks, "args": args, "issued_at": now, "expires_at": now + 900,
			"requested_by": map[string]any{"id": "01JD0P2R4T6V8X0Z2B4D6F8H0J", "name": "Jane Doe"}}))
		signal(a.wakePoll) // the agent is running: a heartbeat was seen
	}
	last := func() *api.SiteBlocksInfo {
		_, _, hbs, _ := mock.Snapshot()
		if len(hbs) == 0 {
			return nil
		}
		return hbs[len(hbs)-1].SiteBlocks
	}
	waitInfo := func(what, version string, ok func(*api.SiteBlocksInfo) bool) {
		t.Helper()
		waitFor(t, what, func() bool {
			i := last()
			return i != nil && i.Applied && i.PolicyVersion != nil && *i.PolicyVersion == strings.Repeat(version, 64) && ok(i)
		})
	}

	// Off by default: nothing is written.
	stop := start()
	waitFor(t, "first heartbeat", func() bool {
		i := last()
		return i != nil && i.Supported && i.Applied && !i.Enabled && i.PolicyVersion == nil
	})
	if account.content() != siteRules {
		t.Fatal("written without being switched on")
	}

	send(siteBlocksArgs("a", true, "203.0.113.7"))
	waitInfo("blocked", "a", func(i *api.SiteBlocksInfo) bool {
		return i.Enabled && i.Addresses == 1 && i.Active == 1 && len(i.Sites) == 1 && i.Sites[0] == api.SiteBlocksSite{Domain: "a.example", State: "active"}
	})
	if c := account.content(); !strings.Contains(c, "-R '203.0.113.7'") || !strings.HasSuffix(c, siteRules) {
		t.Fatalf("%q", c)
	}

	// The block survives a stop, and a start with the switch in policy.toml turned off takes it out.
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(account.content(), "203.0.113.7") {
		t.Fatal("the block is gone after a stop")
	}
	if err := os.WriteFile(paths.PolicyFile(), []byte("[firewall]\nenabled = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stop = start()
	waitInfo("off in policy.toml", "a", func(i *api.SiteBlocksInfo) bool { return i.OffBy == "policy" && i.Addresses == 0 })
	if account.content() != siteRules {
		t.Fatalf("%q", account.content())
	}
	if err := errors.Join(stop(), os.Remove(paths.PolicyFile())); err != nil {
		t.Fatal(err)
	}

	stop = start()
	waitInfo("blocked again", "a", func(i *api.SiteBlocksInfo) bool { return i.Active == 1 })
	// Lines somebody changed cannot be taken out: "off" must not hide that they still block.
	good := account.content()
	if err := os.WriteFile(account.file, []byte(strings.Replace(good, "# Written by", "# written by", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	send(siteBlocksArgs("b", false))
	waitInfo("left behind", "b", func(i *api.SiteBlocksInfo) bool {
		return !i.Enabled && i.Failed == 1 && len(i.Sites) == 1 && i.Sites[0] == api.SiteBlocksSite{Domain: "a.example", State: "hand_edits"}
	})
	if err := os.WriteFile(account.file, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	signal(a.wakeSiteBlocks)
	waitInfo("switched off", "b", func(i *api.SiteBlocksInfo) bool { return !i.Enabled && i.Failed == 0 && len(i.Sites) == 0 })
	if account.content() != siteRules {
		t.Fatalf("%q", account.content())
	}

	// Removing the server from the panel cleans the site as well.
	send(siteBlocksArgs("c", true, "203.0.113.7", "198.51.100.0/24"))
	waitInfo("blocked for the last time", "c", func(i *api.SiteBlocksInfo) bool { return i.Active == 1 })
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	mock.Revoke(cfg.AgentID)
	stop = start()
	waitFor(t, "revoked", func() bool { _, err := os.Stat(paths.RevokedFile()); return err == nil })
	if err := stop(); !errors.Is(err, ErrRevoked) {
		t.Fatal(err)
	}
	if account.content() != siteRules {
		t.Fatalf("%q", account.content())
	}
}

func TestUninstallTakesTheBlockedAddressesOut(t *testing.T) {
	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	if err := paths.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	account := newSiteAccount(t)
	if r, err := account.manager(paths).Sync(context.Background(), []string{"203.0.113.7"}, nil); err != nil || r[0].State != siteblock.StateActive {
		t.Fatal(r, err)
	}
	good := account.content()

	// Lines nobody can tell apart from the site's own: the uninstall says where they are and can be repeated.
	if err := os.WriteFile(account.file, []byte(strings.Replace(good, "# END addresses", "# END adresses", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(context.Background(), paths, UninstallOptions{}, log); err == nil || !strings.Contains(err.Error(), account.file) {
		t.Fatal(err)
	}
	if err := os.WriteFile(account.file, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(context.Background(), paths, UninstallOptions{}, log); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(paths.StateDir); account.content() != siteRules || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%q %v", account.content(), err)
	}
}

func TestSiteBlocksCommandNeedsTheLocalPermission(t *testing.T) {
	for _, c := range []struct {
		toml    string
		enabled bool
		code    string
	}{
		{"", true, ""},
		{`mode = "monitor"`, true, command.CodePolicyDenied},
		{`allow = ["scan_all"]`, true, command.CodePolicyDenied},
		{"[firewall]\nenabled = false", true, command.CodePolicyDenied},
		{`mode = "monitor"`, false, ""}, // switching off always works
	} {
		pol, err := policy.Parse([]byte(c.toml))
		if err != nil {
			t.Fatal(err)
		}
		args, _ := json.Marshal(siteBlocksArgs("a", c.enabled))
		_, rj := command.Checker{Policy: pol}.Check(&command.Payload{Action: policy.SiteBlocks, Args: args})
		if (rj == nil) != (c.code == "") || rj != nil && rj.Code != c.code {
			t.Errorf("%q %v: %v, want %q", c.toml, c.enabled, rj, c.code)
		}
	}
	args, _ := json.Marshal(siteBlocksArgs("a", true, "0.0.0.0/0"))
	if _, rj := (command.Checker{Policy: policy.Load("/nonexistent")}).Check(&command.Payload{Action: policy.SiteBlocks, Args: args}); rj == nil || rj.Code != command.CodeInvalidArgs {
		t.Errorf("%v", rj)
	}
}

func TestSiteBlocksCommandWhereItCannotWork(t *testing.T) {
	b := newListBench(t)
	args, _ := json.Marshal(siteBlocksArgs("a", true, "203.0.113.7"))
	v, rj := command.Checker{Policy: policy.Load("/nonexistent")}.Check(&command.Payload{Action: policy.SiteBlocks, Args: args})
	if rj != nil {
		t.Fatal(rj)
	}
	run := func(id string) api.CommandResult {
		b.a.handleSiteBlocks(context.Background(), id, v, time.Now().Unix())
		var res api.CommandResult
		b.a.state.View(func(s state.State) { _ = json.Unmarshal(s.Commands[id].Result, &res) })
		return res
	}
	// As root, and in an account without cPanel.
	for i, m := range []*siteblock.Manager{nil, SiteBlocker(b.a.Paths, b.a.Log)} {
		b.a.SiteBlocks, b.a.Probe = m, hostinfo.Probe{Root: t.TempDir()}
		if res := run(fmt.Sprintf("01JF9A2C4E6G8J0K2M4P6R8T0%d", i)); res.Status != "failed" || res.Error.Code != firewall.CodeUnsupported || b.a.siteBlocksPolicy.Load() != nil {
			t.Fatalf("%+v", res)
		}
	}
	// The setting of another agent id is not used.
	stored, _ := json.Marshal(storedSiteBlocks{AgentID: "A2", Args: args})
	if err := os.WriteFile(b.a.Paths.SiteBlocksPolicyFile(), stored, 0o600); err != nil {
		t.Fatal(err)
	}
	if b.a.loadSiteBlocks(); b.a.siteBlocksPolicy.Load() != nil {
		t.Fatal("used")
	}
}
