package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/apps"
	"github.com/TowerHound/TowerHound_Agent/internal/command"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/packages"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
	"github.com/TowerHound/TowerHound_Agent/internal/update"
)

// ---- package updates (protocol §24) ----
//
// A packages_plan command can take up to 15 minutes, so it runs beside the command loop: a quarantine must not wait for it.

// packagesEvery is how often the heartbeat looks again which PHP versions there are and whether the server is supported.
const packagesEvery = time.Hour

const packagesUserMode = "user_mode"

// packagesState belongs to the heartbeat and the command loop.
type packagesState struct {
	mu      sync.Mutex
	running string // id of the command
	at      time.Time
	reason  string
	php     []string

	wg sync.WaitGroup
}

// packagePlanner is *packages.Planner, or a stand-in of the tests.
type packagePlanner interface {
	Support() string
	PHPVersions() []string
	ComposerInfo(now time.Time) (version string, block int64)
	Plan(ctx context.Context, id string, a packages.Args, allow []netip.Prefix) (*packages.Result, *packages.Error)
	Clean(ctx context.Context)
}

// newPlanner sets the planner of a root install up.
func (a *Agent) newPlanner() *packages.Planner {
	client := a.PackagesHTTP
	if client == nil {
		var err error
		if client, err = update.NewHTTPClient(a.Config.Proxy); err != nil {
			client = http.DefaultClient
		}
	}
	p := packages.NewPlanner(a.Paths.PackagesDir(), agentBinary(), &packages.Composer{
		StateFile: a.Paths.ComposerFile(), Dir: a.Paths.ComposerDir(), ReleaseKeys: trust.ReleaseKeys, BlockKeys: trust.ListKeys, HTTP: client,
		Revoked: func() map[string]bool { return update.RevokedKeys(a.Paths.StateDir) },
		Fetch: func(ctx context.Context) (*packages.Records, error) {
			var r packages.Records
			return &r, a.Client.Composer(ctx, &r)
		},
		Warn: func(msg string, err error) { a.Log.Warn(msg, "err", err) },
	}, a.Log)
	p.OwnAddrs, p.Sites = ownAddresses, a.webSites
	p.SoleRoot = func(ctx context.Context) string { return a.discoverer().SoleRoot(ctx) }
	p.Scanner = func(context.Context) apps.Scanner {
		pol := policy.Load(a.Paths.PolicyFile())
		s := apps.Scanner{ExcludePaths: pol.Apps.ExcludePaths}
		for _, t := range a.Probe.ScanTargets(pol.ExtraScanRoots) {
			s.Roots = append(s.Roots, t.Path)
		}
		return s
	}
	return p
}

// agentBinary is the program the restricted process starts: the installed one, which every user of the server can read.
func agentBinary() string {
	if bin := update.InstalledBinPath(); bin != "" {
		if _, err := os.Stat(bin); err == nil {
			return bin
		}
	}
	exe, _ := os.Executable()
	return exe
}

func (a *Agent) packagesInfo(pol policy.Policy) *api.PackagesInfo {
	info := &api.PackagesInfo{PHP: []string{}}
	if !pol.Permits(policy.PackagesPlan) {
		info.OffBy = "policy"
	}
	if a.Packages == nil {
		info.Reason = packagesUserMode
		return info
	}
	s := &a.packages
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at.IsZero() || time.Since(s.at) > packagesEvery {
		s.reason, s.php, s.at = a.Packages.Support(), a.Packages.PHPVersions(), time.Now()
	}
	info.Supported, info.Reason, info.PHP = s.reason == "", s.reason, s.php
	info.Composer, info.Block = a.Packages.ComposerInfo(time.Now())
	return info
}

// packagesBusy reports whether the command with this id is running right now.
func (a *Agent) packagesBusy(id string) bool {
	a.packages.mu.Lock()
	defer a.packages.mu.Unlock()
	return a.packages.running == id
}

func (a *Agent) handlePackages(ctx context.Context, id string, v *command.Validated, startedAt int64) {
	exec := &api.Execution{Argv: v.Argv}
	refuse := func(code, msg string) {
		a.finish(ctx, id, api.CommandResult{Status: "failed", StartedAt: startedAt, FinishedAt: a.Client.Now().Unix(), Execution: exec,
			Error: &api.CommandError{Code: code, Message: msg}})
	}
	if a.Packages == nil {
		refuse(packages.CodeSandbox, "the agent runs without root on this server")
		return
	}
	s := &a.packages
	s.mu.Lock()
	if s.running != "" {
		s.mu.Unlock()
		refuse(packages.CodeBusy, "another package preview is running on this server")
		return
	}
	s.running = id
	s.mu.Unlock()
	release := func() {
		s.mu.Lock()
		s.running = ""
		s.mu.Unlock()
	}
	_ = a.state.Update(func(st *state.State) { st.Commands[id] = &state.Command{Status: "started", At: startedAt} })
	running, _ := json.Marshal(api.CommandResult{V: 1, Status: "running", StartedAt: startedAt})
	if err := a.Client.SendResultRaw(ctx, id, running); api.IsCode(err, api.CodeAgentRevoked) {
		release()
		e, _ := api.AsError(err)
		a.revoke(e)
		return
	}
	a.Log.Info("command started", "id", id, "action", v.Action, "operation", v.Packages.Operation, "path", v.Packages.Path)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer release()
		res := api.CommandResult{Status: "succeeded", StartedAt: startedAt, Execution: exec}
		plan, perr := a.Packages.Plan(ctx, id, *v.Packages, policy.Load(a.Paths.PolicyFile()).PackagesHosts)
		switch {
		case perr != nil && ctx.Err() != nil:
			res.Status, res.Error = "failed", &api.CommandError{Code: command.CodeAgentRestarted, Message: "the agent was stopped during the preview"}
		case perr != nil:
			res.Status, res.Error = "failed", &api.CommandError{Code: perr.Code, Message: perr.Message, Packages: perr.Packages}
			a.Log.Warn("command failed", "id", id, "action", v.Action, "code", perr.Code, "reason", perr.Message)
		default:
			ok := 0
			exec.ExitCode = &ok
			res.Result, _ = json.Marshal(plan)
			a.Log.Info("command finished", "id", id, "action", v.Action, "changes", len(plan.Changes))
		}
		res.FinishedAt = a.Client.Now().Unix()
		a.finish(ctx, id, res)
	}()
}

// removePackages takes away what previews leave on the server outside the state directory.
func removePackages(ctx context.Context, paths config.Paths, log *slog.Logger) {
	if config.UserMode() {
		return
	}
	packages.NewPlanner(paths.PackagesDir(), "", nil, log).Clean(ctx)
	if err := os.RemoveAll(paths.ComposerDir()); err != nil {
		log.Warn("cannot remove the Composer directory", "err", err)
	}
}
