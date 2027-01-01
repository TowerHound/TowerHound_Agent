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
	"github.com/TowerHound/TowerHound_Agent/internal/version"
)

// ---- package updates (protocol §24) ----
//
// These commands can take up to half an hour, so they run beside the command loop: a quarantine must not wait for them.

// packagesEvery is how often the heartbeat looks again which PHP versions there are and whether the server is supported.
const packagesEvery = time.Hour

const packagesUserMode = "user_mode"

// packagesState belongs to the heartbeat and the command loop.
type packagesState struct {
	mu      sync.Mutex
	running string // id of the command
	// recovering: the last process of the agent was stopped during a change, perhaps. Until that is settled no command runs,
	// and nothing is reported about the ones that were started.
	recovering bool
	at         time.Time
	reason     string
	php        []string

	wg sync.WaitGroup
}

// packagePlanner is *packages.Planner, or a stand-in of the tests.
type packagePlanner interface {
	Support() string
	PHPVersions() []string
	ComposerInfo(now time.Time) (version string, block int64)
	Plan(ctx context.Context, id string, a packages.Args, allow []netip.Prefix) (*packages.Result, *packages.Error)
	Apply(ctx context.Context, id string, a packages.ApplyArgs, allow []netip.Prefix) (*packages.Outcome, *packages.Error)
	Rollback(ctx context.Context, id string, a packages.RollbackArgs) (*packages.Outcome, *packages.Error)
	Recover(ctx context.Context) (list []packages.Recovered, pending bool)
	Prune(now time.Time)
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
	p.Ask = func(ctx context.Context, s apps.Site, uri string) int {
		return apps.PageStatus(ctx, version.UserAgent()+" update-check", s, uri)
	}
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

// packagesBusy reports whether the command with this id is running right now, or whether that is still to be found out.
func (a *Agent) packagesBusy(id string) bool {
	a.packages.mu.Lock()
	defer a.packages.mu.Unlock()
	return a.packages.running == id || a.packages.recovering
}

// recoverWait is the time before each attempt to settle a change the agent was stopped in; the last one repeats.
var recoverWait = []time.Duration{0, time.Minute, 10 * time.Minute, time.Hour}

// packagesLoop first settles the changes an earlier process of the agent was in the middle of: each is finished or undone.
// Then it deletes old backups, which must not depend on further commands.
func (a *Agent) packagesLoop(ctx context.Context) {
	for i := 0; sleep(ctx, recoverWait[min(i, len(recoverWait)-1)], nil); i++ {
		list, pending := a.Packages.Recover(ctx)
		for _, r := range list {
			res := api.CommandResult{Status: "succeeded", FinishedAt: a.Client.Now().Unix(), Execution: &api.Execution{Argv: []string{"packages", "recover"}}}
			a.state.View(func(s state.State) {
				if c := s.Commands[r.ID]; c != nil {
					res.StartedAt = c.At
				}
			})
			if r.Err != nil {
				res.Status, res.Error = "failed", &api.CommandError{Code: r.Err.Code, Message: r.Err.Message, Packages: r.Err.Packages}
			} else {
				res.Result, _ = json.Marshal(r.Outcome)
			}
			a.Log.Info("package update settled after a restart", "id", r.ID, "status", res.Status)
			a.finish(ctx, r.ID, res)
			a.appsChanged()
		}
		if !pending {
			break
		}
		a.Log.Warn("an unfinished package update could not be settled yet; trying again")
		// A disk that is not there must not stop the updates of every other project.
		if i == len(recoverWait)-2 {
			a.packages.settled()
		}
	}
	a.packages.settled()
	for sleep(ctx, packagesEvery, nil) {
		a.Packages.Prune(time.Now())
	}
}

func (s *packagesState) settled() {
	s.mu.Lock()
	s.recovering = false
	s.mu.Unlock()
}

// appsChanged has the inventory read the projects again now and not at the next interval.
func (a *Agent) appsChanged() {
	a.rescanApps.Store(true)
	signal(a.wakeApps)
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
	if s.running != "" || s.recovering {
		s.mu.Unlock()
		refuse(packages.CodeBusy, "another package update is running on this server")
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
	a.Log.Info("command started", "id", id, "action", v.Action, "operation", v.Argv[1])
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer release()
		res := api.CommandResult{Status: "succeeded", StartedAt: startedAt, Execution: exec}
		out, perr := a.runPackages(ctx, id, v)
		// A change that was undone has both: the error, and what the site answered.
		if out != nil {
			res.Result, _ = json.Marshal(out)
		}
		switch {
		case perr != nil && ctx.Err() != nil && perr.Code == packages.CodeTimeout:
			res.Status, res.Error = "failed", &api.CommandError{Code: command.CodeAgentRestarted, Message: "the agent was stopped; nothing was changed"}
		case perr != nil:
			res.Status, res.Error = "failed", &api.CommandError{Code: perr.Code, Message: perr.Message, Packages: perr.Packages}
			a.Log.Warn("command failed", "id", id, "action", v.Action, "code", perr.Code, "reason", perr.Message)
		default:
			ok := 0
			exec.ExitCode = &ok
			a.Log.Info("command finished", "id", id, "action", v.Action)
		}
		if v.Action != policy.PackagesPlan {
			a.appsChanged()
		}
		res.FinishedAt = a.Client.Now().Unix()
		a.finish(ctx, id, res)
	}()
}

// runPackages returns nil and not a typed nil when there is no result.
func (a *Agent) runPackages(ctx context.Context, id string, v *command.Validated) (any, *packages.Error) {
	allow := policy.Load(a.Paths.PolicyFile()).PackagesHosts
	if v.Action == policy.PackagesPlan {
		plan, perr := a.Packages.Plan(ctx, id, *v.Packages, allow)
		if plan == nil {
			return nil, perr
		}
		return plan, perr
	}
	var out *packages.Outcome
	var perr *packages.Error
	if v.Action == policy.PackagesApply {
		out, perr = a.Packages.Apply(ctx, id, *v.Apply, allow)
	} else {
		out, perr = a.Packages.Rollback(ctx, id, *v.Rollback)
	}
	if out == nil {
		return nil, perr
	}
	return out, perr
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
