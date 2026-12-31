package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/command"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/siteblock"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
	"github.com/TowerHound/TowerHound_Agent/internal/version"
)

// ---- addresses blocked in the sites of a hosting account (protocol §23) ----
//
// Without root there is no firewall to change. The panel sends the addresses a person entered with a signed site_blocks
// command, and this loop keeps them in the .htaccess files of the account's sites. Like port access rules they stay while
// the API cannot be reached and while the agent does not run. They are taken out when they are switched off in the panel
// or in policy.toml, when the server is removed from the panel, when it moves to another account and on uninstall.

// siteBlocksEvery is how often the files are compared with the setting: a site may have replaced its .htaccess.
const siteBlocksEvery = 5 * time.Minute

// Reasons nothing is blocked (api.SiteBlocksInfo.OffBy) besides blockOffPolicy.
const (
	siteBlocksUnsupported = "unsupported"
	siteBlocksNoSites     = "sites_unknown"
)

// maxSitesReported is the most sites named in a heartbeat.
const maxSitesReported = 100

// SiteBlocker returns the manager for the account the agent runs in.
func SiteBlocker(paths config.Paths, log *slog.Logger) *siteblock.Manager {
	return &siteblock.Manager{Home: config.HomeDir(), StateFile: paths.SiteBlocksFile(), UserAgent: version.UserAgent(), Log: log}
}

// storedSiteBlocks is the setting on disk. The agent id keeps it from surviving a move to another account.
type storedSiteBlocks struct {
	AgentID string          `json:"agent_id"`
	Args    json.RawMessage `json:"args"`
}

// readSiteBlocks returns nil without a setting and for the setting of another agent id.
func readSiteBlocks(paths config.Paths, agentID string) (*siteblock.Policy, error) {
	b, err := os.ReadFile(paths.SiteBlocksPolicyFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f storedSiteBlocks
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	if f.AgentID != agentID {
		return nil, nil
	}
	return siteblock.ParsePolicy(f.Args)
}

func (a *Agent) loadSiteBlocks() {
	p, err := readSiteBlocks(a.Paths, a.Config.AgentID)
	if err != nil {
		a.Log.Warn("cannot read the addresses to block in the sites; they are taken out until the panel sends them again", "err", err)
	}
	a.siteBlocksPolicy.Store(p)
	a.siteBlocksNow = api.SiteBlocksInfo{}
}

func (a *Agent) siteBlocksLoop(ctx context.Context) {
	for {
		a.syncSiteBlocks(ctx)
		if !sleep(ctx, siteBlocksEvery, a.wakeSiteBlocks) {
			return
		}
	}
}

// syncSiteBlocks is one round of the loop.
func (a *Agent) syncSiteBlocks(ctx context.Context) {
	p := a.siteBlocksPolicy.Load()
	info := api.SiteBlocksInfo{Applied: true}
	var want []string
	if p != nil && p.Enabled {
		switch {
		case a.Probe.PanelType() != "cpanel":
			info.OffBy = siteBlocksUnsupported
		case !a.ipsMayBlock.Load():
			info.OffBy = blockOffPolicy
		default:
			want = p.Addresses
		}
	}
	outdated := func() bool { return a.siteBlocksPolicy.Load() != p }
	results, err := a.SiteBlocks.Sync(ctx, want, outdated)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		a.Log.Warn("blocked addresses in the sites", "err", err)
		if len(want) > 0 && results == nil {
			info.OffBy = siteBlocksNoSites
		}
	}
	// While nothing is to be blocked these are the sites that still have a block the agent cannot take out.
	for _, r := range results {
		switch {
		case r.State == siteblock.StateActive:
			info.Active++
		case r.InPlace():
			info.Unchecked++
		default:
			info.Failed++
		}
	}
	slices.SortStableFunc(results, func(x, y siteblock.Result) int { return siteBlocksRank(x) - siteBlocksRank(y) })
	for _, r := range results[:min(len(results), maxSitesReported)] {
		info.Sites = append(info.Sites, api.SiteBlocksSite{Domain: r.Domain, State: r.State})
	}
	info.Addresses = len(want)
	if info.OffBy != "" {
		info.Addresses = 0
	}

	a.siteBlocksMu.Lock()
	if outdated() { // the loop was woken for the next round already
		a.siteBlocksMu.Unlock()
		return
	}
	changed := !sameSiteBlocks(a.siteBlocksNow, info)
	a.siteBlocksNow = info
	a.siteBlocksMu.Unlock()
	if changed {
		signal(a.wakeHeartbeat)
	}
}

func sameSiteBlocks(a, b api.SiteBlocksInfo) bool {
	return a.Applied == b.Applied && a.OffBy == b.OffBy && a.Addresses == b.Addresses && slices.Equal(a.Sites, b.Sites)
}

// siteBlocksRank puts the sites that need somebody's attention first.
func siteBlocksRank(r siteblock.Result) int {
	switch {
	case r.State == siteblock.StateActive:
		return 2
	case r.InPlace():
		return 1
	}
	return 0
}

func (a *Agent) siteBlocksInfo() *api.SiteBlocksInfo {
	a.siteBlocksMu.Lock()
	info, p := a.siteBlocksNow, a.siteBlocksPolicy.Load()
	a.siteBlocksMu.Unlock()
	info.Supported = a.Probe.PanelType() == "cpanel"
	if p != nil {
		info.PolicyVersion, info.Enabled = &p.Version, p.Enabled
	}
	if info.Sites == nil {
		info.Sites = []api.SiteBlocksSite{}
	}
	return &info
}

// cleanSites takes the blocked addresses out of the sites for good: this server was removed from the panel.
func (a *Agent) cleanSites() {
	if a.SiteBlocks == nil {
		return
	}
	if err := a.SiteBlocks.Clean(); err != nil {
		a.Log.Error("blocked addresses are left in a site; take the lines between the TowerHound marks out by hand", "err", err)
	}
}

// handleSiteBlocks stores the setting from the panel; the loop applies it right away.
func (a *Agent) handleSiteBlocks(ctx context.Context, id string, v *command.Validated, startedAt int64) {
	_ = a.state.Update(func(s *state.State) { s.Commands[id] = &state.Command{Status: "started", At: startedAt} })
	res := api.CommandResult{Status: "succeeded", StartedAt: startedAt, Execution: &api.Execution{Argv: v.Argv}}
	if a.SiteBlocks == nil || a.Probe.PanelType() != "cpanel" && v.SiteBlocks.Enabled {
		res.Status, res.Error = "failed", &api.CommandError{Code: firewall.CodeUnsupported, Message: "blocking addresses in the sites needs a cPanel account without root"}
	} else {
		b, err := json.Marshal(storedSiteBlocks{AgentID: a.Config.AgentID, Args: v.Args})
		if err == nil {
			err = fsutil.WriteFileAtomic(a.Paths.SiteBlocksPolicyFile(), b, 0o600)
		}
		if err != nil {
			a.Log.Warn("cannot store the addresses to block in the sites", "id", id, "err", err)
			res.Status, res.Error = "failed", &api.CommandError{Code: command.CodeExecError, Message: "the setting could not be stored on the server"}
		}
	}
	if res.Error == nil {
		a.siteBlocksMu.Lock()
		a.siteBlocksNow.Applied = false
		a.siteBlocksPolicy.Store(v.SiteBlocks)
		a.siteBlocksMu.Unlock()
		res.Result, _ = json.Marshal(map[string]any{"enabled": v.SiteBlocks.Enabled, "version": v.SiteBlocks.Version})
		a.Log.Info("addresses to block in the sites stored", "id", id, "enabled", v.SiteBlocks.Enabled, "addresses", len(v.SiteBlocks.Addresses))
	}
	res.FinishedAt = a.Client.Now().Unix()
	a.finish(ctx, id, res)
	signal(a.wakeSiteBlocks)
	signal(a.wakeHeartbeat)
}

// siteBlocksStatus is the `status` line.
func siteBlocksStatus(paths config.Paths, agentID string, pol policy.Policy) string {
	p, err := readSiteBlocks(paths, agentID)
	switch {
	case err != nil:
		return "unknown (" + err.Error() + ")"
	case p == nil || !p.Enabled:
		return "off"
	case !pol.Permits(policy.FirewallApply):
		return "switched off in policy.toml"
	}
	return fmt.Sprintf("%d addresses", len(p.Addresses))
}
