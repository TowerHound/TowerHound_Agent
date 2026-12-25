package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/command"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/ips"
	"github.com/TowerHound/TowerHound_Agent/internal/metrics"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
)

// ---- attack scoring (protocol §18) ----
//
// The access log reader hands every request to the scoring engine while the panel's signed policy says "observe" or
// "block" and policy.toml allows it. The engine keeps a list of addresses; new and changed entries go out with the
// heartbeat. Only in the block mode does the list reach the firewall (ipsblock.go).

const (
	ipsPerHeartbeat = 50
	ipsSaveEvery    = time.Minute
	ipsOwnEvery     = time.Minute
)

// Reasons a stored policy does not run (api.IPSInfo.DisabledBy).
const (
	ipsOffPolicy        = "policy"
	ipsOffTrafficPolicy = "traffic_policy"
	ipsOffSourcesPolicy = "sources_policy"
	ipsOffTraffic       = "traffic_off"
)

// storedIPSPolicy is the policy file. The agent id keeps a policy from surviving a move to another account.
type storedIPSPolicy struct {
	AgentID string          `json:"agent_id"`
	Args    json.RawMessage `json:"args"`
}

func (a *Agent) loadIPSPolicy() {
	a.ips = ips.New()
	b, err := os.ReadFile(a.Paths.IPSPolicyFile())
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var f storedIPSPolicy
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	if err != nil {
		a.Log.Warn("cannot read the attack scoring policy; it stays off until the panel sends one", "err", err)
		return
	}
	if f.AgentID != a.Config.AgentID {
		return
	}
	p, err := ips.ParsePolicy(f.Args)
	if err != nil {
		a.Log.Warn("the stored attack scoring policy is not valid; it stays off until the panel sends one", "err", err)
		return
	}
	a.ipsPolicy.Store(p)
}

// ipsDisabledBy returns why the scoring cannot run ("" when it can).
func (a *Agent) ipsDisabledBy() string {
	m := a.metricsPolicy()
	switch {
	case !a.ipsAllowed.Load():
		return ipsOffPolicy
	case !m.Enabled || !m.Traffic:
		return ipsOffTrafficPolicy
	case !m.TrafficSources:
		// No visitor address may leave this server, and a decision is an address.
		return ipsOffSourcesPolicy
	case a.schedule().Interval(metrics.KindTraffic, "") <= 0:
		return ipsOffTraffic
	}
	return ""
}

// applyIPS makes the engine follow the stored policy and the local restriction. Traffic loop only.
func (a *Agent) applyIPS() {
	if a.ips == nil {
		return
	}
	p := a.ipsPolicy.Load()
	if p == nil || p.Mode == ips.ModeOff || a.ipsDisabledBy() != "" {
		if a.ipsRunning != "" {
			a.Log.Info("attack scoring is off")
		}
		if a.ipsCleared {
			return
		}
		a.ipsRunning, a.ipsCleared = "", true
		_ = a.ips.SetPolicy(nil)
		if err := os.Remove(a.Paths.IPSStateFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
			a.Log.Warn("cannot remove the attack scoring state", "err", err)
		}
		return
	}
	if time.Since(a.ipsOwnAt) >= ipsOwnEvery {
		a.ipsOwnAt = time.Now()
		a.ips.SetOwnAddresses(ownAddresses())
	}
	if a.ipsRunning != p.Version {
		starting := a.ipsRunning == ""
		if err := a.ips.SetPolicy(p); err != nil {
			a.Log.Warn("cannot use the attack scoring policy", "err", err)
			return
		}
		a.ipsRunning, a.ipsCleared = p.Version, false
		if starting {
			if err := a.ips.Load(a.Paths.IPSStateFile()); err != nil {
				a.Log.Warn("cannot read the attack scoring state; starting empty", "err", err)
			}
			a.Log.Info("attack scoring is on", "mode", p.Mode)
		}
	}
	a.ips.Tick()
}

// saveIPS stores the engine state: right after a new decision, otherwise at most once a minute.
func (a *Agent) saveIPS(force bool) {
	if a.ips == nil {
		return
	}
	if !force && time.Since(a.ipsSavedAt) >= ipsSaveEvery {
		force = true
	}
	if force {
		a.ipsSavedAt = time.Now()
	}
	if err := a.ips.Save(a.Paths.IPSStateFile(), force); err != nil {
		a.Log.Warn("cannot store the attack scoring state", "err", err)
	}
}

func ownAddresses() []netip.Addr {
	ifs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, i := range ifs {
		if p, err := netip.ParsePrefix(i.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out
}

// ipsInfo is the heartbeat ips block and the delivery to acknowledge once the API accepted it.
func (a *Agent) ipsInfo(ctx context.Context) (*api.IPSInfo, ips.Delivery) {
	st := a.ips.Status()
	p, disabledBy := a.ipsPolicy.Load(), a.ipsDisabledBy()
	d := ips.Delivery{Decisions: []ips.Decision{}}
	if p != nil && p.Mode != ips.ModeOff && disabledBy == "" {
		// Asked here too: the traffic loop may not have seen a local switch yet, and from then on no address leaves.
		d = a.ips.Pending(ipsPerHeartbeat)
	}
	info := &api.IPSInfo{Mode: st.Mode, Tracked: st.Tracked, Active: st.Active, Dropped: st.Dropped, Decisions: d.Decisions,
		Blocking: a.blockingInfo(ctx, st)}
	if p != nil {
		info.PolicyVersion = &p.Version
		if p.Mode != ips.ModeOff {
			info.DisabledBy = disabledBy
		}
	}
	if !a.ipsAllowed.Load() {
		// Said without a policy too: the panel must not offer what this server would refuse.
		info.DisabledBy = ipsOffPolicy
	}
	return info, d
}

// handleIPSPolicy stores a policy from the panel; the traffic loop picks it up within one poll.
func (a *Agent) handleIPSPolicy(ctx context.Context, id string, v *command.Validated, startedAt int64) {
	_ = a.state.Update(func(s *state.State) { s.Commands[id] = &state.Command{Status: "started", At: startedAt} })
	res := api.CommandResult{Status: "succeeded", StartedAt: startedAt, FinishedAt: a.Client.Now().Unix(),
		Execution: &api.Execution{Argv: v.Argv}}
	b, err := json.Marshal(storedIPSPolicy{AgentID: a.Config.AgentID, Args: v.Args})
	if err == nil {
		err = fsutil.WriteFileAtomic(a.Paths.IPSPolicyFile(), b, 0o600)
	}
	if err != nil {
		a.Log.Warn("cannot store the attack scoring policy", "id", id, "err", err)
		res.Status, res.Error = "failed", &api.CommandError{Code: command.CodeExecError, Message: "the policy could not be stored on the server"}
	} else {
		a.ipsPolicy.Store(v.IPS)
		res.Result, _ = json.Marshal(map[string]string{"mode": v.IPS.Mode, "version": v.IPS.Version})
		a.Log.Info("attack scoring policy stored", "id", id, "mode", v.IPS.Mode, "version", v.IPS.Version)
	}
	a.finish(ctx, id, res)
	signal(a.wakeHeartbeat)
}

// ipsStatus is the attack scoring line of `towerhound-agent status`, read from the local files.
func ipsStatus(paths config.Paths, agentID string, pol policy.Policy) string {
	b, err := os.ReadFile(paths.IPSPolicyFile())
	var f storedIPSPolicy
	if err != nil || json.Unmarshal(b, &f) != nil || f.AgentID != agentID {
		return ips.ModeOff
	}
	p, err := ips.ParsePolicy(f.Args)
	switch {
	case err != nil || p.Mode == ips.ModeOff:
		return ips.ModeOff
	case !pol.IPSEnabled || !pol.Metrics.Enabled || !pol.Metrics.Traffic || !pol.Metrics.TrafficSources:
		return "off (switched off in policy.toml)"
	}
	if p.Mode == ips.ModeBlock {
		if !pol.Permits(policy.FirewallApply) {
			return "observe only (policy.toml does not permit blocking)"
		}
		return "block (attacking addresses are blocked on ports 80 and 443 for a limited time)"
	}
	return "observe only (no address is blocked)"
}
