package agent

import (
	"context"
	"encoding/json"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/command"
	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
)

// FirewallTick is how often confirmation deadlines, expired rules and drift are checked.
const FirewallTick = 5 * time.Second

func (a *Agent) firewallLoop(ctx context.Context) {
	for sleep(ctx, FirewallTick, nil) {
		a.Firewall.Tick(ctx)
	}
}

// handleFirewall runs firewall_apply / firewall_confirm / firewall_rollback (protocol §17.4). They do not need the
// scanner engine.
func (a *Agent) handleFirewall(ctx context.Context, id string, v *command.Validated, startedAt int64) {
	if a.Firewall == nil {
		a.finish(ctx, id, api.CommandResult{Status: "failed", StartedAt: startedAt, FinishedAt: startedAt,
			Execution: &api.Execution{Argv: v.Argv},
			Error:     &api.CommandError{Code: firewall.CodeUnsupported, Message: "port access rules are not supported in user mode"}})
		return
	}
	_ = a.state.Update(func(s *state.State) { s.Commands[id] = &state.Command{Status: "started", At: startedAt} })
	running, _ := json.Marshal(api.CommandResult{V: 1, Status: "running", StartedAt: startedAt})
	if err := a.Client.SendResultRaw(ctx, id, running); api.IsCode(err, api.CodeAgentRevoked) {
		e, _ := api.AsError(err)
		a.revoke(e)
		return
	}
	var (
		res  *firewall.Result
		ferr *firewall.Error
	)
	switch v.Action {
	case policy.FirewallApply:
		res, ferr = a.Firewall.Apply(ctx, v.Firewall)
	case policy.FirewallConfirm:
		res, ferr = a.Firewall.Confirm(ctx, v.Revision)
	case policy.FirewallRollback:
		res, ferr = a.Firewall.Rollback(ctx, v.Revision)
	}
	out := api.CommandResult{Status: "succeeded", StartedAt: startedAt, FinishedAt: a.Client.Now().Unix(),
		Execution: &api.Execution{Argv: v.Argv}}
	if ferr != nil {
		out.Status, out.Error = "failed", &api.CommandError{Code: ferr.Code, Message: ferr.Message}
		a.Log.Warn("firewall command failed", "id", id, "action", v.Action, "code", ferr.Code, "reason", ferr.Message)
	} else {
		out.Result, _ = json.Marshal(res)
		a.Log.Info("firewall command finished", "id", id, "action", v.Action, "revision", res.Revision, "state", res.State)
	}
	a.finish(ctx, id, out)
	// The heartbeat proves the API is still reachable with the new rules (automatic stage) and reports the state.
	signal(a.wakeHeartbeat)
}
