package agent

import (
	"context"
	"errors"
	"os"

	"github.com/TowerHound/TowerHound_Agent/internal/metrics"
	"github.com/TowerHound/TowerHound_Agent/internal/sshlog"
)

// ---- failed SSH logins (protocol §19) ----
//
// The reader follows the login records once a minute while the plan samples them and policy.toml allows it; the sampler
// takes the counts at the ssh interval. Nothing is blocked. When it is switched off the stored position is dropped:
// switched on again, reading starts at that moment.

func (a *Agent) sshWanted() bool {
	pol := a.metricsPolicy()
	return pol.Enabled && pol.SSH && a.schedule().Interval(metrics.KindSSH, "") > 0
}

func (a *Agent) sshLoop(ctx context.Context) {
	defer a.stopSSH(false)
	for {
		a.sshTick(ctx)
		if !sleep(ctx, sshlog.PollEvery, nil) {
			return
		}
	}
}

// sshTick starts, polls or stops the reader according to the plan and the local policy.
func (a *Agent) sshTick(ctx context.Context) {
	if !a.sshWanted() {
		a.stopSSH(true)
		return
	}
	a.sshMu.Lock()
	if a.ssh == nil {
		a.ssh = sshlog.NewRunner(a.SSHHost, a.Paths.SSHStateFile(), a.Log)
	}
	r := a.ssh
	a.sshMu.Unlock()
	r.Poll(ctx)
}

// stopSSH closes the reader; forget also removes the stored position.
func (a *Agent) stopSSH(forget bool) {
	a.sshMu.Lock()
	defer a.sshMu.Unlock()
	if a.ssh != nil {
		a.ssh.Close()
		a.ssh = nil
		if forget {
			a.Log.Info("failed SSH logins are no longer read")
		}
	}
	if forget {
		if err := os.Remove(a.Paths.SSHStateFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
			a.Log.Warn("cannot remove the SSH login positions", "err", err)
		}
	}
}

// sshSection is the sampler's SSH hook. Switched off in policy.toml, it says only that: the panel can then tell a local
// decision from an agent that sends nothing.
func (a *Agent) sshSection(period int64) *sshlog.Section {
	if !a.metricsPolicy().SSH {
		return sshlog.SwitchedOff(period)
	}
	a.sshMu.Lock()
	r := a.ssh
	a.sshMu.Unlock()
	if r == nil {
		return nil
	}
	return r.Flush(period)
}
