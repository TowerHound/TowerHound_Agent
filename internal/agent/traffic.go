package agent

import (
	"context"
	"errors"
	"os"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/metrics"
)

// ---- site traffic from the access logs (protocol §16) ----
//
// The reader follows the logs every 10 seconds while the plan samples traffic and policy.toml allows it; the
// sampler takes the summary at the traffic interval and sends it in the metrics batches. When traffic is switched
// off the stored positions are dropped: switched on again, the logs are read from their end, not from where they
// stopped (that backlog was not asked for).

// trafficWanted reports whether the access logs are to be read now.
func (a *Agent) trafficWanted() bool {
	pol := a.metricsPolicy()
	return pol.Enabled && pol.Traffic && a.schedule().Interval(metrics.KindTraffic, "") > 0
}

func (a *Agent) discoverer() *accesslog.Discoverer {
	if a.AccessLogs != nil {
		return a.AccessLogs
	}
	return &accesslog.Discoverer{UserMode: config.UserMode(), Home: config.HomeDir()}
}

func (a *Agent) trafficLoop(ctx context.Context) {
	defer a.saveIPS(true)
	defer a.stopTraffic(false)
	defer a.unblockAll()
	for {
		a.trafficTick(ctx)
		every := accesslog.PollEvery
		if a.blocking() {
			every = blockPollEvery
		}
		if !sleep(ctx, every, nil) {
			return
		}
	}
}

// trafficTick starts, polls or stops the reader according to the plan and the local policy.
func (a *Agent) trafficTick(ctx context.Context) {
	a.applyIPS()
	a.holdBlocking(ctx)
	if !a.trafficWanted() {
		a.syncBlocked(ctx)
		a.stopTraffic(true)
		return
	}
	pol := a.metricsPolicy()
	a.trafficMu.Lock()
	if a.traffic == nil {
		a.traffic = accesslog.NewRunner(a.discoverer(), a.Paths.TrafficStateFile(), a.Log)
		a.Log.Info("reading the web server access logs for site traffic")
	}
	r := a.traffic
	a.trafficMu.Unlock()
	r.Configure(pol.ExcludeSites, pol.TrustedProxies)
	if c := a.webCheck.Load(); c != nil {
		r.IgnoreAgent(c.agent, c.made)
	}
	if a.ipsRunning != "" {
		r.OnRequest(a.ips.Observe)
	} else {
		r.OnRequest(nil)
	}
	r.AfterRead(func() { a.syncBlocked(ctx) })
	r.Poll(ctx)
	a.saveIPS(false)
}

// stopTraffic closes the reader; forget also removes the stored positions.
func (a *Agent) stopTraffic(forget bool) {
	a.trafficMu.Lock()
	defer a.trafficMu.Unlock()
	if a.traffic == nil {
		return
	}
	a.traffic.Close()
	a.traffic = nil
	if forget {
		if err := os.Remove(a.Paths.TrafficStateFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
			a.Log.Warn("cannot remove the access log positions", "err", err)
		}
		a.Log.Info("site traffic is switched off; access logs are no longer read")
	}
}

// trafficSummary is the sampler's Traffic hook.
func (a *Agent) trafficSummary(period int64) *accesslog.Traffic {
	a.trafficMu.Lock()
	r := a.traffic
	a.trafficMu.Unlock()
	if r == nil {
		return nil
	}
	tr := r.Flush(period)
	if tr != nil && !a.metricsPolicy().TrafficSources {
		// policy.toml [traffic] sources = false: counts only, no visitor addresses
		for i := range tr.Sites {
			tr.Sites[i].TopSources = []accesslog.Source{}
			tr.Sites[i].Attackers = []accesslog.Attacker{}
		}
	}
	return tr
}

// trafficLogs is the sampler's TrafficLogs hook.
func (a *Agent) trafficLogs() []accesslog.LogInfo {
	a.trafficMu.Lock()
	r := a.traffic
	a.trafficMu.Unlock()
	if r == nil {
		return nil
	}
	return r.Inventory()
}
