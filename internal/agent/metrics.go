package agent

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/metrics"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
)

// ---- server health metrics (protocol §5.7, §14) ----
//
// Two goroutines, independent of the heartbeat, command and ingest loops: the sampler wakes on the 15 s UTC grid,
// takes the readings that are due under the monitoring plan and spools a batch every send_interval; the sender
// delivers the spooled batches and backs off on its own.

// loadMetricsPlan reads the stored plan; without one (or if it is unreadable) the built-in defaults apply.
func (a *Agent) loadMetricsPlan() {
	sched := metrics.DefaultSchedule()
	p, err := metrics.LoadPlan(a.Paths.MetricsPlanFile())
	switch {
	case err != nil:
		a.Log.Warn("cannot read the monitoring plan; using defaults until the API sends one", "err", err)
	case p != nil:
		sched = p.Schedule()
	}
	a.metricsPlan.Store(sched)
}

func (a *Agent) schedule() *metrics.Schedule {
	if s := a.metricsPlan.Load(); s != nil {
		return s
	}
	return metrics.DefaultSchedule()
}

// setMetricsPolicy stores the local restriction (policy.toml [metrics]) and logs a change.
func (a *Agent) setMetricsPolicy(m policy.Metrics) {
	old := a.metricsPol.Swap(&m)
	if old != nil && old.Enabled == m.Enabled && old.Services == m.Services && old.Ports == m.Ports &&
		slices.Equal(old.ExcludeServices, m.ExcludeServices) && old.Traffic == m.Traffic &&
		old.TrafficSources == m.TrafficSources && slices.Equal(old.ExcludeSites, m.ExcludeSites) &&
		slices.Equal(old.TrustedProxies, m.TrustedProxies) && old.SSH == m.SSH {
		return
	}
	switch {
	case !m.Enabled:
		a.Log.Info("server health metrics are switched off in policy.toml; nothing is sampled or sent")
	case old != nil || !m.Services || !m.Ports || len(m.ExcludeServices) > 0 || !m.Traffic || !m.TrafficSources ||
		len(m.ExcludeSites) > 0 || len(m.TrustedProxies) > 0 || !m.SSH:
		a.Log.Info("server health metrics local restriction", "services", m.Services, "exclude_services", m.ExcludeServices,
			"ports", m.Ports, "traffic", m.Traffic, "traffic_sources", m.TrafficSources, "exclude_sites", m.ExcludeSites,
			"trusted_proxies", m.TrustedProxies, "ssh", m.SSH)
	}
}

// metricsPolicy returns the local restriction; without one everything the plan asks for is sampled.
func (a *Agent) metricsPolicy() policy.Metrics {
	if m := a.metricsPol.Load(); m != nil {
		return *m
	}
	return policy.Metrics{Enabled: true, Services: true, Ports: true, Traffic: true, TrafficSources: true, SSH: true}
}

// metricsInfo is the heartbeat metrics block.
func (a *Agent) metricsInfo() api.MetricsInfo {
	if sha := a.schedule().SHA256; sha != "" {
		return api.MetricsInfo{PlanSHA256: &sha}
	}
	return api.MetricsInfo{}
}

// applyMetricsPlan stores a plan from the heartbeat response; it takes effect at the next grid instant.
func (a *Agent) applyMetricsPlan(raw json.RawMessage) {
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	p, err := metrics.ParsePlan(raw)
	if err != nil {
		a.Log.Warn("ignoring an invalid monitoring plan from the API", "err", err)
		return
	}
	if p.SHA256 == a.schedule().SHA256 {
		return
	}
	if err := metrics.SavePlan(a.Paths.MetricsPlanFile(), raw); err != nil {
		a.Log.Warn("cannot store the monitoring plan", "err", err)
	}
	a.metricsPlan.Store(p.Schedule())
	a.Log.Info("monitoring plan updated", "sha256", p.SHA256)
}

// nextGrid returns the first grid instant after now.
func nextGrid(now time.Time) time.Time {
	t := now.Unix()/metrics.Grid*metrics.Grid + metrics.Grid
	return time.Unix(t, 0)
}

func (a *Agent) metricsSampleLoop(ctx context.Context) {
	sampler := &metrics.Sampler{Host: a.MetricsHost, Systemd: a.Systemd, Log: a.Log}
	var buf []metrics.Sample
	planSHA := a.schedule().SHA256
	var last int64
	spoolBuf := func(reason string) {
		if len(buf) == 0 {
			return
		}
		inv := sampler.Inventory()
		n, err := a.mspool.Write(buf, &inv, a.Client.Now())
		if err != nil {
			a.Log.Warn("cannot spool metrics batch", "reason", reason, "err", err)
		} else {
			a.Log.Debug("metrics batch spooled", "reason", reason, "batches", n, "samples", len(buf))
		}
		buf = nil
		signal(a.wakeMetrics)
	}
	for {
		now := a.Client.Now()
		at := nextGrid(now)
		if !sleep(ctx, at.Sub(now), nil) {
			spoolBuf("shutdown") // a local write: the samples of the last minutes survive a restart
			return
		}
		// Woke far too late (suspend, clock step): skip this instant rather than stamp a reading with it.
		if late := a.Client.Now().Sub(at); late > 5*time.Second || late < -5*time.Second {
			continue
		}
		t := at.Unix()
		if t <= last { // the clock stepped back or the timer fired early: never stamp an instant twice
			continue
		}
		last = t
		local := a.metricsPolicy()
		if !local.Enabled {
			buf = nil // switched off locally: what was not yet spooled is not sent either
			continue
		}
		sampler.NoServices, sampler.ExcludeServices, sampler.NoPorts = !local.Services, local.ExcludeServices, !local.Ports
		sampler.Traffic, sampler.TrafficLogs = nil, nil
		if local.Traffic {
			sampler.Traffic, sampler.TrafficLogs = a.trafficSummary, a.trafficLogs
		}
		sampler.SSH = a.sshSection
		plan := a.schedule()
		if plan.SHA256 != planSHA {
			planSHA = plan.SHA256
			spoolBuf("plan changed") // the new intervals apply from this instant; nothing waits for the old send time
		}
		if s := sampler.Sample(ctx, t, plan); s != nil {
			buf = append(buf, *s)
		}
		send := int64(plan.SendInterval)
		if len(buf) > 0 && (t%send == 0 || t-buf[0].ObservedAt >= send) {
			spoolBuf("send interval")
		}
	}
}

func (a *Agent) metricsSendLoop(ctx context.Context) {
	b := api.NewBackoff()
	lastEnforce := time.Time{}
	for ctx.Err() == nil {
		if d := a.suspended(); d > 0 {
			if !sleep(ctx, d, nil) {
				return
			}
			continue
		}
		if time.Since(lastEnforce) >= time.Minute {
			lastEnforce = time.Now()
			if n := a.mspool.Enforce(a.Client.Now()); n > 0 {
				a.Log.Warn("metrics spool limit reached (24 hours / 10 MiB); oldest batches dropped", "batches", n)
			}
		}
		if !a.metricsPolicy().Enabled {
			// Switched off locally: nothing leaves the server; spooled batches expire under the 24-hour limit.
			if !sleep(ctx, time.Minute, nil) {
				return
			}
			continue
		}
		_, err := a.mspool.Flush(ctx, a.Client, a.Client.Now)
		var wake <-chan struct{} = a.wakeMetrics
		wait := time.Hour // until the sampler spools the next batch
		switch {
		case err == nil:
			b.Reset()
		case ctx.Err() != nil:
			return
		case errors.Is(err, metrics.ErrStop):
			wait = 0
		default:
			wait, wake = a.backoffFor("metrics", err, b), nil
		}
		if !sleep(ctx, wait, wake) {
			return
		}
	}
}
