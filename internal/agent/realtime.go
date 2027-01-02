package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/engine"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/realtime"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
)

// ---- real-time protection (protocol §22) ----
//
// The panel switches it on per server; the heartbeat response says so every time, so it also ends with the plan. The last
// setting is kept on disk: a restarted agent watches again before it reaches the API, and goes on while it cannot.

const (
	realtimeRetry       = 5 * time.Minute // after it failed
	realtimeRetrySlow   = time.Hour       // while this server cannot do it
	maxRealtimeUnwatch  = 20
	realtimeSetupWithin = 5 * time.Minute
)

// realtimeOffPolicy is api.RealtimeInfo.OffBy while policy.toml keeps the protection off.
const realtimeOffPolicy = "policy"

// storedRealtime is the setting on disk with the last state for `status`. The agent id keeps the setting from surviving a
// move to another account.
type storedRealtime struct {
	AgentID string `json:"agent_id"`
	Enabled bool   `json:"enabled"`
	State   string `json:"state,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

func readRealtime(paths config.Paths, agentID string) storedRealtime {
	var s storedRealtime
	b, err := os.ReadFile(paths.RealtimeFile())
	if err != nil || json.Unmarshal(b, &s) != nil || s.AgentID != agentID {
		return storedRealtime{}
	}
	return s
}

func (a *Agent) saveRealtime() {
	a.realtimeMu.Lock()
	defer a.realtimeMu.Unlock()
	s := storedRealtime{AgentID: a.Config.AgentID, Enabled: a.realtimeWanted.Load(), State: a.realtimeState, Reason: a.realtimeReason}
	b, _ := json.Marshal(s)
	if err := fsutil.WriteFileAtomic(a.Paths.RealtimeFile(), b, 0o600); err != nil {
		a.Log.Warn("cannot store the real-time protection setting", "err", err)
	}
}

// setRealtimePolicy takes over policy.toml: [realtime] enabled, the permission to scan and the extra scan roots.
func (a *Agent) setRealtimePolicy(p policy.Policy) {
	a.realtimeRoots.Store(&p.ExtraScanRoots)
	a.realtimeAllowed.Store(p.RealtimeEnabled && p.Permits(policy.ScanRecent))
	signal(a.wakeRealtime) // with every heartbeat: also looks for new sites
}

// applyRealtime stores the setting of the heartbeat response; without a block (an older API, no plan) it is off.
func (a *Agent) applyRealtime(p *api.RealtimePlan) {
	on := p != nil && p.Enabled
	if a.realtimeWanted.Swap(on) != on {
		a.Log.Info("real-time protection setting changed", "enabled", on)
		a.saveRealtime()
		signal(a.wakeRealtime)
	}
}

// setRealtimeState records the state for the heartbeat and `status`.
func (a *Agent) setRealtimeState(state, reason string) {
	a.realtimeMu.Lock()
	changed := a.realtimeState != state || a.realtimeReason != reason
	a.realtimeState, a.realtimeReason = state, reason
	a.realtimeMu.Unlock()
	if changed {
		a.saveRealtime()
		signal(a.wakeHeartbeat) // the panel shows it right away
	}
}

func (a *Agent) realtimeSupported() (support, reason string) {
	if config.UserMode() {
		return realtime.UserSupport(config.HomeDir())
	}
	return realtime.Support()
}

// realtimeOptions are the options of the service. Without root only the home directory is watched. The files of the agent
// are not, also if extra_scan_roots cover them.
func (a *Agent) realtimeOptions() realtime.Options {
	o := realtime.Options{
		Dir: a.Paths.RealtimeDir(), Engine: a.Engine, Log: a.Log.With("component", "real-time"),
		Own:      []string{QuarantineBackupDir(), a.Paths.ConfigDir, a.Paths.StateDir, a.Engine.Dir},
		Reported: func() { signal(a.wakeCollect) }, Changed: func() { signal(a.wakeRealtime) },
	}
	if config.UserMode() {
		o.Home = config.HomeDir()
		o.Own = append(o.Own, config.UserBaseDir())
	}
	return o
}

func (a *Agent) realtimeLoop(ctx context.Context) {
	support, reason := a.realtimeSupported()
	a.realtimeMu.Lock()
	a.realtimeSupport = support
	a.realtimeMu.Unlock()
	var (
		stop    context.CancelFunc
		done    chan error
		retryAt time.Time
	)
	off := func() {
		if stop != nil {
			stop()
			<-done
			stop, done = nil, nil
			a.realtime.Store(nil)
		}
	}
	defer off()
	for ctx.Err() == nil {
		roots := *a.realtimeRoots.Load()
		switch on := a.realtimeWanted.Load() && a.realtimeAllowed.Load(); {
		case !on:
			off()
			retryAt = time.Time{}
			a.setRealtimeState(realtime.StateOff, "")
		case stop != nil:
			svc := a.realtime.Load()
			svc.Refresh(roots)
			st := svc.Status()
			a.setRealtimeState(st.State, st.Reason)
		case support == realtime.StateUnsupported:
			a.setRealtimeState(support, reason)
		case !a.Engine.Available():
			a.setRealtimeState(realtime.StateError, realtime.ReasonNoScanner)
		case !time.Now().Before(retryAt):
			if !config.UserMode() { // the daily job of a user's engine does not read these settings
				a.realtimeSettings(ctx)
			}
			svc, err := realtime.New(a.realtimeOptions())
			if err != nil {
				retryAt = a.realtimeFailed(err)
				break
			}
			runCtx, cancel := context.WithCancel(ctx)
			stop, done = cancel, make(chan error, 1)
			a.realtime.Store(svc)
			go func() { done <- svc.Run(runCtx, roots) }()
		}
		select {
		case <-ctx.Done():
		case <-a.wakeRealtime:
		case err := <-done:
			stop()
			stop, done = nil, nil
			a.realtime.Store(nil)
			if ctx.Err() == nil {
				if err == nil {
					err = errors.New("stopped unexpectedly")
				}
				retryAt = a.realtimeFailed(err)
			}
		}
	}
}

// realtimeFailed records why the protection does not run and returns when to try again.
func (a *Agent) realtimeFailed(err error) time.Time {
	state, reason := realtime.Classify(err)
	a.Log.Warn("real-time protection is not running", "state", state, "reason", reason, "err", err)
	a.setRealtimeState(state, reason)
	if state == realtime.StateUnsupported {
		return time.Now().Add(realtimeRetrySlow)
	}
	return time.Now().Add(realtimeRetry)
}

// realtimeInfo is the heartbeat block.
func (a *Agent) realtimeInfo() *api.RealtimeInfo {
	info := &api.RealtimeInfo{Enabled: a.realtimeWanted.Load(), UserMode: config.UserMode()}
	if info.Enabled && !a.realtimeAllowed.Load() {
		info.OffBy = realtimeOffPolicy
	}
	a.realtimeMu.Lock()
	info.Support, info.State, info.Reason = a.realtimeSupport, a.realtimeState, a.realtimeReason
	a.realtimeMu.Unlock()
	svc := a.realtime.Load()
	if svc == nil {
		return info
	}
	st := svc.Status()
	if st.State != realtime.StateOff {
		info.State, info.Reason = st.State, st.Reason
	}
	unix := func(t time.Time) int64 {
		if t.IsZero() {
			return 0
		}
		return t.Unix()
	}
	info.Queued, info.Checked, info.Hits = st.Stats.Waiting, st.Stats.Checked, st.Stats.Hits
	info.Failed, info.Dropped, info.LastCheckAt = st.Stats.Failed, st.Stats.Dropped, unix(st.Stats.LastRound)
	info.CatchUp = &api.RealtimeCatchUp{Needed: st.CatchUp.Needed, StartedAt: st.CatchUp.Started, FinishedAt: st.CatchUp.Finished, Failed: st.CatchUp.Failed}
	info.DailyScanSkipped = st.DailySkipped
	if f := st.Folders; f != nil {
		info.Folders = &api.RealtimeFolders{Watched: f.Watched, Limit: f.Limit, LeftOut: f.LeftOut}
	}
	for _, u := range st.Unwatched[:min(len(st.Unwatched), maxRealtimeUnwatch)] {
		info.Unwatched = append(info.Unwatched, api.RealtimeUnwatched{Path: u.Path, Reason: u.Reason})
	}
	for _, f := range st.Unrecorded {
		info.Unrecorded = append(info.Unrecorded, scanner.Printable(f))
	}
	return info
}

// realtimeSettings makes the engine's daily scan cover two days, so that it includes what these rounds missed the day
// before, and keeps their results out of its daily mail. It is done once; a later change on the server is left alone.
func (a *Agent) realtimeSettings(ctx context.Context) {
	a.engineMu.Lock()
	defer a.engineMu.Unlock()
	meta := readScannerMeta(a.Paths)
	if meta.RealtimeSettings {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, realtimeSetupWithin)
	defer cancel()
	o := engineOptions(a.Paths, engine.Options{})
	res, err := engine.Ensure(ctx, o, true, engine.RealtimeSettings)
	if err == nil {
		// A longer period that the server's owner chose stays.
		if from, _ := strconv.Atoi(res.SettingsChanged[engine.ScanDays].From); from > engine.RealtimeScanDays {
			_, err = engine.Ensure(ctx, o, true, []string{fmt.Sprintf("%s=%d", engine.ScanDays, from)})
		}
	}
	if err != nil {
		a.Log.Warn("could not extend the daily scan to two days", "err", err)
		return
	}
	meta.RealtimeSettings = true
	b, _ := json.MarshalIndent(meta, "", "  ")
	if err := fsutil.WriteFileAtomic(a.Paths.ScannerMetaFile(), append(b, '\n'), 0o600); err != nil {
		a.Log.Warn("cannot store the scanner engine state", "err", err)
	}
}

// realtimeStatus is the `status` line.
func realtimeStatus(paths config.Paths, agentID string, p policy.Policy) string {
	s := readRealtime(paths, agentID)
	switch {
	case !s.Enabled:
		return "off"
	case !p.RealtimeEnabled || !p.Permits(policy.ScanRecent):
		return "switched off in policy.toml"
	case s.State == "" || s.State == realtime.StateOff:
		return "starting"
	case s.Reason != "":
		return s.State + " (" + s.Reason + ")"
	}
	return s.State
}
