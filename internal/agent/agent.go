// Package agent runs the `towerhound-agent run` loops: heartbeat, command polling, collection/ingest and server
// health metrics.
// The agent listens on no port; all traffic is outbound through api.Client.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/collector"
	"github.com/TowerHound/TowerHound_Agent/internal/command"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/engine"
	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
	"github.com/TowerHound/TowerHound_Agent/internal/iplist"
	"github.com/TowerHound/TowerHound_Agent/internal/ips"
	"github.com/TowerHound/TowerHound_Agent/internal/metrics"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/realtime"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
	"github.com/TowerHound/TowerHound_Agent/internal/siteblock"
	"github.com/TowerHound/TowerHound_Agent/internal/spool"
	"github.com/TowerHound/TowerHound_Agent/internal/sshlog"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
	"github.com/TowerHound/TowerHound_Agent/internal/system"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
	"github.com/TowerHound/TowerHound_Agent/internal/update"
	"github.com/TowerHound/TowerHound_Agent/internal/version"
)

// ExitRevoked protocol §4.2: agent_revoked → exit code 78 (systemd RestartPreventExitStatus=78).
const ExitRevoked = 78

// ErrRevoked means the agent credentials were revoked.
var ErrRevoked = errors.New("agent identity revoked (server was removed from the panel)")

// ErrRestartForUpdate means a verified update was installed; the process exits so systemd starts the new binary.
var ErrRestartForUpdate = errors.New("restarting into the updated binary")

// Agent is the running agent.
type Agent struct {
	Paths       config.Paths
	Config      *config.Agent
	Client      *api.Client
	Engine      scanner.Engine
	Runner      scanner.Runner // Engine if nil
	Probe       hostinfo.Probe
	CommandKeys trust.KeySet
	// Updater handles release offers in heartbeat responses; nil disables self-update (they are only logged).
	Updater *update.Updater
	// CommandScope optionally wraps the engine argv of a command (systemd scope); nil runs it directly.
	CommandScope func(id string, background bool, argv []string) []string
	// CommandTimeouts overrides the per-action timeouts (tests).
	CommandTimeouts map[string]time.Duration
	// MetricsHost and Systemd read the server health metrics; the zero values read the real host.
	MetricsHost metrics.Host
	Systemd     metrics.Systemd
	// AccessLogs finds the web server access logs; nil = the host's real layout.
	AccessLogs *accesslog.Discoverer
	// SSHHost is where failed SSH logins are read from; the zero value is the real host.
	SSHHost sshlog.Host
	// Firewall manages the port access rules (protocol §17); nil in user mode.
	Firewall *firewall.Manager
	// SiteBlocks blocks addresses in the sites of a hosting account (protocol §23); nil as root.
	SiteBlocks *siteblock.Manager
	// Packages works out package updates (protocol §24); Run sets it up, nil in user mode. PackagesHTTP downloads Composer.
	Packages     packagePlanner
	PackagesHTTP *http.Client
	// AppsDelay is the time from the start to the first project inventory; 0 = a random 2 to 10 minutes.
	AppsDelay time.Duration
	// EngineBundle is the scanner engine bundle to keep the engine up to; the zero value is the embedded one (tests).
	EngineBundle engine.Options
	Log          *slog.Logger

	state *state.Store
	spool *spool.Spool
	coll  *collector.Collector

	mspool      *metrics.Spool
	metricsPlan atomic.Pointer[metrics.Schedule]
	metricsPol  atomic.Pointer[policy.Metrics] // local restriction from policy.toml, refreshed every heartbeat
	trafficMu   sync.Mutex
	traffic     *accesslog.Runner // nil while site traffic is not read

	sshMu sync.Mutex
	ssh   *sshlog.Runner // nil while failed SSH logins are not read

	ips        *ips.Engine
	ipsPolicy  atomic.Pointer[ips.Policy] // last policy from the panel; nil without one
	ipsAllowed atomic.Bool                // policy.toml [ips], refreshed every heartbeat
	ipsRunning string                     // version the engine runs ("" = off); used by the traffic loop only
	ipsCleared bool                       // the state file was removed since the scoring went off
	ipsOwnAt   time.Time
	ipsSavedAt time.Time
	// Blocking (§18.7). ipsMayBlock: policy.toml permits firewall changes. contact: start of the last heartbeat the API
	// answered.
	ipsMayBlock   atomic.Bool
	contact       atomic.Pointer[time.Time]
	ipsLoaded     int64 // version of the list in the firewall; this and the next ones: traffic loop only
	ipsLoadedAt   time.Time
	ipsListed     int // addresses in it
	ipsPorts      []firewall.AutoPort
	ipsLoadFailed time.Time
	ipsWokeAt     time.Time
	webPortsMu    sync.Mutex
	webPorts      []firewall.AutoPort
	webPortsAt    time.Time
	streamPorts   []accesslog.WebPort // passed on by nginx to something else; see nginxPasses
	streamAt      time.Time           // zero = not known

	// The list of known bad addresses (§21, iplist.go).
	ipListPolicy atomic.Pointer[iplist.Policy] // last setting from the panel; nil without one
	ipListOffer  atomic.Int64                  // newest list the API has for this server; 0 = none
	ipListMu     sync.Mutex
	ipListNow    api.IPListInfo // what the loop found last
	ipList       ipListState    // used by its loop only

	// Addresses blocked in the sites (§23, siteblocks.go).
	siteBlocksPolicy atomic.Pointer[siteblock.Policy] // last setting from the panel; nil without one
	siteBlocksMu     sync.Mutex
	siteBlocksNow    api.SiteBlocksInfo // what the loop found last

	appsPol  atomic.Pointer[policy.Apps] // policy.toml [apps], refreshed every heartbeat
	appsPlan atomic.Int64                // seconds between two inventories; 0 = the API does not ask for one
	webCheck atomic.Pointer[webCheck]    // the requests of the last project checks to this server's own sites

	System      systemCollector               // takes the inventory of the operating system (§25, system.go); nil in user mode
	SystemDelay time.Duration                 // like AppsDelay
	systemPol   atomic.Pointer[policy.System] // policy.toml [system], refreshed every heartbeat
	systemPlan  atomic.Int64                  // seconds between two inventories; 0 = the API does not ask for one
	systemInfo  systemState                   // the heartbeat's part

	packages packagesState // package updates (§24, packages.go)

	// Real-time protection (§22, realtime.go).
	realtime        atomic.Pointer[realtime.Service] // nil while it does not run
	realtimeWanted  atomic.Bool                      // last setting from the panel
	realtimeAllowed atomic.Bool                      // policy.toml, refreshed every heartbeat
	realtimeRoots   atomic.Pointer[[]string]         // extra_scan_roots
	realtimeMu      sync.Mutex
	realtimeSupport string
	realtimeState   string
	realtimeReason  string

	engineMu    sync.Mutex // held while setup of the scanner engine runs
	refreshDone bool       // refreshScanner; this and the next one: command loop only
	refreshAt   time.Time
	skipMu      sync.Mutex // held while the engine's list of ignored paths is written
	skipFailed  bool

	mu             sync.Mutex
	intervals      api.Intervals
	longPollWait   int
	lastList       *scanner.List
	sendTargets    bool
	suspendedUntil time.Time
	unknownSince   time.Time
	updateLogged   bool
	startedAt      time.Time

	wakeHeartbeat chan struct{}
	wakePoll      chan struct{}
	wakeCollect   chan struct{}
	wakeMetrics   chan struct{}
	wakeApps      chan struct{}
	rescanApps    atomic.Bool // the projects changed: read them now
	wakeSystem    chan struct{}
	wakeIPList    chan struct{}
	wakeRealtime  chan struct{}

	wakeSiteBlocks chan struct{}
	cancel         context.CancelCauseFunc
	revokeOnce     sync.Once
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// sleep waits for d or until woken; returns false if the context is done.
func sleep(ctx context.Context, d time.Duration, wake <-chan struct{}) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
	case <-wake:
	}
	return true
}

// Run starts the loops; returns nil when the context is done and ErrRevoked when the identity is revoked.
func (a *Agent) Run(ctx context.Context) error {
	if b, err := os.ReadFile(a.Paths.RevokedFile()); err == nil {
		a.Log.Error("this server was removed from the panel; to reconnect run `towerhound-agent enroll --token … --reinstall`", "revoked", string(b))
		a.cleanSites()
		return ErrRevoked
	}
	if a.Runner == nil {
		a.Runner = a.Engine
	}
	var err error
	if a.state, err = state.Open(a.Paths.StateFile()); err != nil {
		return err
	}
	if a.spool, err = spool.New(a.Paths.SpoolDir()); err != nil {
		return err
	}
	a.coll = &collector.Collector{Runner: a.Runner, Spool: a.spool, State: a.state, Log: a.Log}
	if a.mspool, err = metrics.NewSpool(a.Paths.MetricsSpoolDir(), a.Log); err != nil {
		return err
	}
	a.loadMetricsPlan()
	local := policy.Load(a.Paths.PolicyFile())
	a.setMetricsPolicy(local.Metrics)
	a.ipsAllowed.Store(local.IPSEnabled)
	a.ipsMayBlock.Store(local.Permits(policy.FirewallApply))
	a.setAppsPolicy(local.Apps)
	a.wakeSystem = make(chan struct{}, 1)
	a.setSystemPolicy(local.System)
	a.wakeRealtime = make(chan struct{}, 1)
	a.setRealtimePolicy(local)
	a.realtimeWanted.Store(readRealtime(a.Paths, a.Config.AgentID).Enabled)
	a.realtimeState, a.realtimeReason = realtime.StateOff, ""
	a.loadIPSPolicy()
	a.loadIPList()
	a.loadSiteBlocks()
	a.wakeSiteBlocks = make(chan struct{}, 1)
	a.intervals = api.DefaultIntervals
	a.startedAt = time.Now()
	a.contact.Store(&a.startedAt)
	a.revokeOnce = sync.Once{}
	a.wakeHeartbeat, a.wakePoll, a.wakeCollect = make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{}, 1)
	a.wakeMetrics, a.wakeApps, a.wakeIPList = make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{}, 1)
	_ = a.state.Update(func(s *state.State) { s.StartedAt = a.startedAt.Unix() })
	if a.Updater != nil {
		a.Updater.Startup(ctx)
	}
	if added, err := ignoreEngineDir(a.Engine, nil); err != nil {
		a.Log.Warn("could not exclude the scanner engine directory from scans", "file", a.Engine.IgnoreListFile(), "err", err)
	} else if added {
		a.Log.Info("scanner engine directory excluded from scans", "file", a.Engine.IgnoreListFile())
	}

	ctx, cancel := context.WithCancelCause(ctx)
	a.cancel = cancel
	defer cancel(nil)
	a.Log.Info("agent started", "version", version.Version, "agent_id", a.Config.AgentID, "api_url", a.Config.APIURL)

	loops := []func(context.Context){a.heartbeatLoop, a.commandLoop, a.collectLoop, a.metricsSampleLoop, a.metricsSendLoop, a.trafficLoop, a.appsLoop, a.sshLoop, a.realtimeLoop, a.scannerCareLoop}
	if a.Firewall != nil {
		a.Firewall.Startup(ctx)
		loops = append(loops, a.firewallLoop, a.ipListLoop)
	}
	if a.Packages == nil && !config.UserMode() {
		a.Packages = a.newPlanner()
	}
	if a.System == nil && !config.UserMode() {
		a.System = system.NewCollector(agentBinary())
	}
	if a.System != nil {
		loops = append(loops, a.systemLoop)
	}
	if a.Packages != nil {
		a.Packages.Clean(ctx) // what the last process of the agent started
		a.packages.recovering = true
		loops = append(loops, a.packagesLoop)
	}
	if a.SiteBlocks != nil {
		loops = append(loops, a.siteBlocksLoop)
	}
	var wg sync.WaitGroup
	for _, loop := range loops {
		wg.Add(1)
		go func() { defer wg.Done(); loop(ctx) }()
	}
	wg.Wait()
	a.packages.wg.Wait()
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, ErrRevoked):
		a.cleanSites()
		return ErrRevoked
	case errors.Is(cause, ErrRestartForUpdate):
		return ErrRestartForUpdate
	}
	return nil
}

func (a *Agent) getIntervals() api.Intervals {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.intervals
}

func (a *Agent) suspended() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return time.Until(a.suspendedUntil)
}

// revoke handles protocol §4.2 agent_revoked: write the revoked file and stop all loops.
func (a *Agent) revoke(e *api.Error) {
	a.revokeOnce.Do(func() { a.doRevoke(e) })
}

func (a *Agent) doRevoke(e *api.Error) {
	msg := fmt.Sprintf("%s %s: %s\n", time.Now().UTC().Format(time.RFC3339), e.Code, e.Message)
	_ = fsutil.WriteFileAtomic(a.Paths.RevokedFile(), []byte(msg), 0o600)
	a.Log.Error("server was removed from the panel; agent is stopping", "code", e.Code)
	a.cancel(ErrRevoked)
}

// backoffFor picks the wait duration per the protocol §4.2 table and updates state where needed.
func (a *Agent) backoffFor(loop string, err error, b *api.Backoff) time.Duration {
	e, ok := api.AsError(err)
	if !ok {
		d := b.Next()
		a.Log.Warn("API unreachable", "loop", loop, "err", err, "retry_in", d.Round(time.Second))
		return d
	}
	if e.Code != api.CodeUnknownAgent {
		a.mu.Lock()
		a.unknownSince = time.Time{}
		a.mu.Unlock()
	}
	var d time.Duration
	switch e.Code {
	case api.CodeAgentRevoked:
		a.revoke(e)
		return 0
	case api.CodeUnknownAgent:
		a.mu.Lock()
		if a.unknownSince.IsZero() {
			a.unknownSince = time.Now()
		}
		since := time.Since(a.unknownSince)
		a.mu.Unlock()
		if since > 24*time.Hour {
			a.revoke(e)
			return 0
		}
		d = b.NextCapped(30 * time.Minute)
	case api.CodeBadSignature:
		d = b.NextCapped(30 * time.Minute)
	case api.CodeRateLimited, api.CodeMaintenance:
		if d = e.RetryAfter(); d == 0 {
			d = b.Next()
		}
	case api.CodeOrganizationSuspended:
		d = time.Hour
		a.mu.Lock()
		a.suspendedUntil = time.Now().Add(d)
		a.mu.Unlock()
	case api.CodeAgentUpgradeRequired:
		signal(a.wakeHeartbeat)
		d = b.Next()
	default:
		d = b.Next()
	}
	a.Log.Warn("API error", "loop", loop, "status", e.HTTPStatus, "code", e.Code, "message", e.Message, "retry_in", d.Round(time.Second))
	return d
}

// ---- heartbeat ----

func (a *Agent) heartbeatLoop(ctx context.Context) {
	b := api.NewBackoff()
	for ctx.Err() == nil {
		wait := time.Duration(a.getIntervals().Heartbeat) * time.Second
		if err := a.heartbeat(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			wait = a.backoffFor("heartbeat", err, b)
			_ = a.state.Update(func(s *state.State) { s.LastHeartbeatErr = err.Error() })
		} else {
			b.Reset()
		}
		if !sleep(ctx, wait, a.wakeHeartbeat) {
			return
		}
	}
}

func (a *Agent) heartbeat(ctx context.Context) error {
	pol := policy.Load(a.Paths.PolicyFile())
	a.setMetricsPolicy(pol.Metrics)
	a.ipsAllowed.Store(pol.IPSEnabled)
	if may := pol.Permits(policy.FirewallApply); a.ipsMayBlock.Swap(may) != may {
		signal(a.wakeSiteBlocks)
	}
	a.setAppsPolicy(pol.Apps)
	a.setSystemPolicy(pol.System)
	a.setRealtimePolicy(pol)
	_ = a.skipServerFiles(pol) // logged
	targets := a.Probe.ScanTargets(pol.ExtraScanRoots)
	sha := hostinfo.TargetsSHA256(targets)
	var lastSHA string
	a.state.View(func(s state.State) { lastSHA = s.ScanTargetsSHA256 })
	a.mu.Lock()
	withItems := sha != lastSHA || a.sendTargets
	a.mu.Unlock()

	req := api.HeartbeatRequest{
		Agent:       a.agentInfo(),
		Host:        a.Probe.Host(),
		Scanner:     a.scannerInfo(ctx),
		Policy:      pol.Info(),
		ScanTargets: hostinfo.BuildScanTargets(targets, withItems),
		Disk:        a.Probe.Disk("/", a.Engine.Dir),
		Spool:       a.spool.Stats(),
		Clock:       api.ClockInfo{OffsetSeconds: a.Client.ClockOffset()},
		Metrics:     a.metricsInfo(),
		Apps:        api.AppsInfo{Enabled: pol.Apps.Enabled},
		Realtime:    a.realtimeInfo(),
		Packages:    a.packagesInfo(pol),
		System:      a.systemBlock(pol),
	}
	var fwSeq int64
	if a.Firewall != nil {
		req.Firewall, fwSeq = a.Firewall.Info(ctx)
		req.IPList = a.ipListInfo()
	}
	if a.SiteBlocks != nil {
		req.SiteBlocks = a.siteBlocksInfo()
	}
	var decisions ips.Delivery
	req.IPS, decisions = a.ipsInfo(ctx)
	started := time.Now()
	resp, err := a.Client.Heartbeat(ctx, req)
	if err != nil {
		if api.IsCode(err, api.CodeOrganizationSuspended) {
			a.applyRealtime(nil) // the plan ended
		}
		return err
	}
	if resp.CommandsEnabled { // otherwise nobody could unblock an address from the panel (§18.7)
		a.contact.Store(&started)
	}
	a.ips.Ack(decisions)
	if a.Firewall != nil {
		a.Firewall.AckEvents(fwSeq)
		// A rule set loaded before this heartbeat started has passed the automatic stage: report it right away.
		if a.Firewall.HeartbeatOK(started) {
			signal(a.wakeHeartbeat)
		}
	}
	a.mu.Lock()
	a.intervals = resp.Intervals.Clamp()
	a.longPollWait = resp.LongPoll.MaxWait
	a.sendTargets = resp.SendScanTargets
	a.suspendedUntil = time.Time{}
	a.unknownSince = time.Time{}
	offered := len(resp.Update) > 0 && string(resp.Update) != "null"
	logUpdate := offered && a.Updater == nil && !a.updateLogged
	if logUpdate {
		a.updateLogged = true
	}
	a.mu.Unlock()
	if logUpdate {
		a.Log.Info("API offered a new version; self-update is disabled in this process")
	}
	if a.Updater != nil {
		a.Updater.Confirm()
		if offered && a.Updater.Offer(ctx, resp.Update) {
			a.cancel(ErrRestartForUpdate)
			return nil
		}
	}
	a.applyMetricsPlan(resp.MetricsPlan)
	a.applyAppsPlan(resp.Apps)
	a.applySystemPlan(resp.System)
	a.applyRealtime(resp.Realtime)
	a.offerIPList(resp)
	var resend []string
	for _, id := range resp.ResendReports {
		if scanner.ValidScanID(id) {
			resend = append(resend, id)
		}
	}
	_ = a.state.Update(func(s *state.State) {
		s.LastHeartbeatAt = time.Now().Unix()
		s.LastHeartbeatErr = ""
		if withItems {
			s.ScanTargetsSHA256 = sha
		}
		for _, id := range resend {
			s.ForgetReport(id)
		}
	})
	if len(resend) > 0 {
		a.Log.Info("API requested reports again", "scan_ids", resend)
		signal(a.wakeCollect)
	}
	if resp.PendingCommands > 0 {
		signal(a.wakePoll)
	}
	a.Log.Debug("heartbeat", "pending_commands", resp.PendingCommands, "targets_sent", withItems)
	return nil
}

func (a *Agent) agentInfo() api.AgentInfo {
	var last *api.UpdateAttempt
	if a.Updater != nil {
		last = a.Updater.Report()
	}
	return api.AgentInfo{
		Version: version.Version, Channel: a.Config.Channel, StartedAt: a.startedAt.Unix(),
		AutoUpdate: a.Config.AutoUpdate, Update: &api.UpdateInfo{LastAttempt: last},
	}
}

// scannerInfo returns scanner info from the last list output; reads it once if not yet available.
func (a *Agent) scannerInfo(ctx context.Context) api.ScannerInfo {
	return ScannerInfo(ctx, a.Engine, a.Runner, a.Paths, a.cachedList)
}

func (a *Agent) cachedList(ctx context.Context) (*scanner.List, error) {
	a.mu.Lock()
	l := a.lastList
	a.mu.Unlock()
	if l != nil {
		return l, nil
	}
	l, err := scanner.ReadList(ctx, a.Runner)
	if err == nil {
		a.setList(l)
	}
	return l, err
}

func (a *Agent) setList(l *scanner.List) {
	a.mu.Lock()
	a.lastList = l
	a.mu.Unlock()
}

// ScannerInfo builds the scanner block for enroll and heartbeat.
func ScannerInfo(ctx context.Context, m scanner.Engine, r scanner.Runner, paths config.Paths, list func(context.Context) (*scanner.List, error)) api.ScannerInfo {
	info := api.ScannerInfo{InstalledByTowerHound: readScannerMeta(paths).InstalledByTowerHound, FileActions: true}
	if !m.Available() {
		return info
	}
	if list == nil {
		list = func(ctx context.Context) (*scanner.List, error) { return scanner.ReadList(ctx, r) }
	}
	l, err := list(ctx)
	if err != nil {
		return info
	}
	str := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	active := len(l.Active)
	info.Available = true
	info.Version, info.SigVersion, info.SchemaVersion = str(l.ScannerVer), str(l.SigVersion), str(l.SchemaVersion)
	info.ActiveScans = &active
	if at, ok := m.SigUpdatedAt(); ok {
		info.SigUpdatedAt = &at
	}
	return info
}

// ---- commands ----

func (a *Agent) commandLoop(ctx context.Context) {
	b := api.NewBackoff()
	for ctx.Err() == nil {
		if d := a.suspended(); d > 0 {
			if !sleep(ctx, d, nil) {
				return
			}
			continue
		}
		a.resendResults(ctx)
		a.refreshScanner(ctx)
		a.mu.Lock()
		wait := a.longPollWait
		a.mu.Unlock()
		env, err := a.Client.NextCommand(ctx, wait)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if !sleep(ctx, a.backoffFor("commands", err, b), nil) {
				return
			}
			continue
		}
		b.Reset()
		if env == nil {
			if !sleep(ctx, time.Duration(a.getIntervals().CommandPoll)*time.Second, a.wakePoll) {
				return
			}
			continue
		}
		a.handleCommand(ctx, env) // then poll again immediately (drain the queue)
	}
}

func (a *Agent) handleCommand(ctx context.Context, env *api.CommandEnvelope) {
	now := a.Client.Now()
	p, rj := command.VerifyEnvelope(env, a.CommandKeys, a.Config.AgentID, now)
	if rj != nil {
		lvl := slog.LevelWarn
		if rj.Code == command.CodeBadSignature || rj.Code == command.CodeWrongAgent {
			lvl = slog.LevelError // security event
		}
		a.Log.Log(ctx, lvl, "command rejected", "id", env.ID, "key_id", env.KeyID, "code", rj.Code, "reason", rj.Message)
		if ulid.Valid(env.ID) {
			a.finish(ctx, env.ID, api.CommandResult{Status: "rejected", FinishedAt: now.Unix(), Error: rj.APIError()})
		}
		return
	}
	by := ""
	if p.RequestedBy != nil {
		by = p.RequestedBy.Name
	}
	a.Log.Info("command received", "id", p.ID, "action", p.Action, "requested_by", by)

	// 6. redelivery: execute at most once.
	var rec *state.Command
	a.state.View(func(s state.State) {
		if c := s.Commands[p.ID]; c != nil {
			cp := *c
			rec = &cp
		}
	})
	if rec != nil {
		if a.packagesBusy(p.ID) {
			return
		}
		if rec.Status == "started" {
			a.finish(ctx, p.ID, api.CommandResult{Status: "failed", StartedAt: rec.At, FinishedAt: now.Unix(),
				Execution: &api.Execution{Argv: []string{"scanner"}},
				Error:     &api.CommandError{Code: command.CodeAgentRestarted, Message: "agent restarted during execution; result unknown"}})
			return
		}
		a.Log.Info("command already processed; resending stored result", "id", p.ID)
		a.send(ctx, p.ID, rec.Result)
		return
	}
	// 7–9. allowlist, policy, arguments.
	chk := command.Checker{Policy: policy.Load(a.Paths.PolicyFile()), ScannerDir: a.Engine.Dir, Home: a.Probe.Home}
	v, rj := chk.Check(p)
	if rj != nil {
		a.Log.Warn("command rejected", "id", p.ID, "action", p.Action, "code", rj.Code, "reason", rj.Message)
		a.finish(ctx, p.ID, api.CommandResult{Status: "rejected", FinishedAt: now.Unix(), Error: rj.APIError()})
		return
	}
	if policy.IsFirewall(v.Action) {
		a.handleFirewall(ctx, p.ID, v, now.Unix())
		return
	}
	if v.Action == policy.IPSPolicy {
		a.handleIPSPolicy(ctx, p.ID, v, now.Unix())
		return
	}
	if v.Action == policy.IPList {
		a.handleIPList(ctx, p.ID, v, now.Unix())
		return
	}
	if v.Action == policy.SiteBlocks {
		a.handleSiteBlocks(ctx, p.ID, v, now.Unix())
		return
	}
	if policy.IsPackages(v.Action) {
		a.handlePackages(ctx, p.ID, v, now.Unix())
		return
	}
	// 10. scanner engine.
	if !a.Engine.Available() {
		a.finish(ctx, p.ID, api.CommandResult{Status: "failed", StartedAt: now.Unix(), FinishedAt: now.Unix(),
			Execution: &api.Execution{Argv: v.Argv}, Error: &api.CommandError{Code: command.CodeScannerUnavailable, Message: "scanner engine not found"}})
		return
	}
	// 11. record the command as started (fsync) before anything runs, report running, execute, report the outcome.
	startedAt := now.Unix()
	_ = a.state.Update(func(s *state.State) {
		s.Commands[p.ID] = &state.Command{Status: "started", At: startedAt}
		if v.Action == policy.ScanAll || v.Action == policy.ScanRecent {
			s.LastScanCommandAt = time.Now().Unix()
		}
	})
	running, _ := json.Marshal(api.CommandResult{V: 1, Status: "running", StartedAt: startedAt})
	if err := a.Client.SendResultRaw(ctx, p.ID, running); api.IsCode(err, api.CodeAgentRevoked) {
		e, _ := api.AsError(err)
		a.revoke(e)
		return
	}
	a.Log.Info("command started", "id", p.ID, "action", p.Action)
	x := &command.Executor{Engine: a.Engine, Runner: a.Runner, Wrap: a.CommandScope, Timeouts: a.CommandTimeouts}
	// A command in its own scope is not tied to the agent's lifetime: stopping the agent must not kill a
	// half-finished quarantine. Without a scope the process belongs to the agent and stops with it.
	execCtx := ctx
	if a.CommandScope != nil {
		execCtx = context.WithoutCancel(ctx)
	}
	out := x.Execute(execCtx, p.ID, v)
	res := api.CommandResult{Status: "succeeded", StartedAt: startedAt, FinishedAt: a.Client.Now().Unix(), Result: out.Result,
		Execution: &api.Execution{ExitCode: out.ExitCode, Argv: v.Argv, Output: out.Output, OutputTruncated: out.OutputTruncated}}
	if out.Failure != nil {
		res.Status, res.Error = "failed", out.Failure.APIError()
		a.Log.Warn("command failed", "id", p.ID, "action", p.Action, "code", out.Failure.Code, "reason", out.Failure.Message)
	} else {
		a.Log.Info("command finished", "id", p.ID, "action", p.Action)
	}
	a.finish(ctx, p.ID, res)
	if v.Action == policy.ScanAll || v.Action == policy.ScanRecent || v.Action == policy.Kill {
		signal(a.wakeCollect)
	}
}

// MaxResultBody is the API's limit for a command result body (protocol §1).
const MaxResultBody = 256 << 10

// finish writes the result to disk first (so redelivery sends the identical result), then sends it.
func (a *Agent) finish(ctx context.Context, id string, res api.CommandResult) {
	res.V = 1
	body, err := json.Marshal(res)
	// Escaped output can grow past the limit (control characters); keep its tail.
	for err == nil && len(body) > MaxResultBody && res.Execution != nil && res.Execution.Output != "" {
		out := res.Execution.Output
		res.Execution.Output = strings.ToValidUTF8(out[len(out)/2:], "")
		res.Execution.OutputTruncated = true
		body, err = json.Marshal(res)
	}
	if err != nil {
		a.Log.Error("failed to encode result", "id", id, "err", err)
		return
	}
	_ = a.state.Update(func(s *state.State) {
		s.Commands[id] = &state.Command{Status: "finished", Result: body, At: time.Now().Unix()}
	})
	a.send(ctx, id, body)
}

func (a *Agent) send(ctx context.Context, id string, body []byte) {
	err := a.Client.SendResultRaw(ctx, id, body)
	mark := func(fn func(*state.Command)) {
		_ = a.state.Update(func(s *state.State) {
			if c := s.Commands[id]; c != nil {
				fn(c)
			}
		})
	}
	switch {
	case err == nil:
		mark(func(c *state.Command) { c.Delivered = true })
	case api.IsCode(err, api.CodeNotFound):
		a.Log.Warn("command not found in API; result marked undeliverable", "id", id)
		mark(func(c *state.Command) { c.Undeliverable = true })
	case api.IsCode(err, api.CodeResultConflict):
		a.Log.Warn("command is already in a different terminal state in API", "id", id)
		mark(func(c *state.Command) { c.Delivered = true })
	case api.IsCode(err, api.CodeAgentRevoked):
		e, _ := api.AsError(err)
		a.revoke(e)
	default:
		a.Log.Warn("failed to send command result; will retry", "id", id, "err", err)
	}
}

// resendResults retries undelivered results.
func (a *Agent) resendResults(ctx context.Context) {
	type pending struct {
		id   string
		body []byte
	}
	var ps []pending
	a.state.View(func(s state.State) {
		for id, c := range s.Commands {
			if c.Status == "finished" && !c.Delivered && !c.Undeliverable && len(ps) < 20 {
				ps = append(ps, pending{id, c.Result})
			}
		}
	})
	for _, p := range ps {
		a.send(ctx, p.id, p.body)
	}
}

// ---- collection ----

func (a *Agent) collectLoop(ctx context.Context) {
	b := api.NewBackoff()
	lastPrune := time.Time{}
	for ctx.Err() == nil {
		if d := a.suspended(); d > 0 {
			if !sleep(ctx, d, nil) {
				return
			}
			continue
		}
		res, err := a.coll.Collect(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			a.Log.Warn("failed to collect scanner output", "err", err)
		} else {
			a.setList(res.List)
			if res.Batches > 0 {
				a.Log.Info("ingest batch prepared", "batches", res.Batches, "reports", res.Reports)
			}
		}
		iv := a.getIntervals()
		wait := time.Duration(iv.IngestIdle) * time.Second
		var lastScan int64
		a.state.View(func(s state.State) { lastScan = s.LastScanCommandAt })
		if (res != nil && res.Active) || time.Since(time.Unix(lastScan, 0)) < 2*time.Minute {
			wait = time.Duration(iv.IngestActive) * time.Second
		}
		if _, ferr := a.coll.Flush(ctx, a.Client); ferr != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(ferr, collector.ErrStop) {
				wait = 0
			} else {
				wait = a.backoffFor("ingest", ferr, b)
			}
		} else {
			b.Reset()
		}
		if time.Since(lastPrune) > time.Hour {
			lastPrune = time.Now()
			a.spool.PruneRejected(time.Now())
			_ = a.state.Update(func(s *state.State) { s.Prune(time.Now()) })
		}
		if !sleep(ctx, wait, a.wakeCollect) {
			return
		}
	}
}
