package agent

import (
	"context"
	"errors"
	"math/rand/v2"
	"path"
	"slices"
	"sync"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/metrics"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/system"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

// ---- inventory of the operating system (protocol §25) ----
//
// The API asks for it in the heartbeat response; policy.toml [system] can switch it off. It only reads, see package
// system.

const (
	// minSystemInterval bounds how often the API can make the agent start the package manager.
	minSystemInterval = 3600
	// systemCheck is how often the loop looks whether a snapshot is due.
	systemCheck = time.Minute
	// After packages changed on the server the next snapshot does not wait for the interval. systemSettle is how long they
	// must have been left alone, systemPause the least time between two snapshots.
	systemSettle = 2 * time.Minute
	systemPause  = 15 * time.Minute
	// maxSystemBody is the limit of one POST /system body, compressed.
	maxSystemBody = 2 << 20
)

// systemCollector is *system.Collector, or a stand-in of the tests.
type systemCollector interface {
	Support() string
	Collect(ctx context.Context, excludeSites []string) (*system.Snapshot, string, error)
}

// errPolicyChanged: policy.toml cannot be read, or it changed while the snapshot was taken. What it keeps back is then not
// known, so nothing is sent before it is.
var errPolicyChanged = errors.New("policy.toml has changed")

// errSystemTooLarge: a body over maxSystemBody, which the API would refuse.
var errSystemTooLarge = errors.New("the inventory is too large to send")

// systemState keeps the answer of Support for the heartbeat.
type systemState struct {
	mu     sync.Mutex
	reason string
	at     time.Time
}

func (a *Agent) setSystemPolicy(p policy.System) {
	old := a.systemPol.Load()
	if old != nil && old.Equal(p) {
		return
	}
	a.systemPol.Store(&p)
	if !p.Enabled {
		a.Log.Info("the system inventory is switched off in policy.toml; no system packages are read")
	}
	if old != nil {
		signal(a.wakeSystem)
	}
}

// applySystemPlan stores the interval of the heartbeat response; without a block (an older API) there is no inventory.
func (a *Agent) applySystemPlan(p *api.SystemPlan) {
	var interval int64
	if p != nil && p.Interval > 0 {
		interval = max(int64(p.Interval), minSystemInterval)
	}
	if a.systemPlan.Swap(interval) != interval {
		signal(a.wakeSystem)
	}
}

// systemBlock is the heartbeat block; nil in user mode.
func (a *Agent) systemBlock(pol policy.Policy) *api.SystemInfo {
	if a.System == nil {
		return nil
	}
	s := &a.systemInfo
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at.IsZero() || time.Since(s.at) > time.Hour {
		s.reason, s.at = a.System.Support(), time.Now()
	}
	return &api.SystemInfo{Enabled: pol.System.Enabled, Reason: s.reason}
}

func (a *Agent) systemLoop(ctx context.Context) {
	delay := a.SystemDelay
	if delay == 0 {
		// Spread out, so that a new release does not make every server start at once. Not long: after a restart the panel
		// still says that one is needed until this has run.
		delay = time.Minute + rand.N(4*time.Minute)
	}
	if !sleep(ctx, delay, nil) {
		return
	}
	b := api.NewBackoff()
	var last time.Time            // when the last snapshot was finished
	var lastPolicy *policy.System // the restriction it was taken under
	var lastChange int64          // system.Changed() when it was started
	for ctx.Err() == nil {
		wait := systemCheck
		interval, pol := time.Duration(a.systemPlan.Load())*time.Second, a.systemPol.Load()
		change := system.Changed()
		updated := change != lastChange && time.Since(last) >= systemPause && time.Since(time.Unix(0, change)) >= systemSettle
		due := last.IsZero() || time.Since(last) >= interval || pol != lastPolicy || updated
		if d := a.suspended(); d > 0 {
			wait = max(wait, d)
		} else if interval > 0 && pol.Enabled && due && a.System.Support() == "" {
			err := a.sendSystem(ctx, pol, b)
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, errPolicyChanged) {
				a.Log.Info("no system inventory is sent before policy.toml is read again")
			} else {
				if err != nil {
					a.Log.Warn("system inventory failed; trying again at the next interval", "err", err)
				}
				last, lastPolicy, lastChange = time.Now(), pol, change
			}
		}
		if !sleep(ctx, wait, a.wakeSystem) {
			return
		}
	}
}

// sendSystem takes one snapshot and delivers it. It gives up when policy.toml changes meanwhile: what was just switched
// off must not be sent.
func (a *Agent) sendSystem(ctx context.Context, pol *policy.System, b *api.Backoff) error {
	started := time.Now()
	local := policy.Load(a.Paths.PolicyFile())
	if local.Err != "" || !local.System.Enabled {
		return errPolicyChanged
	}
	s, log, err := a.System.Collect(ctx, local.Metrics.ExcludeSites)
	if err != nil {
		if log != "" {
			a.Log.Warn("system inventory", "log", log)
		}
		return err
	}
	if !samePolicy(local, policy.Load(a.Paths.PolicyFile())) {
		return errPolicyChanged
	}
	s.Hold(pol.Exclude)
	// A server that keeps its service states to itself keeps these as well.
	if local.Metrics.Enabled && local.Metrics.Services {
		var skipped []string
		s.Services, skipped = system.OldServices("", func(unit string) bool {
			return metrics.IsCandidate(unit) && metrics.ValidUnit(unit) &&
				!slices.ContainsFunc(local.Metrics.ExcludeServices, func(p string) bool { m, _ := path.Match(p, unit); return m })
		})
		if len(skipped) > 0 {
			a.Log.Warn("the memory map of a process is too long to look for replaced libraries; its service is left out", "services", skipped)
			if len(s.Services) == 0 {
				s.Services = nil // not known, which is not the same as none
			}
		}
	}
	a.Log.Info("system inventory taken", "packages", len(s.Packages), "updates", s.Updates(), "checked", s.Checked, "incomplete", s.Incomplete,
		"took", time.Since(started).Round(time.Millisecond))
	a.Log.Debug("system inventory", "log", log)
	body, err := gzipJSON(api.SystemSnapshot{V: 1, SnapshotID: ulid.New(a.Client.Now()), ObservedAt: a.Client.Now().Unix(), Snapshot: *s})
	if err != nil {
		return err
	}
	if len(body) > maxSystemBody {
		return errSystemTooLarge
	}
	for {
		if a.systemPol.Load() != pol || a.systemPlan.Load() == 0 {
			return nil // the loop takes a new one if there is still one to take
		}
		err := a.Client.System(ctx, body)
		if err == nil {
			b.Reset()
			return nil
		}
		if e, ok := api.AsError(err); ok && slices.Contains([]int{400, 404, 409, 413, 415, 422}, e.HTTPStatus) {
			return err
		}
		if !sleep(ctx, a.backoffFor("system", err, b), nil) {
			return ctx.Err()
		}
	}
}

// samePolicy reports whether both were read from the same content.
func samePolicy(a, b policy.Policy) bool {
	return a.Err == b.Err && (a.SHA256 == nil) == (b.SHA256 == nil) && (a.SHA256 == nil || *a.SHA256 == *b.SHA256)
}
