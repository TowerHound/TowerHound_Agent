package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"math/rand/v2"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/apps"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

// ---- project and package inventory (protocol §19) ----
//
// The API asks for a snapshot every interval in the heartbeat response; policy.toml [apps] can switch it off or leave
// paths and packages out. The scan only reads files (package apps) and runs in its own goroutine: storage that hangs
// stops nothing but the inventory.

const (
	// minAppsInterval bounds how often the API can make the agent walk the disk.
	minAppsInterval = 3600
	// appsCheck is how often the loop looks whether a snapshot is due.
	appsCheck = time.Minute
	// Limits of one POST /apps body (protocol §19.3).
	appsPerPart     = 200
	packagesPerPart = 10_000
)

func (a *Agent) setAppsPolicy(p policy.Apps) {
	old := a.appsPol.Load()
	if old != nil && old.Equal(p) {
		return
	}
	a.appsPol.Store(&p)
	if !p.Enabled {
		a.Log.Info("the project inventory is switched off in policy.toml; no project files are read")
	} else if old != nil {
		a.Log.Info("project inventory local restriction", "exclude_paths", p.ExcludePaths, "exclude_packages", p.ExcludePackages)
	}
}

// applyAppsPlan stores the interval of the heartbeat response; without a block (an older API) there is no inventory.
func (a *Agent) applyAppsPlan(p *api.AppsPlan) {
	var interval int64
	if p != nil && p.Interval > 0 {
		interval = max(int64(p.Interval), minAppsInterval)
	}
	if a.appsPlan.Swap(interval) != interval {
		signal(a.wakeApps)
	}
}

func (a *Agent) appsLoop(ctx context.Context) {
	delay := a.AppsDelay
	if delay == 0 {
		// Spread out, so that a new release does not make every server scan and send at once.
		delay = 2*time.Minute + rand.N(8*time.Minute)
	}
	if !sleep(ctx, delay, nil) {
		return
	}
	b := api.NewBackoff()
	var last time.Time          // when the last snapshot was finished
	var lastPolicy *policy.Apps // the restriction it was taken under
	for ctx.Err() == nil {
		wait := appsCheck
		interval, pol := time.Duration(a.appsPlan.Load())*time.Second, a.appsPol.Load()
		due := last.IsZero() || time.Since(last) >= interval || pol != lastPolicy
		if d := a.suspended(); d > 0 {
			wait = max(wait, d)
		} else if interval > 0 && pol.Enabled && due {
			res, ok := a.scanApps(ctx, *pol)
			if !ok {
				return
			}
			if err := a.sendApps(ctx, res, pol, b); err != nil {
				if ctx.Err() != nil {
					return
				}
				a.Log.Warn("project inventory not accepted; trying again at the next interval", "err", err)
			}
			last, lastPolicy = time.Now(), pol
		}
		if !sleep(ctx, wait, a.wakeApps) {
			return
		}
	}
}

// scanApps runs one scan; false when the agent stops first.
func (a *Agent) scanApps(ctx context.Context, pol policy.Apps) (apps.Result, bool) {
	var roots []string
	for _, t := range a.Probe.ScanTargets(policy.Load(a.Paths.PolicyFile()).ExtraScanRoots) {
		roots = append(roots, t.Path)
	}
	s := apps.Scanner{Roots: roots, ExcludePaths: pol.ExcludePaths, ExcludePackages: pol.ExcludePackages, SkipDirs: a.MetricsHost.ForeignMounts()}
	started := time.Now()
	done := make(chan apps.Result, 1)
	go func() { done <- s.Scan(ctx) }()
	select {
	case <-ctx.Done():
		return apps.Result{}, false
	case res := <-done:
		a.Log.Info("project inventory taken", "projects", len(res.Apps), "directories", res.Dirs, "unreadable", res.Unreadable,
			"incomplete", res.Incomplete, "took", time.Since(started).Round(time.Millisecond))
		return res, ctx.Err() == nil
	}
}

// sendApps delivers the snapshot part by part. A part is repeated until the API answers; an answer that repeating
// cannot change ends the snapshot. It also ends when policy.toml changes: what was just excluded must not be sent.
func (a *Agent) sendApps(ctx context.Context, res apps.Result, pol *policy.Apps, b *api.Backoff) error {
	id, at := ulid.New(a.Client.Now()), a.Client.Now().Unix()
	parts := splitApps(res.Apps)
	for i, part := range parts {
		body, err := gzipJSON(api.AppsSnapshot{V: 1, SnapshotID: id, ObservedAt: at, Last: i == len(parts)-1, Incomplete: res.Incomplete, Apps: part})
		if err != nil {
			return err
		}
		for {
			if a.appsPol.Load() != pol || a.appsPlan.Load() == 0 {
				return nil // the loop takes a new snapshot if there is still one to take
			}
			err := a.Client.Apps(ctx, body)
			if err == nil {
				b.Reset()
				break
			}
			if e, ok := api.AsError(err); ok {
				switch e.HTTPStatus {
				case 400, 404, 409, 413, 415, 422:
					return err
				}
			}
			if !sleep(ctx, a.backoffFor("apps", err, b), nil) {
				return ctx.Err()
			}
		}
	}
	return nil
}

// splitApps cuts the list into bodies the API accepts; an empty list is one empty part.
func splitApps(list []apps.App) [][]apps.App {
	parts := [][]apps.App{{}}
	n := 0
	for _, app := range list {
		cur := len(parts) - 1
		if len(parts[cur]) > 0 && (len(parts[cur]) >= appsPerPart || n+len(app.Packages) > packagesPerPart) {
			parts = append(parts, nil)
			cur, n = cur+1, 0
		}
		parts[cur] = append(parts[cur], app)
		n += len(app.Packages)
	}
	return parts
}

func gzipJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if err := json.NewEncoder(z).Encode(v); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
