package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/apps"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
	"github.com/TowerHound/TowerHound_Agent/internal/version"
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
	maxAppsBody     = 2 << 20 // compressed
	// maxAppsRefused ends a snapshot when the API refuses more than single projects can explain.
	maxAppsRefused = 50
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
		if !pol.Enabled || !pol.Files {
			_ = os.RemoveAll(a.Paths.AppsStateDir())
		}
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
	s := apps.Scanner{Roots: roots, ExcludePaths: pol.ExcludePaths, ExcludePackages: pol.ExcludePackages, SkipDirs: a.MetricsHost.ForeignMounts(),
		Turn: rand.IntN(1 << 20), Settings: pol.Settings}
	if pol.Settings {
		check := &webCheck{agent: version.UserAgent() + " check/" + ulid.New(time.Now())}
		s.UserAgent, s.Sites = check.agent, a.webSites(ctx)
		a.webCheck.Store(check)
		defer func() { a.webCheck.Store(&webCheck{agent: check.agent, until: time.Now().Add(webCheckGrace)}) }()
	}
	if pol.Files {
		if err := os.MkdirAll(a.Paths.AppsStateDir(), 0o700); err != nil {
			a.Log.Warn("PHP files are not watched", "err", err)
		} else {
			s.StateDir = a.Paths.AppsStateDir()
		}
	}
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

// webCheck names the requests the project checks send to this server's own sites, so that the traffic summary and the
// attack detection leave them out. The name is new for every scan: it is in the access logs, where customers can read it.
type webCheck struct {
	agent string
	until time.Time // zero while the scan runs
}

// webCheckGrace is how long after a scan its requests may still come out of the access logs.
const webCheckGrace = 5 * time.Minute

func (a *Agent) webCheckAgent() string {
	if c := a.webCheck.Load(); c != nil && (c.until.IsZero() || time.Now().Before(c.until)) {
		return c.agent
	}
	return ""
}

// webSites lists the sites of the web server on this machine.
func (a *Agent) webSites(ctx context.Context) []apps.Site {
	var out []apps.Site
	for _, v := range a.discoverer().VHosts(ctx) {
		s := apps.Site{Name: v.Name, Root: v.Root}
		for _, l := range v.Listen {
			s.Listen = append(s.Listen, apps.Listen{Addr: l.Addr, TLS: l.TLS})
		}
		out = append(out, s)
	}
	return out
}

// errAppsTooLarge: a body over maxAppsBody, which the API would refuse.
var errAppsTooLarge = errors.New("project too large to send")

// sendApps delivers the snapshot part by part. A part the API refuses is halved until the project it does not take is
// found; that one is left out and the rest still arrives, so that no account can stop the inventory of the others with
// a file of its own. The snapshot ends early when policy.toml changes: what was just excluded must not be sent.
func (a *Agent) sendApps(ctx context.Context, res apps.Result, pol *policy.Apps, b *api.Backoff) error {
	id, at := ulid.New(a.Client.Now()), a.Client.Now().Unix()
	refused := 0
	for todo := splitApps(res.Apps); len(todo) > 0; {
		part := todo[0]
		todo = todo[1:]
		last := len(todo) == 0
		body, err := gzipJSON(api.AppsSnapshot{V: 1, SnapshotID: id, ObservedAt: at, Last: last, Incomplete: res.Incomplete, Apps: part})
		if err != nil {
			return err
		}
		if len(body) > maxAppsBody {
			err = errAppsTooLarge
		} else {
			var stop bool
			if stop, err = a.sendAppsPart(ctx, body, pol, b); stop {
				return err
			}
		}
		if err == nil {
			continue
		}
		if e, ok := api.AsError(err); ok {
			if refused++; e.HTTPStatus != 413 && e.HTTPStatus != 422 || refused > maxAppsRefused {
				return err
			}
		}
		switch len(part) {
		case 0:
			return err
		case 1:
			a.Log.Warn("project left out of the inventory", "path", part[0].Path, "type", part[0].Type, "err", err)
			res.Incomplete = true
			if last {
				todo = [][]apps.App{{}} // the API still needs the end of the snapshot
			}
		default:
			todo = append([][]apps.App{part[:len(part)/2], part[len(part)/2:]}, todo...)
		}
	}
	return nil
}

// sendAppsPart repeats one part until the API answers. It returns stop when the snapshot has ended, and otherwise the
// API's refusal, if any.
func (a *Agent) sendAppsPart(ctx context.Context, body []byte, pol *policy.Apps, b *api.Backoff) (stop bool, err error) {
	for {
		if a.appsPol.Load() != pol || a.appsPlan.Load() == 0 {
			return true, nil // the loop takes a new snapshot if there is still one to take
		}
		err := a.Client.Apps(ctx, body)
		if err == nil {
			b.Reset()
			return false, nil
		}
		if e, ok := api.AsError(err); ok {
			switch e.HTTPStatus {
			case 400, 404, 409, 413, 415, 422:
				return false, err
			}
		}
		if !sleep(ctx, a.backoffFor("apps", err, b), nil) {
			return true, ctx.Err()
		}
	}
}

// splitApps cuts the list into bodies the API accepts; an empty list is one empty part. A project that is too large on
// its own gets a part of its own.
func splitApps(list []apps.App) [][]apps.App {
	parts := [][]apps.App{{}}
	n, size := 0, 0
	for _, app := range list {
		cur, s := len(parts)-1, appSize(app)
		if len(parts[cur]) > 0 && (len(parts[cur]) >= appsPerPart || n+len(app.Packages) > packagesPerPart || size+s > maxAppsBody-1024) {
			parts = append(parts, nil)
			cur, n, size = cur+1, 0, 0
		}
		parts[cur] = append(parts[cur], app)
		n += len(app.Packages)
		size += s
	}
	return parts
}

// appSize is at least the length of the project's JSON. Compression only makes it smaller.
func appSize(app apps.App) int {
	n := 64 + 6*len(app.Path) // a character of the path can become \u003c
	for _, p := range app.Packages {
		n += len(`{"name":"","version":"","dev":true},`) + len(p.Name) + len(p.Version)
	}
	if app.Audit != nil {
		b, _ := json.Marshal(app.Audit)
		n += len(`"audit":,`) + len(b)
	}
	return n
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
