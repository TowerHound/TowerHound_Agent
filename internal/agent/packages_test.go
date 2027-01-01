package agent

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/command"
	"github.com/TowerHound/TowerHound_Agent/internal/packages"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
)

// fakePlanner waits until the test lets it go on.
type fakePlanner struct {
	started chan struct{}
	answer  chan *packages.Error

	settled   []packages.Recovered
	recovered int
}

func (f *fakePlanner) Support() string                        { return "" }
func (f *fakePlanner) PHPVersions() []string                  { return []string{"8.3"} }
func (f *fakePlanner) ComposerInfo(time.Time) (string, int64) { return "2.11.4", 2027010100 }
func (f *fakePlanner) Clean(context.Context)                  {}
func (f *fakePlanner) Prune(time.Time)                        {}
func (f *fakePlanner) Recover(context.Context) ([]packages.Recovered, bool) {
	f.recovered++
	if f.recovered == 1 {
		return f.settled, false
	}
	return nil, false
}
func (f *fakePlanner) Apply(_ context.Context, id string, a packages.ApplyArgs, _ []netip.Prefix) (*packages.Outcome, *packages.Error) {
	out := &packages.Outcome{ChangeID: id, Pages: []packages.Page{{Path: "/", Before: 200, After: 500, Restored: 200}}}
	return out, &packages.Error{Code: packages.CodeRolledBack, Message: a.PlanID}
}
func (f *fakePlanner) Rollback(_ context.Context, id string, _ packages.RollbackArgs) (*packages.Outcome, *packages.Error) {
	return &packages.Outcome{ChangeID: id, Pages: []packages.Page{}}, nil
}
func (f *fakePlanner) Plan(ctx context.Context, id string, _ packages.Args, _ []netip.Prefix) (*packages.Result, *packages.Error) {
	f.started <- struct{}{}
	select {
	case <-ctx.Done():
		return nil, &packages.Error{Code: packages.CodeTimeout}
	case err := <-f.answer:
		if err != nil {
			return nil, err
		}
		return &packages.Result{PlanID: id, Changes: []packages.Change{{Name: "a/b", From: "1.0.0", To: "1.0.1"}}}, nil
	}
}

func TestPackagesPlanRunsBesideTheCommandLoop(t *testing.T) {
	b := newListBench(t)
	f := &fakePlanner{started: make(chan struct{}, 1), answer: make(chan *packages.Error)}
	b.a.Packages = f
	v := &command.Validated{Action: policy.PackagesPlan, Argv: []string{"packages", "all"}, Packages: &packages.Args{Path: "/home/bob", Operation: "all"}}
	result := func(id string) (status string, res api.CommandResult) {
		b.a.state.View(func(s state.State) {
			if c := s.Commands[id]; c != nil {
				status = c.Status
				_ = json.Unmarshal(c.Result, &res)
			}
		})
		return status, res
	}
	const first, second, third = "01JF9A2C4E6G8J0K2M4P6R8T01", "01JF9A2C4E6G8J0K2M4P6R8T02", "01JF9A2C4E6G8J0K2M4P6R8T03"
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	b.a.handlePackages(ctx, first, v, time.Now().Unix()) // returns while the preview runs
	<-f.started
	if s, _ := result(first); s != "started" || !b.a.packagesBusy(first) {
		t.Fatalf("status %q", s)
	}
	b.a.handlePackages(ctx, second, v, time.Now().Unix())
	if _, res := result(second); res.Status != "failed" || res.Error.Code != packages.CodeBusy {
		t.Errorf("a second preview: %+v", res)
	}
	f.answer <- nil
	b.a.packages.wg.Wait()
	_, res := result(first)
	var plan packages.Result
	if err := json.Unmarshal(res.Result, &plan); err != nil || res.Status != "succeeded" || plan.PlanID != first || len(plan.Changes) != 1 {
		t.Errorf("%+v %v", res, err)
	}

	b.a.handlePackages(ctx, second, v, time.Now().Unix())
	<-f.started
	f.answer <- &packages.Error{Code: packages.CodeUnresolvable, Message: "no", Packages: []string{"a/b"}}
	b.a.packages.wg.Wait()
	if _, res := result(second); res.Status != "failed" || res.Error.Code != packages.CodeUnresolvable || len(res.Error.Packages) != 1 {
		t.Errorf("%+v", res)
	}

	b.a.handlePackages(ctx, third, v, time.Now().Unix())
	<-f.started
	cancel()
	b.a.packages.wg.Wait()
	if _, res := result(third); res.Status != "failed" || res.Error.Code != command.CodeAgentRestarted {
		t.Errorf("agent stopped: %+v", res)
	}
}

func TestPackagesInfo(t *testing.T) {
	b := newListBench(t)
	managed := policy.Load("/nonexistent")
	b.a.Packages = nil
	if i := b.a.packagesInfo(managed); i.Supported || i.Reason != packagesUserMode || i.PHP == nil {
		t.Errorf("without root: %+v", i)
	}
	b.a.Packages = &fakePlanner{}
	if i := b.a.packagesInfo(managed); !i.Supported || i.OffBy != "" || i.Composer != "2.11.4" || i.Block != 2027010100 || len(i.PHP) != 1 {
		t.Errorf("%+v", i)
	}
	off, _ := policy.Parse([]byte("[packages]\nenabled = false"))
	if i := b.a.packagesInfo(off); i.OffBy != "policy" {
		t.Errorf("switched off on the server: %+v", i)
	}
}

func TestPackagesApply(t *testing.T) {
	b := newListBench(t)
	b.a.Packages = &fakePlanner{}
	stored := func(id string) (res api.CommandResult) {
		b.a.state.View(func(s state.State) {
			if c := s.Commands[id]; c != nil {
				_ = json.Unmarshal(c.Result, &res)
			}
		})
		return res
	}
	const first, second = "01JF9A2C4E6G8J0K2M4P6R8T01", "01JF9A2C4E6G8J0K2M4P6R8T02"
	b.a.handlePackages(t.Context(), first, &command.Validated{Action: policy.PackagesApply, Argv: []string{"packages", "apply"}, Apply: &packages.ApplyArgs{PlanID: "p"}}, 1)
	b.a.packages.wg.Wait()
	// The panel gets both: that the packages are back, and what the site answered.
	res := stored(first)
	var out packages.Outcome
	if err := json.Unmarshal(res.Result, &out); err != nil || res.Status != "failed" || res.Error.Code != packages.CodeRolledBack || len(out.Pages) != 1 || out.Pages[0].After != 500 {
		t.Errorf("%+v %v", res, err)
	}
	if !b.a.rescanApps.Load() {
		t.Error("the inventory is not read again")
	}
	b.a.handlePackages(t.Context(), second, &command.Validated{Action: policy.PackagesRollback, Argv: []string{"packages", "rollback"}, Rollback: &packages.RollbackArgs{ChangeID: "c"}}, 1)
	b.a.packages.wg.Wait()
	if res := stored(second); res.Status != "succeeded" || res.Error != nil {
		t.Errorf("%+v", res)
	}
}

// TestPackagesSettledAfterRestart: what became of a change the agent was stopped in is reported once it is known, and no
// other answer before.
func TestPackagesSettledAfterRestart(t *testing.T) {
	b := newListBench(t)
	const id, other = "01JF9A2C4E6G8J0K2M4P6R8T01", "01JF9A2C4E6G8J0K2M4P6R8T02"
	b.a.Packages = &fakePlanner{settled: []packages.Recovered{{ID: id, Outcome: &packages.Outcome{ChangeID: id, Pages: []packages.Page{}}}}}
	_ = b.a.state.Update(func(s *state.State) { s.Commands[id] = &state.Command{Status: "started", At: 7} })
	b.a.packages.recovering = true
	if !b.a.packagesBusy(id) {
		t.Error("the command would be reported as lost")
	}
	b.a.handlePackages(t.Context(), other, &command.Validated{Action: policy.PackagesRollback, Argv: []string{"packages", "rollback"}, Rollback: &packages.RollbackArgs{}}, 1)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { b.a.packagesLoop(ctx); close(done) }()
	for range 500 {
		if !b.a.packagesBusy(id) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	b.a.state.View(func(s state.State) {
		var res, refused api.CommandResult
		_ = json.Unmarshal(s.Commands[id].Result, &res)
		_ = json.Unmarshal(s.Commands[other].Result, &refused)
		if s.Commands[id].Status != "finished" || res.Status != "succeeded" || res.StartedAt != 7 {
			t.Errorf("%+v", res)
		}
		if refused.Error == nil || refused.Error.Code != packages.CodeBusy {
			t.Errorf("a command before that: %+v", refused)
		}
	})
}
