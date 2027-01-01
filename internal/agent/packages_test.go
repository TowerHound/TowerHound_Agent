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
}

func (f *fakePlanner) Support() string                        { return "" }
func (f *fakePlanner) PHPVersions() []string                  { return []string{"8.3"} }
func (f *fakePlanner) ComposerInfo(time.Time) (string, int64) { return "2.11.4", 2027010100 }
func (f *fakePlanner) Clean(context.Context)                  {}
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
