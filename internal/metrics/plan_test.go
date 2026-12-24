package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const planJSON = `{
  "sha256": "5d1f9c0000000000000000000000000000000000000000000000000000000000",
  "send_interval": 300,
  "defaults": { "system": 60, "filesystem": 900, "interface": 60, "service": 60 },
  "items": [
    { "kind": "filesystem", "target": "/backup", "interval": null, "enabled": false },
    { "kind": "service", "target": "custom-app.service", "interval": 60, "enabled": true },
    { "kind": "service", "target": "nginx.service", "interval": 15, "enabled": true }
  ]
}`

func TestPlanSchedule(t *testing.T) {
	p, err := ParsePlan([]byte(planJSON))
	if err != nil {
		t.Fatal(err)
	}
	s := p.Schedule()
	for _, c := range []struct {
		kind, target string
		want         int
	}{
		{KindSystem, "", 60},
		{KindFilesystem, "/", 900},
		{KindFilesystem, "/backup", 0},
		{KindInterface, "eth0", 60},
		{KindService, "nginx.service", 15},
		{KindService, "custom-app.service", 60},
		{KindService, "sshd.service", 60},
	} {
		if got := s.Interval(c.kind, c.target); got != c.want {
			t.Errorf("%s %q: %d, want %d", c.kind, c.target, got, c.want)
		}
	}
	if s.SendInterval != 300 || s.SHA256 != p.SHA256 {
		t.Fatalf("%+v", s)
	}
	if added := s.AddedServices(); len(added) != 2 {
		t.Fatalf("added %v", added)
	}
	if _, err := ParsePlan([]byte(`{"send_interval":300}`)); err == nil {
		t.Fatal("a plan without sha256 must be refused")
	}
}

func TestPlanClamp(t *testing.T) {
	iv := func(v int) *int { return &v }
	p := &Plan{
		SHA256: strings.Repeat("a", 64), SendInterval: 7,
		Defaults: map[string]*int{KindSystem: nil, KindFilesystem: iv(30), KindInterface: iv(45), KindService: nil},
		Items: []PlanItem{
			{Kind: KindInterface, Target: "eth0", Interval: iv(7200), Enabled: true},
			{Kind: KindService, Target: "custom.service", Interval: iv(1), Enabled: true},
			{Kind: KindService, Target: "other.service", Interval: nil, Enabled: true},
			{Kind: KindSystem, Target: "x", Interval: iv(15), Enabled: true},
			{Kind: "bogus", Target: "x", Interval: iv(15), Enabled: true},
		},
	}
	s := p.Schedule()
	checks := []struct {
		kind, target string
		want         int
	}{
		{KindSystem, "", 60},                // system cannot be disabled
		{KindFilesystem, "/", 60},           // below the filesystem lower bound
		{KindInterface, "eth1", 60},         // 45 is not allowed: next larger value
		{KindInterface, "eth0", 3600},       // above an hour
		{KindService, "nginx.service", 0},   // kind switched off, no item
		{KindService, "custom.service", 15}, // below the service lower bound
		{KindService, "other.service", 60},  // enabled item without interval, kind off: kind default
	}
	for _, c := range checks {
		if got := s.Interval(c.kind, c.target); got != c.want {
			t.Errorf("%s %q: %d, want %d", c.kind, c.target, got, c.want)
		}
	}
	if s.SendInterval != 60 {
		t.Errorf("send interval %d", s.SendInterval)
	}
	if d := DefaultSchedule(); d.Interval(KindSystem, "") != 60 || d.Interval(KindFilesystem, "/") != 300 ||
		d.Interval(KindInterface, "eth0") != 60 || d.Interval(KindService, "x.service") != 60 || d.SendInterval != 300 || d.SHA256 != "" {
		t.Errorf("defaults %+v", d)
	}
}

// fakeHost builds a fake root with /proc, /sys and one interface.
func fakeHost(t *testing.T) Host {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"proc/stat":                     string(fixture(t, "stat-1")),
		"proc/meminfo":                  string(fixture(t, "meminfo")),
		"proc/loadavg":                  "0.42 0.51 0.48 2/345 6789\n",
		"proc/uptime":                   "864000.73 6000000.00\n",
		"proc/self/mountinfo":           "22 1 253:0 / / rw - xfs /dev/root rw\n27 22 253:2 / /var/www/vhosts rw - ext4 /dev/vh rw\n",
		"proc/net/dev":                  string(fixture(t, "net-dev-1")),
		"sys/devices/system/cpu/online": "0-7\n",
	}
	for p, c := range files {
		os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755)
		if err := os.WriteFile(filepath.Join(root, p), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.MkdirAll(filepath.Join(root, "var/www/vhosts"), 0o755)
	fakeNet(t, root, map[string][]string{"lo": nil, "eth0": {"device"}})
	os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755)
	return Host{Root: root}
}

func fakeStat(string) (syscall.Statfs_t, error) {
	return syscall.Statfs_t{Bsize: 4096, Frsize: 4096, Blocks: 1000, Bfree: 400, Bavail: 350, Files: 500, Ffree: 100}, nil
}

// fakeSystemctl answers list-unit-files/list-units/show from a table of unit → "LoadState ActiveState SubState [Id]".
func fakeSystemctl(units map[string]string, calls *[]string) func(ctx context.Context, args ...string) ([]byte, error) {
	return func(_ context.Context, args ...string) ([]byte, error) {
		*calls = append(*calls, args[0])
		var b strings.Builder
		switch args[0] {
		case "list-unit-files":
			for u := range units {
				b.WriteString(u + " enabled enabled\n")
			}
		case "list-units":
		case "show":
			for _, u := range args[4:] {
				f := strings.Fields(units[u])
				if len(f) == 0 {
					f = []string{"not-found", "inactive", "dead"}
				}
				id := u
				if len(f) > 3 {
					id = f[3]
				}
				b.WriteString("Id=" + id + "\nLoadState=" + f[0] + "\nActiveState=" + f[1] + "\nSubState=" + f[2] + "\n\n")
			}
		default:
			return nil, errors.New("unexpected systemctl call")
		}
		return []byte(b.String()), nil
	}
}

func TestSamplerGridSelection(t *testing.T) {
	h := fakeHost(t)
	var calls []string
	units := map[string]string{
		"nginx.service":           "loaded active running",
		"sshd.service":            "loaded active running ssh.service",
		"ssh.service":             "loaded active running",
		"mysqld.service":          "not-found inactive dead",
		"plesk-php83-fpm.service": "loaded failed failed",
	}
	now := time.Unix(1000, 0)
	s := &Sampler{Host: h, Stat: fakeStat, Systemd: Systemd{Root: h.Root, Run: fakeSystemctl(units, &calls)}, Mono: func() time.Time { return now }}
	plan := DefaultSchedule() // system 60, filesystem 300, interface 60, service 60

	// 1796502900 is a multiple of 300: the 60 s and 300 s items meet in one sample.
	t0 := int64(1796502900)
	x := s.Sample(context.Background(), t0, plan)
	if x == nil || x.CPU == nil || x.Memory == nil || len(x.Filesystems) != 2 || len(x.Network) != 1 || x.Services == nil {
		t.Fatalf("first sample %+v", x)
	}
	if x.CPU.PeriodSeconds != nil || x.CPU.UsagePercent != nil || x.CPU.Cores != 8 || x.CPU.Load1 != 0.42 || *x.UptimeSeconds != 864000 {
		t.Fatalf("first cpu %+v", x.CPU)
	}
	if x.Network[0].Interface != "eth0" || x.Network[0].PeriodSeconds != nil {
		t.Fatalf("first network %+v", x.Network)
	}
	var names []string
	for _, u := range x.Services.Units {
		names = append(names, u.Unit+"="+u.ActiveState)
	}
	if strings.Join(names, ",") != "nginx.service=active,plesk-php83-fpm.service=failed,ssh.service=active" {
		t.Fatalf("services %v (aliases collapse, not-found candidates dropped)", names)
	}

	// 60 s later: system, interface and services, no filesystems.
	os.WriteFile(filepath.Join(h.Root, "proc/stat"), fixture(t, "stat-2"), 0o644)
	os.WriteFile(filepath.Join(h.Root, "proc/net/dev"), fixture(t, "net-dev-2"), 0o644)
	now = now.Add(60 * time.Second)
	x = s.Sample(context.Background(), t0+60, plan)
	if x == nil || x.CPU == nil || len(x.Filesystems) != 0 || len(x.Network) != 1 {
		t.Fatalf("second sample %+v", x)
	}
	if *x.CPU.PeriodSeconds != 60 || *x.CPU.UsagePercent != 45 || *x.Network[0].PeriodSeconds != 60 || *x.Network[0].RxBytes != 600000 {
		t.Fatalf("second cpu/net %+v %+v", x.CPU, x.Network[0])
	}

	// 15 s grid instants in between: nothing is due under the default plan.
	if x := s.Sample(context.Background(), t0+75, plan); x != nil {
		t.Fatalf("t+75 must not produce a sample: %+v", x)
	}

	inv := s.Inventory()
	if strings.Join(inv.Filesystems, ",") != "/,/var/www/vhosts" || strings.Join(inv.Interfaces, ",") != "eth0" || len(inv.Services) != 3 {
		t.Fatalf("inventory %+v", inv)
	}
}

func TestSamplerPlanItems(t *testing.T) {
	h := fakeHost(t)
	var calls []string
	units := map[string]string{"nginx.service": "loaded active running", "httpd.service": "loaded active running"}
	s := &Sampler{Host: h, Stat: fakeStat, Systemd: Systemd{Root: h.Root, Run: fakeSystemctl(units, &calls)}}
	p, _ := ParsePlan([]byte(`{"sha256":"` + strings.Repeat("b", 64) + `","send_interval":300,
		"defaults":{"system":60,"filesystem":300,"interface":60,"service":60},
		"items":[{"kind":"service","target":"httpd.service","interval":null,"enabled":false},
		         {"kind":"service","target":"custom-app.service","interval":15,"enabled":true},
		         {"kind":"filesystem","target":"/var/www/vhosts","interval":null,"enabled":false}]}`))
	plan := p.Schedule()
	t0 := int64(1796502915) // a 15 s instant only
	x := s.Sample(context.Background(), t0, plan)
	if x == nil || x.CPU != nil || len(x.Filesystems) != 0 || x.Services == nil || len(x.Services.Units) != 1 || x.Services.Units[0].Unit != "custom-app.service" {
		t.Fatalf("sample %+v", x)
	}
	if u := x.Services.Units[0]; u.ActiveState != UnknownState || u.SubState != "not-found" {
		t.Fatalf("a user-added unit that is not installed must be reported as unknown, not as an error or inactive: %+v", u)
	}
	x = s.Sample(context.Background(), 1796502900, plan)
	if len(x.Filesystems) != 1 || x.Filesystems[0].Mount != "/" {
		t.Fatalf("disabled mount sampled: %+v", x.Filesystems)
	}
	for _, u := range x.Services.Units {
		if u.Unit == "httpd.service" {
			t.Fatal("a unit switched off in the plan must not be sampled")
		}
	}
	inv := s.Inventory()
	if strings.Join(inv.Services, ",") != "custom-app.service,httpd.service,nginx.service" || len(inv.Filesystems) != 2 {
		t.Fatalf("inventory keeps switched-off items: %+v", inv)
	}
}

func TestSamplerWithoutSystemd(t *testing.T) {
	h := fakeHost(t)
	os.RemoveAll(filepath.Join(h.Root, "run/systemd"))
	s := &Sampler{Host: h, Stat: fakeStat, Systemd: Systemd{Root: h.Root, Run: func(context.Context, ...string) ([]byte, error) {
		t.Fatal("systemctl must not run without systemd")
		return nil, nil
	}}}
	x := s.Sample(context.Background(), 1796502900, DefaultSchedule())
	b, _ := json.Marshal(x)
	if !strings.Contains(string(b), `"services":null`) {
		t.Fatalf("services must be null without systemd: %s", b)
	}
	if inv, _ := json.Marshal(s.Inventory()); !strings.Contains(string(inv), `"services":null`) {
		t.Fatalf("inventory %s", inv)
	}
}

func TestSamplerMissingMountIsNotAnError(t *testing.T) {
	h := fakeHost(t)
	var calls []string
	stat := func(p string) (syscall.Statfs_t, error) {
		if strings.HasSuffix(p, "/var/www/vhosts") {
			return syscall.Statfs_t{}, syscall.ENOENT // unmounted between the mountinfo read and statfs
		}
		return fakeStat(p)
	}
	s := &Sampler{Host: h, Stat: stat, Systemd: Systemd{Root: h.Root, Run: fakeSystemctl(map[string]string{}, &calls)}}
	// The plan watches a mount point this server does not have.
	p, _ := ParsePlan([]byte(`{"sha256":"` + strings.Repeat("c", 64) + `","send_interval":300,
		"defaults":{"system":60,"filesystem":300,"interface":60,"service":60},
		"items":[{"kind":"filesystem","target":"/data","interval":60,"enabled":true}]}`))
	x := s.Sample(context.Background(), 1796502900, p.Schedule())
	if x == nil || x.CPU == nil || len(x.Filesystems) != 1 || x.Filesystems[0].Mount != "/" {
		t.Fatalf("missing mounts must be skipped, the rest sampled: %+v", x)
	}
	if inv := s.Inventory(); strings.Join(inv.Filesystems, ",") != "/,/var/www/vhosts" {
		t.Fatalf("inventory lists what is mounted, not what the plan names: %+v", inv)
	}
}

func TestSamplerLocalRestriction(t *testing.T) {
	h := fakeHost(t)
	var calls []string
	units := map[string]string{
		"nginx.service":           "loaded active running",
		"plesk-php83-fpm.service": "loaded active running",
		"plesk-php82-fpm.service": "loaded failed failed",
	}
	s := &Sampler{Host: h, Stat: fakeStat, Systemd: Systemd{Root: h.Root, Run: fakeSystemctl(units, &calls)}}
	p, _ := ParsePlan([]byte(`{"sha256":"` + strings.Repeat("d", 64) + `","send_interval":300,
		"defaults":{"system":60,"filesystem":300,"interface":60,"service":60},
		"items":[{"kind":"service","target":"custom-app.service","interval":60,"enabled":true}]}`))
	plan := p.Schedule()
	units4 := func(x *Sample) string {
		var n []string
		if x != nil && x.Services != nil {
			for _, u := range x.Services.Units {
				n = append(n, u.Unit)
			}
		}
		return strings.Join(n, ",")
	}

	x := s.Sample(context.Background(), 1796502900, plan)
	if got := units4(x); got != "custom-app.service,nginx.service,plesk-php82-fpm.service,plesk-php83-fpm.service" {
		t.Fatalf("without restriction: %s", got)
	}

	// Patterns exclude candidates and units the plan adds, from the samples and from the inventory, at once.
	s.ExcludeServices = []string{"plesk-php*-fpm.service", "custom-app.service"}
	x = s.Sample(context.Background(), 1796502960, plan)
	if got := units4(x); got != "nginx.service" {
		t.Fatalf("excluded units sampled: %s", got)
	}
	if inv := s.Inventory(); strings.Join(inv.Services, ",") != "nginx.service" {
		t.Fatalf("excluded units in the inventory: %+v", inv)
	}

	// Services switched off: no section, an empty (not null) inventory so the API drops the stored states.
	s.NoServices = true
	calls = nil
	x = s.Sample(context.Background(), 1796503020, plan)
	if x == nil || x.CPU == nil || x.Services != nil || len(calls) != 0 {
		t.Fatalf("services read although switched off: %+v, systemctl calls %v", x, calls)
	}
	b, _ := json.Marshal(x)
	if strings.Contains(string(b), "services") {
		t.Fatalf("sample must not carry a services section: %s", b)
	}
	if inv, _ := json.Marshal(s.Inventory()); !strings.Contains(string(inv), `"services":[]`) {
		t.Fatalf("inventory %s", inv)
	}

	// Back on: the unit list is rebuilt.
	s.NoServices, s.ExcludeServices = false, nil
	x = s.Sample(context.Background(), 1796503080, plan)
	if got := units4(x); !strings.Contains(got, "plesk-php83-fpm.service") {
		t.Fatalf("after re-enabling: %s", got)
	}
}

func TestSSHKind(t *testing.T) {
	v := 30
	for name, c := range map[string]struct {
		defaults map[string]*int
		want     int
	}{
		"older API without the kind": {map[string]*int{}, 0},
		"below the lower bound":      {map[string]*int{KindSSH: &v}, 60},
		"switched off":               {map[string]*int{KindSSH: nil}, 0},
	} {
		if n := (&Plan{Defaults: c.defaults}).Schedule().Interval(KindSSH, ""); n != c.want {
			t.Errorf("%s: %d", name, n)
		}
	}
}

func TestTrafficKind(t *testing.T) {
	// An older API that does not know traffic: not sampled.
	if n := (&Plan{Defaults: map[string]*int{}}).Schedule().Interval(KindTraffic, ""); n != 0 {
		t.Fatalf("traffic sampled without the key: %d", n)
	}
	v := 30
	if n := (&Plan{Defaults: map[string]*int{KindTraffic: &v}}).Schedule().Interval(KindTraffic, ""); n != 60 {
		t.Fatalf("traffic interval below the 60 s lower bound: %d", n)
	}
	if n := (&Plan{Defaults: map[string]*int{KindTraffic: nil}}).Schedule().Interval(KindTraffic, ""); n != 0 {
		t.Fatalf("traffic: null must switch it off: %d", n)
	}
}

func TestSamplerTrafficSection(t *testing.T) {
	h := fakeHost(t)
	var calls []string
	s := &Sampler{Host: h, Stat: fakeStat, Systemd: Systemd{Root: h.Root, Run: fakeSystemctl(map[string]string{}, &calls)}}
	var periods []int64
	s.Traffic = func(p int64) *accesslog.Traffic {
		periods = append(periods, p)
		return &accesslog.Traffic{PeriodSeconds: p, Sites: []accesslog.Site{{Domain: "site.example", Requests: 3}}}
	}
	s.TrafficLogs = func() []accesslog.LogInfo { return nil }
	p, _ := ParsePlan([]byte(`{"sha256":"` + strings.Repeat("e", 64) + `","send_interval":300,
		"defaults":{"system":60,"filesystem":null,"interface":null,"service":null,"traffic":300},"items":[]}`))
	plan := p.Schedule()
	if x := s.Sample(context.Background(), 1796502960, plan); x == nil || x.Traffic != nil {
		t.Fatalf("traffic taken off its interval: %+v", x)
	}
	inv := s.Inventory()
	if inv.AccessLogs == nil || len(*inv.AccessLogs) != 0 {
		t.Fatal("inventory must say that no access log was found (an empty list, not a missing key)")
	}
	x := s.Sample(context.Background(), 1796502900, plan)
	if x == nil || x.Traffic == nil || x.Traffic.Sites[0].Requests != 3 || len(periods) != 1 || periods[0] != 300 {
		t.Fatalf("traffic sample %+v periods %v", x, periods)
	}
	s.Traffic = nil
	s.Sample(context.Background(), 1796503200, plan)
	if s.Inventory().AccessLogs != nil {
		t.Fatal("inventory lists access logs while traffic is off")
	}
}
