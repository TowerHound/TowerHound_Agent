package policy

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestExampleFileIsMonitorPlusScan(t *testing.T) {
	p, err := Parse([]byte(ExampleFile))
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != ModeMonitor || !slices.Equal(p.Allow, []string{ScanAll, ScanRecent, Kill}) {
		t.Fatalf("%+v", p)
	}
}

func TestManagedAndAllowIntersection(t *testing.T) {
	p, err := Parse([]byte(`mode = "managed"
allow = ["restore", "scan_all", "quarantine"]
extra_scan_roots = ["/srv/sites/"]`))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Allow, []string{ScanAll, Quarantine, Restore}) {
		t.Fatalf("allow %v", p.Allow)
	}
	if !p.Permits(Quarantine) || p.Permits(Clean) {
		t.Fatal("Permits is wrong")
	}
	if !slices.Equal(p.ExtraScanRoots, []string{"/srv/sites/"}) {
		t.Fatal(p.ExtraScanRoots)
	}
	full, _ := Parse([]byte(`mode = "managed"`))
	if !slices.Equal(full.Allow, Actions) {
		t.Fatalf("without allow, every action expected: %v", full.Allow)
	}
}

func TestInvalidFilesFallBackToMonitor(t *testing.T) {
	dir := t.TempDir()
	// No file means no local restriction: command mode is set in the panel (agent protocol §6.5).
	missing := Load(filepath.Join(dir, "missing.toml"))
	if missing.Mode != ModeManaged || missing.Err != "" || missing.SHA256 != nil || !slices.Equal(missing.Allow, Actions) || missing.Local() {
		t.Fatalf("missing file: %+v", missing)
	}
	if m := missing.Metrics; !m.Enabled || !m.Services || !m.Ports || len(m.ExcludeServices) != 0 {
		t.Fatalf("missing file must not restrict metrics: %+v", m)
	}
	for name, body := range map[string]string{
		"broken toml":    `mode = `,
		"unknown mode":   `mode = "yolo"`,
		"unknown action": `allow = ["exec"]`,
		"unknown key": `mode = "managed"
run_shell = true`,
		"root /":        `extra_scan_roots = ["/"]`,
		"root /home/":   `extra_scan_roots = ["/home/"]`,
		"root relative": `extra_scan_roots = ["srv/"]`,
		"root ..":       `extra_scan_roots = ["/srv/../etc/"]`,
		"metrics key": `[metrics]
disabled = true`,
		"metrics type": `[metrics]
enabled = "no"`,
		"metrics ports type": `[metrics]
ports = 0`,
		"metrics pattern": `[metrics]
exclude_services = ["php[-fpm.service"]`,
		"metrics path": `[metrics]
exclude_services = ["/etc/systemd/system/x.service"]`,
	} {
		p := filepath.Join(dir, "p.toml")
		os.WriteFile(p, []byte(body), 0o644)
		got := Load(p)
		if got.Mode != ModeMonitor || got.Err == "" || got.SHA256 == nil || got.Permits(Quarantine) || got.Metrics.Enabled || got.Metrics.Services || got.Metrics.Ports {
			t.Errorf("%s: did not fall back to the safe default: %+v", name, got)
		}
	}
}

func TestMetricsSection(t *testing.T) {
	p, err := Parse([]byte(ExampleFile))
	if err != nil {
		t.Fatal(err)
	}
	if m := p.Metrics; !m.Enabled || !m.Services || !m.Ports || len(m.ExcludeServices) != 0 {
		t.Fatalf("example file must not restrict metrics: %+v", m)
	}
	// Without a [metrics] table nothing is restricted; a partial table keeps the other defaults.
	p, _ = Parse([]byte(`mode = "managed"`))
	if !p.Metrics.Enabled || !p.Metrics.Services {
		t.Fatalf("%+v", p.Metrics)
	}
	p, err = Parse([]byte(`[metrics]
services = false
exclude_services = ["custom-app.service", "plesk-php*-fpm.service"]`))
	if err != nil {
		t.Fatal(err)
	}
	if m := p.Metrics; !m.Enabled || m.Services || !slices.Equal(m.ExcludeServices, []string{"custom-app.service", "plesk-php*-fpm.service"}) {
		t.Fatalf("%+v", m)
	}
	p, _ = Parse([]byte(`[metrics]
enabled = false`))
	if p.Metrics.Enabled || !p.Metrics.Services {
		t.Fatalf("%+v", p.Metrics)
	}
	p, err = Parse([]byte(`[metrics]
ports = false`))
	if err != nil || !p.Metrics.Enabled || !p.Metrics.Services || p.Metrics.Ports {
		t.Fatalf("ports switch: %+v %v", p.Metrics, err)
	}
}

func TestFirewallPermission(t *testing.T) {
	full, _ := Parse([]byte(`mode = "managed"`))
	if !full.FirewallEnabled || !full.Permits(FirewallApply) || !full.Permits(FirewallConfirm) || !full.Permits(FirewallRollback) {
		t.Fatalf("managed without restriction: %+v", full)
	}
	monitor, _ := Parse([]byte(`mode = "monitor"`))
	if monitor.Permits(FirewallApply) || monitor.Permits(FirewallConfirm) || !monitor.Permits(FirewallRollback) {
		t.Fatal("monitor mode must not load firewall rules, but may roll them back")
	}
	// A file written before the firewall existed lists six actions: firewall_apply stays off.
	old, _ := Parse([]byte(`allow = ["scan_all", "scan_recent", "kill", "quarantine", "clean", "restore"]`))
	if old.Permits(FirewallApply) {
		t.Fatal("firewall_apply permitted without being listed")
	}
	off, err := Parse([]byte("[firewall]\nenabled = false\n"))
	if err != nil || off.FirewallEnabled || off.Permits(FirewallApply) || !off.Permits(ScanAll) {
		t.Fatalf("[firewall] enabled = false: %+v %v", off, err)
	}
	if p := Load(filepath.Join(t.TempDir(), "missing.toml")); !p.FirewallEnabled {
		t.Fatal("no file must not switch the firewall off")
	}
	if p := fallback(nil, "broken"); p.FirewallEnabled {
		t.Fatal("an unreadable file must switch the firewall off")
	}
	if _, err := Parse([]byte("[firewall]\nenable = false\n")); err == nil {
		t.Fatal("unknown key in [firewall] accepted")
	}
	if ex, err := Parse([]byte(ExampleFile)); err != nil || !ex.FirewallEnabled {
		t.Fatal("example file", err)
	}
}

func TestAppsSection(t *testing.T) {
	for _, in := range []string{"", ExampleFile, "[apps]"} {
		if p, err := Parse([]byte(in)); err != nil || !p.Apps.Equal(Apps{Enabled: true, Settings: true, Files: true}) {
			t.Fatalf("%q must not restrict the inventory: %+v %v", in, p.Apps, err)
		}
	}
	p, err := Parse([]byte(`[apps]
exclude_paths = ["/home/bob/private/", "/var/www/vhosts/*.test"]
exclude_packages = ["Acme/*", "@acme/*"]`))
	want := Apps{Enabled: true, Settings: true, Files: true, ExcludePaths: []string{"/home/bob/private", "/var/www/vhosts/*.test"}, ExcludePackages: []string{"acme/*", "@acme/*"}}
	if err != nil || !p.Apps.Equal(want) {
		t.Fatalf("%+v %v", p.Apps, err)
	}
	if p, err := Parse([]byte("[apps]\nenabled = false")); err != nil || p.Apps.Enabled || !p.Metrics.Enabled || !p.IPSEnabled {
		t.Fatalf("%+v %v", p, err)
	}
	if p, err := Parse([]byte("[apps]\nsettings = false")); err != nil || !p.Apps.Enabled || p.Apps.Settings || !p.Apps.Files || p.Apps.Equal(Apps{Enabled: true, Settings: true, Files: true}) {
		t.Fatalf("%+v %v", p, err)
	}
	if p, err := Parse([]byte("[apps]\nfiles = false")); err != nil || !p.Apps.Settings || p.Apps.Files {
		t.Fatalf("%+v %v", p, err)
	}
	for _, bad := range []string{
		"exclude_paths = [\"relative\"]", "exclude_paths = [\"/\"]", "exclude_paths = [\"/a[\"]", "exclude_paths = [\"\"]",
		"exclude_packages = [\"\"]", "exclude_packages = [\"a[\"]", "enable = false",
	} {
		if _, err := Parse([]byte("[apps]\n" + bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if !Load(filepath.Join(t.TempDir(), "missing.toml")).Apps.Enabled {
		t.Fatal("no file must not switch the inventory off")
	}
	if Load(t.TempDir()).Apps.Enabled { // a directory cannot be read: fail safe
		t.Fatal("inventory on after an unreadable policy file")
	}
}

func TestTrafficSection(t *testing.T) {
	p, err := Parse([]byte(ExampleFile))
	if err != nil {
		t.Fatal(err)
	}
	if m := p.Metrics; !m.Traffic || !m.TrafficSources || len(m.ExcludeSites) != 0 || len(m.TrustedProxies) != 0 {
		t.Fatalf("example file must not restrict traffic: %+v", m)
	}
	p, err = Parse([]byte(`[traffic]
sources = false
exclude_sites = ["Staging.Example.com", "*.test"]
trusted_proxies = ["10.0.0.0/8", "192.0.2.10"]`))
	if err != nil {
		t.Fatal(err)
	}
	m := p.Metrics
	if !m.Traffic || m.TrafficSources || !slices.Equal(m.ExcludeSites, []string{"staging.example.com", "*.test"}) ||
		!slices.Equal(m.TrustedProxies, []string{"10.0.0.0/8", "192.0.2.10"}) {
		t.Fatalf("%+v", m)
	}
	for _, bad := range []string{
		"[traffic]\ntrusted_proxies = [\"not-an-ip\"]",
		"[traffic]\nexclude_sites = [\"a/b\"]",
		"[traffic]\nexclude_sites = [\"[\"]",
		"[traffic]\nunknown = 1",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if fb := Load(t.TempDir()); fb.Metrics.Traffic { // a directory cannot be read: fail safe
		t.Fatal("traffic on after an unreadable policy file")
	}
}

func TestSSHSection(t *testing.T) {
	for in, want := range map[string]bool{"": true, "[ssh]": true, "[ssh]\nenabled = true": true, "[ssh]\nenabled = false": false, ExampleFile: true} {
		if p, err := Parse([]byte(in)); err != nil || p.Metrics.SSH != want {
			t.Errorf("%q: %v %v", in, p.Metrics.SSH, err)
		}
	}
	if _, err := Parse([]byte("[ssh]\nenable = false")); err == nil {
		t.Error("unknown key in [ssh] accepted")
	}
	if !Load(filepath.Join(t.TempDir(), "none")).Metrics.SSH {
		t.Error("off without a file")
	}
	if Load(t.TempDir()).Metrics.SSH { // a directory cannot be read: fail safe
		t.Error("on after an unreadable policy file")
	}
}

func TestPackagesPermission(t *testing.T) {
	for body, want := range map[string]bool{
		`mode = "managed"`: true,
		`mode = "monitor"`: false,
		`allow = ["scan_all", "scan_recent", "kill", "quarantine", "clean", "restore", "firewall_apply"]`: false, // from before there were package updates
		"[packages]\nenabled = false\n":                                            false,
		"[packages]\nenabled = true\nallow_hosts = [\"10.0.0.5\", \"fd00::/8\"]\n": true,
		"[apps]\nenabled = false\n":                                                false,
	} {
		p, err := Parse([]byte(body))
		if err != nil || p.Permits(PackagesPlan) != want {
			t.Errorf("%q: %v %v", body, p.Permits(PackagesPlan), err)
		}
		if p.Permits(PackagesApply) != want || p.Permits(PackagesRollback) != want {
			t.Errorf("%q: apply %v, rollback %v", body, p.Permits(PackagesApply), p.Permits(PackagesRollback))
		}
	}
	for _, bad := range []string{"[packages]\nenable = false\n", "[packages]\nallow_hosts = [\"repo.example.com\"]\n", "[packages]\nallow_hosts = [\"127.0.0.1\"]\n"} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if !Load(filepath.Join(t.TempDir(), "missing.toml")).Permits(PackagesPlan) {
		t.Error("no file must not switch package updates off")
	}
	if fallback(nil, "broken").Permits(PackagesPlan) {
		t.Error("an unreadable file must switch package updates off")
	}
}

func TestSystemPolicy(t *testing.T) {
	for _, in := range []string{"", ExampleFile, "[system]"} {
		if p, err := Parse([]byte(in)); err != nil || !p.System.Equal(System{Enabled: true}) {
			t.Fatalf("%q must not restrict the inventory: %+v %v", in, p.System, err)
		}
	}
	p, err := Parse([]byte("[system]\nexclude = [\"mariadb-server*\", \"docker-ce\", \"libstdc++6\"]"))
	if err != nil || !p.System.Equal(System{Enabled: true, Exclude: []string{"mariadb-server*", "docker-ce", "libstdc++6"}}) {
		t.Fatalf("%+v %v", p.System, err)
	}
	if p, err := Parse([]byte("[system]\nenabled = false")); err != nil || p.System.Enabled || !p.Apps.Enabled || !p.PackagesEnabled {
		t.Fatalf("%+v %v", p, err)
	}
	for _, bad := range []string{`exclude = ["["]`, `exclude = [""]`, `exclude = ["a b"]`, `exclude = ["/usr/bin"]`, `auto = true`, `exclude = "curl"`} {
		if _, err := Parse([]byte("[system]\n" + bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if !Load(filepath.Join(t.TempDir(), "missing.toml")).System.Enabled {
		t.Error("no file must not restrict the inventory")
	}
	if Load(t.TempDir()).System.Enabled { // a directory cannot be read: fail safe
		t.Error("an unreadable file must switch the inventory off")
	}
}
