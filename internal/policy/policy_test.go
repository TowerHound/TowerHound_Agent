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
		t.Fatalf("without allow, all six actions expected: %v", full.Allow)
	}
}

func TestInvalidFilesFallBackToMonitor(t *testing.T) {
	dir := t.TempDir()
	// No file means no local restriction: command mode is set in the panel (agent protocol §6.5).
	missing := Load(filepath.Join(dir, "missing.toml"))
	if missing.Mode != ModeManaged || missing.Err != "" || missing.SHA256 != nil || !slices.Equal(missing.Allow, Actions) || missing.Local() {
		t.Fatalf("missing file: %+v", missing)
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
	} {
		p := filepath.Join(dir, "p.toml")
		os.WriteFile(p, []byte(body), 0o644)
		got := Load(p)
		if got.Mode != ModeMonitor || got.Err == "" || got.SHA256 == nil || got.Permits(Quarantine) {
			t.Errorf("%s: did not fall back to the safe default: %+v", name, got)
		}
	}
}
