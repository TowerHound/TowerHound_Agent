package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The agent must never listen on any port (acceptance criterion). Verifies that no module package linked
// into the agent binary contains a listen call and that the development-only mock API is not linked in.
func TestAgentBinaryNeverListens(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}\t{{.Dir}}\t{{.Standard}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	forbidden := regexp.MustCompile(`\bnet\.Listen(TCP|UDP|Unix|Packet|IP|Config)?\b|\.ListenAndServe(TLS)?\(|\bhttp\.Serve(TLS)?\(|\.ServeTLS\(|net\.ListenConfig`)
	scanned := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Split(line, "\t")
		path, dir, std := f[0], f[1], f[2] == "true"
		if path == "net/http/httptest" || strings.HasSuffix(path, "/mockapi") {
			t.Fatalf("%s is linked into the agent binary", path)
		}
		if std || !strings.HasPrefix(path, "github.com/TowerHound/TowerHound_Agent") {
			continue
		}
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			b, _ := os.ReadFile(file)
			if loc := forbidden.Find(b); loc != nil {
				t.Errorf("%s contains a listen call: %s", file, loc)
			}
			scanned++
		}
	}
	if scanned < 10 {
		t.Fatalf("only %d files scanned", scanned)
	}
}

func TestCLIUsageAndStatus(t *testing.T) {
	var o, e bytes.Buffer
	if c := run(nil, &o, &e); c != 2 {
		t.Fatalf("exit code without arguments: %d", c)
	}
	if c := run([]string{"version"}, &o, &e); c != 0 || !strings.Contains(o.String(), "towerhound-agent/") {
		t.Fatalf("version %d %q", c, o.String())
	}
	dir := t.TempDir()
	base := []string{"--config-dir", filepath.Join(dir, "etc"), "--state-dir", filepath.Join(dir, "var")}
	o.Reset()
	if c := run(append(base, "status"), &o, &e); c != 0 || !strings.Contains(o.String(), "Enrollment:   none") {
		t.Fatalf("status %d %q %q", c, o.String(), e.String())
	}
	if c := run(append(base, "run"), &o, &e); c != 1 {
		t.Fatalf("run exit code when not enrolled: %d", c)
	}
	if c := run(append(base, "enroll", "--token", "wrong"), &o, &e); c != 1 {
		t.Fatalf("exit code with invalid token: %d", c)
	}
	if c := run(append(base, "uninstall"), &o, &e); c != 2 {
		t.Fatalf("uninstall exit code without --yes: %d", c)
	}
}

// status shows the scanner engine's state and version, never its install path (text or JSON).
func TestStatusHidesScannerPath(t *testing.T) {
	dir := t.TempDir()
	etc, state, engineDir := filepath.Join(dir, "etc"), filepath.Join(dir, "var"), filepath.Join(dir, "engine-install-dir")
	for _, d := range []string{etc, state, engineDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(engineDir, "entry")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etc, "agent.toml"), []byte("scanner_dir = \""+engineDir+"\"\nscanner_bin = \""+bin+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "scanner.json"), []byte(`{"installed_by_towerhound":true,"version":"2.0.1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"--config-dir", etc, "--state-dir", state, "status"}
	var o, e bytes.Buffer
	if c := run(base, &o, &e); c != 0 || !strings.Contains(o.String(), "Scanner:      installed (2.0.1)\n") {
		t.Fatalf("status %d %q %q", c, o.String(), e.String())
	}
	if strings.Contains(o.String(), "engine-install-dir") {
		t.Fatalf("status shows the engine path: %q", o.String())
	}
	o.Reset()
	if c := run(append(base, "--json"), &o, &e); c != 0 || !strings.Contains(o.String(), `"scanner_version": "2.0.1"`) {
		t.Fatalf("status --json %d %q %q", c, o.String(), e.String())
	}
	if strings.Contains(o.String(), "engine-install-dir") {
		t.Fatalf("status --json shows the engine path: %q", o.String())
	}
}
