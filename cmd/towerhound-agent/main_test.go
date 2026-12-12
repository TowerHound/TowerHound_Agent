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
