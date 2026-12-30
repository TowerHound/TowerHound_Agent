package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScopeArgv(t *testing.T) {
	engine := []string{"/opt/engine/scanner", "-b", "-a", "/home/"}
	for weights, want := range map[bool]string{
		true:  "run --scope --quiet --collect --unit=u --description=TowerHound command -p CPUWeight=10 -p IOWeight=10 -- /opt/engine/scanner -b -a /home/",
		false: "run --scope --quiet --collect --unit=u --description=TowerHound command -- /opt/engine/scanner -b -a /home/",
	} {
		if got := strings.Join(scopeArgv("run", "u", weights, engine), " "); got != want {
			t.Errorf("weights=%v: %q", weights, got)
		}
	}
}

func TestSystemdVersion(t *testing.T) {
	for out, want := range map[string]int{
		"systemd 219\n+PAM +AUDIT":             219,
		"systemd 252 (252.39-1~deb12u2)\n+PAM": 252,
		"systemd 239 (239-82.el8_10.5)\n+PAM":  239,
		"systemd-run: unrecognized option":     0,
	} {
		bin := filepath.Join(t.TempDir(), "systemd-run")
		os.WriteFile(bin, []byte("#!/bin/sh\ncat <<'X'\n"+out+"\nX\n"), 0o755)
		if got := systemdVersion(bin); got != want {
			t.Errorf("%q: %d, want %d", out, got, want)
		}
	}
	if got := systemdVersion("/nonexistent"); got != 0 {
		t.Errorf("missing binary: %d", got)
	}
}
