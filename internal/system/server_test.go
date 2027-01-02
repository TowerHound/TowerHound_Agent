package system

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestOnServer takes a real snapshot and proves that no file of the package managers changes. It needs root, systemd and a
// built agent, so it only runs where somebody asks for it:
//
//	TOWERHOUND_SYSTEM_AGENT=/usr/local/bin/towerhound-agent ./system.test -test.v -test.run TestOnServer
//
// It starts itself again as a service like that of the agent: SELinux allows a login more than a service.
func TestOnServer(t *testing.T) {
	exe := os.Getenv("TOWERHOUND_SYSTEM_AGENT")
	if exe == "" || os.Geteuid() != 0 {
		t.Skip("needs root, systemd and TOWERHOUND_SYSTEM_AGENT")
	}
	if os.Getenv("TOWERHOUND_SYSTEM_SERVICE") == "" {
		asService(t)
		return
	}
	c := NewCollector(exe)
	if r := c.Support(); r != "" {
		t.Fatal(r)
	}
	files := func() map[string]string {
		m := map[string]string{}
		for _, dir := range []string{"/etc", "/boot", "/usr/lib/sysimage", "/var/lib/rpm", "/var/lib/dpkg", "/var/lib/apt", "/var/lib/dnf", "/var/cache", "/var/log", "/var/tmp", "/root"} {
			_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
				if err != nil || strings.HasPrefix(p, "/var/log/journal") || strings.HasPrefix(p, "/var/log/audit") || strings.HasPrefix(p, "/var/log/sa") || strings.HasPrefix(p, "/var/log/sysstat") || p == "/var/log/messages" || p == "/var/log/syslog" || p == "/var/log/cron" {
					return nil // systemd notes that a unit ran, cron that a job did, sysstat its samples
				}
				if st, err := os.Lstat(p); err == nil {
					s := st.Sys().(*syscall.Stat_t)
					m[p] = fmt.Sprint(s.Ino, s.Size, s.Mtim, s.Ctim)
				}
				return nil
			})
		}
		return m
	}
	// The same restrictions around a shell: what must not be read cannot be.
	probe := func(script string) string {
		out, log, err := c.run(t.Context(), nil, "/bin/sh", "-c", script)
		if err != nil {
			t.Errorf("%s %v", log, err)
		}
		return strings.TrimSpace(string(out))
	}
	if out := probe(`for f in /etc/shadow /etc/ssh/sshd_config /etc/towerhound /var/lib/towerhound /root/.ssh /root/.bashrc; do head -c1 $f 2>/dev/null | grep -q . && echo "$f"; ls $f/* >/dev/null 2>&1 && echo "$f"; done; echo x 2>/dev/null > /etc/probe && echo writable; test -r /etc/passwd && echo end`); out != "end" {
		t.Errorf("open to the package managers: %s", out)
	}
	// Nor can it end a process of root, where systemd can prevent that.
	if c.version() >= ownPIDs {
		if out := probe(fmt.Sprintf(`kill -0 %d 2>/dev/null && echo open; echo end`, os.Getpid())); out != "end" {
			t.Errorf("other processes are within reach: %s", out)
		}
	}
	before := files()
	started := time.Now()
	s, log, err := c.Collect(context.Background(), nil)
	t.Logf("took %s\n%s", time.Since(started).Round(time.Millisecond), log)
	if err != nil {
		t.Fatal(err)
	}
	if want := bootedAt(""); s.Restart.BootedAt != want {
		t.Errorf("booted at %d, want %d", s.Restart.BootedAt, want)
	}
	after := files()
	for p, v := range after {
		if before[p] != v {
			t.Errorf("changed: %s", p)
		}
		delete(before, p)
	}
	for p := range before {
		t.Errorf("removed: %s", p)
	}
	old, skipped := OldServices("", func(string) bool { return true })
	t.Logf("%d packages, %d updates, checked %v, incomplete %v, %d old services, %d skipped", len(s.Packages), s.Updates(), s.Checked, s.Incomplete, len(old), len(skipped))
	if file := os.Getenv("TOWERHOUND_SYSTEM_OUT"); file != "" {
		b, _ := json.MarshalIndent(s, "", " ")
		_ = os.WriteFile(file, b, 0o600)
	}
}

// asService runs the test in a service with the settings of init/towerhound-agent.service.
func asService(t *testing.T) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join("/run", fmt.Sprintf("towerhound-system-test-%d.log", os.Getpid()))
	defer os.Remove(out)
	args := []string{"--wait", "--quiet", "--collect", "-p", "NoNewPrivileges=yes", "-p", "PrivateTmp=yes", "-p", "ProtectSystem=full",
		"-p", "StandardOutput=file:" + out, "-p", "StandardError=file:" + out, "--setenv=TOWERHOUND_SYSTEM_SERVICE=1"}
	for _, name := range []string{"TOWERHOUND_SYSTEM_AGENT", "TOWERHOUND_SYSTEM_OUT"} {
		args = append(args, "--setenv="+name+"="+os.Getenv(name))
	}
	msg, err := exec.Command(first("/usr/bin/systemd-run", "/bin/systemd-run"), append(args, self, "-test.v", "-test.run", "^TestOnServer$")...).CombinedOutput()
	log, _ := os.ReadFile(out)
	t.Logf("%s%s", msg, log)
	if err != nil {
		t.Errorf("as a service: %v", err)
	}
}
