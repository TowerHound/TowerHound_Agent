package supervise

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/update"
)

// fakeCrontab is a crontab(1) stand-in that keeps the table in a file; it never touches the real crontab.
func fakeCrontab(t *testing.T, initial string) (Crontab, string) {
	t.Helper()
	dir := t.TempDir()
	table := filepath.Join(dir, "table")
	if initial != "" {
		if err := os.WriteFile(table, []byte(initial), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := filepath.Join(dir, "crontab")
	body := fmt.Sprintf(`#!/bin/sh
case "$1" in
-l) [ -f %[1]q ] || { echo "no crontab for $(id -un)" >&2; exit 1; }; cat %[1]q ;;
-) cat > %[1]q ;;
*) exit 2 ;;
esac
`, table)
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return Crontab{Command: script}, table
}

func testSupervisor(t *testing.T) Supervisor {
	t.Helper()
	base := t.TempDir()
	return Supervisor{
		Bin:       filepath.Join(base, "bin", "towerhound-agent"),
		ConfigDir: filepath.Join(base, "etc"),
		StateDir:  filepath.Join(base, "var"),
	}
}

func TestCronBlockKeepsOtherEntries(t *testing.T) {
	ctx := context.Background()
	own := "MAILTO=\"\"\n*/5 * * * * /home/u/bin/backup.sh\n"
	c, table := fakeCrontab(t, own)
	s := testSupervisor(t)

	changed, err := s.InstallCron(ctx, c)
	if err != nil || !changed {
		t.Fatalf("install: changed=%v err=%v", changed, err)
	}
	b, _ := os.ReadFile(table)
	got := string(b)
	line, _ := s.CronLine()
	if !strings.HasPrefix(got, own) || !strings.Contains(got, CronBegin+"\n"+line+"\n"+CronEnd+"\n") {
		t.Fatalf("crontab after install:\n%s", got)
	}
	if strings.Contains(line, "%") || !strings.Contains(line, " supervise ") || !strings.Contains(line, "|| "+s.Bin+".prev ") {
		t.Fatalf("cron line: %s", line)
	}

	if changed, err := s.InstallCron(ctx, c); err != nil || changed {
		t.Fatalf("second install: changed=%v err=%v", changed, err)
	}
	if b2, _ := os.ReadFile(table); string(b2) != got {
		t.Fatalf("second install rewrote the crontab:\n%s", b2)
	}

	// A block for other paths is replaced, not duplicated.
	s2 := s
	s2.StateDir += "2"
	if changed, err := s2.InstallCron(ctx, c); err != nil || !changed {
		t.Fatalf("install with new paths: changed=%v err=%v", changed, err)
	}
	if b3, _ := os.ReadFile(table); strings.Count(string(b3), CronBegin) != 1 || !strings.HasPrefix(string(b3), own) {
		t.Fatalf("crontab after path change:\n%s", b3)
	}

	if removed, err := s2.RemoveCron(ctx, c); err != nil || !removed {
		t.Fatalf("remove: removed=%v err=%v", removed, err)
	}
	if b4, _ := os.ReadFile(table); string(b4) != own {
		t.Fatalf("crontab after remove: %q, want %q", b4, own)
	}
	if removed, err := s2.RemoveCron(ctx, c); err != nil || removed {
		t.Fatalf("second remove: removed=%v err=%v", removed, err)
	}
}

func TestCronInstallOnEmptyCrontab(t *testing.T) {
	c, table := fakeCrontab(t, "")
	s := testSupervisor(t)
	if _, err := s.InstallCron(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(table)
	if !strings.HasPrefix(string(b), CronBegin+"\n") {
		t.Fatalf("crontab: %q", b)
	}
}

func TestCronReadErrorNeverWrites(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "crontab")
	os.WriteFile(script, []byte("#!/bin/sh\n[ \"$1\" = - ] && touch "+filepath.Join(dir, "written")+"\necho 'proxy failure' >&2\nexit 1\n"), 0o755)
	s := testSupervisor(t)
	if _, err := s.InstallCron(context.Background(), Crontab{Command: script}); err == nil {
		t.Fatal("install succeeded although crontab -l failed")
	}
	if _, err := os.Stat(filepath.Join(dir, "written")); err == nil {
		t.Fatal("crontab was written after a failed read")
	}
}

func TestCronLineRejectsUnsafePaths(t *testing.T) {
	for _, p := range []string{"/home/a b/x", "/home/u/50%/x", "relative/path", "/home/u/$(x)"} {
		s := testSupervisor(t)
		s.StateDir = p
		if _, err := s.CronLine(); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestRunLockIsExclusive(t *testing.T) {
	s := testSupervisor(t)
	if running, err := s.Running(); err != nil || running {
		t.Fatalf("running before lock: %v %v", running, err)
	}
	lock, ok, err := AcquireRunLock(s.StateDir)
	if err != nil || !ok {
		t.Fatalf("acquire: %v %v", ok, err)
	}
	if running, err := s.Running(); err != nil || !running {
		t.Fatalf("running with lock held: %v %v", running, err)
	}
	if _, ok, err := AcquireRunLock(s.StateDir); err != nil || ok {
		t.Fatalf("second acquire: %v %v", ok, err)
	}
	b, _ := os.ReadFile(s.pidFile())
	if strings.TrimSpace(string(b)) != fmt.Sprint(os.Getpid()) {
		t.Fatalf("pid file %q", b)
	}
	lock.Release()
	if running, _ := s.Running(); running {
		t.Fatal("running after release")
	}
}

// fakeAgent writes a binary that behaves like `run`: it records its PID and holds the run lock until it is killed.
func fakeAgent(t *testing.T, s Supervisor) {
	t.Helper()
	os.MkdirAll(filepath.Dir(s.Bin), 0o755)
	body := fmt.Sprintf(`#!/bin/sh
[ "$5" = run ] || exit 2
[ "$%[3]s" = %[4]s ] || exit 3
echo $$ > %[1]q
exec flock -o -n %[2]q sleep 60
`, s.pidFile(), s.lockFile(), Env, EnvValue)
	if err := os.WriteFile(s.Bin, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func waitRunning(t *testing.T, s Supervisor, want bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if running, _ := s.Running(); running == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("running did not become %v", want)
}

func TestTickStartsStopsAndRestarts(t *testing.T) {
	ctx := context.Background()
	s := testSupervisor(t)
	fakeAgent(t, s)
	t.Cleanup(func() { _ = s.Stop(context.Background()) })

	// Not enrolled, or removed from the panel: nothing is started.
	if err := s.Tick(ctx, false, false); err != nil {
		t.Fatal(err)
	}
	if err := s.Tick(ctx, true, true); err != nil {
		t.Fatal(err)
	}
	if running, _ := s.Running(); running {
		t.Fatal("agent started although not enrolled / revoked")
	}

	if err := s.Tick(ctx, true, false); err != nil {
		t.Fatal(err)
	}
	waitRunning(t, s, true)
	pid1, _ := os.ReadFile(s.pidFile())

	// A second tick leaves the running agent alone.
	if err := s.Tick(ctx, true, false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if pid, _ := os.ReadFile(s.pidFile()); string(pid) != string(pid1) {
		t.Fatalf("second tick started another agent: %s -> %s", pid1, pid)
	}

	if err := s.Restart(ctx); err != nil {
		t.Fatal(err)
	}
	waitRunning(t, s, true)
	deadline := time.Now().Add(5 * time.Second)
	for {
		pid, _ := os.ReadFile(s.pidFile())
		if len(pid) > 0 && string(pid) != string(pid1) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("restart did not start a new agent")
		}
		time.Sleep(50 * time.Millisecond)
	}

	if err := s.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if running, _ := s.Running(); running {
		t.Fatal("still running after stop")
	}
}

func writePending(t *testing.T, stateDir string, installedAt time.Time) {
	t.Helper()
	b, _ := json.Marshal(update.State{Pending: &update.Pending{Version: "0.9.0", FromVersion: "0.8.0", InstalledAt: installedAt.Unix()}})
	os.MkdirAll(stateDir, 0o700)
	if err := os.WriteFile(filepath.Join(stateDir, "update.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTickRunsTheGuardOfAnOverdueUpdate(t *testing.T) {
	ctx := context.Background()
	s := testSupervisor(t)
	os.MkdirAll(filepath.Dir(s.Bin), 0o755)
	args := filepath.Join(t.TempDir(), "guard-args")
	os.WriteFile(s.Bin+".prev", []byte("#!/bin/sh\necho \"$@\" > "+args+"\n"), 0o755)
	now := time.Unix(1_800_000_000, 0)
	s.Now = func() time.Time { return now }

	writePending(t, s.StateDir, now.Add(-update.GuardDelay+10*time.Second))
	if err := s.Tick(ctx, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(args); err == nil {
		t.Fatal("guard ran before GuardDelay")
	}

	writePending(t, s.StateDir, now.Add(-update.GuardDelay-time.Second))
	if err := s.Tick(ctx, false, false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(args)
	want := "--config-dir " + s.ConfigDir + " --state-dir " + s.StateDir + " update guard --version 0.9.0 --bin " + s.Bin
	if err != nil || strings.TrimSpace(string(b)) != want {
		t.Fatalf("guard args %q (%v), want %q", b, err, want)
	}
}

func TestRotateLog(t *testing.T) {
	s := testSupervisor(t)
	os.MkdirAll(s.StateDir, 0o700)
	big := strings.Repeat("x", LogMaxBytes)
	os.WriteFile(s.LogFile(), []byte(big), 0o600)
	s.rotateLog()
	if st, _ := os.Stat(s.LogFile()); st.Size() != 0 {
		t.Fatalf("log not truncated: %d", st.Size())
	}
	if st, err := os.Stat(s.LogFile() + ".1"); err != nil || st.Size() != int64(len(big)) {
		t.Fatalf("rotated copy: %v", err)
	}
}
