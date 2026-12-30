package scanner

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLowerDailyScanKeepsOtherLines(t *testing.T) {
	dir := t.TempDir()
	e := Engine{Dir: dir}
	if changed, err := e.LowerDailyScan(); changed || err != nil {
		t.Fatalf("without the file: changed=%v err=%v", changed, err)
	}

	file := filepath.Join(dir, "cron", "conf.engine.cron")
	os.MkdirAll(filepath.Dir(file), 0o755)
	os.WriteFile(filepath.Join(dir, "cron", "custom.cron"), nil, 0o644)
	os.WriteFile(file, []byte("scan_days=3"), 0o640)
	read := func() string { b, _ := os.ReadFile(file); return string(b) }
	if changed, err := e.LowerDailyScan(); !changed || err != nil {
		t.Fatalf("first call: changed=%v err=%v", changed, err)
	}
	if want := "scan_days=3\n" + dailyPriority; read() != want {
		t.Fatalf("got %q, want %q", read(), want)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", st.Mode())
	}
	if changed, err := e.LowerDailyScan(); changed || err != nil {
		t.Fatalf("second call: changed=%v err=%v", changed, err)
	}

	// A block of an earlier version is replaced.
	os.WriteFile(file, []byte("a=1\n"+dailyBegin+"old\n"+dailyEnd+"b=2\n"), 0o640)
	if changed, err := e.LowerDailyScan(); !changed || err != nil {
		t.Fatalf("old block: changed=%v err=%v", changed, err)
	}
	if want := "a=1\nb=2\n" + dailyPriority; read() != want {
		t.Fatalf("got %q, want %q", read(), want)
	}
}

// The job reads the file with ".": what it starts afterwards has the low priority, also where busctl does not work.
func TestDailyPriorityReachesTheScan(t *testing.T) {
	if _, err := exec.LookPath("renice"); err != nil {
		t.Skip("renice is not installed")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "conf"), []byte(dailyPriority), 0o644)
	bin := filepath.Join(dir, "bin")
	os.Mkdir(bin, 0o755)
	os.WriteFile(filepath.Join(bin, "busctl"), []byte("#!/bin/sh\necho \"$@\" >"+dir+"/called\necho failed >&2\nexit 1\n"), 0o755)
	cmd := exec.Command("bash", "-c", `set -u; . "$1"; (nice) & wait; echo "pid $$"`, "job", filepath.Join(dir, "conf"))
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	nice, pid, _ := strings.Cut(strings.TrimSpace(string(out)), "\npid ")
	if nice != "19" {
		t.Fatalf("output %q", out)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "called")); !strings.Contains(string(b), "PIDs au 1 "+pid+" CPUWeight t 10") {
		t.Fatalf("busctl was called with %q", b)
	}
}
