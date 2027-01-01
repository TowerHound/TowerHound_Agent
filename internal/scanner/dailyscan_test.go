package scanner

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSetUpDailyJobKeepsOtherLines(t *testing.T) {
	dir := t.TempDir()
	e := Engine{Dir: dir}
	if changed, err := e.SetUpDailyJob(); changed || err != nil {
		t.Fatalf("without the file: changed=%v err=%v", changed, err)
	}

	file := filepath.Join(dir, "cron", "conf.engine.cron")
	os.MkdirAll(filepath.Dir(file), 0o755)
	os.WriteFile(filepath.Join(dir, "cron", "custom.cron"), nil, 0o644)
	os.WriteFile(file, []byte("scan_days=3"), 0o640)
	read := func() string { b, _ := os.ReadFile(file); return string(b) }
	if changed, err := e.SetUpDailyJob(); !changed || err != nil {
		t.Fatalf("first call: changed=%v err=%v", changed, err)
	}
	if want := "scan_days=3\n" + dailyBlock; read() != want {
		t.Fatalf("got %q, want %q", read(), want)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", st.Mode())
	}
	if changed, err := e.SetUpDailyJob(); changed || err != nil {
		t.Fatalf("second call: changed=%v err=%v", changed, err)
	}

	// A block of an earlier version is replaced.
	os.WriteFile(file, []byte("a=1\n"+dailyBegin+"old\n"+dailyEnd+"b=2\n"), 0o640)
	if changed, err := e.SetUpDailyJob(); !changed || err != nil {
		t.Fatalf("old block: changed=%v err=%v", changed, err)
	}
	if want := "a=1\nb=2\n" + dailyBlock; read() != want {
		t.Fatalf("got %q, want %q", read(), want)
	}
}

// The part of the engine's daily job that deletes old files, after it has read the file.
func TestDailyJobLeavesTheQuarantineAlone(t *testing.T) {
	for _, days := range []string{"", "21", "5"} {
		dir := t.TempDir()
		e := Engine{Dir: dir}
		conf := filepath.Join(dir, "cron", "conf.engine.cron")
		os.MkdirAll(filepath.Dir(conf), 0o755)
		os.WriteFile(conf, []byte("cron_prune_days="+days+"\n"), 0o644)
		if _, err := e.SetUpDailyJob(); err != nil {
			t.Fatal(err)
		}
		limit := 21
		if days == "5" {
			limit = 5
		}
		kept := []string{"quarantine/a b.php.77", "quarantine/a b.php.77.info", "pub/me/quar/b.php.78", "pub/me/quar/b.php.78.info"}
		pruned := []string{"tmp/.list", "sess/session.tsv.1", "pub/me/sess/session.tsv.2", "pub/me/tmp/x"}
		write := func(name string, age int) {
			os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
			os.WriteFile(filepath.Join(dir, name), nil, 0o600)
			at := time.Now().AddDate(0, 0, -age)
			os.Chtimes(filepath.Join(dir, name), at, at)
		}
		for _, name := range kept {
			write(name, 900)
		}
		for _, name := range pruned {
			write(name, limit+2)
			write(name+".new", limit-1)
		}
		job := `find=$(command -v find); varlibpath=$1; tmpdir=$1/tmp; . "$2"
[ -n "$cron_prune_days" ] || cron_prune_days=21
for dir in $tmpdir $varlibpath/sess $varlibpath/quarantine $varlibpath/pub; do $find "$dir" -type f -mtime +${cron_prune_days} -delete; done`
		if out, err := exec.Command("bash", "-c", job, "job", dir, conf).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		for _, name := range append(kept, pruned...) {
			_, err := os.Stat(filepath.Join(dir, name))
			if want := slices.Contains(kept, name); (err == nil) != want {
				t.Errorf("days %q: %s kept: %v, want %v", days, name, err == nil, want)
			}
		}
		for _, name := range pruned {
			if _, err := os.Stat(filepath.Join(dir, name+".new")); err != nil {
				t.Errorf("days %q: %v", days, err)
			}
		}
	}
}

// The job reads the file with ".": what it starts afterwards has the low priority, also where busctl does not work.
func TestDailyPriorityReachesTheScan(t *testing.T) {
	if _, err := exec.LookPath("renice"); err != nil {
		t.Skip("renice is not installed")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "conf"), []byte(dailyBlock), 0o644)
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
