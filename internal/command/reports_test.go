package command

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
)

// listRunner answers the list call with these scans: SCANID => end.
type listRunner map[string]int64

func (l listRunner) Run(context.Context, ...string) ([]byte, error) {
	var items []string
	for id, end := range l {
		items = append(items, fmt.Sprintf(`{"scan_id":%q,"path":"/","completed_epoch":%d}`, id, end))
	}
	return fmt.Appendf(nil, `{"schema_version":"1.0","type":"report_list","active":[],"stopped":[],"reports":[%s]}`, strings.Join(items, ",")), nil
}

func TestKeepReports(t *testing.T) {
	dir, web := t.TempDir(), t.TempDir()
	now := time.Now()
	old := now.AddDate(0, 0, -20)
	os.MkdirAll(sessions(dir), 0o755)
	os.MkdirAll(filepath.Join(dir, "quarantine"), 0o755)
	for _, name := range []string{"open.php", "caf\xe9 \"x\".php", "twice.php"} {
		os.WriteFile(filepath.Join(web, name), nil, 0o644)
	}
	moved := filepath.Join(web, "moved.php")
	os.WriteFile(filepath.Join(dir, "quarantine", "moved.php.7.info"), []byte("# heading\nu:g:644:1:h:1:1:1:"+moved+"\n"), 0o600)
	runner := listRunner{}
	report := func(n int, end int64, hits ...string) string {
		id := fmt.Sprintf("261201-10%02d.%d", n, 100+n)
		runner[id] = end
		text := "#report\tv1\t" + id + "\n"
		for _, h := range hits {
			sig, name, _ := strings.Cut(h, " ")
			text += sig + "\t" + filepath.Join(web, name) + "\t-\thex\n"
		}
		path := filepath.Join(sessions(dir), "session.tsv."+id)
		b := []byte(text)
		if n == 6 { // the engine compresses older ones
			var buf bytes.Buffer
			z := gzip.NewWriter(&buf)
			z.Write(b)
			z.Close()
			path, b = path+".gz", buf.Bytes()
		}
		os.WriteFile(path, b, 0o644)
		os.Chtimes(path, old, old)
		return path
	}
	older := report(1, 1000, "sig.1 open.php", "sig.9 gone.php")
	keep := []string{
		report(2, 2000, "sig.1 open.php"),
		report(3, 900, "sig.2 open.php"), // another detection of the same file, in this report only
		report(4, 800, "sig.1 caf\xe9 \"x\".php"),
		report(5, 700, "sig.1 moved.php"), // it can be restored and quarantined again
		report(6, 600, "sig.5 open.php"),
		report(7, 500, "sig.1 twice.php"),
		report(8, 500, "sig.1 twice.php"), // ended in the same second: which one the panel names is not known
	}
	drop := []string{older, report(9, 3000, "sig.1 gone.php"), report(10, 3100)}
	other := filepath.Join(sessions(dir), "session.tsv.towerhound.x")
	os.WriteFile(other, []byte("sig.1\t"+web+"/open.php\t-\n"), 0o644)
	os.Chtimes(other, old, old)

	x := &Executor{Engine: scanner.Engine{Dir: dir}, Runner: runner}
	n, err := x.KeepReports(context.Background(), now)
	if err != nil || n != len(keep) {
		t.Fatalf("%d renewed, %v", n, err)
	}
	for _, path := range slices.Concat(keep, drop, []string{other}) {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if renewed := now.Sub(st.ModTime()) < time.Hour; renewed != slices.Contains(keep, path) {
			t.Errorf("%s: renewed %v", filepath.Base(path), renewed)
		}
	}
	if n, err := x.KeepReports(context.Background(), now.Add(time.Hour)); n != 0 || err != nil {
		t.Errorf("again: %d renewed, %v", n, err)
	}
	// Once nobody can ask about the file any more, its reports get old.
	os.Remove(filepath.Join(web, "twice.php"))
	if n, err := x.KeepReports(context.Background(), now.AddDate(0, 0, 1)); n != len(keep)-2 || err != nil {
		t.Errorf("without one file: %d renewed, %v", n, err)
	}
	// A damaged report does not keep the others from being renewed.
	os.WriteFile(filepath.Join(sessions(dir), "session.tsv.261201-1100.9.gz"), []byte("no gzip"), 0o644)
	if n, err := x.KeepReports(context.Background(), now.AddDate(0, 0, 2)); n != len(keep)-2 || err == nil {
		t.Errorf("with a damaged one: %d renewed, %v", n, err)
	}
}

func TestKeepReportsBeforeTheFirstScan(t *testing.T) {
	x := &Executor{Engine: scanner.Engine{Dir: t.TempDir()}, Runner: listRunner{}}
	if n, err := x.KeepReports(context.Background(), time.Now()); n != 0 || err != nil {
		t.Fatalf("%d, %v", n, err)
	}
}

func TestRemoveLeftCopies(t *testing.T) {
	dir := t.TempDir()
	q := filepath.Join(dir, "quarantine")
	old := time.Now().AddDate(0, 0, -2)
	for _, name := range []string{".clean-1/file", ".clean-2/file", "a.php.7"} {
		os.MkdirAll(filepath.Dir(filepath.Join(q, name)), 0o700)
		os.WriteFile(filepath.Join(q, name), nil, 0o600)
	}
	for _, name := range []string{".clean-1", "a.php.7"} {
		os.Chtimes(filepath.Join(q, name), old, old)
	}
	x := &Executor{Engine: scanner.Engine{Dir: dir}}
	if err := x.RemoveLeftCopies(time.Now()); err != nil {
		t.Fatal(err)
	}
	if read(filepath.Join(q, ".clean-1/file")) != "-" || read(filepath.Join(q, ".clean-2/file")) != "" || read(filepath.Join(q, "a.php.7")) != "" {
		t.Error("wrong files removed")
	}
}

// The same with a real engine and its real daily job, as root or as a user: TH_TEST_ENGINE is the entry point of an
// installed engine, TH_TEST_DAILY_JOB the command line of the job (it must not update the signatures, before which it
// waits). Everything is four weeks old when the job runs.
func TestDailyJobWithInstalledEngine(t *testing.T) {
	bin, job := os.Getenv("TH_TEST_ENGINE"), strings.Fields(os.Getenv("TH_TEST_DAILY_JOB"))
	if bin == "" || len(job) == 0 {
		t.Skip("TH_TEST_ENGINE and TH_TEST_DAILY_JOB are not set")
	}
	home, _ := os.UserHomeDir()
	web, err := os.MkdirTemp(home, "daily-job-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(web)
	x := &Executor{Engine: scanner.Engine{Dir: filepath.Dir(bin), BinPath: bin}}
	const text = "<?php eval(base64_decode(\"xx\")); // some more text, because very small files are not scanned\n"
	scan := func(names ...string) string {
		t.Helper()
		for _, name := range names {
			if err := os.WriteFile(filepath.Join(web, name), []byte(text), 0o640); err != nil {
				t.Fatal(err)
			}
		}
		out, _ := exec.Command(bin, "-a", web+"/").CombinedOutput()
		m := regexp.MustCompile(`--report ([0-9]{6}-[0-9]{4}\.[0-9]+)`).FindSubmatch(out)
		if m == nil {
			t.Fatalf("no scan: %s", out)
		}
		return string(m[1])
	}
	managed, _ := policy.Parse([]byte(`mode = "managed"`))
	chk := Checker{Policy: managed, ScannerDir: x.Engine.Dir}
	commands := 10
	run := func(action string, args map[string]any) Affected {
		t.Helper()
		commands++
		args["finding_id"] = testCommand
		b, _ := json.Marshal(args)
		id := fmt.Sprintf("01JF9A2C4E6G8J0K2M4P6R8T%02d", commands)
		v, rj := chk.Check(&Payload{V: 1, ID: id, Action: action, Args: b})
		if rj != nil {
			t.Fatalf("%s: %v", action, rj)
		}
		o := x.Execute(context.Background(), id, v)
		if o.Failure != nil {
			t.Fatalf("%s: %v\n%s", action, o.Failure, o.Output)
		}
		return affected(t, o)[0]
	}
	dir, err := x.Engine.SessionDir()
	if err != nil {
		t.Fatal(err)
	}
	report := func(id string) bool { return x.exists(filepath.Join(dir, "session.tsv."+id)) }
	temp := filepath.Join(x.Engine.Dir, "tmp", ".left-by-a-scan")
	age := func(root string) {
		at := time.Now().AddDate(0, 0, -28)
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				os.Chtimes(p, at, at)
			}
			return nil
		})
	}
	fourWeeksLater := func() {
		t.Helper()
		os.WriteFile(temp, nil, 0o600)
		for _, d := range []string{dir, x.Engine.QuarantineDir(), filepath.Dir(temp)} {
			age(d)
		}
		if os.Geteuid() == 0 {
			if _, err := x.Engine.SetUpDailyJob(); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := x.KeepReports(context.Background(), time.Now()); err != nil {
			t.Fatal(err)
		}
		// The job does nothing while the scan that the one before has started is running.
		for end := time.Now().Add(2 * time.Minute); x.exists(temp); time.Sleep(time.Second) {
			if time.Now().After(end) {
				t.Fatal("the job did not delete an old temporary file")
			}
			if out, err := exec.Command(job[0], job[1:]...).CombinedOutput(); err != nil {
				t.Logf("daily job: %v %s", err, out)
			}
		}
	}

	earlier := scan("waiting.php")
	id := scan("moved.php")
	moved := run(policy.Quarantine, map[string]any{"scan_id": id, "file": filepath.Join(web, "moved.php")})
	if moved.Status != StatusQuarantined {
		t.Fatalf("quarantine: %+v", moved)
	}
	fourWeeksLater()
	if !x.exists(moved.QuarantinePath) || !x.exists(moved.QuarantinePath+".info") {
		t.Fatal("the job deleted the file from the quarantine")
	}
	if !report(id) || report(earlier) {
		t.Fatalf("latest report there: %v, the one before: %v", report(id), report(earlier))
	}
	back := map[string]any{"file": moved.File, "quarantine_path": moved.QuarantinePath}
	if got := run(policy.Restore, back); got.Status != StatusRestored || read(moved.File) != text {
		t.Fatalf("restore: %+v", got)
	}
	if got := run(policy.Restore, back); got.Status != StatusMissing {
		t.Fatalf("restore of a file that is not in the quarantine: %+v", got)
	}
	for _, name := range []string{"moved.php", "waiting.php"} {
		got := run(policy.Quarantine, map[string]any{"scan_id": id, "file": filepath.Join(web, name)})
		if got.Status != StatusQuarantined {
			t.Fatalf("quarantine with the old report: %+v", got)
		}
		os.Remove(got.QuarantinePath)
		os.Remove(got.QuarantinePath + ".info")
	}
	fourWeeksLater()
	if report(id) {
		t.Error("a report nobody needs any more was kept")
	}
}
