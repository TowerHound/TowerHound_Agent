package command

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
)

// fakeEngine writes a shell script that behaves like the scanner engine for the arguments the executor uses.
// State lives in files under dir: list.json (list output), report.json (report output), quarantine/.
func fakeEngine(t *testing.T, body string) (scanner.Engine, string) {
	t.Helper()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "quarantine"), 0o755)
	script := fmt.Sprintf(`#!/bin/sh
D=%q
if [ "$1" = "--json-report" ]; then
  if [ "$2" = "list" ]; then cat "$D/list.json"; else cat "$D/report.json"; fi
  exit 0
fi
%s
`, dir, body)
	if err := os.WriteFile(filepath.Join(dir, "scanner"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	writeList(t, dir, nil)
	return scanner.Engine{Dir: dir}, dir
}

func writeList(t *testing.T, dir string, active []map[string]any) {
	t.Helper()
	if active == nil {
		active = []map[string]any{}
	}
	b, _ := json.Marshal(map[string]any{"schema_version": "1.0", "type": "report_list", "scanner": map[string]any{"version": "2.0.1"},
		"host": map[string]any{"host_id": "h"}, "active": active, "stopped": []any{}, "reports": []any{}})
	os.WriteFile(filepath.Join(dir, "list.json"), b, 0o644)
}

func writeReport(t *testing.T, dir, scanID string, hits []map[string]any) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"schema_version": "1.0", "reports": []any{map[string]any{"scan_id": scanID, "hits": hits}}})
	os.WriteFile(filepath.Join(dir, "report.json"), b, 0o644)
}

func result(t *testing.T, o Outcome) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(o.Result, &m); err != nil {
		t.Fatalf("result %s: %v", o.Result, err)
	}
	return m
}

func TestExecuteScanFindsStartedScan(t *testing.T) {
	site := t.TempDir() + "/"
	// The engine starts the scan in the background: it shows up in the list a moment later.
	eng, dir := fakeEngine(t, `[ "$1" = "-b" ] && [ "$2" = "-r" ] && [ "$4" = "7" ] || { echo "argv: $*" >&2; exit 2; }
echo "launching scan of $3 to background"
( sleep 0.3; printf '{"schema_version":"1.0","type":"report_list","scanner":{},"host":{},"active":[{"scan_id":"261213-1200.4242","path":"%s","started_epoch":%s}],"stopped":[],"reports":[]}' "$3" "$(date +%s)" > "$D/list.json" ) &
exit 0`)
	_ = dir
	x := &Executor{Engine: eng, PollInterval: 50 * time.Millisecond, ScanLookup: 3 * time.Second}
	o := x.Execute(context.Background(), "01JF9A2C4E6G8J0K2M4P6R8T0V", &Validated{Action: policy.ScanRecent, Path: site, Argv: []string{"scanner", "-b", "-r", site, "7"}})
	if o.Failure != nil || o.ExitCode == nil || *o.ExitCode != 0 {
		t.Fatalf("outcome %+v", o)
	}
	if got := result(t, o)["scan_id"]; got != "261213-1200.4242" {
		t.Fatalf("scan_id %v", got)
	}
	if !strings.Contains(o.Output, "launching scan") {
		t.Fatalf("output %q", o.Output)
	}
}

func TestExecuteScanWithoutMatchReturnsNullScanID(t *testing.T) {
	eng, dir := fakeEngine(t, `exit 0`)
	// A scan of another path, and an older scan of the same path, must not be picked.
	writeList(t, dir, []map[string]any{
		{"scan_id": "261213-1200.1", "path": "/home/other/", "started_epoch": time.Now().Unix()},
		{"scan_id": "261213-1100.2", "path": "/home/site/", "started_epoch": time.Now().Unix() - 3600},
	})
	x := &Executor{Engine: eng, PollInterval: 20 * time.Millisecond, ScanLookup: 100 * time.Millisecond}
	o := x.Execute(context.Background(), "01JF9A2C4E6G8J0K2M4P6R8T0V", &Validated{Action: policy.ScanAll, Path: "/home/site/", Argv: []string{"scanner", "-b", "-a", "/home/site/"}})
	if o.Failure != nil {
		t.Fatal(o.Failure)
	}
	if v, ok := result(t, o)["scan_id"]; !ok || v != nil {
		t.Fatalf("scan_id %v (want null)", v)
	}
}

func TestExecuteQuarantineReportsAffectedFiles(t *testing.T) {
	site := t.TempDir()
	moved, kept, gone, early := filepath.Join(site, "a b:c.php"), filepath.Join(site, "kept.php"), filepath.Join(site, "gone.php"), filepath.Join(site, "early.php")
	for _, f := range []string{moved, kept} {
		os.WriteFile(f, []byte("x"), 0o644)
	}
	// -q moves only the first file and writes the .info metadata (path is the last field, may contain ":").
	eng, dir := fakeEngine(t, fmt.Sprintf(`[ "$1" = "-q" ] || exit 2
mv %q "$D/quarantine/a b:c.php.1234"
printf '# owner:group:mode:size:md5:atime:mtime:ctime:file\nu:g:644:1:h:1:1:1:%%s\n' %q > "$D/quarantine/a b:c.php.1234.info"
echo quarantined`, moved, moved))
	// An older quarantine entry must not be attributed to this command; a hit quarantined during the scan keeps its path.
	os.WriteFile(filepath.Join(dir, "quarantine", "old.9"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "quarantine", "old.9.info"), []byte("u:g:644:1:h:1:1:1:"+kept+"\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "quarantine", "early.5"), []byte("x"), 0o600)
	writeReport(t, dir, "261213-1200.4242", []map[string]any{
		{"file": moved, "signature": "{HEX}php.a"},
		{"file": kept, "signature": "{HEX}php.b"},
		{"file": gone, "signature": "{MD5}c"},
		{"file": early, "signature": "{MD5}d", "quarantined": true, "quarantine_path": filepath.Join(dir, "quarantine", "early.5")},
	})
	x := &Executor{Engine: eng}
	o := x.Execute(context.Background(), "01JF9A2C4E6G8J0K2M4P6R8T0V", &Validated{Action: policy.Quarantine, ScanID: "261213-1200.4242", Argv: []string{"scanner", "-q", "261213-1200.4242"}})
	if o.Failure != nil {
		t.Fatal(o.Failure)
	}
	var r struct {
		Affected []Affected `json:"affected"`
	}
	json.Unmarshal(o.Result, &r)
	want := []Affected{
		{File: moved, Signature: "{HEX}php.a", Status: StatusQuarantined, QuarantinePath: filepath.Join(dir, "quarantine", "a b:c.php.1234")},
		{File: kept, Signature: "{HEX}php.b", Status: StatusUnchanged},
		{File: gone, Signature: "{MD5}c", Status: StatusMissing},
		{File: early, Signature: "{MD5}d", Status: StatusQuarantined, QuarantinePath: filepath.Join(dir, "quarantine", "early.5")},
	}
	if fmt.Sprint(r.Affected) != fmt.Sprint(want) {
		t.Fatalf("affected\n got %+v\nwant %+v", r.Affected, want)
	}
}

func TestExecuteCleanComparesChecksums(t *testing.T) {
	site := t.TempDir()
	changed, same := filepath.Join(site, "changed.php"), filepath.Join(site, "same.php")
	os.WriteFile(changed, []byte("<?php evil(); ?>ok"), 0o644)
	os.WriteFile(same, []byte("ok"), 0o644)
	eng, dir := fakeEngine(t, fmt.Sprintf(`[ "$1" = "-co" ] && [ "$2" = "quarantine_clean=1" ] && [ "$3" = "-n" ] || exit 2
printf ok > %q`, changed))
	writeReport(t, dir, "261213-1200.4242", []map[string]any{{"file": changed, "signature": "a"}, {"file": same, "signature": "b"}, {"file": site + "/none", "signature": "c"}})
	x := &Executor{Engine: eng}
	o := x.Execute(context.Background(), "01JF9A2C4E6G8J0K2M4P6R8T0V", &Validated{Action: policy.Clean, ScanID: "261213-1200.4242", Argv: []string{"scanner", "-co", "quarantine_clean=1", "-n", "261213-1200.4242"}})
	var r struct {
		Affected []Affected `json:"affected"`
	}
	json.Unmarshal(o.Result, &r)
	if o.Failure != nil || len(r.Affected) != 3 || r.Affected[0].Status != StatusCleaned || r.Affected[1].Status != StatusUnchanged || r.Affected[2].Status != StatusMissing {
		t.Fatalf("outcome %+v affected %+v", o.Failure, r.Affected)
	}
}

func TestExecuteRestore(t *testing.T) {
	site := t.TempDir()
	orig := filepath.Join(site, "index.php")
	eng, dir := fakeEngine(t, fmt.Sprintf(`[ "$1" = "-s" ] || exit 2
mv "$2" %q`, orig))
	q := filepath.Join(dir, "quarantine", "index.php.77")
	os.WriteFile(q, []byte("x"), 0o600)
	x := &Executor{Engine: eng}
	o := x.Execute(context.Background(), "01JF9A2C4E6G8J0K2M4P6R8T0V", &Validated{Action: policy.Restore, File: orig, Argv: []string{"scanner", "-s", q}})
	var r struct {
		Affected []Affected `json:"affected"`
	}
	json.Unmarshal(o.Result, &r)
	if o.Failure != nil || len(r.Affected) != 1 || r.Affected[0].Status != StatusRestored || r.Affected[0].QuarantinePath != q {
		t.Fatalf("outcome %+v affected %+v", o.Failure, r.Affected)
	}
}

func TestExecuteFailures(t *testing.T) {
	kill := &Validated{Action: policy.Kill, ScanID: "261213-1200.4242", Argv: []string{"scanner", "--kill", "261213-1200.4242"}}

	eng, _ := fakeEngine(t, `echo "no such scan" >&2; exit 1`)
	o := (&Executor{Engine: eng}).Execute(context.Background(), "01JF9A2C4E6G8J0K2M4P6R8T0V", kill)
	if o.Failure == nil || o.Failure.Code != CodeExitNonzero || o.ExitCode == nil || *o.ExitCode != 1 || !strings.Contains(o.Output, "no such scan") {
		t.Fatalf("exit 1: %+v", o)
	}

	eng, _ = fakeEngine(t, `echo "no space left on the disk" >&2; exit 3`)
	o = (&Executor{Engine: eng}).Execute(context.Background(), "01JF9A2C4E6G8J0K2M4P6R8T0V", kill)
	if o.Failure == nil || o.Failure.Code != CodeExitNonzero || o.ExitCode == nil || *o.ExitCode != 3 || !strings.Contains(o.Failure.Message, "did not check all files") {
		t.Fatalf("exit 3: %+v", o)
	}

	// Timeout: SIGTERM is ignored, SIGKILL follows after the grace period; children of the engine go too.
	eng, dir := fakeEngine(t, `trap '' TERM; (sleep 30; touch "$D/survived") & sleep 30`)
	start := time.Now()
	o = (&Executor{Engine: eng, Timeouts: map[string]time.Duration{policy.Kill: 200 * time.Millisecond}, KillGrace: 200 * time.Millisecond}).
		Execute(context.Background(), "01JF9A2C4E6G8J0K2M4P6R8T0V", kill)
	if o.Failure == nil || o.Failure.Code != CodeTimeout || o.ExitCode != nil || time.Since(start) > 5*time.Second {
		t.Fatalf("timeout: %+v after %s", o, time.Since(start))
	}
	if _, err := os.Stat(filepath.Join(dir, "survived")); err == nil {
		t.Fatal("child process survived the timeout")
	}

	o = (&Executor{Engine: scanner.Engine{Dir: t.TempDir()}}).Execute(context.Background(), "01JF9A2C4E6G8J0K2M4P6R8T0V", kill)
	if o.Failure == nil || o.Failure.Code != CodeExecError || o.ExitCode != nil {
		t.Fatalf("missing binary: %+v", o)
	}
}

func TestExecuteOutputIsTailAndValidUTF8(t *testing.T) {
	eng, _ := fakeEngine(t, `head -c 100000 /dev/zero | tr '\0' 'a'; printf '\377end'`)
	o := (&Executor{Engine: eng}).Execute(context.Background(), "01JF9A2C4E6G8J0K2M4P6R8T0V",
		&Validated{Action: policy.Kill, Argv: []string{"scanner", "--kill", "261213-1200.4242"}})
	if !o.OutputTruncated || len(o.Output) > MaxOutput+2 || !strings.HasSuffix(o.Output, "�end") {
		t.Fatalf("truncated=%v len=%d tail=%q", o.OutputTruncated, len(o.Output), o.Output[len(o.Output)-8:])
	}
}

func TestExecuteWrap(t *testing.T) {
	eng, dir := fakeEngine(t, `exit 0`)
	wrapper := filepath.Join(dir, "wrap")
	os.WriteFile(wrapper, []byte("#!/bin/sh\necho \"wrapped $*\"\nshift\nexec \"$@\"\n"), 0o755)
	x := &Executor{Engine: eng, Wrap: func(id string, _ bool, argv []string) []string { return append([]string{wrapper, id}, argv...) }}
	o := x.Execute(context.Background(), "01JF9A2C4E6G8J0K2M4P6R8T0V", &Validated{Action: policy.Kill, Argv: []string{"scanner", "--kill", "261213-1200.4242"}})
	if o.Failure != nil || !strings.Contains(o.Output, "wrapped 01JF9A2C4E6G8J0K2M4P6R8T0V "+eng.Bin()+" --kill") {
		t.Fatalf("%+v", o)
	}
}

func TestAffectedResultStaysWithinBudget(t *testing.T) {
	var items []Affected
	for i := 0; i < 5000; i++ {
		items = append(items, Affected{File: "/home/site/" + strings.Repeat("x", 100) + fmt.Sprint(i), Signature: "{HEX}php.x", Status: StatusQuarantined})
	}
	b, _ := json.Marshal(affectedResult(items))
	var r struct {
		Affected  []Affected `json:"affected"`
		Truncated bool       `json:"affected_truncated"`
	}
	json.Unmarshal(b, &r)
	if len(b) > MaxAffectedBytes+1024 || !r.Truncated || len(r.Affected) == 0 || len(r.Affected) >= len(items) {
		t.Fatalf("size %d, %d items, truncated %v", len(b), len(r.Affected), r.Truncated)
	}
	b, _ = json.Marshal(affectedResult(items[:3]))
	if strings.Contains(string(b), "affected_truncated") {
		t.Fatal("small list must not be marked truncated")
	}
}

// Scans and everything they start get the lowest priority; the other actions keep the agent's.
func TestExecuteScansWithLowPriority(t *testing.T) {
	eng, dir := fakeEngine(t, `(nice; cat /proc/self/autogroup 2>/dev/null; ps -o sid= -p $$ | tr -d ' '; echo "pid $$") >"$D/out.tmp"; (nice >>"$D/out.tmp"; mv "$D/out.tmp" "$D/out") &
wait`)
	normal, err := syscall.Getpriority(syscall.PRIO_PROCESS, 0)
	if err != nil {
		t.Fatal(err)
	}
	normal = 20 - normal // the raw system call returns 20 minus the nice value
	var background bool
	x := &Executor{Engine: eng, PollInterval: 10 * time.Millisecond, ScanLookup: 10 * time.Millisecond,
		Wrap: func(_ string, bg bool, argv []string) []string { background = bg; return argv }}
	for _, c := range []struct {
		v    Validated
		scan bool
	}{
		{Validated{Action: policy.ScanAll, Path: "/home/", Argv: []string{"scanner", "-b", "-a", "/home/"}}, true},
		{Validated{Action: policy.ScanRecent, Path: "/home/", Argv: []string{"scanner", "-b", "-r", "/home/", "1"}}, true},
		{Validated{Action: policy.Kill, Argv: []string{"scanner", "--kill", "261213-1200.1"}}, false},
		{Validated{Action: policy.Quarantine, Argv: []string{"scanner", "-q", "261213-1200.1"}}, false},
		{Validated{Action: policy.Clean, Argv: []string{"scanner", "-n", "261213-1200.1"}}, false},
		{Validated{Action: policy.Restore, Argv: []string{"scanner", "-s", "/q/x"}}, false},
	} {
		os.Remove(filepath.Join(dir, "out"))
		if o := x.Execute(context.Background(), "01JF9A2C4E6G8J0K2M4P6R8T0V", &c.v); o.Failure != nil {
			t.Fatalf("%s: %+v", c.v.Action, o.Failure)
		}
		b, err := os.ReadFile(filepath.Join(dir, "out"))
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		want := fmt.Sprint(normal)
		if c.scan {
			want = "19"
		}
		if lines[0] != want || lines[len(lines)-1] != want || background != c.scan {
			t.Errorf("%s: nice %s, of a worker %s, want %s; background %v", c.v.Action, lines[0], lines[len(lines)-1], want, background)
		}
		sid, pid := lines[len(lines)-3], strings.TrimPrefix(lines[len(lines)-2], "pid ")
		if c.scan != (sid == pid) {
			t.Errorf("%s: session %s of process %s", c.v.Action, sid, pid)
		}
	}
}
