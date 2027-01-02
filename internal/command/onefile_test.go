package command

import (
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

const (
	testScan    = "261213-1200.4242"
	testCommand = "01JF9A2C4E6G8J0K2M4P6R8T0V"
)

// oneFileEngine behaves like the engine for the lists of treatFile: -q moves every file of the list, -n cleans every file
// of the list in place (a rule of this engine deletes "evil"), -s puts a file back. A file with "stubborn" stays infected.
const oneFileEngine = `S="$D/sess"; [ "$(id -u)" = 0 ] || S="$D/pub/me/sess"
echo "$*" >>"$D/calls"
case "$3" in
-q)
  grep -v '^#' "$S/session.tsv.$4" | while IFS="$(printf '\t')" read -r sig path rest; do
    [ -f "$path" ] || continue
    q="$D/quarantine/$(basename "$path").77"
    printf '# heading\nu:g:644:1:h:1:1:1:%s\n' "$path" >"$q.info"
    mv "$path" "$q"
  done ;;
-n)
  grep -v '^#' "$S/session.tsv.$4" | while IFS="$(printf '\t')" read -r sig path rest; do
    sed -i 's/evil//' "$path"
    grep -q stubborn "$path" || echo "$path" >>"$S/clean.hist"
  done ;;
*)
  [ "$1" = -s ] || exit 2
  [ ! -e "$D/no-restore" ] || { echo "cannot restore"; exit 1; }
  mv "$2" "$(grep -v '^#' "$2.info" | cut -d: -f9-)"; rm "$2.info" ;;
esac
[ ! -e "$D/after" ] || . "$D/after"`

// sessions is where the engine has its reports: in a directory per user without root.
func sessions(dir string) string {
	if os.Geteuid() == 0 {
		return filepath.Join(dir, "sess")
	}
	return filepath.Join(dir, "pub", "me", "sess")
}

func writeScan(t *testing.T, dir string, hits ...map[string]any) {
	t.Helper()
	writeReport(t, dir, testScan, hits)
	os.MkdirAll(sessions(dir), 0o755)
	os.MkdirAll(filepath.Join(dir, "clean"), 0o755)
	os.WriteFile(filepath.Join(dir, "clean", "php.evil"), nil, 0o755)
	if err := os.WriteFile(filepath.Join(sessions(dir), "session.tsv."+testScan), []byte("#report\tv1\nall hits\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func affected(t *testing.T, o Outcome) []Affected {
	t.Helper()
	var r struct {
		Affected []Affected `json:"affected"`
	}
	if err := json.Unmarshal(o.Result, &r); err != nil {
		t.Fatalf("result %s: %v", o.Result, err)
	}
	return r.Affected
}

func treat(x *Executor, action, file string) Outcome {
	return x.Execute(context.Background(), testCommand, &Validated{Action: action, ScanID: testScan, File: file, Argv: fileArgv(action, listName(testCommand))})
}

// site has three detected files and an engine for them.
func site(t *testing.T) (x *Executor, dir, web string) {
	t.Helper()
	web = t.TempDir()
	eng, dir := fakeEngine(t, oneFileEngine)
	for name, text := range map[string]string{"a b:c.php": "evil code", "other.php": "evil code", "stubborn.php": "evil stubborn code"} {
		if err := os.WriteFile(filepath.Join(web, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeScan(t, dir,
		map[string]any{"file": web + "/other.php", "signature": "{HEX}php.evil.1"},
		map[string]any{"file": web + "/a b:c.php", "signature": "{HEX}php.evil.1"},
		map[string]any{"file": web + "/a b:c.php", "signature": "{MD5}php.unknown.2"},
		map[string]any{"file": web + "/stubborn.php", "signature": "{HEX}php.evil.1"})
	return &Executor{Engine: eng}, dir, web
}

func read(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "-"
	}
	return string(b)
}

// nothingLeft checks that the list and the copies are gone and that the quarantine has these files only.
func nothingLeft(t *testing.T, dir string, quarantine ...string) {
	t.Helper()
	lists, _ := filepath.Glob(filepath.Join(sessions(dir), "*towerhound*"))
	entries, _ := os.ReadDir(filepath.Join(dir, "quarantine"))
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(lists) > 0 || !slices.Equal(names, quarantine) {
		t.Errorf("left: lists %v, quarantine %q, want %q", lists, names, quarantine)
	}
}

func TestQuarantineMovesOneFile(t *testing.T) {
	x, dir, web := site(t)
	o := treat(x, policy.Quarantine, web+"/a b:c.php")
	q := filepath.Join(dir, "quarantine", "a b:c.php.77")
	want := []Affected{
		{File: web + "/a b:c.php", Signature: "{HEX}php.evil.1", Status: StatusQuarantined, QuarantinePath: q},
		{File: web + "/a b:c.php", Signature: "{MD5}php.unknown.2", Status: StatusQuarantined, QuarantinePath: q},
	}
	if got := affected(t, o); o.Failure != nil || !slices.Equal(got, want) {
		t.Fatalf("%v\n got %+v\nwant %+v", o.Failure, got, want)
	}
	if read(q) != "evil code" || read(web+"/a b:c.php") != "-" || read(web+"/other.php") != "evil code" || read(web+"/stubborn.php") != "evil stubborn code" {
		t.Fatal("not exactly the one file was moved")
	}
	nothingLeft(t, dir, "a b:c.php.77", "a b:c.php.77.info")
}

func TestQuarantineOfAFileThatIsGone(t *testing.T) {
	x, dir, web := site(t)
	file := web + "/a b:c.php"
	os.Remove(file)
	for name, make := range map[string]func(){
		"gone": func() {},
		// The engine follows links: it would take the permissions of the target away.
		"replaced by a link": func() { os.Symlink(web+"/other.php", file) },
	} {
		make()
		for _, action := range []string{policy.Quarantine, policy.Clean} {
			if o := treat(x, action, file); o.Failure != nil || affected(t, o)[0].Status != StatusMissing {
				t.Errorf("%s %s: %v %s", action, name, o.Failure, o.Result)
			}
		}
	}
	if read(filepath.Join(dir, "calls")) != "-" {
		t.Error("the engine was run")
	}

	// The scan itself may have moved it.
	moved := filepath.Join(dir, "quarantine", "early.5")
	os.WriteFile(moved, nil, 0o600)
	writeScan(t, dir, map[string]any{"file": web + "/early.php", "signature": "{MD5}d", "quarantined": true, "quarantine_path": moved})
	if o := treat(x, policy.Quarantine, web+"/early.php"); o.Failure != nil || affected(t, o)[0].Status != StatusQuarantined || affected(t, o)[0].QuarantinePath != moved {
		t.Errorf("quarantined by the scan: %v %s", o.Failure, o.Result)
	}
}

func TestOnlyDetectedFilesAreTreated(t *testing.T) {
	x, dir, web := site(t)
	innocent := filepath.Join(web, "config.php")
	os.WriteFile(innocent, []byte("evil code"), 0o644)
	expect := func(name, file string) {
		t.Helper()
		for _, action := range []string{policy.Quarantine, policy.Clean} {
			if o := treat(x, action, file); o.Failure == nil || o.Failure.Code != CodeNotInReport || o.Result != nil {
				t.Errorf("%s %s: %+v", action, name, o)
			}
		}
	}
	expect("a file the scan did not detect", innocent)
	os.Remove(filepath.Join(sessions(dir), "session.tsv."+testScan))
	expect("a report that was deleted", web+"/other.php")
	os.Remove(filepath.Join(dir, "report.json"))
	expect("no report", web+"/other.php")
	if read(filepath.Join(dir, "calls")) != "-" || read(innocent) != "evil code" {
		t.Error("the engine was run")
	}
}

func TestFileNamesThatAreNotUTF8(t *testing.T) {
	x, dir, web := site(t)
	names := []string{"caf\xe9.php", "caf\xe8.php", `caf\xE9.php`}
	var hits []string
	for _, n := range names {
		os.WriteFile(filepath.Join(web, n), []byte("evil code"), 0o644)
		hits = append(hits, `{"file":"`+web+"/"+strings.ReplaceAll(n, `\`, `\\`)+`","signature":"{HEX}php.evil.1"}`)
	}
	report := func(hits ...string) {
		os.WriteFile(filepath.Join(dir, "report.json"), []byte(`{"schema_version":"1.0","reports":[{"scan_id":"`+testScan+`","hits":[`+strings.Join(hits, ",")+`]}]}`), 0o644)
	}
	quarantined := func(shown, name string) {
		t.Helper()
		o := treat(x, policy.Quarantine, web+"/"+shown)
		// The API looks the file up by the name it sent.
		want := Affected{File: web + "/" + shown, Signature: "{HEX}php.evil.1", Status: StatusQuarantined, QuarantinePath: scanner.Printable(dir + "/quarantine/" + name + ".77")}
		if got := affected(t, o); o.Failure != nil || len(got) != 1 || got[0] != want || read(filepath.Join(web, name)) != "-" {
			t.Fatalf("%s: %v %+v", shown, o.Failure, got)
		}
	}
	report(hits...)
	// The name an earlier agent reported fits two of them.
	if o := treat(x, policy.Quarantine, web+"/caf\uFFFD.php"); o.Failure == nil || o.Failure.Code != CodeNotInReport {
		t.Fatalf("two files with this name: %+v", o)
	}
	quarantined(`caf\xE9.php`, names[0])
	if read(filepath.Join(web, names[1])) != "evil code" || read(filepath.Join(web, names[2])) != "evil code" {
		t.Fatal("another file was moved")
	}
	quarantined(`caf\x5CxE9.php`, names[2])
	report(hits[1])
	quarantined("caf\uFFFD.php", names[1])
}

func TestCleanTreatsOneFileAndKeepsTheOriginal(t *testing.T) {
	x, dir, web := site(t)
	file := web + "/a b:c.php"
	o := treat(x, policy.Clean, file)
	q := filepath.Join(dir, "quarantine", "a b:c.php.77")
	got := affected(t, o)
	if o.Failure != nil || len(got) != 2 || got[0] != (Affected{File: file, Signature: "{HEX}php.evil.1", Status: StatusCleaned, QuarantinePath: q}) || got[1].Status != StatusCleaned {
		t.Fatalf("%v %+v\n%s", o.Failure, got, o.Output)
	}
	if read(file) != " code" || read(q) != "evil code" || read(web+"/other.php") != "evil code" || read(web+"/stubborn.php") != "evil stubborn code" {
		t.Fatalf("file %q, quarantine %q, other %q", read(file), read(q), read(web+"/other.php"))
	}
	nothingLeft(t, dir, "a b:c.php.77", "a b:c.php.77.info")
}

func TestCleanThatDoesNotWorkLeavesTheFile(t *testing.T) {
	unchanged := func(t *testing.T, o Outcome, dir, file, text string) {
		t.Helper()
		if got := affected(t, o); got[0].Status != StatusUnchanged || got[0].QuarantinePath != "" || read(file) != text {
			t.Fatalf("%+v, file %q, want %q", got, read(file), text)
		}
		nothingLeft(t, dir)
	}
	t.Run("still infected", func(t *testing.T) {
		x, dir, web := site(t)
		o := treat(x, policy.Clean, web+"/stubborn.php")
		unchanged(t, o, dir, web+"/stubborn.php", "evil stubborn code")
		if o.Failure != nil || strings.Contains(read(filepath.Join(dir, "calls")), "-q") {
			t.Fatalf("%v, calls %s", o.Failure, read(filepath.Join(dir, "calls")))
		}
	})
	t.Run("no rule", func(t *testing.T) {
		x, dir, web := site(t)
		os.Remove(filepath.Join(dir, "clean", "php.evil"))
		o := treat(x, policy.Clean, web+"/other.php")
		unchanged(t, o, dir, web+"/other.php", "evil code")
		if o.Failure != nil || !strings.Contains(o.Output, "no rule") || read(filepath.Join(dir, "calls")) != "-" {
			t.Fatalf("%+v", o)
		}
	})
	t.Run("changed meanwhile", func(t *testing.T) {
		x, dir, web := site(t)
		os.WriteFile(filepath.Join(dir, "after"), fmt.Appendf(nil, `[ "$3" != -n ] || printf 'evil new' >%q`, web+"/other.php"), 0o644)
		o := treat(x, policy.Clean, web+"/other.php")
		unchanged(t, o, dir, web+"/other.php", "evil new")
		if o.Failure == nil {
			t.Fatal("no failure")
		}
	})
	t.Run("cannot be put back", func(t *testing.T) {
		x, dir, web := site(t)
		os.WriteFile(filepath.Join(dir, "no-restore"), nil, 0o644)
		o := treat(x, policy.Clean, web+"/other.php")
		// The panel has to know where it is.
		if got := affected(t, o)[0]; o.Failure == nil || got.Status != StatusQuarantined || read(got.QuarantinePath) != "evil code" {
			t.Fatalf("%v %+v", o.Failure, got)
		}
		nothingLeft(t, dir, "other.php.77", "other.php.77.info")
	})
}

func TestTreatFileRunIDsAndTimeout(t *testing.T) {
	x, dir, web := site(t)
	var ids []string
	x.Wrap = func(id string, _ bool, argv []string) []string { ids = append(ids, id); return argv }
	treat(x, policy.Clean, web+"/other.php")
	if want := []string{testCommand, testCommand + "-2", testCommand + "-3"}; !slices.Equal(ids, want) {
		t.Errorf("units %v, want %v", ids, want)
	}
	os.WriteFile(filepath.Join(dir, "after"), []byte("sleep 20"), 0o644)
	x.Timeouts, x.KillGrace = map[string]time.Duration{policy.Clean: 700 * time.Millisecond}, 100*time.Millisecond
	o := treat(x, policy.Clean, web+"/a b:c.php")
	if o.Failure == nil || o.Failure.Code != CodeTimeout || affected(t, o)[0].Status != StatusUnchanged || read(web+"/a b:c.php") != "evil code" {
		t.Errorf("timeout: %+v", o)
	}
}

// The same with a real engine, as root or as a user: TH_TEST_ENGINE is the entry point of an installed one. It scans,
// quarantines, cleans and restores files below a temporary directory in the home directory.
func TestOneFileWithInstalledEngine(t *testing.T) {
	bin := os.Getenv("TH_TEST_ENGINE")
	if bin == "" {
		t.Skip("TH_TEST_ENGINE is not set")
	}
	home, _ := os.UserHomeDir()
	web, err := os.MkdirTemp(home, "one-file-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(web)
	eng := scanner.Engine{Dir: filepath.Dir(bin), BinPath: bin}
	x := &Executor{Engine: eng}
	const rule, pad = "<?php eval(base64_decode(\"xx\")); ", "// some more text, because very small files are not scanned\n"
	files := map[string]string{
		"a.php": rule + "echo 1; " + pad, "b.php": rule + "echo 2; " + pad, "c.php": rule + "echo 3; " + pad,
		"both.php": rule + "$x = 'literal-marker'; " + pad, "plain.php": "<?php $x = 'literal-marker'; " + pad,
		"caf\xe9 x:y.php": rule + "echo 4; " + pad, "caf\xe8\xe9 x:y.php": rule + "echo 5; " + pad, `caf\xE9 x:y.php`: rule + "echo 6; " + pad,
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(web, name), []byte(text), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	out, _ := exec.Command(bin, "-a", web+"/").CombinedOutput() // exits 2 with hits
	m := regexp.MustCompile(`--report ([0-9]{6}-[0-9]{4}\.[0-9]+)`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("no scan: %s", out)
	}
	scan := string(m[1])
	hits, err := scanner.ReadHits(context.Background(), eng, scan)
	if err != nil || len(hits) < len(files) {
		t.Fatalf("%v, %d hits: %s", err, len(hits), out)
	}
	t.Logf("uid %d, scan %s: %d hits in %s", os.Geteuid(), scan, len(hits), time.Since(start).Round(time.Second))

	managed, _ := policy.Parse([]byte(`mode = "managed"`))
	chk := Checker{Policy: managed, ScannerDir: eng.Dir}
	run := func(n int, action string, args map[string]any) ([]Affected, Outcome) {
		t.Helper()
		args["finding_id"] = testCommand
		b, _ := json.Marshal(args)
		id := fmt.Sprintf("01JF9A2C4E6G8J0K2M4P6R8T%02d", n)
		v, rj := chk.Check(&Payload{V: 1, ID: id, Action: action, Args: b})
		if rj != nil {
			t.Fatalf("%s: %v", action, rj)
		}
		o := x.Execute(context.Background(), id, v)
		if o.Failure != nil {
			t.Fatalf("%s: %v\n%s", action, o.Failure, o.Output)
		}
		return affected(t, o), o
	}
	expect := func(step string, changed map[string]string) {
		t.Helper()
		for name, text := range files {
			if c, ok := changed[name]; ok {
				text = c
			}
			if got := read(filepath.Join(web, name)); got != text {
				t.Errorf("%s: %q is %q, want %q", step, name, got, text)
			}
		}
	}
	detected := func(name string) map[string]any {
		return map[string]any{"scan_id": scan, "file": scanner.Printable(filepath.Join(web, name))}
	}

	for i, name := range []string{"a.php", "caf\xe9 x:y.php", "caf\xe8\xe9 x:y.php", `caf\xE9 x:y.php`} {
		got, _ := run(10+2*i, policy.Quarantine, detected(name))
		if got[0].Status != StatusQuarantined {
			t.Fatalf("quarantine %q: %+v", name, got)
		}
		expect("quarantine", map[string]string{name: "-"})
		got, _ = run(11+2*i, policy.Restore, map[string]any{"file": got[0].File, "quarantine_path": got[0].QuarantinePath})
		if got[0].Status != StatusRestored {
			t.Fatalf("restore %q: %+v", name, got)
		}
		expect("restore", nil)
	}

	got, o := run(20, policy.Clean, detected("b.php"))
	cleaned := "<?php  echo 2; " + pad
	if got[0].Status != StatusCleaned {
		t.Fatalf("clean: %+v\n%s", got, o.Output)
	}
	expect("clean", map[string]string{"b.php": cleaned})
	st, err := os.Stat(filepath.Join(web, "b.php"))
	if err != nil || st.Mode().Perm() != 0o640 || time.Since(st.ModTime()) > time.Minute {
		t.Errorf("cleaned file: %v %v", st, err)
	}
	// The original can be had back.
	os.Remove(filepath.Join(web, "b.php"))
	if got, _ = run(21, policy.Restore, map[string]any{"file": got[0].File, "quarantine_path": got[0].QuarantinePath}); got[0].Status != StatusRestored {
		t.Fatalf("restore the original: %+v", got)
	}
	expect("original restored", nil)

	for i, name := range []string{"both.php", "plain.php"} {
		if got, o := run(30+i, policy.Clean, detected(name)); got[0].Status != StatusUnchanged {
			t.Errorf("clean %s: %+v\n%s", name, got, o.Output)
		}
		expect("clean without success", nil)
	}
	list, err := scanner.ReadList(context.Background(), eng)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range list.Reports {
		if strings.HasPrefix(s.Path, web) && s.ScanID != scan {
			t.Errorf("the agent's list became a scan: %+v", s)
		}
	}
	left, _ := filepath.Glob(filepath.Join(eng.Dir, "quarantine", ".clean-*"))
	dir, _ := eng.SessionDir()
	lists, _ := filepath.Glob(filepath.Join(dir, "*towerhound*"))
	if len(left)+len(lists) > 0 {
		t.Errorf("left: %v %v", left, lists)
	}
}
