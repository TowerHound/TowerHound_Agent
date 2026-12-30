package scanner

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestEngineBinPath(t *testing.T) {
	if got := (Engine{}).Bin(); got != filepath.Join(DefaultDir, DefaultBinName) {
		t.Fatalf("default Bin() = %q", got)
	}
	if got := (Engine{Dir: "/opt/x"}).Bin(); got != "/opt/x/scanner" {
		t.Fatalf("Bin() with Dir = %q", got)
	}
	if got := (Engine{Dir: "/opt/x", BinPath: "/usr/sbin/engine"}).Bin(); got != "/usr/sbin/engine" {
		t.Fatalf("Bin() with BinPath = %q", got)
	}
}

func TestSigUpdatedAtUsesNewestSignatureFile(t *testing.T) {
	dir := t.TempDir()
	e := Engine{Dir: dir}
	if _, ok := e.SigUpdatedAt(); ok {
		t.Fatal("missing sigs directory must report ok=false")
	}
	sigs := filepath.Join(dir, "sigs")
	os.MkdirAll(filepath.Join(sigs, "custom"), 0o755)
	old, newer := time.Unix(1796400000, 0), time.Unix(1796480000, 0)
	for name, at := range map[string]time.Time{"a.dat": old, "b.dat": newer} {
		p := filepath.Join(sigs, name)
		os.WriteFile(p, []byte("x"), 0o644)
		os.Chtimes(p, at, at)
	}
	got, ok := e.SigUpdatedAt()
	if !ok || got != newer.Unix() {
		t.Fatalf("SigUpdatedAt() = %d, %v; want %d", got, ok, newer.Unix())
	}
}

func TestIgnoreOwnDirAddsTheEngineDirectoryOnce(t *testing.T) {
	dir := t.TempDir()
	e := Engine{Dir: dir}
	if added, err := e.IgnoreOwnDir(nil); added || err != nil {
		t.Fatalf("without an installed engine: added=%v err=%v", added, err)
	}
	if _, err := os.Stat(e.IgnoreListFile()); !os.IsNotExist(err) {
		t.Fatal("the ignore list must not be created while the engine is not installed")
	}

	os.WriteFile(filepath.Join(dir, DefaultBinName), []byte("#!/bin/sh\n"), 0o755)
	link := filepath.Join(t.TempDir(), "entry")
	os.Symlink(filepath.Join(dir, DefaultBinName), link)
	os.WriteFile(e.IgnoreListFile(), []byte("/usr/local/other\n"+link+"\n/opt/site/cache"), 0o640)
	if added, err := e.IgnoreOwnDir(nil); !added || err != nil {
		t.Fatalf("first call: added=%v err=%v", added, err)
	}
	if added, err := e.IgnoreOwnDir(nil); added || err != nil {
		t.Fatalf("second call: added=%v err=%v", added, err)
	}
	own := func(p string) string { return "^" + regexp.QuoteMeta(p) + "(/|$)\n" }
	b, _ := os.ReadFile(e.IgnoreListFile())
	if want := "/usr/local/other\n" + own(link) + "/opt/site/cache\n" + own(dir); string(b) != want {
		t.Fatalf("ignore list = %q, want %q", b, want)
	}
	if st, _ := os.Stat(e.IgnoreListFile()); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", st.Mode())
	}

	// An entry from before is replaced, also with a trailing slash.
	os.WriteFile(e.IgnoreListFile(), []byte(dir+"/\n"), 0o640)
	if added, err := e.IgnoreOwnDir(nil); !added || err != nil {
		t.Fatalf("existing entry: added=%v err=%v", added, err)
	}
	if b, _ := os.ReadFile(e.IgnoreListFile()); string(b) != own(dir) {
		t.Fatalf("ignore list = %q", b)
	}
}

// In user mode nothing is at the places the engine's own list names. They must not hide a directory of a site with the
// same path in its own.
func TestIgnoreOwnDirTiesShippedLinesToTheStart(t *testing.T) {
	dir := t.TempDir()
	e := Engine{Dir: dir}
	os.WriteFile(filepath.Join(dir, DefaultBinName), []byte("#!/bin/sh\n"), 0o755)
	shipped := []string{"/usr/local/no-such-engine", "/usr/local/sbin/no-such-engine"}
	mine := "/usr/local/no-such-engine/mine\n/usr/local/other\n/cache/\n"
	os.WriteFile(e.IgnoreListFile(), []byte(shipped[0]+"\n"+mine+shipped[1]+"\n"), 0o640)
	if changed, err := e.IgnoreOwnDir(shipped); !changed || err != nil {
		t.Fatal(changed, err)
	}
	start := func(p string) string { return "^" + regexp.QuoteMeta(p) + "(/|$)\n" }
	want := start(shipped[0]) + mine + start(shipped[1]) + start(dir)
	if b, _ := os.ReadFile(e.IgnoreListFile()); string(b) != want {
		t.Fatalf("ignore list = %q, want %q", b, want)
	}
	if changed, err := e.IgnoreOwnDir(shipped); changed || err != nil {
		t.Fatal(changed, err)
	}
	re := regexp.MustCompile(strings.TrimSuffix(start(shipped[0]), "\n"))
	if re.MatchString("/home/a/public_html"+shipped[0]+"/shell.php") || !re.MatchString(shipped[0]+"/sigs/x") {
		t.Fatal("wrong files are ignored")
	}
}
