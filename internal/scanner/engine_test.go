package scanner

import (
	"os"
	"path/filepath"
	"regexp"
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
	if added, err := e.IgnoreOwnDir(); added || err != nil {
		t.Fatalf("without an installed engine: added=%v err=%v", added, err)
	}
	if _, err := os.Stat(e.IgnoreListFile()); !os.IsNotExist(err) {
		t.Fatal("the ignore list must not be created while the engine is not installed")
	}

	os.WriteFile(filepath.Join(dir, DefaultBinName), []byte("#!/bin/sh\n"), 0o755)
	link := filepath.Join(t.TempDir(), "entry")
	os.Symlink(filepath.Join(dir, DefaultBinName), link)
	os.WriteFile(e.IgnoreListFile(), []byte("/usr/local/other\n"+link+"\n/opt/site/cache"), 0o640)
	if added, err := e.IgnoreOwnDir(); !added || err != nil {
		t.Fatalf("first call: added=%v err=%v", added, err)
	}
	if added, err := e.IgnoreOwnDir(); added || err != nil {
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
	if added, err := e.IgnoreOwnDir(); !added || err != nil {
		t.Fatalf("existing entry: added=%v err=%v", added, err)
	}
	if b, _ := os.ReadFile(e.IgnoreListFile()); string(b) != own(dir) {
		t.Fatalf("ignore list = %q", b)
	}
}
