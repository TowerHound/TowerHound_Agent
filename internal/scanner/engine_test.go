package scanner

import (
	"os"
	"path/filepath"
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
	os.WriteFile(e.IgnoreListFile(), []byte("/usr/local/other\n/opt/site/cache"), 0o640)
	if added, err := e.IgnoreOwnDir(); !added || err != nil {
		t.Fatalf("first call: added=%v err=%v", added, err)
	}
	if added, err := e.IgnoreOwnDir(); added || err != nil {
		t.Fatalf("second call: added=%v err=%v", added, err)
	}
	b, _ := os.ReadFile(e.IgnoreListFile())
	if want := "/usr/local/other\n/opt/site/cache\n" + dir + "\n"; string(b) != want {
		t.Fatalf("ignore list = %q, want %q", b, want)
	}

	// An entry written with a trailing slash counts as present.
	os.WriteFile(e.IgnoreListFile(), []byte(dir+"/\n"), 0o640)
	if added, err := e.IgnoreOwnDir(); added || err != nil {
		t.Fatalf("existing entry with a slash: added=%v err=%v", added, err)
	}
}
