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
