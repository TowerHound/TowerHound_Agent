package engine

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

type entry struct {
	name, body, link string
	mode             int64
	typ              byte
}

func makeBundle(t *testing.T, entries []entry) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: e.mode, Typeflag: e.typ, Linkname: e.link, Size: int64(len(e.body))}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	gz.Close()
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

// fakeSetup simulates the bundle's setup script: the engine "installation" is a version file under root.
func fakeSetup(root string) string {
	return fmt.Sprintf(`#!/bin/sh
root=%q
echo "$*" >> "$root/calls"
[ -f "./SOURCE" ] || { echo '{"action":"error","error":"bundle layout"}'; exit 1; }
case "$1" in
ensure)
	shift
	prev=null; action=installed; by=true
	if [ -f "$root/version" ]; then
		v=$(cat "$root/version"); prev="\"$v\""; by=false; action=unchanged
		if [ "$v" = "1.0.0" ]; then
			[ "$1" = "--no-upgrade" ] && { echo "too old" >&2; echo '{"action":"error","error":"installed engine 1.0.0 is too old"}'; exit 3; }
			action=upgraded
		fi
	fi
	echo "installing" >&2
	echo 2.0.1 > "$root/version"
	printf '{"action":"%%s","version":"2.0.1","previous_version":%%s,"installed_by_bundle":%%s,"engine_dir":"%%s","engine_bin":"%%s/bin","settings_changed":{"quarantine_hits":{"from":"1","to":"0"}}}\n' "$action" "$prev" "$by" "$root" "$root"
	;;
remove)
	rm -f "$root/version"
	echo '{"action":"removed","quarantine_backup":null}'
	;;
esac
`, root)
}

func fakeBundle(t *testing.T, root string) ([]byte, string) {
	return makeBundle(t, []entry{
		{name: "./", typ: tar.TypeDir, mode: 0o755},
		{name: "./SOURCE", body: "test\n", mode: 0o644},
		{name: "./setup", body: fakeSetup(root), mode: 0o755},
		{name: "./upstream/files/a", body: "a", mode: 0o644},
		{name: "./upstream/files/b", typ: tar.TypeSymlink, link: "a"},
	})
}

func TestPinnedLock(t *testing.T) {
	l := Pinned()
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(l.SHA256) || l.Version == "" || !strings.HasSuffix(l.Name, ".tar.gz") {
		t.Fatalf("engine.lock: %+v", l)
	}
}

func TestEnsureInstallUpgradeAndSettings(t *testing.T) {
	root := t.TempDir()
	bundle, sum := fakeBundle(t, root)
	var stderr bytes.Buffer
	o := Options{Bundle: bundle, ExpectedSHA256: sum, WorkDir: filepath.Join(t.TempDir(), "work"), Stderr: &stderr}
	ctx := context.Background()

	res, err := Ensure(ctx, o, false, DefaultSettings)
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != "installed" || !res.InstalledByBundle || res.PreviousVersion != nil || res.Version != "2.0.1" ||
		res.EngineBin != root+"/bin" || res.SettingsChanged["quarantine_hits"].To != "0" {
		t.Fatalf("install result %+v", res)
	}
	if !strings.Contains(stderr.String(), "installing") {
		t.Fatal("setup progress was not passed through")
	}
	calls, _ := os.ReadFile(filepath.Join(root, "calls"))
	if want := "ensure --set quarantine_hits=0 --set quarantine_clean=0 --set autoupdate_signatures=1 --set autoupdate_version=0 --set scan_ignore_root=0\n"; string(calls) != want {
		t.Fatalf("setup argv %q, want %q", calls, want)
	}
	if ents, _ := os.ReadDir(o.WorkDir); len(ents) != 0 {
		t.Fatal("extracted bundle was not removed")
	}

	res, err = Ensure(ctx, o, false, nil)
	if err != nil || res.Action != "unchanged" || res.InstalledByBundle || res.PreviousVersion == nil || *res.PreviousVersion != "2.0.1" {
		t.Fatalf("second run %+v %v", res, err)
	}

	os.WriteFile(filepath.Join(root, "version"), []byte("1.0.0\n"), 0o644)
	if _, err := Ensure(ctx, o, true, nil); !errors.Is(err, ErrUpgradeRequired) || !strings.Contains(err.Error(), "too old") {
		t.Fatalf("--no-upgrade: %v", err)
	}
	res, err = Ensure(ctx, o, false, nil)
	if err != nil || res.Action != "upgraded" || *res.PreviousVersion != "1.0.0" {
		t.Fatalf("upgrade %+v %v", res, err)
	}

	rr, err := Remove(ctx, o, "/var/backups/x")
	if err != nil || rr.Action != "removed" {
		t.Fatalf("remove %+v %v", rr, err)
	}
	if _, err := os.Stat(filepath.Join(root, "version")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("remove did not run")
	}
}

func TestBundleHashAndPresence(t *testing.T) {
	bundle, _ := fakeBundle(t, t.TempDir())
	_, err := Ensure(context.Background(), Options{Bundle: bundle, ExpectedSHA256: strings.Repeat("0", 64)}, false, nil)
	if err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("tampered bundle: %v", err)
	}
	// Without ExpectedSHA256 the pinned hash applies.
	if _, err := Ensure(context.Background(), Options{Bundle: bundle}, false, nil); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("unpinned bundle: %v", err)
	}
	if !Embedded() {
		if _, err := Ensure(context.Background(), Options{}, false, nil); !errors.Is(err, ErrNoBundle) {
			t.Fatalf("no bundle: %v", err)
		}
	}
}

func TestSetupFailureMessage(t *testing.T) {
	bundle, sum := makeBundle(t, []entry{
		{name: "setup", mode: 0o755, body: "#!/bin/sh\necho 'boom' >&2\necho '{\"action\":\"error\",\"error\":\"missing required commands: wget or curl\"}'\nexit 1\n"},
	})
	_, err := Ensure(context.Background(), Options{Bundle: bundle, ExpectedSHA256: sum, WorkDir: t.TempDir()}, false, nil)
	if err == nil || !strings.Contains(err.Error(), "missing required commands: wget or curl") {
		t.Fatalf("error %v", err)
	}
}

func TestExtractRejectsUnsafeEntries(t *testing.T) {
	cases := map[string][]entry{
		"traversal":       {{name: "../evil", body: "x", mode: 0o644}},
		"absolute":        {{name: "/etc/evil", body: "x", mode: 0o644}},
		"symlink escape":  {{name: "link", typ: tar.TypeSymlink, link: "../../etc/passwd"}},
		"symlink abs":     {{name: "link", typ: tar.TypeSymlink, link: "/etc/passwd"}},
		"device":          {{name: "dev", typ: tar.TypeChar}},
		"duplicate write": {{name: "f", body: "a", mode: 0o644}, {name: "f", body: "b", mode: 0o644}},
	}
	for name, ents := range cases {
		bundle, _ := makeBundle(t, ents)
		if err := extract(bundle, t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	bundle, _ := makeBundle(t, []entry{{name: "x/setup", body: "#!/bin/sh\n", mode: 0o4777}})
	dir := t.TempDir()
	if err := extract(bundle, dir); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "x/setup")); st.Mode().Perm() != 0o755 || st.Mode()&os.ModeSetuid != 0 {
		t.Fatalf("mode %v", st.Mode())
	}
}

func TestShippedIgnores(t *testing.T) {
	bundle, _ := makeBundle(t, []entry{
		{name: "./setup", body: "#!/bin/sh\n", mode: 0o755},
		{name: "./upstream/files/ignore_paths", body: "/usr/local/tool\n\n/usr/local/sbin/tool/\n/cache\\.d/\nrelative\n", mode: 0o644},
	})
	got, err := ShippedIgnores(bundle)
	if want := []string{"/usr/local/tool", "/usr/local/sbin/tool", `/cache\.d`}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("%q %v", got, err)
	}
	without, _ := makeBundle(t, []entry{{name: "./setup", body: "#!/bin/sh\n", mode: 0o755}})
	if _, err := ShippedIgnores(without); err == nil {
		t.Fatal("a bundle without the list")
	}
	if _, err := ShippedIgnores([]byte("no archive")); err == nil {
		t.Fatal("not a bundle")
	}
	if Embedded() {
		got, err = ShippedIgnores(nil)
		if err != nil || len(got) == 0 {
			t.Fatalf("embedded bundle: %q %v", got, err)
		}
	} else if _, err = ShippedIgnores(nil); !errors.Is(err, ErrNoBundle) {
		t.Fatal(err)
	}
}

func TestInstalledByBundle(t *testing.T) {
	for _, c := range []struct {
		name  string
		files []string // under the directory that holds the engine directory "scanner"
		want  bool
	}{
		{"nothing there", nil, false},
		{"installed", []string{"scanner/.towerhound-setup"}, true},
		{"not from the bundle", []string{"scanner/bin"}, false},
		{"was there before the bundle", []string{"scanner/.towerhound-setup", "scanner/.towerhound-found"}, false},
		{"first install stopped", []string{"scanner.new.123/bin"}, true},
		{"removal stopped", []string{"scanner.old.123.0/.towerhound-setup"}, true},
		{"upgrade stopped, was there before", []string{"scanner.old.123/.towerhound-found", "scanner.new.123/bin"}, false},
		{"other directories", []string{"scanner.old.backup/bin", "scanner.old.20261230/bin", "scanner2/.towerhound-setup"}, false},
	} {
		dir := t.TempDir()
		for _, f := range c.files {
			f = filepath.Join(dir, f)
			if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got := InstalledByBundle(filepath.Join(dir, "scanner")); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
