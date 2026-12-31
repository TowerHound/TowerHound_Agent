package scanner

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// fakeServer creates these directories below a fake root.
func fakeServer(t *testing.T, dirs ...string) ServerFiles {
	t.Helper()
	root, _ := filepath.EvalSymlinks(t.TempDir())
	for _, d := range dirs {
		if err := os.MkdirAll(root+d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return ServerFiles{Root: root, Homes: []string{"virtfs", "cprestore"}, device: func(p string) bool {
		st, err := os.Lstat(root + p)
		return err == nil && st.Mode().IsRegular() // only root can create a real one
	}}
}

// skipped returns those of the paths that a scan leaves out. The engine asks grep, the real-time protection Go.
func skipped(t *testing.T, lines, paths []string) []string {
	t.Helper()
	list := filepath.Join(t.TempDir(), "list")
	os.WriteFile(list, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	cmd := exec.Command("grep", "-E", "-f", list)
	cmd.Env = []string{"LC_ALL=C", "PATH=" + os.Getenv("PATH")}
	cmd.Stdin = strings.NewReader(strings.Join(paths, "\n") + "\n")
	out, err := cmd.Output()
	if e, ok := err.(*exec.ExitError); err != nil && (!ok || e.ExitCode() != 1) {
		t.Fatal(err)
	}
	var byGrep, byGo []string
	if s := strings.TrimSuffix(string(out), "\n"); s != "" {
		byGrep = strings.Split(s, "\n")
	}
	for _, p := range paths {
		if slices.ContainsFunc(lines, func(l string) bool { return regexp.MustCompile(l).MatchString(p) }) {
			byGo = append(byGo, p)
		}
	}
	if !slices.Equal(byGrep, byGo) {
		t.Fatalf("grep %q, Go %q", byGrep, byGo)
	}
	return byGo
}

func check(t *testing.T, lines []string, want map[string]bool) {
	t.Helper()
	var paths []string
	for p := range want {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	got := skipped(t, lines, paths)
	for _, p := range paths {
		if slices.Contains(got, p) != want[p] {
			t.Errorf("%s: left out %v, want %v", p, !want[p], want[p])
		}
	}
}

func TestLogsNextToSitesAreSkipped(t *testing.T) {
	s := fakeServer(t, "/home", "/home2", "/var/www/vhosts", "/srv/sites")
	s.Extra = []string{"/srv/sites/"}
	check(t, s.patterns(), map[string]bool{
		"/var/www/vhosts/example.com/logs/access_log":                 true,
		"/var/www/vhosts/example.com/logs/access_ssl_log.processed":   true,
		"/var/www/vhosts/example.com/logs/access_log-20261231.gz":     true,
		"/var/www/vhosts/example.com/logs/access_log.1":               true,
		"/var/www/vhosts/example.com/logs/shop.example.com/error_log": true,
		"/var/www/vhosts/example.com/logs/shell.php":                  false,
		"/var/www/vhosts/example.com/logs/error_log.php":              false,
		"/var/www/vhosts/example.com/logs/log-1.php":                  false,
		"/var/www/vhosts/example.com/logs/run.cgi":                    false,
		"/var/www/vhosts/example.com/httpdocs/logs/shell.php":         false,
		"/var/www/vhosts/example.com/httpdocs/logs/access_log":        false,
		"/var/www/vhosts/example.com/httpdocs/index.php":              false,
		"/var/www/vhosts/example.com/shop.example.com/logs.php":       false,
		"/var/www/vhosts/system/example.com/logs/access_log":          true,
		"/var/www/vhosts/system/example.com/statistics/index.html":    true,
		"/var/www/vhosts/chroot/usr/bin/php":                          true,
		"/var/www/vhosts/system.com/httpdocs/a.php":                   false,
		"/var/www/clients/client1/web1/log/20261231-access.log":       true,
		"/var/www/clients/client1/web1/log/a.php":                     false,
		"/var/www/clients/client1/web1/web/log/error.log":             false,
		"/var/www/user/data/logs/example.com.access.log":              true,
		"/var/www/html/logs/error.log":                                true,
		"/var/www/html/logs/x.phtml":                                  false,
		"/var/www/html/index.php":                                     false,
		"/home/bob/logs/example.com-ssl_log-Dec-2026.gz":              true,
		"/home/bob/logs/example.com-Dec-2026.tar.gz":                  true,
		"/home2/bob/access-logs/example.com-ssl_log":                  true,
		"/home/bob/domains/example.com/logs/example.com.log":          true,
		"/home/bob/web/example.com/logs/example.com.error.log":        true,
		"/home/bob/public_html/logs/error.log":                        false,
		"/home/bob/public_html/wp-content/uploads/logs/a.php":         false,
		"/home/virtfs/bob/usr/bin/perl":                               true,
		"/home/virtfs2/public_html/a.php":                             false,
		"/srv/sites/logs/access.log":                                  true,
		"/srv/sites/a/logs/access.log":                                true,
		"/srv/sites/a/logs/a.php":                                     false,
		"/srv/other/logs/access.log":                                  false,
		"/home/bob/public_html/var/www/vhosts/chroot/a.php":           false,
		"/home/bob/public_html/# written by TowerHound/a.php":         false,
		"/var/lib/towerhound/realtime/quick/files/000001":             false,
	})
}

func TestLogsOfAUserInstall(t *testing.T) {
	s := fakeServer(t, "/home/bob")
	s.Home, s.Homes = "/home/bob", nil
	check(t, s.patterns(), map[string]bool{
		"/home/bob/logs/example.com-Dec-2026.gz":  true,
		"/home/bob/access-logs/example.com":       false, // no name of a log
		"/home/bob/access-logs/example.com-log":   true,
		"/home/bob/logs/a.php":                    false,
		"/home/bob/public_html/logs/a.php":        false,
		"/home/bob/public_html/a.php":             false,
		"/var/www/vhosts/system/example.com/a.js": false,
	})
}

// Sites behind a link are scanned by their real path too.
func TestLogsBehindLinks(t *testing.T) {
	s := fakeServer(t, "/data/vhosts/example.com", "/data/homes/bob", "/var/www")
	os.Symlink(s.Root+"/data/vhosts", s.Root+"/var/www/vhosts")
	os.Symlink(s.Root+"/data/homes", s.Root+"/home")
	check(t, s.patterns(), map[string]bool{
		"/data/vhosts/example.com/logs/access_log": true, "/var/www/vhosts/example.com/logs/access_log": true,
		"/data/vhosts/chroot/bin/sh": true, "/data/homes/bob/logs/access_log": true, "/data/homes/bob/logs/a.php": false,
		"/data/homes/virtfs/bob/bin/sh": true, "/data/logs/access_log": false,
	})
}

func TestSystemDirectoriesOfRestrictedShells(t *testing.T) {
	const web1 = "/var/www/clients/client1/web1"
	s := fakeServer(t, vhosts+"/a.com/usr", vhosts+"/a.com/bin", vhosts+"/a.com/dev", vhosts+"/a.com/httpdocs/usr",
		vhosts+"/b.com/usr", vhosts+"/b.com/lib", // an application of root, no shell
		vhosts+"/c.com/dev", vhosts+"/c.com/bin", web1+"/dev", web1+"/lib64")
	null := func(dir string) {
		if err := os.WriteFile(s.Root+dir+"/null", nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	null(vhosts + "/a.com/dev")
	null(vhosts + "/c.com/dev")
	null(web1 + "/dev")
	os.Chmod(s.Root+vhosts+"/c.com/bin", 0o777)                        // anybody can put a file there
	os.Symlink(s.Root+vhosts+"/a.com/usr", s.Root+vhosts+"/c.com/usr") // no directory
	os.MkdirAll(s.Root+vhosts+"/d.com/usr", 0o755)                     // the device is that of the server
	os.Symlink(s.Root+vhosts+"/a.com/dev", s.Root+vhosts+"/d.com/dev") // or of somebody else
	os.WriteFile(s.Root+vhosts+"/b.com/lib/null", nil, 0o644)
	check(t, s.patterns(), map[string]bool{
		vhosts + "/a.com/usr/bin/perl": true, vhosts + "/a.com/bin/sh": true, vhosts + "/a.com/lib/a.php": false,
		vhosts + "/a.com/httpdocs/usr/a.php": false, vhosts + "/a.com.tr/usr/a.php": false, vhosts + "/axcom/usr/a.php": false,
		vhosts + "/b.com/usr/a.php": false, vhosts + "/b.com/lib/a.php": false,
		vhosts + "/c.com/bin/a.php": false, vhosts + "/c.com/usr/a.php": false, vhosts + "/d.com/usr/a.php": false,
		web1 + "/lib64/libc.so.6": true, web1 + "/web/a.php": false,
	})
	// The account moved the directory away and put its own in its place.
	os.Rename(s.Root+vhosts+"/a.com/usr", s.Root+vhosts+"/a.com/usr2")
	check(t, s.patterns(), map[string]bool{vhosts + "/a.com/usr/a.php": false, vhosts + "/a.com/bin/sh": true})
}

func TestSkipServerFilesReplacesOnlyItsLines(t *testing.T) {
	s := fakeServer(t, vhosts)
	e := Engine{Dir: t.TempDir()}
	if changed, err := e.SkipServerFiles(s); changed || err != nil {
		t.Fatalf("without an installed engine: %v %v", changed, err)
	}
	os.WriteFile(filepath.Join(e.Dir, DefaultBinName), []byte("#!/bin/sh\n"), 0o755)
	mine := "/usr/local/mine\n^/srv/x(/|$)"
	os.WriteFile(e.IgnoreListFile(), []byte(mine), 0o640)
	for i := range 3 {
		s.Extra = [][]string{nil, nil, {"/srv/sites/"}}[i]
		if changed, err := e.SkipServerFiles(s); changed != (i != 1) || err != nil {
			t.Fatalf("%d: %v %v", i, changed, err)
		}
		b, _ := os.ReadFile(e.IgnoreListFile())
		if want := mine + "\n" + strings.Join(s.patterns(), "\n") + "\n"; string(b) != want {
			t.Fatalf("list %q, want %q", b, want)
		}
	}
	if st, _ := os.Stat(e.IgnoreListFile()); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", st.Mode())
	}
}
