package siteblock

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// apache starts a real Apache without root for the given document root; the test is skipped without one. Set
// TOWERHOUND_TEST_APACHE and TOWERHOUND_TEST_APACHE_MODULES when it is not in the usual place.
func apache(t *testing.T, root string) (v4, v6 string) {
	t.Helper()
	bin, modules := os.Getenv("TOWERHOUND_TEST_APACHE"), os.Getenv("TOWERHOUND_TEST_APACHE_MODULES")
	if bin == "" {
		bin, modules = "/usr/sbin/apache2", "/usr/lib/apache2/modules"
	}
	if _, err := os.Stat(bin); err != nil || os.Geteuid() == 0 {
		t.Skip("no Apache, or running as root")
	}
	dir := t.TempDir()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	conf := fmt.Sprintf("ServerRoot %[1]s\nServerName lab.test\nListen 0.0.0.0:%[2]d\nListen [::1]:%[2]d\nPidFile %[1]s/pid\nErrorLog %[1]s/log\n", dir, port)
	for _, m := range []string{"mpm_event", "authz_core", "authz_host", "access_compat", "authn_core", "dir", "rewrite"} {
		conf += fmt.Sprintf("LoadModule %s_module %s/mod_%s.so\n", m, modules, m)
	}
	conf += fmt.Sprintf("DocumentRoot %[1]s\n<Directory />\nAllowOverride None\nRequire all denied\n</Directory>\n<Directory %[1]s>\nAllowOverride All\nOptions FollowSymLinks\nRequire all granted\n</Directory>\n", root)
	file := filepath.Join(dir, "conf")
	write(t, file, conf, 0o600)
	cmd := exec.Command(bin, "-f", file, "-D", "FOREGROUND")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Signal(os.Interrupt); _ = cmd.Wait() })
	v4, v6 = fmt.Sprintf("127.0.0.1:%d", port), fmt.Sprintf("[::1]:%d", port)
	for range 100 {
		if c, err := net.Dial("tcp", v4); err == nil {
			_ = c.Close()
			return v4, v6
		}
		time.Sleep(50 * time.Millisecond)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "log"))
	t.Fatalf("Apache does not start: %s", b)
	return
}

// get asks from a given address of this machine.
func get(t *testing.T, from, url string) int {
	t.Helper()
	tr := &http.Transport{DisableKeepAlives: true, DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}).DialContext}
	res, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get(url)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	return res.StatusCode
}

const (
	blockedVisitor = "127.0.0.5"
	otherVisitor   = "127.0.0.6"
)

func TestBlockOnARealApache(t *testing.T) {
	root := t.TempDir()
	v4, v6 := apache(t, root)
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "sub", "page.txt"), "x", 0o644)
	url := "http://" + v4 + "/sub/page.txt"
	block := string(render([]string{"203.0.113.7", "127.0.0.5", "2001:db9::/32"}, testToken, false))

	for name, c := range map[string]struct{ parent, child string }{
		"no rules":               {},
		"rewrite":                {parent: "RewriteEngine On\nRewriteRule ^nothing$ /index.php [L]\n"},
		"old allow":              {parent: "Order deny,allow\nAllow from all\n"},
		"old deny":               {parent: "Order allow,deny\nDeny from all\n"},
		"old own list":           {parent: "Order allow,deny\nAllow from all\nDeny from 192.0.2.1\n"},
		"satisfy any":            {parent: "Order allow,deny\nAllow from all\nSatisfy Any\n"},
		"granted":                {parent: "Require all granted\n"},
		"only one address":       {parent: "Require ip 10.0.0.1\n"},
		"only the other one":     {parent: "Require ip 127.0.0.6\n"},
		"child granted":          {child: "Require all granted\n"},
		"child old allow":        {child: "Order allow,deny\nAllow from all\nSatisfy Any\n"},
		"child in closed site":   {parent: "Require all denied\n", child: "RewriteEngine On\n"},
		"child in closed site 2": {parent: "Order allow,deny\nDeny from all\n", child: "RewriteEngine Off\n"},
	} {
		parent, child := filepath.Join(root, ".htaccess"), filepath.Join(root, "sub", ".htaccess")
		write(t, parent, c.parent, 0o644)
		write(t, child, c.child, 0o644)
		before := get(t, otherVisitor, url)
		write(t, parent, block+c.parent, 0o644)
		if got := get(t, blockedVisitor, url); got != 403 {
			t.Errorf("%s: the blocked address gets %d", name, got)
		}
		if got := get(t, otherVisitor, url); got != before {
			t.Errorf("%s: another address gets %d, before %d", name, got, before)
		}
		// The same block in the folder below, as with a site inside another one.
		write(t, parent, c.parent, 0o644)
		write(t, child, block+c.child, 0o644)
		if blocked, other := get(t, blockedVisitor, url), get(t, otherVisitor, url); blocked != 403 || other != before {
			t.Errorf("%s, block below: blocked %d, other %d, before %d", name, blocked, other, before)
		}
	}
	write(t, filepath.Join(root, "sub", ".htaccess"), "", 0o644)

	// Networks, IPv6 and a full list.
	for _, c := range []struct {
		address, from, host string
		want                int
	}{{"127.0.0.0/29", blockedVisitor, v4, 403}, {"127.0.0.8/29", blockedVisitor, v4, 200}, {"::1", "::1", v6, 403}, {"2001:db9::/32", "::1", v6, 200}} {
		write(t, filepath.Join(root, ".htaccess"), string(render([]string{c.address}, testToken, false)), 0o644)
		if got := get(t, c.from, "http://"+c.host+"/sub/page.txt"); got != c.want {
			t.Errorf("%s: %d, want %d", c.address, got, c.want)
		}
	}
	var full []string
	for i := range MaxAddresses - 1 {
		full = append(full, fmt.Sprintf("2001:db9:ffff:ffff:ffff:ffff:ffff:%x", i+0x1000))
	}
	write(t, filepath.Join(root, ".htaccess"), string(render(append(full, blockedVisitor), testToken, false)), 0o644)
	if blocked, other := get(t, blockedVisitor, url), get(t, otherVisitor, url); blocked != 403 || other != 200 {
		t.Errorf("full list: %d %d", blocked, other)
	}

	// Nothing of the block shows in the answers.
	res, err := http.Get(url) // #nosec G107
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	for name, values := range res.Header {
		if v := strings.ToLower(name + strings.Join(values, " ")); strings.Contains(v, "towerhound") {
			t.Errorf("%s: %s", name, values)
		}
	}

	// The token counts as a blocked address, over IPv4 and IPv6; a wrong one does not.
	for _, host := range []string{v4, v6} {
		for token, want := range map[string]int{testToken: 403, strings.Repeat("f", 32): 200, "": 200} {
			if got, err := ask(context.Background(), "test", "lab.test", Endpoint{Addr: netip.MustParseAddrPort(host)}, "sub/page.txt", token); err != nil || got != want {
				t.Errorf("%s token %q: %d %v, want %d", host, token, got, err, want)
			}
		}
	}
}

// Why the block is no list of "Deny from" or "Require not ip" lines: added to the file of a folder, both replace what the
// folder above it says, and other visitors get into a folder that was closed.
func TestOtherWaysToBlockOpenAClosedFolder(t *testing.T) {
	root := t.TempDir()
	v4, _ := apache(t, root)
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "sub", "page.txt"), "x", 0o644)
	url := "http://" + v4 + "/sub/page.txt"
	for name, c := range map[string]struct{ closed, block string }{
		"Deny from":      {"Order allow,deny\nDeny from all\n", "Order allow,deny\nAllow from all\nDeny from 127.0.0.5\n"},
		"Require not ip": {"Require all denied\n", "<RequireAll>\nRequire all granted\nRequire not ip 127.0.0.5\n</RequireAll>\n"},
	} {
		write(t, filepath.Join(root, ".htaccess"), c.closed, 0o644)
		write(t, filepath.Join(root, "sub", ".htaccess"), "", 0o644)
		before := get(t, otherVisitor, url)
		write(t, filepath.Join(root, "sub", ".htaccess"), c.block, 0o644)
		if after := get(t, otherVisitor, url); before != 403 || after != 200 {
			t.Errorf("%s: %d, then %d", name, before, after)
		}
	}
}

func TestManagerOnARealApache(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(home, "public_html")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	v4, _ := apache(t, root)
	file := filepath.Join(root, ".htaccess")
	write(t, file, siteRules, 0o644)
	write(t, filepath.Join(root, "page.txt"), "x", 0o644)
	m := &Manager{Home: home, StateFile: filepath.Join(t.TempDir(), "state.json"), UserAgent: "test",
		Sites:     func(context.Context) ([]Site, error) { return []Site{{Domain: "lab.test", Root: root}}, nil },
		Endpoints: func(Site) []Endpoint { return []Endpoint{{Addr: netip.MustParseAddrPort(v4)}} }}
	visit := func(want int) {
		t.Helper()
		if got := get(t, blockedVisitor, "http://"+v4+"/page.txt"); got != want {
			t.Errorf("the address gets %d, want %d", got, want)
		}
		if got := get(t, otherVisitor, "http://"+v4+"/page.txt"); got != 200 {
			t.Errorf("another address gets %d", got)
		}
	}
	for _, c := range []struct {
		addresses []string
		want      int
	}{{nil, 200}, {[]string{blockedVisitor}, 403}, {[]string{"203.0.113.7"}, 200}, {[]string{"203.0.113.7", blockedVisitor}, 403}, {nil, 200}} {
		results, err := m.Sync(context.Background(), c.addresses, nil)
		if err != nil || len(c.addresses) > 0 && (len(results) != 1 || results[0].State != StateActive) {
			t.Fatalf("%v: %v %v", c.addresses, results, err)
		}
		visit(c.want)
	}
	if got := text(t, file); got != siteRules {
		t.Fatalf("%q", got)
	}
}
