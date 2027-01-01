package packages

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/TowerHound/TowerHound_Agent/internal/apps"
	inventory "github.com/TowerHound/TowerHound_Agent/internal/system"
)

func write(t *testing.T, root, name, body string) {
	t.Helper()
	f := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func code(e *Error) string {
	if e == nil {
		return ""
	}
	return e.Code
}

func TestValidName(t *testing.T) {
	for name, want := range map[string]bool{
		"laravel/framework": true, "a/b": true, "codeigniter4/framework": true, "vendor/a--b": true, "ven.dor/na_me": true,
		"": false, "framework": false, "psr/log:3.0.0": false, "psr/log=3": false, "--working-dir=/tmp": false, "-v/x": false, "psr/*": false,
		"psr/log 3": false, "Psr/Log": false, "psr/log\n": false, "psr/../log": false, "a/b/c": false, "a/---b": false,
	} {
		if ValidName(name) != want {
			t.Errorf("%q: %v", name, !want)
		}
	}
}

func TestFindOwner(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/login.defs", "# comment\nUID_MAX 60000\nUID_MIN 1000\n")
	write(t, root, "etc/passwd", "root:x:0:0::/root:/bin/sh\nwww-data:x:33:33::/var/www:/bin/sh\nmysql:x:110:110::/:/bin/sh\nnobody:x:65534:65534::/:/bin/sh\nremote:x:70000:70000::/:/bin/sh\nbob:x:1001:5001::/home/bob:/bin/sh\n")
	write(t, root, "etc/group", "docker:x:999:alice,bob\nbob:x:5001:\nadm:x:4:alice\n")
	stat := func(uid uint32, change func(name string, st *syscall.Stat_t) error) func(string) (*syscall.Stat_t, error) {
		return func(name string) (*syscall.Stat_t, error) {
			// The group of the files differs from the user's: the one in /etc/passwd counts.
			st := &syscall.Stat_t{Uid: uid, Gid: 33, Mode: syscall.S_IFREG | 0o644}
			if name == "." || name == "vendor" {
				st.Mode = syscall.S_IFDIR | 0o755
			}
			var err error
			if change != nil {
				err = change(name, st)
			}
			return st, err
		}
	}
	only := func(file string, fn func(*syscall.Stat_t) error) func(string, *syscall.Stat_t) error {
		return func(name string, st *syscall.Stat_t) error {
			if name == file {
				return fn(st)
			}
			return nil
		}
	}
	missing := func(*syscall.Stat_t) error { return os.ErrNotExist }
	other := func(st *syscall.Stat_t) error { st.Uid = 1002; return nil }
	link := func(st *syscall.Stat_t) error { st.Mode = syscall.S_IFLNK | 0o777; return nil }
	for _, c := range []struct {
		name   string
		stat   func(string) (*syscall.Stat_t, error)
		single bool
		want   string
	}{
		{"own files", stat(1001, nil), false, ""},
		{"no vendor yet", stat(1001, only("vendor", missing)), false, ""},
		{"no lock", stat(1001, only("composer.lock", missing)), false, CodeLockMissing},
		{"lock of another user", stat(1001, only("composer.lock", other)), false, CodeOwnerMismatch},
		{"composer.json of another user", stat(1001, only("composer.json", other)), false, CodeOwnerMismatch},
		{"vendor of another user", stat(1001, only("vendor", other)), false, CodeOwnerMismatch},
		{"vendor is a link", stat(1001, only("vendor", link)), false, CodeUnsupported},
		{"lock is a link", stat(1001, only("composer.lock", link)), false, CodeUnsupported},
		{"root", stat(0, nil), true, CodeOwnerMismatch},
		{"system account", stat(110, nil), true, CodeOwnerMismatch},
		{"unknown user", stat(4242, nil), true, CodeOwnerMismatch},
		{"nobody", stat(65534, nil), true, CodeOwnerMismatch},
		{"above UID_MAX", stat(70000, nil), true, CodeOwnerMismatch},
		{"shared web user", stat(33, nil), false, CodeOwnerMismatch},
		{"web user with one site", stat(33, nil), true, ""},
	} {
		_, err := findOwner(root, c.stat, func() bool { return c.single })
		if code(err) != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	o, _ := findOwner(root, stat(1001, nil), nil)
	if o.Name != "bob" || o.GID != 5001 || !slices.Equal(o.Groups, []uint32{999, 5001}) || o.Home != "/home/bob" {
		t.Errorf("owner: %+v", o)
	}
}

func TestOnlySite(t *testing.T) {
	for _, c := range []struct {
		project, root string
		want          bool
	}{
		{"/var/www/a", "/var/www/a/public", true}, {"/var/www/a/app", "/var/www/a", true}, {"/var/www/b", "/var/www/a/public", false}, {"/var/www/a", "", false},
	} {
		if onlySite(c.project, c.root) != c.want {
			t.Errorf("%s with the root %q: %v", c.project, c.root, !c.want)
		}
	}
}

// fakePHP is a binary with the text root looks for; running it would fail.
func fakePHP(t *testing.T, root, name, version string) {
	t.Helper()
	write(t, root, name, strings.Repeat("\x00", 1<<20-20)+"X-Powered-By: PHP/"+version+"\x00")
	if err := os.Chmod(filepath.Join(root, name), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestChoosePHP(t *testing.T) {
	bob := &Owner{Name: "bob", UID: 1001}
	site := []apps.Site{{Name: "shop.test", Root: "/home/bob/shop/public"}, {Name: "old.test", Root: "/home/bob/old"}}
	plesk, debian, rhel, cpanel := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	for _, v := range []string{"7.1", "8.2", "8.3"} {
		fakePHP(t, plesk, "opt/plesk/php/"+v+"/bin/php", v+".1")
	}
	write(t, plesk, "opt/plesk/php/8.3/etc/php-fpm.d/shop.test.conf", "[shop.test]\nuser = bob\n")
	write(t, plesk, "opt/plesk/php/7.1/etc/php-fpm.d/old.test.conf", "[old.test]\nuser = bob\n")
	fakePHP(t, debian, "usr/bin/php8.2", "8.2.10")
	fakePHP(t, debian, "usr/bin/php8.4", "8.4.1")
	write(t, debian, "etc/php/8.2/fpm/pool.d/www.conf", "; user = nobody\n[www]\nuser = www-data\n")
	write(t, debian, "etc/php/8.4/fpm/pool.d/bob.conf", "[global]\nuser = x\n[bob]\nuser = bob\n")
	fakePHP(t, rhel, "usr/bin/php", "8.0.30")
	write(t, rhel, "etc/php-fpm.d/www.conf", "[www]\nuser = apache\n[bob]\nuser = \"bob\"\n")
	fakePHP(t, cpanel, "opt/cpanel/ea-php81/root/usr/bin/php", "8.1.2")
	write(t, cpanel, "opt/cpanel/ea-php81/root/etc/php-fpm.d/shop.test.conf", "[shop_test]\nuser = bob\n")
	for _, c := range []struct {
		name, root, wanted, project string
		owner                       *Owner
		version, want               string
	}{
		{"plesk, pool of the site", plesk, "", "/home/bob/shop", bob, "8.3", ""},
		{"plesk, old site", plesk, "", "/home/bob/old", bob, "", CodePHPTooOld},
		{"plesk, no site of this project", plesk, "", "/home/bob/tool", bob, "", CodePHPUnknown},
		{"chosen in the panel", plesk, "8.2", "/home/bob/tool", bob, "8.2", ""},
		{"chosen but not there", plesk, "8.4", "/home/bob/shop", bob, "", CodePHPUnknown},
		{"chosen and too old", plesk, "7.1", "/home/bob/shop", bob, "", CodePHPTooOld},
		{"debian, pool of the user", debian, "", "/home/bob/shop", bob, "8.4", ""},
		{"debian, web user", debian, "", "/var/www/html", &Owner{Name: "www-data", UID: 33}, "8.2", ""},
		{"rhel", rhel, "", "/home/bob/shop", bob, "8.0", ""},
		{"cpanel", cpanel, "", "/home/bob/shop", bob, "8.1", ""},
		{"nothing there", t.TempDir(), "", "/home/bob/shop", bob, "", CodePHPUnknown},
	} {
		p, err := choosePHP(c.root, c.wanted, c.project, c.owner, site)
		if p.Version != c.version || code(err) != c.want {
			t.Errorf("%s: %+v %v", c.name, p, err)
		}
	}
	got := []string{}
	for _, p := range InstalledPHP(plesk) {
		got = append(got, p.Version)
	}
	if !slices.Equal(got, []string{"7.1", "8.2", "8.3"}) {
		t.Errorf("installed: %v", got)
	}
}

func TestNetwork(t *testing.T) {
	conf := "# comment\nsearch example.com\nnameserver 127.0.0.53\nnameserver 192.0.2.53\nnameserver 10.0.0.2\nnameserver 10.9.9.9\n"
	own := []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("10.0.0.7")}
	n := newNetwork([]byte(conf), own, nil)
	if fmt.Sprint(n.resolvers) != "[127.0.0.53 10.0.0.2]" {
		t.Errorf("resolvers: %v", n.resolvers) // the public one is open anyway, the fourth is not read by the C library
	}
	probes := n.probes()
	for _, want := range []string{"169.254.169.254", "203.0.113.7", "2001:db8::7", "127.0.0.1", "::1", "10.0.0.1", "192.168.0.1", "100.64.0.1"} {
		if !slices.Contains(probes, netip.MustParseAddr(want)) {
			t.Errorf("%s is not tried", want)
		}
	}
	rules := n.rules()
	for _, want := range []string{
		"ip daddr 127.0.0.53 meta l4proto { tcp, udp } th dport 53 accept\n\t\tip daddr 127.0.0.53 drop",
		`socket cgroupv2 level 1 "towerhoundpackages.slice" jump packages`, "table inet towerhound_packages",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("rules without %q:\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "skuid") {
		t.Error("a rule for the user would cut the site off from its database")
	}
	// Without a resolver in resolv.conf the C library asks 127.0.0.1.
	if n := newNetwork(nil, nil, nil); fmt.Sprint(n.resolvers) != "[127.0.0.1]" || slices.Contains(n.probes(), netip.MustParseAddr("127.0.0.1")) {
		t.Errorf("without resolv.conf: %v", n.resolvers)
	}
	if n := newNetwork([]byte("nameserver 9.9.9.9\n"), nil, nil); len(n.resolvers) != 0 {
		t.Errorf("a public resolver needs no rule: %v", n.resolvers)
	}
	allow := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	n = newNetwork([]byte("nameserver 10.0.0.2\n"), nil, allow)
	if p := n.probes(); len(n.resolvers) != 0 || slices.Contains(p, netip.MustParseAddr("10.0.0.1")) || !slices.Contains(p, netip.MustParseAddr("10.255.255.254")) {
		t.Errorf("with allow_hosts: %v %v", n.resolvers, n.probes())
	}
}

func TestParseAllowHosts(t *testing.T) {
	got, err := ParseAllowHosts([]string{"10.0.0.5", "192.168.4.0/24", "fd00::1"})
	if err != nil || fmt.Sprint(got) != "[10.0.0.5/32 192.168.4.0/24 fd00::1/128]" {
		t.Errorf("%v %v", got, err)
	}
	for _, bad := range []string{"repo.example.com", "127.0.0.1", "::1", "0.0.0.0/0", "::/0", "169.254.0.0/16", "127.0.0.0/7", "fe80::1%eth0", ""} {
		if _, err := ParseAllowHosts([]string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// TestUnit: what systemd is told. Whether it does it is for the worker to find out, and for sandbox_test.go.
func TestUnit(t *testing.T) {
	o := &Owner{UID: 1001, GID: 5001}
	s := &systemd{argv: []string{"/usr/local/bin/towerhound-agent", WorkerCommand}}
	n := newNetwork([]byte("nameserver 127.0.0.53\n"), []netip.Addr{netip.MustParseAddr("203.0.113.7")}, []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")})
	args := s.runArgs(unit{id: "01ARZ3NDEKTSV4RRFFQ69G5FAV", owner: o, net: n}, 257)
	for _, want := range []string{
		"User=1001", "Group=5001", "NoNewPrivileges=yes", "CapabilityBoundingSet=", "ProtectSystem=strict", "ProtectHome=read-only",
		"PrivateUsers=yes", "RestrictAddressFamilies=AF_INET AF_INET6", "ProtectProc=invisible", "MemoryMax=1536M", "MemorySwapMax=0", "TasksMax=64", "CPUQuota=100%",
		"OOMScoreAdjust=1000", "RuntimeMaxSec=900", "IPAddressAllow=10.0.0.5/32", "IPAddressAllow=127.0.0.53/32", "IPAddressDeny=169.254.0.0/16", "IPAddressDeny=203.0.113.7/32", "--slice=towerhoundpackages.slice",
	} {
		if !slices.Contains(args, want) {
			t.Errorf("no %s", want)
		}
	}
	all := strings.Join(args, "\n")
	for _, want := range []string{"169.254.0.0/16", "203.0.113.7/32", "127.0.0.0/8", "fc00::/7"} {
		if !strings.Contains(all, want) {
			t.Errorf("%s is not closed", want)
		}
	}
	for _, bad := range []string{"ReadWritePaths", "BindPaths", "PrivateNetwork", "RemoveIPC", "COMPOSER_ALLOW_SUPERUSER"} {
		if strings.Contains(all, bad) {
			t.Errorf("%s must not be there", bad)
		}
	}
	if old := strings.Join(s.runArgs(unit{id: "01ARZ3NDEKTSV4RRFFQ69G5FAV", owner: o, net: n}, 239), "\n"); strings.Contains(old, "ProtectProc") || strings.Contains(old, "RestrictSUIDSGID") {
		t.Error("systemd 239 refuses a unit with settings it does not know")
	}
	args = s.runArgs(unit{id: "01ARZ3NDEKTSV4RRFFQ69G5FAV-3", owner: o, net: n, write: "/home/bob/my shop 100%", offline: true}, 257)
	for _, want := range []string{`ReadWritePaths="/home/bob/my shop 100%"`, "PrivateNetwork=yes", "PrivateUsers=yes", "--unit=towerhound-packages-01arz3ndektsv4rrffq69g5fav-3.service"} {
		if !slices.Contains(args, want) {
			t.Errorf("no %s", want)
		}
	}
}

// TestRootStartsOnlySystemd: of the files of this package only worker.go, which refuses to run as root, and systemd start
// programs. Root starts no Composer, no PHP, no copy and no delete command.
func TestRootStartsOnlySystemd(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		set := token.NewFileSet()
		f, err := parser.ParseFile(set, name, b, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				if s, err := strconv.Unquote(n.Value); err == nil && (strings.Contains(s, "BindPaths") || strings.Contains(s, "ALLOW_SUPERUSER")) {
					t.Errorf("%s: %q", set.Position(n.Pos()), s)
				}
			case *ast.CallExpr:
				sel, ok := n.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, _ := sel.X.(*ast.Ident)
				if pkg == nil || !(pkg.Name == "exec" && strings.HasPrefix(sel.Sel.Name, "Command") || sel.Sel.Name == "StartProcess" || sel.Sel.Name == "ForkExec" || pkg.Name == "syscall" && sel.Sel.Name == "Exec") {
					return true
				}
				calls++
				if name == "worker.go" {
					return true
				}
				program := string(b[n.Args[1].Pos()-1 : n.Args[1].End()-1])
				if name != "sandbox.go" || program != "s.runBin" && program != "s.ctl" {
					t.Errorf("%s starts %s", set.Position(n.Pos()), program)
				}
			}
			return true
		})
	}
	if calls == 0 {
		t.Error("the check finds nothing any more")
	}
}

func TestSelfCheck(t *testing.T) {
	const status = "Name:\tx\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n"
	const mounts = "1 0 8:1 / / ro,relatime - ext4 /dev/sda1 rw\n2 1 0:5 / /tmp rw - tmpfs tmpfs rw\n3 1 0:6 / /proc rw - proc proc rw\n4 1 8:2 / /data\\040disk ro - ext4 /dev/sdb rw\n"
	resolver := netip.MustParseAddr("127.0.0.53")
	x := expectation{UID: 1001, GID: 5001, Groups: []uint32{999, 5001}, ReadOnly: []string{"/", "/etc", "/var/lib"}, Project: "/home/bob/a b", Dev: 1, Ino: 2,
		Closed: []netip.Addr{netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("203.0.113.7")}, Resolvers: []netip.Addr{resolver}}
	text := func(s string) func() (string, error) { return func() (string, error) { return s, nil } }
	good := func() system {
		return system{
			ids:    func() (uint32, uint32, []uint32, error) { return 1001, 5001, []uint32{5001, unmapped}, nil },
			uidMap: text("         0          0          1\n      1001       1001          1\n"),
			status: text(status), cgroup: text("0::/" + Slice + "/towerhound-packages-x.service\n"), mounts: text(mounts),
			readOnly: func(string) (bool, error) { return true, nil },
			unix:     func() error { return syscall.EAFNOSUPPORT },
			udp:      func(netip.AddrPort) error { return syscall.EPERM },
			tcp:      func(netip.AddrPort) error { return os.ErrDeadlineExceeded },
			inode:    func(string) (uint64, uint64, error) { return 1, 2, nil },
		}
	}
	if name, err := good().selfCheck(x); err != nil {
		t.Fatalf("good: %s %v", name, err)
	}
	writable := func(dir string) func(string) (bool, error) {
		return func(d string) (bool, error) { return d != dir, nil }
	}
	reach := func(a string, port uint16) func(netip.AddrPort) error {
		return func(p netip.AddrPort) error {
			if p == netip.AddrPortFrom(netip.MustParseAddr(a), port) {
				return nil
			}
			return syscall.EPERM
		}
	}
	for _, c := range []struct {
		name, want string
		change     func(*system)
	}{
		{"root", checkUser, func(s *system) {
			s.ids = func() (uint32, uint32, []uint32, error) { return 0, 5001, []uint32{unmapped}, nil }
		}},
		{"another user", checkUser, func(s *system) {
			s.ids = func() (uint32, uint32, []uint32, error) { return 1002, 5001, []uint32{unmapped}, nil }
		}},
		{"another group", checkUser, func(s *system) {
			s.ids = func() (uint32, uint32, []uint32, error) { return 1001, 33, []uint32{unmapped}, nil }
		}},
		{"one more group", checkUser, func(s *system) {
			s.ids = func() (uint32, uint32, []uint32, error) { return 1001, 5001, []uint32{unmapped, unmapped}, nil }
		}},
		{"a group of the server", checkUser, func(s *system) {
			s.ids = func() (uint32, uint32, []uint32, error) { return 1001, 5001, []uint32{999}, nil }
		}},
		{"user ids of the server", checkUserNS, func(s *system) { s.uidMap = text("         0          0 4294967295\n") }},
		{"user ids of a container", checkUserNS, func(s *system) { s.uidMap = text("0 100000 65536\n") }},
		{"another user in the namespace", checkUserNS, func(s *system) { s.uidMap = text("0 0 1\n1001 1001 1\n1002 1002 1\n") }},
		{"no user ids", checkUserNS, func(s *system) { s.uidMap = text("") }},
		{"new privileges", checkRights, func(s *system) { s.status = text(strings.Replace(status, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1)) }},
		{"a capability", checkRights, func(s *system) {
			s.status = text(strings.Replace(status, "CapBnd:\t0000000000000000", "CapBnd:\t0000000000001000", 1))
		}},
		{"no status", checkRights, func(s *system) { s.status = text("") }},
		{"system calls", checkSeccomp, func(s *system) { s.status = text(strings.Replace(status, "Seccomp:\t2", "Seccomp:\t0", 1)) }},
		{"cgroup v1", checkSlice, func(s *system) {
			s.cgroup = text("4:memory:/" + Slice + "/x.service\n1:name=systemd:/" + Slice + "/x.service\n")
		}},
		{"another slice", checkSlice, func(s *system) { s.cgroup = text("0::/system.slice/x.service\n") }},
		{"/", checkFiles, func(s *system) { s.readOnly = writable("/") }},
		{"/etc", checkFiles, func(s *system) { s.readOnly = writable("/etc") }},
		{"/var/lib", checkFiles, func(s *system) { s.readOnly = writable("/var/lib") }},
		{"a disk of its own", checkFiles, func(s *system) { s.readOnly = writable("/data disk") }},
		{"unix socket", checkUnix, func(s *system) { s.unix = func() error { return nil } }},
		{"cloud metadata", checkNetwork, func(s *system) { s.udp = reach("169.254.169.254", 9) }},
		{"own address", checkNetwork, func(s *system) { s.udp = reach("203.0.113.7", 53) }},
		{"another error is no proof", checkNetwork, func(s *system) { s.udp = func(netip.AddrPort) error { return errors.New("?") } }},
		{"resolver, UDP", checkDNS, func(s *system) { s.udp = reach("127.0.0.53", 9) }},
		{"resolver, TCP", checkDNS, func(s *system) { s.tcp = reach("127.0.0.53", 9) }},
		{"resolver, nothing listens", checkDNS, func(s *system) { s.tcp = func(netip.AddrPort) error { return syscall.ECONNREFUSED } }},
		{"link to /etc", checkProject, func(s *system) { s.inode = func(string) (uint64, uint64, error) { return 1, 99, nil } }},
		{"project on another disk", checkProject, func(s *system) { s.inode = func(string) (uint64, uint64, error) { return 9, 2, nil } }},
		{"project gone", checkProject, func(s *system) { s.inode = func(string) (uint64, uint64, error) { return 1, 2, os.ErrNotExist } }},
	} {
		s := good()
		c.change(&s)
		if name, err := s.selfCheck(x); err == nil || name != c.want {
			t.Errorf("%s: %q %v, want %s", c.name, name, err, c.want)
		}
		if checkTexts[c.want] == "" {
			t.Errorf("no text for %s", c.want)
		}
	}
}

// The system inventory gets every pool with its PHP, also where PHP has no command line binary.
func TestPools(t *testing.T) {
	plesk, fpm := t.TempDir(), t.TempDir()
	write(t, plesk, "opt/plesk/php/8.3/etc/php-fpm.d/shop.test.conf", "[shop.test]\nuser = bob\n")
	fakePHP(t, fpm, "usr/sbin/php-fpm", "8.0.30")
	write(t, fpm, "etc/php-fpm.d/www.conf", "[www]\nuser = apache\n")
	for root, want := range map[string]inventory.Pool{
		plesk: {Source: inventory.PHPPlesk, Version: "8.3", Names: []string{"shop.test", "shop.test"}},
		fpm:   {Source: inventory.PHPSystem, Version: "8.0", Names: []string{"www", "www"}},
	} {
		if got := Pools(root); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
			t.Errorf("%+v, want %+v", got, want)
		}
	}
}
