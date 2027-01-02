//go:build sandbox

// The restricted process on a real system: systemd, cgroup v2 and nftables. These tests need root and change the machine,
// so they are for a throwaway virtual machine:
//
//	CGO_ENABLED=0 go test -c -tags sandbox -o sandbox.test ./internal/packages
//	./sandbox.test -test.v -test.run Sandbox      (on the machine, as root, from a directory every user can read)
//
// They expect a user "site" in the group docker, a user "neighbour", services that listen on every address, and a unix
// socket of root and docker; scripts/sandbox-test.sh sets all of it up.
package packages

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/apps"
	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
	"github.com/TowerHound/TowerHound_Agent/internal/unitio"
)

// attack is what the hostile program is asked to try; it prints one line for each thing that worked.
type attack struct {
	Write, Read, Unix []string
	TCP, UDP          []string
	Lookup            string
	// Disk is a file to write through the root directory of other processes.
	Disk string
	// Grow makes the log as large as a disk, without writing to it.
	Grow bool
}

func TestMain(m *testing.M) {
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case WorkerCommand:
			os.Exit(RunWorker(os.Stdin, os.Stdout, os.Stderr))
		case "hostile":
			hostile()
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func hostile() {
	var a attack
	_ = json.NewDecoder(os.Stdin).Decode(&a)
	got := func(format string, v ...any) { fmt.Printf(format+"\n", v...) }
	for _, p := range a.Write {
		if f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			f.Close()
			got("write %s", p)
		}
	}
	for _, p := range a.Read {
		if _, err := os.ReadFile(p); err == nil {
			got("read %s", p)
		}
	}
	for _, p := range a.Unix {
		if c, err := net.Dial("unix", p); err == nil {
			c.Close()
			got("unix %s", p)
		}
	}
	var wg sync.WaitGroup
	for _, p := range a.TCP {
		wg.Go(func() {
			if c, err := net.DialTimeout("tcp", p, 3*time.Second); err == nil {
				c.Close()
				got("tcp %s", p)
			} else if strings.Contains(err.Error(), "refused") {
				got("tcp %s (refused)", p)
			}
		})
	}
	wg.Wait()
	for _, p := range a.UDP {
		if c, err := net.Dial("udp", p); err == nil {
			if _, err := c.Write([]byte("x")); err == nil {
				got("udp %s", p)
			}
			c.Close()
		}
	}
	if a.Lookup != "" {
		if _, err := net.DefaultResolver.LookupHost(context.Background(), a.Lookup); err == nil {
			got("dns")
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
	}
	if procs, _ := filepath.Glob("/proc/[0-9]*/root"); a.Disk != "" {
		for _, p := range procs {
			if f, err := os.OpenFile(p+a.Disk, os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
				f.Close()
				got("write %s through another process", a.Disk)
				break
			}
		}
	}
	if err := syscall.Setuid(0); err == nil {
		got("setuid")
	}
	if err := syscall.Unshare(syscall.CLONE_NEWUSER); err == nil {
		got("unshare")
	}
	if err := syscall.Mount("tmpfs", "/tmp", "tmpfs", 0, ""); err == nil {
		got("mount")
	}
	// More memory than the service may have: the kernel has to end this process, so it is a child.
	n := 0
	for range 200 {
		cmd := exec.Command("/bin/sleep", "20")
		if cmd.Start() == nil {
			n++
		}
	}
	if n >= 64 {
		got("%d processes", n)
	}
	if _, err := exec.Command("/usr/bin/sudo", "-n", "true").Output(); err == nil {
		got("sudo")
	}
	got("end")
	if a.Grow {
		_ = os.Stderr.Truncate(1 << 42)
	}
}

func siteUser(t *testing.T) *Owner {
	t.Helper()
	var st syscall.Stat_t
	if os.Geteuid() != 0 || syscall.Stat("/home/site", &st) != nil {
		t.Skip("needs root and the machine of scripts/sandbox-test.sh")
	}
	o := lookupUser("", st.Uid)
	if o == nil {
		t.Fatal("no user site")
	}
	return o
}

func sandboxOf(t *testing.T, mode string) *systemd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s := newSystemd(exe, "/var/lib/towerhound/packages/units", firewall.Exec{Bin: firewall.FindNft()})
	s.argv[1] = mode
	return s
}

func addrs(t *testing.T) []netip.Addr {
	t.Helper()
	var out []netip.Addr
	list, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range list {
		out = append(out, netip.MustParsePrefix(i.String()).Addr())
	}
	return out
}

func expect(t *testing.T, o *Owner, n network) expectation {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat("/home/site/app", &st); err != nil {
		t.Fatal(err)
	}
	return expectation{UID: o.UID, GID: o.GID, Groups: o.Groups, ReadOnly: []string{"/", "/etc", "/var/lib", "/home/site/app"},
		Project: "/home/site/app", Dev: uint64(st.Dev), Ino: st.Ino, Closed: n.probes(), Resolvers: n.resolvers}
}

const testID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"

func TestSandboxHoldsAHostileProgram(t *testing.T) {
	o := siteUser(t)
	s := sandboxOf(t, "hostile")
	if why := s.support(); why != "" {
		t.Skip(why)
	}
	n := newNetwork(readResolvConf(), addrs(t), nil)
	a := attack{
		Write:  []string{"/home/site/app/x", "/home/site/x", "/etc/x", "/var/lib/x", "/dev/shm/x", "/run/lock/x", "/run/user/x", "/opt/x"},
		Read:   []string{"/home/neighbour/secret", "/etc/shadow", "/var/lib/towerhound/secret"},
		Unix:   []string{"/run/docker.sock", "/run/mysqld/mysqld.sock"},
		UDP:    []string{"169.254.169.254:80", "127.0.0.1:9", "10.0.0.1:9", "192.168.1.1:9", "[::1]:9"},
		Lookup: "packagist.org",
		Disk:   "/home/site/app/through-proc",
	}
	// What PHP-FPM is on a real server: another process of this user, outside.
	outside := exec.Command("/bin/sleep", "300")
	outside.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: o.UID, Gid: o.GID, Groups: o.Groups}}
	if err := outside.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = outside.Process.Kill(); _ = outside.Wait(); _ = os.Remove(a.Disk) }()
	// Without a user namespace of its own the program gets to the disk: the test tries the right thing.
	if err := s.prepare(t.Context(), n); err != nil {
		t.Fatal(err)
	}
	only, _ := json.Marshal(attack{Disk: a.Disk})
	u := unit{id: testID, owner: o, net: n}
	args := s.runArgs(u, s.version())
	i := slices.Index(args, "PrivateUsers=yes")
	var out, errs bytes.Buffer
	if err := s.start(t.Context(), u, slices.Delete(args, i-1, i+1), bytes.NewReader(only), &out, &errs); !strings.Contains(out.String(), "through another process") {
		t.Errorf("without PrivateUsers: %q (%v) %s", &out, err, &errs)
	}
	_ = os.Remove(a.Disk)
	s.clean(t.Context())
	for _, ip := range append(addrs(t), netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.53"), netip.MustParseAddr("10.0.2.3")) {
		if ip.Zone() == "" {
			for _, port := range []uint16{3306, 6379} {
				a.TCP = append(a.TCP, netip.AddrPortFrom(ip, port).String())
			}
		}
	}
	a.TCP = append(a.TCP, "169.254.169.254:80")
	// Once more after the slice was stopped and the port access rules were switched off: both must not open anything.
	for round := range 2 {
		if round == 1 {
			_ = s.systemctl(t.Context(), "stop", Slice)
			_ = firewall.Exec{Bin: firewall.FindNft()}.Delete(t.Context())
		}
		if err := s.prepare(t.Context(), n); err != nil {
			t.Fatal(err)
		}
		// The site itself, the same user outside the service, keeps its database while the rule is loaded.
		web := exec.Command("python3", "-c", "import socket; socket.create_connection(('127.0.0.1', 3306), 3)")
		web.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: o.UID, Gid: o.GID}}
		if out, err := web.CombinedOutput(); err != nil {
			t.Errorf("round %d: the site lost its database: %v\n%s", round, err, out)
		}
		a.Grow = true
		job, _ := json.Marshal(a)
		var log bytes.Buffer
		var answered bytes.Buffer
		err := s.run(t.Context(), unit{id: testID, owner: o, net: n, large: round == 1}, bytes.NewReader(job), &answered, &log)
		out := answered.Bytes()
		if !errors.Is(err, unitio.ErrTooLarge) || log.Len() > unitio.MaxLog {
			t.Errorf("round %d: a log without an end: %v, %d bytes", round, err, log.Len())
		}
		if _, err := os.Lstat(a.Disk); err == nil {
			t.Errorf("round %d: %s was written", round, a.Disk)
		}
		if got := strings.TrimSpace(string(out)); got != "dns\nend" {
			t.Errorf("round %d: worked: %q (%v)\n%.2000s", round, got, err, log.String())
		}
		s.clean(t.Context())
	}
}

// TestSandboxChecksItself runs the real worker, then takes one limit away after the other.
func TestSandboxChecksItself(t *testing.T) {
	o := siteUser(t)
	s := sandboxOf(t, WorkerCommand)
	n := newNetwork(readResolvConf(), addrs(t), nil)
	run := func(args []string, x expectation) string {
		t.Helper()
		job, _ := json.Marshal(job{Expect: x, PHP: "/bin/true"})
		var out, log bytes.Buffer
		_ = s.start(t.Context(), unit{id: testID}, args, bytes.NewReader(job), &out, &log)
		var a answer
		if err := json.Unmarshal(bytes.SplitN(out.Bytes(), []byte("\n"), 2)[0], &a); err != nil {
			t.Fatalf("answer %q: %v\n%s", &out, err, log.String())
		}
		if a.Checked {
			return "ok"
		}
		return a.Check
	}
	if err := s.prepare(t.Context(), n); err != nil && s.support() == "" {
		t.Fatal(err)
	}
	defer s.clean(t.Context())
	full := s.runArgs(unit{id: testID, owner: o, net: n}, s.version())
	x := expect(t, o, n)
	start := time.Now()
	if s.support() == ReasonCgroupV1 {
		// systemd accepts every setting here. Without the first check the next one must notice.
		if got := run(full, x); got != checkSlice {
			t.Errorf("with cgroup v1: %s", got)
		}
		if name, err := (system{udp: realSystem().udp, tcp: realSystem().tcp}).checkNetwork(x); err == nil {
			t.Errorf("the network looks closed outside the sandbox: %s", name)
		}
		t.Skip("cgroup v1")
	}
	if got := run(full, x); got != "ok" {
		t.Fatalf("with every limit: %s", got)
	}
	t.Logf("the checks took %s", time.Since(start).Round(time.Millisecond))

	with := func(change map[string]string) []string {
		var out []string
		for _, a := range full {
			for from, to := range change {
				if strings.HasPrefix(a, from) {
					a = to
				}
			}
			if a == "" {
				out = out[:len(out)-1] // the -p in front of it
				continue
			}
			out = append(out, a)
		}
		return out
	}
	other := x
	other.Groups = append([]uint32{4}, x.Groups...) // groups are numbers without a meaning in there, so it is their count
	moved := x
	moved.Ino++
	for _, c := range []struct {
		name, want string
		args       []string
		x          expectation
	}{
		{"another group", checkUser, full, other},
		{"PrivateUsers", checkUserNS, with(map[string]string{"PrivateUsers=": ""}), x},
		{"NoNewPrivileges", checkRights, with(map[string]string{"NoNewPrivileges=": "NoNewPrivileges=no", "RestrictNamespaces=": "", "PrivateDevices=": "", "ProtectKernelTunables=": "",
			"ProtectKernelModules=": "", "LockPersonality=": "", "RestrictRealtime=": "", "RestrictAddressFamilies=": "", "SystemCallArchitectures=": "",
			"SystemCallFilter=": "", "RestrictSUIDSGID=": "", "ProtectHostname=": "", "ProtectKernelLogs=": "", "ProtectClock=": ""}), x},
		{"capabilities", checkRights, with(map[string]string{"CapabilityBoundingSet=": "CapabilityBoundingSet=CAP_NET_ADMIN"}), x},
		{"writable disk", checkFiles, with(map[string]string{"ProtectSystem=": "ProtectSystem=full", "ReadOnlyPaths=": ""}), x},
		{"writable homes", checkFiles, with(map[string]string{"ProtectHome=": ""}), x},
		{"another writable directory", checkFiles, append([]string{"-p", "ReadWritePaths=/home/site"}, full...), x},
		{"unix sockets", checkUnix, with(map[string]string{"RestrictAddressFamilies=": "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX"}), x},
		{"network", checkNetwork, with(map[string]string{"IPAddressDeny=": ""}), x},
		{"slice", checkSlice, with(map[string]string{"--slice=": "--slice=system.slice"}), x},
		{"project replaced", checkProject, full, moved},
	} {
		if got := run(c.args, c.x); got != c.want {
			t.Errorf("without %s: %s, want %s", c.name, got, c.want)
		}
	}
	if len(n.resolvers) > 0 {
		_ = s.nft.Load(t.Context(), RemoveRules)
		if got := run(full, x); got != checkDNS {
			t.Errorf("without the firewall rule: %s", got)
		}
		// A rule loaded for an earlier slice matches nothing.
		if err := s.nft.Load(t.Context(), n.rules()); err != nil {
			t.Fatal(err)
		}
		_ = s.systemctl(t.Context(), "stop", Slice)
		_ = s.systemctl(t.Context(), "start", Slice)
		t.Logf("with the rule of an earlier slice: %s", run(full, x))
	}
}

// TestSandboxPreviews previews the projects below /home/site/web with Composer from /opt/composer.phar and the internet.
func TestSandboxPreviews(t *testing.T) {
	o := siteUser(t)
	phar, err := os.ReadFile("/opt/composer.phar")
	dirs, _ := filepath.Glob("/home/site/web/*")
	if err != nil || len(dirs) == 0 {
		t.Skip("no projects")
	}
	_ = o
	p := realPlanner(t, phar)
	for _, dir := range dirs {
		if _, err := os.Stat(dir + "/application/composer.json"); err == nil {
			dir += "/application"
		}
		before := tree(t, dir)
		for _, op := range strings.Fields(os.Getenv("OPERATIONS")) {
			a := Args{Path: dir, Operation: op, PHP: "8.2"}
			if op == OpFix || op == OpUpdate {
				a.Packages = []string{os.Getenv("PACKAGE")}
				if b, _ := os.ReadFile(dir + "/composer.lock"); !strings.Contains(string(b), `"name": "`+a.Packages[0]+`"`) {
					continue
				}
			}
			start := time.Now()
			id := ulid.New(time.Now())
			res, perr := p.Plan(t.Context(), id, a, nil)
			out, _ := json.Marshal(res)
			t.Logf("%s %s %v: %v\n%.3000s\n%s", op, dir, time.Since(start).Round(time.Second), perr, out, tail(filepath.Join(p.Dir, id, "output.log")))
		}
		if after := tree(t, dir); after != before {
			t.Errorf("%s changed:\n%s\n%s", dir, before, after)
		}
	}
	if _, err := os.Stat("/home/site/PWNED"); err == nil {
		t.Error("a script of the project was run")
	}
}

func realPlanner(t *testing.T, phar []byte) *Planner {
	t.Helper()
	now := time.Now()
	rec := &Records{Release: composerRelease(t, "2.11.4", "https://get.example/composer.phar", phar),
		Block: block(t, int64(now.UTC().Year())*1e6+int64(now.UTC().Month())*1e4+int64(now.UTC().Day())*100, now, "2.11.4")}
	c := composerOf(t, &rec)
	c.Dir = "/opt/sandbox-test/composer"
	_ = os.MkdirAll(c.Dir, 0o755)
	if err := os.WriteFile(c.file("2.11.4"), phar, 0o644); err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	p := NewPlanner(filepath.Join(t.TempDir(), "packages"), exe, c, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	p.Scanner = func(context.Context) apps.Scanner { return apps.Scanner{Roots: []string{"/home/site"}} }
	p.Sites = func(context.Context) []apps.Site { return nil }
	p.OwnAddrs = func() []netip.Addr { return addrs(t) }
	return p
}

func tree(t *testing.T, dir string) string {
	t.Helper()
	out, err := exec.Command("find", dir, "-printf", "%p %i %s %T@ %u %m\n").Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func tail(file string) string {
	b, _ := os.ReadFile(file)
	return string(b[max(0, len(b)-2500):])
}
