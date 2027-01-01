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
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
)

// attack is what the hostile program is asked to try; it prints one line for each thing that worked.
type attack struct {
	Write, Read, Unix []string
	TCP, UDP          []string
	Lookup            string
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
	s := newSystemd(exe, firewall.Exec{Bin: firewall.FindNft()})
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
	n := newNetwork(readResolvConf(), addrs(t), nil)
	a := attack{
		Write:  []string{"/home/site/app/x", "/home/site/x", "/etc/x", "/var/lib/x", "/dev/shm/x", "/run/lock/x", "/run/user/x", "/opt/x"},
		Read:   []string{"/home/neighbour/secret", "/etc/shadow", "/var/lib/towerhound/secret"},
		Unix:   []string{"/run/docker.sock", "/run/mysqld/mysqld.sock"},
		UDP:    []string{"169.254.169.254:80", "127.0.0.1:9", "10.0.0.1:9", "192.168.1.1:9", "[::1]:9"},
		Lookup: "packagist.org",
	}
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
		job, _ := json.Marshal(a)
		var log bytes.Buffer
		out, err := s.run(t.Context(), testID, o, n, job, &log)
		if got := strings.TrimSpace(string(out)); got != "dns\nend" {
			t.Errorf("round %d: worked: %q (%v)\n%s", round, got, err, log.String())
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
		cmd := exec.Command(s.runBin, args...)
		cmd.Stdin = bytes.NewReader(job)
		var log bytes.Buffer
		cmd.Stderr = &log
		out, _ := cmd.Output()
		var a answer
		if err := json.Unmarshal(bytes.SplitN(out, []byte("\n"), 2)[0], &a); err != nil {
			t.Fatalf("answer %q: %v\n%s", out, err, log.String())
		}
		if a.Checked {
			return "ok"
		}
		return a.Check
	}
	if err := s.prepare(t.Context(), n); err != nil {
		t.Fatal(err)
	}
	defer s.clean(t.Context())
	full := s.runArgs(testID, o, n, s.version())
	x := expect(t, o, n)
	start := time.Now()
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
	other.Groups = append([]uint32{4}, x.Groups...)
	moved := x
	moved.Ino++
	for _, c := range []struct {
		name, want string
		args       []string
		x          expectation
	}{
		{"another group", checkUser, full, other},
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
