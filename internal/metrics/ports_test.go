package metrics

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The /proc/net fixtures were written for a little-endian host (amd64, arm64), as the kernel prints them there.
func skipBigEndian(t *testing.T) {
	t.Helper()
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("fixtures are little-endian")
	}
}

func TestParseProcNetIPv4AndIPv6(t *testing.T) {
	skipBigEndian(t)
	v4 := ParseProcNet(fixture(t, "ports/net-tcp"), "tcp")
	if len(v4) != 16 {
		t.Fatalf("tcp lines: %d", len(v4))
	}
	if got := v4[0]; got.Local != netip.MustParseAddrPort("0.0.0.0:22") || got.State != stateListen || got.Inode != 1001 {
		t.Fatalf("first tcp line: %+v", got)
	}
	if got := v4[6]; got.Local != netip.MustParseAddrPort("203.0.113.10:443") || got.Remote != netip.MustParseAddrPort("198.51.100.7:51000") || got.State != 0x01 {
		t.Fatalf("established line: %+v", got)
	}

	v6 := ParseProcNet(fixture(t, "ports/net-tcp6"), "tcp")
	if len(v6) != 6 {
		t.Fatalf("tcp6 lines: %d", len(v6))
	}
	if got := v6[0].Local; got != netip.MustParseAddrPort("[::]:22") {
		t.Fatalf("tcp6 wildcard: %v", got)
	}
	// A dual-stack socket's IPv4-mapped addresses come back as IPv4.
	if got := v6[2]; got.Local != netip.MustParseAddrPort("203.0.113.10:443") || got.Remote != netip.MustParseAddrPort("198.51.100.9:50000") {
		t.Fatalf("mapped: %+v", got)
	}
	if got := v6[3]; got.Local != netip.MustParseAddrPort("[2001:db8::10]:443") || got.Remote != netip.MustParseAddrPort("[2001:db8:1:2::5]:50001") {
		t.Fatalf("ipv6 connection: %+v", got)
	}
	if got := ParseProcNet([]byte("header\n  0: zz:0016 00000000:0000 0A x x x 0 0 1\n  1: short\n"), "tcp"); len(got) != 0 {
		t.Fatalf("malformed lines must be skipped: %+v", got)
	}
}

func portsHost(t *testing.T) Host {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "proc/net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "proc/sys/net/ipv4"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"tcp", "tcp6", "udp", "udp6"} {
		if err := os.WriteFile(filepath.Join(root, "proc/net", f), fixture(t, "ports/net-"+f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "proc/sys/net/ipv4/ip_local_port_range"), []byte("32768\t60999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// pid → comm, fd targets. 200 holds the second SO_REUSEPORT socket of :443 only.
	procs := map[string]struct {
		comm string
		fds  []string
	}{
		"100": {"sshd\n", []string{"socket:[1001]", "socket:[2001]", "/dev/null"}},
		"200": {"nginx\n", []string{"pipe:[77]", "socket:[1003]", "socket:[2002]", "socket:[4001]", "socket:[1101]"}},
		"300": {"mariadbd\n", []string{"socket:[1004]"}},
		"400": {"chronyd\n", []string{"anon_inode:[eventfd]", "socket:[3001]"}},
	}
	for pid, p := range procs {
		dir := filepath.Join(root, "proc", pid)
		if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(p.comm), 0o644); err != nil {
			t.Fatal(err)
		}
		for i, target := range p.fds {
			if err := os.Symlink(target, filepath.Join(dir, "fd", fmt.Sprint(i+3))); err != nil {
				t.Fatal(err)
			}
		}
	}
	return Host{Root: root}
}

func name(s string) *string { return &s }

func TestPortsFromProcFixtures(t *testing.T) {
	skipBigEndian(t)
	s := &Sampler{Host: portsHost(t)}
	got := s.ports()

	want := []Listener{
		{"tcp", "0.0.0.0", 22, name("sshd")},
		{"tcp", "::", 22, name("sshd")},
		{"tcp", "127.0.0.53", 53, nil},
		{"tcp", "0.0.0.0", 443, name("nginx")}, // found through the second SO_REUSEPORT socket
		{"tcp", "::", 443, name("nginx")},
		{"tcp", "127.0.0.1", 3306, name("mariadbd")},
		{"tcp", "203.0.113.10", 8080, nil},
		{"udp", "127.0.0.53", 53, nil},
		{"udp", "0.0.0.0", 123, name("chronyd")},
		{"udp", "::", 443, name("nginx")},
		// not listed: unconnected UDP sockets on ephemeral ports (45678, 33445) and the connected UDP socket
	}
	if !reflect.DeepEqual(got.Listeners, want) {
		t.Fatalf("listeners:\n got %s\nwant %s", js(got.Listeners), js(want))
	}

	wantConns := []PortConnections{
		{Protocol: "tcp", Port: 22, Total: 2, States: map[string]int{"established": 1, "close_wait": 1}, Sources: 2,
			TopSources: []SourceCount{{"198.51.100.0/24", 1}, {"2001:db8:1::/48", 1}}},
		// IPv4 (two through the dual-stack socket) and IPv6; SYN_RECV and NEW_SYN_RECV both count as syn_recv.
		{Protocol: "tcp", Port: 443, Total: 7, States: map[string]int{"established": 4, "time_wait": 1, "syn_recv": 2}, Sources: 7,
			TopSources: []SourceCount{{"198.51.100.0/24", 3}, {"192.0.2.0/24", 2}, {"2001:db8:1::/48", 2}}},
		// Loopback clients are counted but never listed as a source.
		{Protocol: "tcp", Port: 3306, Total: 1, States: map[string]int{"established": 1}, Sources: 1, TopSources: []SourceCount{}},
		// Not counted: outbound connections, SYN_SENT, and 10.0.0.5:8080 (8080 listens on 203.0.113.10 only).
	}
	if !reflect.DeepEqual(got.Connections, wantConns) {
		t.Fatalf("connections:\n got %s\nwant %s", js(got.Connections), js(wantConns))
	}
	if got.Truncated {
		t.Fatal("not truncated")
	}

	// Wire form: process null when unknown, empty lists as [], no single remote address anywhere.
	b, _ := json.Marshal(got)
	for _, needle := range []string{`"process":null`, `"top_sources":[]`, `"truncated":false`} {
		if !strings.Contains(string(b), needle) {
			t.Fatalf("%s missing in %s", needle, b)
		}
	}
	for _, leak := range []string{"198.51.100.7", "198.51.100.9", "2001:db8:1:2::5", "51000", "45000", "1101"} {
		if strings.Contains(string(b), leak) {
			t.Fatalf("%s leaked into %s", leak, b)
		}
	}
}

func TestPortsProcessNamesAreCachedPerInode(t *testing.T) {
	skipBigEndian(t)
	h := portsHost(t)
	s := &Sampler{Host: h}
	s.ports()
	// The process tree goes away (or becomes unreadable); the listeners did not change, so the cached names stay.
	if err := os.RemoveAll(filepath.Join(h.Root, "proc/100")); err != nil {
		t.Fatal(err)
	}
	if got := s.ports().Listeners[0]; got.Process == nil || *got.Process != "sshd" {
		t.Fatalf("cached name lost: %+v", got)
	}
	// 1005 (127.0.0.53:53) was not found by a complete walk: remembered as unreadable.
	if v, ok := s.procNames[1005]; !ok || v != "" {
		t.Fatalf("unreadable inode not remembered: %q %v", v, ok)
	}
}

func TestProcessNamesBudget(t *testing.T) {
	skipBigEndian(t)
	h := portsHost(t)
	found, complete := h.ProcessNames(map[uint64]bool{1001: true, 9999: true}, -time.Second)
	if complete || len(found) != 0 {
		t.Fatalf("an exhausted budget must report an incomplete walk: %v %v", found, complete)
	}
	found, complete = h.ProcessNames(map[uint64]bool{1001: true, 9999: true}, time.Second)
	if !complete || found[1001] != "sshd" || len(found) != 1 {
		t.Fatalf("walk: %v %v", found, complete)
	}
}

func TestBuildPortsTruncatesKeepingExposedListeners(t *testing.T) {
	var sockets []Socket
	for i := range 200 {
		sockets = append(sockets, Socket{Protocol: "tcp", Local: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(10000+i)), State: stateListen, Inode: uint64(i + 1)})
	}
	for i := range 100 {
		sockets = append(sockets, Socket{Protocol: "tcp", Local: netip.AddrPortFrom(netip.MustParseAddr("0.0.0.0"), uint16(20000+i)), State: stateListen, Inode: uint64(1000 + i)})
	}
	p, inodes := BuildPorts(sockets, 32768, 60999)
	if !p.Truncated || len(p.Listeners) != MaxListeners || len(inodes) != MaxListeners {
		t.Fatalf("truncated=%v listeners=%d inodes=%d", p.Truncated, len(p.Listeners), len(inodes))
	}
	exposed := 0
	for _, l := range p.Listeners {
		if l.Address == "0.0.0.0" {
			exposed++
		}
	}
	if exposed != 100 {
		t.Fatalf("all exposed listeners must stay: %d", exposed)
	}
	for i := 1; i < len(p.Listeners); i++ {
		if p.Listeners[i-1].Port > p.Listeners[i].Port {
			t.Fatal("listeners must be sorted by port")
		}
	}
}

func TestEphemeralRangeFallback(t *testing.T) {
	if lo, hi := (Host{Root: t.TempDir()}).EphemeralRange(); lo != 32768 || hi != 60999 {
		t.Fatalf("fallback %d-%d", lo, hi)
	}
}

func TestSourceNetwork(t *testing.T) {
	for in, want := range map[string]string{
		"198.51.100.7":           "198.51.100.0/24",
		"2001:db8:1:2::5":        "2001:db8:1::/48",
		"2001:0:1:ffff::1":       "2001:0:1::/48",
		"203.0.113.255":          "203.0.113.0/24",
		"fe80::1:2:3:4":          "fe80::/48",
		"::ffff:198.51.100.7":    "198.51.100.0/24",
		"2001:db8:abcd:12::beef": "2001:db8:abcd::/48",
	} {
		if got := SourceNetwork(netip.MustParseAddr(in)).String(); got != want {
			t.Errorf("%s → %s, want %s", in, got, want)
		}
	}
}

func TestCleanProcessName(t *testing.T) {
	for in, want := range map[string]string{
		"nginx\n":          "nginx",
		"php-fpm8.3\n":     "php-fpm8.3",
		"bad\x01name\n":    "bad?name",
		"\xff\xfeweird\n":  "??weird",
		"kworker/0:1H\n":   "kworker/0:1H",
		"\n":               "",
		"Web Content\n":    "Web Content",
		"x\x7fy":           "x?y",
		"tab\tseparated\n": "tab?separated",
	} {
		if got := CleanProcessName([]byte(in)); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}

func TestPortsFollowThePlanAndTheLocalSwitch(t *testing.T) {
	skipBigEndian(t)
	ctx := context.Background()
	const at = 1796502900 // divisible by 300
	h := portsHost(t)

	// No plan (or a plan from an API that does not know ports): not sampled.
	if x := (&Sampler{Host: h, Systemd: Systemd{Root: h.Root}}).Sample(ctx, at, DefaultSchedule()); x != nil && x.Ports != nil {
		t.Fatal("ports must be off without a plan that lists them")
	}

	plan := (&Plan{SHA256: strings.Repeat("a", 64), Defaults: map[string]*int{KindPorts: ptr(300)}}).Schedule()
	x := (&Sampler{Host: h, Systemd: Systemd{Root: h.Root}}).Sample(ctx, at, plan)
	if x == nil || x.Ports == nil || len(x.Ports.Listeners) != 10 {
		t.Fatalf("ports due at %d: %+v", at, x)
	}
	if x := (&Sampler{Host: h, Systemd: Systemd{Root: h.Root}}).Sample(ctx, at+60, plan); x != nil && x.Ports != nil {
		t.Fatal("ports are not due 60 s later")
	}
	if x := (&Sampler{Host: h, Systemd: Systemd{Root: h.Root}, NoPorts: true}).Sample(ctx, at, plan); x != nil && x.Ports != nil {
		t.Fatal("policy.toml ports = false must win over the plan")
	}

	// A ports-only sample is a sample (services off, other kinds not due).
	only := (&Plan{SHA256: strings.Repeat("b", 64), Defaults: map[string]*int{KindSystem: ptr(3600), KindFilesystem: nil, KindInterface: nil, KindService: nil, KindPorts: ptr(300)}}).Schedule()
	x = (&Sampler{Host: h, Systemd: Systemd{Root: h.Root}}).Sample(ctx, at, only)
	if x == nil || x.Ports == nil || x.CPU != nil {
		t.Fatalf("ports-only sample: %+v", x)
	}
}

func js(v any) string { b, _ := json.Marshal(v); return string(b) }
func ptr(v int) *int  { return &v }
