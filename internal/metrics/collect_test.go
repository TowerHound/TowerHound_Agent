package metrics

import (
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCPUPercentsFromProcStat(t *testing.T) {
	prev, err := ParseCPUTimes(fixture(t, "stat-1"))
	if err != nil {
		t.Fatal(err)
	}
	cur, err := ParseCPUTimes(fixture(t, "stat-2"))
	if err != nil {
		t.Fatal(err)
	}
	if prev.Total() != 95000 || cur.Total() != 97000 {
		t.Fatalf("totals %d %d (guest must not be added)", prev.Total(), cur.Total())
	}
	// Δtotal 2000, Δidle 1000, Δiowait 100, Δsteal 200 → usage (2000−1000−100)/2000.
	u, io, st, ok := CPUPercents(prev, cur)
	if !ok || u != 45 || io != 5 || st != 10 {
		t.Fatalf("usage=%v iowait=%v steal=%v ok=%v", u, io, st, ok)
	}
}

func TestCPUPercentsCounterReset(t *testing.T) {
	prev, _ := ParseCPUTimes(fixture(t, "stat-2"))
	cur, _ := ParseCPUTimes(fixture(t, "stat-1"))
	if _, _, _, ok := CPUPercents(prev, cur); ok {
		t.Fatal("a total that went backwards must give no percentages")
	}
	if _, _, _, ok := CPUPercents(prev, prev); ok {
		t.Fatal("an empty window must give no percentages")
	}
	// iowait stepping back counts as zero, the rest stays valid.
	cur = prev
	cur.User += 100
	cur.Idle += 100
	cur.Iowait -= 10
	u, io, _, ok := CPUPercents(prev, cur)
	if !ok || io != 0 || u < 0 || u > 100 {
		t.Fatalf("usage=%v iowait=%v ok=%v", u, io, ok)
	}
}

func TestParseMeminfo(t *testing.T) {
	m, err := ParseMeminfo(fixture(t, "meminfo"))
	if err != nil {
		t.Fatal(err)
	}
	want := Memory{TotalBytes: 16234716 * 1024, AvailableBytes: 8716288 * 1024, SwapTotalBytes: 4194300 * 1024, SwapUsedBytes: 0}
	if m != want {
		t.Fatalf("got %+v", m)
	}
	// Kernels before 3.14: MemFree + Buffers + Cached.
	m, _ = ParseMeminfo([]byte("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 250 kB\nSwapTotal: 200 kB\nSwapFree: 150 kB\n"))
	if m.AvailableBytes != 400*1024 || m.SwapUsedBytes != 50*1024 {
		t.Fatalf("fallback %+v", m)
	}
}

func TestCountCPUList(t *testing.T) {
	for in, want := range map[string]int{"0-7": 8, "0": 1, "0-3,5,7-8": 7, "": 0, "x": 0} {
		if got := countCPUList(in); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
}

func TestParseMountinfoFilters(t *testing.T) {
	got := ParseMountinfo(fixture(t, "mountinfo"))
	want := []Mount{
		{"/", "xfs"},
		{"/var/www/vhosts", "ext4"},
		{"/boot", "xfs"},
		{"/backup disk", "ext4"},
		{"/data", "btrfs"},
	}
	// Not reported: proc/sys/dev/run trees, tmpfs, the bind mount of the vhosts device, overlay and container
	// storage, snaps, nfs.
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestFilesystemUsage(t *testing.T) {
	st := syscall.Statfs_t{Bsize: 4096, Frsize: 4096, Blocks: 1000, Bfree: 400, Bavail: 350, Files: 500, Ffree: 100}
	fs := FilesystemUsage(Mount{"/", "xfs"}, st)
	if fs.TotalBytes != 1000*4096 || fs.UsedBytes != 600*4096 || fs.AvailableBytes != 350*4096 || *fs.InodesTotal != 500 || *fs.InodesUsed != 400 {
		t.Fatalf("got %+v", fs)
	}
	st.Files, st.Ffree = 0, 0 // btrfs
	if fs := FilesystemUsage(Mount{"/data", "btrfs"}, st); fs.InodesTotal != nil || fs.InodesUsed != nil {
		t.Fatal("inode counts must be null without f_files")
	}
}

// fakeNet builds /sys/class/net under root: map of interface → "device", "bonding" and/or "master=<if>".
func fakeNet(t *testing.T, root string, ifs map[string][]string) {
	t.Helper()
	base := filepath.Join(root, "sys/class/net")
	for name := range ifs {
		os.MkdirAll(filepath.Join(base, name), 0o755)
	}
	for name, attrs := range ifs {
		for _, a := range attrs {
			switch {
			case a == "device" || a == "bonding":
				os.MkdirAll(filepath.Join(base, name, a), 0o755)
			case len(a) > 7 && a[:7] == "master=":
				if err := os.Symlink("../"+a[7:], filepath.Join(base, name, "master")); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

func TestSelectInterfacesBondAndVirtual(t *testing.T) {
	root := t.TempDir()
	fakeNet(t, root, map[string][]string{
		"lo": nil, "eth0": {"device"},
		"eth1": {"device", "master=bond0"}, "eth2": {"device", "master=bond0"}, "bond0": {"bonding"},
		"docker0": nil, "veth1a2b": {"device"}, "br-3f9c": nil,
	})
	h := Host{Root: root}
	names := []string{"lo", "eth0", "eth1", "eth2", "bond0", "docker0", "veth1a2b", "br-3f9c"}
	if got := h.SelectInterfaces(names); !reflect.DeepEqual(got, []string{"bond0", "eth0"}) {
		t.Fatalf("got %v (bond members and veth must be excluded)", got)
	}
}

func TestSelectInterfacesFallback(t *testing.T) {
	root := t.TempDir()
	fakeNet(t, root, map[string][]string{"lo": nil, "venet0": nil, "veth9": nil})
	if got := (Host{Root: root}).SelectInterfaces([]string{"lo", "venet0", "veth9"}); !reflect.DeepEqual(got, []string{"venet0"}) {
		t.Fatalf("got %v", got)
	}
}

func TestInterfaceDeltaCounterWentBack(t *testing.T) {
	prev := ParseNetDev(fixture(t, "net-dev-1"))
	cur := ParseNetDev(fixture(t, "net-dev-2"))
	if len(prev) != 8 || len(cur) != 8 {
		t.Fatalf("parsed %d / %d interfaces", len(prev), len(cur))
	}
	p := int64(60)
	pe := prev["eth0"]
	got := InterfaceDelta("eth0", &pe, cur["eth0"], &p)
	if got.RxBytes == nil || *got.RxBytes != 600000 || *got.RxPackets != 5000 || *got.RxDropped != 3 || *got.RxErrors != 0 {
		t.Fatalf("rx %+v", got)
	}
	if got.TxBytes != nil {
		t.Fatal("tx_bytes went backwards and must be null")
	}
	if *got.TxPackets != 5000 || *got.PeriodSeconds != 60 {
		t.Fatalf("tx %+v", got)
	}
	// First reading of an interface: every counter and the period are null.
	first := InterfaceDelta("eth0", nil, cur["eth0"], &p)
	if first.PeriodSeconds != nil || first.RxBytes != nil || first.TxDropped != nil {
		t.Fatalf("first %+v", first)
	}
}

func TestParseShowAndCandidates(t *testing.T) {
	out := []byte("Id=ssh.service\nLoadState=loaded\nActiveState=active\nSubState=running\n\n" +
		"Id=plesk-php83-fpm.service\nLoadState=loaded\nActiveState=failed\nSubState=failed\n\n" +
		"Id=nope.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n")
	got := ParseShow(out)
	if len(got) != 3 || got[0].ID != "ssh.service" || got[1].ActiveState != "failed" || got[2].LoadState != "not-found" {
		t.Fatalf("got %+v", got)
	}
	for u, want := range map[string]bool{
		"nginx.service": true, "php8.1-fpm.service": true, "php-fpm.service": true, "plesk-php83-fpm.service": true,
		"ea-php82-php-fpm.service": true, "sshd.service": true, "postgresql@15-main.service": true,
		"nginx.socket": false, "custom-app.service": false, "systemd-journald.service": false,
	} {
		if IsCandidate(u) != want {
			t.Errorf("IsCandidate(%q) = %v", u, !want)
		}
	}
}

func TestForeignMounts(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "proc/self"), 0o755)
	os.WriteFile(filepath.Join(root, "proc/self/mountinfo"), []byte(`22 1 8:1 / / rw - ext4 /dev/sda1 rw
23 22 0:40 / /home/bob/my\040share rw - fuse.sshfs bob@host: rw
24 22 0:41 / /var/www/nfs rw shared:1 - nfs4 host:/x rw
25 22 8:2 / /home rw - xfs /dev/sdb1 rw
26 25 0:42 / /home/amy rw - nfs4 host:/amy rw
27 26 8:3 / /home/amy rw - ext4 /dev/sdc1 rw
broken line
`), 0o644)
	got := Host{Root: root}.ForeignMounts()
	for p, want := range map[string]bool{"/": false, "/home/bob/my share": true, "/var/www/nfs": true, "/home": false, "/home/amy": false, "/other": false} {
		if got[p] != want {
			t.Errorf("%s: %v, want %v", p, got[p], want)
		}
	}
}
