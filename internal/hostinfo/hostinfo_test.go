package hostinfo

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
)

func write(t *testing.T, root, p, body string) {
	t.Helper()
	full := filepath.Join(root, p)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestHostAndTargets(t *testing.T) {
	root := t.TempDir()
	uid := os.Getuid()
	write(t, root, "etc/os-release", "NAME=\"AlmaLinux\"\nID=\"almalinux\"\nVERSION_ID=\"9.5\"\n")
	write(t, root, "etc/machine-id", "0123456789abcdef0123456789abcdef\n")
	write(t, root, "etc/passwd", fmt.Sprintf("root:x:0:0::/root:/bin/bash\nexamplecom:x:%d:%d::/var/www/vhosts/example.com:/bin/false\n", uid, uid))
	write(t, root, "usr/local/psa/version", "18.0.65")
	for _, d := range []string{"home/exampleuser", "home/virtfs", "home/lost+found", "home2/second",
		"var/www/vhosts/example.com/httpdocs", "var/www/vhosts/default", "var/www/vhosts/chroot", "srv/sites"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	p := Probe{Root: root}
	h := p.Host()
	sum := sha256.Sum256([]byte("towerhound:0123456789abcdef0123456789abcdef"))
	if h.OSID != "almalinux" || h.OSVersion != "9.5" || h.PanelType != "plesk" || h.MachineIDHash != hex.EncodeToString(sum[:]) {
		t.Fatalf("%+v", h)
	}
	got := p.ScanTargets([]string{"/srv/sites/", "/srv/missing/"})
	want := []api.ScanTarget{
		{Path: "/home/", Kind: "custom", Owner: "examplecom"}, // all homes in one scan
		{Path: "/home/exampleuser/", Kind: "home", Owner: "examplecom"},
		{Path: "/home2/", Kind: "custom", Owner: "examplecom"},
		{Path: "/home2/second/", Kind: "home", Owner: "examplecom"},
		{Path: "/srv/sites/", Kind: "custom", Owner: "examplecom"},
		{Path: "/var/www/", Kind: "custom", Owner: "examplecom"}, // all sites in one scan
		{Path: "/var/www/vhosts/example.com/", Kind: "vhost", Owner: "examplecom"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("\n got %v\nwant %v", got, want)
	}
	// The hash uses the line format from the protocol.
	lines := ""
	for _, w := range want {
		lines += w.Path + "\t" + w.Kind + "\t" + w.Owner + "\n"
	}
	s := sha256.Sum256([]byte(lines))
	if TargetsSHA256(got) != hex.EncodeToString(s[:]) {
		t.Fatal("scan_targets hash differs")
	}
	if b := BuildScanTargets(got, false); b.Items != nil || b.Count != 7 {
		t.Fatalf("items must not be sent while the hash is unchanged: %+v", b)
	}
}

func TestMachineIDFallbackIsStable(t *testing.T) {
	root := t.TempDir()
	p := Probe{Root: root, MachineIDFile: filepath.Join(root, "state-machine-id")}
	a, b := p.MachineIDHash(), p.MachineIDHash()
	if a != b || len(a) != 64 {
		t.Fatalf("%s %s", a, b)
	}
}

// User mode: only the user's home is a built-in scan root, and the identity hash is per account.
func TestUserModeTargetsAndIdentity(t *testing.T) {
	root := t.TempDir()
	uid := os.Getuid()
	write(t, root, "etc/machine-id", "0123456789abcdef0123456789abcdef\n")
	write(t, root, "etc/passwd", fmt.Sprintf("siteuser:x:%d:%d::/home/siteuser:/bin/bash\n", uid, uid))
	for _, d := range []string{"home/siteuser/public_html", "home/other", "var/www/vhosts/example.com/httpdocs", "srv/sites"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	p := Probe{Root: root, Home: "/home/siteuser", UID: uid}
	got := p.ScanTargets([]string{"/srv/sites/"})
	want := []api.ScanTarget{
		{Path: "/home/siteuser/", Kind: "home", Owner: "siteuser"},
		{Path: "/srv/sites/", Kind: "custom", Owner: "siteuser"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("\n got %v\nwant %v", got, want)
	}
	system := Probe{Root: root}
	other := Probe{Root: root, Home: "/home/other", UID: uid + 1}
	if p.MachineIDHash() == system.MachineIDHash() || p.MachineIDHash() == other.MachineIDHash() || p.MachineIDHash() != p.MachineIDHash() {
		t.Fatal("user-mode identity must be stable and differ per account and from the system install")
	}
}
