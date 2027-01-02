package system

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/unitio"
)

func put(t *testing.T, root, name, content string) string {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fake answers the commands of the worker; a command without an answer fails.
func fake(t *testing.T, root string, answers map[string]string) (*worker, *[]string) {
	var ran []string
	w := &worker{root: root, tmp: t.TempDir(), log: &bytes.Buffer{}, pools: func(string) []Pool { return nil }}
	w.command = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.ReplaceAll(strings.Join(args, " "), w.tmp, "TMP")
		ran = append(ran, line)
		best := ""
		for key := range answers {
			if strings.Contains(line, key) && len(key) > len(best) {
				best = key
			}
		}
		if best == "" {
			return nil, errors.New("exit status 1")
		}
		return []byte(answers[best]), nil
	}
	return w, &ran
}

func find(t *testing.T, s Snapshot, name string) Package {
	t.Helper()
	i := slices.IndexFunc(s.Packages, func(p Package) bool { return p.Name == name })
	if i < 0 {
		t.Fatalf("%s is missing", name)
	}
	return s.Packages[i]
}

const secret = "s3cret"

// ubuntu is a server with the real answers of Ubuntu 24.04 (testdata) and two repositories of its own.
func ubuntu(t *testing.T) (string, map[string]string) {
	root := t.TempDir()
	put(t, root, "/usr/bin/apt-cache", "")
	put(t, root, dpkgStatus, fixture(t, "dpkg-status"))
	for _, suite := range []string{"noble", "noble-updates", "noble-security"} {
		put(t, root, aptLists+"/archive.ubuntu.com_ubuntu_dists_"+suite+"_InRelease", "Origin: Ubuntu\nLabel: Ubuntu\nSuite: "+suite+"\nCodename: noble\nMD5Sum:\n")
	}
	put(t, root, "/etc/os-release", "ID=ubuntu\nVERSION_CODENAME=noble\n")
	put(t, root, aptLists+"/user:"+secret+"@repo.internal.example_._Release", "Suite: stable\nCodename: main\nMD5Sum:\n")
	put(t, root, aptLists+"/repo.internal.example_._Release", "Suite: stable\nCodename: main\nMD5Sum:\n")
	return root, map[string]string{" policy": fixture(t, "apt-sources"), " policy --": fixture(t, "apt-policy"), "--print-uris update": fixture(t, "apt-uris"), "apt-config dump": "APT::Periodic \"\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"}
}

func TestAPT(t *testing.T) {
	root, answers := ubuntu(t)
	put(t, root, "/etc/systemd/system/timers.target.wants/apt-daily-upgrade.timer", "")
	w, ran := fake(t, root, answers)
	if err := w.collect(t.Context(), job{}); err != nil {
		t.Fatal(err)
	}
	s := w.s
	if s.Manager != ManagerAPT || !s.Checked || s.Incomplete {
		t.Fatalf("%+v", s)
	}
	for _, want := range []Package{
		// The fix is in noble-updates as well; the suite that says it is a security fix counts.
		{Name: "libc6", Version: "2.39-0ubuntu8.13", Arch: "amd64", Source: "glibc", Update: &Update{"2.39-0ubuntu8.14", "Ubuntu noble-security"}},
		{Name: "libbpf1", Version: "1:1.3.0-2build2", Arch: "amd64", Source: "libbpf", SourceVersion: "1.3.0-2build2", Repo: "Ubuntu noble", Update: &Update{"1:1.3.0-2ubuntu0.1", "Ubuntu noble-security"}},
		{Name: "adduser", Version: "3.137ubuntu1", Arch: "all", Source: "adduser", Repo: "Ubuntu noble"},
		// On hold: still listed, and the reason with it.
		{Name: "curl", Version: "8.5.0-2ubuntu10.16", Arch: "amd64", Source: "curl", Hold: HoldManager, Update: &Update{"8.5.0-2ubuntu10.18", "Ubuntu noble-security"}},
		// From a repository without a name, by way of an address with a password in it.
		{Name: "acme-tool", Version: "2.0", Arch: "amd64", Source: "acme-tool", Repo: "main", Update: &Update{"2.1", "main"}},
		// A pin asks for an older version: no update.
		{Name: "nginx", Version: "1.28.0-1~noble", Arch: "amd64", Source: "nginx", Repo: "nginx noble"},
	} {
		if got := find(t, s, want.Name); !reflect.DeepEqual(got, want) {
			t.Errorf("got  %+v %+v\nwant %+v %+v", got, got.Update, want, want.Update)
		}
	}
	if slices.ContainsFunc(s.Packages, func(p Package) bool { return p.Name == "removed" }) {
		t.Error("a package that only left its configuration is listed")
	}
	var repos []string
	for _, r := range s.Repos {
		repos = append(repos, r.Name)
		if time.Since(time.Unix(r.RefreshedAt, 0)) > time.Minute {
			t.Errorf("%s: %d is not the change time", r.Name, r.RefreshedAt)
		}
	}
	if !slices.Equal(repos, []string{"Ubuntu noble", "Ubuntu noble-security", "Ubuntu noble-updates", "main"}) {
		t.Errorf("repositories: %q", repos)
	}
	if a := s.AutoUpdates; a == nil || !a.Enabled || a.Tool != "unattended-upgrades" {
		t.Errorf("automatic updates: %+v", a)
	}
	b, _ := json.Marshal(s)
	for _, never := range []string{secret, "internal.example", "archive.ubuntu.com", "http"} {
		if strings.Contains(string(b), never) {
			t.Errorf("%q is sent", never)
		}
	}
	for _, line := range *ran {
		if f := strings.Fields(line); f[0] != "apt-cache" && f[0] != "apt-config" && line != "apt-get -o Dir::Cache=TMP/apt --print-uris update" {
			t.Errorf("ran %s", line)
		}
	}
}

// A list that was never fetched is not mentioned by apt-cache. Without it "no update" would be a wrong answer.
func TestAPTMissingList(t *testing.T) {
	take := func(change func(root string, answers map[string]string)) Snapshot {
		root, answers := ubuntu(t)
		change(root, answers)
		w, _ := fake(t, root, answers)
		if err := w.collect(t.Context(), job{}); err != nil {
			t.Fatal(err)
		}
		return w.s
	}
	never := func(s Snapshot) (names []string) {
		for _, r := range s.Repos {
			if r.RefreshedAt == 0 {
				names = append(names, r.Name)
			}
		}
		return names
	}
	const security = aptLists + "/archive.ubuntu.com_ubuntu_dists_noble-security_"
	if s := take(func(string, map[string]string) {}); len(never(s)) != 0 {
		t.Errorf("all lists are there: %q", never(s))
	}
	s := take(func(root string, _ map[string]string) { os.Remove(root + security + "InRelease") })
	if !slices.Equal(never(s), []string{"noble-security"}) || !s.Checked {
		t.Errorf("without the security list: %+v", s.Repos)
	}
	// A repository marked as trusted needs no Release file.
	s = take(func(root string, _ map[string]string) {
		os.Remove(root + security + "InRelease")
		put(t, root, security+"main_binary-amd64_Packages.lz4", "")
	})
	if len(never(s)) != 0 {
		t.Errorf("with the packages only: %+v", s.Repos)
	}
	s = take(func(root string, _ map[string]string) {
		os.Remove(root + aptLists + "/user:" + secret + "@repo.internal.example_._Release")
		os.Remove(root + aptLists + "/repo.internal.example_._Release")
	})
	if !slices.Equal(never(s), []string{customRepo}) {
		t.Errorf("without the list of the unknown repository: %+v", s.Repos)
	}
	if s := take(func(_ string, answers map[string]string) { delete(answers, "--print-uris update") }); !s.Incomplete {
		t.Error("it is not known whether lists are missing")
	}
}

// A suite can be part of an address, with a key in it. Only what the Release file says is a name.
func TestAPTNames(t *testing.T) {
	root := t.TempDir()
	const release = "Origin: Acme\nSuite: stable\nCodename: main\nMD5Sum:\n"
	put(t, root, aptLists+"/host.example_"+secret+"_deb_InRelease", release)
	put(t, root, aptLists+"/host.example_dists_"+secret+"_dists_stable_InRelease", release)
	put(t, root, aptLists+"/host.example_dists_"+secret+"_InRelease", "MD5Sum:\n")
	var names []string
	for _, r := range aptRepos(root) {
		names = append(names, r.Name)
	}
	if slices.Sort(names); !slices.Equal(names, []string{"Acme main", "Acme stable", customRepo}) {
		t.Errorf("%q", names)
	}
	r := aptRelease{"Acme", "main", "stable"}
	for source, want := range map[string]string{
		"https://host.example " + secret + "/deb/ Packages":               "Acme main",
		"https://host.example " + secret + "/stable/main amd64 Packages":  "Acme main",
		"https://host.example/" + secret + " stable/main amd64 Packages":  "Acme stable",
		"https://host.example/" + secret + " main/contrib amd64 Packages": "Acme main",
	} {
		if got := aptRepo(source, map[string]aptRelease{source: r}); got != want {
			t.Errorf("%s: %q", source, got)
		}
		if got := aptRepo(source, nil); got != customRepo {
			t.Errorf("%s without a Release file: %q", source, got)
		}
	}
}

// An old list must look old. apt calls a failed refresh a success and touches its caches and its own directory then; the
// Release files it leaves alone.
func TestAPTListAge(t *testing.T) {
	root := t.TempDir()
	file := put(t, root, aptLists+"/a_dists_noble_InRelease", "Origin: Ubuntu\nMD5Sum:\n")
	before := aptRepos(root)
	time.Sleep(1100 * time.Millisecond)
	put(t, root, aptLists+"/partial/x", "")
	put(t, root, "/var/cache/apt/pkgcache.bin", "")
	if after := aptRepos(root); !reflect.DeepEqual(before, after) {
		t.Fatalf("a failed refresh made the list new: %v %v", before, after)
	}
	// Confirmed by the server: apt keeps the time of the server as the modification time.
	old := time.Now().Add(-90 * 24 * time.Hour)
	if err := os.Chtimes(file, old, old); err != nil {
		t.Fatal(err)
	}
	if after := aptRepos(root); after[0].RefreshedAt <= before[0].RefreshedAt {
		t.Fatalf("a confirmed list stays old: %v %v", before, after)
	}
}

func TestAPTWithoutAnswer(t *testing.T) {
	root, answers := ubuntu(t)
	delete(answers, " policy --")
	delete(answers, " policy")
	w, _ := fake(t, root, answers)
	if err := w.collect(t.Context(), job{}); err != nil {
		t.Fatal(err)
	}
	if w.s.Checked || w.s.Updates() != 0 || len(w.s.Packages) == 0 {
		t.Fatalf("no answer is not the same as no update: %+v", w.s)
	}
	// No list was ever downloaded.
	root, answers = ubuntu(t)
	os.RemoveAll(root + aptLists)
	w, _ = fake(t, root, answers)
	if err := w.collect(t.Context(), job{}); err != nil || w.s.Checked {
		t.Fatalf("%v %v", err, w.s.Checked)
	}
}

func TestUnattended(t *testing.T) {
	for _, c := range []struct {
		name, config string
		timer, want  bool
	}{
		{"on", `APT::Periodic::Unattended-Upgrade "1";`, true, true},
		{"set to 0", `APT::Periodic::Unattended-Upgrade "0";`, true, false},
		{"not set", ``, true, false},
		{"all periodic work off", "APT::Periodic::Enable \"0\";\nAPT::Periodic::Unattended-Upgrade \"1\";", true, false},
		{"timer off", `APT::Periodic::Unattended-Upgrade "1";`, false, false},
	} {
		root := t.TempDir()
		if c.timer {
			put(t, root, "/etc/systemd/system/timers.target.wants/apt-daily-upgrade.timer", "")
		}
		w, _ := fake(t, root, map[string]string{"apt-config": c.config})
		w.s.Packages = []Package{{Name: "unattended-upgrades"}}
		if a := w.unattended(t.Context()); a == nil || a.Enabled != c.want {
			t.Errorf("%s: %+v", c.name, a)
		}
	}
}

// almalinux is a server with the real answers of AlmaLinux 8 (testdata).
func almalinux(t *testing.T) (string, map[string]string) {
	root := t.TempDir()
	for _, name := range []string{"/usr/bin/rpm", dnfBin, dnfPersist + "/history.sqlite", dnfCache + "/baseos.solv", dnfCache + "/metadata_lock.pid",
		dnfCache + "/baseos-a4ba83fa826b3b88/repodata/repomd.xml", dnfCache + "/baseos-a4ba83fa826b3b88/packages/big.rpm"} {
		put(t, root, name, "x")
	}
	return root, map[string]string{
		"rpm -qa": fixture(t, "rpm-qa"), "repolist": fixture(t, "dnf-repolist"), "--installed": fixture(t, "dnf-installed"),
		"repoquery --upgrades": fixture(t, "dnf-upgrades"), "--disableexcludes=all": fixture(t, "dnf-upgrades-all"),
	}
}

func TestDNF(t *testing.T) {
	root, answers := almalinux(t)
	w, ran := fake(t, root, answers)
	if err := w.collect(t.Context(), job{}); err != nil {
		t.Fatal(err)
	}
	s := w.s
	if s.Manager != ManagerDNF || !s.Checked || s.Incomplete {
		t.Fatalf("%+v %s", s, w.log)
	}
	for _, want := range []Package{
		{Name: "openssl", Version: "1:1.1.1k-18.el8_6", Arch: "x86_64", Source: "openssl", Repo: "baseos", Update: &Update{"1:1.1.1k-19.el8_10", "baseos"}},
		{Name: "php-fpm", Version: "8.2.25-1.module_el8.10.0+3919+8d85b5b6", Arch: "x86_64", Source: "php", Module: "php:8.2", Repo: "appstream"},
		// An exclude line in dnf.conf hides this one from dnf.
		{Name: "mariadb-server", Version: "3:10.11.6-1.el8", Arch: "x86_64", Source: "mariadb", SourceVersion: "10.11.6-1.el8", Repo: "custom", Hold: HoldManager, Update: &Update{"3:10.11.9-1.el8", "custom"}},
	} {
		if want.SourceVersion != "" {
			want.SourceVersion = "" // only the epoch differs
		}
		if got := find(t, s, want.Name); !reflect.DeepEqual(got, want) {
			t.Errorf("got  %+v %+v\nwant %+v %+v", got, got.Update, want, want.Update)
		}
	}
	// Two kernels are installed; the newer one gets the update.
	var kernels []string
	for _, p := range s.Packages {
		if p.Name == "kernel-core" {
			kernels = append(kernels, p.Version+"→"+func() string {
				if p.Update != nil {
					return p.Update.Version
				}
				return ""
			}())
		}
	}
	if !slices.Equal(kernels, []string{"4.18.0-553.100.1.el8_10→", "4.18.0-553.187.1.el8_10→4.18.0-553.201.1.el8_10"}) {
		t.Errorf("kernels: %q", kernels)
	}
	// "dnf config-manager --add-repo" makes the id out of the address.
	want := []Repo{{"appstream", 1798814111}, {"baseos", 1798814106}, {"custom", 0}}
	if !reflect.DeepEqual(s.Repos, want) {
		t.Errorf("repositories: %+v", s.Repos)
	}
	b, _ := json.Marshal(s)
	for _, never := range []string{secret, "internal.example", "http"} {
		if strings.Contains(string(b), never) {
			t.Errorf("%q is sent", never)
		}
	}
	for _, line := range *ran {
		if strings.HasPrefix(line, dnfBin) && (!strings.HasPrefix(line, dnfBin+" -C --setopt=cachedir=TMP/cache --setopt=logdir=TMP/log --setopt=persistdir=TMP/persist ") ||
			!strings.Contains(line, " repoquery ") && !strings.Contains(line, " repolist ")) {
			t.Errorf("ran %s", line)
		}
	}
	// The lists of the server are used, its lock and its packages are not.
	if _, err := os.Stat(w.tmp + "/cache/baseos-a4ba83fa826b3b88/repodata/repomd.xml"); err != nil {
		t.Error(err)
	}
	for _, name := range []string{"metadata_lock.pid", "baseos-a4ba83fa826b3b88/packages/big.rpm"} {
		if _, err := os.Lstat(w.tmp + "/cache/" + name); err == nil {
			t.Errorf("%s is in the copy of the cache", name)
		}
	}
}

func TestDNFWithoutLists(t *testing.T) {
	root, answers := almalinux(t)
	delete(answers, "repolist") // "Cache-only enabled but no cache for 'baseos'"
	w, _ := fake(t, root, answers)
	if err := w.collect(t.Context(), job{}); err != nil {
		t.Fatal(err)
	}
	if w.s.Checked || len(w.s.Packages) == 0 || find(t, w.s, "openssl").Repo != customRepo {
		t.Fatalf("%+v", w.s)
	}
}

// `dnf config-manager --add-repo` makes the id of a repository out of its address, key included. Only ids that repolist
// shows with an address they were not made of are sent.
func TestDNFAddressIDs(t *testing.T) {
	const id = "dl.example.io_" + secret + "_acme_rpm_el8"
	repo := func(id, status, name, url string) string {
		return "\nRepo-id            : " + id + "\nRepo-name          : " + name + "\nRepo-status        : " + status + "\nRepo-baseurl       : " + url +
			"\nRepo-expire        : 172800 second(s) (last: Fri Jan  1 14:35:06 2027)\n"
	}
	root, answers := almalinux(t)
	installed := strings.ReplaceAll(answers["--installed"], "repo.internal.example_el8", id)
	for name, c := range map[string]struct {
		repolist string
		want     string // of mariadb-server
	}{
		"removed":                 {answers["repolist"], customRepo},
		"repolist fails":          {"", customRepo},
		"disabled":                {answers["repolist"] + repo(id, "disabled", "created by dnf config-manager from https://dl.example.io/"+secret, "https://dl.example.io/"+secret+"/acme/rpm/el8"), customRepo},
		"other name":              {answers["repolist"] + repo(id, "enabled", "added from: https://dl.example.io/"+secret, "https://www.dl.example.io/"+secret+"/acme/rpm/el8"), customRepo},
		"no host, changed later":  {answers["repolist"] + repo(id, "enabled", "created by dnf config-manager from file:///srv/"+secret+"/el8", "https://new.test/"), customRepo},
		"the address was changed": {answers["repolist"] + repo(id, "enabled", "Acme", "https://new.example/"), customRepo},
	} {
		a := map[string]string{"rpm -qa": answers["rpm -qa"], "--installed": installed, "repoquery --upgrades": answers["repoquery --upgrades"], "--disableexcludes=all": strings.ReplaceAll(answers["--disableexcludes=all"], "repo.internal.example_el8", id)}
		if c.repolist != "" {
			a["repolist"] = c.repolist
		}
		w, _ := fake(t, root, a)
		if err := w.collect(t.Context(), job{}); err != nil {
			t.Fatal(err)
		}
		if got := find(t, w.s, "mariadb-server").Repo; got != c.want {
			t.Errorf("%s: %q", name, got)
		}
		if b, _ := json.Marshal(w.s); strings.Contains(string(b), secret) || strings.Contains(string(b), "example") {
			t.Errorf("%s: the address is sent: %s", name, b)
		}
	}

	// dnf left this one out, as it has no list of it, and shows it as disabled.
	repos, names := parseRepolist(repo("epel", "disabled", "Extra Packages", "https://dl.fedoraproject.org/pub/epel/8/Everything/x86_64/") + repo("crb", "enabled", "CRB", "https://repo.almalinux.org/crb"))
	if len(repos) != 1 || repos[0].Name != "crb" || dnfName("epel", names) != "epel" || dnfName(installerRepo, names) != installerRepo || dnfName("unknown", names) != customRepo {
		t.Errorf("%+v %v", repos, names)
	}
}

// The name dnf gave a repository tells that its id is an address, where the id does not.
func TestAddedByAddress(t *testing.T) {
	repo := func(id, name, url string) string {
		return "\nRepo-id            : " + id + "\nRepo-name          : " + name + "\nRepo-status        : enabled\nRepo-baseurl       : " + url + "\n"
	}
	for _, c := range []struct{ id, name, url, want string }{
		{"srv_X_el8", "created by dnf config-manager from file:///srv/X/el8", "file:///srv/X/el8", customRepo},
		{"build_X", "created by dnf config-manager from http://build/X", "http://mirror.test/other", customRepo},
		{"build_X", "added from: http://build/X", "http://mirror.test/other", customRepo},
		{"build_X", "created by dnf config-manager\n                   : from http://build/X", "http://mirror.test/other", customRepo},
		{"local", "Packages of ours", "file:///srv/X/el8", "local"},
	} {
		if _, names := parseRepolist(repo(c.id, c.name, c.url)); names[c.id] != c.want {
			t.Errorf("%s (%s): %q", c.id, c.name, names[c.id])
		}
	}
}

func TestFromAddress(t *testing.T) {
	for _, c := range []struct {
		id, address string
		want        bool
	}{
		{"baseos", "http://mirror.example/8/BaseOS/x86_64/os/ (9 more)", false},
		{"epel", "https://dl.fedoraproject.org/pub/epel/8/", false},
		{"mysql84-community", "http://repo.mysql.com/yum/mysql-8.4-community/el/9/", false},
		{"copr:copr.fedorainfracloud.org:group:project", "https://download.copr.fedorainfracloud.org/results/group/project/", false},
		{"rhel-9-for-x86_64-baseos-rpms", "https://cdn.redhat.com/content/dist/rhel9/", false},
		{"repo.example.com", "https://repo.example.com", true},
		{"build_rpm_key", "http://build/rpm/key", true},
		{"10.0.0.5_key", "http://10.0.0.5/key", true},
		{"10.0.0.5_key", "", true},
		{"pass_host.example_8443_key", "https://user:pass@host.example:8443/key", true},
		{"My-Host.example_key", "https://my-host.example/key", true},
		{"xn--bcher-kva.example_key", "https://b\u00fccher.example/key", true},
	} {
		if got := fromAddress(c.id, c.address); got != c.want {
			t.Errorf("%s from %s: %v", c.id, c.address, got)
		}
	}
}

func TestDNFAutomatic(t *testing.T) {
	for _, c := range []struct {
		conf, timer string
		want        bool
	}{
		{"[commands]\nupgrade_type = security\napply_updates = yes\n", "dnf-automatic.timer", true},
		{"[commands]\napply_updates = no\n", "dnf-automatic.timer", false}, // downloads only
		{"[commands]\napply_updates = no\n", "dnf-automatic-install.timer", true},
		{"[commands]\napply_updates = yes\n", "other.timer", false},
	} {
		root := t.TempDir()
		put(t, root, "/etc/dnf/automatic.conf", c.conf)
		put(t, root, "/etc/systemd/system/timers.target.wants/"+c.timer, "")
		if a := dnfAutomatic(root, true); a.Enabled != c.want {
			t.Errorf("%+v: %+v", c, a)
		}
	}
	if dnfAutomatic(t.TempDir(), false) != nil {
		t.Error("not installed")
	}
}

// A server is not up to date while the new kernel waits for a restart.
func TestKernel(t *testing.T) {
	const debian = "Linux version 6.1.0-60-cloud-amd64 (debian-kernel@lists.debian.org) (gcc-12) #1 SMP PREEMPT_DYNAMIC Debian 6.1.190-1 (2026-12-29)"
	for _, c := range []struct {
		name, running string
		files         []string
		version       string
		packages      []Package
		want          Kernel
	}{
		{"Ubuntu", "7.0.0-31-generic", []string{"/boot/vmlinuz-7.0.0-31-generic", "/boot/vmlinuz-7.0.0-56-generic", "/boot/vmlinuz-7.0.0-9-generic"}, "", nil,
			Kernel{Running: "7.0.0-31-generic", Source: KernelPackages, Next: "7.0.0-56-generic"}},
		{"another flavour does not start", "7.0.0-56-generic", []string{"/boot/vmlinuz-7.0.0-56-generic", "/boot/vmlinuz-7.0.0-60-lowlatency"}, "", nil,
			Kernel{Running: "7.0.0-56-generic", Source: KernelPackages}},
		{"AlmaLinux", "4.18.0-553.187.1.el8_10.x86_64", []string{"/boot/vmlinuz-0-rescue-6f3205ce525447e4a09fcbeaef08a9b3", "/boot/vmlinuz-4.18.0-553.187.1.el8_10.x86_64", "/lib/modules/4.18.0-553.201.1.el8_10.x86_64/vmlinuz"}, "", nil,
			Kernel{Running: "4.18.0-553.187.1.el8_10.x86_64", Source: KernelPackages, Next: "4.18.0-553.201.1.el8_10.x86_64"}},
		{"Debian, new build of the same release", "6.1.0-60-cloud-amd64", []string{"/boot/vmlinuz-6.1.0-60-cloud-amd64"}, debian,
			[]Package{{Name: "linux-image-6.1.0-60-cloud-amd64", Version: "6.1.196-1"}},
			Kernel{Running: "6.1.0-60-cloud-amd64", Source: KernelPackages, Next: "6.1.0-60-cloud-amd64 (6.1.196-1)"}},
		{"Debian, the same build", "6.1.0-60-cloud-amd64", []string{"/boot/vmlinuz-6.1.0-60-cloud-amd64"}, debian,
			[]Package{{Name: "linux-image-6.1.0-60-cloud-amd64", Version: "6.1.190-1"}},
			Kernel{Running: "6.1.0-60-cloud-amd64", Source: KernelPackages}},
		{"kernel of the provider", "6.6.1-x86_64-linode", []string{"/boot/vmlinuz-6.1.0-60-amd64"}, "", nil,
			Kernel{Running: "6.6.1-x86_64-linode", Source: KernelForeign}},
		{"container", "6.6.1-host", []string{"/run/systemd/container", "/boot/vmlinuz-7.0.0-60-generic"}, "", nil,
			Kernel{Running: "6.6.1-host", Source: KernelContainer}},
		{"live patches", "4.18.0-1.el8.x86_64", []string{"/boot/vmlinuz-4.18.0-1.el8.x86_64", "/boot/vmlinuz-4.18.0-2.el8.x86_64", "/sys/kernel/livepatch/kp/enabled"}, "", nil,
			Kernel{Running: "4.18.0-1.el8.x86_64", Source: KernelPackages, Next: "4.18.0-2.el8.x86_64", LivePatch: "livepatch"}},
	} {
		root := t.TempDir()
		put(t, root, "/proc/sys/kernel/osrelease", c.running+"\n")
		put(t, root, "/proc/version", c.version)
		for _, f := range c.files {
			put(t, root, f, "")
		}
		if got := readKernel(root, c.packages); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestRestart(t *testing.T) {
	root := t.TempDir()
	put(t, root, "/proc/stat", "cpu 1 2\nbtime 1000\n")
	put(t, root, "/proc/1/stat", "1 (a) b) S 0 1 1 0 -1 4194560 1 1 1 1 1 1 1 1 20 0 1 0 50000 1 1")
	w := &worker{root: root, s: Snapshot{Packages: []Package{{Name: "libc6"}, {Name: "systemd"}, {Name: "curl"}}}}
	w.installedAt = func(p Package) int64 { return map[string]int64{"libc6": 1501, "systemd": 1499, "curl": 9999}[p.Name] }
	got := w.restart(bootedAt(root))
	if want := (Restart{BootedAt: 1500, Libraries: []string{"libc6"}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
	put(t, root, "/run/reboot-required", "*** System restart required ***")
	if !w.restart(0).Flag {
		t.Fatal("the request of the distribution is missing")
	}
}

func TestPHP(t *testing.T) {
	list := []Package{
		{Name: "plesk-php83", Version: "8.3.14-1redhat.9.2411"}, {Name: "plesk-php83-cli", Version: "8.3.14-1redhat.9.2411"}, {Name: "plesk-php74", Version: "7.4.33-1"},
		{Name: "ea-php82-php-cli", Version: "8.2.26-1.1.1.cpanel"}, {Name: "ea-php82-php-pdo", Version: "8.2.26-1"}, {Name: "alt-php56", Version: "5.6.40-90.el8"},
		{Name: "php8.1-cli", Version: "8.1.2-1ubuntu2.20", Repo: "Ubuntu jammy-security"}, {Name: "php-cli", Version: "2:8.1+92ubuntu1"}, {Name: "php83-php-cli", Version: "8.3.1-1.remi"},
		{Name: "php8.1-cli-extra", Version: "9.9.9"},
	}
	pools := []Pool{
		{PHPPlesk, "8.3", []string{"shop.example", "shop.example"}}, {PHPPlesk, "8.3", []string{"hidden.test", "hidden.test"}}, {PHPPlesk, "8.3", []string{"www", "www"}},
		{PHPCPanel, "8.2", []string{"Blog.example", "blog_example"}}, {PHPSystem, "5.4", []string{"gone.example"}},
	}
	var got []string
	for _, p := range readPHP(list, pools, func(n string) bool { return siteRe.MatchString(n) && n != "hidden.test" }) {
		got = append(got, strings.Join(slices.Concat([]string{p.Version, p.Source, strings.Repeat("|", p.Pools)}, p.Sites), " "))
	}
	want := []string{"5.6.40 alt ", "7.4.33 plesk ", "8.1.2 system ", "8.2.26 cpanel | blog.example", "8.3.1 remi ", "8.3.14 plesk ||| shop.example"}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestOldServices(t *testing.T) {
	root := t.TempDir()
	proc := func(pid, cgroup, maps string) {
		put(t, root, "/proc/"+pid+"/cgroup", cgroup+"\n")
		put(t, root, "/proc/"+pid+"/maps", maps+"\n")
	}
	const gone = "7f0-7f1 r-xp 00026000 08:01 123                        /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)"
	proc("10", "0::/system.slice/nginx.service", gone)
	proc("11", "12:cpu:/x\n1:name=systemd:/system.slice/system-php.slice/php-fpm@a.service", "7f0-7f1 r-xp 0 08:01 1 /opt/plesk/php/8.3/sbin/php-fpm (deleted)")
	proc("12", "0::/system.slice/redis.service", "7f0-7f1 r-xp 0 08:01 1 /usr/lib/libc.so.6\n7f0-7f1 r--p 0 08:01 1 /usr/lib/old.so (deleted)\n7f0-7f1 rwxs 0 00:01 1 /dev/zero (deleted)\n7f0-7f1 r-xp 0 08:01 1 /home/bob/x.so (deleted)")
	proc("13", "0::/system.slice/secret-app.service", gone)
	proc("14", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/nginx.service", gone) // a user's own unit
	got, skipped := OldServices(root, func(u string) bool { return u != "secret-app.service" })
	if !slices.Equal(got, []string{"nginx.service", "php-fpm@a.service"}) || len(skipped) != 0 {
		t.Fatalf("%q %q", got, skipped)
	}
}

// endless is a memory map that never ends and is not read into memory.
type endless struct {
	line []byte
	read int
}

func (e *endless) Read(b []byte) (int, error) {
	n := 0
	for n < len(b) {
		c := copy(b[n:], e.line[(e.read+n)%len(e.line):])
		n += c
	}
	e.read += n
	return n, nil
}

// The owner of a process decides how long its memory map is. The agent must neither run out of memory nor of time.
func TestMemoryMapLimits(t *testing.T) {
	const gone = "7f0-7f1 r-xp 00026000 08:01 123 /usr/lib/libssl.so.3 (deleted)\n"
	later := time.Now().Add(time.Minute)
	scan := func(r io.Reader, max int64, until time.Time) (bool, error) {
		return usesOldCode(bufio.NewReaderSize(r, maxMapLine), max, until)
	}
	long := "7f0-7f1 r-xp 0 08:01 1 /home/bob/" + strings.Repeat("x", 3*maxMapLine) + "/usr/lib/a (deleted)\n"
	if found, err := scan(strings.NewReader(long), maxMapBytes, later); found || err != nil {
		t.Errorf("a long line: %v %v", found, err)
	}
	if found, err := scan(strings.NewReader(long+gone), maxMapBytes, later); !found || err != nil {
		t.Errorf("behind a long line: %v %v", found, err)
	}
	for name, line := range map[string]string{"lines": "7f0-7f1 r--p 0 08:01 1 /home/bob/x\n", "one line": "x"} {
		e := &endless{line: []byte(line)}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		found, err := scan(e, maxMapBytes, later)
		runtime.ReadMemStats(&after)
		if found || !errors.Is(err, errMapLimit) || e.read > maxMapBytes+maxMapLine {
			t.Errorf("%s: %v %v after %d bytes", name, found, err, e.read)
		}
		if used := after.TotalAlloc - before.TotalAlloc; used > 1<<20 {
			t.Errorf("%s: %d bytes of memory", name, used)
		}
	}
	if _, err := scan(&endless{line: []byte("x\n")}, 1<<60, time.Now().Add(50*time.Millisecond)); !errors.Is(err, errMapLimit) {
		t.Errorf("time: %v", err)
	}

	root := t.TempDir()
	for pid, unit := range map[string]string{"10": "a", "11": "b", "12": "b", "13": "c"} {
		put(t, root, "/proc/"+pid+"/cgroup", "0::/system.slice/"+unit+".service\n")
		put(t, root, "/proc/"+pid+"/maps", map[string]string{"10": gone, "11": strings.Repeat("7f0-7f1 r--p 0 08:01 1 /x\n", 100), "12": gone, "13": strings.Repeat("7f0-7f1 r--p 0 08:01 1 /x\n", 100)}[pid])
	}
	old, skipped := oldServices(root, func(string) bool { return true }, 1000, time.Minute, time.Minute)
	if !slices.Equal(old, []string{"a.service", "b.service"}) || !slices.Equal(skipped, []string{"c.service"}) {
		t.Errorf("%q %q", old, skipped)
	}

	// Many long maps in one service do not keep the others from being read.
	root = t.TempDir()
	long = strings.Repeat("7f0-7f1 r--p 0 08:01 1 /x\n", 400_000)
	for _, pid := range []string{"10", "11", "12", "13", "14", "15"} {
		put(t, root, "/proc/"+pid+"/cgroup", "0::/system.slice/site.service\n")
		put(t, root, "/proc/"+pid+"/maps", long)
	}
	put(t, root, "/proc/20/cgroup", "0::/system.slice/nginx.service\n")
	put(t, root, "/proc/20/maps", gone)
	started := time.Now()
	old, skipped = oldServices(root, func(string) bool { return true }, maxMapBytes, 5*time.Millisecond, time.Minute)
	if !slices.Equal(old, []string{"nginx.service"}) || !slices.Equal(skipped, []string{"site.service"}) || time.Since(started) > 5*time.Second {
		t.Errorf("%q %q after %s", old, skipped, time.Since(started))
	}
}

func TestKeep(t *testing.T) {
	s := Snapshot{Packages: []Package{
		{Name: "good", Version: "1.0", Arch: "amd64", Source: "<b>", SourceVersion: "1", Module: "x"},
		{Name: "$(reboot)", Version: "1.0", Arch: "amd64"}, {Name: "-x", Version: "1.0", Arch: "amd64"},
		{Name: "a", Version: "1 0", Arch: "amd64"}, {Name: "b", Version: "1", Arch: "amd64", Update: &Update{Version: "`id`"}},
	}}
	s.keep()
	if len(s.Packages) != 1 || !s.Incomplete || !reflect.DeepEqual(s.Packages[0], Package{Name: "good", Version: "1.0", Arch: "amd64"}) {
		t.Fatalf("%+v", s)
	}
	s.Packages = slices.Repeat(s.Packages, MaxPackages+5)
	if s.Incomplete = false; true {
		s.keep()
	}
	if len(s.Packages) != MaxPackages || !s.Incomplete {
		t.Fatal("limit")
	}
	for in, want := range map[string]string{"baseos": "baseos", "Debian bookworm-security": "Debian bookworm-security", "": "", "u:p@host_x": customRepo, "https://x": customRepo} {
		if got := repoName(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestHold(t *testing.T) {
	s := Snapshot{Packages: []Package{{Name: "mariadb-server-core"}, {Name: "curl"}}}
	s.Hold([]string{"mariadb-server*"})
	if s.Packages[0].Hold != HoldPolicy || s.Packages[1].Hold != "" {
		t.Fatalf("%+v", s.Packages)
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"7.0.0-31-generic", "7.0.0-56-generic", -1}, {"5.14.0-503.el9", "5.14.0-70.el9", 1}, {"1.0~rc1", "1.0", -1}, {"1.0", "1.0", 0},
		{"1.0a", "1.0", 1}, {"1.0.1", "1.0a", 1}, {"1.010", "1.10", 0}, {"1.0~a", "1.0~b", -1},
	} {
		if got := compareVersions(c.a, c.b); got != c.want || compareVersions(c.b, c.a) != -c.want {
			t.Errorf("%s %s: %d", c.a, c.b, got)
		}
	}
}

// The process of the package managers has no network, no writable place on the disk and none of the rights of root.
func TestProperties(t *testing.T) {
	p := properties()
	for _, want := range []string{"PrivateNetwork=yes", "ProtectSystem=strict", "ProtectHome=yes", "CapabilityBoundingSet=", "NoNewPrivileges=yes", "RestrictAddressFamilies=AF_NETLINK"} {
		if !slices.Contains(p, want) {
			t.Errorf("%s is missing", want)
		}
	}
	for _, secret := range []string{"/etc/ssh", "/etc/towerhound", "/var/lib/towerhound"} {
		if !slices.ContainsFunc(p, func(x string) bool {
			return strings.HasPrefix(x, "InaccessiblePaths=") && strings.Contains(x+" ", "-"+secret+" ")
		}) {
			t.Errorf("%s can be read", secret)
		}
	}
	for _, x := range p {
		if strings.HasPrefix(x, "ReadWritePaths") || strings.HasPrefix(x, "BindPaths") {
			t.Errorf("%s opens the disk", x)
		}
	}
	if RunWorker(strings.NewReader("{}"), &bytes.Buffer{}, &bytes.Buffer{}, nil) == 0 {
		t.Error("the worker runs outside its service")
	}
}

// PrivatePIDs came with systemd 257; an older one would refuse to start the service.
func TestOtherProcesses(t *testing.T) {
	c := NewCollector("/agent")
	for version, want := range map[int]bool{239: false, 256: false, 257: true, 259: true} {
		if got := slices.Contains(c.args("unit", version), "PrivatePIDs=yes"); got != want {
			t.Errorf("systemd %d: %v", version, got)
		}
	}
}

func TestPasswordFiles(t *testing.T) {
	root := t.TempDir()
	shadow := put(t, root, "/etc/shadow", "x")
	if got := passwordFiles(root); !slices.Equal(got, []string{"InaccessiblePaths=-/etc/shadow"}) {
		t.Errorf("Debian: %q", got)
	}
	if err := os.Chmod(shadow, 0); err != nil {
		t.Fatal(err)
	}
	if got := passwordFiles(root); got != nil {
		t.Errorf("Red Hat: %q", got)
	}
}

func TestIgnoredRepos(t *testing.T) {
	if got := ignoredRepos("Failed to synchronize cache for repo 'epel', ignoring this repo.\nIgnoring repositories: epel, remi-safe\n"); !slices.Equal(got, []string{"epel", "remi-safe"}) {
		t.Fatalf("%q", got)
	}
	if got := ignoredRepos("something else"); got != nil {
		t.Fatalf("%q", got)
	}
}

// The history is a copy, everything else a link: what dnf writes to it must not reach the server.
func TestCopyHistory(t *testing.T) {
	from, to := t.TempDir(), filepath.Join(t.TempDir(), "persist")
	for name, content := range map[string]string{"history.sqlite": "db", "history.sqlite-wal": "wal", "history.sqlite-shm": "shm", "repos": "x"} {
		if err := os.WriteFile(filepath.Join(from, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(linkFiles(from, to), copyHistory(from, to)); err != nil {
		t.Fatal(err)
	}
	for name, link := range map[string]bool{"history.sqlite": false, "history.sqlite-wal": false, "repos": true} {
		st, err := os.Lstat(filepath.Join(to, name))
		if err != nil || (st.Mode()&os.ModeSymlink != 0) != link {
			t.Errorf("%s: %v %v", name, st, err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(to, "history.sqlite-wal")); string(b) != "wal" {
		t.Errorf("copied %q", b)
	}
	if _, err := os.Lstat(filepath.Join(to, "history.sqlite-shm")); err == nil {
		t.Error("the shared memory file of the server is used")
	}
	if err := copyHistory(t.TempDir(), t.TempDir()); err != nil {
		t.Errorf("without a history: %v", err)
	}
}

// systemdRun stands in for systemd-run: it connects the files it is told about, like systemd does.
func systemdRun(t *testing.T, service string) *Collector {
	t.Helper()
	dir := t.TempDir()
	script := put(t, dir, "/systemd-run", `#!/bin/sh
[ "$1" = --version ] && { echo "systemd 257 (257)"; exit; }
for a; do case $a in
StandardInput=file:*) exec < "${a#*file:}" ;;
StandardOutput=file:*) exec > "${a#*file:}" ;;
StandardError=file:*) exec 2> "${a#*file:}" ;;
--pipe) exit 99 ;;
esac; done
`+service)
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	return &Collector{exe: "/agent", runBin: script, ctl: "/bin/true", files: filepath.Join(dir, "units")}
}

func TestCollectThroughFiles(t *testing.T) {
	c := systemdRun(t, `cat >&2; echo '{"manager":"apt","packages":[{"name":"bash","version":"5"}]}'`)
	s, log, err := c.Collect(t.Context(), []string{"/srv/x"})
	if err != nil || len(s.Packages) != 1 || !strings.Contains(log, "/srv/x") {
		t.Fatalf("%+v %q %v", s, log, err)
	}
	if left, _ := os.ReadDir(c.files); len(left) != 0 {
		t.Errorf("files stay: %v", left)
	}
	c = systemdRun(t, `echo large >&2; truncate -s 1T /proc/self/fd/2; echo '{}'`)
	if _, log, err := c.Collect(t.Context(), nil); !errors.Is(err, unitio.ErrTooLarge) || !strings.HasPrefix(log, "large") || len(log) > maxLog {
		t.Errorf("%.20q %v", log, err)
	}
	c = systemdRun(t, `echo broken >&2; exit 3`)
	if _, log, err := c.Collect(t.Context(), nil); err == nil || log != "broken" {
		t.Errorf("%q %v", log, err)
	}
}
