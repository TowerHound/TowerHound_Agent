package system

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func read(name string) string {
	b, _ := os.ReadFile(name)
	return strings.TrimSpace(string(b))
}

func exists(name string) bool {
	_, err := os.Stat(name)
	return err == nil
}

func modTime(name string) int64 {
	if st, err := os.Stat(name); err == nil {
		return st.ModTime().Unix()
	}
	return 0
}

// timerEnabled reports whether the timer starts with the system.
func timerEnabled(root, name string) bool {
	if target, err := os.Readlink(root + "/etc/systemd/system/" + name); err == nil && target == "/dev/null" {
		return false // masked
	}
	_, err := os.Lstat(root + "/etc/systemd/system/timers.target.wants/" + name)
	return err == nil
}

// bootedAt is when the first process started: the boot, or the start of the container.
func bootedAt(root string) int64 {
	var boot int64
	for line := range strings.Lines(read(root + "/proc/stat")) {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			boot, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		}
	}
	// Field 22, counted from behind the command name, which may have anything in it.
	stat := read(root + "/proc/1/stat")
	if f := strings.Fields(stat[strings.LastIndex(stat, ")")+1:]); boot > 0 && len(f) > 19 {
		ticks, _ := strconv.ParseInt(f[19], 10, 64)
		boot += ticks / 100
	}
	return boot
}

// flavour is what follows the version of a Debian or Ubuntu kernel release: "generic", "cloud-amd64".
var flavour = regexp.MustCompile(`^[0-9][0-9.]*-[0-9][0-9.]*-([a-z][a-z0-9-]*)$`)

func flavourOf(release string) string {
	if m := flavour.FindStringSubmatch(release); m != nil {
		return m[1]
	}
	return ""
}

// debianBuild finds the package version in the version line of a Debian kernel. Debian can update a kernel without giving
// it a new release.
var debianBuild = regexp.MustCompile(`\bDebian ([0-9][0-9A-Za-z.+~-]*) \(`)

// readKernel compares the running kernel with the installed ones.
func readKernel(root string, list []Package) Kernel {
	k := Kernel{Running: read(root + "/proc/sys/kernel/osrelease"), Source: KernelPackages}
	if !kernelRe.MatchString(k.Running) {
		k.Running = ""
	}
	if exists(root + "/run/systemd/container") {
		k.Source = KernelContainer
		return k
	}
	var installed []string
	for _, pattern := range []string{"/boot/vmlinuz-*", "/lib/modules/*/vmlinuz"} {
		files, _ := filepath.Glob(root + pattern)
		for _, f := range files {
			release := strings.TrimPrefix(filepath.Base(f), "vmlinuz-")
			if release == "vmlinuz" {
				release = filepath.Base(filepath.Dir(f))
			}
			if kernelRe.MatchString(release) && !strings.Contains(release, "rescue") && !strings.HasSuffix(release, ".old") && !slices.Contains(installed, release) {
				installed = append(installed, release)
			}
		}
	}
	if !slices.Contains(installed, k.Running) {
		k.Source = KernelForeign
		return k
	}
	for _, release := range installed {
		if flavourOf(release) == flavourOf(k.Running) && compareVersions(release, k.Running) > 0 && compareVersions(release, k.Next) > 0 {
			k.Next = release
		}
	}
	if m := debianBuild.FindStringSubmatch(read(root + "/proc/version")); m != nil && k.Next == "" {
		for _, p := range list {
			if p.Name == "linux-image-"+k.Running && compareVersions(p.Version, m[1]) > 0 {
				k.Next = k.Running + " (" + p.Version + ")"
			}
		}
	}
	if entries, _ := os.ReadDir(root + "/sys/kernel/livepatch"); len(entries) > 0 {
		k.LivePatch = "livepatch"
	}
	for line := range strings.Lines(read(root + "/proc/modules")) {
		if strings.HasPrefix(line, "kcare ") {
			k.LivePatch = "kernelcare"
		}
	}
	return k
}

// everywhere are packages that every process uses or that cannot be restarted on their own.
var everywhere = []string{"libc6", "glibc", "systemd", "dbus", "dbus-daemon", "dbus-broker"}

func (w *worker) restart(booted int64) Restart {
	r := Restart{BootedAt: booted, Libraries: []string{}, Flag: exists(w.root + "/run/reboot-required")}
	for _, p := range w.s.Packages {
		if slices.Contains(everywhere, p.Name) && !slices.Contains(r.Libraries, p.Name) && r.BootedAt > 0 && w.installedAt(p) > r.BootedAt {
			r.Libraries = append(r.Libraries, p.Name)
		}
	}
	slices.Sort(r.Libraries)
	return r
}

// phpPackage finds the package that has the PHP program itself. Two digits without a dot are major and minor.
var phpPackages = []struct {
	name   *regexp.Regexp
	source string
}{
	{regexp.MustCompile(`^plesk-php[0-9]{2}(-cli)?$`), PHPPlesk},
	{regexp.MustCompile(`^ea-php[0-9]{2}-php-(cli|common)$`), PHPCPanel},
	{regexp.MustCompile(`^alt-php[0-9]{2}(-cli|-php-cli)?$`), PHPAlt},
	{regexp.MustCompile(`^php[0-9]{2}-php-(cli|common)$`), PHPRemi},
	{regexp.MustCompile(`^php[0-9]\.[0-9]+-(cli|fpm|common)$`), PHPSystem}, // Debian, Ubuntu, Sury
	{regexp.MustCompile(`^php-(cli|fpm|common)$`), PHPSystem},              // Red Hat family; of Debian only a name without a version
}

var upstreamPHP = regexp.MustCompile(`^(?:[0-9]+:)?([0-9]+\.[0-9]+)\.[0-9]+`)

// readPHP lists the PHP versions of the packages with the sites that use them. A PHP that was compiled by hand is not seen.
func readPHP(list []Package, pools []Pool, site func(string) bool) []PHP {
	out := []PHP{}
	for _, p := range list {
		for _, kind := range phpPackages {
			m := upstreamPHP.FindStringSubmatch(p.Version)
			if m == nil || !kind.name.MatchString(p.Name) {
				continue
			}
			version := withoutEpoch(m[0])
			if !slices.ContainsFunc(out, func(o PHP) bool { return o.Source == kind.source && branch(o.Version) == m[1] }) {
				out = append(out, PHP{Version: version, Source: kind.source, Repo: p.Repo, Sites: []string{}})
			}
			break
		}
	}
	for _, pool := range pools {
		i := slices.IndexFunc(out, func(o PHP) bool { return o.Source == pool.Source && branch(o.Version) == pool.Version })
		if i < 0 {
			continue
		}
		out[i].Pools++
		for _, name := range pool.Names {
			if name = strings.ToLower(name); site(name) && len(out[i].Sites) < MaxSites && !slices.Contains(out[i].Sites, name) {
				out[i].Sites = append(out[i].Sites, name)
				break
			}
		}
	}
	slices.SortFunc(out, func(a, b PHP) int {
		if c := compareVersions(a.Version, b.Version); c != 0 {
			return c
		}
		return strings.Compare(a.Source, b.Source)
	})
	if len(out) > MaxPHP {
		out = out[:MaxPHP]
	}
	return out
}

// branch is "8.3" of "8.3.14".
func branch(version string) string {
	f := strings.SplitN(version, ".", 3)
	if len(f) < 2 {
		return version
	}
	return f[0] + "." + f[1]
}

// cpanelUpdates reads whether cPanel updates the packages of the system every night. It is on unless it was switched off.
func cpanelUpdates(root string) *AutoUpdates {
	if !exists(root + "/usr/local/cpanel/version") {
		return nil
	}
	a := &AutoUpdates{Tool: "cpanel", Enabled: true}
	for line := range strings.Lines(read(root + "/etc/cpupdate.conf")) {
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "RPMUP" {
			a.Enabled = strings.TrimSpace(v) == "daily"
		}
	}
	return a
}
