package system

import (
	"bufio"
	"cmp"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

const (
	dpkgStatus = "/var/lib/dpkg/status"
	aptLists   = "/var/lib/apt/lists"
)

// readDpkg lists the installed packages from the status file of dpkg, which dpkg replaces as a whole. native is the
// architecture of the system.
func readDpkg(root string) (list []Package, native string, err error) {
	f, err := os.Open(root + dpkgStatus)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	var p Package
	var status string
	flush := func() {
		// "hold ok installed"; a package with a failed configuration is there as well.
		if s := strings.Fields(status); len(s) == 3 && s[2] != "not-installed" && s[2] != "config-files" && p.Version != "" {
			if s[0] == "hold" {
				p.Hold = HoldManager
			}
			if p.Source == "" {
				p.Source = p.Name
			}
			if p.Name == "dpkg" {
				native = p.Arch
			}
			list = append(list, p)
		}
		p, status = Package{}, ""
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		key, value, ok := strings.Cut(line, ": ")
		if !ok || line[0] == ' ' {
			continue
		}
		switch key {
		case "Package":
			p.Name = value
		case "Status":
			status = value
		case "Version":
			p.Version = value
		case "Architecture":
			p.Arch = value
		case "Source": // "openssl" or "glibc (2.36-9)"
			name, version, _ := strings.Cut(value, " ")
			p.Source, p.SourceVersion = name, strings.Trim(version, "()")
		}
	}
	flush()
	return list, native, sc.Err()
}

// aptRelease is what the Release file of a repository says about itself.
type aptRelease struct{ origin, name string }

// parseSources reads `apt-cache policy` without arguments: the release behind every source line.
func parseSources(out string) map[string]aptRelease {
	m := map[string]aptRelease{}
	source := ""
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] != "release" {
			if _, err := strconv.Atoi(f[0]); err == nil {
				source = strings.Join(f[1:], " ")
			}
			continue
		}
		_, values, _ := strings.Cut(line, "release ")
		var r aptRelease
		for kv := range strings.SplitSeq(strings.TrimSpace(values), ",") {
			switch k, v, _ := strings.Cut(kv, "="); k {
			case "o":
				r.origin = v
			case "n":
				r.name = v
			case "a":
				r.name = cmp.Or(r.name, v)
			}
		}
		if source != "" {
			m[source] = r
		}
	}
	return m
}

// aptRepo names the repository of a source line ("http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages"):
// what its Release file calls itself and the suite, "Ubuntu noble-updates". The address is never part of it. "" = the line
// is the record of dpkg.
func aptRepo(source string, releases map[string]aptRelease) string {
	f := strings.Fields(source)
	if len(f) < 2 {
		return ""
	}
	suite := f[1]
	if i := strings.LastIndex(suite, "/"); i >= 0 {
		suite = suite[:i] // without the component
	}
	r := releases[source]
	if suite == "." || suite == "" {
		suite = r.name
	}
	return joinRepo(r.origin, suite)
}

// parsePolicy reads `apt-cache policy name…` into the installed packages: where the installed version came from, if a
// repository still offers it, and the version apt would install. apt applies pins, holds and staged rollouts itself.
func parsePolicy(out, native string, list []Package, releases map[string]aptRelease) {
	index := make(map[string]*Package, len(list))
	for i := range list {
		index[list[i].Name+":"+list[i].Arch] = &list[i]
	}
	find := func(header string) *Package {
		if strings.Contains(header, ":") {
			return index[header]
		}
		if p := index[header+":"+native]; p != nil {
			return p
		}
		return index[header+":all"]
	}
	var p *Package
	var candidate, version string
	var current, above bool // the version at hand is the installed one; it was listed before the candidate
	pick := func(old, repo string) string {
		// A security fix is in two suites; the one that says so counts.
		if old == "" || strings.HasSuffix(repo, "-security") && !strings.HasSuffix(old, "-security") {
			return repo
		}
		return old
	}
	for line := range strings.Lines(out) {
		line = strings.TrimRight(line, "\n")
		if line != "" && line[0] != ' ' {
			p, candidate, version, above = find(strings.TrimSuffix(line, ":")), "", "", false
			continue
		}
		if p == nil {
			continue
		}
		if v, ok := strings.CutPrefix(line, "  Candidate: "); ok {
			candidate = v
			continue
		}
		switch {
		case strings.HasPrefix(line, " *** ") || strings.HasPrefix(line, "     ") && !strings.HasPrefix(line, "      "):
			f := strings.Fields(strings.TrimPrefix(line, " ***"))
			if len(f) == 0 {
				continue
			}
			version, current = f[0], strings.HasPrefix(line, " *** ")
			above = above || current
			// The newest version comes first: a candidate below the installed one is a downgrade by a pin, no update.
			if version == candidate && !current && !above {
				p.Update = &Update{Version: version}
			}
		case strings.HasPrefix(line, "      ") && version != "":
			f := strings.Fields(line)
			if len(f) < 3 {
				continue // the record of dpkg
			}
			repo := aptRepo(strings.Join(f[1:], " "), releases)
			switch {
			case repo == "":
			case current:
				p.Repo = pick(p.Repo, repo)
			case p.Update != nil && version == p.Update.Version:
				p.Update.Repo = pick(p.Update.Repo, repo)
			}
		}
	}
}

// aptRepos tells how old the lists are. apt leaves the time of the server on the files and calls a failed refresh a
// success, and it touches its caches either way. Only the change time of a Release file says when the server last confirmed
// it: apt replaces or confirms the file when the server answers and leaves it alone when it does not.
func aptRepos(root string) []Repo {
	var out []Repo
	for _, pattern := range []string{"*_InRelease", "*_Release"} {
		files, _ := filepath.Glob(filepath.Join(root+aptLists, pattern))
		for _, file := range files {
			st, err := os.Stat(file)
			if err != nil || !st.Mode().IsRegular() {
				continue
			}
			var at int64
			if s, ok := st.Sys().(*syscall.Stat_t); ok {
				at = int64(s.Ctim.Sec)
			}
			out = addRepo(out, releaseName(file), at)
		}
	}
	slices.SortFunc(out, func(a, b Repo) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// releaseName builds the same name as aptRepo from the Release file: the origin is in it, the suite in the name apt gave
// it ("archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease"). All suites of Ubuntu have the same Codename.
func releaseName(file string) string {
	f, err := os.Open(file)
	if err != nil {
		return customRepo
	}
	defer f.Close()
	field := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if k == "MD5Sum" || k == "SHA256" {
			break
		}
		if ok && !strings.HasPrefix(k, " ") {
			field[k] = strings.TrimSpace(v)
		}
	}
	suite := cmp.Or(field["Codename"], field["Suite"])
	name := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(file), "_InRelease"), "_Release")
	if _, dist, ok := strings.Cut(name, "_dists_"); ok {
		suite = strings.ReplaceAll(dist, "_", "/")
	}
	return joinRepo(field["Origin"], suite)
}

// joinRepo makes "Ubuntu noble-updates" of origin and suite.
func joinRepo(origin, suite string) string {
	suite = strings.Trim(strings.ReplaceAll(suite, "/", "-"), "-.")
	if !repoRe.MatchString(origin) {
		origin = ""
	}
	return repoName(cmp.Or(strings.TrimSpace(origin+" "+suite), customRepo))
}

// aptInstalledAt is when dpkg last installed the package.
func aptInstalledAt(root string, p Package) int64 {
	for _, name := range []string{p.Name + ":" + p.Arch, p.Name} {
		if st, err := os.Stat(root + "/var/lib/dpkg/info/" + name + ".list"); err == nil {
			return st.ModTime().Unix()
		}
	}
	return 0
}

// apt fills the snapshot of a Debian or Ubuntu server.
func (w *worker) apt(ctx context.Context) error {
	list, native, err := readDpkg(w.root)
	if err != nil {
		return err
	}
	w.s.Packages, w.s.Repos = list, aptRepos(w.root)
	names := make([]string, 0, len(list))
	for _, p := range list {
		// A name that starts with "-" or has a pattern in it cannot get through.
		if !nameRe.MatchString(p.Name) || !archRe.MatchString(p.Arch) {
			continue
		}
		if p.Arch == "all" {
			names = append(names, p.Name)
		} else {
			names = append(names, p.Name+":"+p.Arch)
		}
	}
	// apt uses its cache if it is current and otherwise builds one: in memory, for both calls.
	cache := filepath.Join(w.tmp, "apt")
	for _, name := range []string{"pkgcache.bin", "srcpkgcache.bin"} {
		if err := os.MkdirAll(cache, 0o700); err != nil {
			return err
		}
		_ = os.Symlink(w.root+"/var/cache/apt/"+name, filepath.Join(cache, name))
	}
	policy := []string{"-o", "Dir::Cache=" + cache, "policy"}
	sources, err := w.output(ctx, "apt-cache", policy...)
	if err == nil && len(names) > 0 {
		var out []byte
		if out, err = w.output(ctx, "apt-cache", slices.Concat(policy, []string{"--"}, names)...); err == nil {
			releases := parseSources(string(sources))
			parsePolicy(string(out), native, w.s.Packages, releases)
			w.s.Checked = len(w.s.Repos) > 0
		}
	}
	if err != nil {
		w.warn("apt-cache policy", err)
	}
	w.installedAt = func(p Package) int64 { return aptInstalledAt(w.root, p) }
	w.s.AutoUpdates = w.unattended(ctx)
	return nil
}

// unattended reads the state of unattended-upgrades.
func (w *worker) unattended(ctx context.Context) *AutoUpdates {
	if !w.installed("unattended-upgrades") {
		return nil
	}
	a := &AutoUpdates{Tool: "unattended-upgrades", LastRunAt: modTime(w.root + "/var/lib/apt/periodic/upgrade-stamp")}
	out, err := w.output(ctx, "apt-config", "dump", "APT::Periodic")
	if err != nil {
		w.warn("apt-config dump", err)
		return nil
	}
	set := map[string]string{}
	for line := range strings.Lines(string(out)) {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
			set[strings.ToLower(k)] = strings.Trim(v, `";`)
		}
	}
	on := func(key string) bool { v := set["apt::periodic::"+key]; return v != "" && v != "0" }
	a.Enabled = on("unattended-upgrade") && set["apt::periodic::enable"] != "0" && timerEnabled(w.root, "apt-daily-upgrade.timer")
	return a
}
