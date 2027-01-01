package system

import (
	"bufio"
	"cmp"
	"context"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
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
type aptRelease struct{ origin, codename, suite string }

// repo names a repository "Ubuntu noble-updates". suite is where the address says it is. It is part of the name only if the
// Release file has it as well: it can be a part of an address too, with a key in it.
func (r aptRelease) repo(suite string) string {
	if suite == "" || suite != r.suite && suite != r.codename {
		suite = cmp.Or(r.codename, r.suite)
	}
	return joinRepo(r.origin, suite)
}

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
				r.codename = v
			case "a":
				r.suite = v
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
	suite := ""
	if i := strings.LastIndex(f[1], "/"); i >= 0 {
		suite = f[1][:i] // without the component
	}
	return releases[source].repo(suite)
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
	entries, _ := os.ReadDir(root + aptLists)
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), "_InRelease") && !strings.HasSuffix(e.Name(), "_Release") {
			continue
		}
		file := filepath.Join(root+aptLists, e.Name())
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
	return out
}

// missingRepos names the repositories apt is told to use but has no list of: it never reached them, or refused their key.
// `apt-cache policy` does not mention them. uris is what `apt-get update --print-uris` would fetch, one file in a line:
//
//	'http://security.ubuntu.com/ubuntu/dists/noble-security/InRelease' security.ubuntu.com_ubuntu_dists_noble-security_InRelease 0
func missingRepos(root, uris string) []Repo {
	var releases, packages []string // what the names of the files of a repository start with; the files with packages
	for line := range strings.Lines(uris) {
		uri, rest, ok := strings.Cut(strings.TrimPrefix(line, "'"), "' ")
		f := strings.Fields(rest)
		if !ok || len(f) == 0 {
			continue
		}
		switch scheme, _, _ := strings.Cut(uri, ":"); scheme {
		case "cdrom", "file", "copy": // no network can keep apt from them, and it does not always copy their lists
			continue
		}
		if name, ok := strings.CutSuffix(f[0], "InRelease"); ok {
			releases = append(releases, name)
		} else if strings.HasSuffix(f[0], "Packages") {
			packages = append(packages, f[0])
		}
	}
	entries, _ := os.ReadDir(root + aptLists)
	// Without a Release file, which apt accepts of a repository marked as trusted, there are only the packages.
	have := func(name string) bool {
		return slices.ContainsFunc(entries, func(e os.DirEntry) bool {
			rest, ok := strings.CutPrefix(e.Name(), name)
			return ok && (rest == "InRelease" || rest == "Release" || slices.ContainsFunc(packages, func(p string) bool { return strings.HasPrefix(e.Name(), p) }))
		})
	}
	// No Release file says what the repository calls itself, and a suite can be a part of an address. The ones of the
	// distribution are known: "noble-security".
	ours := regexp.MustCompile(`^` + regexp.QuoteMeta(cmp.Or(osCodename(root), " ")) + `(-[a-z]+){0,3}$`)
	var out []Repo
	for _, name := range releases {
		if have(name) || !slices.ContainsFunc(packages, func(p string) bool { return strings.HasPrefix(p, name) }) { // only sources
			continue
		}
		repo := customRepo
		if suite := suiteOf(strings.TrimSuffix(name, "_")); ours.MatchString(suite) {
			repo = suite
		}
		out = addRepo(out, repo, 0)
	}
	return out
}

func osCodename(root string) string {
	for line := range strings.Lines(read(root + "/etc/os-release")) {
		if v, ok := strings.CutPrefix(line, "VERSION_CODENAME="); ok {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

// suiteOf reads the suite out of the name of a list, "archive.ubuntu.com_ubuntu_dists_noble-updates"; "" = it has none.
func suiteOf(name string) string {
	i := strings.LastIndex(name, "_dists_")
	if i < 0 {
		return ""
	}
	suite, _ := url.PathUnescape(strings.ReplaceAll(name[i+len("_dists_"):], "_", "/"))
	return suite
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
	name := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(file), "_InRelease"), "_Release")
	return aptRelease{field["Origin"], field["Codename"], field["Suite"]}.repo(suiteOf(name))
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
	// This only prints what an update would fetch.
	if uris, err := w.output(ctx, "apt-get", "-o", "Dir::Cache="+cache, "--print-uris", "update"); err != nil {
		w.warn("apt-get --print-uris update", err)
		w.s.Incomplete = true // a repository without a list would go unnoticed
	} else {
		for _, r := range missingRepos(w.root, string(uris)) {
			w.s.Repos = addRepo(w.s.Repos, r.Name, 0)
		}
	}
	slices.SortFunc(w.s.Repos, func(a, b Repo) int { return strings.Compare(a.Name, b.Name) })
	policy := []string{"-o", "Dir::Cache=" + cache, "policy"}
	files, err := w.output(ctx, "apt-cache", policy...)
	if err == nil && len(names) > 0 {
		var out []byte
		if out, err = w.output(ctx, "apt-cache", slices.Concat(policy, []string{"--"}, names)...); err == nil {
			releases := parseSources(string(files))
			parsePolicy(string(out), native, w.s.Packages, releases)
			w.s.Checked = slices.ContainsFunc(w.s.Repos, func(r Repo) bool { return r.RefreshedAt > 0 })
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
