package system

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	dnfCache   = "/var/cache/dnf"
	dnfPersist = "/var/lib/dnf"
	dnfBin     = "/usr/bin/dnf-3" // dnf 4; dnf 5 has other options and another cache
)

// rpmFormat is one line per package. A tab cannot be in any of the fields.
const rpmFormat = `%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{INSTALLTIME}\t%{SOURCERPM}\t%{MODULARITYLABEL}\n`

// installed rpm packages with the time of their installation.
func parseRPM(out string) (list []Package, at map[string]int64) {
	at = map[string]int64{}
	for line := range strings.Lines(out) {
		f := strings.Split(strings.TrimRight(line, "\n"), "\t")
		if len(f) != 6 || f[0] == "gpg-pubkey" {
			continue
		}
		p := Package{Name: f[0], Version: noEpoch(f[1]), Arch: f[2]}
		p.Source, p.SourceVersion = splitSourceRPM(f[4])
		if p.SourceVersion == withoutEpoch(p.Version) {
			p.SourceVersion = ""
		}
		if m := strings.Split(f[5], ":"); len(m) >= 2 { // "php:8.2:8100020240826:…"
			p.Module = m[0] + ":" + m[1]
		}
		at[rpmKey(p.Name, p.Version, p.Arch)], _ = strconv.ParseInt(f[3], 10, 64)
		list = append(list, p)
	}
	return list, at
}

func rpmKey(name, version, arch string) string { return name + "\t" + version + "\t" + arch }

// noEpoch leaves out an epoch of 0, like the tools do.
func noEpoch(v string) string { return strings.TrimPrefix(v, "0:") }

func withoutEpoch(v string) string {
	if _, rest, ok := strings.Cut(v, ":"); ok {
		return rest
	}
	return v
}

// splitSourceRPM splits "openssl-1.1.1k-14.el8_10.src.rpm" into name and version.
func splitSourceRPM(s string) (name, version string) {
	s = strings.TrimSuffix(strings.TrimSuffix(s, ".rpm"), ".src")
	s = strings.TrimSuffix(s, ".nosrc")
	i := strings.LastIndex(s, "-")
	if i <= 0 {
		return "", ""
	}
	if i = strings.LastIndex(s[:i], "-"); i <= 0 {
		return "", ""
	}
	return s[:i], s[i+1:]
}

// queryFormat is the form of every repoquery. parseQuery reads it.
const queryFormat = "%{name}\t%{epoch}:%{version}-%{release}\t%{arch}\t%{repoid}\t%{from_repo}"

type rpmLine struct{ name, version, arch, repo, from string }

func parseQuery(out string) []rpmLine {
	var list []rpmLine
	for line := range strings.Lines(out) {
		f := strings.Split(strings.TrimRight(line, "\n"), "\t")
		if len(f) == 5 {
			list = append(list, rpmLine{f[0], noEpoch(f[1]), f[2], f[3], f[4]})
		}
	}
	return list
}

// applyUpdates sets the update of every package dnf names. Of several installed versions (kernels) the newest gets it.
// An update that only shows without the exclusions of the configuration is held back.
func applyUpdates(list []Package, allowed, all []rpmLine, names map[string]string) {
	newest := map[string]*Package{}
	for i := range list {
		p := &list[i]
		for _, key := range []string{p.Name, p.Name + "." + p.Arch} {
			if old := newest[key]; old == nil || compareVersions(p.Version, old.Version) > 0 {
				newest[key] = p
			}
		}
	}
	set := func(l rpmLine, hold string) {
		p := newest[l.name+"."+l.arch]
		if p == nil {
			p = newest[l.name] // the architecture changed to or from noarch
		}
		if p == nil || p.Update != nil && (hold != "" || compareVersions(l.version, p.Update.Version) <= 0) {
			return
		}
		p.Update, p.Hold = &Update{Version: l.version, Repo: dnfName(l.repo, names)}, hold
	}
	for _, l := range allowed {
		set(l, "")
	}
	for _, l := range all {
		set(l, HoldManager)
	}
}

// installerRepo is where the packages of the installation come from. It is never configured.
const installerRepo = "anaconda"

// dnfName is the name to send for a repository id. names has what `repolist` says about the configured ones. Nothing is
// known about any other id, so it could be one that was made out of an address.
func dnfName(id string, names map[string]string) string {
	if n, ok := names[id]; ok {
		return n
	}
	if id == installerRepo {
		return id
	}
	return customRepo
}

// parseRepolist reads `dnf -v repolist --all`: the enabled repositories and when each was last confirmed, and for every id
// the name to send. `dnf config-manager --add-repo ADDRESS` makes the id out of the address, with its host name and the key
// or password in it; those are custom.
func parseRepolist(out string) (repos []Repo, names map[string]string) {
	names = map[string]string{}
	id, key, field := "", "", map[string]string{}
	flush := func() {
		if id == "" {
			return
		}
		names[id] = repoName(id)
		if addedByAddress(field["Repo-name"]) || fromAddress(id, field["Repo-baseurl"]+" "+field["Repo-mirrors"]+" "+field["Repo-metalink"]) {
			names[id] = customRepo
		}
		if field["Repo-status"] != "disabled" {
			repos = addRepo(repos, names[id], lastRefresh(field["Repo-expire"]))
		}
		id, field = "", map[string]string{}
	}
	for line := range strings.Lines(out) {
		k, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		k, value = strings.TrimSpace(k), strings.TrimSpace(value)
		switch {
		case k == "" || strings.Trim(k, ".") == "": // dnf breaks long values
			field[key] += value
			continue
		case k == "Repo-id":
			flush()
			id = value
		}
		key, field[k] = k, value
	}
	flush()
	return repos, names
}

var (
	urlHost = regexp.MustCompile(`[a-z][a-z0-9+.-]*://([^/\s,]+)`)
	// hostID is an id that starts with the name or number of a host: "dl.example.io_key_rpm_el8".
	hostID = regexp.MustCompile(`^(?:[a-z0-9-]+\.)+(?:[a-z][a-z0-9-]*[a-z0-9]|[0-9]+\.[0-9]+\.[0-9]+)(?::[0-9]+)?_`)
	noWord = regexp.MustCompile(`[^a-z0-9]+`)
)

// addedByAddress reports whether dnf gave the repository its name when it was added by its address ("created by dnf
// config-manager from ADDRESS", "added from: ADDRESS"). Its id is then the address with other characters, also where
// fromAddress cannot see it: an address without a host ("file:///srv/X/el8" is "srv_X_el8"), a host without a dot.
func addedByAddress(name string) bool {
	name = strings.ReplaceAll(name, " ", "") // dnf can break the line between any two words
	return strings.Contains(name, "config-managerfrom") || strings.Contains(name, "addedfrom:")
}

// fromAddress reports whether a repository id was made out of an address: it has the host of one of its addresses in it, or
// it looks like one, in case the address was changed later.
func fromAddress(id, addresses string) bool {
	id = strings.ToLower(id)
	if hostID.MatchString(id) {
		return true
	}
	words := func(s string) string { return "_" + strings.Trim(noWord.ReplaceAllString(s, "_"), "_") + "_" }
	for _, m := range urlHost.FindAllStringSubmatch(strings.ToLower(addresses), -1) {
		host := m[1][strings.LastIndex(m[1], "@")+1:]
		host, _, _ = strings.Cut(strings.TrimPrefix(host, "www."), ":")
		if host != "" && strings.Contains(words(id), words(host)) {
			return true
		}
	}
	return false
}

var ignoredRe = regexp.MustCompile(`(?m)^Ignoring repositories: (.+)$`)

// ignoredRepos reads from the warnings of dnf which repositories it left out because it has no list of them and they have
// skip_if_unavailable. Without them the lists would look complete.
func ignoredRepos(warnings string) []string {
	if m := ignoredRe.FindStringSubmatch(warnings); m != nil {
		return strings.Split(strings.TrimSpace(m[1]), ", ")
	}
	return nil
}

var expireRe = regexp.MustCompile(`\(last: ([^)]+)\)`)

// lastRefresh reads "172,800 second(s) (last: Fri Jan  1 14:33:55 2027)"; the process runs in UTC.
func lastRefresh(s string) int64 {
	m := expireRe.FindStringSubmatch(s)
	if m == nil {
		return 0
	}
	for _, layout := range []string{time.ANSIC, "Mon 02 Jan 2006 03:04:05 PM MST", "Mon 02 Jan 2006 15:04:05 MST"} {
		if t, err := time.Parse(layout, m[1]); err == nil {
			return t.Unix()
		}
	}
	return 0
}

// linkCache makes a cache directory dnf can write into, in memory, whose lists are the ones of the server. The lock of the
// server is left out: it is neither taken nor waited for.
func linkCache(root, dir string) error {
	entries, err := os.ReadDir(root + dnfCache)
	if err != nil {
		return err
	}
	for _, e := range entries {
		from, to := filepath.Join(root+dnfCache, e.Name()), filepath.Join(dir, e.Name())
		switch ext := filepath.Ext(e.Name()); {
		case e.IsDir():
			if err := linkFiles(from, to); err != nil {
				return err
			}
			if _, err := os.Stat(filepath.Join(from, "repodata")); err == nil {
				if err := linkFiles(filepath.Join(from, "repodata"), filepath.Join(to, "repodata")); err != nil {
					return err
				}
			}
		case ext == ".solv" || ext == ".solvx":
			if err := os.Symlink(from, to); err != nil {
				return err
			}
		}
	}
	return nil
}

func linkFiles(from, to string) error {
	if err := os.MkdirAll(to, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Type().IsRegular() {
			if err := os.Symlink(filepath.Join(from, e.Name()), filepath.Join(to, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// maxHistory is the largest history of dnf that is copied into memory.
const maxHistory = 256 << 20

// copyHistory replaces the links to the history of dnf with copies. dnf refuses to say where a package came from when it
// cannot write to its history. SQLite makes the shared memory file anew.
func copyHistory(from, to string) error {
	const name = "history.sqlite"
	_ = os.Remove(filepath.Join(to, name+"-shm"))
	for _, f := range []string{name, name + "-wal"} {
		in, err := os.Open(filepath.Join(from, f))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		defer in.Close()
		st, err := in.Stat()
		if err != nil {
			return err
		}
		if st.Size() > maxHistory {
			return fmt.Errorf("%s has %d bytes, too many to copy", f, st.Size())
		}
		if err := os.Remove(filepath.Join(to, f)); err != nil {
			return err
		}
		out, err := os.OpenFile(filepath.Join(to, f), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, io.LimitReader(in, maxHistory)); err != nil {
			out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
	}
	return nil
}

// dnf fills the snapshot of a server of the Red Hat family.
func (w *worker) dnf(ctx context.Context) error {
	out, err := w.output(ctx, "rpm", "-qa", "--qf", rpmFormat)
	if err != nil {
		return err
	}
	list, at := parseRPM(string(out))
	if len(list) == 0 {
		return fmt.Errorf("rpm lists no package")
	}
	w.s.Packages = list
	w.installedAt = func(p Package) int64 { return at[rpmKey(p.Name, p.Version, p.Arch)] }
	w.s.AutoUpdates = dnfAutomatic(w.root, w.installed("dnf-automatic"))
	if err := w.dnfUpdates(ctx); err != nil {
		w.warn("dnf", err)
	}
	return nil
}

func (w *worker) dnfUpdates(ctx context.Context) error {
	cache, logs, persist := filepath.Join(w.tmp, "cache"), filepath.Join(w.tmp, "log"), filepath.Join(w.tmp, "persist")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(logs, 0o700); err != nil {
		return err
	}
	if err := linkFiles(w.root+dnfPersist, persist); err != nil {
		return err
	}
	if err := copyHistory(w.root+dnfPersist, persist); err != nil {
		w.warn("dnf history", err)
	}
	// -C: what is there is used, however old it is; nothing is downloaded.
	options := []string{"-C", "--setopt=cachedir=" + cache, "--setopt=logdir=" + logs, "--setopt=persistdir=" + persist}
	run := func(args ...string) (string, error) {
		b, err := w.output(ctx, dnfBin, slices.Concat(options, args)...)
		return string(b), err
	}
	// Where the installed packages came from; this needs no list.
	if out, err := run("-q", "--disablerepo=*", "repoquery", "--installed", "--qf", queryFormat); err != nil {
		w.warn("dnf repoquery --installed", err)
	} else {
		defer func(lines []rpmLine) { w.origins(lines) }(parseQuery(out))
	}
	if err := linkCache(w.root, cache); err != nil {
		return err
	}
	out, err := run("-v", "repolist", "--all")
	if err != nil {
		return err
	}
	w.s.Repos, w.repoNames = parseRepolist(out)
	for _, id := range ignoredRepos(w.notes) {
		w.s.Repos = addRepo(w.s.Repos, dnfName(id, w.repoNames), 0)
	}
	out, err = run("-q", "repoquery", "--upgrades", "--latest-limit=1", "--qf", queryFormat)
	if err != nil {
		return err
	}
	allowed := parseQuery(out)
	// Once more without exclude lines and versionlock. Streams of modules that are not enabled stay hidden.
	out, err = run("-q", "--disableexcludes=all", "--disableplugin=versionlock", "repoquery", "--upgrades", "--latest-limit=1", "--qf", queryFormat)
	if err != nil {
		w.warn("dnf repoquery without exclusions", err)
	}
	applyUpdates(w.s.Packages, allowed, parseQuery(out), w.repoNames)
	w.s.Checked = len(w.s.Repos) > 0
	return nil
}

// origins sets the repository of the installed packages. dnf writes "@System" or nothing when it does not know.
func (w *worker) origins(lines []rpmLine) {
	from := map[string]string{}
	for _, l := range lines {
		if l.from != "" && !strings.HasPrefix(l.from, "@") && l.from != "<unknown>" {
			from[rpmKey(l.name, l.version, l.arch)] = l.from
		}
	}
	for i := range w.s.Packages {
		p := &w.s.Packages[i]
		if id := from[rpmKey(p.Name, p.Version, p.Arch)]; id != "" {
			p.Repo = dnfName(id, w.repoNames)
		}
	}
}

// dnfAutomatic reads the state of dnf-automatic: one of its timers must run, and the configuration must say that updates
// are installed, not only downloaded.
func dnfAutomatic(root string, installed bool) *AutoUpdates {
	if !installed {
		return nil
	}
	a := &AutoUpdates{Tool: "dnf-automatic"}
	apply := false
	b, _ := os.ReadFile(root + "/etc/dnf/automatic.conf")
	for line := range strings.Lines(string(b)) {
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "apply_updates" {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "yes", "true", "1", "on":
				apply = true
			default:
				apply = false
			}
		}
	}
	for _, t := range []string{"dnf-automatic.timer", "dnf-automatic-install.timer"} {
		if timerEnabled(root, t) && (apply || t == "dnf-automatic-install.timer") {
			a.Enabled = true
			a.LastRunAt = max(a.LastRunAt, modTime(root+"/var/lib/systemd/timers/stamp-"+t))
		}
	}
	return a
}
