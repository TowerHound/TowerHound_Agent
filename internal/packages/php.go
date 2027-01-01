package packages

import (
	"cmp"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/TowerHound/TowerHound_Agent/internal/apps"
	inventory "github.com/TowerHound/TowerHound_Agent/internal/system"
)

// PHP is one PHP version installed on the server.
type PHP struct {
	Version string // "8.3"
	Bin     string
}

// phpLayout is where a distribution or panel keeps its PHP versions. The captured part of a path is the version.
type phpLayout struct {
	source      string
	bins, pools string // glob patterns
	version     *regexp.Regexp
}

var phpLayouts = []phpLayout{
	{inventory.PHPPlesk, "/opt/plesk/php/*/bin/php", "/opt/plesk/php/*/etc/php-fpm.d/*.conf", regexp.MustCompile(`^/opt/plesk/php/([0-9]+\.[0-9]+)/`)},
	{inventory.PHPCPanel, "/opt/cpanel/ea-php*/root/usr/bin/php", "/opt/cpanel/ea-php*/root/etc/php-fpm.d/*.conf", regexp.MustCompile(`^/opt/cpanel/ea-php([0-9]{2})/`)},
	{inventory.PHPSystem, "/usr/bin/php*", "/etc/php/*/fpm/pool.d/*.conf", regexp.MustCompile(`^(?:/usr/bin/php|/etc/php/)([0-9]+\.[0-9]+)(?:/|$)`)},
	{inventory.PHPRemi, "/opt/remi/php*/root/usr/bin/php", "/etc/opt/remi/php*/php-fpm.d/*.conf", regexp.MustCompile(`^(?:/opt/remi|/etc/opt/remi)/php([0-9]{2})/`)},
}

// The PHP of the RHEL family has no version in its paths.
const (
	plainPHP      = "/usr/bin/php"
	plainFPM      = "/usr/sbin/php-fpm"
	plainPHPPools = "/etc/php-fpm.d/*.conf"
)

func (l phpLayout) versionOf(p string) string {
	m := l.version.FindStringSubmatch(p)
	if m == nil {
		return ""
	}
	v := m[1]
	if !strings.Contains(v, ".") {
		v = v[:1] + "." + v[1:]
	}
	if !ValidPHP(v) {
		return ""
	}
	return v
}

// pool is a PHP-FPM pool.
type pool struct {
	source, version, user string
	names                 []string // file name and section: Plesk and cPanel name them after the site
}

// InstalledPHP lists the PHP versions with a command line binary, oldest first.
func InstalledPHP(root string) []PHP {
	var out []PHP
	add := func(v, bin string) {
		if v != "" && !slices.ContainsFunc(out, func(p PHP) bool { return p.Version == v }) {
			out = append(out, PHP{v, bin})
		}
	}
	for _, l := range phpLayouts {
		for _, bin := range glob(root, l.bins) {
			if st, err := os.Stat(root + bin); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
				add(l.versionOf(bin), bin)
			}
		}
	}
	// A distribution with versions in its paths has this one as a link to one of them.
	if real, err := filepath.EvalSymlinks(root + plainPHP); err == nil {
		add(versionInside(real), plainPHP)
	}
	slices.SortFunc(out, func(a, b PHP) int { return compareVersions(a.Version, b.Version) })
	return out
}

func compareVersions(a, b string) int {
	am, an, _ := strings.Cut(a, ".")
	bm, bn, _ := strings.Cut(b, ".")
	num := func(s string) int { n, _ := strconv.Atoi(s); return n }
	return cmp.Or(cmp.Compare(num(am), num(bm)), cmp.Compare(num(an), num(bn)))
}

func glob(root, pattern string) []string {
	files, _ := filepath.Glob(root + pattern)
	for i := range files {
		files[i] = strings.TrimPrefix(files[i], root)
	}
	return files
}

var phpInside = regexp.MustCompile(`X-Powered-By: PHP/([0-9]+\.[0-9]+)\.[0-9]+`)

// versionInside reads the version out of the binary. Root does not run PHP, not even to ask for its version.
func versionInside(file string) string {
	f, err := os.Open(file)
	if err != nil {
		return ""
	}
	defer f.Close()
	const overlap = 64
	buf := make([]byte, 1<<20)
	for have, total := 0, 0; total < 256<<20; {
		n, err := f.Read(buf[have:])
		have += n
		total += n
		if m := phpInside.FindSubmatch(buf[:have]); m != nil {
			return string(m[1])
		}
		if err != nil {
			return ""
		}
		if have > overlap {
			copy(buf, buf[have-overlap:have])
			have = overlap
		}
	}
	return ""
}

// Pools lists the PHP-FPM pools of the server for the system inventory.
func Pools(root string) []inventory.Pool {
	var out []inventory.Pool
	for _, p := range pools(root) {
		out = append(out, inventory.Pool{Source: p.source, Version: p.version, Names: p.names})
	}
	return out
}

// pools reads the PHP-FPM pools of the server.
func pools(root string) []pool {
	var out []pool
	read := func(source, file, version string) {
		if version == "" {
			return
		}
		f, err := os.Open(root + file)
		if err != nil {
			return
		}
		b, err := io.ReadAll(io.LimitReader(f, 1<<20))
		f.Close()
		if err != nil {
			return
		}
		name := strings.TrimSuffix(path.Base(file), ".conf")
		var cur *pool
		for line := range strings.Lines(string(b)) {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				section := strings.Trim(line, "[]")
				if cur = nil; section != "global" {
					out = append(out, pool{source: source, version: version, names: []string{name, section}})
					cur = &out[len(out)-1]
				}
				continue
			}
			if key, value, ok := strings.Cut(line, "="); ok && cur != nil && strings.TrimSpace(key) == "user" {
				cur.user = strings.Trim(strings.TrimSpace(value), `"'`)
			}
		}
	}
	for _, l := range phpLayouts {
		for _, f := range glob(root, l.pools) {
			read(l.source, f, l.versionOf(f))
		}
	}
	if plain := glob(root, plainPHPPools); len(plain) > 0 {
		v := ""
		for _, bin := range []string{plainPHP, plainFPM} { // a server can have PHP-FPM without the command line PHP
			if real, err := filepath.EvalSymlinks(root + bin); err == nil && v == "" {
				v = versionInside(real)
			}
		}
		for _, f := range plain {
			read(inventory.PHPSystem, f, v)
		}
	}
	return out
}

// choosePHP returns the PHP the site of the project runs on. Another version would choose other packages, so there is no
// guessing: without one clear answer a person chooses in the panel.
func choosePHP(root, wanted string, project string, o *Owner, sites []apps.Site) (PHP, *Error) {
	installed := InstalledPHP(root)
	get := func(v string) (PHP, *Error) {
		i := slices.IndexFunc(installed, func(p PHP) bool { return p.Version == v })
		if i < 0 {
			return PHP{}, fail(CodePHPUnknown, "PHP %s has no command line binary on this server", v)
		}
		if compareVersions(v, "7.2") < 0 {
			return PHP{}, fail(CodePHPTooOld, "the site runs on PHP %s, Composer needs 7.2.5 or later", v)
		}
		return installed[i], nil
	}
	if wanted != "" {
		return get(wanted)
	}
	serves := map[string]bool{} // name of a site → it serves this project
	for _, s := range sites {
		_, above := under(project, s.Root)
		_, inside := under(s.Root, project)
		serves[s.Name] = serves[s.Name] || above || inside
	}
	var own, named []string
	add := func(list *[]string, v string) {
		if !slices.Contains(*list, v) {
			*list = append(*list, v)
		}
	}
	for _, p := range pools(root) {
		if p.user != o.Name && p.user != strconv.FormatUint(uint64(o.UID), 10) {
			continue
		}
		known, match := false, false
		for _, n := range p.names {
			if m, ok := serves[strings.ToLower(n)]; ok {
				known, match = true, match || m
			}
		}
		if match {
			add(&named, p.version)
		}
		if !known || match {
			add(&own, p.version)
		}
	}
	for _, list := range [][]string{named, own} {
		if len(list) == 1 {
			return get(list[0])
		}
	}
	return PHP{}, fail(CodePHPUnknown, "the PHP version of the site could not be determined; choose one in the panel")
}

// under returns the path of p below dir.
func under(p, dir string) (string, bool) {
	if p == dir {
		return "", true
	}
	return strings.CutPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}
