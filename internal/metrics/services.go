package metrics

import (
	"bufio"
	"bytes"
	"context"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// MaxServices is the per-sample and inventory limit (protocol §14.2).
const MaxServices = 64

// candidateUnits are the units watched by default when they are installed (protocol §14.4). Patterns use path.Match
// syntax and are matched against unit names with the .service suffix removed.
var candidateUnits = []string{
	"sshd", "ssh",
	"nginx", "httpd", "apache2", "lsws", "lshttpd",
	"mariadb", "mysqld", "mysql", "postgresql", "postgresql-*", "postgresql@*",
	"php*-fpm", "plesk-php*-fpm", "ea-php*-php-fpm",
	"redis", "redis-server", "memcached",
	"exim", "postfix", "dovecot",
	"named", "bind9",
	"pure-ftpd", "proftpd", "vsftpd",
	"crond", "cron",
	"firewalld", "csf", "lfd", "fail2ban",
	"psa", "sw-engine", "sw-cp-server",
	"cpanel", "directadmin",
	"towerhound-agent",
}

// unitRe is the unit name shape the API accepts (letters, digits, ":-_.\" and one "@" for templates, type suffix).
var unitRe = regexp.MustCompile(`^[A-Za-z0-9:_.\\-]+(@[A-Za-z0-9:_.\\-]*)?\.(service|socket|target|mount|timer|path|swap|slice|scope|automount|device)$`)

// stateRe is the ActiveState/SubState shape the API accepts.
var stateRe = regexp.MustCompile(`^[a-z][a-z-]{0,31}$`)

// ValidUnit reports whether a unit name is acceptable to the API.
func ValidUnit(u string) bool { return len(u) <= 255 && unitRe.MatchString(u) }

// IsCandidate reports whether a service unit is on the built-in candidate list.
func IsCandidate(unit string) bool {
	base, ok := strings.CutSuffix(unit, ".service")
	if !ok {
		return false
	}
	for _, p := range candidateUnits {
		if m, _ := path.Match(p, base); m {
			return true
		}
	}
	return false
}

// UnitState is a parsed `systemctl show` block.
type UnitState struct {
	ID, LoadState, ActiveState, SubState string
}

// ParseShow parses `systemctl show --property=Id,LoadState,ActiveState,SubState …` output: one block of key=value
// lines per unit, blocks separated by an empty line, in the order the units were given.
func ParseShow(b []byte) []UnitState {
	var out []UnitState
	var cur UnitState
	have := false
	flush := func() {
		if have {
			out = append(out, cur)
		}
		cur, have = UnitState{}, false
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		have = true
		switch k {
		case "Id":
			cur.ID = v
		case "LoadState":
			cur.LoadState = v
		case "ActiveState":
			cur.ActiveState = v
		case "SubState":
			cur.SubState = v
		}
	}
	flush()
	return out
}

// Systemd talks to systemctl. Run is replaceable in tests.
type Systemd struct {
	// Root is a fake root in tests (used for the /run/systemd/system check).
	Root string
	Run  func(ctx context.Context, args ...string) ([]byte, error)
}

const systemctlTimeout = 15 * time.Second

func (s Systemd) run(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, systemctlTimeout)
	defer cancel()
	if s.Run != nil {
		return s.Run(ctx, args...)
	}
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	return cmd.Output()
}

// Available reports whether the host runs systemd (the sd_booted check).
func (s Systemd) Available() bool { return exists(s.Root + "/run/systemd/system") }

// Discover lists the installed candidate service units: unit files plus loaded units (units generated at boot,
// e.g. from init scripts, have no unit file). Only names are read here; Show filters on LoadState=loaded.
func (s Systemd) Discover(ctx context.Context) ([]string, error) {
	seen := map[string]bool{}
	var firstErr error
	for _, args := range [][]string{
		{"list-unit-files", "--type=service", "--no-legend", "--no-pager", "--plain"},
		{"list-units", "--all", "--type=service", "--no-legend", "--no-pager", "--plain"},
	} {
		out, err := s.run(ctx, args...)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) == 0 {
				continue
			}
			u := strings.TrimPrefix(f[0], "●")
			// Template unit files (php-fpm@.service) are not units themselves.
			if strings.HasSuffix(u, "@.service") || !IsCandidate(u) || !ValidUnit(u) {
				continue
			}
			seen[u] = true
		}
	}
	if len(seen) == 0 && firstErr != nil {
		return nil, firstErr
	}
	out := make([]string, 0, len(seen))
	for u := range seen {
		out = append(out, u)
	}
	sort.Strings(out)
	return out, nil
}

// Show reads the state of the given units in one systemctl call.
func (s Systemd) Show(ctx context.Context, units []string) ([]UnitState, error) {
	if len(units) == 0 {
		return nil, nil
	}
	args := append([]string{"show", "--property=Id,LoadState,ActiveState,SubState", "--no-pager", "--"}, units...)
	out, err := s.run(ctx, args...)
	if err != nil {
		return nil, err
	}
	return ParseShow(out), nil
}
