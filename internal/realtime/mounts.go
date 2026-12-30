package realtime

import (
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
)

// mount is a mounted file system.
type mount struct {
	Dir  string
	Type string
}

// readMounts parses /proc/self/mountinfo; the last mount on a directory is the visible one.
func readMounts() ([]mount, error) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	return parseMounts(string(b)), nil
}

func parseMounts(info string) []mount {
	var out []mount
	for line := range strings.SplitSeq(info, "\n") {
		left, right, ok := strings.Cut(line, " - ")
		f, r := strings.Fields(left), strings.Fields(right)
		if !ok || len(f) < 5 || len(r) < 1 {
			continue
		}
		m := mount{Dir: unescapeMount(f[4]), Type: r[0]}
		out = slices.DeleteFunc(out, func(o mount) bool { return o.Dir == m.Dir })
		out = append(out, m)
	}
	return out
}

// unescapeMount decodes the octal escapes of blanks and backslashes.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// remote reports whether other machines can change the file system without this kernel seeing it.
func (m mount) remote() bool {
	switch m.Type {
	case "nfs", "nfs4", "cifs", "smb3", "ceph", "glusterfs", "9p", "afs", "ocfs2", "gfs2", "lustre":
		return true
	}
	return strings.HasPrefix(m.Type, "fuse")
}

// virtual file systems hold no sites.
func (m mount) virtual() bool {
	switch m.Type {
	case "proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "securityfs", "debugfs", "tracefs", "mqueue", "autofs", "binfmt_misc", "squashfs", "iso9660":
		return true
	}
	return false
}

// watchedMounts returns the mounts the sites are on: the one each base is on and those below it.
func (l layout) watchedMounts(all []mount) []mount {
	var out []mount
	add := func(m mount) {
		if !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	for _, b := range l.bases {
		on := -1
		for i, m := range all {
			if rel, below := under(m.Dir, b.path); below && rel != "" {
				first, _, _ := strings.Cut(rel, "/")
				if !m.virtual() && !(b.kind == baseHomes && hostinfo.NoHome(first)) {
					add(m)
				}
				continue
			}
			dir := strings.TrimSuffix(m.Dir, "/")
			if _, in := under(b.path, dir); (in || m.Dir == "/") && (on < 0 || len(m.Dir) >= len(all[on].Dir)) {
				on = i
			}
		}
		if on >= 0 {
			add(all[on])
		}
	}
	return out
}
