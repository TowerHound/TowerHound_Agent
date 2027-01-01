package system

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// programDirs are where packages put programs and libraries.
var programDirs = []string{"/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/opt/"}

// OldServices lists the service units that wanted accepts and whose processes still run code from a file that is gone,
// because an update replaced it. Processes outside these units are not looked at.
func OldServices(root string, wanted func(unit string) bool) []string {
	out := []string{}
	procs, _ := filepath.Glob(root + "/proc/[0-9]*")
	for _, dir := range procs {
		if _, err := strconv.Atoi(filepath.Base(dir)); err != nil {
			continue
		}
		unit := unitOf(dir)
		if unit == "" || !wanted(unit) || slices.Contains(out, unit) {
			continue
		}
		if maps, err := os.ReadFile(dir + "/maps"); err == nil && usesOldCode(string(maps)) {
			out = append(out, unit)
		}
	}
	slices.Sort(out)
	if len(out) > MaxServices {
		out = out[:MaxServices]
	}
	return out
}

// unitOf returns the service a process belongs to. The kernel keeps this, a process cannot claim it.
func unitOf(proc string) string {
	b, err := os.ReadFile(proc + "/cgroup")
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(b)) {
		f := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(f) != 3 || f[1] != "" && f[1] != "name=systemd" || !strings.HasPrefix(f[2], "/system.slice/") {
			continue
		}
		for part := range strings.SplitSeq(f[2], "/") {
			if strings.HasSuffix(part, ".service") {
				return part
			}
		}
	}
	return ""
}

func usesOldCode(maps string) bool {
	for line := range strings.Lines(maps) {
		line = strings.TrimRight(line, "\n")
		if !strings.HasSuffix(line, " (deleted)") {
			continue
		}
		f := strings.SplitN(line, " ", 3)
		i := strings.IndexByte(line, '/')
		if len(f) == 3 && i > 0 && strings.Contains(f[1], "x") &&
			slices.ContainsFunc(programDirs, func(d string) bool { return strings.HasPrefix(line[i:], d) }) {
			return true
		}
	}
	return false
}
