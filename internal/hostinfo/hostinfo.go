// Package hostinfo collects the server inventory for enroll/heartbeat: identity hash, operating system,
// control panel, disk and scan roots (protocol §5.1, §5.2).
package hostinfo

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/command"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// MaxScanTargets is the maximum number of items sent in a heartbeat; the rest are truncated.
const MaxScanTargets = 10000

// Probe performs file system reads. Root is a fake root in tests; empty in production.
type Probe struct {
	Root string
	// MachineIDFile is where the generated ID is stored when /etc/machine-id is missing (/var/lib/towerhound/machine-id).
	MachineIDFile string
	// Home is set in user mode (agent without root): the user's home directory is the only built-in scan root, and
	// the identity hash includes UID so that several accounts on one server enroll as separate servers.
	Home string
	UID  int
}

func (p Probe) path(s string) string { return p.Root + s }

func (p Probe) read(s string) string {
	b, err := os.ReadFile(p.path(s))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (p Probe) exists(s string) bool {
	_, err := os.Stat(p.path(s))
	return err == nil
}

// Host returns the server information.
func (p Probe) Host() api.HostInfo {
	hostname, _ := os.Hostname()
	if p.Root != "" {
		if h := p.read("/etc/hostname"); h != "" {
			hostname = h
		}
	}
	osr := p.osRelease()
	h := api.HostInfo{
		Hostname:      hostname,
		MachineIDHash: p.MachineIDHash(),
		OSID:          osr["ID"],
		OSVersion:     osr["VERSION_ID"],
		Kernel:        p.read("/proc/sys/kernel/osrelease"),
		Arch:          runtime.GOARCH,
		PanelType:     p.PanelType(),
	}
	if f := strings.Fields(p.read("/proc/uptime")); len(f) > 0 {
		if v, err := strconv.ParseFloat(f[0], 64); err == nil {
			h.UptimeSeconds = int64(v)
		}
	}
	return h
}

// MachineIDHash returns sha256("towerhound:" + machine-id) in hex. The raw machine-id is never sent.
func (p Probe) MachineIDHash() string {
	id := p.read("/etc/machine-id")
	if id == "" {
		id = p.read("/var/lib/dbus/machine-id")
	}
	if id == "" && p.MachineIDFile != "" {
		if b, err := os.ReadFile(p.MachineIDFile); err == nil {
			id = strings.TrimSpace(string(b))
		}
		if id == "" {
			buf := make([]byte, 16)
			rand.Read(buf)
			id = hex.EncodeToString(buf)
			_ = fsutil.WriteFileAtomic(p.MachineIDFile, []byte(id+"\n"), 0o600)
		}
	}
	if p.Home != "" {
		id += ":uid:" + strconv.Itoa(p.UID)
	}
	sum := sha256.Sum256([]byte("towerhound:" + id))
	return hex.EncodeToString(sum[:])
}

func (p Probe) osRelease() map[string]string {
	out := map[string]string{}
	f, err := os.Open(p.path("/etc/os-release"))
	if err != nil {
		f, err = os.Open(p.path("/usr/lib/os-release"))
		if err != nil {
			return out
		}
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		if uq, err := strconv.Unquote(v); err == nil {
			v = uq
		}
		out[strings.TrimSpace(k)] = strings.Trim(v, `'`)
	}
	return out
}

// PanelType cpanel | plesk | directadmin | none.
func (p Probe) PanelType() string {
	switch {
	case p.exists("/usr/local/cpanel/version"):
		return "cpanel"
	case p.exists("/usr/local/psa/version"):
		return "plesk"
	case p.exists("/usr/local/directadmin/directadmin"):
		return "directadmin"
	case p.cagedCPanel():
		return "cpanel"
	}
	return "none"
}

// cagedCPanel recognizes cPanel from inside a CageFS account, where /usr/local/cpanel/version is hidden: the cPanel
// directory and the uapi command are both there. Either one alone is not enough. uapi is not followed if it is a
// symbolic link, because its target may be hidden as well.
func (p Probe) cagedCPanel() bool {
	dir, err := os.Stat(p.path("/usr/local/cpanel"))
	if err != nil || !dir.IsDir() {
		return false
	}
	uapi, err := os.Lstat(p.path("/usr/bin/uapi"))
	return err == nil && !uapi.IsDir()
}

// Disk returns usage for the given paths (missing ones are skipped).
func (p Probe) Disk(paths ...string) []api.DiskInfo {
	out := []api.DiskInfo{}
	for _, d := range paths {
		var st syscall.Statfs_t
		if err := syscall.Statfs(p.path(d), &st); err != nil {
			continue
		}
		out = append(out, api.DiskInfo{Path: d, TotalBytes: st.Blocks * uint64(st.Bsize), FreeBytes: st.Bavail * uint64(st.Bsize)})
	}
	return out
}

var homeDir = regexp.MustCompile(`^home[0-9]*$`)

// cPanel's non-user directories under /home (so virtfs mounts are not scanned twice).
var skipHome = map[string]bool{"virtfs": true, "cpeasyapache": true, "cprestore": true, "cpanelsolr": true}

// NoHome reports whether the directory name under /home belongs to the control panel, not to an account.
func NoHome(name string) bool { return skipHome[name] }

// NoHomes returns these names.
func NoHomes() []string { return slices.Sorted(maps.Keys(skipHome)) }

// ScanTargets finds the allowed scan roots (protocol §6.4) and the policy extra_scan_roots, sorted by path. In user
// mode the built-in roots are replaced by the user's home directory.
func (p Probe) ScanTargets(extraRoots []string) []api.ScanTarget {
	users := p.passwd()
	var out []api.ScanTarget
	if p.Home != "" {
		home := strings.TrimSuffix(p.Home, "/") + "/"
		if st, err := os.Stat(p.path(home)); err == nil && st.IsDir() {
			out = append(out, api.ScanTarget{Path: home, Kind: "home", Owner: p.owner(home, users)})
		}
		return p.withExtraRoots(out, extraRoots, users)
	}
	if des, err := os.ReadDir(p.path("/")); err == nil {
		for _, de := range des {
			if !de.IsDir() || !homeDir.MatchString(de.Name()) {
				continue
			}
			base := "/" + de.Name() + "/"
			homes, _ := os.ReadDir(p.path(base))
			found := false
			for _, h := range homes {
				if !h.IsDir() || skipHome[h.Name()] || !command.ValidUser(h.Name()) {
					continue
				}
				dir := base + h.Name() + "/"
				out = append(out, api.ScanTarget{Path: dir, Kind: "home", Owner: p.owner(dir, users)})
				found = true
			}
			if found {
				out = append(out, api.ScanTarget{Path: base, Kind: "custom", Owner: p.owner(base, users)}) // all homes in one scan
			}
		}
	}
	if st, err := os.Stat(p.path("/var/www")); err == nil && st.IsDir() {
		out = append(out, api.ScanTarget{Path: "/var/www/", Kind: "custom", Owner: p.owner("/var/www/", users)}) // all sites in one scan
	}
	if vh, err := os.ReadDir(p.path("/var/www/vhosts")); err == nil {
		for _, d := range vh {
			if !d.IsDir() || !command.ValidDomain(d.Name()) {
				continue
			}
			dir := "/var/www/vhosts/" + d.Name() + "/"
			owner := p.owner(dir+"httpdocs", users) // on Plesk the domain directory is owned by root, httpdocs by the system user
			if owner == "" || owner == "root" {
				owner = p.owner(dir, users)
			}
			out = append(out, api.ScanTarget{Path: dir, Kind: "vhost", Owner: owner})
		}
	}
	return p.withExtraRoots(out, extraRoots, users)
}

func (p Probe) withExtraRoots(out []api.ScanTarget, extraRoots []string, users map[uint32]string) []api.ScanTarget {
	for _, r := range extraRoots {
		if st, err := os.Stat(p.path(r)); err == nil && st.IsDir() {
			out = append(out, api.ScanTarget{Path: r, Kind: "custom", Owner: p.owner(r, users)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// TargetsSHA256 implements protocol §5.2: the hash of "path\tkind\towner\n" lines sorted by path.
func TargetsSHA256(items []api.ScanTarget) string {
	sorted := append([]api.ScanTarget(nil), items...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	h := sha256.New()
	for _, t := range sorted {
		h.Write([]byte(t.Path + "\t" + t.Kind + "\t" + t.Owner + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// BuildScanTargets builds the heartbeat block; items are omitted when withItems is false.
func BuildScanTargets(items []api.ScanTarget, withItems bool) api.ScanTargets {
	st := api.ScanTargets{SHA256: TargetsSHA256(items), Count: len(items)}
	if withItems {
		if len(items) > MaxScanTargets {
			items, st.Truncated = items[:MaxScanTargets], true
		}
		st.Items = items
		if st.Items == nil {
			st.Items = []api.ScanTarget{}
		}
	}
	return st
}

// passwd maps uid to user name (os/user also reads /etc/passwd without CGO; done by hand here to support the test root).
func (p Probe) passwd() map[uint32]string {
	out := map[uint32]string{}
	f, err := os.Open(p.path("/etc/passwd"))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Split(sc.Text(), ":")
		if len(fs) < 3 {
			continue
		}
		if uid, err := strconv.ParseUint(fs[2], 10, 32); err == nil {
			if _, dup := out[uint32(uid)]; !dup {
				out[uint32(uid)] = fs[0]
			}
		}
	}
	return out
}

func (p Probe) owner(dir string, users map[uint32]string) string {
	fi, err := os.Stat(p.path(filepath.Clean(dir)))
	if err != nil {
		return ""
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	if name, ok := users[st.Uid]; ok {
		return name
	}
	return strconv.FormatUint(uint64(st.Uid), 10)
}

// KernelRelease returns the running kernel release (uname -r).
func KernelRelease() string {
	b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return strings.TrimSpace(string(b))
}
