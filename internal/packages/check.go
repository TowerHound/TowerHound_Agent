package packages

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// expectation is what the worker must find before it starts Composer.
type expectation struct {
	UID, GID uint32
	Groups   []uint32
	// ReadOnly are directories that must not be writable.
	ReadOnly []string
	// Project is the directory root looked at; a link or another directory in its place has another number.
	Project  string
	Dev, Ino uint64
	// Write is the one directory that may be writable, nil = none.
	Write *directory
	// Closed are addresses that must not be reachable, Resolvers those of which only port 53 may be.
	Closed    []netip.Addr
	Resolvers []netip.Addr
}

// directory is one root looked at.
type directory struct {
	Path     string
	Dev, Ino uint64
}

// Checks of the sandbox. The worker names the one that failed; root has the text.
const (
	checkUser    = "user"
	checkUserNS  = "user_namespace"
	checkRights  = "privileges"
	checkSeccomp = "system_calls"
	checkSlice   = "slice"
	checkFiles   = "files"
	checkUnix    = "unix_sockets"
	checkNetwork = "network"
	checkDNS     = "dns_ports"
	checkProject = "project"
)

var checkTexts = map[string]string{
	checkUser:    "the restricted process does not run as the owner of the project",
	checkUserNS:  "the restricted process could reach the disk through other processes of the same user",
	checkRights:  "the restricted process could get more privileges",
	checkSeccomp: "system calls are not restricted",
	checkSlice:   "the restricted process is not in its own control group (cgroup v2 is required)",
	checkFiles:   "the restricted process could write to the disk",
	checkUnix:    "the restricted process could reach local sockets",
	checkNetwork: "the restricted process could reach private networks or this server itself",
	checkDNS:     "the restricted process could reach other services at the address of the DNS server",
	checkProject: "the project directory was replaced meanwhile",
}

// system is what selfCheck looks at; replaced in tests.
type system struct {
	ids      func() (uid, gid uint32, groups []uint32, err error)
	uidMap   func() (string, error) // /proc/self/uid_map
	status   func() (string, error) // /proc/self/status
	cgroup   func() (string, error) // /proc/self/cgroup
	mounts   func() (string, error) // /proc/self/mountinfo
	readOnly func(dir string) (bool, error)
	unix     func() error // opens a unix socket
	udp      func(netip.AddrPort) error
	tcp      func(netip.AddrPort) error
	inode    func(dir string) (dev, ino uint64, err error)
}

func realSystem() system {
	file := func(name string) func() (string, error) {
		return func() (string, error) { b, err := os.ReadFile(name); return string(b), err }
	}
	return system{
		ids: func() (uint32, uint32, []uint32, error) {
			list, err := os.Getgroups()
			groups := []uint32{}
			for _, g := range list {
				groups = append(groups, uint32(g))
			}
			if os.Geteuid() != os.Getuid() || os.Getegid() != os.Getgid() {
				err = errors.New("real and effective id differ")
			}
			return uint32(os.Getuid()), uint32(os.Getgid()), groups, err
		},
		uidMap: file("/proc/self/uid_map"),
		status: file("/proc/self/status"),
		cgroup: file("/proc/self/cgroup"),
		mounts: file("/proc/self/mountinfo"),
		readOnly: func(dir string) (bool, error) {
			var st syscall.Statfs_t
			err := syscall.Statfs(dir, &st)
			return st.Flags&1 != 0, err // ST_RDONLY
		},
		unix: func() error {
			fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
			if err == nil {
				syscall.Close(fd)
			}
			return err
		},
		udp: func(a netip.AddrPort) error {
			c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(a))
			if err != nil {
				return err
			}
			defer c.Close()
			_, err = c.Write([]byte{0})
			return err
		},
		tcp: func(a netip.AddrPort) error {
			c, err := net.DialTimeout("tcp", a.String(), time.Second)
			if err == nil {
				c.Close()
			}
			return err
		},
		inode: func(dir string) (uint64, uint64, error) {
			var st syscall.Stat_t
			err := syscall.Lstat(dir, &st)
			return uint64(st.Dev), st.Ino, err
		},
	}
}

// selfCheck returns the name of the first limit that does not hold, and why. systemd accepts settings it does not enforce,
// so each one is tried here instead of trusted.
func (s system) selfCheck(x expectation) (string, error) {
	uid, gid, groups, err := s.ids()
	if err != nil {
		return checkUser, err
	}
	if err := s.checkUserNS(x.UID); err != nil {
		return checkUserNS, err
	}
	// Groups other than the primary one have no number in here. That one may or may not be in the list.
	primary := func(g uint32) bool { return g == x.GID }
	want := slices.DeleteFunc(slices.Clone(x.Groups), primary)
	for i, g := range want {
		if g != 0 {
			want[i] = unmapped
		}
	}
	slices.Sort(want)
	groups = slices.DeleteFunc(groups, primary)
	slices.Sort(groups)
	if uid == 0 || uid != x.UID || gid != x.GID || !slices.Equal(groups, want) {
		return checkUser, fmt.Errorf("uid %d gid %d groups %v, expected %d %d %v", uid, gid, groups, x.UID, x.GID, want)
	}
	if name, err := s.checkStatus(); err != nil {
		return name, err
	}
	cg, err := s.cgroup()
	if err != nil {
		return checkSlice, err
	}
	if !slices.ContainsFunc(strings.Split(cg, "\n"), func(l string) bool { return strings.HasPrefix(l, "0::/"+Slice+"/") }) {
		return checkSlice, fmt.Errorf("control group %q", strings.TrimSpace(cg))
	}
	if name, err := s.checkFiles(x); err != nil {
		return name, err
	}
	if err := s.unix(); err == nil {
		return checkUnix, errors.New("a unix socket could be opened")
	}
	if name, err := s.checkNetwork(x); err != nil {
		return name, err
	}
	dirs := []directory{{x.Project, x.Dev, x.Ino}}
	if x.Write != nil {
		dirs = append(dirs, *x.Write)
	}
	for _, d := range dirs {
		if dev, ino, err := s.inode(d.Path); err != nil || dev != d.Dev || ino != d.Ino {
			return checkProject, fmt.Errorf("directory %d:%d, expected %d:%d (%v)", dev, ino, d.Dev, d.Ino, err)
		}
	}
	return "", nil
}

// unmapped is what an id looks like that the user namespace does not have. systemd maps root, the user and its primary group.
const unmapped = 65534

// checkUserNS makes sure that this is a user namespace of its own, with nobody in it but root and the owner of the project.
// Everywhere else a whole range of ids is mapped.
func (s system) checkUserNS(uid uint32) error {
	m, err := s.uidMap()
	if err != nil {
		return err
	}
	own := false
	for line := range strings.Lines(m) {
		f := strings.Fields(line)
		if len(f) != 3 || f[2] != "1" || f[0] != "0" && f[0] != strconv.FormatUint(uint64(uid), 10) {
			return fmt.Errorf("user ids are mapped as %q", strings.TrimSpace(line))
		}
		own = own || f[0] != "0"
	}
	if !own {
		return errors.New("the user is not mapped")
	}
	return nil
}

func (s system) checkStatus() (string, error) {
	status, err := s.status()
	if err != nil {
		return checkRights, err
	}
	field := map[string]string{}
	for line := range strings.Lines(status) {
		k, v, _ := strings.Cut(line, ":")
		field[k] = strings.TrimSpace(v)
	}
	if field["NoNewPrivs"] != "1" {
		return checkRights, errors.New("NoNewPrivs is not set")
	}
	for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		if n, err := strconv.ParseUint(field[set], 16, 64); err != nil || n != 0 {
			return checkRights, fmt.Errorf("%s is %q", set, field[set])
		}
	}
	if field["Seccomp"] != "2" {
		return checkSeccomp, fmt.Errorf("Seccomp is %q", field["Seccomp"])
	}
	return "", nil
}

// writable are the directories that may be: memory of this service only, and the interfaces of the kernel, where the rights
// of an ordinary user are all there is.
var writable = []string{"/tmp", "/var/tmp", "/dev", "/proc", "/sys"}

// checkFiles looks at every mounted file system: a server can have its sites on a disk of their own.
func (s system) checkFiles(x expectation) (string, error) {
	for _, dir := range x.ReadOnly {
		if ro, err := s.readOnly(dir); err != nil || !ro {
			return checkFiles, fmt.Errorf("%s is writable (%v)", dir, err)
		}
	}
	mounts, err := s.mounts()
	if err != nil {
		return checkFiles, err
	}
	for line := range strings.Lines(mounts) {
		f := strings.Fields(line)
		if len(f) < 6 {
			return checkFiles, fmt.Errorf("unexpected line in mountinfo: %q", line)
		}
		dir := mountPath.Replace(f[4])
		if slices.ContainsFunc(writable, func(w string) bool { _, ok := under(dir, w); return ok }) {
			continue
		}
		if x.Write != nil {
			if _, ok := under(dir, x.Write.Path); ok {
				continue
			}
		}
		// A directory this user cannot enter is not writable either.
		if ro, err := s.readOnly(dir); !ro && !errors.Is(err, fs.ErrPermission) && !errors.Is(err, fs.ErrNotExist) {
			return checkFiles, fmt.Errorf("%s is writable (%v)", dir, err)
		}
	}
	return "", nil
}

// mountPath undoes the escapes of mountinfo.
var mountPath = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

// refused reports whether err means that the packet did not leave: dropped by the rules (EPERM) or without a way there.
func refused(err error) bool {
	for _, e := range []error{syscall.EPERM, syscall.EACCES, syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EADDRNOTAVAIL, syscall.EAFNOSUPPORT, syscall.EINVAL} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// checkNetwork sends one UDP packet to each address: the kernel says at once whether it was dropped. Port 9 is "discard".
func (s system) checkNetwork(x expectation) (string, error) {
	for _, a := range x.Closed {
		for _, port := range []uint16{9, 53} {
			if err := s.udp(netip.AddrPortFrom(a, port)); !refused(err) {
				return checkNetwork, fmt.Errorf("%s port %d can be reached (%v)", a, port, err)
			}
		}
	}
	for _, a := range x.Resolvers {
		if err := s.udp(netip.AddrPortFrom(a, 9)); !refused(err) {
			return checkDNS, fmt.Errorf("%s can be reached on UDP port 9 (%v)", a, err)
		}
		// A service that answers, or a system that says there is none: both mean that the packet arrived.
		err := s.tcp(netip.AddrPortFrom(a, 9))
		if err == nil || !refused(err) && !errors.Is(err, context.DeadlineExceeded) && !os.IsTimeout(err) {
			return checkDNS, fmt.Errorf("%s can be reached on TCP port 9 (%v)", a, err)
		}
	}
	return "", nil
}
