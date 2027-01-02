package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
	"github.com/TowerHound/TowerHound_Agent/internal/unitio"
)

const (
	// workerTime is when the worker gives up, runTime when systemd ends it, callTime when the agent stops waiting. Without a
	// usable cache dnf builds its index of every list anew, which takes minutes on a slow machine.
	workerTime = 14 * time.Minute
	runTime    = 15 * time.Minute
	callTime   = 16 * time.Minute

	// minSystemd is the oldest version that knows every setting of properties.
	minSystemd = 239

	// ownPIDs is the first version with PrivatePIDs.
	ownPIDs = 257

	maxAnswer = 16 << 20
	maxLog    = 16 << 10
	// maxWritten is when a worker is ended that writes and writes.
	maxWritten = maxAnswer + 4<<20
)

// Reasons a server has no inventory (heartbeat system.reason).
const (
	ReasonManager    = "package_manager"
	ReasonNoSystemd  = "systemd_missing"
	ReasonOldSystemd = "systemd_too_old"
)

// Collector takes snapshots.
type Collector struct {
	exe, runBin, ctl string
	files            string // unitio.Dir
}

// NewCollector prepares the collector; exe is the program of the agent.
func NewCollector(exe string) *Collector {
	return &Collector{exe: exe, files: unitio.Dir, runBin: first("/usr/bin/systemd-run", "/bin/systemd-run"), ctl: first("/usr/bin/systemctl", "/bin/systemctl")}
}

func first(names ...string) string {
	for _, n := range names {
		if exists(n) {
			return n
		}
	}
	return ""
}

var systemdVersion = regexp.MustCompile(`^systemd (\d+)`)

// version returns the version of systemd, 0 if it is not known.
func (c *Collector) version() int {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, c.runBin, "--version").Output()
	version := 0
	if m := systemdVersion.FindSubmatch(out); m != nil {
		version, _ = strconv.Atoi(string(m[1]))
	}
	return version
}

// Support tells why this server has no inventory, "" if it can.
func (c *Collector) Support() string {
	if Manager("") == "" {
		return ReasonManager
	}
	if !exists("/run/systemd/system") || c.runBin == "" || c.ctl == "" {
		return ReasonNoSystemd
	}
	if c.version() < minSystemd {
		return ReasonOldSystemd
	}
	return ""
}

// properties restrict the process of the package managers. It stays root, because their files belong to root, but without
// any of its rights, without a network and without a place on the disk it can write to.
func properties() []string {
	return []string{
		"NoNewPrivileges=yes", "CapabilityBoundingSet=", "AmbientCapabilities=",
		"ProtectSystem=strict", "ProtectHome=yes", "ReadOnlyPaths=/ /run -/run/lock -/run/user",
		"TemporaryFileSystem=/tmp:mode=0700,size=1G,nr_inodes=50000,nosuid,nodev,noexec /var/tmp:mode=0700,size=1M,nosuid,nodev,noexec",
		"PrivateDevices=yes", "MountFlags=private", "InaccessiblePaths=-/dev/shm -/dev/mqueue",
		// Secrets a package manager has no business with.
		"InaccessiblePaths=-/etc/ssh -/etc/towerhound -/var/lib/towerhound",
		// No network, and no way to ask a service that has one: subscription-manager answers over D-Bus.
		"PrivateNetwork=yes", "RestrictAddressFamilies=AF_NETLINK", "IPAddressDeny=any",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes",
		"RestrictNamespaces=yes", "RestrictRealtime=yes", "SystemCallArchitectures=native",
		"SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM",
		"MemoryMax=1536M", "MemorySwapMax=0", "OOMScoreAdjust=1000", "TasksMax=64", "CPUWeight=10", "IOWeight=10",
		"Nice=19", "IOSchedulingClass=idle", "LimitCORE=0",
		"RuntimeMaxSec=" + strconv.Itoa(int(runTime.Seconds())), "TimeoutStopSec=5", "UMask=0077", "WorkingDirectory=/",
	}
}

// passwordFiles returns the property that closes the files with the password hashes, nil if root can read them only with its
// rights, which the process does not have. That is so on the Red Hat family, and it must stay out there: SELinux does not let
// systemd cover these files, and systemd 239 then starts the service without any of the restrictions on the disk.
func passwordFiles(root string) []string {
	var files []string
	for _, name := range []string{"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-"} {
		if st, err := os.Lstat(root + name); err == nil && st.Mode().Perm()&0o400 != 0 {
			files = append(files, "-"+name)
		}
	}
	if files == nil {
		return nil
	}
	return []string{"InaccessiblePaths=" + strings.Join(files, " ")}
}

// otherProcesses returns the property that hides every other process, nil if systemd does not know it. The process is root, and
// root may end the processes of root without any further right.
func otherProcesses(systemd int) []string {
	if systemd < ownPIDs {
		return nil
	}
	return []string{"PrivatePIDs=yes"}
}

func (c *Collector) args(unit string, systemd int) []string {
	args := []string{"--wait", "--quiet", "--collect", "--unit=" + unit, "--description=TowerHound system inventory"}
	for _, p := range slices.Concat(properties(), passwordFiles(""), otherProcesses(systemd)) {
		args = append(args, "-p", p)
	}
	return args
}

// Collect takes one snapshot. The log has the warnings of the worker and how long each step took.
func (c *Collector) Collect(ctx context.Context, excludeSites []string) (s *Snapshot, log string, err error) {
	ctx, cancel := context.WithTimeout(ctx, callTime)
	defer cancel()
	in, err := json.Marshal(job{ExcludeSites: excludeSites, BootedAt: bootedAt("")})
	if err != nil {
		return nil, "", err
	}
	out, log, err := c.run(ctx, in, c.exe, WorkerCommand)
	if err != nil {
		return nil, log, err
	}
	s = &Snapshot{}
	if err := json.Unmarshal(out, s); err != nil {
		return nil, log, fmt.Errorf("the answer of the worker is not readable: %w", err)
	}
	if s.Manager == "" || len(s.Packages) == 0 {
		return nil, log, errors.New("the worker found no packages")
	}
	return s, log, nil
}

// run starts a program in the restricted process and waits for its end.
func (c *Collector) run(ctx context.Context, in []byte, argv ...string) (answer []byte, log string, err error) {
	unit := "towerhound-system-" + strings.ToLower(ulid.New(time.Now())) + ".service"
	files, err := unitio.New(c.files, unit, bytes.NewReader(in))
	if err != nil {
		return nil, "", err
	}
	defer files.Remove()
	cmd := exec.CommandContext(ctx, c.runBin, slices.Concat(c.args(unit, c.version()), files.Args(), []string{"--"}, argv)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	var out, errOut bytes.Buffer
	logs := &limited{w: &errOut, left: maxLog}
	cmd.Stderr = logs // what systemd-run itself has to say
	kill := func() {
		stop, done := context.WithTimeout(context.Background(), 20*time.Second)
		defer done()
		_ = exec.CommandContext(stop, c.ctl, "kill", "--signal=SIGKILL", unit).Run()
	}
	// Ending systemd-run does not end the service.
	cmd.Cancel = func() error {
		kill()
		return cmd.Process.Kill()
	}
	cmd.WaitDelay = 10 * time.Second
	end := files.Watch(maxWritten, kill)
	err = cmd.Run()
	end()
	if e := files.Copy(&limited{w: &out, left: maxAnswer}, logs); err == nil {
		err = e
	}
	return out.Bytes(), strings.TrimSpace(errOut.String()), err
}

// writable asks the kernel, which also knows a disk that is mounted read-only.
func writable(dir string) bool {
	const write = 2
	return syscall.Access(dir, write) == nil
}

// Changed returns a value that differs after packages were installed, updated or removed.
func Changed() int64 {
	var at int64
	for _, name := range []string{dpkgStatus, "/var/lib/rpm/Packages", "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/rpmdb.sqlite-wal"} {
		if st, err := os.Stat(name); err == nil {
			at = max(at, st.ModTime().UnixNano())
		}
	}
	return at
}
