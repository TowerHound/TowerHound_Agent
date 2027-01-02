package packages

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/unitio"
)

const (
	// workerTime is when the worker gives up, runTime when systemd ends it, callTime when root stops waiting.
	workerTime = 14 * time.Minute
	runTime    = 15 * time.Minute
	callTime   = 16 * time.Minute

	// minSystemd is the oldest version that knows every setting without a version in properties.
	minSystemd = 239

	// maxAnswer bounds what root reads from the worker: the lock file in base64 and the rest.
	maxAnswer = maxFile*4/3 + 1<<20
	// maxLog is how much of Composer's output is kept.
	maxLog = 1 << 20
	// maxWritten is how much a worker may write beyond its answer before it is ended.
	maxWritten = 8 << 20
)

// sandbox starts the worker.
type sandbox interface {
	// support tells why this server cannot run the worker at all, "" if it may.
	support() string
	// prepare makes sure no earlier worker runs and closes the network as far as systemd cannot.
	prepare(ctx context.Context, n network) error
	// run starts the worker, gives it stdin and waits for its end. out gets what it writes, log the output of Composer.
	run(ctx context.Context, u unit, stdin io.Reader, out, log io.Writer) error
	// clean takes everything of prepare away again.
	clean(ctx context.Context)
}

// unit is one run of the worker.
type unit struct {
	id    string // of the command, and the number of the step
	owner *Owner
	net   network
	// write is the one directory on the disk the worker may write to; "" = none.
	write string
	// offline takes the network away as a whole.
	offline bool
	// large: a backup comes in or goes out. Its files are on the disk then and not in memory.
	large bool
}

// systemd is the sandbox of production: a transient service.
type systemd struct {
	argv   []string  // this program as the worker
	nft    nftLoader // nil without the nft command
	runBin string
	ctl    string
	files  string // directory for the files of a large run
}

func first(names ...string) string {
	for _, n := range names {
		if st, err := os.Stat(n); err == nil && !st.IsDir() {
			return n
		}
	}
	return ""
}

func newSystemd(exe, files string, nft nftLoader) *systemd {
	return &systemd{files: files, argv: []string{exe, WorkerCommand}, nft: nft, runBin: first("/usr/bin/systemd-run", "/bin/systemd-run"), ctl: first("/usr/bin/systemctl", "/bin/systemctl")}
}

// Reasons the whole server cannot be managed (heartbeat packages.reason).
const (
	ReasonNoSystemd  = "systemd_missing"
	ReasonOldSystemd = "systemd_too_old"
	ReasonCgroupV1   = "cgroup_v1"
)

var systemdVersionLine = regexp.MustCompile(`^systemd (\d+)`)

func (s *systemd) version() int {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, s.runBin, "--version").Output()
	if m := systemdVersionLine.FindSubmatch(out); m != nil {
		n, _ := strconv.Atoi(string(m[1]))
		return n
	}
	return 0
}

func (s *systemd) support() string {
	if _, err := os.Stat("/run/systemd/system"); err != nil || s.runBin == "" || s.ctl == "" {
		return ReasonNoSystemd
	}
	if s.version() < minSystemd {
		return ReasonOldSystemd
	}
	// systemd takes the network settings on a server with cgroup v1 as well and does not enforce them. The worker would
	// notice; this only gives the better answer, and gives it before a command.
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return ReasonCgroupV1
	}
	return ""
}

func (s *systemd) systemctl(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, s.ctl, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *systemd) prepare(ctx context.Context, n network) error {
	// A new slice every time: a rule loaded for an earlier one silently matches nothing any more.
	_ = s.systemctl(ctx, "stop", Slice)
	if err := s.systemctl(ctx, "start", Slice); err != nil {
		return err
	}
	if len(n.resolvers) == 0 {
		return nil
	}
	if s.nft == nil {
		return errors.New("the DNS server of this machine is in a private network; leaving only port 53 of it open needs nftables, which is not installed")
	}
	return s.nft.Load(ctx, n.rules())
}

func (s *systemd) clean(ctx context.Context) {
	_ = s.systemctl(ctx, "stop", Slice)
	if s.nft != nil {
		_ = s.nft.Load(ctx, RemoveRules)
	}
}

func unitName(id string) string { return "towerhound-packages-" + strings.ToLower(id) + ".service" }

// runArgs are the arguments of systemd-run. The one path of a customer among them is the directory to write to. BindPaths
// must never be: it opens the private directory of another customer.
func (s *systemd) runArgs(u unit, version int) []string {
	args := []string{"--wait", "--quiet", "--collect", "--unit=" + unitName(u.id), "--slice=" + Slice, "--description=TowerHound package updates"}
	for _, p := range properties(u, version) {
		args = append(args, "-p", p)
	}
	return args
}

func properties(u unit, version int) []string {
	o, n := u.owner, u.net
	allow := append([]netip.Prefix(nil), n.allow...)
	for _, a := range n.resolvers {
		allow = append(allow, netip.PrefixFrom(a, a.BitLen()))
	}
	p := []string{
		"User=" + strconv.FormatUint(uint64(o.UID), 10), "Group=" + strconv.FormatUint(uint64(o.GID), 10),
		"NoNewPrivileges=yes", "CapabilityBoundingSet=", "AmbientCapabilities=",
		// Nothing on the disk can be written, but for the one directory of write. What else Composer needs is in memory and
		// counts to the limit below.
		// ProtectSystem=strict leaves /home, /root and /run/user writable; ProtectHome closes those.
		// With ProtectProc or ProtectKernelTunables systemd 252 leaves /run writable as well, hence the third.
		"ProtectSystem=strict", "ProtectHome=read-only", "ReadOnlyPaths=/ /run -/run/lock -/run/user",
		"TemporaryFileSystem=/tmp:mode=1777,size=768M,nr_inodes=50000,nosuid,nodev,noexec /var/tmp:mode=1777,size=1M,nosuid,nodev,noexec",
		// Outside run other processes of this user, PHP-FPM for one. Their /proc/<pid>/root leads to the real disk, where
		// nothing above counts. The kernel lets nobody in from another user namespace.
		"PrivateUsers=yes",
		"PrivateDevices=yes",
		// A disk or a login that is mounted meanwhile must not appear in there, writable.
		"MountFlags=private", "InaccessiblePaths=-/dev/shm -/dev/mqueue",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes",
		"RestrictNamespaces=yes", "RestrictRealtime=yes",
		"RestrictAddressFamilies=AF_INET AF_INET6", "SystemCallArchitectures=native",
		"SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM",
		"KeyringMode=private", // no RemoveIPC: it would take the shared memory of the site as well
		"MemoryMax=1536M", "MemorySwapMax=0", "OOMScoreAdjust=1000", "TasksMax=64", "CPUQuota=100%", "CPUWeight=10", "IOWeight=10",
		"Nice=15", "IOSchedulingClass=best-effort", "IOSchedulingPriority=7", "LimitCORE=0",
		"RuntimeMaxSec=" + strconv.Itoa(int(runTime.Seconds())), "TimeoutStopSec=5", "UMask=0077", "WorkingDirectory=/",
	}
	if u.write != "" {
		// In quotes: systemd splits at spaces. A path with quotes, backslashes or control characters was refused before.
		p = append(p, `ReadWritePaths="`+u.write+`"`)
	}
	if u.offline {
		p = append(p, "PrivateNetwork=yes")
	}
	// One network each: systemd-run 239 does not read a list.
	for _, c := range n.closed {
		p = append(p, "IPAddressDeny="+c.String())
	}
	for _, a := range allow {
		p = append(p, "IPAddressAllow="+a.String())
	}
	for _, x := range []struct {
		since int
		p     string
	}{
		{242, "LockPersonality=yes"}, {242, "RestrictSUIDSGID=yes"}, {242, "ProtectHostname=yes"}, {244, "ProtectKernelLogs=yes"}, {245, "ProtectClock=yes"},
		{247, "ProtectProc=invisible"}, {248, "PrivateIPC=yes"},
	} {
		if version >= x.since {
			p = append(p, x.p)
		}
	}
	return p
}

func (s *systemd) run(ctx context.Context, u unit, stdin io.Reader, out, log io.Writer) error {
	return s.start(ctx, u, s.runArgs(u, s.version()), stdin, out, log)
}

// start runs the worker with the arguments of runArgs.
func (s *systemd) start(ctx context.Context, u unit, args []string, stdin io.Reader, out, log io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, callTime)
	defer cancel()
	dir, limit := unitio.Dir, int64(maxAnswer+maxWritten)
	if u.large {
		dir, limit = s.files, maxBackup+maxWritten
	}
	files, err := unitio.New(dir, unitName(u.id), stdin)
	if err != nil {
		return err
	}
	defer files.Remove()
	cmd := exec.CommandContext(ctx, s.runBin, slices.Concat(args, files.Args(), []string{"--"}, s.argv)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.Stderr = struct{ io.Writer }{log} // what systemd-run itself has to say
	kill := func() { _ = s.systemctl(context.Background(), "kill", "--signal=SIGKILL", unitName(u.id)) }
	// Ending systemd-run does not end the service.
	cmd.Cancel = func() error {
		kill()
		return cmd.Process.Kill()
	}
	cmd.WaitDelay = 10 * time.Second
	end := files.Watch(limit, kill)
	err = cmd.Run()
	end()
	if e := files.Copy(out, log); err == nil {
		err = e
	}
	return err
}

// limited passes on the first bytes and drops the rest.
type limited struct {
	w    io.Writer
	left int
}

func (l *limited) Write(b []byte) (int, error) {
	n := len(b)
	if len(b) > l.left {
		b = b[:l.left]
	}
	l.left -= len(b)
	if len(b) > 0 {
		if _, err := l.w.Write(b); err != nil {
			return 0, err
		}
	}
	return n, nil
}
