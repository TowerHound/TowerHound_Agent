package realtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

// job is one run of the scanner engine.
type job struct {
	kind    string // "check" or "report"; part of the unit's name
	args    []string
	timeout time.Duration
	memory  string // MemoryMax; empty = no limit
	weight  int    // CPUWeight
	nice    int
	// private are directories of the engine the job gets an empty copy of, below work. The engine keeps shared temporary
	// files there and deletes those of other runs when it finishes, so two runs at once could lose each other's hits.
	private []string
	work    string
	// readOnly are the directories with the sites: these rounds never change a file in them.
	readOnly []string
	offline  bool // no network
	silent   bool // may be killed at any time: it leaves nothing behind
}

// emptyPrivate creates the private directories.
func (j job) emptyPrivate() error {
	for _, name := range j.private {
		dir := filepath.Join(j.work, name)
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// launcher runs a job and returns its standard output; tests replace it.
type launcher interface {
	run(ctx context.Context, j job) ([]byte, error)
}

// leaveAfter is how long a stopping agent waits for a run that leaves a record.
const leaveAfter = 20 * time.Second

// maxOutput bounds the output kept of a job.
const maxOutput = 64 << 10

// systemdLauncher runs the engine in a transient service of its own, so that its memory does not count against the agent
// and a limit applies to exactly this run.
type systemdLauncher struct {
	engine    scanner.Engine
	run_, ctl string // systemd-run, systemctl
}

func newSystemdLauncher(e scanner.Engine) (*systemdLauncher, error) {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return nil, errNoSystemd
	}
	find := func(name string) string {
		for _, dir := range []string{"/usr/bin/", "/bin/"} {
			if _, err := os.Stat(dir + name); err == nil {
				return dir + name
			}
		}
		return ""
	}
	l := &systemdLauncher{engine: e, run_: find("systemd-run"), ctl: find("systemctl")}
	if l.run_ == "" || l.ctl == "" {
		return nil, errNoSystemd
	}
	return l, nil
}

var errNoSystemd = errors.New("systemd is not running")

// argv builds the systemd-run command line.
func (l *systemdLauncher) argv(unit string, j job) []string {
	dir := filepath.Clean(l.engine.Dir)
	args := []string{
		l.run_, "--wait", "--pipe", "--quiet", "--collect", "--unit=" + unit, "--description=TowerHound real-time scan",
		"-p", "RuntimeMaxSec=" + strconv.Itoa(int(j.timeout.Seconds())),
		"-p", "CPUWeight=" + strconv.Itoa(j.weight),
		"-p", "Nice=" + strconv.Itoa(j.nice),
		"-p", "NoNewPrivileges=yes",
		"-p", "PrivateDevices=yes",
		"-p", "ProtectSystem=full",
		"-p", "ReadWritePaths=" + dir,
	}
	if j.memory != "" {
		args = append(args, "-p", "MemoryMax="+j.memory)
	}
	if j.offline {
		args = append(args, "-p", "PrivateNetwork=yes")
	}
	args = append(args, "-p", "TimeoutStopSec=10")
	if j.silent {
		// On SIGTERM the engine would file the interrupted run in the scan history.
		args = append(args, "-p", "KillSignal=SIGKILL")
	}
	for _, r := range j.readOnly {
		if strings.ContainsAny(r, " \t\"'\\") {
			continue // the value is a list with its own quoting; this is a second safeguard only
		}
		args = append(args, "-p", "ReadOnlyPaths=-"+r)
	}
	for _, name := range j.private {
		args = append(args, "-p", "BindPaths="+filepath.Join(j.work, name)+":"+filepath.Join(dir, name))
	}
	// env(1) instead of the engine as the command: with SELinux, systemd may not start a script outside the system paths.
	args = append(args, "--", "/usr/bin/env", "-i", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "HOME=/root", l.engine.Bin())
	return append(args, j.args...)
}

func (l *systemdLauncher) run(ctx context.Context, j job) ([]byte, error) {
	if err := j.emptyPrivate(); err != nil {
		return nil, err
	}
	unit := "towerhound-realtime-" + j.kind + "-" + strings.ToLower(ulid.New(time.Now()))
	argv := l.argv(unit, j)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	out := &tail{limit: maxOutput}
	errOut := &tail{limit: 512}
	cmd.Stderr = errOut
	if j.silent {
		cmd.Stdout = out // the others may outlive the agent and must not write into a closed pipe
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		if j.silent {
			stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			_ = exec.CommandContext(stop, l.ctl, "stop", unit+".service").Run()
			cancel()
		} else {
			select {
			case <-done:
				return nil, ctx.Err()
			case <-time.After(leaveAfter):
			}
		}
		_ = cmd.Process.Kill() // only systemd-run; a run that leaves a record goes on in its unit
		<-done
		return nil, ctx.Err()
	}
	if err != nil && !foundHits(err) {
		return out.Bytes(), fmt.Errorf("%w: %s", err, strings.TrimSpace(string(errOut.Bytes())))
	}
	return out.Bytes(), nil
}

// foundHits reports whether the engine finished its scan and found something: it exits with 2 then.
func foundHits(err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.ExitCode() == 2
}

// tail keeps the last bytes written to it.
type tail struct {
	limit int
	buf   []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.limit; over > 0 {
		t.buf = append(t.buf[:0], t.buf[over:]...)
	}
	return len(p), nil
}

func (t *tail) Bytes() []byte { return t.buf }

// verdict reads the result line of a check: "0 ..." for a hit, "1 ..." when all files are clean.
func verdict(out []byte) (hit, ok bool) {
	lines := bytes.Split(bytes.TrimSpace(out), []byte("\n"))
	last := lines[len(lines)-1]
	switch {
	case bytes.HasPrefix(last, []byte("0 ")):
		return true, true
	case bytes.HasPrefix(last, []byte("1 ")):
		return false, true
	}
	return false, false
}

// hitPaths reads the files with hits from the log a check leaves in its private session directory.
func hitPaths(work string) []string {
	b, err := os.ReadFile(filepath.Join(work, "sess", "hook.hits.log"))
	if err != nil {
		return nil
	}
	var out []string
	for line := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Split(line, "\t"); len(f) > 2 && filepath.IsAbs(f[1]) {
			out = append(out, f[1])
		}
	}
	return out
}
