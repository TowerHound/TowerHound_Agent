package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"
)

// WorkerCommand is the command of towerhound-agent that runs in the restricted process.
const WorkerCommand = "system-worker"

// job is what the agent hands the worker on stdin.
type job struct {
	ExcludeSites []string // [traffic] exclude_sites: names that are never sent
	BootedAt     int64    // the worker may not see the first process of the server
}

type worker struct {
	root, tmp string
	log       io.Writer
	// command starts a program; replaced in tests.
	command func(ctx context.Context, name string, args ...string) ([]byte, error)

	pools func(root string) []Pool

	notes string // what the last command wrote to stderr

	s           Snapshot
	repoNames   map[string]string // repository id → the name that is sent
	installedAt func(Package) int64
}

// RunWorker is the command inside the restricted process (service.go). pools lists the PHP-FPM pools of the server.
func RunWorker(stdin io.Reader, stdout, stderr io.Writer, pools func(root string) []Pool) int {
	// Started by hand it would write the caches it must not touch.
	if os.Geteuid() != 0 || writable("/var/lib") || writable("/var/cache") || writable("/var/log") {
		fmt.Fprintln(stderr, "this command is started by the agent in a process that cannot write to the disk")
		return 2
	}
	var j job
	if err := json.NewDecoder(io.LimitReader(stdin, 1<<20)).Decode(&j); err != nil {
		fmt.Fprintln(stderr, "cannot read the job:", err)
		return 2
	}
	w := &worker{tmp: os.TempDir(), log: stderr, pools: pools}
	w.command = w.execute
	ctx, cancel := context.WithTimeout(context.Background(), workerTime)
	defer cancel()
	if err := w.collect(ctx, j); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(w.s); err != nil {
		return 1
	}
	return 0
}

// Manager returns the package manager of the server, "" if it is none the agent knows.
func Manager(root string) string {
	switch {
	case exists(root+"/usr/bin/apt-cache") && exists(root+dpkgStatus):
		return ManagerAPT
	case exists(root+dnfBin) && exists(root+"/usr/bin/rpm"):
		return ManagerDNF
	}
	return ""
}

func (w *worker) collect(ctx context.Context, j job) error {
	w.s = Snapshot{Manager: Manager(w.root), Repos: []Repo{}}
	var err error
	switch w.s.Manager {
	case ManagerAPT:
		err = w.apt(ctx)
	case ManagerDNF:
		err = w.dnf(ctx)
	default:
		err = errors.New("no package manager the agent knows")
	}
	if err != nil {
		return err
	}
	if c := cpanelUpdates(w.root); c != nil && (w.s.AutoUpdates == nil || !w.s.AutoUpdates.Enabled) {
		w.s.AutoUpdates = c
	}
	w.s.Kernel = readKernel(w.root, w.s.Packages)
	w.s.Restart = w.restart(j.BootedAt)
	w.s.PHP = readPHP(w.s.Packages, w.pools(w.root), func(name string) bool {
		return siteRe.MatchString(name) && len(name) <= 253 &&
			!slices.ContainsFunc(j.ExcludeSites, func(p string) bool { m, _ := path.Match(p, name); return m })
	})
	w.s.keep()
	return nil
}

func (w *worker) installed(name string) bool {
	return slices.ContainsFunc(w.s.Packages, func(p Package) bool { return p.Name == name })
}

func (w *worker) warn(what string, err error) { fmt.Fprintf(w.log, "%s: %v\n", what, err) }

func (w *worker) output(ctx context.Context, name string, args ...string) ([]byte, error) {
	return w.command(ctx, name, args...)
}

// maxOutput bounds the answer of a package manager.
const maxOutput = 64 << 20

// execute runs a package manager. Nothing of a customer and nothing of the API is among the arguments.
func (w *worker) execute(ctx context.Context, name string, args ...string) ([]byte, error) {
	started := time.Now()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "TZ=UTC", "TERM=dumb", "HOME=" + w.tmp, "TMPDIR=" + w.tmp}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &limited{w: &out, left: maxOutput}, &limited{w: &errOut, left: 4 << 10}
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	w.notes = errOut.String()
	var memory int64
	if cmd.ProcessState != nil {
		if u, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok {
			memory = u.Maxrss >> 10
		}
	}
	fmt.Fprintf(w.log, "%s: %s, %d MiB\n", path.Base(name), time.Since(started).Round(time.Millisecond), memory)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(w.notes))
	}
	if out.Len() >= maxOutput {
		return nil, errors.New("the answer is too long")
	}
	return out.Bytes(), nil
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
	if _, err := l.w.Write(b); err != nil {
		return 0, err
	}
	return n, nil
}
