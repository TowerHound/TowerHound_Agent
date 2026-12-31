package realtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
)

// outputAfter is how long the output of a finished run is waited for when something it started still holds it.
const outputAfter = 5 * time.Second

// processLauncher runs the engine without root and systemd: as a child of the agent, with a low priority and one run at a
// time. There is no limit for its memory; what keeps it small are the size of the rounds and the single run.
type processLauncher struct {
	engine scanner.Engine
	home   string
	turn   chan struct{}
}

func newProcessLauncher(e scanner.Engine, home string) *processLauncher {
	return &processLauncher{engine: e, home: home, turn: make(chan struct{}, 1)}
}

func (l *processLauncher) run(ctx context.Context, j job) ([]byte, error) {
	if !take(ctx, l.turn) {
		return nil, ctx.Err()
	}
	defer func() { <-l.turn }()
	if err := j.emptyPrivate(); err != nil {
		return nil, err
	}
	bin, err := l.view(j)
	if err != nil {
		return nil, fmt.Errorf("preparing the scanner engine: %w", err)
	}
	argv := append([]string{bin}, j.args...)
	for _, nice := range []string{"/usr/bin/nice", "/bin/nice"} {
		if _, err := os.Stat(nice); err == nil {
			argv = append([]string{nice, "-n", strconv.Itoa(j.nice)}, argv...)
			break
		}
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = j.work
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C", "HOME=" + l.home}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // also a process group, which is ended as a whole
	cmd.WaitDelay = outputAfter
	out, errOut := &tail{limit: maxOutput}, &tail{limit: 512}
	cmd.Stdout, cmd.Stderr = out, errOut
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	// Where the kernel shares the processor among sessions first, the priority counts within the session only.
	_ = os.WriteFile("/proc/"+strconv.Itoa(pid)+"/autogroup", []byte(strconv.Itoa(j.nice)), 0)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	// SIGKILL, because on SIGTERM the engine would file the interrupted run in the scan history.
	kill := func() { _ = syscall.Kill(-pid, syscall.SIGKILL); <-done }
	limit := time.NewTimer(j.timeout)
	defer limit.Stop()
	select {
	case err = <-done:
	case <-limit.C:
		kill()
		return nil, fmt.Errorf("the scanner engine did not finish within %s", j.timeout)
	case <-ctx.Done():
		if !j.silent {
			select {
			case <-done:
				return nil, ctx.Err()
			case <-time.After(leaveAfter):
			}
		}
		// A run on record is lost with it; the catch-up scan at the next start finds its files again.
		kill()
		return nil, ctx.Err()
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		err = nil
	}
	if err != nil && !foundHits(err) {
		return out.Bytes(), fmt.Errorf("%w: %s", err, strings.TrimSpace(string(errOut.Bytes())))
	}
	return out.Bytes(), nil
}

// view lays out a directory below j.work that the engine takes for its own, and returns the entry point in it. Everything
// in there is a link to the installed engine, except for its temporary files and the directories in j.private: this is what
// BindPaths does for the unit of a run with root. The engine looks for its files next to its entry point, so that one is a
// copy. It is laid out for every run, since the installed engine may have been replaced meanwhile.
func (l *processLauncher) view(j job) (string, error) {
	from, err := filepath.EvalSymlinks(l.engine.Dir)
	if err != nil {
		return "", err
	}
	bin, err := filepath.EvalSymlinks(l.engine.Bin())
	if err != nil {
		return "", err
	}
	to := filepath.Join(j.work, "engine")
	if err := os.RemoveAll(to); err != nil {
		return "", err
	}
	for _, name := range []string{"tmp", "sess", perUser} {
		if err := os.MkdirAll(filepath.Join(to, name), 0o700); err != nil {
			return "", err
		}
	}
	link := func(from, to string, but ...string) error {
		entries, err := os.ReadDir(from)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !slices.Contains(but, e.Name()) {
				if err := os.Symlink(filepath.Join(from, e.Name()), filepath.Join(to, e.Name())); err != nil {
					return err
				}
			}
		}
		return nil
	}
	entry := filepath.Join(to, filepath.Base(bin))
	if err := link(from, to, "tmp", "sess", perUser, filepath.Base(bin)); err != nil {
		return "", err
	}
	if err := copyProgram(bin, entry); err != nil {
		return "", err
	}
	// Without root the engine keeps its temporary files, the scan history and the log in a directory per user.
	list, err := os.ReadDir(filepath.Join(from, perUser))
	if err != nil {
		return "", err
	}
	found := false
	for _, u := range list {
		if !u.IsDir() {
			continue
		}
		found = true
		theirs, ours := filepath.Join(from, perUser, u.Name()), filepath.Join(to, perUser, u.Name())
		if err := os.Mkdir(ours, 0o700); err != nil {
			return "", err
		}
		but := slices.Clone(j.private)
		if j.silent { // no record: not in the log either
			entries, err := os.ReadDir(theirs)
			if err != nil {
				return "", err
			}
			for _, e := range entries {
				if e.Type().IsRegular() {
					but = append(but, e.Name())
				}
			}
		} else if err := os.MkdirAll(filepath.Join(theirs, "sess"), 0o750); err != nil {
			return "", err
		}
		if err := link(theirs, ours, but...); err != nil {
			return "", err
		}
		for _, name := range j.private {
			if err := os.Symlink(filepath.Join(j.work, name), filepath.Join(ours, name)); err != nil {
				return "", err
			}
		}
	}
	if !found {
		return "", fmt.Errorf("the engine has no directory for this user: %w", fs.ErrNotExist)
	}
	return entry, nil
}

// perUser is the directory of the engine with one directory per user.
const perUser = "pub"

func copyProgram(from, to string) error {
	// A child started meanwhile would hold the file open for writing until it runs its own program, and the kernel refuses
	// to run a file in that state.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	src, err := os.Open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	return errors.Join(err, dst.Close())
}
