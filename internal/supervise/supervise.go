// Package supervise runs the agent as a service without systemd and without root (user mode, typically shared
// hosting). A crontab entry runs `towerhound-agent supervise` every minute; each run:
//
//  1. runs the self-update guard when an installed update has not confirmed itself within update.GuardDelay
//     (the previous binary rolls the update back, as the transient systemd timer does on a system install);
//  2. starts `towerhound-agent run` in its own session when no agent process holds the run lock.
//
// `run` holds an exclusive lock on <state>/agent.lock for its whole life, so a second copy never runs, and writes
// its PID to <state>/agent.pid. Its output goes to <state>/agent.log, which is truncated in place when it grows past
// LogMaxBytes (the previous content is kept in agent.log.1).
package supervise

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/update"
)

// Env marks a process started by the supervisor (EnvValue); update.Service.Managed reads it.
const (
	Env      = "TOWERHOUND_SUPERVISOR"
	EnvValue = "cron"
)

// LogMaxBytes is the size at which agent.log is rotated.
const LogMaxBytes = 10 << 20

// StopTimeout is how long Stop waits after SIGTERM before it sends SIGKILL.
const StopTimeout = 30 * time.Second

// Supervisor starts, stops and watches the agent process of a user install.
type Supervisor struct {
	Bin       string // installed binary
	ConfigDir string
	StateDir  string
	Log       *slog.Logger
	Now       func() time.Time
}

func (s Supervisor) lockFile() string { return filepath.Join(s.StateDir, "agent.lock") }
func (s Supervisor) pidFile() string  { return filepath.Join(s.StateDir, "agent.pid") }

// LogFile is where the agent's output goes.
func (s Supervisor) LogFile() string { return filepath.Join(s.StateDir, "agent.log") }

func (s Supervisor) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func (s Supervisor) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s Supervisor) globalArgs() []string {
	return []string{"--config-dir", s.ConfigDir, "--state-dir", s.StateDir}
}

// RunLock is the lock held by a running agent.
type RunLock struct{ f *os.File }

// Release drops the lock (the kernel also drops it when the process exits or execs another program).
func (l *RunLock) Release() {
	if l != nil && l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
}

// AcquireRunLock takes the run lock for the calling process and records its PID. ok is false when another agent
// process holds the lock. The descriptor is close-on-exec, so exec'ing the updated binary hands the lock over.
func AcquireRunLock(stateDir string) (lock *RunLock, ok bool, err error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, false, err
	}
	s := Supervisor{StateDir: stateDir}
	f, err := os.OpenFile(s.lockFile(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if err := fsutil.WriteFileAtomic(s.pidFile(), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		f.Close()
		return nil, false, err
	}
	return &RunLock{f: f}, true, nil
}

// Running reports whether an agent process holds the run lock.
func (s Supervisor) Running() (bool, error) {
	f, err := os.OpenFile(s.lockFile(), os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil // no agent has run yet
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return true, nil
		}
		return false, err
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false, nil
}

// Start launches `<bin> run` in its own session with output appended to agent.log. It does not wait: a second
// agent started by a concurrent supervise run finds the lock taken and exits.
func (s Supervisor) Start() error {
	if err := os.MkdirAll(s.StateDir, 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(s.LogFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	cmd := exec.Command(s.Bin, append(s.globalArgs(), "run")...)
	cmd.Env = append(withoutEnv(os.Environ(), Env), Env+"="+EnvValue)
	cmd.Dir = s.StateDir
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("cannot start the agent: %w", err)
	}
	s.log().Info("agent started", "pid", cmd.Process.Pid)
	return cmd.Process.Release()
}

// Stop terminates the running agent (SIGTERM, SIGKILL after StopTimeout). Nothing to do if none is running.
func (s Supervisor) Stop(ctx context.Context) error {
	running, err := s.Running()
	if err != nil || !running {
		return err
	}
	b, err := os.ReadFile(s.pidFile())
	if err != nil {
		return fmt.Errorf("the agent is running but its PID is unknown: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return fmt.Errorf("the agent is running but %s is invalid", s.pidFile())
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	deadline := time.Now().Add(StopTimeout)
	killed := false
	for {
		if running, err := s.Running(); err != nil || !running {
			if err == nil {
				s.log().Info("agent stopped", "pid", pid)
			}
			return err
		}
		if !killed && time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			killed = true
			deadline = time.Now().Add(5 * time.Second)
		} else if killed && time.Now().After(deadline) {
			return fmt.Errorf("the agent (PID %d) does not stop", pid)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Restart stops the running agent and starts it again.
func (s Supervisor) Restart(ctx context.Context) error {
	if err := s.Stop(ctx); err != nil {
		return err
	}
	return s.Start()
}

// Tick is one `supervise` run. enrolled and revoked describe agent.toml and the revocation marker: an agent that is
// not enrolled, or whose server was removed from the panel, is not started (exit code 78 on a system install).
func (s Supervisor) Tick(ctx context.Context, enrolled, revoked bool) error {
	var errs []error
	if err := s.guardIfDue(ctx); err != nil {
		errs = append(errs, err)
	}
	s.rotateLog()
	if enrolled && !revoked {
		running, err := s.Running()
		if err != nil {
			errs = append(errs, err)
		} else if !running {
			if err := s.Start(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// guardIfDue runs `<bin>.prev update guard` once the pending update is older than update.GuardDelay: the previous,
// known-good binary decides whether to roll back, exactly like the systemd guard timer.
func (s Supervisor) guardIfDue(ctx context.Context) error {
	p := update.ReadState(s.StateDir).Pending
	if p == nil || s.now().Sub(time.Unix(p.InstalledAt, 0)) < update.GuardDelay {
		return nil
	}
	prev := s.Bin + ".prev"
	if _, err := os.Stat(prev); err != nil {
		return fmt.Errorf("update %s is not confirmed but there is no previous binary to roll back to: %w", p.Version, err)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	args := append(s.globalArgs(), "update", "guard", "--version", p.Version, "--bin", s.Bin)
	cmd := exec.CommandContext(ctx, prev, args...)
	cmd.Env = append(withoutEnv(os.Environ(), Env), Env+"="+EnvValue)
	out, err := cmd.CombinedOutput()
	if msg := strings.TrimSpace(string(out)); msg != "" {
		s.log().Info("update guard output", "output", msg)
	}
	if err != nil {
		return fmt.Errorf("update guard: %w", err)
	}
	return nil
}

// rotateLog keeps agent.log under LogMaxBytes: the content is copied to agent.log.1 and the file truncated in place
// (the running agent keeps writing to the same descriptor, opened with O_APPEND).
func (s Supervisor) rotateLog() {
	path := s.LogFile()
	st, err := os.Stat(path)
	if err != nil || st.Size() < LogMaxBytes {
		return
	}
	src, err := os.Open(path)
	if err != nil {
		return
	}
	defer src.Close()
	dst, err := os.OpenFile(path+".1", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	_, err = io.Copy(dst, src)
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		_ = os.Truncate(path, 0)
	}
}

func withoutEnv(env []string, key string) []string {
	out := env[:0:0]
	for _, kv := range env {
		if !strings.HasPrefix(kv, key+"=") {
			out = append(out, kv)
		}
	}
	return out
}

// Service is the update.Service of a user install.
type Service struct{ Supervisor }

var _ update.Service = Service{}

// Managed reports whether this process was started by the supervisor (so exiting is followed by a new start).
func (Service) Managed() bool { return os.Getenv(Env) == EnvValue }

// ScheduleGuard has nothing to schedule: every supervise run checks for an overdue update (guardIfDue).
func (Service) ScheduleGuard(context.Context, string, time.Duration, []string) error { return nil }
