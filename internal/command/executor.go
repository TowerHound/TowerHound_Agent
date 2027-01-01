package command

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
)

// Failure codes produced while executing (protocol §6.6).
const (
	CodeExitNonzero = "exit_nonzero"
	CodeTimeout     = "timeout"
)

// exitIncomplete is the exit code of a scan that could not write its temporary files, for example on a full disk.
const exitIncomplete = 3

// Timeouts per action (protocol §6.4). Scans only start within theirs and go on in the background; on a busy server even
// that takes a while at their low priority.
var Timeouts = map[string]time.Duration{
	policy.ScanAll:    5 * time.Minute,
	policy.ScanRecent: 5 * time.Minute,
	policy.Kill:       2 * time.Minute,
	policy.Quarantine: 10 * time.Minute,
	policy.Clean:      30 * time.Minute,
	policy.Restore:    10 * time.Minute,
}

// Limits of the result body (protocol §5.4, §6.4). The whole result body is limited to 256 KiB, so the affected list
// also has a byte budget next to the item limit; the API reconciles the rest from later reports.
const (
	MaxOutput        = 64 << 10
	MaxAffected      = 20000
	MaxAffectedBytes = 160 << 10
)

// Affected item statuses (protocol §6.4).
const (
	StatusQuarantined = "quarantined"
	StatusCleaned     = "cleaned"
	StatusRestored    = "restored"
	StatusUnchanged   = "unchanged"
	StatusMissing     = "missing"
)

// Affected describes what an action did to one file.
type Affected struct {
	File           string `json:"file"`
	Signature      string `json:"signature"`
	Status         string `json:"status"`
	QuarantinePath string `json:"quarantine_path,omitempty"`
}

// Outcome is the result of running a validated command.
type Outcome struct {
	ExitCode        *int
	Output          string
	OutputTruncated bool
	// Result is the action-specific result object; set for succeeded and, when known, for failed.
	Result json.RawMessage
	// Failure is set when the command failed (exit_nonzero, timeout, exec_error).
	Failure *Rejection
}

// Executor runs a validated command with the scanner engine. The engine is called by absolute path, without a
// shell, with a fixed environment (protocol §6.4).
type Executor struct {
	Engine scanner.Engine
	// Runner reads list/report output; Engine if nil.
	Runner scanner.Runner
	// Wrap optionally wraps the final argv (e.g. to start it in its own systemd scope so a background scan
	// survives an agent restart). background is set for scans, which must stay behind the sites. nil runs the engine
	// directly.
	Wrap func(id string, background bool, argv []string) []string
	// Root is a fake root directory for file checks in tests; empty in production.
	Root string
	// ScanLookup is how long to look for the started scan in the list output (15 s if zero).
	ScanLookup time.Duration
	// PollInterval is the list polling interval during ScanLookup (1 s if zero).
	PollInterval time.Duration
	// KillGrace is the time between SIGTERM and SIGKILL on timeout (10 s if zero).
	KillGrace time.Duration
	// Timeouts overrides the per-action timeouts (tests).
	Timeouts map[string]time.Duration
}

func (x *Executor) runner() scanner.Runner {
	if x.Runner != nil {
		return x.Runner
	}
	return x.Engine
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// Execute runs the command and builds the action-specific result (protocol §6.4 "result formats").
func (x *Executor) Execute(ctx context.Context, id string, v *Validated) Outcome {
	if v.Action == policy.Quarantine || v.Action == policy.Clean {
		return x.treatFile(ctx, id, v)
	}
	if v.Gone {
		o := Outcome{Output: "The file is not in the quarantine any more. Nothing was done.\n"}
		o.Result, _ = json.Marshal(affectedResult([]Affected{{File: v.File, Status: StatusMissing, QuarantinePath: v.Argv[len(v.Argv)-1]}}))
		return o
	}
	started := time.Now()
	out := x.run(ctx, id, v.Action, v.Argv)
	if out.Failure != nil && out.Failure.Code != CodeExitNonzero {
		return out
	}

	var result any
	switch v.Action {
	case policy.ScanAll, policy.ScanRecent:
		if out.Failure == nil {
			result = map[string]any{"scan_id": x.findScan(ctx, v.Path, started)}
		}
	case policy.Kill:
		result = map[string]any{}
	case policy.Restore:
		st := StatusUnchanged
		if x.exists(v.File) {
			st = StatusRestored
		}
		result = affectedResult([]Affected{{File: scanner.Printable(v.File), Status: st, QuarantinePath: scanner.Printable(v.Argv[len(v.Argv)-1])}})
	}
	if result != nil {
		out.Result, _ = json.Marshal(result)
	}
	return out
}

func affectedResult(items []Affected) map[string]any {
	r := map[string]any{"affected": items}
	if items == nil {
		r["affected"] = []Affected{}
	}
	size := 0
	for i, it := range items {
		b, _ := json.Marshal(it)
		size += len(b) + 1
		if i == MaxAffected || size > MaxAffectedBytes {
			r["affected"] = items[:i]
			r["affected_truncated"] = true
			break
		}
	}
	return r
}

func (x *Executor) timeout(action string) time.Duration {
	if t, ok := x.Timeouts[action]; ok {
		return t
	}
	return Timeouts[action]
}

// run executes the engine. On timeout the whole process group gets SIGTERM, then SIGKILL after KillGrace.
func (x *Executor) run(ctx context.Context, id, action string, argv []string) Outcome {
	timeout := x.timeout(action)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	argv = append([]string{x.Engine.Bin()}, argv[1:]...)
	background := Background(action)
	if background {
		argv = niceArgv(argv)
	}
	if x.Wrap != nil {
		argv = x.Wrap(id, background, argv)
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = orDefault(x.KillGrace, 10*time.Second)
	tail := &tailBuffer{max: MaxOutput}
	cmd.Stdout, cmd.Stderr = tail, tail

	start := cmd.Start
	if background {
		start = func() error { return startBackground(cmd) }
	}
	err := start()
	if err == nil {
		err = cmd.Wait()
	}
	text, truncated := tail.String()
	out := Outcome{Output: text, OutputTruncated: truncated}
	if cmd.ProcessState == nil {
		out.Failure = reject(CodeExecError, "could not start the scanner engine")
		return out
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		out.Failure = reject(CodeTimeout, "the action did not finish within %s and was stopped", timeout)
		return out
	}
	code := cmd.ProcessState.ExitCode()
	if code >= 0 {
		out.ExitCode = &code
	}
	if err != nil {
		switch {
		case code < 0:
			out.Failure = reject(CodeExecError, "the scanner engine was terminated by a signal")
		case code == exitIncomplete:
			out.Failure = reject(CodeExitNonzero, "the scan failed and did not check all files; the server may be out of disk space")
		default:
			out.Failure = reject(CodeExitNonzero, "the scanner engine exited with code %d", code)
		}
	}
	return out
}

// findScan looks for the scan started by scan_all/scan_recent: the engine starts it in the background and does
// not print its SCANID, so the list output is polled for a scan of the same path started at or after the command.
func (x *Executor) findScan(ctx context.Context, path string, started time.Time) *string {
	deadline := time.Now().Add(orDefault(x.ScanLookup, 15*time.Second))
	want := scanner.Printable(strings.TrimRight(path, "/"))
	for {
		if l, err := scanner.ReadList(ctx, x.runner()); err == nil {
			for _, group := range [][]scanner.ScanSummary{l.Active, l.Reports, l.Stopped} {
				for _, s := range group {
					if strings.TrimRight(s.Path, "/") == want && s.StartedEpoch >= started.Unix()-2 {
						id := s.ScanID
						return &id
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(orDefault(x.PollInterval, time.Second)):
		}
	}
}

// quarantineInfos maps quarantine file path → original path, read from the .info files.
func (x *Executor) quarantineInfos() map[string]string {
	dir := x.Root + x.Engine.QuarantineDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return map[string]string{}
	}
	m := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".info") || !e.Type().IsRegular() {
			continue
		}
		if orig, err := readInfoPath(filepath.Join(dir, name)); err == nil {
			m[filepath.Join(x.Engine.QuarantineDir(), strings.TrimSuffix(name, ".info"))] = orig
		}
	}
	return m
}

func (x *Executor) exists(p string) bool {
	st, err := os.Lstat(x.Root + p)
	return err == nil && st.Mode().IsRegular()
}

// md5 returns the hex MD5 of a regular file, or "" if it is missing.
func (x *Executor) md5(p string) string {
	f, err := os.Open(x.Root + p)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return ""
	}
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// tailBuffer keeps the last max bytes written to it (stdout and stderr combined).
type tailBuffer struct {
	mu        sync.Mutex
	max       int
	buf       []byte
	truncated bool
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.max; over > 0 {
		t.buf = append(t.buf[:0:0], t.buf[over:]...)
		t.truncated = true
	}
	return len(p), nil
}

// String returns the captured output with invalid UTF-8 replaced by U+FFFD (protocol §5.4).
func (t *tailBuffer) String() (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.ToValidUTF8(string(bytes.Clone(t.buf)), "�"), t.truncated
}
