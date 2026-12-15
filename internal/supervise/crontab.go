package supervise

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Crontab block markers. Lines between them belong to the agent; everything else in the crontab is left alone.
const (
	CronBegin = "# BEGIN towerhound-agent (written by towerhound-agent service install; do not edit)"
	CronEnd   = "# END towerhound-agent"
)

// safePath: paths written into the crontab line need no quoting (and never contain %, which cron turns into a newline).
var safePath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

// Crontab reads and writes the current user's crontab with the crontab(1) command. Command is "crontab" if empty.
type Crontab struct {
	Command string
}

func (c Crontab) command() string {
	if c.Command == "" {
		return "crontab"
	}
	return c.Command
}

// Available reports whether the crontab command exists.
func (c Crontab) Available() bool {
	_, err := exec.LookPath(c.command())
	return err == nil
}

// Read returns the crontab; an empty string if the user has none. A read error is an error (never "empty"), so a
// failed read can never end in writing back a crontab without the user's own entries.
func (c Crontab) Read(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, c.command(), "-l")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if strings.Contains(strings.ToLower(stderr.String()), "no crontab") {
			return "", nil
		}
		return "", fmt.Errorf("crontab -l: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// Write replaces the crontab.
func (c Crontab) Write(ctx context.Context, content string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.command(), "-")
	cmd.Stdin = strings.NewReader(content)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("crontab -: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// CronLine is the entry that runs supervise every minute. If the installed binary cannot be executed (a broken
// update), the previous binary runs supervise instead and its update guard rolls the update back.
func (s Supervisor) CronLine() (string, error) {
	for _, p := range []string{s.Bin, s.ConfigDir, s.StateDir} {
		if !safePath.MatchString(p) {
			return "", fmt.Errorf("cannot write %q into a crontab line (only letters, digits, . _ - / are supported)", p)
		}
	}
	run := func(bin string) string {
		return bin + " --config-dir " + s.ConfigDir + " --state-dir " + s.StateDir + " supervise >/dev/null 2>&1"
	}
	return "* * * * * " + run(s.Bin) + " || " + run(s.Bin+".prev"), nil
}

// withoutBlock removes the agent's block (and only it) from a crontab.
func withoutBlock(content string) string {
	var out []string
	in := false
	for _, line := range strings.Split(strings.TrimRight(content, "\n"), "\n") {
		switch {
		case line == CronBegin:
			in = true
		case in && line == CronEnd:
			in = false
		case !in:
			out = append(out, line)
		}
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

// InstallCron writes the agent's block into the crontab. Returns true if the crontab changed.
func (s Supervisor) InstallCron(ctx context.Context, c Crontab) (bool, error) {
	line, err := s.CronLine()
	if err != nil {
		return false, err
	}
	cur, err := c.Read(ctx)
	if err != nil {
		return false, err
	}
	block := CronBegin + "\n" + line + "\n" + CronEnd + "\n"
	if strings.Contains(cur, block) && strings.Count(cur, CronBegin) == 1 {
		return false, nil
	}
	if err := c.Write(ctx, withoutBlock(cur)+block); err != nil {
		return false, err
	}
	after, err := c.Read(ctx)
	if err != nil {
		return true, err
	}
	if !strings.Contains(after, line) {
		return true, errors.New("the crontab did not keep the towerhound-agent entry")
	}
	return true, nil
}

// RemoveCron deletes the agent's block. Returns true if it was there.
func (s Supervisor) RemoveCron(ctx context.Context, c Crontab) (bool, error) {
	cur, err := c.Read(ctx)
	if err != nil {
		return false, err
	}
	if !strings.Contains(cur, CronBegin) {
		return false, nil
	}
	return true, c.Write(ctx, withoutBlock(cur))
}
