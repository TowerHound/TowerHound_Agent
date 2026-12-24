package sshlog

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Host is where the login records are read from. The zero value is the real host.
type Host struct {
	// Root is a fake root in tests.
	Root string
	// Command starts a program and returns its output; replaceable in tests.
	Command func(ctx context.Context, name string, args ...string) (io.ReadCloser, error)
}

// Reading limits of one poll.
const (
	journalTimeout  = 30 * time.Second
	fail2banTimeout = 5 * time.Second
	maxJournalLines = 200000
	maxLineBytes    = 16 << 10
)

// journalDirs hold the journal: on disk, or in memory when it is not kept across reboots.
var journalDirs = []string{"/var/log/journal", "/run/log/journal"}

// logFiles are the authentication logs of Debian and Ubuntu, and of the RHEL family.
var logFiles = []string{"/var/log/auth.log", "/var/log/secure"}

func (h Host) path(p string) string { return h.Root + p }

type commandOutput struct {
	io.ReadCloser
	cmd *exec.Cmd
}

// Close waits for the program; its exit status is the error.
func (c commandOutput) Close() error {
	_ = c.ReadCloser.Close()
	return c.cmd.Wait()
}

func (h Host) command(ctx context.Context, name string, args ...string) (io.ReadCloser, error) {
	if h.Command != nil {
		return h.Command(ctx, name, args...)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin", "LC_ALL=C", "SYSTEMD_COLORS=0"}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return commandOutput{out, cmd}, nil
}

// readable reports whether a file can be opened: nil, os.ErrPermission or another error.
func readable(p string) error {
	f, err := os.Open(p)
	if err == nil {
		f.Close()
	}
	return err
}

// find picks the source of the login records: the journal when the system one can be read, else the newest
// authentication log. The journal comes first because its entries carry a user id the writer cannot forge, and because
// a log file may be left over from before the host switched to the journal.
func (h Host) find() (source, file, state string) {
	denied := false
	for _, dir := range journalDirs {
		if _, err := os.ReadDir(h.path(dir)); errors.Is(err, os.ErrPermission) {
			denied = true
		}
		machines, _ := filepath.Glob(h.path(dir) + "/*")
		for _, m := range machines {
			switch err := readable(m + "/system.journal"); {
			case err == nil:
				return SourceJournal, "", StateOK
			case errors.Is(err, os.ErrPermission):
				denied = true
			}
		}
	}
	return h.findFile(denied)
}

func (h Host) findFile(denied bool) (source, file, state string) {
	var newest time.Time
	for _, p := range logFiles {
		p = h.path(p)
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if err := readable(p); err != nil {
			denied = denied || errors.Is(err, os.ErrPermission)
			continue
		}
		if file == "" || fi.ModTime().After(newest) {
			file, newest = p, fi.ModTime()
		}
	}
	switch {
	case file != "":
		return SourceFile, file, StateOK
	case denied:
		return "", "", StateUnreadable
	}
	return "", "", StateMissing
}

// errCursor: the journal does not know the stored position any more.
var errCursor = errors.New("journalctl failed")

// readJournal hands the sshd lines after the position to fn and returns the new position. Only entries written by
// root count: any user can log under the name sshd, but not with another user id.
func (h Host) readJournal(ctx context.Context, pos journalPosition, fn func(line string)) (journalPosition, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, journalTimeout)
	defer cancel()
	args := []string{"--no-pager", "--quiet", "--output=short-unix", "--show-cursor"}
	if pos.Cursor != "" {
		args = append(args, "--after-cursor="+pos.Cursor)
	} else {
		args = append(args, "--since=@"+strconv.FormatInt(pos.Since, 10))
	}
	args = append(args, "_UID=0")
	for _, id := range identifiers {
		args = append(args, "SYSLOG_IDENTIFIER="+id)
	}
	out, err := h.command(ctx, "journalctl", args...)
	if err != nil {
		return pos, false, fmt.Errorf("%w: %w", errCursor, err)
	}
	next, lines, last := pos, 0, int64(0)
	r := bufio.NewReaderSize(out, maxLineBytes)
	for {
		b, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) { // longer than any sshd message: skip it
				_, err = r.ReadSlice('\n')
			}
			if err == nil {
				continue
			}
		}
		if err != nil {
			break
		}
		line := string(bytes.TrimRight(b, "\r\n"))
		if c, ok := strings.CutPrefix(line, "-- cursor: "); ok {
			next = journalPosition{Cursor: c}
			continue
		}
		if t, ok := parseTime(strings.SplitN(line, " ", 2)[0], time.Now()); ok {
			last = t.Unix()
		}
		fn(line)
		if lines++; lines >= maxJournalLines {
			cancel()
			_ = out.Close()
			// The cursor is printed after the last entry only: go on from the second after the last line read.
			return journalPosition{Since: last + 1}, true, nil
		}
	}
	if err := out.Close(); err != nil {
		if lines > 0 && last > 0 {
			// Lines were counted already: never read them again.
			return journalPosition{Since: last + 1}, true, nil
		}
		return pos, false, fmt.Errorf("%w: %w", errCursor, err)
	}
	return next, false, nil
}

// Fail2ban tells whether fail2ban runs here, and whether one of its jails watches SSH (null = cannot be read).
type Fail2ban struct {
	Active  bool  `json:"active"`
	SSHJail *bool `json:"ssh_jail"`
}

// fail2ban asks a running fail2ban for the names of its jails. It changes nothing.
func (h Host) fail2ban(ctx context.Context) Fail2ban {
	if !h.fail2banRuns() {
		return Fail2ban{}
	}
	f := Fail2ban{Active: true}
	ctx, cancel := context.WithTimeout(ctx, fail2banTimeout)
	defer cancel()
	out, err := h.command(ctx, "fail2ban-client", "status")
	if err != nil {
		return f
	}
	b, _ := io.ReadAll(io.LimitReader(out, 64<<10))
	if out.Close() != nil {
		return f
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if _, jails, ok := strings.Cut(line, "Jail list:"); ok {
			// Named sshd by default; ssh on Plesk and older Debian releases.
			has := strings.Contains(strings.ToLower(jails), "ssh")
			f.SSHJail = &has
		}
	}
	return f
}

func (h Host) fail2banRuns() bool {
	b, err := os.ReadFile(h.path("/run/fail2ban/fail2ban.pid"))
	if errors.Is(err, os.ErrPermission) {
		// Without root the pid stays hidden; the socket is there while the service runs.
		_, err := os.Stat(h.path("/run/fail2ban/fail2ban.sock"))
		return err == nil
	}
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || convErr != nil || pid <= 0 {
		return false
	}
	cmdline, err := os.ReadFile(h.path("/proc/" + strconv.Itoa(pid) + "/cmdline"))
	return err == nil && bytes.Contains(cmdline, []byte("fail2ban"))
}
