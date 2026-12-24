package sshlog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func appendTo(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, l := range lines {
		fmt.Fprintln(f, l)
	}
}

// at formats a traditional syslog line.
func at(ts, msg string) string { return "Dec 24 " + ts + " web1 sshd[812]: " + msg }

func failed(ip string, port int) string {
	return fmt.Sprintf("Failed password for invalid user secret-name from %s port %d ssh2", ip, port)
}

func newRunner(t *testing.T, root string) *Runner {
	t.Helper()
	r := NewRunner(Host{Root: root, Command: func(context.Context, string, ...string) (io.ReadCloser, error) {
		return nil, errors.New("no such program")
	}}, filepath.Join(root, "state.json"), nil)
	r.Now = func() time.Time { return now }
	t.Cleanup(r.Close)
	return r
}

func TestAuthenticationLogFiles(t *testing.T) {
	for _, file := range logFiles { // Debian family, RHEL family
		root := t.TempDir()
		log := root + file
		write(t, log, at("08:00:00", failed("192.0.2.1", 9))+"\n")
		r := newRunner(t, root)
		if r.Flush(300) != nil {
			t.Fatal("a section before anything was read")
		}
		r.Poll(t.Context())
		if s := r.Flush(300); s.State != StateOK || s.Source != SourceFile || s.Attempts != 0 || s.TopSources == nil {
			t.Fatalf("%s: the past must not be counted: %+v", file, s)
		}
		appendTo(t, log,
			at("11:00:01", "Invalid user secret-name from 203.0.113.7 port 1"),
			at("11:00:03", failed("203.0.113.7", 1)),
			at("11:00:06", failed("203.0.113.7", 1)),
			at("11:00:07", "Connection closed by invalid user secret-name 203.0.113.7 port 1 [preauth]"),
			at("11:01:00", failed("198.51.100.4", 2)))
		r.Poll(t.Context())
		// Rotated between two polls: nothing is lost and nothing counted twice.
		appendTo(t, log, at("11:02:00", failed("203.0.113.7", 3)))
		if err := os.Rename(log, log+".1"); err != nil {
			t.Fatal(err)
		}
		write(t, log, at("11:03:00", failed("203.0.113.7", 4))+"\n")
		r.Poll(t.Context())
		s := r.Flush(300)
		day := time.Date(2026, 12, 24, 0, 0, 0, 0, utc3).Unix()
		want := []Source{
			{"203.0.113.7", 4, day + 11*3600 + 1, day + 11*3600 + 180},
			{"198.51.100.4", 1, day + 11*3600 + 60, day + 11*3600 + 60},
		}
		if s.Attempts != 5 || s.Sources != 2 || s.Truncated || !slices.Equal(s.TopSources, want) {
			t.Fatalf("%s: %+v", file, s)
		}
		b, _ := json.Marshal(s)
		if strings.Contains(string(b), "secret-name") {
			t.Fatalf("a user name leaves the server: %s", b)
		}
		if s := r.Flush(300); s.Attempts != 0 || len(s.TopSources) != 0 {
			t.Fatalf("counted again: %+v", s)
		}
	}
}

func TestRestartLosesAndRepeatsNothing(t *testing.T) {
	root := t.TempDir()
	log := root + "/var/log/auth.log"
	write(t, log, "")
	r := newRunner(t, root)
	r.Poll(t.Context())
	r.Flush(300)
	appendTo(t, log, at("11:00:00", failed("203.0.113.7", 1)))
	r.Poll(t.Context()) // read, but stopped before it was handed over
	r.Close()
	appendTo(t, log, at("11:01:00", failed("203.0.113.7", 2)))
	r = newRunner(t, root)
	r.Poll(t.Context())
	if s := r.Flush(300); s.Attempts != 2 {
		t.Fatalf("%+v", s)
	}
	r.Close()
	r = newRunner(t, root)
	r.Poll(t.Context())
	if s := r.Flush(300); s.Attempts != 0 {
		t.Fatalf("sent twice: %+v", s)
	}
}

// journal is a fake journalctl over a list of lines; the cursor is the number of lines read.
type journal struct {
	lines []string
	calls [][]string
	fail  func(args []string) bool
}

type output struct {
	io.Reader
	err error
}

func (o output) Close() error { return o.err }

func (j *journal) run(_ context.Context, name string, args ...string) (io.ReadCloser, error) {
	if name != "journalctl" {
		return nil, errors.New("no such program")
	}
	j.calls = append(j.calls, args)
	if j.fail != nil && j.fail(args) {
		return output{strings.NewReader(""), errors.New("exit status 1")}, nil
	}
	from := 0
	for _, a := range args {
		if c, ok := strings.CutPrefix(a, "--after-cursor=n="); ok {
			fmt.Sscan(c, &from)
		}
	}
	out := strings.Join(j.lines[from:], "\n")
	if from < len(j.lines) {
		out += fmt.Sprintf("\n-- cursor: n=%d\n", len(j.lines))
	}
	return output{strings.NewReader(out), nil}, nil
}

func unix(offset int64, msg string) string {
	return fmt.Sprintf("%d.000001 web1 sshd-session[9]: %s", now.Unix()+offset, msg)
}

func TestJournal(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/run/log/journal/0123/system.journal", "")
	write(t, root+"/var/log/auth.log", "") // the journal comes first
	j := &journal{lines: []string{unix(-60, failed("203.0.113.7", 1))}}
	r := newRunner(t, root)
	r.Host.Command = j.run
	r.Poll(t.Context())
	j.lines = append(j.lines, unix(-30, "Connection closed by authenticating user root 203.0.113.8 port 5 [preauth]"))
	r.Poll(t.Context())
	r.Poll(t.Context()) // nothing new: no cursor is printed, the old one stays
	s := r.Flush(300)
	if s.State != StateOK || s.Source != SourceJournal || s.Attempts != 2 || s.Sources != 2 {
		t.Fatalf("%+v", s)
	}
	if !slices.Contains(j.calls[0], fmt.Sprintf("--since=@%d", now.Unix())) || !slices.Contains(j.calls[2], "--after-cursor=n=2") {
		t.Fatalf("positions: %v", j.calls)
	}
	for _, a := range []string{"_UID=0", "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session"} {
		if !slices.Contains(j.calls[0], a) { // any user can log as sshd, only root with user id 0
			t.Fatalf("%s is missing: %v", a, j.calls[0])
		}
	}

	// The stored entry is gone (journal cleaned up): go on by time.
	r = newRunner(t, root)
	r.Host.Command = j.run
	j.calls = nil
	j.fail = func(args []string) bool { return strings.Contains(strings.Join(args, " "), "--after-cursor") }
	r.Poll(t.Context())
	if s := r.Flush(300); s.State != StateOK || len(j.calls) != 2 {
		t.Fatalf("%+v %v", s, j.calls)
	}

	// No usable journalctl: the authentication log is read instead, from now on.
	j.fail = func([]string) bool { return true }
	r.Poll(t.Context())
	appendTo(t, root+"/var/log/auth.log", at("11:59:59", failed("203.0.113.9", 1)))
	r.Poll(t.Context())
	if s := r.Flush(300); s.Source != SourceFile || s.Attempts != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestJournalFloodIsCut(t *testing.T) {
	line := unix(-100, failed("203.0.113.7", 1)) + "\n"
	h := Host{Command: func(context.Context, string, ...string) (io.ReadCloser, error) {
		return output{strings.NewReader(strings.Repeat(line, maxJournalLines+10)), nil}, nil
	}}
	n := 0
	next, truncated, err := h.readJournal(t.Context(), journalPosition{Cursor: "x"}, func(string) { n++ })
	if err != nil || !truncated || n != maxJournalLines || next != (journalPosition{Since: now.Unix() - 99}) {
		t.Fatalf("%d lines, %+v %v %v", n, next, truncated, err)
	}
}

func TestMissingAndUnreadable(t *testing.T) {
	root := t.TempDir()
	r := newRunner(t, root)
	r.Poll(t.Context())
	if s := r.Flush(300); s.State != StateMissing || s.Source != "" {
		t.Fatalf("%+v", s)
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	write(t, root+"/var/log/secure", "")
	if err := os.Chmod(root+"/var/log/secure", 0); err != nil {
		t.Fatal(err)
	}
	r.Poll(t.Context())
	if s := r.Flush(300); s.State != StateUnreadable {
		t.Fatalf("%+v", s)
	}
}

func TestFail2ban(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		name, pid, cmdline, status string
		want                       Fail2ban
	}{
		{"not installed", "", "", "", Fail2ban{}},
		{"left-over pid file", "77\n", "", "", Fail2ban{}},
		{"pid of something else", "77\n", "/usr/sbin/nginx", "", Fail2ban{}},
		{"sshd jail", "77\n", "/usr/bin/python3\x00/usr/bin/fail2ban-server", "Status\n|- Number of jail:\t2\n`- Jail list:\tpostfix, sshd\n", Fail2ban{true, &yes}},
		{"ssh jail (Plesk)", "77\n", "/opt/fail2ban-server", "`- Jail list:   plesk-apache, ssh\n", Fail2ban{true, &yes}},
		{"no ssh jail", "77\n", "/usr/bin/fail2ban-server", "`- Jail list:\tpostfix\n", Fail2ban{true, &no}},
		{"client refused", "77\n", "/usr/bin/fail2ban-server", "", Fail2ban{true, nil}},
	} {
		root := t.TempDir()
		if c.pid != "" {
			write(t, root+"/run/fail2ban/fail2ban.pid", c.pid)
		}
		if c.cmdline != "" {
			write(t, root+"/proc/77/cmdline", c.cmdline)
		}
		h := Host{Root: root, Command: func(_ context.Context, name string, args ...string) (io.ReadCloser, error) {
			if name != "fail2ban-client" || !slices.Equal(args, []string{"status"}) {
				t.Errorf("%s: ran %s %v", c.name, name, args)
			}
			if c.status == "" {
				return nil, errors.New("permission denied")
			}
			return output{strings.NewReader(c.status), nil}, nil
		}}
		got, _ := json.Marshal(h.fail2ban(t.Context()))
		want, _ := json.Marshal(c.want)
		if string(got) != string(want) {
			t.Errorf("%s: %s, want %s", c.name, got, want)
		}
	}
}

func TestCounter(t *testing.T) {
	src := netip.MustParseAddrPort("203.0.113.7:1")
	ev := func(sec int, rejected int64) event {
		return event{at: now.Add(time.Duration(sec) * time.Second), source: src, rejected: rejected}
	}
	for name, c := range map[string]struct {
		events []event
		want   int64
	}{
		"key-only server: name refused, then closed":   {[]event{ev(0, 0), ev(1, 0)}, 1},
		"name refused, three passwords, closed":        {[]event{ev(0, 0), ev(1, 1), ev(2, 1), ev(3, 1), ev(4, 0)}, 3},
		"folded repetition":                            {[]event{ev(0, 0), ev(1, 1), ev(2, 2)}, 3},
		"the same port again half an hour later":       {[]event{ev(-1800, 1), ev(0, 0)}, 2},
		"older than a day":                             {[]event{ev(-25*3600, 1)}, 0},
		"a clock far ahead counts at the present time": {[]event{ev(7200, 1)}, 1},
	} {
		k := newCounter()
		for _, e := range c.events {
			k.add(e, now)
		}
		n, _, top, _ := k.flush(now)
		if n != c.want || (n > 0 && top[0].Attempts != n) {
			t.Errorf("%s: %d %+v", name, n, top)
		}
		if name[:7] == "a clock" && top[0].LastAt != now.Unix() {
			t.Errorf("%s: %+v", name, top)
		}
	}

	// Many addresses: the busiest are listed, all are counted.
	k := newCounter()
	base := netip.MustParseAddr("10.0.0.0").As4()
	for i := range MaxTopSources + 10 {
		base[3] = byte(i)
		for p := range i + 1 {
			k.add(event{at: now, source: netip.AddrPortFrom(netip.AddrFrom4(base), uint16(p+1)), rejected: 1}, now)
		}
	}
	n, sources, top, truncated := k.flush(now)
	if n != 60*61/2 || sources != 60 || len(top) != MaxTopSources || top[0].Attempts != 60 || !truncated {
		t.Fatalf("%d %d %d %+v %v", n, sources, len(top), top[0], truncated)
	}
}
