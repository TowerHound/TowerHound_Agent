// Package sshlog counts failed SSH logins per remote address (protocol §19). It reads what sshd logs, from the systemd
// journal or from the authentication log file, and reports addresses, counts and times. User names, successful logins
// and log lines never leave this package. It only observes: nothing on the server is blocked or changed.
package sshlog

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// identifiers are the names sshd logs under: since OpenSSH 9.8 a connection is served by sshd-session, since 10.0 the
// login itself by sshd-auth.
var identifiers = []string{"sshd", "sshd-session", "sshd-auth"}

// lineRe splits a line of the authentication log or of `journalctl -o short-unix`: time, host, program, message. Times
// are "Dec 24 09:05:01" (traditional syslog), RFC 3339 (rsyslog on current Debian and Ubuntu) or seconds since 1970.
var lineRe = regexp.MustCompile(`^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d\S*) \S+ (?:sshd|sshd-session|sshd-auth)(?:\[\d+\])?: (.*)$`)

// The user name in these messages is chosen by whoever connects and may itself look like "x from 203.0.113.9 port 1
// ssh2". sshd writes the real address after it, so every pattern is anchored at the end of the message.
var (
	// A rejected password. "Failed none" and "Failed publickey" are steps of an ordinary login, not guesses.
	failedRe = regexp.MustCompile(`^Failed (?:password|keyboard-interactive(?:/\S+)?) for .* from (\S+) port (\d+)(?: ssh2)?$`)
	// A user name that does not exist, logged once per connection before any password.
	invalidRe = regexp.MustCompile(`^Invalid user .* from (\S+) port (\d+)$`)
	// A connection that named a user and ended without a login: the only trace on servers that take keys only.
	gaveUpRe = regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting) (?:authenticating|invalid) user .* (\S+) port (\d+)(?:: Too many authentication failures)?(?: \[preauth\])?$`)
	// rsyslog folds identical lines: "message repeated 2 times: [ Failed password for root from ... ssh2]".
	repeatedRe = regexp.MustCompile(`^message repeated (\d{1,4}) times: \[ (.*)\]$`)
)

// event is one line that tells about a failed login.
type event struct {
	at     time.Time
	source netip.AddrPort
	// rejected counts the passwords the line reports; 0 = the line only says that a login did not succeed.
	rejected int64
}

// parseLine returns the event of a log line; ok is false for every other line.
func parseLine(line string, now time.Time) (event, bool) {
	m := lineRe.FindStringSubmatch(line)
	if m == nil {
		return event{}, false
	}
	e, ok := parseMessage(m[2])
	if !ok {
		return event{}, false
	}
	e.at, ok = parseTime(m[1], now)
	return e, ok
}

func parseMessage(msg string) (event, bool) {
	times := int64(1)
	if m := repeatedRe.FindStringSubmatch(msg); m != nil {
		times, _ = strconv.ParseInt(m[1], 10, 64)
		msg = m[2]
	}
	if m := failedRe.FindStringSubmatch(msg); m != nil {
		src, ok := parseSource(m[1], m[2])
		return event{source: src, rejected: times}, ok && times > 0
	}
	if strings.Contains(msg, "Change of username") {
		return event{}, false // ends with a user name, not with the address
	}
	for _, re := range []*regexp.Regexp{invalidRe, gaveUpRe} {
		if m := re.FindStringSubmatch(msg); m != nil {
			src, ok := parseSource(m[1], m[2])
			return event{source: src}, ok
		}
	}
	return event{}, false
}

func parseSource(addr, port string) (netip.AddrPort, bool) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return netip.AddrPort{}, false
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a.Unmap().WithZone(""), uint16(p)), true
}

// parseTime reads the three time forms of lineRe. The traditional form has no year and no zone: it is the server's
// local time within the last year.
func parseTime(s string, now time.Time) (time.Time, bool) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	if sec, _, _ := strings.Cut(s, "."); sec != "" {
		if n, err := strconv.ParseInt(sec, 10, 64); err == nil {
			return time.Unix(n, 0), true
		}
	}
	// The year is parsed along: Feb 29 is only valid in a leap year.
	for _, year := range []int{now.Year(), now.Year() - 1, now.Year() + 1} {
		t, err := time.ParseInLocation("2006 Jan _2 15:04:05", strconv.Itoa(year)+" "+s, now.Location())
		if err == nil && t.Before(now.Add(24*time.Hour)) && t.After(now.AddDate(0, -11, 0)) {
			return t, true
		}
	}
	return time.Time{}, false
}
