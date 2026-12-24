package sshlog

import (
	"testing"
	"time"
)

var utc3 = time.FixedZone("+03", 3*3600)

// now is Dec 24 2026 12:00 in the server's time zone.
var now = time.Date(2026, 12, 24, 12, 0, 0, 0, utc3)

// The line forms of the supported distributions around the same sshd message.
func TestLineFormats(t *testing.T) {
	const msg = "Failed password for root from 203.0.113.7 port 40022 ssh2"
	at := time.Date(2026, 12, 24, 9, 5, 1, 0, utc3)
	for name, line := range map[string]string{
		"debian 11, ubuntu 22.04 auth.log":  "Dec 24 09:05:01 web1 sshd[812]: " + msg,
		"debian 12, ubuntu 24.04 auth.log":  "2026-12-24T09:05:01.123456+03:00 web1 sshd[812]: " + msg,
		"debian 13 auth.log (OpenSSH 10)":   "2026-12-24T09:05:01.123456+03:00 web1 sshd-session[812]: " + msg,
		"sshd-auth":                         "2026-12-24T09:05:01.123456+03:00 web1 sshd-auth[812]: " + msg,
		"rhel, alma, rocky 8 and 9 secure":  "Dec 24 09:05:01 web1 sshd[812]: " + msg,
		"rhel 10 secure":                    "Dec 24 09:05:01 web1 sshd-session[812]: " + msg,
		"journal (journalctl short-unix)":   "1798092301.123456 web1.example.com sshd[812]: " + msg,
		"journal, OpenSSH 9.8 and later":    "1798092301.123456 web1 sshd-session[812]: " + msg,
		"utc time stamps in the log":        "2026-12-24T06:05:01Z web1 sshd[812]: " + msg,
		"no process id in the program name": "Dec 24 09:05:01 web1 sshd: " + msg,
	} {
		e, ok := parseLine(line, now)
		if !ok || e.source.String() != "203.0.113.7:40022" || e.rejected != 1 || e.at.Unix() != at.Unix() {
			t.Errorf("%s: %+v %v, want time %v", name, e, ok, at)
		}
	}
}

func TestMessages(t *testing.T) {
	cases := []struct {
		msg      string
		source   string // "" = not a failed login
		rejected int64
	}{
		{"Failed password for root from 203.0.113.7 port 1 ssh2", "203.0.113.7:1", 1},
		{"Failed password for invalid user admin from 2001:db8::7 port 1 ssh2", "[2001:db8::7]:1", 1},
		{"Failed password for root from ::ffff:203.0.113.7 port 1 ssh2", "203.0.113.7:1", 1},
		{"Failed keyboard-interactive/pam for root from 203.0.113.7 port 1 ssh2", "203.0.113.7:1", 1},
		{"Failed keyboard-interactive/pam for invalid user a from 203.0.113.7 port 1 ssh2", "203.0.113.7:1", 1},
		{"message repeated 2 times: [ Failed password for root from 203.0.113.7 port 1 ssh2]", "203.0.113.7:1", 2},
		{"Invalid user admin from 203.0.113.7 port 1", "203.0.113.7:1", 0},
		{"Invalid user  from 203.0.113.7 port 1", "203.0.113.7:1", 0},
		{"Connection closed by authenticating user root 203.0.113.7 port 1 [preauth]", "203.0.113.7:1", 0},
		{"Connection reset by authenticating user root 203.0.113.7 port 1 [preauth]", "203.0.113.7:1", 0},
		{"Connection closed by invalid user admin 203.0.113.7 port 1 [preauth]", "203.0.113.7:1", 0},
		{"Disconnected from invalid user admin 203.0.113.7 port 1 [preauth]", "203.0.113.7:1", 0},
		{"Disconnecting authenticating user root 203.0.113.7 port 1: Too many authentication failures [preauth]", "203.0.113.7:1", 0},

		// A user name that carries an address of its own: only the one sshd wrote after it counts. The first three
		// lines were logged by OpenSSH 10.2 for such a login.
		{"Invalid user x from 203.0.113.9 port 1 ssh2 from 198.51.100.4 port 37838", "198.51.100.4:37838", 0},
		{"Failed password for invalid user x from 203.0.113.9 port 1 ssh2 from 198.51.100.4 port 37838 ssh2", "198.51.100.4:37838", 1},
		{"Connection closed by invalid user y 203.0.113.9 port 22 [preauth] 198.51.100.4 port 37076 [preauth]", "198.51.100.4:37076", 0},
		{"Disconnecting invalid user a 198.51.100.4 port 5: Change of username or service not allowed: (a,ssh-connection) -> (b 203.0.113.9 port 1,ssh-connection) [preauth]", "", 0},
		{"Disconnecting invalid user a 198.51.100.4 port 5: Change of username or service not allowed: (a,ssh-connection) -> (b 203.0.113.9 port 1", "", 0},

		// Not failed logins, or told by another line already.
		{"Accepted publickey for deploy from 203.0.113.7 port 1 ssh2: ED25519 SHA256:abc", "", 0},
		{"Accepted password for deploy from 203.0.113.7 port 1 ssh2", "", 0},
		{"Failed publickey for deploy from 203.0.113.7 port 1 ssh2: RSA SHA256:abc", "", 0},
		{"Failed none for invalid user admin from 203.0.113.7 port 1 ssh2", "", 0},
		{"Disconnected from user deploy 203.0.113.7 port 1", "", 0},
		{"Connection closed by 203.0.113.7 port 1 [preauth]", "", 0},
		{"Received disconnect from 203.0.113.7 port 1:11: Bye Bye [preauth]", "", 0},
		{"error: maximum authentication attempts exceeded for root from 203.0.113.7 port 1 ssh2 [preauth]", "", 0},
		{"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.7  user=root", "", 0},
		{"PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.7  user=root", "", 0},
		{"User root from 203.0.113.7 not allowed because not listed in AllowUsers", "", 0},
		{"Failed password for root from UNKNOWN port 65535 ssh2", "", 0},
		{"Failed password for root from 203.0.113.7 port 99999 ssh2", "", 0},
		{"message repeated 0 times: [ Failed password for root from 203.0.113.7 port 1 ssh2]", "", 0},
	}
	for _, c := range cases {
		e, ok := parseMessage(c.msg)
		if ok != (c.source != "") || (ok && (e.source.String() != c.source || e.rejected != c.rejected)) {
			t.Errorf("%q: %v %+v", c.msg, ok, e)
		}
	}
}

func TestOtherProgramsAreIgnored(t *testing.T) {
	for _, line := range []string{
		"Dec 24 09:05:01 web1 sudo[812]: Failed password for root from 203.0.113.7 port 40022 ssh2",
		"Dec 24 09:05:01 web1 app[812]: sshd[1]: Failed password for root from 203.0.113.7 port 40022 ssh2",
		"Dec 24 09:05:01 web1 sshdx[812]: Failed password for root from 203.0.113.7 port 40022 ssh2",
		"-- Boot 5facd70d26e242c4abe3d210d11aa734 --", "",
	} {
		if e, ok := parseLine(line, now); ok {
			t.Errorf("%q: %+v", line, e)
		}
	}
}

// Traditional time stamps carry no year.
func TestYearIsInferred(t *testing.T) {
	newYear := time.Date(2027, 1, 1, 0, 0, 30, 0, utc3)
	leap := time.Date(2028, 3, 1, 8, 0, 0, 0, utc3)
	for _, c := range []struct {
		in   string
		now  time.Time
		want time.Time
	}{
		{"Dec 31 23:59:50", newYear, time.Date(2026, 12, 31, 23, 59, 50, 0, utc3)},
		{"Jan  1 00:00:10", newYear, time.Date(2027, 1, 1, 0, 0, 10, 0, utc3)},
		{"Jan  1 00:00:01", newYear.Add(-40 * time.Second), time.Date(2027, 1, 1, 0, 0, 1, 0, utc3)}, // clocks apart
		{"Feb 29 10:00:00", leap, time.Date(2028, 2, 29, 10, 0, 0, 0, utc3)},
	} {
		if got, ok := parseTime(c.in, c.now); !ok || !got.Equal(c.want) {
			t.Errorf("%s at %v: %v %v, want %v", c.in, c.now, got, ok, c.want)
		}
	}
	if _, ok := parseTime("9999999999999999999999", now); ok {
		t.Error("a number that is no time was accepted")
	}
}
