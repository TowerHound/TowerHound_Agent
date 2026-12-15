package accesslog

import (
	"strings"
	"testing"
	"time"
)

func mustApache(t *testing.T, s string) *Format {
	t.Helper()
	f, err := ApacheFormat("t", s)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func mustNginx(t *testing.T, s string) *Format {
	t.Helper()
	f, err := NginxFormat("t", s)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestParseFormats(t *testing.T) {
	cases := []struct {
		name   string
		format *Format
		line   string
		want   Entry
	}{
		{
			name:   "nginx combined",
			format: NginxDefault(),
			line:   `203.0.113.7 - - [15/Dec/2026:10:00:01 +0300] "GET /blog/post?id=1 HTTP/2.0" 200 5120 "https://www.google.com/search?q=x" "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0 Safari/537.36"`,
			want: Entry{Peer: "203.0.113.7", Method: "GET", Target: "/blog/post?id=1", Proto: "HTTP/2.0", Status: 200, Bytes: 5120,
				Referer: "https://www.google.com/search?q=x", UserAgent: "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0 Safari/537.36"},
		},
		{
			name:   "plesk apache (plesklog, %b dash)",
			format: mustApache(t, `%a %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"`),
			line:   `2001:db8::5 - - [15/Dec/2026:10:00:02 +0000] "HEAD / HTTP/1.1" 304 - "-" "curl/8.5.0"`,
			want:   Entry{Peer: "2001:db8::5", Method: "HEAD", Target: "/", Proto: "HTTP/1.1", Status: 304, Referer: "-", UserAgent: "curl/8.5.0"},
		},
		{
			name:   "apache vhost_combined",
			format: mustApache(t, apacheVhostCombined),
			line:   `example.org:443 198.51.100.2 - bob [15/Dec/2026:10:00:03 +0000] "POST /wp-login.php HTTP/1.1" 302 0 "-" "Mozilla/5.0"`,
			want:   Entry{Host: "example.org", Peer: "198.51.100.2", Method: "POST", Target: "/wp-login.php", Proto: "HTTP/1.1", Status: 302, Referer: "-", UserAgent: "Mozilla/5.0"},
		},
		{
			name:   "nginx custom with host, CF header and request time",
			format: mustNginx(t, `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$http_cf_connecting_ip" $host $request_time`),
			line:   `172.70.1.1 - - [15/Dec/2026:10:00:04 +0000] "GET /a HTTP/1.1" 404 12 "-" "Go-http-client/1.1" "192.0.2.44" Example.ORG 0.004`,
			want:   Entry{Peer: "172.70.1.1", Method: "GET", Target: "/a", Proto: "HTTP/1.1", Status: 404, Bytes: 12, Referer: "-", UserAgent: "Go-http-client/1.1", CFIP: "192.0.2.44", Host: "Example.ORG"},
		},
		{
			name:   "escaped quote in user agent",
			format: NginxDefault(),
			line:   `203.0.113.9 - - [15/Dec/2026:10:00:05 +0000] "GET /?q=%27 HTTP/1.1" 200 1 "-" "Mozilla \"evil\" ${jndi:ldap://x}"`,
			want:   Entry{Peer: "203.0.113.9", Method: "GET", Target: "/?q=%27", Proto: "HTTP/1.1", Status: 200, Bytes: 1, Referer: "-", UserAgent: `Mozilla "evil" ${jndi:ldap://x}`},
		},
		{
			name:   "binary probe in the request line",
			format: NginxDefault(),
			line:   `203.0.113.10 - - [15/Dec/2026:10:00:06 +0000] "\x16\x03\x01\x00\xF7\x01" 400 157 "-" "-"`,
			want:   Entry{Peer: "203.0.113.10", BadReq: true, Status: 400, Bytes: 157, Referer: "-", UserAgent: "-"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var e Entry
			if err := NewParser(c.format).Parse([]byte(c.line), &e); err != nil {
				t.Fatalf("parse: %v", err)
			}
			if e.Time.IsZero() {
				t.Fatal("time not parsed")
			}
			e.Time = time.Time{}
			if e != c.want {
				t.Fatalf("got  %+v\nwant %+v", e, c.want)
			}
		})
	}
}

func TestParseTimeZone(t *testing.T) {
	var e Entry
	line := `203.0.113.7 - - [15/Dec/2026:10:00:01 +0300] "GET / HTTP/1.1" 200 1 "-" "-"`
	if err := NewParser(NginxDefault()).Parse([]byte(line), &e); err != nil {
		t.Fatal(err)
	}
	if got := e.Time.UTC().Format(time.RFC3339); got != "2026-12-15T07:00:01Z" {
		t.Fatalf("time = %s", got)
	}
}

func TestParseBrokenLines(t *testing.T) {
	p := NewParser(NginxDefault())
	var e Entry
	for _, l := range []string{
		``,
		`garbage`,
		`203.0.113.7 - - [15/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" abc 1 "-" "-"`, // status
		`203.0.113.7 - - [15/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 1 "-`,      // cut in the middle
		`203.0.113.7 - - [99/Foo/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 1 "-" "-"`, // time
		`203.0.113.7 - - [15/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 -5 "-" "-"`,
	} {
		if err := p.Parse([]byte(l), &e); err == nil {
			t.Errorf("accepted %q", l)
		}
	}
}

func TestFormatNeedsFields(t *testing.T) {
	if _, err := NginxFormat("x", `$remote_addr $status`); err == nil {
		t.Fatal("a format without the request was accepted")
	}
	if _, err := ApacheFormat("x", `%t "%r" %>s`); err == nil {
		t.Fatal("a format without the client address was accepted")
	}
}

func TestDetect(t *testing.T) {
	combined := `203.0.113.7 - - [15/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 1 "-" "-"`
	common := `203.0.113.7 - - [15/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 1`
	vhost := `example.org:80 203.0.113.7 - - [15/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 1 "-" "-"`
	cands := append(KnownFormats(), NginxDefault())
	for want, line := range map[string]string{"combined": combined, "common": common, "vhost_combined": vhost} {
		lines := [][]byte{}
		for range 20 {
			lines = append(lines, []byte(line))
		}
		lines = append(lines, []byte("broken line")) // one bad line does not prevent detection
		f := Detect(lines, cands)
		if f == nil || f.Name != want {
			t.Errorf("%s: detected %v", want, f)
		}
	}
	if f := Detect([][]byte{[]byte(`{"json":"log"}`)}, cands); f != nil {
		t.Errorf("JSON log detected as %s", f.Name)
	}
}

func TestUnescape(t *testing.T) {
	if got := unescape([]byte(`a\"b\\c\x41`)); got != `a"b\cA` {
		t.Fatalf("%q", got)
	}
	if got := unescape([]byte(strings.Repeat("x", 3))); got != "xxx" {
		t.Fatal(got)
	}
}
