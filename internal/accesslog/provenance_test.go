package accesslog

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNginxDirectLogs(t *testing.T) {
	const http = "# configuration file /etc/nginx/nginx.conf:\nhttp {\n"
	plesk := func(extra string) string {
		return http + "include /etc/nginx/conf.d/*.conf;\n}\n# configuration file /etc/nginx/conf.d/zz010_psa_nginx.conf:\ninclude /etc/nginx/plesk.conf.d/*.conf;\n" +
			"# configuration file /etc/nginx/plesk.conf.d/a.conf:\nserver { server_name a.example; " + extra + "access_log /logs/a; location / { proxy_pass http://127.0.0.1:7080; } }\n" +
			"# configuration file /etc/nginx/plesk.conf.d/b.conf:\nserver { access_log /logs/b; }\n"
	}
	for name, c := range map[string]struct {
		dump    string
		direct  string
		proxies bool
	}{
		"nothing replaces the address":   {plesk(""), "/logs/a /logs/b", true},
		"Cloudflare trusted by a site":   {plesk("set_real_ip_from 104.16.0.0/13; real_ip_header CF-Connecting-IP; "), "/logs/b", true},
		"a proxy on this server trusted": {plesk("set_real_ip_from 127.0.0.1; "), "/logs/b", true},
		"trusted in an included file": {plesk("include /etc/nginx/cloudflare.conf; ") +
			"# configuration file /etc/nginx/cloudflare.conf:\nset_real_ip_from 173.245.48.0/20;\n", "/logs/b", true},
		"trusted for every site": {http + "server { access_log /logs/a; }\nset_real_ip_from 104.16.0.0/13;\n}\n", "", false},
		"trusted in a location":  {http + "server { access_log /logs/a; location /x { set_real_ip_from 104.16.0.0/13; } }\n}\n", "", false},
		"one log, two servers":   {http + "server { access_log /logs/a; }\nserver { access_log /logs/a; set_real_ip_from ::/0; }\n}\n", "", false},
		"log of the http level":  {http + "access_log /logs/all;\nserver { listen 80; }\n}\n", "/logs/all", false},
		"a header comes first": {http + "log_format x '$http_x_forwarded_for - $remote_user [$time_local] \"$request\" $status $body_bytes_sent';\n" +
			"server { access_log /logs/a x; }\n}\n", "", false},
		"no configuration": {"", "", false},
	} {
		direct, proxies := nginxDirectLogs([]byte(c.dump))
		var got []string
		for _, f := range []string{"/logs/a", "/logs/all", "/logs/b"} {
			if direct[f] {
				got = append(got, f)
			}
		}
		if strings.Join(got, " ") != c.direct || proxies != c.proxies {
			t.Errorf("%s: %v, proxies %v", name, direct, proxies)
		}
	}
}

func TestApacheDirectLogs(t *testing.T) {
	const site = "<VirtualHost *:80>\nServerName a.example\nCustomLog /var/log/apache2/a.log combined\n</VirtualHost>\n"
	for name, c := range map[string]struct {
		conf, nginx string
		direct      bool
	}{
		"plain":                {site, "", true},
		"a proxy on this host": {"RemoteIPHeader X-Forwarded-For\nRemoteIPInternalProxy 127.0.0.1 ::1\n" + site, "", true},
		"Cloudflare trusted":   {"RemoteIPHeader CF-Connecting-IP\nRemoteIPTrustedProxy 104.16.0.0/13\n" + site, "", false},
		"everybody trusted":    {"RemoteIPHeader X-Forwarded-For\n" + site, "", false},
		"a list of proxies":    {"RemoteIPHeader X-Forwarded-For\nRemoteIPInternalProxy 127.0.0.1\nRemoteIPTrustedProxyList conf/cf.txt\n" + site, "", false},
		"nginx in front":       {site, "http { server { listen 443; location / { proxy_pass http://127.0.0.1:8080; } } }", false},
	} {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "etc/apache2/apache2.conf"), c.conf, time.Time{})
		writeFile(t, filepath.Join(root, "var/log/apache2/a.log"), "", time.Time{})
		d := &Discoverer{Root: root, NginxDump: func(context.Context) ([]byte, error) { return []byte(c.nginx), nil },
			SystemOwned: func(string) bool { return true }}
		srcs := d.Discover(context.Background())
		if len(srcs) != 1 || srcs[0].Direct != c.direct {
			t.Errorf("%s: %+v, want direct %v", name, srcs, c.direct)
		}
		// The owner of a hosting account can write what they like into their own log.
		d.SystemOwned = func(string) bool { return false }
		if srcs = d.Discover(context.Background()); len(srcs) != 1 || srcs[0].Direct {
			t.Errorf("%s: a log a customer can write is trusted", name)
		}
	}
}

func TestSystemOwned(t *testing.T) {
	if !systemOwned("/etc/passwd") {
		t.Error("/etc/passwd")
	}
	if systemOwned(filepath.Join(t.TempDir(), "missing")) {
		t.Error("a file that does not exist")
	}
	if os.Getuid() < 1000 {
		t.Skip("needs an ordinary user")
	}
	p := filepath.Join(t.TempDir(), "log")
	writeFile(t, p, "", time.Time{})
	if systemOwned(p) {
		t.Error("a file of an ordinary user")
	}
}

// TestDeliberate: what a page on another site can make its visitor's browser request must never count as proof against
// the visitor.
func TestDeliberate(t *testing.T) {
	const firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
	line := func(method, target, referer, ua string) string {
		return `203.0.113.7 - - [15/Dec/2026:10:00:00 +0000] "` + method + ` ` + target + ` HTTP/1.1" 200 1 "` + referer + `" "` + ua + `"`
	}
	const evil, own = "https://evil.example/", "https://shop.example/wp-login.php"
	for _, c := range []struct {
		name, line string
		want       bool
	}{
		{"image", line("GET", "/wso.php?cmd=id", evil, firefox), false},
		{"image without a referer", line("GET", "/wso.php?cmd=id", "-", firefox), false},
		{"image with encoded quotes", line("GET", "/?id=1%27%20union%20select%201--", "-", firefox), false},
		{"image with a raw apostrophe", line("GET", "/?id=1'%20union%20select%201--", "-", firefox), false},
		{"encoded script tag", line("GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "-", firefox), false},
		{"dots in the query", line("GET", "/?f=../../../../etc/passwd", "-", firefox), false},
		{"encoded slashes in the path", line("GET", "/..%2f..%2fetc%2fpasswd", "-", firefox), false},
		{"login form on another site", line("POST", "/wp-login.php", evil, firefox), false},
		{"login form that hides the referer", line("POST", "/wp-login.php", "-", firefox), false},
		{"in-app browser", line("GET", "/wso.php", "-", "Mozilla/5.0 (Linux; Android 14; wv) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36 Instagram 300.0"), false},
		{"link preview", line("GET", "/wso.php", "-", "facebookexternalhit/1.1"), false},
		{"app library", line("GET", "/wso.php", "-", "okhttp/4.12.0"), false},

		{"attack tool", line("GET", "/wso.php", "-", "sqlmap/1.8"), true},
		{"script", line("GET", "/wso.php", "-", "python-requests/2.32"), true},
		{"no User-Agent", line("GET", "/wso.php", "-", "-"), true},
		{"dots in the path", line("GET", "/../../etc/passwd", "-", firefox), true},
		{"encoded dots in the path", line("GET", "/a/%2e%2E/etc/passwd", "-", firefox), true},
		{"raw angle bracket", line("GET", "/?q=<script>", "-", firefox), true},
		{"login from the site itself", line("POST", "/wp-login.php", own, firefox), true},
	} {
		var got []bool
		a := NewAggregator(nil)
		a.OnRequest = func(r *Request) {
			if len(r.Matches) > 0 || r.Login {
				got = append(got, r.Direct && r.Deliberate)
			}
		}
		var e Entry
		if err := NewParser(NginxDefault()).Parse([]byte(c.line), &e); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		e.direct, e.uaLogged, e.siteLog = true, true, true
		a.Add("shop.example", &e)
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
