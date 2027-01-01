package accesslog

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func showVHosts(list []VHost) string {
	var out []string
	for _, v := range list {
		l := v.Name + " " + v.Root
		for _, a := range v.Listen {
			l += " " + a.Addr.String()
			if a.TLS {
				l += "+tls"
			}
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

func TestVHosts(t *testing.T) {
	const nginx = `# configuration file /etc/nginx/nginx.conf:
http {
    root /usr/share/nginx/html;
    server { listen 80 default_server; server_name _; }
    server {
        listen 192.0.2.1:443 ssl http2;
        listen [::]:443 ssl;
        listen 192.0.2.1:80;
        listen 8443 ssl;
        listen unix:/run/x.sock;
        server_name shop.example www.shop.example *.shop.example ~^x$;
        root "/var/www/vhosts/shop.example/httpdocs";
        location /static { root /srv/static; }
        location / { proxy_pass http://127.0.0.1:7080; }
    }
    server { server_name inner.example; location / { root /srv/inner; } }
    server { listen 80 proxy_protocol; server_name lb.example; root /srv/lb; }
    server { listen 80; server_name front.example; location / { proxy_pass http://127.0.0.1:8080; } }
    server { listen 80; server_name var.example; root /srv/$host; }
}
stream { server { listen 443; } }
`
	const apache = `
<VirtualHost 192.0.2.1:7081>
  ServerName "https://front.example:443"
  ServerAlias www.front.example
  DocumentRoot "/var/www/vhosts/front.example/httpdocs/public"
  <IfModule mod_ssl.c>
    SSLEngine on
  </IfModule>
</VirtualHost>
<VirtualHost *:443 [2001:db8::1]:443>
  SSLEngine On
  ServerName plain.example
  DocumentRoot /home/ada/public_html/
</VirtualHost>
<VirtualHost _default_:80>
  DocumentRoot /var/www/html
</VirtualHost>
`
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc/apache2/conf/httpd.conf"), apache, time.Time{})
	d := &Discoverer{Root: root, NginxDump: func(context.Context) ([]byte, error) { return []byte(nginx), nil }}
	want := strings.Join([]string{
		"front.example /usr/share/nginx/html 0.0.0.0:80",
		"front.example /var/www/vhosts/front.example/httpdocs/public 0.0.0.0:80",
		"inner.example /srv/inner 0.0.0.0:80",
		"lb.example /srv/lb",
		"plain.example /home/ada/public_html 0.0.0.0:443+tls [2001:db8::1]:443+tls",
		"shop.example /var/www/vhosts/shop.example/httpdocs 192.0.2.1:443+tls [::]:443+tls 192.0.2.1:80",
		"www.front.example /var/www/vhosts/front.example/httpdocs/public",
		"www.shop.example /var/www/vhosts/shop.example/httpdocs 192.0.2.1:443+tls [::]:443+tls 192.0.2.1:80",
	}, "\n")
	if got := showVHosts(d.VHosts(context.Background())); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}

	empty := &Discoverer{Root: t.TempDir(), NginxDump: func(context.Context) ([]byte, error) { return nil, fmt.Errorf("no nginx") }}
	if got := empty.VHosts(context.Background()); got != nil {
		t.Errorf("%v", got)
	}
	d.UserMode = true
	if got := d.VHosts(context.Background()); got != nil {
		t.Errorf("user mode: %v", got)
	}
}

// TestOwnRequestsAreNotCounted: the requests of the agent's own checks are left out, those that only look alike count.
func TestOwnRequestsAreNotCounted(t *testing.T) {
	r := NewRunner(&Discoverer{Root: t.TempDir()}, "", nil)
	r.Configure(nil, []string{"127.0.0.1"})
	var asked []string
	r.IgnoreAgent("towerhound-agent/1 check/ABC", func(domain string, e *Entry, visitor netip.Addr) bool {
		asked = append(asked, domain+e.Target+" "+visitor.String())
		return visitor.IsLoopback()
	})
	l := &logState{src: LogSource{Domain: "a.example"}, parser: NewParser(NginxDefault())}
	var e Entry
	for _, line := range []string{"::1 check/ABC", "192.0.2.7 check/ABC", "127.0.0.1 check/ABC", "::1 check/ABD", "::1 check/ABC x", "::1 -"} {
		ip, ua, _ := strings.Cut(line, " ")
		r.parsed(l, []byte(ip+` - - [24/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 200 10 "-" "towerhound-agent/1 `+ua+`"`), &e)
	}
	if got := r.Flush(300); got == nil || len(got.Sites) != 1 || got.Sites[0].Requests != 5 || l.malformed != 0 {
		t.Errorf("%+v", got)
	}
	// The address behind a trusted proxy that did not log it is not known.
	if got := strings.Join(asked, ", "); got != "a.example/.env ::1, a.example/.env 192.0.2.7, a.example/.env invalid IP" {
		t.Error(got)
	}
}

// A dump lists an included file after the file that includes it, so its server blocks are not inside the http block.
func TestVHostsOfIncludedFiles(t *testing.T) {
	const nginx = `# configuration file /etc/nginx/nginx.conf:
events {}
http {
    include mime.types;
    include /etc/nginx/sites-enabled/*;
}
stream { include /etc/nginx/stream/*; }
# configuration file /etc/nginx/mime.types:
types { text/html html; }
# configuration file /etc/nginx/sites-enabled/shop:
server { listen 80; server_name shop.example; include snippets/root.conf; }
# configuration file /etc/nginx/snippets/root.conf:
root /var/www/shop;
# configuration file /etc/nginx/stream/db:
server { listen 3306; server_name db.example; }
`
	d := &Discoverer{Root: t.TempDir(), NginxDump: func(context.Context) ([]byte, error) { return []byte(nginx), nil }}
	if got, want := showVHosts(d.VHosts(context.Background())), "shop.example /var/www/shop 0.0.0.0:80"; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestSoleRoot(t *testing.T) {
	const site = "server { server_name a.test www.a.test; root /var/www/a; }\n"
	for _, c := range []struct{ name, nginx, apache, want string }{
		{"one site", site, "", "/var/www/a"},
		{"redirects", site + "server { server_name old.test; return 301 https://a.test$request_uri; }\n" +
			"server { server_name a.test; if ($host = a.test) { return 301 https://$host$request_uri; } return 404; }", "", "/var/www/a"},
		{"two sites", site + "server { server_name b.test; root /var/www/b; }", "", ""},
		{"root for each host name", site + `server { server_name ~^(?<user>.+)\.test$; root /var/www/$user; }`, "", ""},
		{"root with a variable under a plain name", site + "server { server_name b.test; root /var/www/$host; }", "", ""},
		{"site without a name", site + "server { listen 8081; server_name _; root /var/www/b; }", "", ""},
		{"no root at all", site + "server { server_name b.test; location /x { alias /var/www/b; } }", "", ""},
		{"return in a location only", site + "server { server_name b.test; location /x { return 404; } }", "", ""},
		{"Apache knows the root", "server { server_name a.test; location / { proxy_pass http://127.0.0.1:8080; } }", "<VirtualHost *:8080>\nServerName a.test\nDocumentRoot /var/www/a\n</VirtualHost>\n", "/var/www/a"},
		{"another site in Apache", site, "<VirtualHost *:8080>\nServerName b.test\nDocumentRoot /var/www/b\n</VirtualHost>\n", ""},
		{"mass hosting in Apache", site, "VirtualDocumentRoot /var/www/%0\n", ""},
		{"macro in Apache", site, "Use Site b.test\n", ""},
		{"nothing", "", "", ""},
	} {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "etc/apache2/apache2.conf"), c.apache, time.Time{})
		d := &Discoverer{Root: root, NginxDump: func(context.Context) ([]byte, error) { return []byte("http {\n" + c.nginx + "\n}\n"), nil }}
		if got := d.SoleRoot(context.Background()); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		d.NginxDump = func(context.Context) ([]byte, error) { return nil, fmt.Errorf("nginx: configuration file test failed") }
		if got := d.SoleRoot(context.Background()); got != "" {
			t.Errorf("%s, nginx does not show its configuration: %q", c.name, got)
		}
	}
}
