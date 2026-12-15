package accesslog

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, p, s string, mod time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	if !mod.IsZero() {
		os.Chtimes(p, mod, mod)
	}
}

func describe(srcs []LogSource, root string) string {
	var out []string
	for _, s := range srcs {
		f := "-"
		if s.Format != nil {
			f = s.Format.Name
		}
		out = append(out, fmt.Sprintf("%s %s %s %s %s", s.Domain, strings.TrimPrefix(s.Path, root), s.Server, s.Panel, f))
	}
	return strings.Join(out, "\n")
}

func TestDiscoverPlesk(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	sys := filepath.Join(root, "var/www/vhosts/system")
	// proxy mode: nginx and Apache both write → nginx only
	writeFile(t, filepath.Join(sys, "proxied.example/logs/proxy_access_ssl_log"), "", now)
	writeFile(t, filepath.Join(sys, "proxied.example/logs/access_ssl_log"), "", now)
	writeFile(t, filepath.Join(sys, "proxied.example/logs/access_log.processed"), "", now)
	// nginx switched off long ago: the stale proxy log is ignored
	writeFile(t, filepath.Join(sys, "apache.example/logs/proxy_access_log"), "", now.Add(-48*time.Hour))
	writeFile(t, filepath.Join(sys, "apache.example/logs/access_log"), "", now)
	// nginx only
	writeFile(t, filepath.Join(sys, "nginx.example/logs/proxy_access_log"), "", now)
	d := &Discoverer{Root: root, NginxDump: func(context.Context) ([]byte, error) { return nil, nil }}
	got := describe(d.Discover(context.Background()), root)
	want := strings.Join([]string{
		"apache.example /var/www/vhosts/system/apache.example/logs/access_log apache plesk -",
		"nginx.example /var/www/vhosts/system/nginx.example/logs/proxy_access_log nginx plesk -",
		"proxied.example /var/www/vhosts/system/proxied.example/logs/proxy_access_ssl_log nginx plesk -",
	}, "\n")
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestDiscoverCPanel(t *testing.T) {
	root := t.TempDir()
	dl := filepath.Join(root, "var/log/apache2/domlogs")
	writeFile(t, filepath.Join(dl, "shop.example"), "", time.Time{})
	writeFile(t, filepath.Join(dl, "shop.example-ssl_log"), "", time.Time{})
	writeFile(t, filepath.Join(dl, "shop.example-bytes_log"), "", time.Time{})
	writeFile(t, filepath.Join(dl, "ftpxferlog"), "", time.Time{})
	writeFile(t, filepath.Join(dl, "shop.example-ssl_log.1"), "", time.Time{}) // rotated by rename
	writeFile(t, filepath.Join(dl, "shop.example.20261215"), "", time.Time{})
	writeFile(t, filepath.Join(dl, "user1/blog.example-ssl_log"), "", time.Time{})
	writeFile(t, filepath.Join(dl, "user1/blog.example-ssl_log-Dec-2026.gz"), "", time.Time{})
	// ea-nginx in front: its logs win for that site
	writeFile(t, filepath.Join(root, "var/log/nginx/domains/blog.example-ssl_log"), "", time.Time{})
	d := &Discoverer{Root: root, NginxDump: func(context.Context) ([]byte, error) { return nil, nil }}
	got := describe(d.Discover(context.Background()), root)
	want := strings.Join([]string{
		"blog.example /var/log/nginx/domains/blog.example-ssl_log nginx cpanel -",
		"shop.example /var/log/apache2/domlogs/shop.example apache cpanel -",
		"shop.example /var/log/apache2/domlogs/shop.example-ssl_log apache cpanel -",
	}, "\n")
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestDiscoverUserMode(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, "access-logs/mysite.example-ssl_log"), "", time.Time{})
	writeFile(t, filepath.Join(root(t), "ignored"), "", time.Time{})
	d := &Discoverer{Home: home, UserMode: true}
	got := d.Discover(context.Background())
	if len(got) != 1 || got[0].Domain != "mysite.example" {
		t.Fatalf("%+v", got)
	}
}

func root(t *testing.T) string { return t.TempDir() }

const nginxDump = `nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
# configuration file /etc/nginx/nginx.conf:
http {
    log_format main '$remote_addr - $remote_user [$time_local] "$request" '
                    '$status $body_bytes_sent "$http_referer" '
                    '"$http_user_agent" "$http_x_forwarded_for"';
    log_format json escape=json '{"ip":"$remote_addr","status":$status}';
    log_format vhosts '$host $remote_addr - - [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"';
    access_log /var/log/nginx/access.log main;

    server {
        listen 80 default_server;
        server_name _;
    }
    server {
        server_name www.shop.example shop.example;
        access_log /var/log/nginx/shop.access.log;  # combined
        location /static/ { access_log off; }
    }
    server {
        server_name api.example;
        access_log /var/log/nginx/api.json.log json;
    }
    server {
        server_name ~^(?<sub>.+)\.wild\.example$;
        access_log /var/log/nginx/$host.log;
    }
    server {
        server_name multi.example;
        access_log /var/log/nginx/all.log vhosts;
    }
    server {
        server_name quiet.example;
        access_log off;
    }
}
stream {
    server { listen 3306; }
}
`

func TestParseNginxConfig(t *testing.T) {
	got := describe(ParseNginxConfig([]byte(nginxDump), ""), "")
	want := strings.Join([]string{
		" /var/log/nginx/access.log nginx  main",
		"www.shop.example /var/log/nginx/shop.access.log nginx  combined",
		" /var/log/nginx/all.log nginx  vhosts",
	}, "\n")
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	// the multi-line format keeps the X-Forwarded-For field
	for _, s := range ParseNginxConfig([]byte(nginxDump), "") {
		if s.Format.Name == "main" && !s.Format.HasRealIPHeader() {
			t.Fatal("main format lost $http_x_forwarded_for")
		}
	}
}

func TestDiscoverApache(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc/apache2/apache2.conf"), `
ServerRoot "/etc/apache2"
LogFormat "%v:%p %h %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\"" vhost_combined
LogFormat "%h %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\"" combined
LogFormat "%{CF-Connecting-IP}i %a %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\"" cfcombined
CustomLog ${APACHE_LOG_DIR}/other_vhosts_access.log vhost_combined
IncludeOptional sites-enabled/*.conf
`, time.Time{})
	writeFile(t, filepath.Join(root, "etc/apache2/sites-enabled/blog.conf"), `
<VirtualHost *:443>
    ServerName blog.example
    ServerAlias www.blog.example
    CustomLog ${APACHE_LOG_DIR}/blog_access.log cfcombined
    CustomLog "|/usr/bin/rotatelogs /var/log/x 86400" combined
</VirtualHost>
<VirtualHost *:80>
    ServerName inline.example
    CustomLog /var/log/apache2/inline.log "%a %t \"%r\" %>s %b"
</VirtualHost>
`, time.Time{})
	d := &Discoverer{Root: root, NginxDump: func(context.Context) ([]byte, error) { return nil, nil }}
	got := describe(d.apache(), root)
	want := strings.Join([]string{
		" /var/log/apache2/other_vhosts_access.log apache  vhost_combined",
		"blog.example /var/log/apache2/blog_access.log apache  cfcombined",
		"inline.example /var/log/apache2/inline.log apache  custom",
	}, "\n")
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestRunner(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "var/www/vhosts/system/site.example/logs")
	p := filepath.Join(logs, "proxy_access_ssl_log")
	writeFile(t, p, "203.0.113.1 - - [15/Dec/2026:09:00:00 +0000] \"GET /before HTTP/1.1\" 200 1 \"-\" \"-\"\n", time.Time{})
	statePath := filepath.Join(root, "positions.json")
	d := &Discoverer{Root: root, NginxDump: func(context.Context) ([]byte, error) { return nil, nil }}
	r := NewRunner(d, statePath, nil)
	ctx := context.Background()
	r.Poll(ctx) // discovers and starts at the end: "/before" is history
	line := func(i int, ip, target string, status int) string {
		return fmt.Sprintf("%s - - [15/Dec/2026:10:%02d:00 +0000] \"GET %s HTTP/1.1\" %d 100 \"-\" \"Mozilla/5.0 Chrome/131.0\"\n", ip, i%60, target, status)
	}
	var b strings.Builder
	for i := range 25 {
		b.WriteString(line(i, "198.51.100.1", "/", 200))
	}
	b.WriteString("not a log line\n")
	b.WriteString(line(30, "203.0.113.9", "/.git/config", 404))
	appendFile(t, p, b.String())
	r.Poll(ctx)
	if inv := r.Inventory(); len(inv) != 1 || inv[0].State != "ok" || inv[0].Format != "combined" {
		t.Fatalf("inventory %+v", inv)
	}
	r.Close()

	// restart: continue from the stored position
	appendFile(t, p, line(31, "198.51.100.2", "/after", 200))
	r2 := NewRunner(d, statePath, nil)
	r2.Poll(ctx)
	tr := r.Flush(300)
	tr2 := r2.Flush(300)
	if tr == nil || tr2 == nil {
		t.Fatalf("nothing counted: %v %v %+v", tr == nil, tr2 == nil, r2.Inventory())
	}
	s := tr.Sites[0]
	if s.Domain != "site.example" || s.Requests != 26 || s.LinesMalformed != 1 || len(s.Attacks) != 1 {
		t.Fatalf("first run %+v", s)
	}
	if s2 := tr2.Sites[0]; s2.Requests != 1 || s2.TopPaths[0].Path != "/after" {
		t.Fatalf("after restart %+v", s2)
	}

	r2.Configure([]string{"*.example"}, nil)
	appendFile(t, p, line(32, "198.51.100.3", "/x", 200))
	r2.Poll(ctx)
	if tr := r2.Flush(300); tr != nil {
		t.Fatalf("excluded site counted: %+v", tr.Sites)
	}
}
