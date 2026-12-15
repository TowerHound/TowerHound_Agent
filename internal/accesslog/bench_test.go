package accesslog

import (
	"fmt"
	"math/rand/v2"
	"testing"
)

// benchLines is a realistic mix: browsers and bots on ordinary pages, assets with query strings, 404s and about
// 3 % attack traffic, from a few thousand addresses.
func benchLines(n int) [][]byte {
	rng := rand.New(rand.NewPCG(1, 2))
	uas := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
		"curl/8.5.0",
	}
	paths := []string{"/", "/blog/how-to-secure-a-linux-server", "/wp-content/themes/site/style.css?ver=6.7",
		"/wp-includes/js/jquery/jquery.min.js?ver=3.7.1", "/products?page=2&sort=price", "/contact", "/feed/",
		"/wp-admin/admin-ajax.php?action=heartbeat", "/images/hero-1920.webp", "/about-us"}
	attacks := []string{"/.env", "/wp-config.php.bak", "/?id=1%27%20union%20select%201,2,3--", "/xleet.php",
		"/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "/cgi-bin/luci/;stok=/locale"}
	out := make([][]byte, n)
	for i := range out {
		ip := fmt.Sprintf("198.51.%d.%d", rng.IntN(16), rng.IntN(250))
		p, status := paths[rng.IntN(len(paths))], 200
		if rng.IntN(100) < 30 { // unique query strings: no cache hit
			p = fmt.Sprintf("/products?id=%d&ref=%x", rng.IntN(1000000), rng.Uint32())
		}
		if rng.IntN(100) < 3 {
			p, status = attacks[rng.IntN(len(attacks))], 404
		} else if rng.IntN(100) < 5 {
			status = 404
		}
		out[i] = fmt.Appendf(nil, `%s - - [15/Dec/2026:10:%02d:%02d +0000] "GET %s HTTP/2.0" %d %d "https://www.google.com/" "%s"`,
			ip, i/60%60, i%60, p, status, 500+rng.IntN(50000), uas[rng.IntN(len(uas))])
	}
	return out
}

func BenchmarkParseAndAggregate(b *testing.B) {
	lines := benchLines(10000)
	p := NewParser(NginxDefault())
	a := NewAggregator(nil)
	var e Entry
	var bytes int64
	for _, l := range lines {
		bytes += int64(len(l)) + 1
	}
	b.SetBytes(bytes / int64(len(lines)))
	b.ResetTimer()
	for i := range b.N {
		if err := p.Parse(lines[i%len(lines)], &e); err != nil {
			b.Fatal(err)
		}
		a.Add("site.example", &e)
		if i%100000 == 99999 {
			a.Flush(300)
		}
	}
}
