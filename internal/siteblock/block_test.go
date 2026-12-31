package siteblock

import (
	"fmt"
	"strings"
	"testing"
)

const testToken = "0123456789abcdef0123456789abcdef"

func TestStripGivesTheFileBackByteForByte(t *testing.T) {
	for _, content := range []string{
		"", "\n", "RewriteEngine On\n", "RewriteEngine On", "RewriteEngine On\r\nRewriteRule . /index.php [L]\r\n",
		"\xef\xbb\xbf# BEGIN WordPress\n<IfModule mod_rewrite.c>\n</IfModule>\n# END WordPress\n\n\n", "\x00\xff\n",
	} {
		for _, n := range []int{1, 40, 41, MaxAddresses} {
			var addrs []string
			for i := range n {
				addrs = append(addrs, fmt.Sprintf("203.0.%d.%d", i/250, i%250+1))
			}
			for _, created := range []bool{false, true} {
				block := render(addrs, testToken, created)
				rest, found, wasCreated, err := strip(append(block, content...))
				if err != nil || !found || wasCreated != created || string(rest) != content {
					t.Fatalf("%q, %d addresses: %q %v %v %v", content, n, rest, found, wasCreated, err)
				}
				for line := range strings.Lines(string(block)) {
					if len(line) > 4096 {
						t.Fatalf("line of %d bytes", len(line))
					}
				}
			}
		}
		rest, found, _, err := strip([]byte(content))
		if err != nil || found || string(rest) != content {
			t.Fatalf("%q without a block: %q %v %v", content, rest, found, err)
		}
	}
}

// Rules above the block, for example of a plugin that writes to the top of the file, stay as well.
func TestStripKeepsWhatIsAroundTheBlock(t *testing.T) {
	block := string(render([]string{"203.0.113.7"}, testToken, false))
	rest, found, _, err := strip([]byte("Options -Indexes\n" + block + "RewriteEngine On\n"))
	if err != nil || !found || string(rest) != "Options -Indexes\nRewriteEngine On\n" {
		t.Fatalf("%q %v %v", rest, found, err)
	}
	// An editor that turned the line breaks around.
	rest, found, _, err = strip([]byte(strings.ReplaceAll(block, "\n", "\r\n") + "x\r\n"))
	if err != nil || !found || string(rest) != "x\r\n" {
		t.Fatalf("%q %v %v", rest, found, err)
	}
}

func TestStripRefusesADamagedBlock(t *testing.T) {
	block := string(render([]string{"203.0.113.7"}, testToken, false))
	for name, content := range map[string]string{
		"end missing":   strings.Replace(block, endMark+"\n", "", 1) + "RewriteEngine On\n",
		"end cut off":   block[:len(block)-len(endMark)-1],
		"second begin":  beginMark + "\n" + block,
		"foreign rules": strings.Replace(block, endMark, "RewriteEngine On\n"+endMark, 1),
	} {
		if rest, _, _, err := strip([]byte(content)); err != errDamaged {
			t.Errorf("%s: %q %v", name, rest, err)
		}
	}
}

func TestParsePolicy(t *testing.T) {
	v := strings.Repeat("a", 64)
	many := func(n int) string {
		var s []string
		for i := range n {
			s = append(s, fmt.Sprintf(`"203.0.%d.%d"`, i/250, i%250+1))
		}
		return strings.Join(s, ",")
	}
	for args, ok := range map[string]bool{
		`{"version":"` + v + `","enabled":true,"addresses":["203.0.113.7","198.51.100.0/24","2001:db9::1","2001:db9::/48"]}`: true,
		`{"version":"` + v + `","enabled":true,"addresses":[]}`:                                                              true,
		`{"version":"` + v + `","enabled":false,"addresses":[]}`:                                                             true,
		`{"version":"` + v + `","enabled":true,"addresses":[` + many(MaxAddresses) + `]}`:                                    true,
		`{"version":"` + v + `","enabled":true,"addresses":[` + many(MaxAddresses+1) + `]}`:                                  false,
		`{"version":"` + v + `","enabled":false,"addresses":["203.0.113.7"]}`:                                                false,
		`{"version":"` + v + `","addresses":[]}`:                                                                             false,
		`{"version":"` + v + `","enabled":true}`:                                                                             false,
		`{"version":"","enabled":true,"addresses":[]}`:                                                                       false,
		`{"version":"` + v + `","enabled":true,"addresses":[],"file":"/etc/passwd"}`:                                         false,
		`{"version":"` + v + `","enabled":true,"addresses":[]} {}`:                                                           false,
	} {
		if _, err := ParsePolicy([]byte(args)); (err == nil) != ok {
			t.Errorf("%.120s: %v", args, err)
		}
	}
}

func TestCheckAddress(t *testing.T) {
	for s, ok := range map[string]bool{
		"203.0.113.7": true, "198.51.0.0/16": true, "2a00::1": true, "2a00:1::/32": true, "203.0.113.7/32": true,
		"198.50.0.0/15": false, "0.0.0.0/0": false, "2a00::/31": false, "::/0": false,
		"203.0.113.7/24": false, "2A00::1": false, "2a00:0::1": false, "203.0.113.007": false,
		"10.0.0.1": false, "192.168.0.0/16": false, "127.0.0.1": false, "::1": false, "fe80::1": false, "fd00::/48": false,
		"104.16.1.1": false, "162.158.0.0/16": false, "103.21.0.0/16": false, "2606:4700::/32": false, "2a06:98c0:1::1": false, // Cloudflare
		"224.0.0.1": false, "0.0.0.0": false, "::ffff:203.0.113.7": false, "fe80::1%eth0": false,
		"203.0.113.7'": false, "203.0.113.7\n</If>": false, "": false, "example.com": false, " 203.0.113.7": false,
	} {
		if err := checkAddress(s); (err == nil) != ok {
			t.Errorf("%q: %v", s, err)
		}
	}
}
